package program

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mutualTLS-proxy/pkg/cert"
	pkgContext "mutualTLS-proxy/pkg/context"
	pkgServerLog "mutualTLS-proxy/pkg/server/log"

	gmhttp "github.com/onuryurdupak/gomod/v2/http"
	gmrouting "github.com/onuryurdupak/gomod/v2/http/routing"
	gmlog "github.com/onuryurdupak/gomod/v2/log"
	gmsession "github.com/onuryurdupak/gomod/v2/session"
)

const (
	VerboseLoggingEnabled = "1"

	EnvServeAddr          = "SERVE_ADDR"
	EnvPathServerKeyFile  = "PATH_SERVER_KEY_FILE"
	EnvPathServerCertFile = "PATH_SERVER_CERT_FILE"
	EnvDirClientCaFiles   = "DIR_CLIENT_CA_FILES"
	EnvRouteBaseAddr      = "ROUTE_BASE_ADDR"
	EnvGatewayTimeoutSecs = "GATEWAY_TIMEOUT_SECS"
	EnvAllowedHttpVerbs   = "ALLOWED_HTTP_VERBS"
	EnvVerboseLogging     = "VERBOSE_LOGGING"

	appName       = "mutualTLS-proxy"
	defaultLogDir = "/var/log/mutualTLS-proxy"

	// How long in-flight requests get to finish after a stop signal before their connections are closed.
	shutdownTimeout = 10 * time.Second
)

var envVars = []string{
	EnvServeAddr,
	EnvPathServerKeyFile,
	EnvPathServerCertFile,
	EnvDirClientCaFiles,
	EnvRouteBaseAddr,
	EnvGatewayTimeoutSecs,
	EnvAllowedHttpVerbs,
	EnvVerboseLogging,
}

type Program struct {
	getenv  func(string) string
	logDir  string
	listen  func(network, address string) (net.Listener, error)
	signals func() (<-chan os.Signal, func()) // Returns the channel that stop signals arrive on and a function that stops them.
}

func NewProgram() *Program {
	return &Program{
		getenv:  os.Getenv,
		logDir:  defaultLogDir,
		listen:  net.Listen,
		signals: osSignals,
	}
}

func osSignals() (<-chan os.Signal, func()) {
	c := make(chan os.Signal, 2)
	signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
	return c, func() { signal.Stop(c) }
}

func (p *Program) Main(args []string) (output string, code int) {
	switch len(args) {
	case 0:
	case 1:
		switch args[0] {
		case "version", "--version", "-v":
			return versionInfo(), CodeSuccess
		case "help", "--help", "-h":
			return helpMessageStyled(), CodeSuccess
		case "-hr":
			return helpMessageUnstyled(), CodeSuccess
		default:
			return helpPrompt, CodeInputErr
		}
	default:
		return helpPrompt, CodeInputErr
	}

	/* gmlog is built on glog, which drops logs to stderr until the flags are parsed. */
	if !flag.Parsed() {
		_ = flag.CommandLine.Parse([]string{})
	}

	err := gmlog.Init(appName, p.logDir)
	if err != nil {
		return fmt.Sprintf("Unable to initialize logger: %s", err.Error()), CodeInternalErr
	}
	defer gmlog.FlushLogger()

	sessionID := gmsession.NewID()
	loggerMain := gmlog.NewLogger("Main", sessionID)

	code, err = p.run(sessionID, loggerMain)
	if err != nil {
		loggerMain.Errorf("%s", err.Error())
	}
	return "", code
}

type config struct {
	serveAddr        string
	serverCert       tls.Certificate
	clientCAs        *x509.CertPool
	routeBaseAddr    string
	gatewayTimeout   time.Duration
	allowedHttpVerbs []string
	verboseLogging   bool
}

// loadConfig reads and checks every environment variable before anything starts, so a bad value is reported at once.
func (p *Program) loadConfig(ctx context.Context, certificateCollector certificateCollector) (*config, error) {
	cfg := &config{
		serveAddr:      p.getenv(EnvServeAddr),
		verboseLogging: p.getenv(EnvVerboseLogging) == VerboseLoggingEnabled,
	}

	certFile, keyFile := p.getenv(EnvPathServerCertFile), p.getenv(EnvPathServerKeyFile)
	serverCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("unable to load server certificate '%s' and key '%s': %w", certFile, keyFile, err)
	}
	cfg.serverCert = serverCert

	clientCADir := p.getenv(EnvDirClientCaFiles)
	cfg.clientCAs = x509.NewCertPool()
	loaded, err := certificateCollector.AppendCertsFromDir(ctx, cfg.clientCAs, clientCADir)
	if err != nil {
		return nil, fmt.Errorf("unable to load client CA certificates: %w", err)
	}
	if loaded == 0 {
		return nil, fmt.Errorf("no client CA certificates found in '%s': every client would be rejected", clientCADir)
	}

	cfg.routeBaseAddr, err = parseRouteBaseAddr(p.getenv(EnvRouteBaseAddr))
	if err != nil {
		return nil, err
	}

	gatewayTimeoutSecs := p.getenv(EnvGatewayTimeoutSecs)
	parsedGatewayTimeoutSecs, err := strconv.Atoi(strings.TrimSpace(gatewayTimeoutSecs))
	if err != nil {
		return nil, fmt.Errorf("invalid %s: '%s': must be a whole number of seconds", EnvGatewayTimeoutSecs, gatewayTimeoutSecs)
	}
	if parsedGatewayTimeoutSecs < 0 {
		return nil, fmt.Errorf("invalid %s: '%s': must not be negative", EnvGatewayTimeoutSecs, gatewayTimeoutSecs)
	}
	cfg.gatewayTimeout = time.Duration(parsedGatewayTimeoutSecs) * time.Second

	cfg.allowedHttpVerbs = parseHttpVerbs(p.getenv(EnvAllowedHttpVerbs))
	if len(cfg.allowedHttpVerbs) == 0 {
		return nil, fmt.Errorf("%s must list at least one http verb", EnvAllowedHttpVerbs)
	}

	return cfg, nil
}

// parseRouteBaseAddr checks addr and drops trailing slashes from it.
// The proxy appends the request URI, which starts with '/', so 'https://host/' would otherwise route to 'https://host//path'.
func parseRouteBaseAddr(addr string) (string, error) {
	addr = strings.TrimRight(strings.TrimSpace(addr), "/")
	parsed, err := url.Parse(addr)
	if err != nil {
		return "", fmt.Errorf("invalid %s: '%s': %w", EnvRouteBaseAddr, addr, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("invalid %s: '%s': must be an absolute http or https address", EnvRouteBaseAddr, addr)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("invalid %s: '%s': must not have a query or fragment", EnvRouteBaseAddr, addr)
	}
	return addr, nil
}

// parseHttpVerbs splits a semicolon separated list, ignoring spaces, empty entries and repeats.
// Verbs are upper cased because http methods are case sensitive and requests use upper case ones.
func parseHttpVerbs(list string) []string {
	verbs := make([]string, 0)
	for _, verb := range strings.Split(list, ";") {
		verb = strings.ToUpper(strings.TrimSpace(verb))
		if verb != "" && !slices.Contains(verbs, verb) {
			verbs = append(verbs, verb)
		}
	}
	return verbs
}

type certificateCollector interface {
	AppendCertsFromDir(ctx context.Context, certPool *x509.CertPool, dir string) (int, error)
}

type mainLogger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
}

// run starts the proxy and blocks until it stops. The returned error has not been logged yet.
func (p *Program) run(sessionID string, loggerMain mainLogger) (int, error) {
	loggerMain.Infof("Starting application.")
	loggerMain.Infof("Reading environment variables.")
	for _, name := range envVars {
		loggerMain.Infof("%s: %s", name, p.getenv(name))
	}

	contextManager := pkgContext.NewContextManager()
	mainCtx := contextManager.InjectSessionID(context.Background(), sessionID)

	cfg, err := p.loadConfig(mainCtx, cert.NewCertificateCollector(contextManager))
	if err != nil {
		return CodeInputErr, err
	}

	routeRules := make([]*gmrouting.ProxyRouteRule, 0, len(cfg.allowedHttpVerbs))
	for _, allowedHttpVerb := range cfg.allowedHttpVerbs {
		routeRules = append(routeRules, gmrouting.NewProxyRouteRule(allowedHttpVerb, ".*"))
	}

	routeTable, err := gmrouting.NewProxyRouteTable(routeRules)
	if err != nil {
		return CodeInternalErr, fmt.Errorf("NewProxyRouteTable: %w", err)
	}

	httpClient := &http.Client{
		Timeout: cfg.gatewayTimeout,
	}

	proxyClient := gmrouting.NewProxyClient(routeTable, cfg.routeBaseAddr, httpClient, gmhttp.NewResponseWriter(), nil,
		// On Error
		func(ctx context.Context, err error) {
			proxySessionID := contextManager.ExtractSessionID(ctx)
			logger := gmlog.NewLogger("ProxyClient", proxySessionID)
			logger.Errorf("%s", err.Error())
		}, nil, nil)

	/* A mux of its own instead of http.DefaultServeMux, which would panic if Main registered "/" a second time. */
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		reqSessionID := gmsession.NewID()
		ctx := contextManager.InjectSessionID(r.Context(), reqSessionID)
		r = r.WithContext(ctx)

		if cfg.verboseLogging {
			sessionLogger := gmlog.NewLogger("HandleFunc", reqSessionID)
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				for i, peerCert := range r.TLS.PeerCertificates {
					sessionLogger.Infof("Client Cert Chain [%d]: Subject: %v, Issuer: %v", i, peerCert.Subject, peerCert.Issuer)
				}
			} else {
				sessionLogger.Warnf("No client certificate provided in the request.")
			}
		}

		proxyClient.HandleRequestAndRedirect(w, r)
	})

	server := &http.Server{
		Addr:    cfg.serveAddr,
		Handler: mux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cfg.serverCert},
			ClientCAs:    cfg.clientCAs,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		},
		ErrorLog: log.New(pkgServerLog.NewServerLogger(), "", 0),
	}

	listenAddr := cfg.serveAddr
	if listenAddr == "" {
		listenAddr = ":https" // What ListenAndServeTLS uses for an empty address.
	}

	signals, stopSignals := p.signals()
	defer stopSignals()

	listener, err := p.listen("tcp", listenAddr)
	if err != nil {
		return CodeInternalErr, fmt.Errorf("unable to listen on '%s': %w", listenAddr, err)
	}

	serveDone := make(chan struct{})
	shutdownDone := make(chan struct{})

	go func() {
		defer close(shutdownDone)
		select {
		case sig := <-signals:
			loggerMain.Infof("Received signal: '%v'. Stopping server.", sig)
			ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
			defer cancel()
			if err := server.Shutdown(ctx); err != nil {
				loggerMain.Warnf("Requests did not finish in %s, closing their connections: %s", shutdownTimeout, err.Error())
				_ = server.Close()
			}
		case <-serveDone:
		}
	}()

	loggerMain.Infof("Starting server on %s", listener.Addr())

	/* Certificates come from TLSConfig, which loadConfig already filled. */
	err = server.ServeTLS(listener, "", "")
	close(serveDone)
	/* Serve returns as soon as Shutdown starts. Wait for in-flight requests to finish. */
	<-shutdownDone

	if errors.Is(err, http.ErrServerClosed) {
		loggerMain.Infof("Server stopped.")
		return CodeSuccess, nil
	}
	return CodeInternalErr, fmt.Errorf("ServeTLS: %w", err)
}
