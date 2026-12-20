package program

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"mutualTLS-proxy/pkg/cert"
	pkgContext "mutualTLS-proxy/pkg/context"

	gmlog "github.com/onuryurdupak/gomod/v2/log"
)

// Upper bound for anything a test waits on, so a broken build fails instead of hanging. Passing tests never wait this long.
const waitTimeout = 15 * time.Second

// gmlog writes to one global set of files, so every test in the package shares this directory.
var testLogDir string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "mutualTLS-proxy-test-logs-")
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	testLogDir = dir
	if err := gmlog.Init(appName, testLogDir); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// readLogs returns everything gmlog has written so far. It keeps its files in dated subdirectories.
func readLogs(t *testing.T) string {
	t.Helper()
	gmlog.FlushLogger()
	var sb strings.Builder
	err := filepath.WalkDir(testLogDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		content, err := os.ReadFile(path)
		sb.Write(content)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return sb.String()
}

// fixture is a complete, valid environment for the proxy: certificates on disk and the variables pointing at them.
type fixture struct {
	env      map[string]string
	serverCA *testCA

	trustedClient tls.Certificate // Issued by a CA at the top of DIR_CLIENT_CA_FILES.
	nestedClient  tls.Certificate // Issued by a CA two directories down.
	strangerCA    *testCA         // Not in DIR_CLIENT_CA_FILES.
	strangerCert  tls.Certificate // Issued by strangerCA.
}

func newFixture(t *testing.T, routeBaseAddr string) *fixture {
	t.Helper()
	dir := t.TempDir()

	serverCA := newTestCA(t, "Test Server CA")
	server := serverCA.issueServer(t)
	clientCA := newTestCA(t, "Test Client CA")
	nestedCA := newTestCA(t, "Test Nested Client CA")
	strangerCA := newTestCA(t, "Test Stranger CA")

	clientCADir := filepath.Join(dir, "clientCAs")
	writeFile(t, filepath.Join(clientCADir, "2026_clientA", "ca.crt"), clientCA.certPEM)
	writeFile(t, filepath.Join(clientCADir, "2026_clientB", "nested", "ca.pem"), nestedCA.certPEM)

	return &fixture{
		env: map[string]string{
			EnvServeAddr:          "127.0.0.1:0",
			EnvPathServerCertFile: writeFile(t, filepath.Join(dir, "server.crt"), server.certPEM),
			EnvPathServerKeyFile:  writeFile(t, filepath.Join(dir, "server.key"), server.keyPEM),
			EnvDirClientCaFiles:   clientCADir,
			EnvRouteBaseAddr:      routeBaseAddr,
			EnvGatewayTimeoutSecs: "5",
			EnvAllowedHttpVerbs:   "GET;POST;PUT",
			EnvVerboseLogging:     "0",
		},
		serverCA:      serverCA,
		trustedClient: clientCA.issueClient(t, "trusted-client").tlsCertificate(t),
		nestedClient:  nestedCA.issueClient(t, "nested-client").tlsCertificate(t),
		strangerCA:    strangerCA,
		strangerCert:  strangerCA.issueClient(t, "stranger-client").tlsCertificate(t),
	}
}

// client returns an http client that trusts the proxy's server certificate and presents certs.
func (f *fixture) client(t *testing.T, certs ...tls.Certificate) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(f.serverCA.cert)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: certs}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: waitTimeout}
}

type mainResult struct {
	output string
	code   int
}

// runningProxy is a Program whose Main runs in the background, listening on a random port.
type runningProxy struct {
	url     string
	addr    string
	signals chan os.Signal
	done    chan struct{} // Closed when Main returns, after result is set.
	result  mainResult
}

func newTestProgram(env map[string]string) *Program {
	return &Program{
		getenv:  func(name string) string { return env[name] },
		logDir:  testLogDir,
		listen:  net.Listen,
		signals: func() (<-chan os.Signal, func()) { return make(chan os.Signal), func() {} },
	}
}

func startProxy(t *testing.T, env map[string]string) *runningProxy {
	t.Helper()
	rp := &runningProxy{signals: make(chan os.Signal, 1), done: make(chan struct{})}
	addrs := make(chan net.Addr, 1)

	p := newTestProgram(env)
	p.listen = func(network, address string) (net.Listener, error) {
		listener, err := net.Listen(network, address)
		if err == nil {
			addrs <- listener.Addr()
		}
		return listener, err
	}
	p.signals = func() (<-chan os.Signal, func()) { return rp.signals, func() {} }

	go func() {
		defer close(rp.done)
		rp.result.output, rp.result.code = p.Main(nil)
	}()

	select {
	case addr := <-addrs:
		rp.addr = addr.String()
		rp.url = "https://" + rp.addr
	case <-rp.done:
		t.Fatalf("proxy exited before listening: %+v\nlogs:\n%s", rp.result, readLogs(t))
	case <-time.After(waitTimeout):
		t.Fatal("proxy did not start listening")
	}

	t.Cleanup(func() {
		if r := rp.stop(t); r.code != CodeSuccess {
			t.Errorf("proxy stopped with %+v, want code %d", r, CodeSuccess)
		}
	})
	return rp
}

// signal delivers sig the way the OS would. Signals after the first are dropped, as Main reads only one.
func (rp *runningProxy) signal(sig os.Signal) {
	select {
	case rp.signals <- sig:
	default:
	}
}

// stop sends SIGTERM and waits for Main to return. It is safe to call after Main has returned.
func (rp *runningProxy) stop(t *testing.T) mainResult {
	t.Helper()
	rp.signal(syscall.SIGTERM)
	return rp.wait(t)
}

func (rp *runningProxy) wait(t *testing.T) mainResult {
	t.Helper()
	select {
	case <-rp.done:
		return rp.result
	case <-time.After(waitTimeout):
		t.Fatal("proxy did not stop")
		return mainResult{}
	}
}

// echoUpstream answers every request with its method, URI and body, so tests can see exactly what the proxy forwarded.
type echoUpstream struct {
	*httptest.Server
	hits atomic.Int64
}

func newEchoUpstream(t *testing.T) *echoUpstream {
	t.Helper()
	u := &echoUpstream{}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Upstream", "yes")
		w.Header().Set("X-Seen-Client-Header", r.Header.Get("X-Client"))
		if status := r.Header.Get("X-Want-Status"); status != "" {
			code, _ := strconv.Atoi(status)
			w.WriteHeader(code)
		}
		_, _ = fmt.Fprintf(w, "%s %s %s", r.Method, r.RequestURI, body)
	}))
	t.Cleanup(u.Close)
	return u
}

func doRequest(t *testing.T, client *http.Client, method, url string, body string, header http.Header) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer res.Body.Close()
	resBody, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(resBody)
}

func TestMainSingleArgument(t *testing.T) {
	tests := []struct {
		arg        string
		wantOutput string
		wantCode   int
	}{
		{"version", versionInfo(), CodeSuccess},
		{"--version", versionInfo(), CodeSuccess},
		{"-v", versionInfo(), CodeSuccess},
		{"help", helpMessageStyled(), CodeSuccess},
		{"--help", helpMessageStyled(), CodeSuccess},
		{"-h", helpMessageStyled(), CodeSuccess},
		{"-hr", helpMessageUnstyled(), CodeSuccess},
		{"-x", helpPrompt, CodeInputErr},
		{"--raw", helpPrompt, CodeInputErr},
		{"", helpPrompt, CodeInputErr},
	}

	for _, tt := range tests {
		t.Run(strconv.Quote(tt.arg), func(t *testing.T) {
			output, code := NewProgram().Main([]string{tt.arg})
			if code != tt.wantCode {
				t.Errorf("code = %d, want %d", code, tt.wantCode)
			}
			if output != tt.wantOutput {
				t.Errorf("output = %q, want %q", output, tt.wantOutput)
			}
		})
	}
}

func TestMainRejectsMultipleArguments(t *testing.T) {
	for _, args := range [][]string{{"-v", "-h"}, {"--raw", "-v"}, {"a", "b", "c"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			output, code := NewProgram().Main(args)
			if code != CodeInputErr || output != helpPrompt {
				t.Errorf("got (%q, %d), want (%q, %d)", output, code, helpPrompt, CodeInputErr)
			}
		})
	}
}

func TestHelpMessage(t *testing.T) {
	msg := helpMessageUnstyled()
	for _, tag := range []string{"<b>", "</b>", "<u>", "</u>", "<yellow>", "</yellow>"} {
		if strings.Contains(msg, tag) {
			t.Errorf("unstyled help contains %q", tag)
		}
	}
	for _, name := range envVars {
		if !strings.Contains(msg, name) {
			t.Errorf("help does not describe %s", name)
		}
	}
	for _, s := range []string{msg, helpPrompt} {
		if strings.Contains(s, "middleman") {
			t.Errorf("help mentions another program: %q", s)
		}
	}
}

func TestParseRouteBaseAddr(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"https://example.com", "https://example.com", false},
		{"https://example.com/", "https://example.com", false},
		{"http://example.com:8080/api//", "http://example.com:8080/api", false},
		{"  https://example.com  ", "https://example.com", false},
		{"", "", true},
		{"example.com", "", true},
		{"ftp://example.com", "", true},
		{"https://", "", true},
		{"https://example.com/?a=1", "", true},
		{"https://exa mple.com", "", true},
	}

	for _, tt := range tests {
		t.Run(strconv.Quote(tt.in), func(t *testing.T) {
			got, err := parseRouteBaseAddr(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseHttpVerbs(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"GET;POST;PUT;DELETE", []string{"GET", "POST", "PUT", "DELETE"}},
		{"GET;POST;", []string{"GET", "POST"}},
		{" get ; Post ;;", []string{"GET", "POST"}},
		{"GET;get;GET", []string{"GET"}},
		{"", []string{}},
		{" ; ;", []string{}},
	}

	for _, tt := range tests {
		t.Run(strconv.Quote(tt.in), func(t *testing.T) {
			if got := parseHttpVerbs(tt.in); !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func loadTestConfig(env map[string]string) (*config, error) {
	contextManager := pkgContext.NewContextManager()
	return newTestProgram(env).loadConfig(context.Background(), cert.NewCertificateCollector(contextManager))
}

func TestLoadConfigValid(t *testing.T) {
	f := newFixture(t, "https://backend.internal/")
	f.env[EnvGatewayTimeoutSecs] = " 30 "
	f.env[EnvAllowedHttpVerbs] = "get;POST;"
	f.env[EnvVerboseLogging] = "1"

	cfg, err := loadTestConfig(f.env)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.serveAddr != "127.0.0.1:0" {
		t.Errorf("serveAddr = %q", cfg.serveAddr)
	}
	if cfg.routeBaseAddr != "https://backend.internal" {
		t.Errorf("routeBaseAddr = %q, want the trailing slash removed", cfg.routeBaseAddr)
	}
	if cfg.gatewayTimeout != 30*time.Second {
		t.Errorf("gatewayTimeout = %s, want 30s", cfg.gatewayTimeout)
	}
	if !slices.Equal(cfg.allowedHttpVerbs, []string{"GET", "POST"}) {
		t.Errorf("allowedHttpVerbs = %q", cfg.allowedHttpVerbs)
	}
	if !cfg.verboseLogging {
		t.Error("verboseLogging = false, want true")
	}
	if len(cfg.serverCert.Certificate) == 0 {
		t.Error("server certificate is not loaded")
	}
	// Both CAs, including the one two directories down, are trusted.
	for _, c := range []tls.Certificate{f.trustedClient, f.nestedClient} {
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		opts := x509.VerifyOptions{Roots: cfg.clientCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if _, err := leaf.Verify(opts); err != nil {
			t.Errorf("%s is not trusted: %v", leaf.Subject.CommonName, err)
		}
	}
}

func TestLoadConfigGatewayTimeoutZeroMeansNoTimeout(t *testing.T) {
	f := newFixture(t, "https://backend.internal")
	f.env[EnvGatewayTimeoutSecs] = "0"
	cfg, err := loadTestConfig(f.env)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.gatewayTimeout != 0 {
		t.Errorf("gatewayTimeout = %s, want 0", cfg.gatewayTimeout)
	}
}

func TestLoadConfigInvalid(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(t *testing.T, f *fixture)
		wantErr string
	}{
		{"missing server certificate", func(t *testing.T, f *fixture) {
			f.env[EnvPathServerCertFile] = filepath.Join(t.TempDir(), "missing.crt")
		}, "unable to load server certificate"},
		{"server key does not match certificate", func(t *testing.T, f *fixture) {
			other := f.serverCA.issueServer(t)
			f.env[EnvPathServerKeyFile] = writeFile(t, filepath.Join(t.TempDir(), "other.key"), other.keyPEM)
		}, "unable to load server certificate"},
		{"missing client CA directory", func(t *testing.T, f *fixture) {
			f.env[EnvDirClientCaFiles] = filepath.Join(t.TempDir(), "missing")
		}, "unable to load client CA certificates: failed reading directory"},
		{"unset client CA directory", func(t *testing.T, f *fixture) {
			f.env[EnvDirClientCaFiles] = ""
		}, "unable to load client CA certificates"},
		{"empty client CA directory", func(t *testing.T, f *fixture) {
			f.env[EnvDirClientCaFiles] = t.TempDir()
		}, "no client CA certificates found"},
		{"client CA directory with a non certificate file", func(t *testing.T, f *fixture) {
			writeFile(t, filepath.Join(f.env[EnvDirClientCaFiles], "notes.txt"), []byte("not a certificate"))
		}, "failed to parse client ca cert from file"},
		{"unset route address", func(t *testing.T, f *fixture) {
			f.env[EnvRouteBaseAddr] = ""
		}, "invalid ROUTE_BASE_ADDR"},
		{"relative route address", func(t *testing.T, f *fixture) {
			f.env[EnvRouteBaseAddr] = "backend.internal"
		}, "invalid ROUTE_BASE_ADDR"},
		{"non numeric timeout", func(t *testing.T, f *fixture) {
			f.env[EnvGatewayTimeoutSecs] = "abc"
		}, "invalid GATEWAY_TIMEOUT_SECS: 'abc'"},
		{"fractional timeout", func(t *testing.T, f *fixture) {
			f.env[EnvGatewayTimeoutSecs] = "1.5"
		}, "invalid GATEWAY_TIMEOUT_SECS: '1.5'"},
		{"unset timeout", func(t *testing.T, f *fixture) {
			f.env[EnvGatewayTimeoutSecs] = ""
		}, "invalid GATEWAY_TIMEOUT_SECS"},
		{"negative timeout", func(t *testing.T, f *fixture) {
			f.env[EnvGatewayTimeoutSecs] = "-1"
		}, "must not be negative"},
		{"no http verbs", func(t *testing.T, f *fixture) {
			f.env[EnvAllowedHttpVerbs] = " ; "
		}, "ALLOWED_HTTP_VERBS must list at least one http verb"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, "https://backend.internal")
			tt.modify(t, f)
			cfg, err := loadTestConfig(f.env)
			if err == nil {
				t.Fatalf("got config %+v, want an error containing %q", cfg, tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("err = %q, want it to contain %q", err.Error(), tt.wantErr)
			}
		})
	}
}

func TestMainStartupErrors(t *testing.T) {
	t.Run("invalid configuration is logged and returns an input error", func(t *testing.T) {
		f := newFixture(t, "https://backend.internal")
		f.env[EnvGatewayTimeoutSecs] = "not-a-number-startup-test"
		output, code := newTestProgram(f.env).Main(nil)
		if code != CodeInputErr || output != "" {
			t.Errorf("got (%q, %d), want (\"\", %d)", output, code, CodeInputErr)
		}
		if want := "invalid GATEWAY_TIMEOUT_SECS: 'not-a-number-startup-test'"; !strings.Contains(readLogs(t), want) {
			t.Errorf("logs are missing %q", want)
		}
	})

	t.Run("listen failure returns an internal error", func(t *testing.T) {
		f := newFixture(t, "https://backend.internal")
		p := newTestProgram(f.env)
		p.listen = func(string, string) (net.Listener, error) { return nil, errors.New("listen-failure-startup-test") }
		output, code := p.Main(nil)
		if code != CodeInternalErr || output != "" {
			t.Errorf("got (%q, %d), want (\"\", %d)", output, code, CodeInternalErr)
		}
		if want := "unable to listen on '127.0.0.1:0': listen-failure-startup-test"; !strings.Contains(readLogs(t), want) {
			t.Errorf("logs are missing %q", want)
		}
	})

	t.Run("address in use returns an internal error", func(t *testing.T) {
		taken, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer taken.Close()
		f := newFixture(t, "https://backend.internal")
		f.env[EnvServeAddr] = taken.Addr().String()
		p := newTestProgram(f.env)
		if _, code := p.Main(nil); code != CodeInternalErr {
			t.Errorf("code = %d, want %d", code, CodeInternalErr)
		}
	})

	t.Run("empty serve address listens on the https port", func(t *testing.T) {
		f := newFixture(t, "https://backend.internal")
		f.env[EnvServeAddr] = ""
		var gotAddr string
		p := newTestProgram(f.env)
		p.listen = func(_, address string) (net.Listener, error) {
			gotAddr = address
			return nil, errors.New("not listening in tests")
		}
		p.Main(nil)
		if gotAddr != ":https" {
			t.Errorf("listened on %q, want %q", gotAddr, ":https")
		}
	})

	t.Run("logger that can not be initialized", func(t *testing.T) {
		file := writeFile(t, filepath.Join(t.TempDir(), "file"), nil)
		p := newTestProgram(map[string]string{})
		p.logDir = filepath.Join(file, "logs")
		output, code := p.Main(nil)
		if code != CodeInternalErr || !strings.HasPrefix(output, "Unable to initialize logger: ") {
			t.Errorf("got (%q, %d), want a logger error and %d", output, code, CodeInternalErr)
		}
	})
}

func TestProxyEndToEnd(t *testing.T) {
	upstream := newEchoUpstream(t)
	// A base address with a path and a trailing slash checks that the request URI is joined without a double slash.
	f := newFixture(t, upstream.URL+"/api/")
	f.env[EnvVerboseLogging] = "1"
	proxy := startProxy(t, f.env)
	trusted := f.client(t, f.trustedClient)

	t.Run("forwards GET with path, query and headers", func(t *testing.T) {
		res, body := doRequest(t, trusted, http.MethodGet, proxy.url+"/items/7?q=a%20b&r=2", "", http.Header{"X-Client": {"abc"}})
		if res.StatusCode != http.StatusOK {
			t.Errorf("status = %d, want %d", res.StatusCode, http.StatusOK)
		}
		if want := "GET /api/items/7?q=a%20b&r=2 "; body != want {
			t.Errorf("body = %q, want %q", body, want)
		}
		if got := res.Header.Get("X-Upstream"); got != "yes" {
			t.Errorf("X-Upstream = %q, want the upstream's response headers", got)
		}
		if got := res.Header.Get("X-Seen-Client-Header"); got != "abc" {
			t.Errorf("upstream saw X-Client = %q, want %q", got, "abc")
		}
	})

	t.Run("forwards request bodies", func(t *testing.T) {
		for _, method := range []string{http.MethodPost, http.MethodPut} {
			_, body := doRequest(t, trusted, method, proxy.url+"/items", `{"name":"x"}`, nil)
			if want := method + ` /api/items {"name":"x"}`; body != want {
				t.Errorf("body = %q, want %q", body, want)
			}
		}
	})

	t.Run("forwards upstream error statuses", func(t *testing.T) {
		for _, status := range []int{http.StatusCreated, http.StatusNotFound, http.StatusInternalServerError} {
			res, _ := doRequest(t, trusted, http.MethodGet, proxy.url+"/x", "", http.Header{"X-Want-Status": {strconv.Itoa(status)}})
			if res.StatusCode != status {
				t.Errorf("status = %d, want %d", res.StatusCode, status)
			}
		}
	})

	t.Run("rejects verbs that are not allowed without contacting upstream", func(t *testing.T) {
		before := upstream.hits.Load()
		res, body := doRequest(t, trusted, http.MethodDelete, proxy.url+"/items/7", "", nil)
		if res.StatusCode != http.StatusUnauthorized {
			t.Errorf("status = %d, want %d", res.StatusCode, http.StatusUnauthorized)
		}
		if !strings.Contains(body, "unauthorized call") {
			t.Errorf("body = %q", body)
		}
		if hits := upstream.hits.Load() - before; hits != 0 {
			t.Errorf("upstream was called %d times", hits)
		}
	})

	t.Run("trusts clients of CAs in nested directories", func(t *testing.T) {
		res, _ := doRequest(t, f.client(t, f.nestedClient), http.MethodGet, proxy.url+"/nested", "", nil)
		if res.StatusCode != http.StatusOK {
			t.Errorf("status = %d, want %d", res.StatusCode, http.StatusOK)
		}
	})

	rejected := []struct {
		name  string
		certs []tls.Certificate
	}{
		{"rejects clients without a certificate", nil},
		{"rejects clients with an untrusted certificate", []tls.Certificate{f.strangerCert}},
	}
	for _, tt := range rejected {
		t.Run(tt.name, func(t *testing.T) {
			before := upstream.hits.Load()
			res, err := f.client(t, tt.certs...).Get(proxy.url + "/secret")
			if err == nil {
				res.Body.Close()
				t.Fatalf("request succeeded with status %d, want a TLS error", res.StatusCode)
			}
			if hits := upstream.hits.Load() - before; hits != 0 {
				t.Errorf("upstream was called %d times", hits)
			}
		})
	}

	t.Run("verbose logging records the client certificate", func(t *testing.T) {
		if want := "Subject: CN=trusted-client, Issuer: CN=Test Client CA"; !strings.Contains(readLogs(t), want) {
			t.Errorf("logs are missing %q", want)
		}
	})
}

func TestProxyUpstreamUnreachable(t *testing.T) {
	upstream := httptest.NewServer(http.NotFoundHandler())
	upstreamURL := upstream.URL
	upstream.Close()

	f := newFixture(t, upstreamURL)
	proxy := startProxy(t, f.env)

	res, body := doRequest(t, f.client(t, f.trustedClient), http.MethodGet, proxy.url+"/x", "", nil)
	if res.StatusCode != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", res.StatusCode, http.StatusInternalServerError)
	}
	if !strings.Contains(body, "internal error") {
		t.Errorf("body = %q", body)
	}
}

func TestProxyGatewayTimeout(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()
	defer close(release)

	f := newFixture(t, upstream.URL)
	f.env[EnvGatewayTimeoutSecs] = "1"
	proxy := startProxy(t, f.env)

	started := time.Now()
	res, _ := doRequest(t, f.client(t, f.trustedClient), http.MethodGet, proxy.url+"/slow", "", nil)
	if res.StatusCode != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", res.StatusCode, http.StatusInternalServerError)
	}
	if elapsed := time.Since(started); elapsed < time.Second {
		t.Errorf("answered after %s, before the 1s gateway timeout", elapsed)
	}
}

func TestProxyStopsGracefully(t *testing.T) {
	arrived := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseUpstream := func() { releaseOnce.Do(func() { close(release) }) }

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		select {
		case <-release:
			_, _ = w.Write([]byte("finished"))
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()
	defer releaseUpstream() // Runs first, so a failed test does not leave upstream.Close waiting on the handler.

	f := newFixture(t, upstream.URL)
	proxy := startProxy(t, f.env)

	type response struct {
		status int
		body   string
		err    error
	}
	responses := make(chan response, 1)
	client := f.client(t, f.trustedClient)
	go func() {
		res, err := client.Get(proxy.url + "/long")
		if err != nil {
			responses <- response{err: err}
			return
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		responses <- response{res.StatusCode, string(body), err}
	}()

	select {
	case <-arrived:
	case <-time.After(waitTimeout):
		t.Fatal("request did not reach upstream")
	}

	proxy.signal(syscall.SIGTERM)

	// New connections are refused once shutdown starts.
	deadline := time.Now().Add(waitTimeout)
	for {
		conn, err := net.DialTimeout("tcp", proxy.addr, time.Second)
		if err != nil {
			break
		}
		conn.Close()
		if time.Now().After(deadline) {
			t.Fatal("proxy still accepts connections after the stop signal")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Main waits for the request in flight. It can not return before release is closed, so this window
	// never fails a correct build; it only gives a broken one, which returns at once, time to show it.
	select {
	case <-proxy.done:
		t.Fatalf("proxy stopped with %+v while a request was in flight", proxy.result)
	case <-time.After(300 * time.Millisecond):
	}

	releaseUpstream()

	select {
	case r := <-responses:
		if r.err != nil || r.status != http.StatusOK || r.body != "finished" {
			t.Errorf("in-flight request got %+v, want 200 \"finished\"", r)
		}
	case <-time.After(waitTimeout):
		t.Fatal("in-flight request did not finish")
	}

	if r := proxy.wait(t); r.code != CodeSuccess || r.output != "" {
		t.Errorf("proxy stopped with %+v, want code %d", r, CodeSuccess)
	}
}
