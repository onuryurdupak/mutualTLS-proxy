package program

import (
	"fmt"

	"github.com/onuryurdupak/gomod/v2/stdout"
)

const (
	stamp_build_date    = "${build_date}"
	stamp_build_version = "${build_version}"
	stamp_source        = "${source}"

	CodeSuccess     = 0
	CodeInputErr    = 1
	CodeInternalErr = 2
	CodeUnknownErr  = 3

	helpPrompt = `Run 'mutualTLS-proxy -h' for help.`

	helpMessage = `
If your terminal does not render styles properly, run 'mutualTLS-proxy -hr' to view help without styles.

Run without parameters to start the proxy. It is configured with environment variables.

<b><u><yellow>PARAMETERS:</yellow></u></b>
<b><yellow>-v</yellow></b>: Show version info.
<b><yellow>-h</yellow></b>: Show help.
<b><yellow>-hr</yellow></b>: Show help without styles.

<b><u><yellow>ENVIRONMENT VARIABLES:</yellow></u></b>
<b><yellow>SERVE_ADDR</yellow></b>: Address to listen on, such as ':443'.
<b><yellow>PATH_SERVER_KEY_FILE</yellow></b>: Path of the server's private key.
<b><yellow>PATH_SERVER_CERT_FILE</yellow></b>: Path of the server's certificate.
<b><yellow>DIR_CLIENT_CA_FILES</yellow></b>: Directory of trusted client CA certificates. Searched recursively.
<b><yellow>ROUTE_BASE_ADDR</yellow></b>: Base address to route traffic to, such as 'https://internal-host'.
<b><yellow>GATEWAY_TIMEOUT_SECS</yellow></b>: Timeout in seconds for requests to ROUTE_BASE_ADDR. 0 means no timeout.
<b><yellow>ALLOWED_HTTP_VERBS</yellow></b>: Semicolon separated list of allowed http verbs, such as 'GET;POST'.
<b><yellow>VERBOSE_LOGGING</yellow></b>: Set to 1 to log the client certificate chain of each request.

Readme is available at: https://github.com/onuryurdupak/mutualTLS-proxy#readme
`
)

func versionInfo() string {
	return fmt.Sprintf(`Build Date: %s | Version: %s
Source: %s`, stamp_build_date, stamp_build_version, stamp_source)
}

func helpMessageStyled() string {
	msg, _ := stdout.ProcessStyle(helpMessage)
	return msg
}

func helpMessageUnstyled() string {
	return stdout.RemoveStyle(helpMessage)
}
