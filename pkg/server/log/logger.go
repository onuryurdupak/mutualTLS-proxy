package log

import (
	"strings"

	gmlog "github.com/onuryurdupak/gomod/v2/log"
)

type errorLogger interface {
	Errorf(format string, args ...any)
}

// logger adapts http.Server's error log to gmlog.
type logger struct {
	errorLogger errorLogger
}

func NewServerLogger() *logger {
	return &logger{errorLogger: gmlog.NewLogger("Server/Logger", "N/A")}
}

func (l *logger) Write(p []byte) (n int, err error) {
	/* The message is an argument, not the format: messages from the server, such as ones quoting client input, may contain '%'. */
	l.errorLogger.Errorf("%s", strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}
