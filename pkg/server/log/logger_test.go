package log

import (
	"fmt"
	stdlog "log"
	"testing"
)

type recordingLogger struct {
	messages []string
}

func (r *recordingLogger) Errorf(format string, args ...any) {
	r.messages = append(r.messages, fmt.Sprintf(format, args...))
}

func TestWriteLogsMessagesLiterally(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"http: TLS handshake error from 1.2.3.4:5: EOF\n", "http: TLS handshake error from 1.2.3.4:5: EOF"},
		{"bad request %d %s %!\n", "bad request %d %s %!"},
		{"no newline", "no newline"},
		{"two lines\nsecond\n", "two lines\nsecond"},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			rec := &recordingLogger{}
			l := &logger{errorLogger: rec}
			n, err := l.Write([]byte(tt.in))
			if err != nil || n != len(tt.in) {
				t.Errorf("Write = (%d, %v), want (%d, nil)", n, err, len(tt.in))
			}
			if len(rec.messages) != 1 || rec.messages[0] != tt.want {
				t.Errorf("logged %q, want [%q]", rec.messages, tt.want)
			}
		})
	}
}

// http.Server writes through a *log.Logger, which adds the newline that Write trims.
func TestWriteThroughStandardLogger(t *testing.T) {
	rec := &recordingLogger{}
	stdlog.New(&logger{errorLogger: rec}, "", 0).Printf("handshake error: %s", "100% bad")
	if len(rec.messages) != 1 || rec.messages[0] != "handshake error: 100% bad" {
		t.Errorf("logged %q", rec.messages)
	}
}
