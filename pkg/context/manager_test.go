package context

import (
	"context"
	"testing"
)

func TestSessionIDRoundTrip(t *testing.T) {
	m := NewContextManager()
	ctx := m.InjectSessionID(context.Background(), "abc")
	if got := m.ExtractSessionID(ctx); got != "abc" {
		t.Errorf("got %q, want %q", got, "abc")
	}
}

func TestExtractSessionIDMissingOrWrongType(t *testing.T) {
	m := NewContextManager()
	tests := map[string]context.Context{
		"missing":    context.Background(),
		"wrong type": context.WithValue(context.Background(), keyNameSessionID, 42),
		"other key":  context.WithValue(context.Background(), key("other"), "abc"),
	}
	for name, ctx := range tests {
		t.Run(name, func(t *testing.T) {
			if got := m.ExtractSessionID(ctx); got != "" {
				t.Errorf("got %q, want empty", got)
			}
		})
	}
}
