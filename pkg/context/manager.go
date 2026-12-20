package context

import (
	"context"
)

type key string

const (
	keyNameSessionID key = "sessionID"
)

type manager struct{}

func NewContextManager() *manager {
	return &manager{}
}

func (w *manager) InjectSessionID(ctx context.Context, sessionID string) context.Context {
	return context.WithValue(ctx, keyNameSessionID, sessionID)
}

func (w *manager) ExtractSessionID(ctx context.Context) string {
	sessionID, _ := ctx.Value(keyNameSessionID).(string)
	return sessionID
}
