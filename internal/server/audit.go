package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"time"

	"github.com/get-offchat/offchat/internal/httpapi"
	"github.com/get-offchat/offchat/internal/protocol"
	"github.com/get-offchat/offchat/internal/store"
)

// fields are an audit record's fields besides ts and event.
type fields map[string]any

// auditLog is append-only and never holds secrets, plaintext or RSA ciphertext. There are two ways to
// write, by when the event takes effect:
//
//   - write: before the state change. If it fails, the caller aborts and the event does not happen.
//   - record: after the state change. The event already happened, so a failure is logged and ignored.
type auditLog struct {
	sink store.Audit
	log  *slog.Logger
}

func (a *auditLog) write(ctx context.Context, event string, f fields) error {
	rec := fields{"ts": protocol.ISOTime(time.Now()), "event": event}
	maps.Copy(rec, f)
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := a.sink.Append(ctx, raw); err != nil {
		return httpapi.Errorf(http.StatusServiceUnavailable, "audit_unavailable", "the audit log cannot be written; nothing was changed")
	}
	return nil
}

func (a *auditLog) record(ctx context.Context, event string, f fields) {
	if err := a.write(context.WithoutCancel(ctx), event, f); err != nil {
		a.log.Error("audit write failed", "event", event, "error", err)
	}
}

func merge(a, b fields) fields {
	out := fields{}
	maps.Copy(out, a)
	maps.Copy(out, b)
	return out
}
