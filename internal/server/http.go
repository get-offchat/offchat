package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"

	"github.com/get-offchat/offchat/internal/protocol"
)

// maxBody bounds every request body.
const maxBody = 64 * 1024

// APIError is an error answer: {"error": code, "message": message}. Codes are stable (docs/openapi).
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message) }

func apiErr(status int, code, format string, args ...any) *APIError {
	return &APIError{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; " +
	"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func securityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	var e *APIError
	if !errors.As(err, &e) {
		e = apiErr(http.StatusInternalServerError, "internal_error", "internal error")
	}
	if e.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="offchat"`)
	}
	w.Header().Set("Connection", "close")
	writeJSON(w, e.Status, map[string]string{"error": e.Code, "message": e.Message})
}

// object is a request body: a JSON object whose fields are decoded on demand.
type object map[string]json.RawMessage

func readObject(w http.ResponseWriter, r *http.Request) (object, error) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
		return nil, apiErr(http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
	}
	if r.ContentLength < 0 {
		return nil, apiErr(http.StatusLengthRequired, "length_required", "Content-Length is required")
	}
	if r.ContentLength > maxBody {
		return nil, apiErr(http.StatusRequestEntityTooLarge, "payload_too_large", "body must be at most %d bytes", maxBody)
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		return nil, apiErr(http.StatusBadRequest, "bad_request", "cannot read the body")
	}
	var o object
	if err := json.Unmarshal(raw, &o); err != nil || o == nil {
		return nil, apiErr(http.StatusBadRequest, "bad_request", "body must be a JSON object")
	}
	return o, nil
}

// has reports whether the field is present and not null.
func (o object) has(field string) bool {
	v, ok := o[field]
	return ok && string(v) != "null"
}

func (o object) str(field string) (string, error) {
	var s string
	if err := json.Unmarshal(o[field], &s); err != nil {
		return "", apiErr(http.StatusBadRequest, "bad_request", "%s must be a string", field)
	}
	return s, nil
}

// strOr returns the field, or def when it is absent.
func (o object) strOr(field, def string) (string, error) {
	if !o.has(field) {
		return def, nil
	}
	return o.str(field)
}

func (o object) b64(field string) ([]byte, error) {
	s, err := o.str(field)
	if err != nil {
		return nil, err
	}
	b, err := protocol.UnB64(s)
	if err != nil {
		return nil, apiErr(http.StatusBadRequest, "bad_request", "%s must be base64url", field)
	}
	return b, nil
}

func (o object) obj(field string) (object, error) {
	var sub object
	if err := json.Unmarshal(o[field], &sub); err != nil || sub == nil {
		return nil, apiErr(http.StatusBadRequest, "bad_request", "%s must be an object", field)
	}
	return sub, nil
}

func requireName(value, field string) (string, error) {
	if !protocol.NameRE.MatchString(value) {
		return "", apiErr(http.StatusBadRequest, "invalid_secret_name", "%s must match %s", field, protocol.NameRE)
	}
	return value, nil
}

func requireChoice(value, field string, choices ...string) (string, error) {
	for _, c := range choices {
		if value == c {
			return value, nil
		}
	}
	return "", apiErr(http.StatusBadRequest, "bad_request", "%s must be one of: %v", field, choices)
}

func requireRequestID(id string) (string, error) {
	if !protocol.RequestIDRE.MatchString(id) {
		return "", apiErr(http.StatusNotFound, "not_found", "no such request")
	}
	return id, nil
}

// route is one entry of a door's routing table.
type route struct {
	method  string
	pattern *regexp.Regexp
	handle  func(w http.ResponseWriter, r *http.Request, params []string) error
}

// dispatch finds the route for r and runs it; params are the pattern's groups.
func dispatch(routes []route, w http.ResponseWriter, r *http.Request) error {
	method := r.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}
	pathMatched := false
	for _, rt := range routes {
		m := rt.pattern.FindStringSubmatch(r.URL.Path)
		if m == nil {
			continue
		}
		pathMatched = true
		if rt.method == method {
			return rt.handle(w, r, m[1:])
		}
	}
	if pathMatched {
		return apiErr(http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	}
	return apiErr(http.StatusNotFound, "not_found", "not found")
}

func exact(pattern string) *regexp.Regexp { return regexp.MustCompile("^" + pattern + "$") }
