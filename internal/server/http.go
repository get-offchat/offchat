package server

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"

	"github.com/get-offchat/offchat/internal/httpapi"
	"github.com/get-offchat/offchat/internal/protocol"
)

// object is a request body: a JSON object whose fields are decoded on demand.
type object map[string]json.RawMessage

func readObject(w http.ResponseWriter, r *http.Request) (object, error) {
	raw, err := httpapi.ReadBody(w, r)
	if err != nil {
		return nil, err
	}
	var o object
	if err := json.Unmarshal(raw, &o); err != nil || o == nil {
		return nil, httpapi.Errorf(http.StatusBadRequest, "bad_request", "body must be a JSON object")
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
		return "", httpapi.Errorf(http.StatusBadRequest, "bad_request", "%s must be a string", field)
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
		return nil, httpapi.Errorf(http.StatusBadRequest, "bad_request", "%s must be base64url", field)
	}
	return b, nil
}

func (o object) obj(field string) (object, error) {
	var sub object
	if err := json.Unmarshal(o[field], &sub); err != nil || sub == nil {
		return nil, httpapi.Errorf(http.StatusBadRequest, "bad_request", "%s must be an object", field)
	}
	return sub, nil
}

func requireName(value, field string) (string, error) {
	if !protocol.NameRE.MatchString(value) {
		return "", httpapi.Errorf(http.StatusBadRequest, "invalid_secret_name", "%s must match %s", field, protocol.NameRE)
	}
	return value, nil
}

func requireChoice(value, field string, choices ...string) (string, error) {
	if slices.Contains(choices, value) {
		return value, nil
	}
	return "", httpapi.Errorf(http.StatusBadRequest, "bad_request", "%s must be one of: %v", field, choices)
}

func requireRequestID(id string) (string, error) {
	if !protocol.RequestIDRE.MatchString(id) {
		return "", httpapi.Errorf(http.StatusNotFound, "not_found", "no such request")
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
		return httpapi.Errorf(http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	}
	return httpapi.Errorf(http.StatusNotFound, "not_found", "not found")
}

func exact(pattern string) *regexp.Regexp { return regexp.MustCompile("^" + pattern + "$") }
