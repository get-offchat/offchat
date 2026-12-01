package server

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

// The OpenAPI documents are a public contract: they must be valid, and they must describe exactly the
// routes the server serves.

func loadSpec(t *testing.T, name string) *openapi3.T {
	t.Helper()
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile(filepath.Join("..", "..", "protocol", "openapi", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(loader.Context); err != nil {
		t.Fatalf("%s is not valid OpenAPI: %v", name, err)
	}
	return doc
}

var groupRE = regexp.MustCompile(`\(\[\^/\]\+\)`)

func routeKeys(routes []route) []string {
	var keys []string
	for _, r := range routes {
		p := strings.TrimSuffix(strings.TrimPrefix(r.pattern.String(), "^"), "$")
		if p == "/(.*)" {
			continue // static files
		}
		keys = append(keys, r.method+" "+groupRE.ReplaceAllString(p, "{}"))
	}
	slices.Sort(keys)
	return keys
}

var paramRE = regexp.MustCompile(`\{[^}]+\}`)

func specKeys(doc *openapi3.T) []string {
	var keys []string
	for path, item := range doc.Paths.Map() {
		for method := range item.Operations() {
			keys = append(keys, method+" "+paramRE.ReplaceAllString(path, "{}"))
		}
	}
	slices.Sort(keys)
	return keys
}

func TestOpenAPIDescribesEveryRoute(t *testing.T) {
	a := &App{}
	for name, routes := range map[string][]route{"requester.yaml": a.requesterRoutes(), "approver.yaml": a.approverRoutes()} {
		served, documented := routeKeys(routes), specKeys(loadSpec(t, name))
		if !slices.Equal(served, documented) {
			t.Errorf("%s\n served:     %v\n documented: %v", name, served, documented)
		}
	}
}
