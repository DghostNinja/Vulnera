package apisec

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vulnera/internal/model"
)

func TestParseOpenAPIJSONAndYAML(t *testing.T) {
	yamlSpec := `
openapi: 3.0.0
info:
  title: Test API
  version: 1.0.0
servers:
  - url: http://127.0.0.1:18080
paths:
  /users/{id}:
    get:
      operationId: getUser
      security:
        - bearerAuth: []
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: integer
            example: 42
      responses:
        '200':
          description: ok
  /items:
    post:
      security: []
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                name:
                  type: string
      responses:
        '201':
          description: created
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
`
	spec, err := ParseSpec([]byte(yamlSpec))
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Endpoints) != 2 {
		t.Fatalf("endpoints = %d, want 2", len(spec.Endpoints))
	}
	if spec.BaseURL != "http://127.0.0.1:18080" {
		t.Fatalf("base url = %s", spec.BaseURL)
	}
	var getUser *Endpoint
	for i := range spec.Endpoints {
		if spec.Endpoints[i].OperationID == "getUser" {
			getUser = &spec.Endpoints[i]
		}
	}
	if getUser == nil || !getUser.HasSecurity || len(getUser.Parameters) != 1 || getUser.Parameters[0].Example != "42" {
		t.Fatalf("getUser endpoint = %+v", getUser)
	}
	jsonSpec := `{"swagger":"2.0","info":{"title":"Legacy","version":"1"},"host":"api.example.test","basePath":"/v1","schemes":["https"],"security":[{"apiKey":[]}],"paths":{"/orders/{orderId}":{"get":{"operationId":"order","parameters":[{"name":"orderId","in":"path","required":true,"type":"integer"}],"responses":{"200":{"description":"ok"}}}}}}`
	legacy, err := ParseSpec([]byte(jsonSpec))
	if err != nil {
		t.Fatal(err)
	}
	if legacy.BaseURL != "https://api.example.test/v1" || len(legacy.Endpoints) != 1 {
		t.Fatalf("legacy spec = %+v", legacy)
	}
	if !legacy.Endpoints[0].HasSecurity || legacy.Endpoints[0].Method != "GET" {
		t.Fatalf("legacy endpoint = %+v", legacy.Endpoints[0])
	}
}

func TestAPISecurityAuthDifferentialBOLAAndFuzz(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/public", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"message":"public data","items":[1,2,3]}`)
	})
	mux.HandleFunc("/users/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/users/")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":"%s","name":"record-%s","email":"user@example.test"}`, id, id)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "'") {
			http.Error(w, "postgresql syntax error at or near \""+q+"\"", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<div>result: %s</div>", q)
	})
	target := httptest.NewServer(mux)
	defer target.Close()

	specYAML := `
openapi: 3.0.0
info: {title: API, version: "1.0"}
paths:
  /public:
    get:
      responses: {"200": {description: ok}}
  /users/{id}:
    get:
      operationId: getUser
      security:
        - bearerAuth: []
      parameters:
        - name: id
          in: path
          required: true
          schema: {type: string, example: "1"}
      responses: {"200": {description: ok}}
  /search:
    get:
      security: []
      parameters:
        - name: q
          in: query
          schema: {type: string}
      responses: {"200": {description: ok}}
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
`
	spec, err := ParseSpec([]byte(specYAML))
	if err != nil {
		t.Fatal(err)
	}
	tokenA := "identity-a-secret-token-0001"
	tokenB := "identity-b-secret-token-0002"
	findings, warnings := Scan(context.Background(), Options{
		Target: target.URL,
		Spec:   spec,
		Config: model.ScanConfig{
			MaxRequests: 300, RatePerSec: 500, TimeoutSec: 5,
			Auth:  &model.DASTAuth{Type: "bearer", Token: tokenA},
			Auth2: &model.DASTAuth{Type: "bearer", Token: tokenB},
		},
	})
	_ = warnings
	byRule := map[string]model.Finding{}
	allByRule := map[string][]model.Finding{}
	for _, f := range findings {
		byRule[f.RuleID] = f
		allByRule[f.RuleID] = append(allByRule[f.RuleID], f)
		for _, ev := range f.Evidence {
			if strings.Contains(ev.Content, tokenA) || strings.Contains(ev.Content, tokenB) {
				t.Fatalf("evidence leaked auth token for %s: %s", f.RuleID, ev.Content)
			}
		}
	}
	for _, rule := range []string{"API-MISSING-AUTH", "API-AUTH-DIFF", "API-BOLA", "API-XSS-REFLECTED", "API-SQLI-ERROR"} {
		if _, ok := byRule[rule]; !ok {
			t.Errorf("missing expected finding %s; got %v", rule, ruleKeys(allByRule))
		}
	}
	foundPublic := false
	for _, f := range allByRule["API-MISSING-AUTH"] {
		if f.Location.File == "/public" {
			foundPublic = true
			if f.Engine != model.EngineAPI || f.Status != model.StatusConfirmed {
				t.Errorf("missing auth finding = %+v", f)
			}
		}
	}
	if !foundPublic {
		t.Errorf("missing API-MISSING-AUTH for /public; got %+v", allByRule["API-MISSING-AUTH"])
	}
	if f, ok := byRule["API-AUTH-DIFF"]; ok {
		if f.Status != model.StatusConfirmed || f.Location.File != "/users/{id}" {
			t.Errorf("auth diff finding = %+v", f)
		}
	}
	if f, ok := byRule["API-BOLA"]; ok {
		if f.Status != model.StatusHighConfidence || f.Category != "bola" {
			t.Errorf("bola finding = %+v", f)
		}
	}
	if f, ok := byRule["API-XSS-REFLECTED"]; ok {
		if f.Status != model.StatusConfirmed || f.Engine != model.EngineAPI {
			t.Errorf("api xss finding = %+v", f)
		}
	}
	// Ensure findings are serializable and contain no raw secret values.
	raw, _ := json.Marshal(findings)
	if strings.Contains(string(raw), tokenA) || strings.Contains(string(raw), tokenB) {
		t.Fatalf("findings JSON leaked auth token")
	}
}

func ruleKeys(m map[string][]model.Finding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
