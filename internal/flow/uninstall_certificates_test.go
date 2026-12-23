package flow

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/easyssl-io/easyssl-agent/internal/identity"
	"github.com/easyssl-io/easyssl-contract/wire"
)

// Uninstall says what it reaches before it asks, and says when it cannot know:
// a Server that is down, or older than the route, is never read as "none".
func TestUninstallWarnsAboutTheAgentsCertificates(t *testing.T) {
	names := func(ids ...string) []wire.CertificateName {
		out := []wire.CertificateName{}
		for _, id := range ids {
			out = append(out, wire.CertificateName{ID: "crt-" + id, PrimaryName: id + ".example.com"})
		}
		return out
	}
	for _, c := range []struct {
		name   string
		status int
		body   any
		want   []string
		never  string
	}{
		{"deployed and pausing", 200, wire.AgentCertificates{Deployed: names("a", "b"), Pausing: names("b")},
			[]string{"! 2 Certificates are deployed", "! 1 Certificate will stop renewing", "    b.example.com (crt-b)\n"}, "a.example.com"},
		{"deployed, and other Agents keep them renewing", 200, wire.AgentCertificates{Deployed: names("a"), Pausing: names()},
			[]string{"! 1 Certificate is deployed", "    a.example.com (crt-a)\n"}, "stop renewing"},
		{"more than it names", 200, wire.AgentCertificates{Deployed: names(), Pausing: names("a", "b", "c", "d", "e")},
			[]string{"! 5 Certificates will stop renewing", "c.example.com", "    and 2 more\n"}, "d.example.com"},
		{"nothing depends on it", 200, wire.AgentCertificates{Deployed: names(), Pausing: names()}, nil, "!"},
		{"a Server without the route", 404, wire.ErrorResponse{Code: "not_found"}, []string{"is unknown: "}, "deployed"},
		{"already deactivated", 401, wire.ErrorResponse{Code: wire.CodeUnknownToken}, nil, "!"},
		{"not authorized yet", 403, wire.ErrorResponse{Code: wire.CodeAgentNotActive}, nil, "!"},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != wire.APIPrefix+wire.RouteAgentMeCertificates || r.Header.Get("Authorization") != "Bearer esat_secret" {
					t.Errorf("asked %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(c.status)
				_ = json.NewEncoder(w).Encode(c.body)
			}))
			defer srv.Close()
			var out bytes.Buffer
			warnCertificates(t.Context(), &out, identity.Config{ServerURL: srv.URL}, "esat_secret")
			for _, want := range c.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("printed %q, want %q in it", out.String(), want)
				}
			}
			if strings.Contains(out.String(), c.never) {
				t.Errorf("printed %q, want no %q", out.String(), c.never)
			}
		})
	}

	t.Run("a Server that is down", func(t *testing.T) {
		srv := httptest.NewServer(nil)
		srv.Close()
		var out bytes.Buffer
		warnCertificates(t.Context(), &out, identity.Config{ServerURL: srv.URL}, "esat_secret")
		if !strings.Contains(out.String(), "is unknown: ") {
			t.Errorf("printed %q, want it to say it is unknown", out.String())
		}
	})
}
