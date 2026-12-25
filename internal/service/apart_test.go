package service

import (
	"slices"
	"strings"
	"testing"
)

// Only systemd ends everything a service started, so only there does the
// update need a scope of its own.
func TestApart(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "/run/systemd/notify")
	t.Setenv("EASYSSL_LANG", "es")
	t.Setenv("AGENT_LANG", "es")
	t.Setenv("HTTPS_PROXY", "http://proxy:3128")
	for _, c := range []struct{ name, pid1, marker, want string }{
		{"systemd", "/usr/lib/systemd/systemd", "run/systemd/system/", "systemd-run --scope --description=easySSL Agent update -- /usr/local/bin/easyssl-agent update --auto"},
		{"OpenRC", "/sbin/init", "run/openrc/", "/usr/local/bin/easyssl-agent update --auto"},
	} {
		t.Run(c.name, func(t *testing.T) {
			host(t, c.pid1, "", c.marker)
			cmd := Apart("update", "--auto")
			if got := strings.Join(cmd.Args, " "); got != c.want {
				t.Fatalf("Apart runs %q, want %q", got, c.want)
			}
			if !cmd.SysProcAttr.Setsid {
				t.Error("it shares the service's session")
			}
			env := strings.Join(cmd.Env, "\n")
			if strings.Contains(env, "NOTIFY_SOCKET") || strings.Contains(env, "_LANG=es") ||
				!slices.Contains(cmd.Env, "AGENT_LANG=en") || !slices.Contains(cmd.Env, "HTTPS_PROXY=http://proxy:3128") {
				t.Errorf("environment = %s", env)
			}
		})
	}
}
