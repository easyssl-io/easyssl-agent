package service

import (
	"os"
	"path/filepath"
	"testing"
)

// The installer stops at a name something else on the host has, and takes one
// only an earlier Agent used.
func TestTaken(t *testing.T) {
	was := isAgent
	t.Cleanup(func() { isAgent = was })
	isAgent = func(file string) bool {
		body, _ := os.ReadFile(file)
		return string(body) == "an Agent"
	}
	for _, c := range []struct{ name, file, content, want string }{
		{"nothing there", "", "", ""},
		{"another program", "/usr/bin/gossl-agent", "ssh", "/usr/bin/gossl-agent"},
		{"another program where the Agent goes", "/usr/local/bin/gossl-agent", "ssh", "/usr/local/bin/gossl-agent"},
		{"an Agent left there", "/usr/local/bin/gossl-agent", "an Agent", ""},
		{"another service", "/usr/lib/systemd/system/gossl-agent.service", "ExecStart=/opt/gossl/run", "/usr/lib/systemd/system/gossl-agent.service"},
		{"an Agent's service", "/etc/systemd/system/gossl-agent.service", "ExecStart=/usr/local/bin/gossl-agent run", ""},
		{"another init script", "/etc/init.d/gossl-agent", "#!/bin/sh", "/etc/init.d/gossl-agent"},
	} {
		t.Run(c.name, func(t *testing.T) {
			host(t, "/sbin/init", "")
			if c.file != "" {
				if err := os.MkdirAll(filepath.Dir(path(c.file)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path(c.file), []byte(c.content), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if got := Taken("gossl-agent"); got != c.want {
				t.Fatalf("Taken = %q, want %q", got, c.want)
			}
		})
	}
}

// Read from the file, never by running it.
func TestIsAgent(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !isAgent(self) {
		t.Error("a program of this module does not read as the Agent")
	}
	script := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch "+script+".ran\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if isAgent(script) {
		t.Error("a script reads as the Agent")
	}
	if _, err := os.Stat(script + ".ran"); !os.IsNotExist(err) {
		t.Error("the file was run")
	}
}
