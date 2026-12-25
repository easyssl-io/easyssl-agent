package service

import (
	"bytes"
	"debug/buildinfo"
	"os"
	"path/filepath"

	"github.com/easyssl-io/easyssl-agent/internal/brand"
)

// agentModule is the main package every build of the Agent records in itself.
const agentModule = "github.com/easyssl-io/easyssl-agent"

// programDirs are where a program an administrator can type is.
var programDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin"}

// isAgent reports whether the file is a build of the Agent, read from what the
// Go toolchain records in every binary: running an unknown program as root to
// ask it would be the wrong way to find out.
var isAgent = func(file string) bool {
	info, err := buildinfo.ReadFile(file)
	return err == nil && info.Main.Path == agentModule
}

// Taken is the file that keeps an Agent from being installed under command:
// another program or another service of that name, such as `ssh-agent`. Empty
// when there is none. What an earlier Agent left is not another's.
func Taken(command string) string {
	for _, dir := range programDirs {
		file := filepath.Join(dir, command)
		if exists(file) && !isAgent(path(file)) {
			return file
		}
	}
	for _, file := range []string{
		"/etc/systemd/system/" + command + ".service",
		"/run/systemd/system/" + command + ".service",
		"/usr/local/lib/systemd/system/" + command + ".service",
		"/usr/lib/systemd/system/" + command + ".service",
		"/lib/systemd/system/" + command + ".service",
		"/etc/init.d/" + command,
		"/etc/sv/" + command + "/run",
	} {
		if !exists(file) {
			continue
		}
		// Every service the Agent writes runs it from its own path.
		if body, err := os.ReadFile(path(file)); err != nil || !bytes.Contains(body, []byte(brand.PathOf(command))) {
			return file
		}
	}
	return ""
}
