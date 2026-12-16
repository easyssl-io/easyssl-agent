package acmeclients

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// returnsSoon fails the test when fn has not returned after a few seconds, which is
// how a read blocked on a FIFO shows.
func returnsSoon(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { fn(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still reading after 5s")
	}
}

// Only a regular file of at most maxHostFile bytes is fingerprinted: a FIFO
// with no writer neither blocks nor yields one, and neither does an endless
// device or an oversized file.
func TestOnlyABoundedRegularFileIsFingerprinted(t *testing.T) {
	dir := t.TempDir()
	cert, sum := certPEM(t, "example.com")

	pemFile := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(pemFile, []byte(cert), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := LeafSHA256(pemFile); got != sum {
		t.Fatalf("regular PEM: LeafSHA256 = %q, want %q", got, sum)
	}

	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	returnsSoon(t, func() {
		if got := LeafSHA256(fifo); got != "" {
			t.Errorf("FIFO: LeafSHA256 = %q, want none", got)
		}
	})
	returnsSoon(t, func() {
		if got := LeafSHA256("/dev/zero"); got != "" {
			t.Errorf("/dev/zero: LeafSHA256 = %q, want none", got)
		}
	})

	big := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(big, []byte(cert+strings.Repeat("#", maxHostFile)), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := LeafSHA256(big); got != "" {
		t.Fatalf("oversized file: LeafSHA256 = %q, want none", got)
	}
}

// A FIFO among certbot's renewal configurations does not hang a scan.
func TestAFIFOInCertbotsDirectoryDoesNotBlockAScan(t *testing.T) {
	f := newFixture(t)
	f.lineage(DefaultCertbotDir, "example.com")
	if err := syscall.Mkfifo(filepath.Join(f.root, DefaultCertbotDir, "renewal", "stuck.conf"), 0o600); err != nil {
		t.Fatal(err)
	}
	returnsSoon(t, func() {
		dirs := f.host().Scan(nil).CertbotDirs()
		if len(dirs) != 1 || len(dirs[0].Lineages) != 1 || dirs[0].Lineages[0].Name != "example.com" {
			t.Errorf("certbot dirs = %+v", dirs)
		}
	})
}
