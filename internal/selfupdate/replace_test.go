package selfupdate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The Agent and its Plugins are replaced together or not at all: when the
// service does not start or stay up, or one build cannot be swapped in, every
// previous build is back.
func TestReplaceIsAllOrNothing(t *testing.T) {
	up := func() bool { return true }
	for _, c := range []struct {
		name       string
		start      error
		stays      bool
		unstaged   bool // the Agent's staged build is missing, so its swap fails
		want       string
		rolledBack bool
		starts     int
	}{
		{"stays up", nil, true, false, "new", false, 1},
		{"does not stay up", nil, false, false, "old", true, 2},
		{"does not start", errors.New("no"), true, false, "old", true, 2},
		{"the last swap fails", nil, true, true, "old", false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			var rs []Replacement
			for _, name := range []string{"nginx", "easyssl-agent"} {
				r := Replacement{Path: filepath.Join(dir, name), Staged: filepath.Join(dir, "."+name)}
				if err := os.WriteFile(r.Path, []byte("old"), 0o755); err != nil {
					t.Fatal(err)
				}
				if !c.unstaged || name != "easyssl-agent" {
					if err := os.WriteFile(r.Staged, []byte("new"), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				rs = append(rs, r)
			}
			starts := 0
			stays := up
			if !c.stays {
				stays = func() bool { return false }
			}
			err := Replace(rs, func() error { starts++; return c.start }, stays)
			if (err == nil) != (c.want == "new") || errors.Is(err, ErrRolledBack) != c.rolledBack {
				t.Fatalf("Replace = %v", err)
			}
			if starts != c.starts {
				t.Errorf("the service was started %d times, want %d", starts, c.starts)
			}
			for _, r := range rs {
				if b, _ := os.ReadFile(r.Path); string(b) != c.want {
					t.Errorf("%s = %q, want %q", filepath.Base(r.Path), b, c.want)
				}
			}
		})
	}
}

// A previous build that cannot be put back is reported as such, and the
// others still are.
func TestReplaceReportsAFailedRestore(t *testing.T) {
	dir := t.TempDir()
	var rs []Replacement
	for _, name := range []string{"nginx", "easyssl-agent"} {
		r := Replacement{Path: filepath.Join(dir, name), Staged: filepath.Join(dir, "."+name)}
		for path, body := range map[string]string{r.Path: "old", r.Staged: "new"} {
			if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		rs = append(rs, r)
	}
	err := Replace(rs, func() error { return nil }, func() bool {
		_ = os.Remove(Previous(rs[0].Path))
		return false
	})
	var restore RestoreError
	if !errors.As(err, &restore) {
		t.Fatalf("Replace = %v, want a RestoreError", err)
	}
	if b, _ := os.ReadFile(rs[1].Path); string(b) != "old" {
		t.Fatalf("the Agent = %q, want its previous build back", b)
	}
}
