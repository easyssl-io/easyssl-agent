package termio

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every prompt reads through ReadLine, the only read Ctrl+C ends: the Agent
// catches SIGINT to cancel its work, so a line read any other way swallows
// Ctrl+C, as the [y/N] of `update`, `plugins install` and `encryption-passwords`
// did until each prompt was routed here.
func TestEveryPromptReadsThroughReadLine(t *testing.T) {
	direct := regexp.MustCompile(`\.ReadString\(|\.ReadLine\(\)|bufio\.NewScanner\(os\.Stdin\)|fmt\.Scan`)
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != root && (d.Name() == "termio" || strings.HasPrefix(d.Name(), ".")) {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(body), "\n") {
			if direct.MatchString(line) {
				t.Errorf("%s:%d reads a line without termio.ReadLine, so Ctrl+C is swallowed there: %s", path, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
