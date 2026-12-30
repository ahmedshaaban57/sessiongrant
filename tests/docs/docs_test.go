// Package docs keeps the code shown in the study book the same as the code in
// the project.
package docs

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const root = "../../"

var block = regexp.MustCompile("(?s)```(?:go|js|sql)\n(.*?)\n```")

func read(t *testing.T, name string) string {
	b, err := os.ReadFile(root + name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

func TestBookShowsTheRealCode(t *testing.T) {
	var all strings.Builder
	var files []string
	for _, dir := range []string{"internal", "cmd", "tests/lab"} {
		filepath.WalkDir(root+dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				t.Fatal(err)
			}
			name := strings.TrimPrefix(filepath.ToSlash(p), root)
			if !d.IsDir() && !strings.HasSuffix(name, "_test.go") && !strings.Contains(name, "/testdata/") {
				files = append(files, name)
				all.WriteString(read(t, name))
			}
			return nil
		})
	}
	for _, lang := range []string{"en", "ar"} {
		small := read(t, "docs/how-we-make/"+lang+"/14-build-a-small-one.md")
		for _, f := range []string{"grant.go", "server.go", "gateway.go", "main.go", "firewall.go"} {
			if !strings.Contains(small, "```go\n"+read(t, "examples/mini/"+f)+"```") {
				t.Errorf("%s: chapter 14 does not show examples/mini/%s as it is", lang, f)
			}
		}
		big := read(t, "docs/how-we-make/"+lang+"/15-build-the-real-one.md")
		found := block.FindAllStringSubmatch(big, -1)
		if len(found) < 10 {
			t.Fatalf("%s: chapter 15 has %d pieces of code", lang, len(found))
		}
		for _, m := range found {
			if !strings.Contains(all.String(), m[1]) {
				t.Errorf("%s: chapter 15 shows code that is not in the project:\n%s", lang, m[1])
			}
		}
		for _, f := range files {
			if !strings.Contains(big, "`"+f+"`") {
				t.Errorf("%s: chapter 15 does not explain %s", lang, f)
			}
		}
	}
}
