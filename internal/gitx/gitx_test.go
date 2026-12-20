package gitx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func commitFiles(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Git(dir, "add", "-A"); err != nil {
		t.Fatal(err)
	}
	if _, err := Git(dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "c"); err != nil {
		t.Fatal(err)
	}
	head, err := Git(dir, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(head)
}

// The scans read DiffText. A textconv driver must not replace the content
// they see, and content git calls binary must be reported as unscannable,
// while text git only treats as binary because of an attribute is not.
func TestDiffTextAndBinaryPaths(t *testing.T) {
	dir := t.TempDir()
	if _, err := Git(dir, "init", "-q"); err != nil {
		t.Fatal(err)
	}
	if _, err := Git(dir, "config", "diff.hide.textconv", "echo hidden"); err != nil {
		t.Fatal(err)
	}
	base := commitFiles(t, dir, map[string]string{".gitattributes": "conv.c diff=hide\nattr.c -diff\n", "conv.c": "a\n", "attr.c": "a\n"})
	var u16 []byte
	for _, c := range utf16.Encode([]rune("TOP SECRET//SI\n")) {
		u16 = append(u16, byte(c), byte(c>>8))
	}
	late := strings.Repeat("int x;\n", 1200) + string(u16) // NUL only past git's 8000-byte window
	head := commitFiles(t, dir, map[string]string{"conv.c": "TOP SECRET//SI\n", "attr.c": "SECRET//NOFORN\n", "wide.c": string(u16), "late.c": late})
	r := &Repo{Root: dir}
	text, err := r.DiffText(base, head)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "+TOP SECRET//SI") || !strings.Contains(text, "+SECRET//NOFORN") || strings.Contains(text, "hidden") {
		t.Fatalf("DiffText:\n%s", text)
	}
	bins, err := r.BinaryPaths(base, head)
	if err != nil {
		t.Fatal(err)
	}
	if len(bins) != 2 || bins[0] != "late.c" || bins[1] != "wide.c" {
		t.Fatalf("BinaryPaths = %q, want [late.c wide.c]", bins)
	}
}
