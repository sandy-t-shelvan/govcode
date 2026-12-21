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

// A filter attribute makes git add run a clean filter, so the commit can
// hold content the proposal scans never see (GOV-67). git is asked, so
// macros, tabs, CRLF and attribute files in subdirectories all count.
func TestFilteredPaths(t *testing.T) {
	dir := t.TempDir()
	if _, err := Git(dir, "init", "-q"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	commitFiles(t, dir, map[string]string{
		".gitattributes":     "[attr]hidden filter=crypt\n*.key\tfilter=lfs\r\n*.sh text eol=lf\n# *.c filter=lfs\n*.bin -filter\nm.txt hidden\n",
		"sub/.gitattributes": "*.c filter\n",
	})
	got, err := FilteredPaths(dir, []string{"a.key", "b.sh", "c.c", "d.bin", "m.txt", "sub/e.c", "gone/never.c"})
	if err != nil {
		t.Fatal(err)
	}
	want := "a.key (filter lfs)|m.txt (filter crypt)|sub/e.c (filter set)"
	if strings.Join(got, "|") != want {
		t.Fatalf("FilteredPaths = %q, want %q", got, want)
	}
	if got, err := FilteredPaths(dir, nil); err != nil || got != nil {
		t.Fatalf("no paths: %q %v", got, err)
	}
}
