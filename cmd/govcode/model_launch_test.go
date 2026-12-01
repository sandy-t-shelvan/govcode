package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestModelLaunchPathsCanonicalAbsolute(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	physical := filepath.Join(root, "physical")
	work := filepath.Join(physical, "work")
	bundle := filepath.Join(physical, "bundle")
	trust := filepath.Join(physical, "trust")
	for _, dir := range []string{work, bundle, trust} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(trust, "model.pub")
	if err := os.WriteFile(key, []byte("test public key path\n"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "work-alias")
	if err := os.Symlink(work, alias); err != nil {
		t.Fatal(err)
	}
	t.Chdir(alias)

	// Parent-relative paths refer to siblings of the physical working directory,
	// not siblings of the working directory's alias.
	gotBundle, gotKeys, err := modelLaunchPaths(filepath.Join("..", "bundle"), []string{filepath.Join("..", "trust", "model.pub")})
	if err != nil {
		t.Fatal(err)
	}
	if gotBundle != bundle || !slices.Equal(gotKeys, []string{key}) {
		t.Fatalf("modelLaunchPaths = (%q, %q), want (%q, [%q])", gotBundle, gotKeys, bundle, key)
	}
}

func TestModelLaunchUnreadableKey(t *testing.T) {
	root := t.TempDir()
	bundle := filepath.Join(root, "bundle")
	trust := filepath.Join(root, "trust")
	for _, dir := range []string{bundle, trust} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	// A directory resolves successfully as a path but cannot be read as a key.
	err := cmdModel(t.Context(), []string{"verify", "-dir", bundle, "-model", "fixture", "-key", trust, "-launch-json"})
	if err == nil || !strings.HasPrefix(err.Error(), "trusted model key: ") {
		t.Fatalf("cmdModel error = %v, want trusted model key error", err)
	}
}
