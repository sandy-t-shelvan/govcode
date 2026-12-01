package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sandy-t-shelvan/govcode/internal/modelpin"
)

func TestWriteModelLaunchSingleGGUF(t *testing.T) {
	root := t.TempDir()
	const pinned = "Devstral-Small-2507-Q4_K_M.gguf"
	const template = "tool template (français).jinja"
	if err := os.Mkdir(filepath.Join(root, "weights"), 0700); err != nil {
		t.Fatal(err)
	}
	// An ordinary empty v3 header is sufficient for testing the launch
	// classification; these tests do not load tensors or start a runtime.
	if err := os.WriteFile(filepath.Join(root, "weights", pinned), append([]byte("GGUF\x03"), make([]byte, 19)...), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		files    []modelpin.File
		dir      string
		template string
		wantErr  string
	}{
		{"pinned", []modelpin.File{{Path: pinned}}, root, template, ""},
		{"empty", nil, root, template, "exactly one pinned GGUF"},
		{"multiple files", []modelpin.File{{Path: pinned}, {Path: "other.safetensors"}}, root, template, "exactly one pinned GGUF"},
		{"safetensors", []modelpin.File{{Path: "model.safetensors"}}, root, template, "exactly one pinned GGUF"},
		{"split filename", []modelpin.File{{Path: "model-00001-of-00002.gguf"}}, root, template, "split GGUF"},
		{"bundle with a control character", []modelpin.File{{Path: pinned}}, root + "\n", template, "unsupported launch model path"},
		{"template with a control character", []modelpin.File{{Path: pinned}}, root, "tool template\t.jinja", "unsupported launch chat template path"},
		{"template with invalid UTF-8", []modelpin.File{{Path: pinned}}, root, "template-\xff.jinja", "unsupported launch chat template path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &modelpin.Model{ID: "fixture", Artifact: modelpin.Source{Files: tc.files}, Serve: modelpin.Serve{
				NumCtx: 1024, LlamaCppChatTemplate: &modelpin.ChatTemplate{File: modelpin.File{Path: tc.template}},
			}}
			var out bytes.Buffer
			err := writeModelLaunch(&out, tc.dir, m, false)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || out.Len() != 0 {
					t.Fatalf("writeModelLaunch: err = %v, output bytes = %d, want %q and no output", err, out.Len(), tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var launch struct {
				ModelPath    string `json:"model_path"`
				ChatTemplate string `json:"chat_template"`
			}
			if err := json.Unmarshal(out.Bytes(), &launch); err != nil {
				t.Fatal(err)
			}
			if launch.ModelPath != filepath.Join(root, "weights", pinned) || launch.ChatTemplate != filepath.Join(root, "weights", template) {
				t.Fatalf("launch paths changed: %+v", launch)
			}
		})
	}
}

func TestWriteModelLaunchUpstreamPath(t *testing.T) {
	m := &modelpin.Model{
		ID:       "fixture",
		Upstream: modelpin.Source{Files: []modelpin.File{{Path: "model.safetensors"}}},
		Serve:    modelpin.Serve{NumCtx: 1024, VLLMToolParser: "mistral"},
	}
	root := t.TempDir()
	for _, tc := range []struct {
		name, dir string
		wantErr   bool
	}{
		{"spaces and Unicode", filepath.Join(root, "modèles installés"), false},
		{"relative", "models", true},
		{"control character", filepath.Join(root, "models\tarchive"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := writeModelLaunch(&out, tc.dir, m, true)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "unsupported launch model path") || out.Len() != 0 {
					t.Fatalf("expected path rejection with no output, got err = %v, output bytes = %d", err, out.Len())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var launch struct {
				ModelPath string `json:"model_path"`
			}
			if err := json.Unmarshal(out.Bytes(), &launch); err != nil {
				t.Fatal(err)
			}
			if want := filepath.Join(tc.dir, "weights", m.ID); launch.ModelPath != want {
				t.Fatalf("model path = %q, want %q", launch.ModelPath, want)
			}
		})
	}
}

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
