package modelpin

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepoLockParses(t *testing.T) {
	l, err := Load("../../models/models.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	m, err := l.Find("")
	if err != nil || m.ID != "devstral-small-24b" {
		t.Fatalf("default model: %v %v", m, err)
	}
	if m.Serve.NumCtx <= 0 {
		t.Error("num_ctx must be explicit in lock")
	}
	for _, mm := range l.Models {
		for _, f := range mm.Upstream.Files {
			if f.GitBlobSHA1 == "" && len(f.SHA256) != 64 {
				t.Errorf("%s/%s: bad sha256 %q", mm.ID, f.Path, f.SHA256)
			}
		}
	}
}

func TestVerifyArtifacts(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "weights"), 0o755)
	os.WriteFile(filepath.Join(dir, "weights", "m.gguf"), []byte("GGUFwts"), 0o644)
	sum, _, _ := HashFile(filepath.Join(dir, "weights", "m.gguf"))
	m := &Model{Artifact: Source{Files: []File{{Path: "m.gguf", Size: 7, SHA256: sum}}}}
	if p := VerifyArtifacts(m, dir, nil); len(p) != 0 {
		t.Fatalf("good file failed: %v", p)
	}
	os.WriteFile(filepath.Join(dir, "weights", "m.gguf"), []byte("GGUFwtz"), 0o644)
	if p := VerifyArtifacts(m, dir, nil); len(p) != 1 {
		t.Fatal("tampered weights passed")
	}
	m.Artifact.Files[0].SHA256 = Unfilled
	if p := VerifyArtifacts(m, dir, nil); len(p) != 1 {
		t.Fatal("unstaged lock passed")
	}
}

func TestVerifyUpstream(t *testing.T) {
	dir := t.TempDir()
	m := &Model{ID: "dev", Upstream: Source{Files: []File{
		{Path: "config.json"}, {Path: "model-00001.safetensors"},
	}}}
	// No weights/<id>/ directory: a GGUF-only staging, nothing to check.
	if p := VerifyUpstream(m, dir, false, nil); len(p) != 0 {
		t.Fatalf("absent upstream dir reported: %v", p)
	}
	// ...unless the caller serves those files (vLLM): then it is a failure.
	if p := VerifyUpstream(m, dir, true, nil); len(p) != 1 {
		t.Fatalf("required but absent upstream dir passed: %v", p)
	}
	sub := filepath.Join(dir, "weights", "dev")
	os.MkdirAll(sub, 0o755)
	os.WriteFile(filepath.Join(sub, "config.json"), []byte(`{"a":1}`), 0o644)
	// safetensors: 8-byte little-endian header length, then a JSON header.
	st := append([]byte{2, 0, 0, 0, 0, 0, 0, 0}, []byte("{}")...)
	os.WriteFile(filepath.Join(sub, "model-00001.safetensors"), st, 0o644)
	for i := range m.Upstream.Files {
		m.Upstream.Files[i].SHA256, _, _ = HashFile(filepath.Join(sub, m.Upstream.Files[i].Path))
	}
	if p := VerifyUpstream(m, dir, false, nil); len(p) != 0 {
		t.Fatalf("good upstream failed: %v", p)
	}
	os.WriteFile(filepath.Join(sub, "config.json"), []byte(`{"a":2}`), 0o644)
	if p := VerifyUpstream(m, dir, false, nil); len(p) != 1 {
		t.Fatalf("tampered config: %v", p)
	}
	os.WriteFile(filepath.Join(sub, "config.json"), []byte(`{"a":1}`), 0o644)
	// An unpinned shard next to the pinned ones (vLLM would load it).
	os.WriteFile(filepath.Join(sub, "consolidated.safetensors"), st, 0o644)
	if p := VerifyUpstream(m, dir, false, nil); len(p) != 1 {
		t.Fatalf("unpinned extra file: %v", p)
	}
	os.Remove(filepath.Join(sub, "consolidated.safetensors"))
	os.MkdirAll(filepath.Join(sub, "nested"), 0o755)
	os.WriteFile(filepath.Join(sub, "nested", "x.safetensors"), st, 0o644)
	if p := VerifyUpstream(m, dir, false, nil); len(p) != 1 {
		t.Fatalf("unpinned nested file: %v", p)
	}
	os.RemoveAll(filepath.Join(sub, "nested"))
	os.Remove(filepath.Join(sub, "config.json"))
	if p := VerifyUpstream(m, dir, false, nil); len(p) != 1 {
		t.Fatal("missing upstream file passed")
	}
	os.WriteFile(filepath.Join(sub, "model-00001.safetensors"), []byte("\x80\x04pickle"), 0o644)
	m.Upstream.Files = m.Upstream.Files[1:]
	m.Upstream.Files[0].SHA256, _, _ = HashFile(filepath.Join(sub, "model-00001.safetensors"))
	if p := VerifyUpstream(m, dir, false, nil); len(p) != 1 {
		t.Fatal("non-safetensors content under a .safetensors name passed")
	}
}

func TestVerifyArtifactsChatTemplate(t *testing.T) {
	dir := t.TempDir()
	w := filepath.Join(dir, "weights")
	os.MkdirAll(w, 0o755)
	os.WriteFile(filepath.Join(w, "m.gguf"), []byte("GGUFwts"), 0o644)
	os.WriteFile(filepath.Join(w, "m.jinja"), []byte("{{ tools }}"), 0o644)
	gs, _, _ := HashFile(filepath.Join(w, "m.gguf"))
	ts, _, _ := HashFile(filepath.Join(w, "m.jinja"))
	m := &Model{
		Artifact: Source{Files: []File{{Path: "m.gguf", SHA256: gs}}},
		Serve:    Serve{LlamaCppChatTemplate: &ChatTemplate{File: File{Path: "m.jinja", Size: 11, SHA256: ts}}},
	}
	// A template is text, not GGUF/safetensors: it must not be refused as a weight.
	if p := VerifyArtifacts(m, dir, nil); len(p) != 0 {
		t.Fatalf("good template failed: %v", p)
	}
	os.WriteFile(filepath.Join(w, "m.jinja"), []byte("{{ nothing }}"), 0o644)
	if p := VerifyArtifacts(m, dir, nil); len(p) == 0 {
		t.Fatal("tampered chat template passed")
	}
	os.Remove(filepath.Join(w, "m.jinja"))
	if p := VerifyArtifacts(m, dir, nil); len(p) != 1 {
		t.Fatal("missing chat template passed")
	}
	m.Serve.LlamaCppChatTemplate.SHA256 = Unfilled
	if p := VerifyArtifacts(m, dir, nil); len(p) != 1 {
		t.Fatal("unstaged chat template passed")
	}
}

func TestCheckOllama(t *testing.T) {
	const tag = "govcode-qwen3-coder:30b-q4km"
	digest := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name   string
		want   string
		status int
		err    string
	}{
		{"match", "sha256:" + digest, http.StatusOK, ""},
		{"uppercase pin", strings.ToUpper(digest), http.StatusOK, ""},
		{"mismatch", strings.Repeat("b", 64), http.StatusOK, "does not match"},
		{"malformed pin", "abc123", http.StatusOK, "invalid ollama_manifest_digest"},
		{"HTTP failure", digest, http.StatusServiceUnavailable, "503"},
		{"redirect", digest, http.StatusFound, "302"},
		{"trailing data", digest, http.StatusOK, "invalid character"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status == http.StatusFound && r.URL.Path == "/api/tags" {
					http.Redirect(w, r, "/other", tc.status)
					return
				}
				if tc.status != http.StatusFound {
					w.WriteHeader(tc.status)
				}
				io.WriteString(w, `{"models":[{"name":"`+tag+`","digest":"`+digest+`"}]}`)
				if tc.name == "trailing data" {
					io.WriteString(w, `{}`)
				}
			}))
			defer srv.Close()
			m := &Model{ID: "q", Serve: Serve{OllamaName: tag, OllamaDigest: tc.want}}
			err := CheckOllama(context.Background(), srv.URL, m)
			if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
				t.Fatalf("CheckOllama: got %v, want %q", err, tc.err)
			}
		})
	}
}
