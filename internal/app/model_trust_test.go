package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sandy-t-shelvan/govcode/internal/llm"
	"github.com/sandy-t-shelvan/govcode/internal/policy"
	"github.com/sandy-t-shelvan/govcode/internal/sign"
)

func TestOllamaUsesVerifiedModelLock(t *testing.T) {
	const tag = "fixture:model"
	digest := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *policy.Policy)
		probe  bool
	}{
		{name: "signed", probe: true},
		{name: "unsigned", change: func(_ *testing.T, p *policy.Policy) { p.Trust.ModelKeys = nil }},
		{name: "missing lock", change: func(_ *testing.T, p *policy.Policy) { p.Model.Lock = "" }},
		{name: "unknown model", change: func(_ *testing.T, p *policy.Policy) { p.Model.ID = "unlisted" }},
		{name: "wrong name", change: func(_ *testing.T, p *policy.Policy) { p.Model.ServedName = "other:model" }},
		{name: "modified lock", change: func(t *testing.T, p *policy.Policy) {
			f, err := os.OpenFile(p.Model.Lock, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := io.WriteString(f, "\n"); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "digest mismatch", probe: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var probes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/tags":
					probes.Add(1)
					served := digest
					if tc.name == "digest mismatch" {
						served = strings.Repeat("b", 64)
					}
					fmt.Fprintf(w, `{"models":[{"name":%q,"digest":%q}]}`, tag, served)
				case "/api/chat":
					var request struct{ Model string }
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.Model != tag {
						http.Error(w, "wrong model", http.StatusBadRequest)
						return
					}
					io.WriteString(w, `{"message":{"content":"ok"}}`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			dir := t.TempDir()
			base := filepath.Join(dir, "models")
			if _, err := sign.GenerateKeyFiles(base); err != nil {
				t.Fatal(err)
			}
			signer, err := sign.LoadSigner(base + ".key")
			if err != nil {
				t.Fatal(err)
			}
			lock := filepath.Join(dir, "models.lock.json")
			if err := os.WriteFile(lock, []byte(fmt.Sprintf(`{"schema":"govcode.models.lock/v1","models":[{"id":"fixture","serve":{"num_ctx":32768,"ollama_name":%q,"ollama_manifest_digest":%q}}]}`, tag, digest)), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := sign.SignFile(signer, lock); err != nil {
				t.Fatal(err)
			}
			a, checks, err := openWorld(t, func(p *policy.Policy) {
				p.Model.Lock, p.Model.ID, p.Model.ServedName = lock, "fixture", ""
				p.Model.Backend, p.Model.Endpoint, p.Model.VerifyDigest = "ollama", srv.URL, true
				p.Trust.ModelKeys = []string{base + ".pub"}
				if tc.change != nil {
					tc.change(t, p)
				}
			})
			var wantProbes int32
			if tc.probe {
				wantProbes = 1
			}
			if got := probes.Load(); got != wantProbes {
				t.Fatalf("digest lookups: got %d, want %d", got, wantProbes)
			}
			if tc.name != "signed" {
				if err == nil || !hasCheck(checks, "served model digest", "FAIL") {
					t.Fatalf("preflight accepted unverified model: %v; %+v", err, checks)
				}
				if _, err := a.Backend(); err == nil {
					t.Fatal("backend available without a verified digest")
				}
				return
			}
			if err != nil || !hasCheck(checks, "served model digest", "PASS") {
				t.Fatalf("preflight: %v; %+v", err, checks)
			}
			b, err := a.Backend()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := b.Chat(context.Background(), []llm.Message{{Role: "user", Content: "ping"}}, nil); err != nil {
				t.Fatal(err)
			}

			// Construct another client without sending a request. Its destination
			// and name must come from the successful preflight, not current policy.
			a.Policy.Model.Endpoint = ""
			a.Policy.Model.ServedName = "changed:model"
			a.Model.Serve.OllamaName = "changed:model"
			for _, backend := range []string{"ollama", "openai"} {
				a.Policy.Model.Backend = backend
				b, err := a.Backend()
				if err != nil {
					t.Fatalf("construct backend from preflight: %v", err)
				}
				if _, ok := b.(*llm.Ollama); !ok || b.ModelName() != tag {
					t.Fatalf("backend = %T with model %q, want verified Ollama model %q", b, b.ModelName(), tag)
				}
			}
		})
	}
}
