package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, p *Policy) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "policy.json")
	b, _ := json.Marshal(p)
	os.WriteFile(f, b, 0o644)
	return f
}

func TestDevPolicyLoadsInWarnMode(t *testing.T) {
	repo := t.TempDir()
	p := Dev(repo, filepath.Join(t.TempDir(), "state"), "alice")
	if _, _, err := Load(write(t, p)); err != nil {
		t.Fatal(err)
	}
}

func TestRejections(t *testing.T) {
	repo := t.TempDir()
	cases := map[string]func(*Policy){
		"non-loopback":      func(p *Policy) { p.Model.Endpoint = "http://10.0.0.8:11434" },
		"num_ctx":           func(p *Policy) { p.Model.NumCtx = 0 },
		"state in repo":     func(p *Policy) { p.StateDir = filepath.Join(repo, ".govcode") },
		"sensitive no 2PR":  func(p *Policy) { p.Sensitive = true },
		"2PR no approvers":  func(p *Policy) { p.TwoPersonRule = true; p.Approvers = nil },
		"strict w/o trust":  func(p *Policy) { p.Trust.Enforce = "strict" },
		"no classification": func(p *Policy) { p.Classification = "" },
		"strict sandbox off": func(p *Policy) {
			p.Trust = Trust{Enforce: "strict", ReleaseKeys: []string{"k"}, ReleaseManifest: "m", ModelKeys: []string{"k"}}
			p.Model.Lock = "l"
			p.Model.VerifyDigest = true
			p.Sandbox.Mode = "off"
		},
	}
	for name, mut := range cases {
		p := Dev(repo, "/var/lib/govcode/x", "alice")
		mut(p)
		if _, _, err := Load(write(t, p)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStrictRequiresRootOwnedPolicy(t *testing.T) {
	p := Dev(t.TempDir(), "/var/lib/govcode/x", "alice")
	p.Trust = Trust{Enforce: "strict", ReleaseKeys: []string{"k"}, ReleaseManifest: "m", ModelKeys: []string{"k"}}
	p.Model.Lock = "l"
	p.Model.VerifyDigest = true
	f := write(t, p)
	os.Chmod(f, 0o666)
	if _, _, err := Load(f); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("world-writable strict policy accepted: %v", err)
	}
}

func TestStrictOllamaRequiresDigestVerification(t *testing.T) {
	p := Dev(t.TempDir(), "/var/lib/govcode/x", "alice")
	p.Trust = Trust{Enforce: "strict", ReleaseKeys: []string{"k"}, ReleaseManifest: "m", ModelKeys: []string{"k"}}
	p.Model.Lock = "l"
	p.Model.Backend = "ollama"
	p.Sandbox.Mode = "required"
	if _, err := p.validate(); err == nil || !strings.Contains(err.Error(), "model.verify_digest") {
		t.Fatalf("strict Ollama without digest verification: %v", err)
	}
	p.Model.VerifyDigest = true
	if _, err := p.validate(); err != nil {
		t.Fatalf("strict Ollama with digest verification: %v", err)
	}
	p.Model.Backend, p.Model.VerifyDigest = "openai", false
	if _, err := p.validate(); err != nil {
		t.Fatalf("strict OpenAI-compatible backend: %v", err)
	}
}

func TestUnknownFieldRejected(t *testing.T) {
	f := filepath.Join(t.TempDir(), "p.json")
	os.WriteFile(f, []byte(`{"schema":"govcode.policy/v1","aprovers":["eve"]}`), 0o644)
	if _, _, err := Load(f); err == nil {
		t.Fatal("typo'd field accepted silently")
	}
}

func TestCheckRepo(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	p := &Policy{RepoRoot: a}
	if p.CheckRepo(a) != nil || p.CheckRepo(b) == nil {
		t.Fatal("repo restriction wrong")
	}
}

func TestModelOriginValidation(t *testing.T) {
	base := func() *Policy {
		return Dev(t.TempDir(), filepath.Join(t.TempDir(), "state"), "u")
	}
	for name, tc := range map[string]struct {
		mod  func(*Policy)
		want string
	}{
		"lowercase code": {func(p *Policy) { p.Model.DeniedOrigins = []string{"cn"} }, "ISO 3166-1"},
		"name not code":  {func(p *Policy) { p.Model.AllowedOrigins = []string{"France"} }, "ISO 3166-1"},
		"exception incomplete": {func(p *Policy) {
			p.Model.OriginException = &OriginException{ModelID: "q", AuthorizedBy: "AO"}
		}, "needs model_id"},
		"exception bad date": {func(p *Policy) {
			p.Model.OriginException = &OriginException{ModelID: "q", AuthorizedBy: "AO", Reference: "r", Expires: "next year"}
		}, "YYYY-MM-DD"},
		"ok": {func(p *Policy) { p.Model.DeniedOrigins = []string{"CN", "RU"} }, ""},
	} {
		p := base()
		tc.mod(p)
		_, _, err := Load(write(t, p))
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: got %v want %q", name, err, tc.want)
		}
	}
}

func TestSandboxExposeFieldsLoad(t *testing.T) {
	p := Dev(t.TempDir(), filepath.Join(t.TempDir(), "state"), "alice")
	p.Sandbox.Expose = []string{"keys/test/**"}
	p.Sandbox.ExposeGit = true
	got, _, err := Load(write(t, p))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Sandbox.Expose) != 1 || got.Sandbox.Expose[0] != "keys/test/**" || !got.Sandbox.ExposeGit {
		t.Fatalf("sandbox = %+v", got.Sandbox)
	}
}

// The shipped example policy must parse with the strict decoder (unknown
// fields are rejected), so a typo or a removed field is caught here.
func TestExamplePolicyDecodesStrictly(t *testing.T) {
	f, err := os.Open("../../deploy/policy.example.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		t.Fatalf("deploy/policy.example.json: %v", err)
	}
	if p.Sandbox.ExposeGit || len(p.Sandbox.Expose) != 0 {
		t.Fatalf("example policy should not expose anything by default: %+v", p.Sandbox)
	}
	for _, r := range p.Permissions.Ask {
		if strings.HasPrefix(r, "run_command(git") {
			t.Fatalf("example still asks for %s, which cannot work while git is hidden", r)
		}
	}
}
