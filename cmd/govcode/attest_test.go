package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sandy-t-shelvan/govcode/internal/modelpin"
	"github.com/sandy-t-shelvan/govcode/internal/sign"
)

// rpmFixture writes two stand-in RPM files and an SBOM that lists them.
func rpmFixture(t *testing.T) (dir string, rpms []string, sbom string) {
	t.Helper()
	dir = t.TempDir()
	for _, n := range []string{"govcode-0.4.2-1.el9.x86_64.rpm", "govcode-selinux-0.4.2-1.el9.noarch.rpm"} {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, []byte("stand-in for "+n), 0o644); err != nil {
			t.Fatal(err)
		}
		rpms = append(rpms, p)
	}
	sbom = filepath.Join(dir, "sbom.cdx.json")
	if err := cmdSBOM([]string{"-rpm", rpms[0], "-rpm", rpms[1], "-o", sbom}); err != nil {
		t.Fatal(err)
	}
	return dir, rpms, sbom
}

func TestSBOMListsRPMs(t *testing.T) {
	_, rpms, sbom := rpmFixture(t)
	data, err := os.ReadFile(sbom)
	if err != nil {
		t.Fatal(err)
	}
	var b struct {
		Components []struct {
			Name   string `json:"name"`
			Hashes []struct {
				Alg     string `json:"alg"`
				Content string `json:"content"`
			} `json:"hashes"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatal(err)
	}
	for _, r := range rpms {
		sum, _, _ := modelpin.HashFile(r)
		found := false
		for _, c := range b.Components {
			if c.Name == filepath.Base(r) && len(c.Hashes) == 1 && c.Hashes[0].Alg == "SHA-256" && c.Hashes[0].Content == sum {
				found = true
			}
		}
		if !found {
			t.Errorf("SBOM does not list %s with its SHA-256", filepath.Base(r))
		}
	}
}

func TestAttestSBOMRoundTrip(t *testing.T) {
	dir, rpms, sbom := rpmFixture(t)
	rel := filepath.Join(dir, "release")
	if _, err := sign.GenerateKeyFiles(rel); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other")
	if _, err := sign.GenerateKeyFiles(other); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "sbom.intoto.jsonl")
	if err := cmdAttest(append([]string{"sbom", "-key", rel + ".key", "-sbom", sbom, "-o", bundle}, rpms...)); err != nil {
		t.Fatal(err)
	}
	verify := func(key, subject string) error {
		return cmdAttest([]string{"verify", "-key", key, "-bundle", bundle, "-type", "sbom", "-subject", subject})
	}
	for _, r := range rpms {
		if err := verify(rel+".pub", r); err != nil {
			t.Errorf("%s: %v", filepath.Base(r), err)
		}
		if verify(other+".pub", r) == nil {
			t.Errorf("%s verified with a key that did not sign it", filepath.Base(r))
		}
	}
	// A package changed after signing (for example re-signed with rpmsign) is no longer a subject.
	changed := filepath.Join(dir, "changed.rpm")
	data, _ := os.ReadFile(rpms[0])
	if err := os.WriteFile(changed, append(data, '!'), 0o644); err != nil {
		t.Fatal(err)
	}
	if verify(rel+".pub", changed) == nil {
		t.Error("a changed package verified")
	}
}

func TestAttestSBOMRefusesUnlistedFile(t *testing.T) {
	dir, rpms, sbom := rpmFixture(t)
	rel := filepath.Join(dir, "release")
	if _, err := sign.GenerateKeyFiles(rel); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(dir, "unlisted.rpm")
	if err := os.WriteFile(extra, []byte("not in the SBOM"), 0o644); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "sbom.intoto.jsonl")
	err := cmdAttest([]string{"sbom", "-key", rel + ".key", "-sbom", sbom, "-o", bundle, rpms[0], extra})
	if err == nil || !strings.Contains(err.Error(), "not listed") {
		t.Fatalf("want a refusal for a file the SBOM does not list, got %v", err)
	}
	if _, err := os.Stat(bundle); !os.IsNotExist(err) {
		t.Error("an attestation was written despite the refusal")
	}
}
