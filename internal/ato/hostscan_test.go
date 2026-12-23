package ato

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hostScanFixture(t testing.TB) string {
	b, err := os.ReadFile("testdata/oscap-results.xml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseHostScan(t *testing.T) {
	fix := hostScanFixture(t)
	hs, err := ParseHostScan(strings.NewReader(fix))
	if err != nil {
		t.Fatal(err)
	}
	if hs.Benchmark != "xccdf_test.example_benchmark_TEST-OS" || hs.BenchmarkVersion != "9.9.9" || hs.Profile != "xccdf_test.example_profile_stig" ||
		hs.Target != "scan-target.example" || hs.Start != "2026-01-02T03:04:05+00:00" || hs.End != "2026-01-02T03:05:06+00:00" ||
		hs.Scanner != "cpe:/a:redhat:openscap:1.3.16" || hs.Score != 50 || hs.ScoreMax != 100 || hs.ScoreSystem != "urn:xccdf:scoring:default" {
		t.Fatalf("%+v", hs)
	}
	if want := map[string]int{"fail": 2, "pass": 1, "notapplicable": 1, "notselected": 1, "notchecked": 1}; len(hs.Results) != len(want) {
		t.Errorf("results %v", hs.Results)
	} else {
		for k, n := range want {
			if hs.Results[k] != n {
				t.Errorf("results %v", hs.Results)
			}
		}
	}
	wantFailed := []HostFinding{{"xccdf_test.example_rule_userns_off", "medium", "Disable User Namespaces"},
		{"xccdf_test.example_rule_boot_password", "high", "Set Boot Loader Password"}}
	if len(hs.Failed) != 2 || hs.Failed[0] != wantFailed[0] || hs.Failed[1] != wantFailed[1] {
		t.Errorf("failed %+v", hs.Failed)
	}

	tr := fix[strings.Index(fix, "<TestResult"):strings.Index(fix, "</Benchmark>")]
	bare, err := ParseHostScan(strings.NewReader(`<?xml version="1.0"?>` + strings.Replace(tr, "<TestResult ", `<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2" `, 1)))
	if err != nil || bare.Benchmark != hs.Benchmark || len(bare.Failed) != 2 || bare.Failed[0].Title != "" {
		t.Errorf("bare TestResult: %v %+v", err, bare)
	}

	for name, in := range map[string]string{
		"benchmark without results": fix[:strings.Index(fix, "<TestResult")] + "</Benchmark>",
		"unrelated XML":             `<x><y/></x>`,
		"empty":                     ``,
		"truncated":                 fix[:len(fix)/2],
		"two scans":                 strings.Replace(fix, "</Benchmark>", tr+"</Benchmark>", 1),
		"no score":                  strings.Replace(fix, `<score system="urn:xccdf:scoring:default" maximum="100.000000">50.000000</score>`, "", 1),
		"NaN score":                 strings.Replace(fix, ">50.000000<", ">NaN<", 1),
		"infinite maximum":          strings.Replace(fix, `maximum="100.000000"`, `maximum="1e999"`, 1),
		"empty result":              strings.Replace(fix, "<result>pass</result>", "<result> </result>", 1),
		"no rule results":           `<TestResult><score>1</score></TestResult>`,
	} {
		if _, err := ParseHostScan(strings.NewReader(in)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestPackageCarriesSTIGHostEvidence checks that the written package has the
// host scan without the target's addresses or facts, and the STIG host
// findings in the control statements and customer responsibilities.
func TestPackageCarriesSTIGHostEvidence(t *testing.T) {
	hs, err := ParseHostScan(strings.NewReader(hostScanFixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "pkg")
	files, err := Write(dir, Inputs{Version: "1", Classification: "SECRET//NOFORN", Host: "h", Now: time.Now(), HostScan: hs})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(files, ","), "host/host-scan.json") {
		t.Fatalf("files %v", files)
	}
	read := func(f string) string {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	scan := read("host/host-scan.json")
	for _, want := range []string{"NOT AN AUTHORIZATION", "SECRET//NOFORN", `"target": "scan-target.example"`, "xccdf_test.example_rule_boot_password", `"fail": 2`} {
		if !strings.Contains(scan, want) {
			t.Errorf("host-scan.json lacks %q", want)
		}
	}
	for _, site := range []string{"192.0.2.10", "2001:db8", "00:00:5E", "scan-target.internal", "scanuser"} {
		if strings.Contains(scan, site) {
			t.Errorf("host-scan.json carries site data %q", site)
		}
	}
	readme := read("README.md")
	if !strings.Contains(readme, "| OpenSCAP host scan | host/host-scan.json | xccdf_test.example_benchmark_TEST-OS 9.9.9, profile xccdf_test.example_profile_stig, scanned 2026-01-02T03:04:05+00:00: score 50.0 of 100; fail 2, notapplicable 1, notchecked 1, notselected 1, pass 1;") {
		t.Errorf("README host scan line:\n%s", readme)
	}

	var ctl struct {
		Controls []Control `json:"controls"`
	}
	if err := json.Unmarshal([]byte(read("controls.json")), &ctl); err != nil {
		t.Fatal(err)
	}
	byID := map[string]Control{}
	for _, c := range ctl.Controls {
		byID[c.ID] = c
	}
	for id, wants := range map[string][]string{
		"AC-6":  {"user.max_user_namespaces to 1024", "documented deviation", "docs/DEPLOYMENT.md"},
		"SC-39": {"user.max_user_namespaces = 1024", "fapolicyd does not cover programs run inside the sandbox", "systemd-hardened units", "fapolicyd does not see files opened or run inside the sandbox"},
		"CM-7":  {"fapolicyd rule in docs/DEPLOYMENT.md", "scripting-language files", "llama-server"},
		"SC-13": {"RHEL 8.10 and 9.9 in FIPS mode", "host.require_fips"},
		"CM-6":  {"RHEL 8.10 and RHEL 9.9", "SELinux enforcing", "kernel FIPS mode", "-host-scan", "docs/DEPLOYMENT.md"},
	} {
		c := byID[id]
		text := c.Statement + " " + c.Customer
		for _, w := range wants {
			if !strings.Contains(text, w) {
				t.Errorf("%s lacks %q", id, w)
			}
		}
		if c.Customer == "" || !strings.Contains(readme, "| "+id+" | ") || !strings.Contains(readme, c.Customer) {
			t.Errorf("README lacks the %s customer responsibility", id)
		}
	}
}

func FuzzParseHostScan(f *testing.F) {
	fix := hostScanFixture(f)
	f.Add(fix)
	f.Add(fix[strings.Index(fix, "<TestResult"):strings.Index(fix, "</Benchmark>")])
	f.Add(`<TestResult><rule-result idref="r"><result>fail</result></rule-result><score>1</score></TestResult>`)
	f.Fuzz(func(t *testing.T, in string) {
		hs, err := ParseHostScan(strings.NewReader(in))
		if err != nil {
			return
		}
		if len(hs.Failed) != hs.Results["fail"] {
			t.Errorf("%d failed rules listed, %d counted", len(hs.Failed), hs.Results["fail"])
		}
		if _, err := json.Marshal(hs); err != nil {
			t.Errorf("parsed scan does not marshal: %v", err)
		}
	})
}
