package ato

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Synthetic benchmark (made-up IDs and text, not DISA content) with the
// XCCDF parts STIG Viewer 3 copies into a checklist: reference identifier,
// legacy idents and check-content-ref. The second rule has no idents.
const xccdfSV3 = `<?xml version="1.0"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.1" xmlns:dc="http://purl.org/dc/elements/1.1/" id="TEST_STIG">
 <title>Test Application Security Technical Implementation Guide</title><version>2</version>
 <Group id="V-000001"><title>SRG-TEST-1</title>
  <Rule id="SV-000001r1_rule" severity="medium" weight="10.0"><version>TEST-000010</version>
   <title>The application must do one thing.</title>
   <reference><dc:title>Test target</dc:title><dc:identifier>9999</dc:identifier></reference>
   <ident system="http://cyber.mil/legacy">V-1001</ident><ident system="http://cyber.mil/legacy">SV-1001</ident>
   <ident system="http://cyber.mil/cci">CCI-999999</ident>
   <check system="C-1"><check-content-ref href="Test_STIG.xml" name="M"/><check-content>Look.</check-content></check>
  </Rule></Group>
 <Group id="V-000002"><title>SRG-TEST-2</title>
  <Rule id="SV-000002r1_rule" severity="low"><version>TEST-000020</version>
   <title>The application must do another thing.</title>
   <reference><dc:identifier>9999</dc:identifier></reference>
   <check><check-content>Look.</check-content></check></Rule></Group>
</Benchmark>`

// TestCKLBMatchesSTIGViewer3 checks the fields STIG Viewer 3.8.1 writes when
// it builds a checklist from the same XCCDF (GOV-74): the SRG ID column, the
// Legacy IDs and Check Content Ref filters, and the CKL export's TARGET_KEY
// need them. ccis/legacy_ids must be arrays, never null (SV3 calls .map).
func TestCKLBMatchesSTIGViewer3(t *testing.T) {
	b, err := ParseXCCDF(strings.NewReader(xccdfSV3))
	if err != nil {
		t.Fatal(err)
	}
	ck, _, _, err := CKLB(b, nil, "host1")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(ck)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		STIGs []struct {
			DisplayName string `json:"display_name"`
			RefID       string `json:"reference_identifier"`
			Rules       []map[string]any
		} `json:"stigs"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	s := got.STIGs[0]
	if s.DisplayName != "Test Application" || s.RefID != "9999" {
		t.Errorf("stig display_name %q reference_identifier %q", s.DisplayName, s.RefID)
	}
	r0, r1 := s.Rules[0], s.Rules[1]
	want := map[string]any{
		"srg_id":            "SRG-TEST-1",
		"legacy_ids":        []any{"V-1001", "SV-1001"},
		"ccis":              []any{"CCI-999999"},
		"check_content_ref": map[string]any{"href": "Test_STIG.xml", "name": "M"},
	}
	for k, v := range want {
		if !reflect.DeepEqual(r0[k], v) {
			t.Errorf("rule 1 %s = %#v, want %#v", k, r0[k], v)
		}
	}
	for _, k := range []string{"ccis", "legacy_ids"} {
		if !reflect.DeepEqual(r1[k], []any{}) {
			t.Errorf("rule 2 %s = %#v, want []", k, r1[k])
		}
	}
}
