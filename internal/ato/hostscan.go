package ato

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

// HostScan summarizes an OpenSCAP scan of the host govcode runs on. Target
// addresses, target facts and the scanning identity are site data and are
// dropped; only the target name is kept.
type HostScan struct {
	Benchmark        string         `json:"benchmark"`
	BenchmarkVersion string         `json:"benchmark_version"`
	Profile          string         `json:"profile"`
	Scanner          string         `json:"scanner"`
	Target           string         `json:"target"`
	Start            string         `json:"start_time"`
	End              string         `json:"end_time"`
	Score            float64        `json:"score"`
	ScoreMax         float64        `json:"score_maximum"`
	ScoreSystem      string         `json:"score_system"`
	Results          map[string]int `json:"results"` // rule count per XCCDF result
	Failed           []HostFinding  `json:"failed"`
}

type HostFinding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Title    string `json:"title,omitempty"`
}

type xTestResult struct {
	Start     string `xml:"start-time,attr"`
	End       string `xml:"end-time,attr"`
	Version   string `xml:"version,attr"`
	System    string `xml:"test-system,attr"`
	Benchmark struct {
		ID string `xml:"id,attr"`
	} `xml:"benchmark"`
	Profile struct {
		IDRef string `xml:"idref,attr"`
	} `xml:"profile"`
	Target  []string `xml:"target"`
	Results []struct {
		IDRef    string `xml:"idref,attr"`
		Severity string `xml:"severity,attr"`
		Result   string `xml:"result"`
	} `xml:"rule-result"`
	Score []struct {
		System string `xml:"system,attr"`
		Max    string `xml:"maximum,attr"`
		Value  string `xml:",chardata"`
	} `xml:"score"`
}

// ParseHostScan reads the results file of `oscap xccdf eval --results`: an
// XCCDF Benchmark with an embedded TestResult, or a bare TestResult. It
// streams, so 20 MB results files are fine.
func ParseHostScan(r io.Reader) (*HostScan, error) {
	dec := xml.NewDecoder(r)
	titles := map[string]string{}
	benchID := ""
	var hs *HostScan
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "Benchmark":
			for _, a := range se.Attr {
				if a.Name.Local == "id" {
					benchID = a.Value
				}
			}
		case "Rule":
			var x struct {
				ID    string `xml:"id,attr"`
				Title string `xml:"title"`
			}
			if err := dec.DecodeElement(&x, &se); err != nil {
				return nil, err
			}
			titles[x.ID] = strings.TrimSpace(x.Title)
		case "TestResult":
			if hs != nil {
				return nil, errors.New("more than one XCCDF TestResult; pass the results of a single scan")
			}
			var x xTestResult
			if err := dec.DecodeElement(&x, &se); err != nil {
				return nil, err
			}
			if hs, err = summarizeTestResult(&x); err != nil {
				return nil, err
			}
		}
	}
	if hs == nil {
		return nil, errors.New("no XCCDF TestResult found: pass the --results file of `oscap xccdf eval`, not a benchmark")
	}
	if hs.Benchmark == "" {
		hs.Benchmark = benchID
	}
	for i := range hs.Failed {
		hs.Failed[i].Title = titles[hs.Failed[i].Rule]
	}
	return hs, nil
}

func summarizeTestResult(x *xTestResult) (*HostScan, error) {
	if len(x.Results) == 0 {
		return nil, errors.New("TestResult has no rule results")
	}
	if len(x.Score) == 0 {
		return nil, errors.New("TestResult has no score")
	}
	hs := &HostScan{Benchmark: x.Benchmark.ID, BenchmarkVersion: x.Version, Profile: x.Profile.IDRef, Scanner: x.System,
		Target: strings.Join(x.Target, ", "), Start: x.Start, End: x.End, ScoreSystem: x.Score[0].System,
		Results: map[string]int{}, Failed: []HostFinding{}}
	var err error
	if hs.Score, err = parseScore(x.Score[0].Value); err != nil {
		return nil, err
	}
	hs.ScoreMax = 100 // XCCDF default
	if x.Score[0].Max != "" {
		if hs.ScoreMax, err = parseScore(x.Score[0].Max); err != nil {
			return nil, err
		}
	}
	for _, rr := range x.Results {
		res := strings.TrimSpace(rr.Result)
		if res == "" {
			return nil, fmt.Errorf("rule-result %q has no result", rr.IDRef)
		}
		hs.Results[res]++
		if res == "fail" {
			hs.Failed = append(hs.Failed, HostFinding{Rule: rr.IDRef, Severity: rr.Severity})
		}
	}
	return hs, nil
}

// parseScore refuses NaN and infinities, which JSON cannot carry.
func parseScore(s string) (float64, error) {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err == nil && (math.IsNaN(f) || math.IsInf(f, 0)) {
		err = errors.New("not a finite number")
	}
	if err != nil {
		return 0, fmt.Errorf("score %q: %v", s, err)
	}
	return f, nil
}
