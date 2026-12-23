# ATO evidence package (`govcode ato`)

`govcode ato` writes the material an ISSM needs to bring govcode into a System Security Plan (RMF in eMASS: DAAPM v2.2 for cleared contractors, or ICD 503 / JSIG). **Everything it produces is a contractor self-assessment, not an authorization.** Every file says so and carries the policy's classification marking.

## Generate

Run these on the high-side host with the production policy, so the configuration and preflight results are the real ones.

```bash
govulncheck -json ./... > vuln.json
```

```bash
go test -json ./... > tests.json
```

On a RHEL host, scan the host itself as root (use `ssg-rhel8-ds.xml` on RHEL 8):

```bash
oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_stig --results host-results.xml /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml
```

```bash
govcode ato -o /secure/ato-$(date +%F) -stig U_ASD_STIG_Manual-xccdf.xml -stig-map site-stig-map.json -host-scan host-results.xml -govulncheck vuln.json -test-json tests.json
```

Run `govulncheck` and `go test` on the build host from the release's source commit, then carry the files across.

## Contents

| File | What it is |
|---|---|
| `README.md` | Summary table and control status list |
| `controls.json` | NIST SP 800-53 Rev 5 implementation statements for 25 controls (AC, AU, CM, IA, SA, SC, SI, SR). Each statement cites code paths, test names and policy fields, plus the customer responsibility for partial, supported and inherited controls. A build-time test (`TestEvidenceExists`) fails if any cited file, test or policy field stops existing. |
| `dowi-8430.01.json` | DoWI 8430.01 §3.5 and §3.6 mapped to those controls. **The requirement wording comes from secondary summaries; check each row against the official instruction.** |
| `cnssi-1253.json` | How the component controls fit under the AO's CNSSI 1253 baseline |
| `stig/<benchmark>.cklb` | STIG Viewer 3 checklist built from the **official** ASD STIG XCCDF that you supply with `-stig`. govcode ships no STIG rule IDs or text. |
| `host/host-scan.json` | Summary of the OpenSCAP scan of the host that you supply with `-host-scan` (below) |
| `vex.openvex.json` | OpenVEX from govulncheck. A vulnerability whose code is never called is `not_affected` (vulnerable_code_not_in_execute_path); a called one is `affected`, with its fixed version. |
| `tests.json` | Pass, fail and skip counts per package, and the fuzz targets CI runs |
| `configuration.json` | The policy settings that matter for assessment, and every preflight result |
| `audit-sample.json` | The most recent audit summaries (no objects). Classified at the repository's level. |
| `SHA256SUMS` | Hash of every file |

## The host scan and STIG host findings

govcode was tested on RHEL 8.10 and RHEL 9.9 hardened with the DISA STIG profile (see "STIG-hardened RHEL 8 and 9" in [DEPLOYMENT.md](DEPLOYMENT.md)). The package records what that means for the site:

- `-host-scan` takes the `--results` file of `oscap xccdf eval` (an XCCDF Benchmark with its TestResult, or a bare TestResult). `host/host-scan.json` keeps the benchmark and its version, the profile, the scanner, the target name, start and end times, the score, the number of rules per result (`pass`, `fail`, `notapplicable`, ...) and every failing rule with its severity and title. Target addresses, MAC addresses, other target facts and the scanning user are left out. A file without a TestResult, such as the benchmark itself, is refused, and so is one with more than one.
- The scan is evidence about the host, not about govcode. Each failing rule is the site's to fix or accept. On the test hosts the one failure govcode causes is `sysctl_user_max_user_namespaces_no_remediation`; DEPLOYMENT.md lists the rest with their reasons.
- The control statements carry the findings from those hosts, and their customer responsibilities say what to record in the SSP: the `user.max_user_namespaces = 1024` deviation (AC-6, SC-39), that fapolicyd does not cover the sandbox or systemd-hardened units such as the llama.cpp server (SC-39), the fapolicyd rule for scripting-language files and the exception for a locally built `llama-server` (CM-7), and FIPS mode and SELinux enforcing (SC-13, CM-6).

## The STIG checklist

Download the ASD STIG from DISA (public.cyber.mil) on the low side and transfer it with your normal media procedure.

- Every rule starts as **Not Reviewed**. govcode adds `finding_details` listing the controls and evidence that may apply, matched by rule title (`DefaultKeywords` in `internal/ato/stig.go`). The matching is deliberately broad; discard what doesn't apply.
- Statuses come only from your site rule map (`-stig-map`). The reviewer writes it, keyed by V-ID:

  ```json
  {"rules": {"V-xxxxxx": {"status": "not_a_finding", "comment": "Verified by ... on ..."}},
   "keywords": [{"pattern": "(?i)audit", "controls": ["AU-2"]}]}
  ```

  `status` is `not_a_finding`, `open`, `not_applicable` or `not_reviewed`. A `keywords` list replaces the defaults.
- Open the `.cklb` in STIG Viewer 3 (**Load Checklist**, or pass the file to `STIG Viewer 3.exe`) and finish the review there. Checked with STIG Viewer 3.8.1 and ASD STIG V6R5: all 286 rules load with their statuses, comments and finding details, edits auto-save to the file, and CKL export carries the TARGET_KEY and legacy IDs. The fields match the checklist STIG Viewer builds from the same XCCDF, which, like ours, adds `srg_id` and `version` to DISA's CKLB 1.0 JSON schema.
