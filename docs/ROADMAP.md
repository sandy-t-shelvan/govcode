# Roadmap and ticket plan

Mirrors Jira project **GOV**: one epic per phase, one story per feature. Each story is built on a feature branch and merged through a PR once every CI gate passes (see CONTRIBUTING.md).

| Epic | Story | Status |
|---|---|---|
| GOV-1 Local model pipeline | GOV-6 network guard, GOV-7 backends + num_ctx, GOV-8 tool-call recovery | Done |
| | GOV-9 model staging | Dry run done ([PR #35](https://github.com/sandy-t-shelvan/govcode/pull/35)): Devstral upstream weights staged and verified, and BF16 on vLLM passed 29/30 tasks with 100% valid tool calls ([EVAL.md](EVAL.md#devstral-small-2507-bf16-on-gpu-vllm-gov-9-staging)). **Production staging signed with the site's model-signing key is still pending** (a human step on the low-side host, about 80 GB) |
| | GOV-49 verify signed model lock at startup | Done: vLLM and llama.cpp launcher verification and Ollama preflight ([PR #44](https://github.com/sandy-t-shelvan/govcode/pull/44)). |
| | GOV-10 10-task eval | Done, go ([PR #34](https://github.com/sandy-t-shelvan/govcode/pull/34)): Devstral-Small-2507 Q4_K_M on GPU via llama.cpp passed 27/30 tasks over three seeds with 100% valid tool calls (501 of 501). The same weights on Ollama passed 22/30, a marginal go ([EVAL.md](EVAL.md#devstral-small-2507-q4_k_m-on-gpu-llamacpp-gov-10)) |
| | GOV-50 Devstral Ollama sampler gap | Closed: samplers ruled out (llama.cpp `top_p`/`min_p` on Ollama scored 0/6, same as control; [EVAL.md](EVAL.md#ollama-sampler-follow-up-gov-50)). Deploy Devstral on llama.cpp or vLLM, not Ollama |
| | GOV-60 llama.cpp or vLLM by default, Ollama optional | Done: `govcode-llamacpp.service` starts through the verified launcher and ships in the RPM; DEPLOYMENT.md and the example policy lead with llama.cpp. Started for real on a CPU host with the pinned llama.cpp and Devstral GGUF: it serves on loopback only as a dynamic user, and refuses an edited lock, a missing signature, a missing key and a changed template (GOV-59, [DEMO.md](DEMO.md)). Also runs on a STIG-hardened RHEL 9 host under SELinux enforcing and fapolicyd (GOV-70) |
| | GOV-59 local model check and short CLI demonstration | Model check done on CPU and the commands are in [DEMO.md](DEMO.md); **the recorded demonstration is still to do** |
| | GOV-75 GOV-49 branch leftovers | Done ([PR #65](https://github.com/sandy-t-shelvan/govcode/pull/65)): `scripts/e2e/demo-replay.sh` runs the DEMO.md walkthrough with a scripted loopback model and runs in CI; the other four scripts were duplicates or superseded, and the branch is deleted |
| | GOV-40 real local model, air-gapped (CPU) | Done: Granite-3.3-8B on CPU in a loopback-only namespace scored 3/10 tasks with 97% valid tool calls; 5 real-model bugs fixed (see EVAL.md). Not a Devstral result |
| GOV-2 Agent loop on legacy code | (phase 1–5 PR) | Done |
| | GOV-42 large-repository scale test | Done: on Linux 6.6.60 (81,798 files) every tool answers in under 1.6 s and a full run takes about 20 s. A broad search was 5× slower than git grep; it now streams (DEPLOYMENT.md, "Large repositories") |
| GOV-3 Signed audit log | (phase 1–5 PR) | Done; WORM export covered by GOV-30 |
| GOV-4 SBOM / supply chain | (phase 1–5 PR) | Done |
| GOV-5 Approval and access control | (phase 1–5 PR) | Done; hardware signer GOV-31 |
| | GOV-41 multi-user two-person e2e | Done: `scripts/e2e/two-person.sh` passes 33/33 with real OS users and now runs in CI on every PR. Its first run found a silent no-tool-call on non-streaming servers and a repository-swap fallback, both fixed |
| GOV-11 SDLC and CI gates | GOV-15 CI gates, GOV-16 fuzzing, GOV-17 PR process | Done (PR #2). Fuzzing found 2 bugs; govulncheck found 36 vulnerabilities in Go 1.24.7, fixed by moving to 1.27.4 |
| | GOV-63 Go 1.27.5, GOV-62 release v0.4.0 | Done (PRs [#49](https://github.com/sandy-t-shelvan/govcode/pull/49), [#53](https://github.com/sandy-t-shelvan/govcode/pull/53)): 1.27.5 fixes four standard-library vulnerabilities in 1.27.4; tags `v0.3.0` and `v0.4.0` record the reproducible binary's SHA-256 |
| | GOV-69 release v0.4.1 | Done: GOV-59, GOV-60, GOV-61, GOV-64, GOV-67 and GOV-68; tag `v0.4.1` records the reproducible binary's SHA-256 |
| | GOV-71 release v0.4.2 | Done: GOV-39 (sandbox on RHEL 8, RPMs in a signed SBOM, STIG-hardened RHEL 8 and 9) and GOV-70; tag `v0.4.2` records the reproducible binary's SHA-256 |
| GOV-12 Agent features | GOV-18 permission rules | Done (PR #3) |
| | GOV-19 plan mode, GOV-20 hooks, GOV-21 project memory | Done (PR #4) |
| | GOV-23 streaming | Done (PR #6) |
| | GOV-22 resume, checkpoints and rewind (also GOV-23 follow-ups) | Done (PR #14) |
| GOV-13 VS Code | GOV-24 serve --stdio, GOV-25 panel, GOV-26 review, GOV-27 VSIX | Done (PR #5) |
| | GOV-43 real VS Code | Done: in VS Code 1.95.3 (headless, pinned SHA-256) the extension activates, drives the real `govcode serve` through a run to a ready proposal, and shows the tree, diff and panel. 10/10 checks, in CI on every PR. Not yet tried on the site's VS Code build or a remote/SSH workspace |
| GOV-14 Classified hardening | GOV-28 spillage guard, GOV-29 secret scan | Done (PR #3) |
| | GOV-30 SIEM export | Done (PR #6) |
| | GOV-31 PIV/CAC signing (PKCS#11, site CA, hardware approvers) | Done (PR #17); tested with SoftHSM2 in CI; **physical CAC not yet tried** |
| | GOV-51, GOV-56, GOV-57 file tools: symlinks, conventions files, `create_file` overwrite | Done in v0.4.0 (PRs [#36](https://github.com/sandy-t-shelvan/govcode/pull/36), [#41](https://github.com/sandy-t-shelvan/govcode/pull/41), [#42](https://github.com/sandy-t-shelvan/govcode/pull/42)): read and edit rules apply to a link's target, `GOVCODE.md` loads through the jail, and overwrites honour edit rules |
| | GOV-58, GOV-65 proposal scans and binary content | Done in v0.4.0 (PRs [#43](https://github.com/sandy-t-shelvan/govcode/pull/43), [#50](https://github.com/sandy-t-shelvan/govcode/pull/50), [#51](https://github.com/sandy-t-shelvan/govcode/pull/51)): scans read binary diffs and `++ ` lines, and content with a NUL anywhere is neither shown nor proposed |
| | GOV-52 to GOV-55, GOV-66 tool-call text fallback | Done in v0.4.0 (PRs [#37](https://github.com/sandy-t-shelvan/govcode/pull/37) to [#40](https://github.com/sandy-t-shelvan/govcode/pull/40), [#52](https://github.com/sandy-t-shelvan/govcode/pull/52)): markup inside an argument no longer runs as a call, and one reply is read in one format only |
| | GOV-64 tool calls written as text | Done: a call recovered from model text runs only after a human approves it, and a headless run refuses it (SECURITY.md, known limitation 9) |
| | GOV-67 git filter attributes, GOV-68 CR-only line endings | Done: a proposal is blocked when a git filter applies to what it changes, and the spillage guard reads a lone CR as a line break |
| GOV-32 Classified deployment readiness | GOV-33 Devstral default + model-origin policy | Done (PR #7) |
| | GOV-34 SLSA v1 / in-toto build provenance | Done (PR #8) |
| | GOV-35 per-change AI evidence record | Done (PR #9) |
| | GOV-36 mandatory static analysis | Done (PR #10) |
| | GOV-38 refuse pickle-format weights, staging malware scan | Done (PR #11) |
| | GOV-37 `govcode ato` evidence package | Done (PR #12). STIG Viewer 3.8.1 opens the .cklb built from ASD STIG V6R5: 286 rules, statuses, finding details, auto-save, CKL export. SRG ID, legacy IDs, check reference and the CKL TARGET_KEY now match STIG Viewer's own checklists (GOV-74, PR #68) |
| | GOV-39 RHEL 8/9 RPM, SELinux module, FIPS and SELinux preflight | Done. Packaging (PR #16); STIG-hardened RHEL 9.9 (PR #60) and RHEL 8.10 hosts with FIPS and SELinux enforcing: signed RPMs install, `govcode verify` passes, two-person test 33/33 (DEPLOYMENT.md, "STIG-hardened RHEL 8 and 9"); RPMs in a signed SBOM (PR #61); sandbox on RHEL 8's bubblewrap 0.4 fixed |
| | GOV-70 llama.cpp unit on a STIG-hardened host | Done: RHEL 9.9, SELinux enforcing, fapolicyd; serves on loopback as a dynamic user, refuses an edited lock, a real task produced a ready proposal, no AVC (DEPLOYMENT.md §3) |
| | GOV-72 STIG host fixes in code | Done ([PR #67](https://github.com/sandy-t-shelvan/govcode/pull/67)): static `llama-server` in `stage-models.sh`, `deploy/fapolicyd/65-govcode.rules` in the RPM, and a `fapolicyd` line in `govcode verify` (WARN without the rule, PASS with it on the STIG RHEL 9 host) |
| | GOV-73 STIG host evidence in the ATO package | Done ([PR #66](https://github.com/sandy-t-shelvan/govcode/pull/66)): AC-6, SC-39, CM-7, SC-13 and new CM-6 record the RHEL 8.10/9.9 results; `govcode ato -host-scan` adds the OpenSCAP results |

## The 1-week proof
1. **Day 1–2:** stage Devstral-Small-2507 Q4_K_M (and Qwen3-Coder only if the AO grants an origin exception) on the low side, transfer it, run `govcode model verify`.
2. **Day 2:** install per DEPLOYMENT.md; `govcode verify` must be all PASS. Run `scripts/e2e/two-person.sh` on a scratch VM, and install the VSIX in VS Code.
3. **Day 3:** run `govcode eval` on Devstral (and Qwen3-Coder if excepted). Go/no-go: ≥ 95% valid tool calls and ≥ 7/10 tasks passed.
4. **Day 4:** `govcode ato` with the site's official ASD STIG XCCDF; hand the package to the ISSM.
5. **Day 4–5:** real tickets on the customer repository through plan → run → review → approve, from the CLI and from VS Code. Run `govcode audit verify` daily and confirm the events arrive in the SIEM.
