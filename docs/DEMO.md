# Govcode demo rehearsal

Show one thing end to end: **a coding agent can propose a tested change, but a person decides what lands, and an assessor can verify what happened.**

## Rehearse the terminal segment

Use a Linux checkout (or a checkout in the Ubuntu WSL filesystem), Go 1.27.4, Git, bubblewrap with user namespaces, `make`, a C compiler, and Python 3. No downloaded model or GPU is required for the replay.

```bash
GOPROXY=off GOFLAGS=-mod=readonly go build -o /tmp/govcode-demo ./cmd/govcode
sudo bash scripts/e2e/demo-strict.sh /tmp/govcode-demo
```

Use an interactive terminal in a disposable Linux VM or Ubuntu WSL with root access, mount/network/hostname namespaces, and append-only inode support. Omit `sudo` if already root. The strict rehearsal uses a loopback-only network namespace, a synthetic hostname, and three distinct Linux UIDs with account records visible only inside a private mount namespace. Alice proposes; Govcode refuses both Alice and Carol; Bob reviews the signed diff. Type `approve` at Bob’s prompt to land the change and see audit and evidence verification. The scratch repo and keys are temporary. These are test identities and a locally signed test binary, not production credentials or a certified build.

If namespaces or append-only support aren't available, run `bash scripts/e2e/demo-replay.sh /tmp/govcode-demo` instead (`jq` required). Label that clip as a **single-user development policy** and use the separate CI result as two-person evidence. Redact the local username and hostname if you use that fallback.

For a separate signed-model preflight clip on the GOV-49 branch:

```bash
bash scripts/e2e/model-launch.sh /tmp/govcode-demo
```

This drives the real verifier through both launchers with synthetic weight files and stand-in runtimes. A signed lock allows the launch step; an edited lock is refused. It is not a live model-inference test.

## Recording outline (target: 4:45)

| Time | Show or say |
|---|---|
| 0:00–0:35 | **Problem:** legacy software needs maintenance in environments where source code cannot be sent to cloud services and changes need accountable review. **Solution:** Govcode separates a local coding agent's proposed change from the human decision to land it. |
| 0:35–1:15 | Explain the loopback model endpoint, isolated proposal worktree, sandboxed test execution, and signed audit trail. Label the strict clip **“Synthetic C fixture · scripted local model replay · strict two-person policy.”** |
| 1:15–2:45 | Show the invoice-total fix, passing tests, and `main` remaining unchanged. Point out why Alice and Carol cannot approve. Review the signed diff as Bob, type `approve`, and show audit and evidence verification. |
| 2:45–3:25 | Show verified model launch and refusal after the unsigned lock edit. Explain why hashing alone is not enough: the expected hashes must themselves come from a trusted signature. Label the runtime as a stand-in. |
| 3:25–4:10 | Show prior Devstral results: **29/30** for BF16 on vLLM and **27/30** for Q4_K_M on llama.cpp, across three seeds. These are staging-host task-checker passes, not live replay numbers or counts of approved changes. Link to the prior two-person acceptance test and disclose that STIG-hardened RHEL deployment with FIPS/SELinux is still unverified. |
| 4:10–4:45 | Propose a pilot on a representative unclassified codebase: measure test pass rate, time to review, and evidence completeness. State your actual pilot scope, pricing, and availability; do not invent them. |

## Evidence and submission checks

- [Evaluation setup and raw reports](EVAL.md): separate model precisions, backends, and prior hardware. Do not describe a loopback replay as live inference or proof of a disconnected production enclave.
- [Two-person CI acceptance run](https://github.com/sandy-t-shelvan/govcode/actions/runs/44806882705/job/136534553246): evidence for the tested commit, not certification of the demo environment.
- [RHEL deployment status](DEPLOYMENT.md): no claim of ATO, certification, accreditation, or readiness for classified use.
- [Tradewinds guidance](https://www.tradewindai.com/instructional-videos) and [SAM.gov open call](https://sam.gov/opp/3b22374d646240429d4dc754a23c20d0/view): check the current solicitation attachment and portal for exact duration, file format, required content, and your submission window before exporting or uploading.
- Review the final copy for secrets, private URLs or usernames, nonpublic customer data, and unsupported claims. Use only approved materials in the submission.
