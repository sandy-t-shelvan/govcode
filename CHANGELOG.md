# Changelog

## Unreleased

### Fixes
- The `.cklb` checklist from `govcode ato -stig` carries each rule's SRG ID, legacy IDs and check reference, and the STIG's reference identifier, as STIG Viewer 3 writes them. Before, STIG Viewer 3 showed "No SRG ID" on every rule, had no legacy IDs and exported an empty CKL `TARGET_KEY`. Checked with STIG Viewer 3.8.1 and ASD STIG V6R5 (GOV-74).

### Behaviour changes
- `scripts/stage-models.sh` builds `llama-server` static, as DEPLOYMENT.md already did: the shared-library build loads its libraries from the build tree, so the installed binary alone fails (GOV-72).

### Additions
- `govcode verify` reports `fapolicyd`: where fapolicyd runs, it checks that govcode can open a scripting-language file in the state directory and warns with the fix when fapolicyd refuses it. Run it as a developer; root passes regardless. Never fatal (GOV-72).
- `deploy/fapolicyd/65-govcode.rules` ships in the RPM under `/usr/share/govcode/deploy/fapolicyd/`. It lets govcode and git, and nothing else, open scripting-language files in the state directory; add the repository roots and install it into `/etc/fapolicyd/rules.d/` (GOV-72).
- `govcode ato -host-scan <file>` adds the host's OpenSCAP results (`oscap xccdf eval --results`) to the package as `host/host-scan.json`: benchmark, profile, score, result counts and failing rules. Addresses and other target facts are left out (GOV-73).
- The ATO controls record the STIG host results: user namespaces as a documented STIG deviation (AC-6, SC-39), what fapolicyd does not cover and the rules govcode needs (SC-39, CM-7), FIPS and SELinux tested (SC-13), and a new CM-6 Configuration Settings control; the catalog has 25 controls (GOV-73).
- `scripts/e2e/demo-replay.sh` runs the DEMO.md walkthrough with a scripted loopback model instead of a model server; CI runs it on every push (GOV-75).

## 0.4.2 (2026-12-22)

A fix that lets the command sandbox run on RHEL 8, the RPMs in a signed SBOM, and the first runs on STIG-hardened RHEL 8 and 9 hosts, including the llama.cpp model server (GOV-39, GOV-70).

**Signing.** This tag ships no signed artifacts. Build and sign it on the site's controlled build host with the site release key (docs/SUPPLY_CHAIN.md):

    scripts/build-release.sh 0.4.2 /secure/release.key

The build is reproducible, so `bin/govcode` must match the SHA-256 recorded for this tag in the tag message.

**Upgrade notes.** On RHEL 8, earlier releases could not run any sandboxed command; use 0.4.2 there. Build RPMs with `GOVCODE_RPM_GPG_NAME` set instead of running `rpmsign` afterwards, and check each RPM against `sbom.intoto.jsonl`. On a STIG-hardened host, follow DEPLOYMENT.md, "STIG-hardened RHEL 8 and 9": it lists the fapolicyd, user-namespace, file-mode and mount settings govcode needs. Policies are not changed.

### Fixes
- The command sandbox runs on RHEL 8. Its bubblewrap 0.4.0 has no `--clearenv`, which govcode passed on every command, so every sandboxed command failed there while `govcode verify` passed. govcode now starts bubblewrap with an empty environment instead; the command still sees only the variables govcode sets (GOV-39).

### Behaviour changes
- `scripts/build-rpm.sh` signs the RPMs with the site key when `GOVCODE_RPM_GPG_NAME` is set, before it hashes them. Signing afterwards, as the docs said before, changed the files and broke `SHA256SUMS` (GOV-39).

### Additions
- The RPMs are in a signed SBOM: with the release key, `scripts/build-rpm.sh` writes `sbom.cdx.json` (the release SBOM plus the RPMs) and `sbom.intoto.jsonl`; check each RPM with `govcode attest verify -type sbom`. New `govcode sbom -rpm` and `govcode attest sbom`, which refuses a file the SBOM does not list (GOV-39).
- `scripts/e2e/two-person.sh` runs on STIG hosts: `GOVCODE_E2E_DIR`, `GOVCODE_E2E_BIN` and `GOVCODE_E2E_HOST` move the workspace off `noexec` `/tmp`, use the RPM binary and require FIPS and SELinux; it also sets its own umask and accepts a fapolicyd refusal of the tampered binary (GOV-39).

### Tested and documented
- STIG-hardened RHEL 9.9 and RHEL 8.10 hosts (DISA STIG via OpenSCAP, FIPS mode, SELinux enforcing, fapolicyd): RPMs built on each host install, `govcode verify` passes, the two-person test passes 33/33, and govcode causes no SELinux denials. DEPLOYMENT.md, "STIG-hardened RHEL 8 and 9", lists what the STIG changes for govcode; a fapolicyd rule so govcode and git can open Python, Perl and other scripting-language sources, which the default rules refuse to non-root users; why fapolicyd does not cover the sandbox and why `allow_filesystem_mark = 1` must not be used; and the STIG rules that still fail (GOV-39).
- The llama.cpp unit on the STIG-hardened RHEL 9 host: it serves on loopback, refuses an edited lock, and a real task produced a ready proposal, with no SELinux denials. DEPLOYMENT.md: build `llama-server` static, set model file modes explicitly (`chmod -R a=rX`; a root umask of 077 left them unreadable to the server), and record a source-built `llama-server` in fapolicyd's trust database (GOV-70).

## 0.4.1 (2026-12-21)

Three more security fixes (GOV-64, GOV-67, GOV-68), llama.cpp as the default model server behind the verified launcher (GOV-60), and the first run of the pinned Devstral model through that unit (GOV-59).

**Signing.** This tag ships no signed artifacts. Build and sign it on the site's controlled build host with the site release key (docs/SUPPLY_CHAIN.md):

    scripts/build-release.sh 0.4.1 /secure/release.key

The build is reproducible, so `bin/govcode` must match the SHA-256 recorded for this tag in the tag message.

**Upgrade notes.** A model server that writes tool calls as text now prompts on every call, and a headless run refuses them: check `govcode model smoke` reports `parsed=native`. Proposals that change git-filtered files (Git LFS, git-crypt) or `.gitattributes` in such a repository are blocked. Existing policies are not changed; new example and development policies point at llama.cpp on `127.0.0.1:8080`. See Behaviour changes.

### Security fixes
- A tool call recovered from the model's text, instead of the server's structured tool-call field, runs only after a human approves it, whatever the permission rules allow. Qwen3-Coder's XML format has no escaping, so markup inside an argument could run a second allowlisted command or set `overwrite` on a `create_file` (GOV-64).
- The spillage guard treats a lone carriage return, and the other Unicode line separators, as a line break. A bare banner line or a portion mark after one was not at a line start, so `read_file`, `search`, edit diffs and the proposal scan missed it in files with classic Mac line endings (GOV-68).
- A proposal is `blocked` when a git filter attribute applies to a file it changes, or when it changes a `.gitattributes` file while a filter applies to any tracked file. `git add` runs a clean filter (git-lfs, git-crypt) on such files, so the commit held a pointer or ciphertext that the spillage and secret scans could not read (GOV-67).

### Behaviour changes
- Text-recovered tool calls prompt the user (CLI and VS Code), and a run with nobody attached refuses them and asks the model again. A server that sends structured tool calls is not affected; `parsed=fallback-*` in `govcode eval` shows when a server does not (GOV-64).
- In a repository that already uses git filters (for example Git LFS), proposals that change filtered files or any `.gitattributes` are blocked; make those changes outside govcode (GOV-67).
- `deploy/policy.example.json` now uses llama.cpp (`model.backend: openai`, `http://127.0.0.1:8080/v1`) instead of Ollama. Existing policies are not changed (GOV-60).
- `govcode init` writes a development policy for llama.cpp (`model.backend: openai`, `http://127.0.0.1:8080/v1`, served name `devstral-small-24b`) instead of Ollama, matching the example policy (GOV-59, GOV-60).

### Additions
- `deploy/llamacpp/govcode-llamacpp.service`: a loopback-only systemd unit that starts llama.cpp through the verified launcher, so nothing is served when the signed model lock is missing or changed. The RPM installs it next to the Ollama unit, not enabled. docs/DEPLOYMENT.md section 3 now leads with llama.cpp and vLLM; Ollama is optional (GOV-60).
- CI checks both model-server units with `systemd-analyze verify` (`scripts/ci/verify-units.sh`).
- docs/DEMO.md: the commands for a short demonstration, with output from a real run of Devstral on llama.cpp through `govcode-llamacpp.service` (GOV-59).
- docs/EVAL.md: Devstral-Small-2507 Q4_K_M on CPU via llama.cpp, started by the systemd unit (GOV-59).

## 0.4.0 (2026-12-20)

Security release: fixes to the file tools, the proposal scans and the tool-call text fallback (GOV-51 to GOV-58, GOV-65, GOV-66), Go 1.27.5 (GOV-63), and model servers that verify the signed model lock before they start (GOV-49).

**Signing.** This tag ships no signed artifacts. Build and sign it on the site's controlled build host with the site release key (docs/SUPPLY_CHAIN.md):

    scripts/build-release.sh 0.4.0 /secure/release.key

The build is reproducible, so `bin/govcode` must match the SHA-256 recorded for this tag in the tag message.

**Upgrade notes.** Go 1.27.5 is required to build. A proposal that adds or changes a binary file is now blocked, no file can be created under a path `read_file` rules deny, and launching vLLM or llama.cpp needs the model-signing public key. See Behaviour changes.

### Security fixes
- File tools apply read and edit rules to the file a symlink points at as well as to the link's own name. A link with an allowed name (`src/alias.h -> ../keys/creds.h`, or a linked directory) could read or edit a file the policy protects, or reach `.git` or `.govcode` (GOV-51).
- `GOVCODE.md` conventions files load through the path jail and `read_file` rules, and are opened without following a link. A sandboxed command could plant `sub/GOVCODE.md -> /any/host/file`, and the next `read_file` in that directory put the host file into the model's context (GOV-56).
- `create_file` with `overwrite=true` applies `edit_file` and `read_file` rules, so it can no longer replace a key or certificate those rules protect. It also no longer tells the model whether a read-protected file exists (GOV-57).
- The proposal's spillage and secret scans see content git shows as "Binary files differ": they read a `--text --no-textconv` diff. An added line starting with `++ ` is scanned instead of being taken for a file header (GOV-58).
- Content the scans cannot read, such as UTF-16 text (a NUL after every ASCII character), is no longer shown or proposed: `read_file`, `search`, conventions files and the proposal scans check for a NUL anywhere in the file, not only in git's first 8000 bytes (GOV-58, GOV-65).
- Go 1.27.5 fixes four reachable standard-library vulnerabilities in Go 1.27.4: GO-2026-7038, GO-2026-7049, GO-2026-7051 and GO-2026-7052 (GOV-63).
- `deploy/vllm/serve.sh` and `deploy/llamacpp/serve.sh` start a model only after `govcode model verify -key` checks the signed lock with a separately provisioned model-signing public key, and they launch with the settings from the verified lock. Strict Ollama policies require the model digest check (GOV-49).
- The fenced JSON tool-call fallback no longer ends a call at a code fence inside an argument. An edit whose text contained a markdown sample was applied with only the text before it, and a fenced call written in that sample could run (GOV-54).
- The Mistral tool-call fallback no longer splits a call on `[TOOL_CALLS]` inside its JSON arguments. An edit whose text contained that marker was dropped, and a truncated edit could run the command written inside the argument (`make` and `gcc` are allowlisted). This applies to both the `name[ARGS]{…}` and the `[{"name":…}]` forms (GOV-52).
- The Qwen3-Coder XML tool-call fallback refuses a reply whose call body is not a list of distinct parameters the tool has. A `</parameter>` inside a value used to apply an edit cut short or to a different path, and a `</function>` inside one let another parser run the call written after it. A recovered Qwen call with a parameter the tool does not have, or with a tag glued to text when its other tags are on their own lines (as Qwen3-Coder writes them), is now refused instead of having that parameter dropped or added (GOV-55). See docs/SECURITY.md, known limitation 9, for the case the parser cannot detect.
- The Hermes tool-call fallback reads each call's JSON with string boundaries, so a `</tool_call>` inside an argument no longer ends the call early or starts the call written after it, which could run an allowlisted command. A reply whose last `</tool_call>` was cut by the server's stop sequence is still read (GOV-53).
- The tool-call text fallback reads a reply in one format only: the one that starts first. Qwen XML needs no quotes, so it survived JSON escaping, and a Qwen call written inside a Mistral, Hermes, fenced-JSON or Granite call's arguments ran instead of that call. A reply that is one JSON object is read as that call only, so a fenced call inside it no longer runs when an unescaped quote breaks the object (GOV-66).
- Commands (`run_command`, `run_tests`, site hooks, analyzers) can no longer read files that `read_file` rules deny or ask for: such files are masked inside the sandbox, and git data is hidden while read rules exist, so history cannot reveal them (GOV-47). New policy fields `sandbox.expose` and `sandbox.expose_git` opt specific paths, or git, back in. Policies that use them do not load in v0.3.0.

### Behaviour changes
- A proposal that adds or changes a file containing a NUL byte (UTF-16 text, images, archives, office documents) is `blocked`: "binary content cannot be scanned for markings or secrets". Add such files outside govcode (GOV-58, GOV-65).
- `read_file` refuses a file with a NUL anywhere in it, `search` withholds matching lines that contain one, and a binary `GOVCODE.md` is not loaded (GOV-56, GOV-65).
- `create_file` checks `read_file` rules before it looks for an existing file, so no file can be created under a read-denied path. An ask rule still allows it once a human approves (GOV-57).
- The vLLM and llama.cpp launchers refuse to start without the model-signing public key, a valid lock signature, or with a lock edited after signing. docs/DEPLOYMENT.md covers provisioning the key (GOV-49).
- Building needs Go 1.27.5; `go.mod` makes older toolchains refuse (GOV-63).
- The tool-call text fallback no longer combines formats in one reply. A ```` ```json ```` fence, a JSON-led fence, or a `<function=NAME>` tag before a call in another format means that call is not recovered, and the model is asked again. Calls are read back to back from where the format starts, so a call after other text in the same reply is not recovered either. A fenced block is read as a call only when it is untagged or tagged `json` and its body starts with `{` or `[`; prose before the JSON inside the fence is no longer stripped (GOV-66).
- The Mistral text fallback tries the older `[TOOL_CALLS][{"name":…}]` form first, also when it follows whitespace, prose or a code fence. The `name[ARGS]{…}` scan stops at the first text that is not a call instead of searching for the next `[TOOL_CALLS]`, so `[TOOL_CALLS]x{…} then [TOOL_CALLS]read_file[ARGS]{…}` recovers no call (GOV-52).
- With read rules in the policy, git commands inside the sandbox fail unless `sandbox.expose_git: true`. The example policy no longer lists `run_command(git *)`.
- In `best-effort` sandbox mode without bubblewrap, commands are refused while read rules protect files.
- A directory the read rules protect as a whole (for example `keys/**`) appears empty and read-only to commands. Builds that write into such a directory need it in `sandbox.expose`.
- Hiding needs a bubblewrap with `--args` and `--remount-ro`; with an older one, commands are refused while read rules exist. `govcode verify` reports it as `sandbox hiding`.
- A proposal that changes a file read rules hide is `blocked` when the policy has analyzers or pre-proposal checks, since they run in the sandbox and cannot see it.

### Fixes
- llama.cpp now serves Devstral with tool calls. Its first-party GGUF embeds a chat template with no tool support, so `llama-server --jinja` dropped the tools and the model never called one. The lock pins a tool-capable template (`serve.llamacpp_chat_template`: path, size, sha256, source), `govcode model verify` checks it, and `deploy/llamacpp/serve.sh` passes it with `--chat-template-file`. A staged directory without that file now fails verification (GOV-10).
- `deploy/llamacpp/serve.sh` runs with `-np 1`, so the single session gets the whole `num_ctx` instead of a slot's share.
- Ollama now gets tool calls from Devstral. `deploy/ollama/Modelfile.devstral-small-24b` rendered calls in the old `[TOOL_CALLS][{"name":…}]` form, and Ollama builds its tool parser from that rendering. Devstral-Small-2507 writes `[TOOL_CALLS]name[ARGS]{…}`, so Ollama parsed none of its calls. The tool list also dropped out of the prompt after the first tool result. The Modelfile now uses the v11 format and lists the tools before the last user message. This changes the model's Ollama digest, so re-stage before deploying (GOV-10).
- The Mistral text fallback accepts `[TOOL_CALLS]name{…}` without `[ARGS]` when `name` is a known tool.
- `deploy/vllm/serve.sh` can load the pinned Devstral weights. It forced `--load-format mistral`, which reads `consolidated*.safetensors`, but the lock pins the Hugging Face-format shards (GOV-9).
- `scripts/stage-models.sh` verifies first-party upstream files for every model. For Devstral it used to fetch only the GGUF, so the shards were never checked against the lock. It also malware-scans everything it stages, and a rerun reuses files already staged instead of downloading them again.
- `govcode model verify` checks the upstream files staged for vLLM in `weights/<model-id>/`, and refuses any file there the lock does not list. With `-upstream`, which `deploy/vllm/serve.sh` passes, a staging with no upstream files fails verification instead of passing.
- `scripts/stage-models.sh`: a rerun without `GOVCODE_STAGE_UPSTREAM=1` keeps the vLLM files a previous run staged, an interrupted download resumes, and `SHA256SUMS` lists every staged file rather than only the GGUF.

### Additions
- `GOVCODE_STAGE_UPSTREAM=1` stages the verified safetensors for vLLM.
- docs/EVAL.md: Devstral-Small-2507 BF16 on vLLM, three seeds: 29/30 tasks passed, 100% valid tool calls (GOV-9).
- `govcode eval -seed` sets the sampling seed (default 42, as before).
- docs/EVAL.md: Devstral-Small-2507 Q4_K_M on an RTX PRO 6000 GPU via llama.cpp, three seeds: 27/30 tasks passed, 100% valid tool calls (GOV-10).
- `scripts/e2e/model-launch.sh` checks that both launchers refuse an unsigned or edited lock and a missing or untrusted key before the runtime starts (GOV-49).
- docs/results/gov-50-ollama-sampler: changing Ollama's `top_p` and `min_p` for Devstral did not close the gap to llama.cpp (0/6 on tasks 04 and 09 in both arms). Prefer llama.cpp or vLLM for Devstral (GOV-50).
- docs/decisions/0001-qwen3-coder-not-used.md: Qwen3-Coder is not used without a written, time-limited exception from the site's Authorizing Official, because of its origin (GOV-1).

### Known limitations
- Qwen3-Coder XML tool calls written as text have no escaping, so markup inside an argument can still read as further calls or parameters. docs/SECURITY.md, limitation 9; follow-up GOV-64. Devstral, the default model, uses the Mistral format.
- Clean filters set in a model-written `.gitattributes` (for example `filter=lfs`) and banner detection in files with CR-only line endings are not covered by the proposal scans yet.

## 0.3.0 (2026-11-19)

The first tagged release. Earlier builds (0.1.0, 0.2.0-rc1/rc2) were untagged development builds.

**Signing.** This tag ships no signed artifacts. Build and sign it on the site's controlled build host with the site release key (docs/SUPPLY_CHAIN.md):

    scripts/build-release.sh 0.3.0 /secure/release.key

The build is reproducible, so `bin/govcode` must match the SHA-256 recorded for this tag in the GitHub release notes / tag message.

### Security fixes
- `search` honors `read_file` ask rules: with no human attached, ask is deny; a human is asked once per file (#26).
- `search` spillage guard scans the file's own line instead of `path:lineno:text`, so `TOP SECRET` banners and `(TS)` portion marks are withheld; paths containing `:` are parsed correctly (GOV-45, #29).
- `outline`, `edit_file` and `list_files` honor `read_file` deny/ask rules; previously an edit could return a read-denied file's content in its diff (GOV-46, #31).
- Edit diffs and `git diff` output no longer return lines marked above the repository's level, including deleted `(TS)` lines (GOV-48, #30).
- A working directory inside a repository git cannot open is refused instead of silently falling back to the policy's repository (GOV-41, #21).

### Features
- PIV/CAC signing through PKCS#11, site CA trust, hardware-only approvers (GOV-31, #17).
- RHEL 8/9 RPMs, SELinux module, FIPS and SELinux preflight (GOV-39, #16).
- Resume interrupted runs; checkpoints and rewind (GOV-22, #14).
- `govcode ato` evidence package (GOV-37, #12); refusal of pickle-format weights and staging malware scan (GOV-38, #11); mandatory static analysis (GOV-36, #10); per-change AI evidence record (GOV-35, #9); signed SLSA v1 provenance (GOV-34, #8); model origin policy, Devstral default (GOV-33, #7).
- Streaming output and SIEM export (GOV-23/30, #6); VS Code extension, `serve --stdio`, offline VSIX (GOV-24–27, #5); plan mode, site hooks, project memory (GOV-19–21, #4).
- Per-model tool prompt and Granite tool-call parsing; invalid JSON escape repair; fenced JSON call lists (GOV-40, #20).
- Non-streamed model replies are accepted on streaming requests (GOV-41, #21).
- `search` streams output: a broad search on an 81,798-file repository dropped from 8.45 s to 1.6 s (GOV-42, #22).
- Eval report saved after every task, `-only` lists (GOV-40); turns with no reported token usage are counted, not recorded as 0 (GOV-44, #27).

### Testing
- Multi-user two-person e2e with real OS users, 33/33, in CI (GOV-41, #21).
- Extension tested inside a real VS Code 1.95.3, 10/10, in CI (GOV-43, #23).
- Large-repository scale test, `scripts/scale/run.sh` (GOV-42, #22).
- First real-model run, air-gapped on CPU: Granite-3.3-8B, 3/10 tasks, 97% valid tool calls; not a Devstral result (GOV-40, docs/EVAL.md).

### Known limitations
- Commands run by `run_command` can read files that `read_file` rules deny (GOV-47, decision pending). See docs/SECURITY.md, known limitation 7.
- Not yet done on target hardware: Devstral GPU eval (GOV-10), STIG-hardened RHEL host (GOV-39), physical CAC (GOV-31), STIG Viewer import (GOV-37).
