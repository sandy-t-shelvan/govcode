# High-side deployment (ISSO / administrator)

This guide installs govcode for one repository on a closed network. Run every command as root unless it says otherwise. Paths match `deploy/policy.example.json`.

## 0. What crosses the boundary

Prepare both items on the low side, then transfer them through your approved cross-domain process or media-transfer procedure:

1. **Release directory** `govcode-<version>/`, built with `scripts/build-release.sh`. It contains the binary, `manifest.json` and its `.sig`, `sbom.cdx.json`, `aibom.cdx.json`, the model lock, `deploy/` and `docs/`.
2. **Staged model directory**, built with `scripts/stage-models.sh`. It contains `models.lock.json` and its `.sig`, `weights/*.gguf`, `SHA256SUMS` and its `.sig`, `aibom.cdx.json`, and the `Modelfile.*` files.

The two **public** keys (`release.pub`, `models.pub`) also cross. Their fingerprints are confirmed out of band, for example read aloud and checked against `govcode keygen`'s key id. Private keys never cross.

## 1. Verify before installing

```bash
sha256sum -c govcode-0.1.0/SHA256SUMS
```

```bash
govcode-0.1.0/bin/govcode attest verify -key /media/xfer/release.pub -bundle govcode-0.1.0/provenance.intoto.jsonl -subject govcode-0.1.0/bin/govcode
```

```bash
govcode-0.1.0/bin/govcode model verify -dir /media/xfer/models -key /media/xfer/models.pub
```

The check on transfer media is preliminary. `model verify` checks the lock signature and re-hashes the selected model's weight files, which takes several minutes for 18 GB. It selects the lock's default model unless you pass `--model ID`; run it once for each model you plan to load. Do not use that result in place of verification of the protected installed copy before import or launch.

## 2. Install

**Protect the model installation before verifying or using it, and throughout serving.** For either installation method below, install the model bundle in a location controlled by trusted administrators. Only they may write, rename, or replace the bundle contents or directories, including ancestor directories and symlinks and targets along the paths. Protect the separately provisioned model-signing public key and its path the same way. Give the server and untrusted users no write or rename access. Making files read-only is not sufficient if a parent directory permits replacement.

Copy `models.lock.json` and `models.lock.json.sig` together, unchanged. Provision the trusted public key separately at `/etc/govcode/trust/models.pub` (the launcher default), or point `GOVCODE_MODEL_KEY` to an administrator-controlled key outside the bundle. Confirm the key fingerprint out of band. If verification fails, restore the approved key and signed pair or re-stage and sign through the approved process. Do not bypass verification.

### RHEL 8 or 9: RPM (recommended)

Build the RPMs on a RHEL build host of the **same major version** as the target, with `rpm-build` and `selinux-policy-devel` installed:

```bash
GOVCODE_RPM_GPG_NAME="<site RPM signing key>" scripts/build-rpm.sh dist/govcode-0.1.0 dist/rpm release-signing.key
```

The script does not rebuild govcode. It packages the signed release binary unmodified (no strip, no debuginfo, no build-id), and fails unless the binary inside the RPM has the SHA-256 recorded in the signed manifest. Only the SELinux module is compiled, against the build host's policy.

`GOVCODE_RPM_GPG_NAME` signs the RPMs with your site's RPM key (`rpmsign --addsign`) before anything hashes them. Do not sign them afterwards: `rpmsign` changes the files, and the checksums and SBOM would no longer match. With the release key, `dist/rpm` also gets a signed `SHA256SUMS`, `sbom.cdx.json` (the release SBOM plus the RPMs) and `sbom.intoto.jsonl`, an SBOM attestation over the RPMs signed with the release key. Check each RPM on the transfer workstation before transfer:

```bash
govcode attest verify -key release.pub -bundle dist/rpm/sbom.intoto.jsonl -type sbom -subject dist/rpm/govcode-0.1.0-1.el9.x86_64.rpm
```

Then on the target, after importing the site RPM key (`rpm --import`):

```bash
dnf install ./govcode-0.1.0-1.el9.x86_64.rpm ./govcode-selinux-0.1.0-1.el9.noarch.rpm
```

```bash
rpm -V govcode govcode-selinux
```

The RPMs install:

| Package | Contents |
|---|---|
| `govcode` | `/usr/bin/govcode`; the signed manifest, provenance, SBOM, AI-BOM, deploy files and docs under `/usr/share/govcode`; site checks under `/usr/libexec/govcode/hooks`; `govcode-llamacpp.service` and `govcode-ollama.service` (installed, not enabled); `/etc/govcode/policy.json.example`; root-owned `/etc/govcode/{trust,keys}`; `/var/lib/govcode` (mode 2770, group `govcode`) with an **empty audit log already set `chattr +a`** |
| `govcode-selinux` | The SELinux policy module |
| `govcode-vscode` | The offline VSIX, under `/usr/share/govcode/vscode` |

Add proposers and approvers to the `govcode` group, and set `state_dir` to `/var/lib/govcode` and `audit.require_append_only` to `true`.

**User namespaces (bubblewrap).** The command sandbox needs unprivileged user namespaces. The RHEL 8 and RHEL 9 STIGs include a rule that disables them (`user.max_user_namespaces = 0`) unless the system has a documented need. OpenSCAP reports the RHEL 9 rule but does not change the value, so set it yourself either way. You have two choices:

- Document the need and set the value, for example in `/etc/sysctl.d/90-govcode.conf`:

  ```
  user.max_user_namespaces = 1024
  ```

  Then run `sysctl --system`. Record the deviation and its justification in the SSP: the sandbox is the control that keeps model-written commands away from the network, `$HOME` and other repositories.
- Keep the STIG value. Then `sandbox.mode: required` makes govcode refuse to run, which is the correct fail-safe. `best-effort` would run commands unsandboxed and record `sandbox=none`, which is not acceptable for classified use.

The SELinux module labels `/etc/govcode` as `govcode_conf_t` (read-only for `user_t` and `staff_t`) and `/var/lib/govcode` as `govcode_var_lib_t`. Point `trust.release_manifest` at `/usr/share/govcode/manifest.json` and `trust.release_provenance` at `/usr/share/govcode/provenance.intoto.jsonl`.

On a STIG-hardened host set `"host": {"require_fips": true, "require_selinux": true}`. govcode then refuses to start unless kernel FIPS mode is on (`fips-mode-setup --check`), the binary is a FIPS-mode release build, and SELinux is enforcing.

### STIG-hardened RHEL 8 and 9

Tested on RHEL 9.9 and RHEL 8.10 with the DISA STIG profile applied by OpenSCAP (`scap-security-guide` 0.1.83, profile `xccdf_org.ssgproject.content_profile_stig`), kernel FIPS mode on, SELinux enforcing, and fapolicyd (2.0.1 on RHEL 9, 1.3.2 on RHEL 8) in its default deny-by-default configuration (GOV-39). On each, with the settings below, RPMs built on that host install, `rpm -V` is clean, `govcode verify` passes with `require_fips` and `require_selinux`, `scripts/e2e/two-person.sh` passes 33/33, and govcode caused no SELinux (AVC) denials.

**RHEL 8 needs govcode 0.4.2 or later.** RHEL 8 ships bubblewrap 0.4.0, which lacks the `--clearenv` option that earlier releases passed, so every sandboxed command failed (`bwrap: Unknown option --clearenv`) while `govcode verify` still passed.

What the STIG changes for govcode:

- **Sign the RPMs.** The STIG sets `localpkg_gpgcheck=1`, so `dnf` refuses unsigned packages (`GPG check FAILED`). Build them with `GOVCODE_RPM_GPG_NAME` set (above) and import the site key's public half on the target (`rpm --import`).
- **Install from the RPM, not the tarball.** fapolicyd runs only files the RPM database knows, and `/home`, `/tmp` and `/dev/shm` are mounted `noexec`. A `govcode` binary copied from the release tarball is refused (`Operation not permitted`). Do the checks in section 1 on the transfer workstation.
- **Keep the repository and the state directory off `noexec` mounts.** The agent builds and runs tests in `<state_dir>/worktrees/`. Use `/srv/...` and `/var/lib/govcode` as in section 4, not `/home` or `/tmp`.
- **User namespaces.** See above. Tested: with `0`, `govcode verify` fails on `sandbox`; with `1024`, it passes.
- **Root's umask is 077.** Install trust material with explicit modes (`install -m 644`) as in sections 5 and 6; a file that `cp` creates is unreadable to developers.

**Scripting-language source files.** fapolicyd's default rules (`70-trusted-lang.rules`) refuse every non-root process any access to an untrusted file that libmagic classifies as Python, Perl, Ruby, JavaScript or a similar language (`%languages`), even reading it. govcode reads and edits repository files in its own process and git commits them, so both fail with `Operation not permitted` on such files (tested with a Python file; C sources are not affected). For the same reason a developer's `git init` fails copying git's sample hooks; use `git init --template=`. Allow govcode and git, and nothing else, to open these files in the repositories and the state directory. The RPM ships these rules as `/usr/share/govcode/deploy/fapolicyd/65-govcode.rules` but does not install them, because the repository roots are site-specific:

```bash
install -m 644 /usr/share/govcode/deploy/fapolicyd/65-govcode.rules /etc/fapolicyd/rules.d/
```

Add two lines for each repository root, as the file's comment shows. With the repository root of section 4, `/etc/fapolicyd/rules.d/65-govcode.rules` then allows:

```
allow perm=open exe=/usr/bin/govcode : dir=/srv/git/work/ ftype=%languages
allow perm=open exe=/usr/bin/git : dir=/srv/git/work/ ftype=%languages
allow perm=open exe=/usr/bin/govcode : dir=/var/lib/govcode/ ftype=%languages
allow perm=open exe=/usr/bin/git : dir=/var/lib/govcode/ ftype=%languages
```

Then run `fagenrules --load`. Tested on RHEL 8: govcode and git open the file; `cat` and `python3` run by the user are still refused. Tested on RHEL 9.9 with the shipped file (GOV-72): `govcode verify` run by a developer reported `fapolicyd` WARN before the rules were loaded and PASS after, and `cat` was still refused. `govcode verify` checks this as `fapolicyd`: it opens a Python file in the state directory, reports WARN with this fix if fapolicyd refuses it, and SKIP if fapolicyd is not running. Run it as a developer: the default rules let root open these files with any trusted program. A state directory other than `/var/lib/govcode` needs its own two lines. When you test fapolicyd changes, wait for `Starting to listen for events` in its log: `systemctl is-active` reports it active slightly earlier, and nothing is checked in between.

**fapolicyd and the sandbox.** With the default configuration (both versions tested), fapolicyd does not see files opened or run inside the govcode sandbox: it watches the host's mount points, and bubblewrap gives each command its own. A program the model builds in a worktree therefore runs under the sandbox's controls (no network, read-only system directories, only the worktree writable), not under fapolicyd's allowlist. Outside the sandbox fapolicyd still applies: it refused a tampered copy of govcode before govcode's own manifest check ran. Record this in the SSP.

Do **not** set `allow_filesystem_mark = 1` in `/etc/fapolicyd/fapolicyd.conf` to extend fapolicyd into the sandbox. With fapolicyd 2.0.1 and `/usr` on its own file system, files opened through bubblewrap's mounts were reported under the wrong path (`/bin/bash` for `/usr/bin/bash`), judged untrusted, and the decision was cached for the file: after one sandboxed command, non-root users could not start `bash` until fapolicyd was restarted, and agent builds failed.

**Rules that still fail.** After `oscap xccdf eval --remediate` and a reboot, fresh scans scored 95.3% (RHEL 9) and 92.9% (RHEL 8) with these failures. None comes from the govcode RPMs.

| Rule | Reason | Who fixes it |
|---|---|---|
| `sysctl_user_max_user_namespaces_no_remediation` | The govcode sandbox needs user namespaces | Documented deviation (above) |
| `partition_for_var_log`, `partition_for_var_log_audit`, `partition_for_var_tmp` | Disk layout of the cloud test image | Site: partition at install |
| `grub2_password`, `grub2_admin_username` (RHEL 8: `grub2_uefi_password`, `grub2_uefi_admin_username`), `accounts_authorized_local_users`, `selinux_context_elevation_for_sudo`, `sssd_enable_certmap`, `network_configure_name_resolution`; RHEL 8 also `chronyd_server_directive`, `set_firewalld_default_zone` | Need site values: boot password, user list, sudo roles, CAC mapping, a second DNS server, time servers, firewall zone | Site |
| `aide_scan_notification`, `postfix_prevent_unrestricted_relay`, `configure_usbguard_auditbackend` | The remediation installed AIDE, postfix and USBGuard after checking these rules | Site; a second remediation pass should fix them (not tried) |
| `file_permission_user_init_files_root`; RHEL 8 also `dir_perms_world_writable_sticky_bits`, `accounts_password_all_shadowed_sha512` | Dotfiles of the test users that `two-person.sh` creates; a probe directory left by the test; the cloud admin account (not investigated) | Test host only |

**Acceptance test on a STIG host.** As root on a disposable host with the RPMs installed and `gcc` and `make` present (the test task is C):

```bash
mkdir -p /srv/govcode-e2e && GOVCODE_E2E_DIR=/srv/govcode-e2e GOVCODE_E2E_BIN=/usr/bin/govcode GOVCODE_E2E_HOST=1 bash scripts/e2e/two-person.sh govcode-0.4.1 release.key
```

The variables move the workspace off `/tmp`, use the RPM-installed binary, and add the FIPS and SELinux requirements to the test policy. If you harden a cloud VM to repeat this, give the admin user a password and add it to `wheel` first: the STIG removes cloud-init's passwordless `sudo` entry.

### Any Linux: tarball

```bash
install -d -m 755 /opt/govcode /opt/govcode/bin /opt/govcode/models /etc/govcode/trust /etc/govcode/keys
```

```bash
install -m 755 govcode-0.1.0/bin/govcode /opt/govcode/bin/govcode && ln -sf /opt/govcode/bin/govcode /usr/local/bin/govcode
```

```bash
install -m 644 govcode-0.1.0/manifest.json govcode-0.1.0/manifest.json.sig /opt/govcode/
```

```bash
install -m 644 /media/xfer/release.pub /media/xfer/models.pub /etc/govcode/trust/
```

```bash
cp -r /media/xfer/models/. /opt/govcode/models/ && chmod -R a=rX /opt/govcode/models
```

`a=rX` leaves the models readable by everyone and writable by no one. Set the modes explicitly: under the root umask of 077 that STIG-hardened hosts use, `cp` leaves files only root can read, and the model server's dynamic user then fails with `lstat /opt/govcode/models: permission denied`.

System dependencies (listed in the SBOM): `git` ≥ 2.38, `bubblewrap`, `bash`, the model server, and your compilers (gcc/g++, GNAT, GnuCOBOL, gfortran). bubblewrap needs unprivileged user namespaces (`sysctl kernel.unprivileged_userns_clone=1` on Debian-family systems; on RHEL check `user.max_user_namespaces`). If the policy has `read_file` deny or ask rules, bubblewrap must also support `--args` and `--remount-ro`, which govcode uses to hide protected files from commands (SECURITY.md §2a). `govcode verify` reports this as `sandbox hiding` (it must be PASS). On a bubblewrap without them, commands are refused rather than run with protected files visible. On the site host, confirm with `bwrap --help | grep -E -- '--args|--remount-ro'`.

## 3. Model server (llama.cpp or vLLM, loopback only; Ollama optional)

Serve Devstral with **llama.cpp** or **vLLM**. On the same Devstral-Small-2507 weights, llama.cpp passed 27 of 30 eval tasks and vLLM (BF16) 29 of 30, against 22 of 30 for Ollama, and changing Ollama's samplers did not close the gap ([EVAL.md](EVAL.md#devstral-small-2507-q4_k_m-on-gpu-ollama-gov-10)). Both start through a launcher that verifies the signed model lock first. Ollama stays supported as an option, below.

### llama.cpp (default)

Install `llama-server` (the tag pinned in `deploy/llamacpp/serve.sh`) and `jq` on the host. Build `llama-server` as one static binary; with llama.cpp's default shared libraries it depends on files in the build directory:

```bash
cmake -S llama.cpp -B build -DGGML_NATIVE=OFF -DLLAMA_CURL=OFF -DLLAMA_USE_PREBUILT_UI=OFF -DLLAMA_BUILD_UI=OFF -DBUILD_SHARED_LIBS=OFF && cmake --build build -j --target llama-server && install -m 755 build/bin/llama-server /usr/local/bin/
```

 The RPM installs `govcode-llamacpp.service`, not enabled; from the tarball, copy `deploy/` to `/usr/share/govcode/deploy` and the unit to `/etc/systemd/system/`.

```bash
systemctl daemon-reload && systemctl enable --now govcode-llamacpp
```

```bash
curl -s http://127.0.0.1:8080/v1/models
```

The unit runs `deploy/llamacpp/serve.sh`, so the server starts only after `govcode model verify` accepts the signed lock, its signature and every pinned file, with the key at `/etc/govcode/trust/models.pub`. If the lock was edited, the signature is missing or the key is not there, the unit fails and nothing is served. It binds `127.0.0.1:8080` only, runs as a dynamic unprivileged user, clears the proxy variables and may talk only to loopback (`IPAddressDeny=any`). Site settings go in the root-owned `/etc/govcode/llamacpp.env`:

```bash
GOVCODE_MODEL_DIR=/opt/govcode/models
GOVCODE_MODEL_ID=devstral-small-24b
GOVCODE_LLAMACPP_TUNING=--gpu-layers 99
```

Port 8080 on loopback must be free: the launcher does not take another port, and the unit fails with `couldn't bind HTTP server socket` if another server holds it. `llama-server` has no API key, so any local user or process on the host can query the model on that port; keep other users off the model host, as for Ollama.

The model directory and the key must be readable by other users, and writable only by administrators. For a GPU, the dynamic user needs access to the device nodes; where they are restricted to a group, add `SupplementaryGroups=video render` in a drop-in.

**On a STIG-hardened host** (RHEL 9.9 with SELinux enforcing and fapolicyd, GOV-70) the unit starts, verifies the lock, serves on loopback and refuses an edited lock, with no SELinux denials. fapolicyd does not check the programs it starts: the unit's hardening (`ProtectSystem=strict`, `PrivateTmp`) gives it its own mounts, as bubblewrap does for commands. A `llama-server` built from source is not in the RPM database, so it runs under the unit while fapolicyd refuses it to users outside. Record it as an approved exception: install it from a site-signed RPM, or add it to the trust database:

```bash
fapolicyd-cli --file add /usr/local/bin/llama-server && fapolicyd-cli --update
```

In the policy, set `model.backend` to `openai` and `model.endpoint` to `http://127.0.0.1:8080/v1`, as `deploy/policy.example.json` does, and leave the Ollama-only `model.verify_digest` off. This policy setting does not affect the launcher signature check.

### vLLM

Run `deploy/vllm/serve.sh <staged_dir> <model-id>` under your own service manager, and set `model.endpoint` to `http://127.0.0.1:8000/v1`. No unit is shipped: vLLM lives in a site-managed Python environment.

### Both launchers

Use the launchers with the protected installed bundle. The launcher performs the final verification of the signed lock and pinned files immediately before starting the server on `127.0.0.1`. Neither launcher starts if the trusted public key is missing or unreadable, or if the detached signature is missing or invalid. Even a whitespace edit that leaves the JSON valid invalidates the signature. The launchers do not enforce filesystem ownership, prevent changes after verification, or attest an independently started server. Stop serving before replacing the bundle and restart through the verified launcher.

The launchers accept only hardware-tuning options after the model ID: `--tensor-parallel-size N` and `--gpu-memory-utilization FRACTION` for vLLM; `--gpu-layers N` (`-ngl`) and `--threads N` (`-t`) for llama.cpp. Model paths, templates, context length, and network binding cannot be overridden through trailing arguments. The verified model paths for both launchers, and the llama.cpp template path if present, must be absolute, valid UTF-8, and free of control characters. Spaces are supported.

From a source checkout with `jq` installed, run `bash scripts/e2e/model-launch.sh /path/to/built/govcode` to test both launchers with the built CLI and stub servers. No GPU or model download is needed.

- **vLLM** serves the first-party safetensors, not the GGUF. Stage with `GOVCODE_STAGE_UPSTREAM=1` so they land in `weights/<model-id>/`. `govcode model verify` then checks every file there against the lock and refuses any file the lock does not list, because vLLM loads weight files from that directory by pattern. `deploy/vllm/serve.sh` runs it with `-upstream`, so a staging without those files fails instead of passing. The serving host also needs a C compiler and the Python headers (`gcc` and `python3-devel` on RHEL). Triton compiles a small CUDA driver shim at startup and fails with `Python.h: No such file or directory` without them.
- **llama.cpp** requires exactly one pinned, unsplit little-endian GGUF v2 or v3 (up to 64 MiB for the header and metadata check). Split GGUF filenames, split metadata, and multi-file artifacts are unsupported. The launcher uses the chat template pinned in the lock (`serve.llamacpp_chat_template`) instead of the one embedded in the GGUF. Devstral-Small-2507's first-party GGUF embeds a template with no tool support, so the model never calls a tool. `serve.sh` also sets `-np 1`, so the single session gets the whole `num_ctx`.

### Ollama (optional)

Ollama scored lower on the same weights (see above), and its daemon starts independently of govcode's launcher check. Use it where the site already runs it. Set `model.backend` to `ollama`, `model.endpoint` to `http://127.0.0.1:11434` and `model.verify_digest` to `true`.

```bash
install -m 644 govcode-0.1.0/deploy/ollama/govcode-ollama.service /etc/systemd/system/ollama.service && systemctl daemon-reload && systemctl enable --now ollama
```

Before importing into Ollama, verify the protected installed copy for the exact model to be imported. The command checks files pinned in the signed lock; it does not authenticate the bundle's root `Modelfile.*`. Use a Modelfile separately approved by your administrator, protect it from modification or replacement, and ensure it references the verified weights.

```bash
govcode model verify -dir /opt/govcode/models -model devstral-small-24b -key /etc/govcode/trust/models.pub &&
  (cd /opt/govcode/models && sudo -u ollama ollama create govcode-devstral:24b-q4km -f Modelfile.devstral-small-24b)
```

```bash
curl -s http://127.0.0.1:11434/api/tags
```

The service starts a loopback-only Ollama daemon independently of Govcode. Strict Ollama policies require `model.verify_digest: true`. With that setting, Govcode preflight must verify the lock signature against `trust.model_keys` and select the model before querying the daemon. Omit `model.served_name` or set it to the exact signed `serve.ollama_name`. Preflight fails if it cannot establish that trust or if Ollama does not report the pinned `serve.ollama_manifest_digest` for the signed name. Inference uses the same endpoint and signed model name as preflight, without following redirects. This checks only what the daemon reports at preflight; it does not attest the daemon or prevent daemon replacement or later tag changes. Restrict write access to the Ollama model store and do not re-import or retag models while Govcode is running. For a digest mismatch, check the staged weights, Modelfile, and Ollama version rather than editing the signed lock.

`num_ctx` is set in three places, and all three must agree: the Modelfile (`PARAMETER num_ctx 32768`), the lock (`serve.num_ctx`), and the policy (`model.num_ctx`). govcode also sends `num_ctx` on every request through Ollama's native `/api/chat` endpoint (the `/v1` OpenAI shim ignores it), and refuses to start if the policy and the lock disagree.

### Hardware

Hardware for a 32k context at Q4_K_M:

| Model | Weights | KV cache (32k, fp16) | Fits |
|---|---|---|---|
| Qwen3-Coder-30B-A3B (MoE, 3B active) | 18.6 GB | ~3 GB | one 24 GB GPU (tight) or 48 GB; usable on CPU with ≥ 32 GB RAM because only 3B parameters are active per token |
| Devstral-Small-2507 (24B dense) | 14.3 GB | ~5 GB | one 24 GB GPU |

## 4. Repository, users and shared state

Proposers and approvers share the repository and the state directory through a group. Nobody else gets access, and nothing is world-readable: the state is classified at the level of the code.

```bash
groupadd govcode-radar && usermod -aG govcode-radar jdoe && usermod -aG govcode-radar asmith && usermod -aG govcode-radar dev1
```

```bash
git -C /srv/git/work/radar-fw config core.sharedRepository group && chgrp -R govcode-radar /srv/git/work/radar-fw && chmod -R g+rwX,o-rwx /srv/git/work/radar-fw
```

```bash
install -d -m 2770 -g govcode-radar /var/lib/govcode/radar-fw /var/lib/govcode/radar-fw/audit
```

```bash
install -m 660 -g govcode-radar /dev/null /var/lib/govcode/radar-fw/audit/log.jsonl && chattr +a /var/lib/govcode/radar-fw/audit/log.jsonl
```

`chattr +a` means that even the file's owner can only append; only root can remove the flag. With `audit.require_append_only: true`, govcode refuses to run if the flag is missing. Back the log up to WORM media on your normal schedule. Its objects directory (`audit/objects/`) holds the full content and must be backed up too.

### Large repositories

Measured on the Linux 6.6.60 source (81,798 files, 1.5 GB tree, 546 MB `.git`) on 4 vCPU, with a replayed model so that only govcode's own cost is timed (`scripts/scale/run.sh`, GOV-42):

| Step | Time |
|---|---|
| Run setup: isolated worktree checkout of the whole tree | 7 s idle, up to 32 s with the model server busy on the same CPUs; once per run (disk-bound git checkout) |
| `list_files` (all, or `**/*.c`) | 0.5–0.7 s |
| `search` broad (`static`, 790,344 matches, 150 shown) | 1.6 s |
| `search` narrow (with a glob or path) | 0.1–0.5 s |
| `outline` / `read_file` on a 12,000-line C file | < 0.05 s |
| `edit_file`, including the rewind checkpoint | 0.4 s |
| Proposal (diff, signing, audit) | 0.4 s |

Peak memory was about 400 MB, mostly the git processes. Every run checks out its own worktree, so allow free disk of about one working-tree size per concurrent run, and put the state directory on the same filesystem as the repository.

## 5. Keys

Each user generates their own key, and the private half never leaves their home directory:

```bash
govcode keygen
```

Run that command as the user, not as root. The user then gives `~/.config/govcode/signing.pub` to the ISSO, who installs it as root:

```bash
install -m 644 /tmp/jdoe-signing.pub /etc/govcode/keys/jdoe.pub
```

The keyring trusts `<user>.pub` only if the file is owned by root or by that user's own uid, and is not group- or world-writable. That ownership binding is what stops one person from signing as another. To rotate a key, add `jdoe.2.pub`; once old entries no longer need verifying, remove the old file.

**PIV/CAC (recommended for approvers).** Each user writes `~/.config/govcode/signer.json`, naming the PKCS#11 module and the card's signature key (see SECURITY.md §5a). The user then runs:

```bash
govcode keygen --register
```

With a card configured, this registers the card's certificate instead of generating a key. In strict deployments, the ISSO installs that certificate as `/etc/govcode/keys/<user>.pub` instead. Set `trust.user_ca` to the site's CA bundle and `require_hardware_approver: true`. Then only CA-issued certificates are trusted, and approvals must be signed on a card.

## 6. Policy

```bash
install -m 644 -o root -g root govcode-0.1.0/deploy/policy.example.json /etc/govcode/policy.json
```

Edit `repo_root`, `state_dir`, `approvers`, `classification`, the test command and the allowlist. In strict mode govcode refuses a policy that is not root-owned or that is group- or world-writable, so a developer cannot add themselves as an approver. Unknown fields are rejected, so a typo cannot silently disable a control.

## 7. Acceptance

As a developer, and then as an approver:

```bash
cd /srv/git/work/radar-fw && govcode verify
```

Every line must read PASS. Then run one proposal through to approval, and finish with:

```bash
govcode audit verify
```

For a full scripted acceptance test with three users, use `scripts/e2e/two-person.sh` on a **disposable** VM; it creates OS users. It passes 33/33 in CI on every change (against a signed release, with bubblewrap and a `chattr +a` log). Run it again on the site host as part of site acceptance, because CI does not have your kernel, SELinux policy or FIPS mode.
