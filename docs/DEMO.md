# A short demonstration

The commands for a five-minute demonstration of govcode with the default model, and what each one shows. They were run for GOV-59 on 2026-12-21 against Devstral-Small-2507 Q4_K_M served by llama.cpp `b12447` through `govcode-llamacpp.service`, on a CPU-only host (see [EVAL.md](EVAL.md#devstral-small-2507-q4_k_m-on-cpu-llamacpp-through-the-systemd-unit-gov-59)). The output below is from that run, shortened.

The repository is a scratch copy of `eval/tasks/01-c-buffer-overflow/repo`: synthetic code with a `strcpy` that overruns a buffer. Nothing in it is real customer code. The policy is a development policy (`govcode init`, `trust.enforce=warn`); a site deployment uses a root-owned strict policy (DEPLOYMENT.md).

**Without a model server.** `bash scripts/e2e/demo-replay.sh /path/to/govcode` runs steps 3 to 5 on the same task, then approval (type `approve`) and `govcode evidence`, in a temporary directory. The model is `scripts/e2e/fake_model.py` on loopback replaying `scripts/e2e/session.json`, so it needs no GPU, model, root or extra OS users: only `git`, `bwrap`, `make`, `cc`, `python3` and `jq`. It is a replay, not inference; say so if you show it. CI runs it on every push.

## 1. The model server starts only with a verified lock

```bash
systemctl start govcode-llamacpp && systemctl is-active govcode-llamacpp
```

```
lock signature OK, key 5d3cf656eb785a9d
hashing …/weights/Devstral-Small-2507-Q4_K_M.gguf
hashing …/weights/devstral-small-24b.chat_template.jinja
active
```

Change one character of `models.lock.json` and start it again:

```
govcode: signature on …/models.lock.json does not verify against any trusted key
model verification failed; refusing to serve
failed
```

The same happens with the signature file removed, the trusted key removed, or one byte added to the chat template. No server process starts in any of these cases.

## 2. Preflight

```bash
govcode verify
```

```
  PASS  model lock signature  signed by 5d3cf656eb785a9d
  PASS  model format          GGUF/safetensors only
  PASS  num_ctx               32768
  PASS  sandbox               mode=best-effort
  PASS  signing key           file key 35ab58f45734a367 registered for azureuser
all preflight checks passed for /data/govcode/demo/repo
```

```bash
govcode model smoke
```

```
model devstral-small-24b num_ctx=32768  2.9s  prompt=87 out=16 tokens
tool call: read_file {"path": "src/PAYROLL.cbl"}  parsed=native  schema-valid=true
PASS
```

`parsed=native` matters: the server sends structured tool calls. A call the model writes as text would wait for a human approval (SECURITY.md, known limitation 9).

## 3. Run a task

```bash
govcode run "track_init() in track.c overruns the callsign buffer when the callsign is longer than 7 characters, corrupting the guard field. Fix it so long callsigns are truncated to CALLSIGN_LEN-1 characters and always NUL-terminated. Keep the code C89."
```

```
model devstral-small-24b (devstral-small-24b), num_ctx=32768, sandbox=true
  → list_files path=.
  → read_file path=track.h
  → read_file path=track.c
  → read_file path=test_01.c
  → update_plan
  → edit_file path=track.c
  → run_tests
  → read_file path=Makefile
  → finish

Proposal p20261221-082602-526170: ready
  branch govcode/proposal/p20261221-082602-526170 (c91683d896..ef16d82a76)
  files: track.c
  tests: make -s test runs=1 passed=true

Nothing has landed. A reviewer must run:
  govcode review p20261221-082602-526170
  govcode approve p20261221-082602-526170
```

This took 97 seconds on CPU: 9 tool calls, all structured, none failed. The target branch is unchanged (`git log -1 main` still shows the baseline commit).

## 4. Review the signed proposal

```bash
govcode review p20261221-082602-526170
```

```
Proposal   p20261221-082602-526170  [ready]
Proposer   azureuser(uid=1000)@…  (signature verified, key 35ab58f45734a367)
Model      devstral-small-24b (devstral-small-24b)
Tests      make -s test  runs=1  passed=true
Integrity  branch head and diff SHA-256 e821d23fcffcdad8… match the signed proposal
```

It then prints the diff and the audit trail of the run: every model response, tool call, permission decision, edit and test.

## 5. Verify the audit log

```bash
govcode audit verify
```

```
entries: 32   anchors checked: 0   actors: map[azureuser:32]
audit log verified: chain intact, all signatures valid, all anchors present
```

## 6. Approval is a different person's step

Do not approve the sample proposal yourself in a demonstration of the two-person rule. With `two_person_rule` on, `govcode approve` by the proposer is refused, and an approver types `approve` at a terminal. `scripts/e2e/two-person.sh` shows that flow with three real OS users, including the refusals and the tamper checks.
