# GOV-50: Devstral on Ollama, paired sampler test

## Setup

- Govcode at `26cc06a`, built with Go 1.27.4 (`go build -o "$RUN/bin/govcode" ./cmd/govcode`). Ubuntu 22.04.5, Intel Core i9-14900K, RTX PRO 6000 Blackwell Max-Q Workstation Edition, NVIDIA driver 580.95.05, g++ 11.4.0, GnuCOBOL 3.1.2.0 and bubblewrap 0.6.1.
- Ollama v0.40.16 (`d63b7026`), official `ollama-linux-amd64.tar.zst`, SHA-256 `87bfafb2acbc89b2e6a1be0a9043de6aa75fb450696f86bc426e65fc448f788d`, checked against the release checksum and asset metadata before extraction.
- Same first-party GGUF in both arms: `Devstral-Small-2507-Q4_K_M.gguf`, 14,333,915,904 bytes, SHA-256 `1bcc2b1b7b7ea3168ba2dbe782432c464f2240598bd193930122c41b117c1796`, from `mistralai/Devstral-Small-2507_gguf` at `ee2f0c00c5c86862f471fbf533268cf01b80d4a6`. Verified the size, digest and GGUF magic before import.
- Ollama and govcode ran in the same `unshare -Urn` namespace with only `lo` enabled (`ip link set lo up`). Ollama used a private home and model store, `OLLAMA_HOST=127.0.0.1:11434`, `OLLAMA_NO_CLOUD=1`, `OLLAMA_KV_CACHE_TYPE=f16`, and `OLLAMA_NUM_PARALLEL=1`.
- `govcode eval -backend oracle -only 04,09` passed 2/2 before testing either model.

## Import the two models

With the verified GGUF beside the copied Modelfiles, and the private Ollama instance running:

```bash
cp deploy/ollama/Modelfile.devstral-small-24b "$MF/control"
{ printf 'PARAMETER top_p 0.95\nPARAMETER min_p 0.05\n'; cat "$MF/control"; } > "$MF/candidate"
ollama create govcode-devstral:24b-q4km -f "$MF/control"
ollama create gov50-devstral:sampler -f "$MF/candidate"
```

`/api/tags` returned `72998df848f8f75a0925b86a45368bb72a19d96411589645b2ea9764aa9a2e1e` for the control (matches the lock) and `efae4a17f104885f40111152b1795ab246f6983609420453db6b2cdcce119280` for the scratch tag. `/api/show` confirmed identical templates and model metadata, and no parameter differences other than the two sampler overrides. The govcode native Ollama request sets context, output cap, temperature and seed but does not override `top_p` or `min_p`. The shared GPU runner logged 41/41 layers offloaded, `n_ctx=32768` and f16 K and V caches.

## Run the comparison

For seed 42 use control then candidate; for seed 1 reverse that order; for seed 2 use control then candidate again. Set `model` to the corresponding tag, `seed` to the seed, and `dest` to a fresh report directory (`control/seed-<seed>` or `candidate/seed-<seed>`). Use a private `TMPDIR`; govcode creates a fresh task repo for each run.

```bash
"$RUN/bin/govcode" eval -backend ollama -endpoint http://127.0.0.1:11434 \
  -model "$model" -tasks eval/tasks -only 04-cpp-auto-ptr,09-cobol-perform-varying \
  -seed "$seed" -num-ctx 32768 -temperature 0.15 -max-tokens 4096 -max-turns 30 \
  -o "$dest"
```

Score the hidden checker (`results[].passed`), not `finish` or tool-call validity. Each arm must have six complete, non-skipped cases with no infrastructure errors. The candidate needs at least 5/6 to trigger a production Modelfile change, re-staging and the full three-seed eval. Compare against this VM’s paired control; historical Ollama and llama.cpp results are context, not controls for this run.
