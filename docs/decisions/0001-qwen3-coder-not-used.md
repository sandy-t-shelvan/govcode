# 0001: Qwen3-Coder-30B-A3B is not used without an AO origin exception

- **Status:** Accepted
- **Date:** 2026-12-01
- **Jira:** [GOV-1](https://sandeeptssworkspace-35047491.atlassian.net/browse/GOV-1) (Phase 1 local model pipeline), [GOV-9](https://sandeeptssworkspace-35047491.atlassian.net/browse/GOV-9) (model staging), GOV-33 (Devstral default and model-origin policy)

## Decision

Devstral-Small-2507 (Mistral AI, France) is govcode's default model, and the only model we stage, evaluate or deploy.

Qwen3-Coder-30B-A3B-Instruct stays **supported in code** (pinned in `models/models.lock.json`, with the `qwen3_coder` tool-call parser), but **blocked by policy**. We do not stage, quantize, evaluate or serve it unless a site's Authorizing Official (AO) grants a written, time-limited origin exception for it.

## Why

- **Origin.** Qwen3-Coder is published by Alibaba Cloud, which is PRC origin. govcode's model-origin policy denies CN-origin models by default (`"denied_origins": ["CN"]`; see [SUPPLY_CHAIN.md](../SUPPLY_CHAIN.md#model-selection-and-origin-policy-for-the-ao)).
- **Law and direction of policy.** The FY2026 NDAA (§1532) bars DeepSeek from DoD use and contractors, and further restrictions on PRC-origin AI are in progress. govcode targets DoD and other classified environments, so a PRC-origin model can't be the default or be used without explicit authorization.
- **Only the AO can accept this risk.** Engineering, product owners and automation can't grant the exception. The AO is the official who accepts risk for the target system.

Both models are Apache-2.0, so licensing is not the issue; origin is.

## What would change this

A site AO issues a written exception, recorded in that site's policy as:

```json
"origin_exception": {
  "model_id": "qwen3-coder-30b-a3b",
  "authorized_by": "<name>, AO",
  "reference": "<memo reference>",
  "expires": "<YYYY-MM-DD>"
}
```

With an exception in place, preflight reports the model as WARN, and every task's audit entry records `model_origin` and the exception. The exception applies only to that site and only until it expires. Re-run `govcode eval` on the model before deploying it (see [EVAL.md](../EVAL.md)).

## Consequences

- No Qwen staging, quantization or evaluation results exist, and none should be produced without an exception. Qwen tasks in Jira stay labeled `needs-human` until an AO decision is linked.
- Devstral is the evaluated, deployable model: vLLM BF16 passed 29/30, llama.cpp Q4_K_M 27/30 and Ollama Q4_K_M 22/30, across three seeds ([EVAL.md](../EVAL.md)).
- Sites that need CPU-only inference lose Qwen's efficiency advantage (a mixture-of-experts model with about 3B parameters active per token). Devstral needs one 24 GB GPU.
- Automated agents working on this repo must treat Qwen work as blocked without a linked AO decision. The overnight autopilot did this on GOV-9 on 2026-12-01.
