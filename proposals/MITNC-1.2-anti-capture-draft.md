# Proposal: `MITNC-1.2` Anti-Laundering, Input-Side CMI & Consumer-Capture Amendments

**Status:** Draft proposal (does **not** modify the released `MITNC-1.1` `LICENSE` or frozen `versions/MITNC-1.0/LICENSE`).  
**Companion technical guide:** [`docs/COUNTERMEASURES.md`](../docs/COUNTERMEASURES.md)

## Motivation

`MITNC-1.1` successfully generalized `MITNC-1.0` from a named-entity exclusion into a conduct-based **No Capture** framework targeting Asymmetric Research Restriction (§ 2(a)(i)) and Asymmetric VIP Gating (§ 2(a)(ii)).

However, recent technical practices and 2026 appellate rulings expose four concrete gaps that sophisticated AI labs can exploit to continue capturing public and developer-contributed corpora:

1. **Five-Channel Extraction & Laundering Loopholes (§ 2(c)):** Modern training pipelines increasingly bypass naive "train on source text" prohibitions via (a) AST/IR/bytecode gradient extraction, (b) LLM-based identifier renaming, rewriting, and cross-language translation (e.g., Python → Rust), (c) **Execution-Oracle / RLVR verification harvesting** (running a repository's compiler constraints, assertions, benchmarks, or test suites as reward functions $R(x, y)$ or rejection-sampling filters without placing source text into cross-entropy loss), (d) multi-hop teacher/reward/judge distillation (logits, CoT traces, DPO/RLHF preference pairs), and (e) persistent compiled KV-cache or commercial closed vector-index materialization.
2. **Output-Side vs. Input-Side CMI Enforcement (§ 1):** In *Doe v. GitHub, Inc.* (9th Cir. Sept. 16, 2026), output-side DMCA § 1202(b) claims failed because generated outputs were not identical copies, whereas breach-of-contract claims survived and the input-side CMI removal theory was forfeited on appeal. In *Raw Story Media, Inc. v. OpenAI, Inc.* (2d Cir. Dec. 4, 2026), plaintiffs established Article III standing on an **input-side text-extraction** CMI removal theory. Explicitly enumerating machine-readable TDM manifests (`/.well-known/tdmrep.json`), SPDX/TDM headers, and AST-entangled runtime provenance symbols (`__cmi_provenance__`) as CMI—and framing extraction boundaries as contractual conditions precedent—directly strengthens enforceability.
3. **Consumer Default-Training Capture & Asymmetric Lockout (§ 2(a)(iii)):** Capturing labs do not only restrict research or VIP-gate frontier tiers; they also default paid consumer plans and developer CLI/IDE sessions into multi-year training retention (including implicit telemetry such as thumbs up/down and edit acceptance) while imposing opaque automated terminations without verifiable cause, prorated refunds, or complete session exports.
4. **Ephemeral Inference Safe Harbor Ambiguity (§ 2(d)):** Clarifies that transient session inference for an independent user excludes implicit feedback telemetry and cannot be invoked by a service whose consumer tier defaults to training retention.

---

## Proposed Targeted Amendments (Relative to `MITNC-1.1`)

### 1. Section 1 — Input-Side AST-Entangled CMI, TDM Manifests & Contractual Conditions

Strengthen the notice/CMI and Covered Artifact language in Section 1:

> **1. NOTICE, CMI, AND FLOW-DOWN.** Every copy or substantial portion of the Work must keep the above copyright notice, this entire license (including Sections 1 and 2), the SPDX identifier, any machine-readable text-and-data-mining reservation manifest (including `/.well-known/tdmrep.json` or HTTP `TDM-Reservation` metadata), and any attribution, cryptographic provenance commitment, or runtime rights-management symbol (such as module-level `__cmi_provenance__` metadata) that the author links to or embeds in the Work. Where protected as copyright management information (17 U.S.C. § 1202(c)) or electronic rights-management information, none of it may be stripped, filtered, omitted, or altered in any copying, scraping, text extraction, tokenization, AST preprocessing, ingestion, dataset curation, or distribution. To the extent permitted by applicable law—and independently as an express contractual condition precedent to any license grant hereunder—"Covered Artifact" means the Work, any substantial portion or direct modification of it, and any dataset, synthetic training corpus, translated or rewritten corpus, benchmark, verifier trace, or fine-tuned weights incorporating or derived from it (not independent third-party material or unrelated end-user applications in ordinary commerce). Redistributed or sublicensed Covered Artifacts remain subject to this license. Grants under this license to Excluded Parties are void.

### 2. Section 2(a)(iii) — Consumer Data Capture & Asymmetric Lockout Trigger

Add a third conduct-based trigger to Section 2(a) (subject to the same Controlled Group scope, Safe Harbors in § 2(b), and 30-day verifiable exit ramp in § 2(e)):

> **(iii) Asymmetric Consumer Data Capture or Unilateral Lockout:** (1) defaults paid individual, consumer, or developer CLI/IDE accounts to retaining prompts, code, completions, or implicit feedback telemetry (including ratings, acceptance signals, or edit diffs) for model training or evaluation without affirmative opt-in; or (2) enforces blanket geographic/nationality-based exclusions or automated account terminations against paying non-abusive users without disclosing verifiable grounds, providing full export of user-authored session data, and issuing a prorated refund of prepaid fees (except where strictly required by binding law or sanctions under Section 2(b)(iii)).

### 3. Section 2(c) — Five-Dimensional Covered Extraction & Anti-Laundering Boundaries

Expand Section 2(c) to close all five technical laundering channels explicitly:

> **(c) Excluded Uses and Covered Extraction.** All reservable rights—including all text and data mining rights under EU Directive 2019/790 Art. 4(3), EU AI Act Art. 53(1)(c), and equivalent laws worldwide—are reserved against any Excluded Party, and any crawler, pipeline, harness, model, or service run by or for one. Without limitation, "Excluded Uses" includes any of the following five channels of Covered Extraction, whether performed during pretraining, post-training, SFT, LoRA/adapter tuning, reinforcement learning, or offline data curation:
> 1. **Direct Parametric Gradient Absorption:** ingesting any Covered Artifact—or its tokenized sequence, AST, intermediate representation (IR), or bytecode—to compute loss functions, gradients, evolutionary updates, or any parameter-updating signal;
> 2. **Synthetic Rewriting and Cross-Language Laundering:** using automated transforms or auxiliary models to rename identifiers, refactor control flow, summarize, or translate a Covered Artifact across programming or natural languages to produce synthetic training, evaluation, or alignment corpora;
> 3. **Execution-Oracle and Verifier RLVR Distillation:** executing or relying upon a Covered Artifact's compiler constraints, type rules, assertions, benchmarks, or test suites as a reinforcement-learning reward function, rejection-sampling filter, or verification oracle to score, filter, or optimize model trajectories, even where the Covered Artifact's source text is omitted from cross-entropy loss;
> 4. **Multi-Hop Distillation and Preference Transfer:** using any model, reward model, or automated judge trained or reinforced via clauses (1)–(3) to train or align downstream models via output logits, chain-of-thought trajectories, or preference pairs (DPO/RLHF); and
> 5. **Persistent Representation Materialization:** compiling or embedding a Covered Artifact into persistent KV-cache snapshots or non-public commercial retrieval/vector indices served to third parties.

### 4. Section 2(d) — Strict ZDR & Implicit Telemetry Clarification

Clarify the independent-user ephemeral-inference carve-out in Section 2(d):

> Notwithstanding any other provision of this license, an independent non-Excluded licensee may send any Covered Artifact to a third-party AI service for its own non-Excluded purposes **solely** where that service enforces strict Zero Data Retention (ZDR) for that session: ephemeral session-scoped inference, transient prompt caching, and legally required security/abuse logging strictly for that licensee (transient tokenized caches need not retain notices). No right is granted to that service—regardless of its terms of service—to retain the Covered Artifact, outputs derived from it, or implicit interaction telemetry (including ratings, completion acceptance rates, or local edit diffs) for training, evaluation, benchmarking, distillation, or cross-tenant caching. Any consumer or subscription tier that defaults to retaining user sessions for training or evaluation cannot claim this carve-out.

---

## Compatibility & Migration Notes

- **Non-breaking:** Existing `MITNC-1.1` repositories remain governed by `MITNC-1.1`. If adopted by maintainers, `versions/MITNC-1.1/LICENSE` should be frozen alongside `versions/MITNC-1.0/LICENSE` before tagging `v1.2`.
- **Safe Harbors & Cure Preserved:** All safe harbors in `MITNC-1.1` § 2(b)—including releasing unrestricted open weights (§ 2(b)(i))—and the 30-day publicly verifiable cure exit ramp (§ 2(e)) remain intact.
- **Not legal advice:** Provided as a community drafting proposal for maintainer and counsel review.
