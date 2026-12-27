# Defense-in-Depth Anti-Capture Countermeasures for MITNC

Purely declarative opt-outs (`robots.txt`, `ai.txt`, and comment-only header canaries) are necessary legal notices, but they are weak on their own against asymmetric corpus capture. In practice, closed AI training pipelines bypass declarative signals through four channels:

1. **Scraper-as-a-Service & proxy rotation** that ignore `robots.txt` and switch to residential IP pools whenever a server returns HTTP `403`.
2. **Ingestion preprocessing & synthetic laundering** that strip source comments and license headers, rename local identifiers, rewrite or translate implementations via auxiliary LLMs, or harvest unit tests as reinforcement-learning verification oracles (RLVR) without placing source text into standard pretraining cross-entropy loss.
3. **Interactive consumer-tier data capture** where paid individual subscriptions or IDE/CLI transcripts default to multi-year training retention (including implicit feedback telemetry such as thumbs up/down and edit acceptance), paired with asymmetric opaque account termination.
4. **Black-box API opacity** where commercial inference endpoints omit token log-probabilities (`logprobs`), rendering grey-box membership inference (perplexity / Min-K%) unusable for external auditors.

This guide documents a **four-layer legal and technical defense architecture** designed to pair directly with `MITNC-1.1` (and the proposed `MITNC-1.2` legal tightening in [`proposals/MITNC-1.2-anti-capture-draft.md`](../proposals/MITNC-1.2-anti-capture-draft.md)).

> **Not legal advice:** Nothing in this document is legal advice. Enforcement strength varies by jurisdiction and case posture; consult qualified counsel before bringing claims.

---

## Architecture Overview

| Layer | Capture Vector Targeted | Core Mechanism | Practical Effect |
| --- | --- | --- | --- |
| **L1: Legal-Technical Coupling & Radioactive Provenance** | Unlicensed scraping, comment stripping, synthetic laundering, RLVR test harvesting | Three-lock legal coupling (`tdmrep.json` + AST-entangled `__cmi_provenance__` + contractual conditions) + 3-channel idempotent AST watermarking + Sigstore Rekor timestamps + logprob-free exact Binomial forensics | Creates a compliance dilemma ("strip CMI at ingestion vs. ingest rights notice & radioactive anchors") and enables low-cost coalition statistical auditing |
| **L2: Edge Active Defense & Open RLVR Commons** | Residential-proxy web scrapers and proprietary coding-agent RL feedback moats | TLS JA4 fingerprinting + WebCrypto PoW gating + HTTP `200` semantic tarpits; P2P open-weight verifiable trajectory sharing with anti-leeching reciprocity | Raises scraping/cleaning costs asymmetrically and breaks closed-lab monopolies over real coding/debug RLVR trajectories |
| **L3: Local Sovereign Context & Stateless-ALU Runtime** | Default consumer session retention (up to multi-year) and cloud workflow lock-in | Local-first project memory & task DAGs + local bidirectional AST identifier obfuscation + strict ZDR / open-weight API hot-failover | Strips proprietary semantics from untrusted consumer tiers and commoditizes cloud models into interchangeable stateless ALUs |
| **L4: Deterministic Boundary Safety & Verifiable Auditability** | "Black-box alignment" lock-in narratives and unappealable automated lockouts | OS-level deterministic capability tokens & pre-execution sandboxes; privacy-preserving `zkTLS` billing/termination attestations | Replaces opaque model censorship with auditable system-level security and creates verifiable accountability for unilateral lockouts |

---

## Layer 1: Legal-Technical Coupling & Radioactive Provenance

### 1.1 Three-Lock Legal Coupling ("Morton's Fork")

Rather than relying solely on contested output-side "derivative work" theories, Layer 1 combines three independent legal mechanisms:

| Legal Lock | Statutory / Doctrinal Anchor | Technical Coupling | Compliance Dilemma Created |
| --- | --- | --- | --- |
| **Lock 1: Machine-Readable TDM Opt-Out (EU Extraterritorial Compliance)** | EU Directive 2019/790 (CDSM) Art. 4(3); EU AI Act (Reg. (EU) 2024/1689) Art. 53(1)(c) & Recital 106 | Publish W3C [`/.well-known/tdmrep.json`](../templates/tdmrep.json) (`tdm-reservation: 1`), HTTP `tdm-reservation: 1` headers on self-hosted origins, and SPDX/TDM source headers | General-purpose AI providers placing models on the EU market must maintain a policy to identify and respect machine-readable Art. 4(3) opt-outs regardless of where training occurred |
| **Lock 2: Input-Side AST-Entangled CMI** | 17 U.S.C. § 1202(b)(1), § 1202(c) and equivalent rights-management laws | Embed a live runtime AST symbol `__cmi_provenance__ = (license_id, repo_id, "sha256:<C>")` alongside SPDX/TDM headers, instead of comment-only notices | In *Doe v. GitHub, Inc.* (9th Cir. Sept. 16, 2026), output-side § 1202(b) claims were rejected while the input theory was forfeited and contract claims proceeded; in *Raw Story Media, Inc. v. OpenAI, Inc.* (2d Cir. Dec. 4, 2026), input-side text-extraction CMI removal established Article III standing. Writing extraction logic to strip an AST symbol strengthens input-side removal arguments; leaving it intact retains both rights notice and commitment metadata |
| **Lock 3: Orthogonal Contractual Conditions** | Open-source / source-available license conditions precedent and breach-of-contract remedies | Preserve permissive MIT-style rights for ordinary software engineering while expressly closing all 5 extraction/laundering channels against Excluded Parties (see [`MITNC-1.2` draft](../proposals/MITNC-1.2-anti-capture-draft.md)) | Zero adoption friction for compliant developers and businesses, while closing loopholes around cross-language rewriting, RLVR test-suite oracles, multi-hop distillation, and compiled KV-caches |

### 1.2 Zero-Cost, Strictly Idempotent 3-Channel AST Watermarking

`MITNC-1.1`'s README rightly observes that comment-only canaries are fragile because preprocessing strips comments and low-frequency text rarely memorizes verbatim.

[`tools/mitnc_radioactive.py`](../tools/mitnc_radioactive.py) upgrades exposure provenance into a **zero-dependency, comment-preserving, strictly idempotent keyed AST formatter** ($W(W(D, K), K) = W(D, K)$) that runs in milliseconds in Git CI with zero LLM API cost.

Given an offline repository secret $K_{\text{priv}}$ stored only in CI secrets (never committed), each eligible AST site computes a transformation-invariant structural skeleton hash $h_i$ and derives a distribution-neutral keyed bit:

$$c_i = \operatorname{HMAC-SHA256}(K_{\text{priv}}, h_i) \bmod 2$$

Three orthogonal channels resist different stages of scraping and laundering:

- **Channel A — Symmetric AST Predicate Ordering (`A_SYM_COMPARE`):** Orients single-line symmetric equality checks between pure local variables and safe string/non-boolean integer literals as `var == CONST` ($c_i=0$) or `CONST == var` ($c_i=1$). Survives variable-renaming sanitizers that abstract locals into `v0, v1`.
- **Channel B — High-Entropy Local Lexical Synonyms (`B_LEXICAL_PAIR`):** Selects between natural engineering synonyms (`idx`/`index`, `buf`/`buffer`, `cfg`/`config`, `ctx`/`context`, `err`/`exc`, `res`/`result`, `num_items`/`item_count`, `tmp_val`/`temp_val`) strictly for **pure local variables**. Function signatures, keyword parameters, `global`/`nonlocal` bindings, imports, `except` bindings, closures, and scopes containing both synonyms are strictly excluded so public APIs/ABIs and semantics never drift.
- **Channel C — Test-Fixture Seed Micro-Invariants (`C_TEST_SEED`) & AST-Entangled CMI:** Anchors deterministic integer seeds (`seed`, `rng_seed`, `test_seed`) inside `test_*` functions to keyed integers in `[100_000, 999_999]`, surviving LLM implementation rewrites when an adversary retains tests for RLVR verification; simultaneously embeds `__cmi_provenance__` cleanly after any module docstring and `from __future__ import` statements with public commitment $C = \operatorname{SHA-256}(\text{RepoID} \parallel K_{\text{priv}})$.

#### Quick Start

```bash
export MITNC_SECRET_KEY="$(openssl rand -hex 32)"

# Apply idempotent radioactive AST watermarking + input-side CMI
python3 tools/mitnc_radioactive.py \
  --repo-id "org/my-repo" \
  --emit-commitment mitnc_commitment.txt \
  --emit-manifest mitnc_manifest_private.json \
  ./src ./tests

# Verify strict idempotency in CI (exits 0 on clean pass, 1 on drift)
python3 tools/mitnc_radioactive.py --repo-id "org/my-repo" --check ./src ./tests
```

Use [`templates/github-actions/mitnc-provenance.yml`](../templates/github-actions/mitnc-provenance.yml) to automate CI verification, `.well-known/tdmrep.json` emission, and **Sigstore Cosign / Rekor** transparency-log notarization of `mitnc_commitment.txt` on every release. Prior transparency-log timestamping eliminates the defense that an auditor chose $K_{\text{priv}}$ after inspecting model outputs.

### 1.3 Logprob-Free Exact Binomial Black-Box Forensics & Coalition Aggregation

Closed APIs typically withhold token log-probabilities. [`tools/mitnc_audit.py`](../tools/mitnc_audit.py) performs an **exact one-sided Binomial test** that requires only raw text completions (`temperature=0`, tools/web-search/RAG disabled, repository identifiers and headers stripped):

Let $V$ be the set of $m = |V|$ deduplicated binary anchors whose pre-committed release timestamp precedes the audited model and whose completion $\hat{y}_i$ falls in the equivalent pair $\{y_i^{(0)}, y_i^{(1)}\}$. Define the hit count:

$$T(K_{\text{priv}}) = \sum_{i \in V} \mathbb{I}\!\left[\hat{y}_i = y_i^{(c_i(K_{\text{priv}}))}\right]$$

**Null-hypothesis invariance to natural style bias:** Under $H_0$ (model outputs are independent of offline $K_{\text{priv}}$), fix any observed model output vector $\hat{y}$—even if the model naturally prefers `idx` over `index` 95% of the time ($p_i = 0.95$) and outputs are correlated across anchors. Because each deduplicated anchor bit $c_i(K_{\text{priv}})$ is PRF-derived uniformly from $\{0, 1\}$:

$$\mathbb{P}_{K_{\text{priv}}}\!\left(\hat{y}_i = y_i^{(c_i)} \mid \hat{y}_i \in \{y_i^{(0)}, y_i^{(1)}\}, H_0\right) = \frac{1}{2}$$

Thus $T \sim \operatorname{Binomial}(m, 0.5)$ exactly under $H_0$, yielding exact one-sided p-value:

$$p = \sum_{k=T}^{m} \binom{m}{k} 2^{-m}, \qquad Z = \frac{T - 0.5m}{0.5\sqrt{m}}$$

#### Coalition Aggregation Power

A single small repository may experience signal dilution inside a trillion-token pretraining mix. Pooling observations across a **coalition of MITNC repositories** scales $m$ linearly and amplifies weak residual shifts $\Delta = q - 0.5$:

| Audit Scenario | Valid Anchors ($m$) | Assumed Residual Shift ($\Delta$) | Expected Hits ($E[T]$) | $Z$-Score | Exact One-Sided $p$-Value |
| --- | ---: | ---: | ---: | ---: | ---: |
| Single core library (heavy scrape / fine-tune) | 400 | +0.125 ($q=0.625$) | 250 | 5.00 | `3.266e-07` |
| Single large project (pretraining dilution) | 1,600 | +0.065 ($q=0.565$) | 904 | 5.20 | `1.098e-07` |
| 50-repo coalition (deep distillation dilution) | 10,000 | +0.030 ($q=0.530$) | 5,300 | 6.00 | `1.038e-09` |

```bash
# Verify offline secret matches the published __cmi_provenance__ commitment
python3 tools/mitnc_audit.py verify-commitment --from-file src/module.py

# Score single-repo or multi-repo coalition observation files
python3 tools/mitnc_audit.py score repo1_obs.json repo2_obs.json ...

# Print sample-complexity benchmarks
python3 tools/mitnc_audit.py power-table
```

**Evidentiary boundary:** Consistent with `MITNC-1.1` README, a statistically significant exposure signal ($Z \ge 5.0$) combined with a pre-training Sigstore Rekor commitment is a strong, reproducible **starting point for regulatory inquiries** (e.g., EU AI Act Art. 53(1)(c)) or **discovery requests** (inspecting whether ingestion scripts stripped `__cmi_provenance__`), not standalone proof of direct crawl path vs. third-party mirroring or post-exclusion timing (§ 2(e)).

---

## Layer 2: Edge Active Defense & Open Verifiable Trajectory Commons

### 2.1 Self-Hosted Edge Countermeasures (Beyond HTTP `403`)

Returning HTTP `403 Forbidden` to identified AI crawlers often triggers immediate failover to residential proxy pools. Self-hosted documentation sites, registries, and archives should layer three asymmetric defenses alongside [`/.well-known/tdmrep.json`](../templates/tdmrep.json) and HTTP `TDM-Reservation: 1` headers:

1. **TLS Fingerprint + Lightweight PoW Gating:** Combine User-Agent / ASN rules with TLS JA4 handshake checks (flagging headless clients claiming modern browser User-Agents without matching TLS extensions) and lightweight WebCrypto proof-of-work challenges (negligible latency for human browsers; punitive CPU amplification for bulk crawlers).
2. **HTTP `200` Semantic Tarpits for Non-Compliant Crawlers:** Place hidden links disallowed by `robots.txt` and `tdmrep.json` that legitimate search engines and humans never follow. Crawlers that ignore opt-outs and enter the trap receive HTTP `200 OK` responses serving procedurally generated, syntactically plausible decoy pages—draining crawl budgets and increasing data-cleaning costs without tipping off proxy-rotation logic.
3. **Gated Distribution for Flagship Assets:** For high-value weights, benchmarks, or datasets, host behind authenticated license-acceptance gates to curb unauthenticated mirror scraping.

### 2.2 Neutralizing Proprietary RLVR Moats via Open Trajectory Commons

Frontier coding labs increasingly derive their post-training edge from **Reinforcement Learning with Verifiable Rewards (RLVR)** trajectories: real `problem → multi-step reasoning → compiler/test failure → fix → passing suite` traces harvested from paying developers.

Legal exclusion alone cannot eliminate that advantage unless open-weight ecosystems capture an equal or stronger feedback flywheel:

- **Opt-In Local Sanitized Trajectory Sharing:** Open-source coding agents and IDE extensions can locally strip proprietary domain identifiers (via AST normalization) while preserving generic debugging trajectories paired with objective compiler/test pass signals.
- **Anti-Leeching Reciprocity (BitTorrent-Style Tit-for-Tat):** License shared verifiable trajectory pools under `MITNC` / open-weight reciprocity terms so open-weight model coalitions receive continuous real-world RLVR fuel while closed, capturing labs are contractually and technically excluded.

---

## Layer 3: Local Sovereign Context & Stateless-ALU Runtime

Even when public repositories are well-defended, developers lose valuable proprietary code and reasoning traces whenever they work inside closed consumer subscriptions that default to extended training retention or lock project context inside cloud silos.

1. **Local-First State & Task DAGs:** Keep project knowledge bases, long-horizon conversation histories, prompt templates, and agent task DAGs in open local formats rather than proprietary cloud "Projects" containers.
2. **Strict Zero-Data-Retention (ZDR) & Open-Weight Routing:** Route routine coding and research tasks through local or self-hosted open-weight models and strict contractual ZDR commercial APIs (never default-training consumer plans), with instant multi-provider failover.
3. **Local Bidirectional AST Semantic Obfuscation:** When an independent user chooses to send code snippets to an untrusted remote model for ephemeral assistance under `MITNC-1.1` § 2(d), a local proxy can strip proprietary comments/docstrings and map domain-specific identifiers to ephemeral symbolic tokens (e.g., `Sym_8a2f`) outbound, restoring them locally in the response stream. Even unauthorized retention then captures only a domain-stripped syntactic shell.
4. **Stateless-ALU Boundary:** Treating remote models as interchangeable, stateless arithmetic/inference units eliminates switching costs and removes the economic leverage behind opaque consumer lockouts.

---

## Layer 4: Deterministic Boundary Safety & Verifiable Auditability

1. **Deterministic System Sandboxes Over Probabilistic Alignment Theater:** Security-sensitive engineering and enterprise deployments should enforce boundaries at the operating-system and runtime layer—using deterministic pre-execution hooks, least-privilege capability tokens, network egress controls, and verifiable sandboxes—rather than relying on opaque, probabilistic vendor censorship that simultaneously degrades lawful research and fails against targeted prompt injection.
2. **Cryptographic `zkTLS` Accountability for Asymmetric Lockouts:** When vendors enforce opaque automated account terminations without verifiable cause, prorated refunds, or complete session export, affected users can use zero-knowledge TLS (`zkTLS`) proofs to attest—without revealing private prompts or credentials—to active paid billing, termination notice without disclosed evidence, and withheld refunds, enabling verifiable collective accountability under consumer protection, payment-network dispute rules, and data-protection regimes (such as GDPR Art. 17 & Art. 22).
