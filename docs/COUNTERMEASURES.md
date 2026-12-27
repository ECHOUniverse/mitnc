# Practical Deployment Notes for `MITNC-1.1`

This document covers practical, zero-dependency deployment steps and legal/operational boundaries for projects adopting `MITNC-1.1`. It does not modify the `LICENSE` text and is not legal advice.

## 1. Preserve Existing Rights and Attribution

- Apply `MITNC-1.1` only to original work you own or have written contributor consent to license.
- **Never overwrite or strip upstream licenses or SPDX headers** (`MIT`, `Apache-2.0`, `BSD`, `GPL`, etc.) in third-party, vendored, or forked files.
- Keep `LICENSE` at the repository root and place the two-line header only in files governed by `MITNC-1.1`:

```text
SPDX-License-Identifier: LicenseRef-MITNC-1.1
Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
```

## 2. Publish Machine-Readable TDM Reservations

For self-hosted websites, documentation portals, registries, or file releases, pair `LICENSE` with machine-readable Text and Data Mining (TDM) opt-out signals (relevant to EU Directive 2019/790 Art. 4(3) and EU AI Act Art. 53(1)(c)):

1. Serve [`templates/tdmrep.json`](../templates/tdmrep.json) at `https://<your-domain>/.well-known/tdmrep.json` (an opt-out manifest following the W3C Community Group [TDMRep specification](https://www.w3.org/2022/tdmrep/); optional `tdm-policy` may point to your project's own license URL).
2. Emit the HTTP response header `TDM-Reservation: 1` on self-hosted HTML, raw files, and API downloads.
3. **Verify live deployment** rather than only committing the file to Git:

```bash
curl -fsSI https://<your-domain>/ | grep -i tdm-reservation
curl -fsS https://<your-domain>/.well-known/tdmrep.json
```

> **Scope note:** TDMRep is a W3C Community Group specification rather than a formal W3C Standard, and statutory TDM exceptions (such as EU CDSM Art. 3 research exceptions or EU Software Directive 2009/24/EC Art. 5(3) observation/testing rights) remain governed by applicable law.

## 3. Understand Independent Hosting-Platform Grants and Process Data

- **Hosting-platform terms:** Accepting a public code forge's Terms of Service can grant that platform independent rights that a repository `LICENSE` cannot retroactively revoke (for example, GitHub's April 27, 2026 Terms of Service Section D.4 grants AI/ML training-related rights on public repositories, separate from individual AI-feature opt-outs).
- **Copyright license vs. explicit contract:** Anonymous `git clone` establishes copyright-license boundaries, not click-through contractual privity. For flagship datasets, benchmarks, model weights, or private evaluation suites where stronger contractual teeth are required, distribute through an authenticated click-through gate or separate signed data/execution agreement.
- **Separate public code from development process assets:** You do not need to delay or withhold public bug fixes to protect high-value engineering context. Publish final source code and fixes normally, while keeping private debugging trajectories, failed-patch histories, reproducible test environments, and local agent memory in local-first workflows outside public forge logs and consumer-tier AI services that default to training retention.

## 4. Preserve Release Provenance and Evidentiary Boundaries

- **Sign actual release artifacts:** If you want verifiable release timestamps and origin integrity, bind signatures to the actual released archive/commit (for example via [Sigstore](https://www.sigstore.dev/) with [in-toto](https://github.com/in-toto/attestation) / [SLSA](https://slsa.dev/) provenance statements) rather than signing standalone hashes detached from the delivered files.
- **Record timeline facts separately:** Public mirrors and third-party dataset archives complicate timing attribution. Preserve verifiable records of `t_publish`, release tags, authorized distribution channels, and any written notices delivered under `MITNC-1.1` § 2(e).
- **Distinguish exposure signals from legal proof:** Neither zero-tooling header canaries nor experimental statistical probes alone prove direct crawl path, post-exclusion timing (§ 2(e)), or infringement—treat them strictly as an investigative starting point, not standalone courtroom evidence.
