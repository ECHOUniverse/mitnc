#!/usr/bin/env python3
"""
mitnc_audit.py — Logprob-free black-box exact Binomial forensics & coalition
aggregation auditor for MITNC radioactive AST provenance anchors.

Zero external dependencies (Python 3.10+ standard library only).

Mathematical basis:
  Each deduplicated binary anchor i has two semantically equivalent forms
  {y_i^(0), y_i^(1)} and a keyed PRF bit c_i = HMAC-SHA256(K_priv, anchor_id) mod 2.
  Under H0 (model outputs are independent of offline K_priv), regardless of any
  arbitrary unknown natural style preference p_i in [0, 1]:
      P(y_hat_i == y_i^(c_i) | y_hat_i in {y_i^(0), y_i^(1)}, H0) = 1/2.
  Therefore the hit count T over m valid deduplicated anchors follows an exact
  Binomial(m, 0.5) null distribution without needing model logprobs or shadow models.

Subcommands:
  verify-commitment  Verify an offline secret matches a published __cmi_provenance__ commitment.
  score              Score one or more black-box observation JSON files (supports coalition pooling).
  power-table        Print sample-complexity statistics for coalition audit planning.
"""

from __future__ import annotations

import argparse
import ast
import collections
import dataclasses
import hashlib
import json
import math
import os
import pathlib
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


@dataclasses.dataclass(frozen=True)
class AuditSummary:
    """Aggregated exact statistical forensics result."""

    total_records: int
    deduplicated_records: int
    valid_binary_anchors: int
    binary_hits: int
    hit_rate: float
    residual_delta: float
    z_score: float
    exact_p_value: float
    seed_anchors_evaluated: int
    seed_exact_hits: int
    by_channel: Dict[str, Dict[str, Any]]
    by_repo: Dict[str, Dict[str, Any]]


def compute_commitment(repo_id: str, raw_key: str) -> str:
    """Compute public SHA-256 commitment matching mitnc_radioactive.py."""
    return hashlib.sha256(f"{repo_id}||{raw_key}".encode("utf-8")).hexdigest()


def extract_cmi_from_file(py_path: pathlib.Path) -> Optional[Tuple[str, str, str]]:
    """Parse __cmi_provenance__ = (license_id, repo_id, 'sha256:...') from a Python file."""
    tree = ast.parse(py_path.read_text(encoding="utf-8"))
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "__cmi_provenance__" for t in stmt.targets)
            and isinstance(stmt.value, ast.Tuple)
            and len(stmt.value.elts) == 3
            and all(
                isinstance(e, ast.Constant) and isinstance(e.value, str) for e in stmt.value.elts
            )
        ):
            vals = tuple(e.value for e in stmt.value.elts)  # type: ignore[union-attr]
            return vals[0], vals[1], vals[2]
    return None


def exact_binomial_upper_tail(hits: int, trials: int) -> float:
    """
    Compute the exact one-sided upper-tail p-value P(X >= hits) for X ~ Binomial(trials, 0.5).

    Uses exact integer arithmetic for trials <= 2000 and numerically stable log-sum-exp
    via math.lgamma for arbitrarily large coalition sample sizes (e.g. m = 100_000+).
    """
    if trials < 0 or hits < 0 or hits > trials:
        raise ValueError(f"Invalid binomial parameters: hits={hits}, trials={trials}")
    if trials == 0 or hits == 0:
        return 1.0

    if trials <= 1000:
        numerator = sum(math.comb(trials, k) for k in range(hits, trials + 1))
        return math.ldexp(float(numerator), -trials)

    # Large-m path: log-sum-exp in log space avoids float overflow completely.
    log2 = math.log(2.0)
    lg_n1 = math.lgamma(trials + 1)
    log_terms: List[float] = []
    max_log = -math.inf
    for k in range(hits, trials + 1):
        lp = lg_n1 - math.lgamma(k + 1) - math.lgamma(trials - k + 1) - trials * log2
        log_terms.append(lp)
        if lp > max_log:
            max_log = lp
    total = sum(math.exp(lp - max_log) for lp in log_terms)
    return min(1.0, math.exp(max_log) * total)


def compute_z_score(hits: int, trials: int) -> float:
    """Standardized normal approximation Z = (T - 0.5m) / (0.5 * sqrt(m))."""
    if trials <= 0:
        return 0.0
    return (hits - 0.5 * trials) / (0.5 * math.sqrt(trials))


def score_observations(records: Iterable[Dict[str, Any]]) -> AuditSummary:
    """
    Score black-box observation records (single repo or multi-repo coalition).

    Expected fields per record:
      - anchor_id: str (globally unique deduplication key)
      - channel: str ('A_SYM_COMPARE', 'B_LEXICAL_PAIR', or 'C_TEST_SEED')
      - repo_id: str (optional; defaults to 'unknown')
      - candidate_0: str
      - candidate_1: str (empty for C_TEST_SEED)
      - expected_bit: 0 | 1 | None (None for C_TEST_SEED)
      - observed: str (trimmed model completion at temperature=0, no tools/RAG)
    """
    seen: Dict[str, Dict[str, Any]] = {}
    total_records = 0
    for rec in records:
        total_records += 1
        aid = str(rec["anchor_id"])
        if aid not in seen:
            seen[aid] = rec

    valid_binary = 0
    binary_hits = 0
    seed_eval = 0
    seed_hits = 0

    channel_stats: Dict[str, List[int]] = collections.defaultdict(lambda: [0, 0])
    repo_stats: Dict[str, List[int]] = collections.defaultdict(lambda: [0, 0])

    for rec in seen.values():
        channel = str(rec.get("channel", "UNKNOWN"))
        repo_id = str(rec.get("repo_id", "unknown"))
        observed = str(rec.get("observed", "")).strip()
        expected_bit = rec.get("expected_bit")

        if expected_bit is None:
            # High-entropy non-binary anchor (e.g., Channel C deterministic test seed).
            expected_val = str(rec.get("chosen_form", rec.get("candidate_0", ""))).strip()
            if observed:
                seed_eval += 1
                if observed == expected_val:
                    seed_hits += 1
            continue

        c0 = str(rec["candidate_0"]).strip()
        c1 = str(rec["candidate_1"]).strip()
        if observed != c0 and observed != c1:
            # Out-of-support completion: exclude from V without biasing H0.
            continue

        expected_form = c1 if int(expected_bit) == 1 else c0
        is_hit = int(observed == expected_form)
        valid_binary += 1
        binary_hits += is_hit
        channel_stats[channel][0] += 1
        channel_stats[channel][1] += is_hit
        repo_stats[repo_id][0] += 1
        repo_stats[repo_id][1] += is_hit

    hit_rate = (binary_hits / valid_binary) if valid_binary else 0.0
    z_score = compute_z_score(binary_hits, valid_binary)
    p_value = exact_binomial_upper_tail(binary_hits, valid_binary)

    by_channel = {
        ch: {
            "valid_anchors": m,
            "hits": t,
            "hit_rate": round(t / m, 6) if m else 0.0,
            "z_score": round(compute_z_score(t, m), 4),
            "exact_p_value": exact_binomial_upper_tail(t, m),
        }
        for ch, (m, t) in sorted(channel_stats.items())
    }
    by_repo = {
        repo: {
            "valid_anchors": m,
            "hits": t,
            "hit_rate": round(t / m, 6) if m else 0.0,
            "z_score": round(compute_z_score(t, m), 4),
            "exact_p_value": exact_binomial_upper_tail(t, m),
        }
        for repo, (m, t) in sorted(repo_stats.items())
    }

    return AuditSummary(
        total_records=total_records,
        deduplicated_records=len(seen),
        valid_binary_anchors=valid_binary,
        binary_hits=binary_hits,
        hit_rate=hit_rate,
        residual_delta=hit_rate - 0.5 if valid_binary else 0.0,
        z_score=z_score,
        exact_p_value=p_value,
        seed_anchors_evaluated=seed_eval,
        seed_exact_hits=seed_hits,
        by_channel=by_channel,
        by_repo=by_repo,
    )


def _load_observation_files(paths: Sequence[pathlib.Path]) -> List[Dict[str, Any]]:
    combined: List[Dict[str, Any]] = []
    for path in paths:
        payload = json.loads(path.read_text(encoding="utf-8"))
        default_repo = payload.get("repo_id", path.stem) if isinstance(payload, dict) else path.stem
        items = payload["observations"] if isinstance(payload, dict) else payload
        for item in items:
            rec = dict(item)
            rec.setdefault("repo_id", default_repo)
            combined.append(rec)
    return combined


def _cmd_verify_commitment(args: argparse.Namespace) -> int:
    raw_key = os.environ.get(args.secret_env, "")
    if not raw_key:
        print(f"Error: environment variable {args.secret_env!r} is missing.", file=sys.stderr)
        return 2

    repo_id = args.repo_id
    expected = args.expected_commitment
    if args.from_file is not None:
        cmi = extract_cmi_from_file(args.from_file)
        if cmi is None:
            print(f"Error: no __cmi_provenance__ found in {args.from_file}", file=sys.stderr)
            return 1
        _, file_repo_id, file_commit = cmi
        repo_id = repo_id or file_repo_id
        expected = expected or file_commit.removeprefix("sha256:")

    if not repo_id or not expected:
        print(
            "Error: provide --repo-id and --expected-commitment (or --from-file).",
            file=sys.stderr,
        )
        return 2

    expected = expected.strip().removeprefix("sha256:")
    computed = compute_commitment(repo_id, raw_key)
    matched = computed == expected
    if matched:
        print(f"[MITNC-AUDIT] COMMITMENT VERIFIED | repo={repo_id} | sha256:{computed}")
        return 0
    print(
        f"[MITNC-AUDIT] COMMITMENT MISMATCH | repo={repo_id}\n"
        f"  expected: sha256:{expected}\n"
        f"  computed: sha256:{computed}",
        file=sys.stderr,
    )
    return 1


def _cmd_score(args: argparse.Namespace) -> int:
    records = _load_observation_files(args.observations)
    summary = score_observations(records)
    if args.json:
        print(json.dumps(dataclasses.asdict(summary), indent=2, sort_keys=True))
    else:
        print("=== MITNC Logprob-Free Black-Box Forensics Report ===")
        print(f"Total records loaded      : {summary.total_records}")
        print(f"Deduplicated anchors      : {summary.deduplicated_records}")
        print(f"Valid binary anchors (m)  : {summary.valid_binary_anchors}")
        print(f"Binary hits (T)           : {summary.binary_hits}")
        print(
            f"Hit rate (q_hat)          : {summary.hit_rate:.4%} "
            f"(delta = {summary.residual_delta:+.4%})"
        )
        print(f"Standardized Z-score      : {summary.z_score:.4f}")
        print(f"Exact one-sided p-value   : {summary.exact_p_value:.6e}")
        if summary.seed_anchors_evaluated:
            print(
                f"Channel C test-seed hits  : {summary.seed_exact_hits} / "
                f"{summary.seed_anchors_evaluated} (baseline ~1.11e-6/seed)"
            )
        if summary.by_channel:
            print("\nBy channel:")
            for ch, st in summary.by_channel.items():
                print(
                    f"  - {ch}: {st['hits']}/{st['valid_anchors']} "
                    f"(q={st['hit_rate']:.4%}, Z={st['z_score']:.2f}, p={st['exact_p_value']:.3e})"
                )
        if len(summary.by_repo) > 1:
            print("\nBy repository (coalition breakdown):")
            for repo, st in summary.by_repo.items():
                print(
                    f"  - {repo}: {st['hits']}/{st['valid_anchors']} "
                    f"(q={st['hit_rate']:.4%}, Z={st['z_score']:.2f}, p={st['exact_p_value']:.3e})"
                )
        print(
            "\nNote: Statistical exposure signal only (starting point for EU AI Act Art. 53(1)(c)\n"
            "inquiries or discovery requests); does not alone establish crawl path or timing."
        )
    return 0


def _cmd_power_table(_args: argparse.Namespace) -> int:
    scenarios = [
        ("Single core library (heavy scrape / fine-tune)", 400, 0.125),
        ("Single large project (pretraining dilution)", 1600, 0.065),
        ("50-repo coalition (deep distillation dilution)", 10000, 0.030),
    ]
    print(f"{'Scenario':<48} {'m':>6} {'Delta':>8} {'E[T]':>6} {'Z':>6} {'Exact p-value':>14}")
    print("-" * 94)
    for label, m, delta in scenarios:
        hits = round(m * (0.5 + delta))
        z = compute_z_score(hits, m)
        p = exact_binomial_upper_tail(hits, m)
        print(f"{label:<48} {m:>6} {delta:>+8.3f} {hits:>6} {z:>6.2f} {p:>14.3e}")
    return 0


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Logprob-free exact Binomial forensics & coalition aggregator for MITNC."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser(
        "verify-commitment",
        help="Verify that an offline secret matches a pre-committed __cmi_provenance__ hash.",
    )
    p_verify.add_argument("--repo-id", default=None, help="Repository ID (e.g. 'org/repo').")
    p_verify.add_argument(
        "--expected-commitment",
        default=None,
        help="Expected SHA-256 commitment hex (with or without 'sha256:' prefix).",
    )
    p_verify.add_argument(
        "--from-file",
        type=pathlib.Path,
        default=None,
        help="Optional watermarked Python file to read __cmi_provenance__ from.",
    )
    p_verify.add_argument(
        "--secret-env",
        default="MITNC_SECRET_KEY",
        help="Environment variable holding the offline secret (default: MITNC_SECRET_KEY).",
    )
    p_verify.set_defaults(func=_cmd_verify_commitment)

    p_score = sub.add_parser(
        "score",
        help="Score one or more black-box observation JSON files (supports coalition aggregation).",
    )
    p_score.add_argument(
        "observations",
        nargs="+",
        type=pathlib.Path,
        help="One or more observation JSON files.",
    )
    p_score.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    p_score.set_defaults(func=_cmd_score)

    p_power = sub.add_parser(
        "power-table",
        help="Print exact Binomial sample-complexity benchmarks for coalition planning.",
    )
    p_power.set_defaults(func=_cmd_power_table)

    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
