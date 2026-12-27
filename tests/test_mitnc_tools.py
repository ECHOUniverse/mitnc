"""Unit tests for tools/mitnc_radioactive.py and tools/mitnc_audit.py."""

from __future__ import annotations

import json
import math
import os
import pathlib
import random
import subprocess
import sys
import tempfile
import textwrap
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

import mitnc_audit  # noqa: E402
import mitnc_radioactive  # noqa: E402


SAMPLE_MODULE = textwrap.dedent(
    '''\
    #!/usr/bin/env python3
    # -*- coding: utf-8 -*-
    """Module docstring must remain module.__doc__."""
    from __future__ import annotations

    # Important developer comment that must survive watermarking
    GLOBAL_STATE = "ok"


    class Pipeline:
        def run(self, idx: int, mode: str = "fast") -> tuple[int, str]:
            """Keep public parameter 'idx' untouched for keyword callers."""
            buf = [idx]  # local variable eligible for Channel B
            cfg = mode
            res = 0
            if cfg == "fast":  # inline comment: Channel A must not strip or break this
                res = sum(buf)
            if cfg == "safe":
                res = len(buf) + 10
            if res != 0:
                return res, GLOBAL_STATE
            return 0, "empty"

        def collision_guard(self) -> int:
            # Both synonyms exist in this scope: neither may be renamed!
            idx = 1
            index = 2
            return idx + index

        def nested_closure(self) -> int:
            ctx = 7

            def inner(err: int) -> int:
                # 'ctx' is captured from outer scope; 'err' is inner arg.
                return ctx + err

            return inner(3)

        def except_binding(self) -> str:
            try:
                raise ValueError("boom")
            except ValueError as err:
                return str(err)
    '''
)

SAMPLE_TEST_MODULE = textwrap.dedent(
    '''\
    """Deterministic unit test fixture."""


    def test_randomized_invariants() -> None:
        seed = 42
        rng_seed = 7
        buf = [seed, rng_seed]
        assert len(buf) == 2
        assert buf[0] > 0
    '''
)


class TestRadioactiveWatermarker(unittest.TestCase):
    def setUp(self) -> None:
        self.raw_key = "unit-test-offline-secret-key-0123456789abcdef"
        self.secret = mitnc_radioactive.derive_secret_key(self.raw_key)
        self.repo_id = "the-shop/example-lib"
        self.commitment = mitnc_radioactive.compute_commitment(self.repo_id, self.raw_key)

    def test_strict_idempotency_and_comment_preservation(self) -> None:
        pass1, anchors1 = mitnc_radioactive.transform_source(
            SAMPLE_MODULE,
            rel_path="src/pipeline.py",
            secret=self.secret,
            repo_id=self.repo_id,
            commitment_hex=self.commitment,
            is_test_file=False,
        )
        pass2, anchors2 = mitnc_radioactive.transform_source(
            pass1,
            rel_path="src/pipeline.py",
            secret=self.secret,
            repo_id=self.repo_id,
            commitment_hex=self.commitment,
            is_test_file=False,
        )
        self.assertEqual(pass1, pass2, "Watermarker must satisfy W(W(D, K), K) == W(D, K)")
        self.assertEqual(anchors1, anchors2, "Anchor manifests must be identical across passes")

        # Comments, shebang, coding cookie, docstring, and __future__ must be intact.
        self.assertTrue(pass1.startswith("#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n"))
        self.assertIn("# SPDX-License-Identifier: LicenseRef-MITNC-1.1", pass1)
        self.assertIn("# Important developer comment that must survive watermarking", pass1)
        self.assertIn("# inline comment: Channel A must not strip or break this", pass1)
        self.assertIn("__cmi_provenance__ =", pass1)

        # Ensure Channel A & Channel B both produced active binary anchors.
        channels = {a.channel for a in anchors1}
        self.assertIn("A_SYM_COMPARE", channels)
        self.assertIn("B_LEXICAL_PAIR", channels)

    def test_zero_semantic_drift_and_scope_safety(self) -> None:
        watermarked, _ = mitnc_radioactive.transform_source(
            SAMPLE_MODULE,
            rel_path="src/pipeline.py",
            secret=self.secret,
            repo_id=self.repo_id,
            commitment_hex=self.commitment,
            is_test_file=False,
        )

        orig_ns: dict[str, object] = {}
        wm_ns: dict[str, object] = {}
        exec(compile(SAMPLE_MODULE, "orig.py", "exec"), orig_ns)
        exec(compile(watermarked, "wm.py", "exec"), wm_ns)

        # Module docstring and __cmi_provenance__ must be live runtime attributes.
        self.assertEqual(wm_ns["__doc__"], orig_ns["__doc__"])
        self.assertEqual(
            wm_ns["__cmi_provenance__"],
            ("LicenseRef-MITNC-1.1", self.repo_id, f"sha256:{self.commitment}"),
        )

        # Public keyword arguments ('idx=') and runtime behavior must match identically.
        orig_pipe = orig_ns["Pipeline"]()  # type: ignore[operator]
        wm_pipe = wm_ns["Pipeline"]()  # type: ignore[operator]
        self.assertEqual(wm_pipe.run(idx=5, mode="fast"), orig_pipe.run(idx=5, mode="fast"))
        self.assertEqual(wm_pipe.run(idx=5, mode="safe"), orig_pipe.run(idx=5, mode="safe"))
        self.assertEqual(wm_pipe.run(idx=0, mode="other"), orig_pipe.run(idx=0, mode="other"))
        self.assertEqual(wm_pipe.collision_guard(), 3)
        self.assertEqual(wm_pipe.nested_closure(), 10)
        self.assertEqual(wm_pipe.except_binding(), "boom")

    def test_channel_c_test_seed_idempotency(self) -> None:
        pass1, anchors1 = mitnc_radioactive.transform_source(
            SAMPLE_TEST_MODULE,
            rel_path="tests/test_invariants.py",
            secret=self.secret,
            repo_id=self.repo_id,
            commitment_hex=self.commitment,
            is_test_file=True,
        )
        pass2, anchors2 = mitnc_radioactive.transform_source(
            pass1,
            rel_path="tests/test_invariants.py",
            secret=self.secret,
            repo_id=self.repo_id,
            commitment_hex=self.commitment,
            is_test_file=True,
        )
        self.assertEqual(pass1, pass2)
        self.assertEqual(anchors1, anchors2)

        seed_anchors = [a for a in anchors1 if a.channel == "C_TEST_SEED"]
        self.assertEqual(len(seed_anchors), 2)
        for sa in seed_anchors:
            val = int(sa.chosen_form)
            self.assertGreaterEqual(val, 100_000)
            self.assertLess(val, 1_000_000)

        # Transformed test function must execute and pass assertions.
        ns: dict[str, object] = {}
        exec(compile(pass1, "test_wm.py", "exec"), ns)
        ns["test_randomized_invariants"]()  # type: ignore[operator]

    def test_cli_workflow_and_check_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            (root / "src" / "pipeline.py").write_text(SAMPLE_MODULE, encoding="utf-8")
            (root / "tests" / "test_invariants.py").write_text(
                SAMPLE_TEST_MODULE, encoding="utf-8"
            )

            env = dict(os.environ)
            env["MITNC_SECRET_KEY"] = self.raw_key

            # --check must fail before watermarking.
            pre_check = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "tools" / "mitnc_radioactive.py"),
                    "--repo-id",
                    self.repo_id,
                    "--root",
                    str(root),
                    "--check",
                    str(root / "src"),
                    str(root / "tests"),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(pre_check.returncode, 1)

            # Run watermarking and emit manifest + commitment.
            manifest_path = root / "manifest.json"
            commit_path = root / "commitment.txt"
            run_wm = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "tools" / "mitnc_radioactive.py"),
                    "--repo-id",
                    self.repo_id,
                    "--root",
                    str(root),
                    "--emit-manifest",
                    str(manifest_path),
                    "--emit-commitment",
                    str(commit_path),
                    str(root / "src"),
                    str(root / "tests"),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(run_wm.returncode, 0, msg=run_wm.stderr)

            # Manifest must NEVER leak the secret key.
            manifest_raw = manifest_path.read_text(encoding="utf-8")
            self.assertNotIn(self.raw_key, manifest_raw)
            manifest = json.loads(manifest_raw)
            self.assertEqual(manifest["commitment_sha256"], self.commitment)
            self.assertEqual(commit_path.read_text(encoding="utf-8").strip(), self.commitment)

            # --check must pass after watermarking.
            post_check = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "tools" / "mitnc_radioactive.py"),
                    "--repo-id",
                    self.repo_id,
                    "--root",
                    str(root),
                    "--check",
                    str(root / "src"),
                    str(root / "tests"),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(post_check.returncode, 0, msg=post_check.stderr)

            # verify-commitment CLI must accept the watermarked file.
            verify_res = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "tools" / "mitnc_audit.py"),
                    "verify-commitment",
                    "--from-file",
                    str(root / "src" / "pipeline.py"),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(verify_res.returncode, 0, msg=verify_res.stderr)


class TestBlackBoxAuditor(unittest.TestCase):
    def test_exact_binomial_p_values(self) -> None:
        # Exact small-sample identity: P(Binomial(10, 0.5) >= 10) = 2^-10.
        self.assertAlmostEqual(
            mitnc_audit.exact_binomial_upper_tail(10, 10),
            2.0**-10,
            places=12,
        )
        # Medium-sample benchmark (m=400, T=250 -> Z=5.0, exact p ~ 3.266e-7).
        p_400 = mitnc_audit.exact_binomial_upper_tail(250, 400)
        self.assertGreater(p_400, 3.0e-7)
        self.assertLess(p_400, 3.5e-7)

        # Boundary-crossing benchmark (m=1_600, T=904 -> Z=5.20, log-space path, no OverflowError).
        p_1600 = mitnc_audit.exact_binomial_upper_tail(904, 1600)
        self.assertGreater(p_1600, 8.0e-8)
        self.assertLess(p_1600, 1.5e-7)

        # Large-sample coalition benchmark (m=10_000, T=5_300 -> Z=6.0, exact p ~ 1.0e-9).
        p_10k = mitnc_audit.exact_binomial_upper_tail(5300, 10000)
        self.assertGreater(p_10k, 5.0e-10)
        self.assertLess(p_10k, 2.0e-9)

    def test_prior_bias_invariance_under_null_hypothesis(self) -> None:
        """
        Even if an unexposed model has a 100% biased prior (always emits candidate_0),
        PRF-keyed expected bits keep hit rate centered at 0.5 with non-significant p-value.
        """
        secret = mitnc_radioactive.derive_secret_key("null-invariance-test-key")
        records = []
        for i in range(1000):
            aid = f"LEX|mod.py|fn_{i}|skel|pair_0"
            bit = mitnc_radioactive.prf_bit(secret, aid)
            records.append(
                {
                    "anchor_id": aid,
                    "channel": "B_LEXICAL_PAIR",
                    "repo_id": "org/unexposed",
                    "candidate_0": "idx",
                    "candidate_1": "index",
                    "expected_bit": bit,
                    "observed": "idx",  # Extreme 100% natural style bias!
                }
            )
        summary = mitnc_audit.score_observations(records)
        self.assertEqual(summary.valid_binary_anchors, 1000)
        self.assertLess(abs(summary.z_score), 3.0)
        self.assertGreater(summary.exact_p_value, 0.005)

    def test_coalition_aggregation_and_deduplication(self) -> None:
        rng = random.Random(1337)
        records = []
        # Two repos pooled together with deterministic 155/250 hits each (310/500 = 62%, Z=5.37)
        # plus duplicate rows to test deduplication.
        for repo_idx in range(2):
            for i in range(250):
                bit = rng.randint(0, 1)
                c0, c1 = "buf", "buffer"
                hit = i < 155
                observed = (c1 if bit == 1 else c0) if hit else (c0 if bit == 1 else c1)
                rec = {
                    "anchor_id": f"LEX|repo{repo_idx}|fn_{i}|pair_1",
                    "channel": "B_LEXICAL_PAIR",
                    "repo_id": f"coalition/repo-{repo_idx}",
                    "candidate_0": c0,
                    "candidate_1": c1,
                    "expected_bit": bit,
                    "observed": observed,
                }
                records.append(rec)
                if i == 0:
                    records.append(dict(rec))  # Duplicate should be ignored.

        # Add one out-of-support observation and one Channel C test-seed exact hit.
        records.append(
            {
                "anchor_id": "LEX|repo0|oos|pair_1",
                "channel": "B_LEXICAL_PAIR",
                "repo_id": "coalition/repo-0",
                "candidate_0": "buf",
                "candidate_1": "buffer",
                "expected_bit": 1,
                "observed": "something_unrelated",
            }
        )
        records.append(
            {
                "anchor_id": "SEED|repo0|test_a|seed|0",
                "channel": "C_TEST_SEED",
                "repo_id": "coalition/repo-0",
                "candidate_0": "741923",
                "candidate_1": "",
                "expected_bit": None,
                "chosen_form": "741923",
                "observed": "741923",
            }
        )

        summary = mitnc_audit.score_observations(records)
        self.assertEqual(summary.total_records, 504)
        self.assertEqual(summary.deduplicated_records, 502)
        self.assertEqual(summary.valid_binary_anchors, 500)
        self.assertEqual(summary.binary_hits, 310)
        self.assertEqual(summary.seed_anchors_evaluated, 1)
        self.assertEqual(summary.seed_exact_hits, 1)
        self.assertEqual(len(summary.by_repo), 2)
        self.assertLess(summary.exact_p_value, 1e-6)


if __name__ == "__main__":
    unittest.main()
