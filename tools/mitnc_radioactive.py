#!/usr/bin/env python3
"""
mitnc_radioactive.py — Strictly idempotent 3-channel radioactive AST provenance
and input-side CMI entanglement engine for MITNC repositories.

Zero external dependencies (Python 3.10+ standard library only).
Preserves existing developer comments, formatting, docstrings, __future__ imports,
and public function signatures via surgical UTF-8 byte-span AST rewriting.

Usage:
  MITNC_SECRET_KEY="<hex-secret>" python3 tools/mitnc_radioactive.py \
      --repo-id "org/repo" \
      --emit-manifest provenance_manifest.json \
      --emit-commitment mitnc_commitment.txt \
      ./src ./tests

  # CI idempotency & compliance check (no files modified; exits non-zero on drift)
  MITNC_SECRET_KEY="<hex-secret>" python3 tools/mitnc_radioactive.py \
      --repo-id "org/repo" --check ./src ./tests
"""

from __future__ import annotations

import argparse
import ast
import copy
import dataclasses
import hashlib
import hmac
import json
import os
import pathlib
import re
import sys
from typing import Dict, List, Optional, Sequence, Set, Tuple

DEFAULT_LICENSE_ID = "LicenseRef-MITNC-1.1"
TDM_HEADER_TEXT = (
    "TDM reserved under EU 2019/790 Art. 4(3) & EU AI Act Art. 53(1)(c), "
    "subject to LICENSE"
)

# Channel B: High-entropy, distribution-neutral synonym pairs for pure local variables.
# Public parameters, globals, nonlocals, imports, attributes, and colliding names are never modified.
LEXICAL_PAIRS: Tuple[Tuple[str, str], ...] = (
    ("idx", "index"),
    ("buf", "buffer"),
    ("cfg", "config"),
    ("ctx", "context"),
    ("err", "exc"),
    ("res", "result"),
    ("num_items", "item_count"),
    ("tmp_val", "temp_val"),
)

PAIR_LOOKUP: Dict[str, Tuple[int, Tuple[str, str]]] = {}
for _pair_id, (_w0, _w1) in enumerate(LEXICAL_PAIRS):
    PAIR_LOOKUP[_w0] = (_pair_id, (_w0, _w1))
    PAIR_LOOKUP[_w1] = (_pair_id, (_w0, _w1))

SEED_VAR_NAMES: frozenset[str] = frozenset({"seed", "rng_seed", "test_seed"})
CODING_RE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")

_FuncNode = ast.FunctionDef | ast.AsyncFunctionDef


@dataclasses.dataclass(frozen=True)
class AnchorRecord:
    """Publicly auditable record of one embedded provenance anchor (never contains secret)."""

    anchor_id: str
    channel: str
    rel_path: str
    qualname: str
    candidate_0: str
    candidate_1: str
    expected_bit: Optional[int]
    chosen_form: str


@dataclasses.dataclass(frozen=True)
class SpanEdit:
    """Byte-range replacement [start, end) within a UTF-8 encoded source buffer."""

    start: int
    end: int
    replacement: bytes


def derive_secret_key(raw_key: str) -> bytes:
    """Derive a fixed-length 256-bit HMAC key from an arbitrary secret string."""
    return hashlib.sha256(raw_key.encode("utf-8")).digest()


def compute_commitment(repo_id: str, raw_key: str) -> str:
    """Compute public commitment C = SHA-256(repo_id || raw_key) for Rekor notarization."""
    return hashlib.sha256(f"{repo_id}||{raw_key}".encode("utf-8")).hexdigest()


def prf_bit(secret: bytes, anchor_id: str) -> int:
    """Keyed pseudo-random bit in {0, 1} derived via HMAC-SHA256."""
    digest = hmac.new(secret, anchor_id.encode("utf-8"), hashlib.sha256).digest()
    return digest[0] & 1


def prf_seed_uint(secret: bytes, anchor_id: str) -> int:
    """Keyed deterministic integer in [100_000, 999_999] for test-fixture seed anchors."""
    digest = hmac.new(secret, anchor_id.encode("utf-8"), hashlib.sha256).digest()
    return 100_000 + (int.from_bytes(digest[:4], "big") % 900_000)


def compute_line_starts(raw_bytes: bytes) -> List[int]:
    """Return byte offsets for the start of each 1-indexed line."""
    starts = [0]
    offset = 0
    for line in raw_bytes.splitlines(keepends=True):
        offset += len(line)
        starts.append(offset)
    return starts


def node_byte_span(node: ast.AST, line_starts: Sequence[int]) -> Tuple[int, int]:
    """Map an AST node to its exact UTF-8 byte slice [start, end)."""
    assert node.lineno is not None and node.col_offset is not None
    assert node.end_lineno is not None and node.end_col_offset is not None
    start = line_starts[node.lineno - 1] + node.col_offset
    end = line_starts[node.end_lineno - 1] + node.end_col_offset
    return start, end


def is_safe_literal(node: ast.AST) -> bool:
    """Match non-bool integer or string literals whose equality comparison is symmetric."""
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, (int, str))
        and not isinstance(node.value, bool)
    )


def extract_sym_compare(
    node: ast.Compare,
    allowed_vars: Set[str],
    require_single_line: bool = False,
) -> Optional[Tuple[ast.Name, ast.Constant]]:
    """Symmetrically recognize (local_var == CONST) and (CONST == local_var)."""
    if len(node.ops) != 1 or not isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
        return None
    if require_single_line and node.lineno != node.end_lineno:
        return None
    left, right = node.left, node.comparators[0]
    if isinstance(left, ast.Name) and left.id in allowed_vars and is_safe_literal(right):
        return left, right  # type: ignore[return-value]
    if is_safe_literal(left) and isinstance(right, ast.Name) and right.id in allowed_vars:
        return right, left  # type: ignore[return-value]
    return None


def is_test_path(path: pathlib.Path) -> bool:
    """Heuristically identify test modules for Channel C test-seed anchoring."""
    parts_lower = {p.lower() for p in path.parts}
    name_lower = path.name.lower()
    return (
        "tests" in parts_lower
        or "test" in parts_lower
        or name_lower.startswith("test_")
        or name_lower.endswith("_test.py")
    )


def walk_shallow_body(fn_node: _FuncNode) -> List[ast.AST]:
    """Walk AST nodes belonging strictly to fn_node's own scope (excluding nested scopes)."""
    result: List[ast.AST] = []
    stack: List[ast.AST] = list(reversed(fn_node.body))
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        result.append(cur)
        children = list(ast.iter_child_nodes(cur))
        for child in reversed(children):
            stack.append(child)
    return result


def collect_nested_scope_names(fn_node: _FuncNode) -> Set[str]:
    """Collect all identifier names referenced or defined inside nested scopes of fn_node."""
    nested_names: Set[str] = set()

    def _visit_nested(sub_root: ast.AST) -> None:
        for sub in ast.walk(sub_root):
            if isinstance(sub, ast.Name):
                nested_names.add(sub.id)
            elif isinstance(sub, ast.arg):
                nested_names.add(sub.arg)
            elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                nested_names.add(sub.name)
            elif isinstance(sub, (ast.Global, ast.Nonlocal)):
                nested_names.update(sub.names)

    stack: List[ast.AST] = list(fn_node.body)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            _visit_nested(cur)
            continue
        stack.extend(ast.iter_child_nodes(cur))
    return nested_names


def collect_function_args(fn_node: _FuncNode) -> Set[str]:
    """Return every parameter name in a function signature (never renamed)."""
    args = {
        a.arg
        for a in (
            list(fn_node.args.posonlyargs)
            + list(fn_node.args.args)
            + list(fn_node.args.kwonlyargs)
        )
    }
    if fn_node.args.vararg:
        args.add(fn_node.args.vararg.arg)
    if fn_node.args.kwarg:
        args.add(fn_node.args.kwarg.arg)
    return args


def analyze_function_scope(fn_node: _FuncNode) -> Tuple[Set[str], Set[str], List[ast.AST]]:
    """
    Identify:
      - shallow_nodes: AST nodes strictly inside fn_node's own scope
      - pure_locals: local variables assigned in fn_node safe for Channel A/B
      - renamable_locals: subset of pure_locals safe for Channel B synonym renaming
    """
    shallow_nodes = walk_shallow_body(fn_node)
    excluded: Set[str] = collect_function_args(fn_node)
    excluded.update(collect_nested_scope_names(fn_node))

    # Exclude names bound via declarations, imports, except handlers, pattern matching,
    # or comprehensions so renaming never alters semantics or shadowing behavior.
    all_seen_names: Set[str] = set(excluded)
    assigned_names: Set[str] = set()

    for node in shallow_nodes:
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            excluded.update(node.names)
            all_seen_names.update(node.names)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                excluded.add(bound)
                all_seen_names.add(bound)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            excluded.add(node.name)
            all_seen_names.add(node.name)
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            for gen in node.generators:
                for sub in ast.walk(gen.target):
                    if isinstance(sub, ast.Name):
                        excluded.add(sub.id)
                        all_seen_names.add(sub.id)
        elif hasattr(ast, "MatchAs") and isinstance(node, ast.MatchAs) and node.name:
            excluded.add(node.name)
            all_seen_names.add(node.name)
        elif hasattr(ast, "MatchStar") and isinstance(node, ast.MatchStar) and node.name:
            excluded.add(node.name)
            all_seen_names.add(node.name)
        elif hasattr(ast, "MatchMapping") and isinstance(node, ast.MatchMapping) and node.rest:
            excluded.add(node.rest)
            all_seen_names.add(node.rest)
        elif isinstance(node, ast.Name):
            all_seen_names.add(node.id)
            if isinstance(node.ctx, ast.Store):
                assigned_names.add(node.id)
        elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
            all_seen_names.add(node.target.id)
            assigned_names.add(node.target.id)

    # Also exclude nested function/class names defined directly in fn_node.body.
    for stmt in fn_node.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            excluded.add(stmt.name)
            all_seen_names.add(stmt.name)

    pure_locals = assigned_names - excluded

    # Collision guard: if both synonyms in a pair appear anywhere in the function scope,
    # skip that pair so renaming can never collide two distinct bindings.
    renamable_locals: Set[str] = set()
    for name in pure_locals:
        if name in PAIR_LOOKUP:
            _, (w0, w1) = PAIR_LOOKUP[name]
            other = w1 if name == w0 else w0
            if other not in all_seen_names:
                renamable_locals.add(name)

    return pure_locals, renamable_locals, shallow_nodes


def invariant_skeleton_hash(
    fn_node: _FuncNode,
    pure_locals: Set[str],
    renamable_locals: Set[str],
    is_test_fn: bool,
) -> str:
    """
    Canonicalize all three mutable watermark channels before hashing the AST dump.
    Guarantees strict idempotency: W(W(D, K), K) == W(D, K).
    """
    normalized_locals = set(pure_locals)
    for name in renamable_locals:
        pid, _ = PAIR_LOOKUP[name]
        normalized_locals.add(f"__EQ_{pid}__")

    class _Canonicalizer(ast.NodeTransformer):
        def visit_FunctionDef(self, n: ast.FunctionDef) -> ast.AST:
            return n

        def visit_AsyncFunctionDef(self, n: ast.AsyncFunctionDef) -> ast.AST:
            return n

        def visit_ClassDef(self, n: ast.ClassDef) -> ast.AST:
            return n

        def visit_Lambda(self, n: ast.Lambda) -> ast.AST:
            return n

        def visit_Name(self, n: ast.Name) -> ast.AST:
            if n.id in renamable_locals:
                pid, _ = PAIR_LOOKUP[n.id]
                return ast.copy_location(ast.Name(id=f"__EQ_{pid}__", ctx=n.ctx), n)
            return n

        def visit_Assign(self, n: ast.Assign) -> ast.AST:
            self.generic_visit(n)
            if (
                is_test_fn
                and len(n.targets) == 1
                and isinstance(n.targets[0], ast.Name)
                and n.targets[0].id in SEED_VAR_NAMES
                and is_safe_literal(n.value)
                and isinstance(n.value.value, int)  # type: ignore[union-attr]
            ):
                n.value = ast.Constant(value=0)
            return n

        def visit_Compare(self, n: ast.Compare) -> ast.AST:
            self.generic_visit(n)
            pair = extract_sym_compare(n, normalized_locals, require_single_line=True)
            if pair is not None:
                name_node, const_node = pair
                n.left = ast.Name(id=name_node.id, ctx=ast.Load())
                n.comparators = [const_node]
            return n

    cloned = copy.deepcopy(fn_node)
    canon = _Canonicalizer()
    cloned.body = [canon.visit(stmt) for stmt in cloned.body]
    dumped = ast.dump(cloned, annotate_fields=True, include_attributes=False)
    return hashlib.sha256(dumped.encode("utf-8")).hexdigest()[:16]


def _collect_functions(
    tree: ast.Module,
) -> List[Tuple[str, _FuncNode]]:
    """Collect every function/method in source order along with its qualified name."""
    collected: List[Tuple[str, _FuncNode]] = []

    def _visit(nodes: Sequence[ast.stmt], prefix: List[str]) -> None:
        for stmt in nodes:
            if isinstance(stmt, ast.ClassDef):
                _visit(stmt.body, prefix + [stmt.name])
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = ".".join(prefix + [stmt.name])
                collected.append((qual, stmt))
                _visit(stmt.body, prefix + [stmt.name])

    _visit(tree.body, [])
    return collected


def _apply_header_and_cmi(
    src_text: str,
    repo_id: str,
    commitment_hex: str,
    license_id: str,
    eol: str,
    skip_cmi: bool,
) -> str:
    """
    Idempotently insert or update:
      1. Two-line SPDX + Rights-Reserved header (preserving shebang & PEP 263 coding cookie)
      2. Runtime AST-entangled __cmi_provenance__ tuple (preserving module __doc__ and __future__)
    """
    lines = src_text.splitlines(keepends=True)

    # 1. Preserve shebang and PEP 263 encoding comment at the top of the file.
    prefix_end = 0
    if lines and lines[0].startswith("#!"):
        prefix_end = 1
    if prefix_end < len(lines) and CODING_RE.match(lines[prefix_end].encode("utf-8")):
        prefix_end += 1
    elif prefix_end == 0 and len(lines) > 1 and CODING_RE.match(lines[1].encode("utf-8")):
        prefix_end = 2

    # Remove any previously managed SPDX / Rights-Reserved / TDM-Reservation lines right after prefix.
    scan = prefix_end
    managed_prefixes = (
        "# SPDX-License-Identifier:",
        "# Rights-Reserved:",
        "# TDM-Reservation:",
    )
    while scan < len(lines) and lines[scan].lstrip().startswith(managed_prefixes):
        scan += 1

    header_lines = [
        f"# SPDX-License-Identifier: {license_id}{eol}",
        f"# Rights-Reserved: {TDM_HEADER_TEXT}{eol}",
    ]
    updated_lines = lines[:prefix_end] + header_lines + lines[scan:]
    text_with_header = "".join(updated_lines)

    if skip_cmi:
        return text_with_header

    cmi_line = f'__cmi_provenance__ = ("{license_id}", "{repo_id}", "sha256:{commitment_hex}")'
    tree = ast.parse(text_with_header)

    # Check if a top-level __cmi_provenance__ assignment already exists.
    existing_cmi: Optional[ast.Assign] = None
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "__cmi_provenance__" for t in stmt.targets
        ):
            existing_cmi = stmt
            break

    raw_bytes = text_with_header.encode("utf-8")
    line_starts = compute_line_starts(raw_bytes)

    if existing_cmi is not None:
        start, end = node_byte_span(existing_cmi, line_starts)
        patched = raw_bytes[:start] + cmi_line.encode("utf-8") + raw_bytes[end:]
        return patched.decode("utf-8")

    # Otherwise insert right after module docstring and all `from __future__ import ...` lines.
    after_stmt: Optional[ast.stmt] = None
    idx = 0
    if (
        tree.body
        and isinstance(tree.body[0], ast.Expr)
        and isinstance(tree.body[0].value, ast.Constant)
        and isinstance(tree.body[0].value.value, str)
    ):
        after_stmt = tree.body[0]
        idx = 1

    while (
        idx < len(tree.body)
        and isinstance(tree.body[idx], ast.ImportFrom)
        and tree.body[idx].module == "__future__"
    ):
        after_stmt = tree.body[idx]
        idx += 1

    body_lines = text_with_header.splitlines(keepends=True)
    if after_stmt is not None and after_stmt.end_lineno is not None:
        insert_at = after_stmt.end_lineno
        # Ensure the preceding line ends with an EOL before inserting.
        if insert_at > 0 and not body_lines[insert_at - 1].endswith(("\n", "\r")):
            body_lines[insert_at - 1] += eol
        body_lines.insert(insert_at, f"{eol}{cmi_line}{eol}")
    else:
        # Insert directly after the managed SPDX/Rights-Reserved header.
        insert_at = prefix_end + len(header_lines)
        body_lines.insert(insert_at, f"{cmi_line}{eol}")

    return "".join(body_lines)


def transform_source(
    src_text: str,
    rel_path: str,
    secret: bytes,
    repo_id: str,
    commitment_hex: str,
    *,
    is_test_file: bool = False,
    license_id: str = DEFAULT_LICENSE_ID,
    skip_cmi: bool = False,
) -> Tuple[str, List[AnchorRecord]]:
    """
    Apply strictly idempotent 3-channel radioactive AST watermarking and input-side CMI
    entanglement to Python source text. Returns (new_source, anchor_records).
    """
    eol = "\r\n" if "\r\n" in src_text else "\n"
    raw_bytes = src_text.encode("utf-8")
    line_starts = compute_line_starts(raw_bytes)
    tree = ast.parse(src_text)

    edits: List[SpanEdit] = []
    anchors: List[AnchorRecord] = []
    handled_name_ids: Set[int] = set()

    for qualname, fn_node in _collect_functions(tree):
        pure_locals, renamable_locals, shallow_nodes = analyze_function_scope(fn_node)
        is_test_fn = is_test_file and fn_node.name.startswith("test_")
        fn_skel = invariant_skeleton_hash(fn_node, pure_locals, renamable_locals, is_test_fn)

        # --- Channel B: High-entropy pure-local lexical synonym pairs ---
        rename_map: Dict[str, str] = {}
        emitted_pairs: Set[int] = set()
        for var_name in sorted(renamable_locals):
            pid, (w0, w1) = PAIR_LOOKUP[var_name]
            anchor_id = f"LEX|{rel_path}|{qualname}|{fn_skel}|pair_{pid}"
            bit = prf_bit(secret, anchor_id)
            target_name = w1 if bit == 1 else w0
            rename_map[var_name] = target_name
            if pid not in emitted_pairs:
                emitted_pairs.add(pid)
                anchors.append(
                    AnchorRecord(
                        anchor_id=anchor_id,
                        channel="B_LEXICAL_PAIR",
                        rel_path=rel_path,
                        qualname=qualname,
                        candidate_0=w0,
                        candidate_1=w1,
                        expected_bit=bit,
                        chosen_form=target_name,
                    )
                )

        # --- Channel A: AST symmetric equality predicate ordering ---
        cmp_occurrence = 0
        for sub in shallow_nodes:
            if not isinstance(sub, ast.Compare):
                continue
            pair = extract_sym_compare(sub, pure_locals, require_single_line=True)
            if pair is None:
                continue
            c_start, c_end = node_byte_span(sub, line_starts)
            original_slice = raw_bytes[c_start:c_end]
            # Never touch a comparison containing an inline comment.
            if b"#" in original_slice:
                continue

            name_node, const_node = pair
            canonical_var = (
                f"__EQ_{PAIR_LOOKUP[name_node.id][0]}__"
                if name_node.id in renamable_locals
                else name_node.id
            )
            op_tag = type(sub.ops[0]).__name__
            op_text = "==" if isinstance(sub.ops[0], ast.Eq) else "!="
            anchor_id = (
                f"CMP|{rel_path}|{qualname}|{fn_skel}|"
                f"{op_tag}|{canonical_var}|{repr(const_node.value)}|{cmp_occurrence}"
            )
            cmp_occurrence += 1
            bit = prf_bit(secret, anchor_id)

            final_var = rename_map.get(name_node.id, name_node.id)
            lit_start, lit_end = node_byte_span(const_node, line_starts)
            lit_text = raw_bytes[lit_start:lit_end].decode("utf-8")

            form_0 = f"{final_var} {op_text} {lit_text}"
            form_1 = f"{lit_text} {op_text} {final_var}"
            chosen = form_1 if bit == 1 else form_0

            anchors.append(
                AnchorRecord(
                    anchor_id=anchor_id,
                    channel="A_SYM_COMPARE",
                    rel_path=rel_path,
                    qualname=qualname,
                    candidate_0=form_0,
                    candidate_1=form_1,
                    expected_bit=bit,
                    chosen_form=chosen,
                )
            )
            handled_name_ids.add(id(name_node))
            if chosen.encode("utf-8") != original_slice:
                edits.append(SpanEdit(c_start, c_end, chosen.encode("utf-8")))

        # Emit remaining Channel B Name edits (skipping Names already rewritten inside Channel A).
        if rename_map:
            for sub in shallow_nodes:
                if (
                    isinstance(sub, ast.Name)
                    and sub.id in rename_map
                    and id(sub) not in handled_name_ids
                ):
                    target = rename_map[sub.id]
                    if target != sub.id:
                        n_start, n_end = node_byte_span(sub, line_starts)
                        edits.append(SpanEdit(n_start, n_end, target.encode("utf-8")))

        # --- Channel C: Deterministic test-fixture seed micro-invariants ---
        if is_test_fn:
            seed_occ = 0
            for sub in shallow_nodes:
                if (
                    isinstance(sub, ast.Assign)
                    and len(sub.targets) == 1
                    and isinstance(sub.targets[0], ast.Name)
                    and sub.targets[0].id in SEED_VAR_NAMES
                    and is_safe_literal(sub.value)
                    and isinstance(sub.value.value, int)  # type: ignore[union-attr]
                ):
                    var_id = sub.targets[0].id
                    anchor_id = f"SEED|{rel_path}|{qualname}|{fn_skel}|{var_id}|{seed_occ}"
                    seed_occ += 1
                    new_seed = prf_seed_uint(secret, anchor_id)
                    v_start, v_end = node_byte_span(sub.value, line_starts)
                    new_bytes = str(new_seed).encode("utf-8")
                    if raw_bytes[v_start:v_end] != new_bytes:
                        edits.append(SpanEdit(v_start, v_end, new_bytes))
                    anchors.append(
                        AnchorRecord(
                            anchor_id=anchor_id,
                            channel="C_TEST_SEED",
                            rel_path=rel_path,
                            qualname=qualname,
                            candidate_0=str(new_seed),
                            candidate_1="",
                            expected_bit=None,
                            chosen_form=str(new_seed),
                        )
                    )

    # Apply byte-span edits in descending offset order (asserting zero overlap).
    edits.sort(key=lambda e: (e.start, e.end), reverse=True)
    buf = bytearray(raw_bytes)
    last_start = len(buf) + 1
    for edit in edits:
        if edit.end > last_start:
            raise RuntimeError(
                f"Internal overlap detected while rewriting {rel_path}: "
                f"[{edit.start}, {edit.end}) overlaps previous start {last_start}"
            )
        buf[edit.start : edit.end] = edit.replacement
        last_start = edit.start

    rewritten_text = buf.decode("utf-8")
    final_text = _apply_header_and_cmi(
        rewritten_text,
        repo_id=repo_id,
        commitment_hex=commitment_hex,
        license_id=license_id,
        eol=eol,
        skip_cmi=skip_cmi,
    )
    return final_text, anchors


def iter_python_files(targets: Sequence[pathlib.Path]) -> List[pathlib.Path]:
    """Collect sorted unique .py files from given files or directories."""
    files: Set[pathlib.Path] = set()
    for target in targets:
        if target.is_file() and target.suffix == ".py":
            files.add(target.resolve())
        elif target.is_dir():
            for py_file in target.rglob("*.py"):
                if any(part.startswith(".") or part == "__pycache__" for part in py_file.parts):
                    continue
                files.add(py_file.resolve())
    return sorted(files)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Idempotent 3-channel radioactive AST provenance & CMI entanglement engine."
    )
    parser.add_argument(
        "--repo-id",
        required=True,
        help="Canonical repository identifier, e.g. 'org/repo'.",
    )
    parser.add_argument(
        "--license-id",
        default=DEFAULT_LICENSE_ID,
        help=f"SPDX license identifier (default: {DEFAULT_LICENSE_ID}).",
    )
    parser.add_argument(
        "--secret-env",
        default="MITNC_SECRET_KEY",
        help="Environment variable holding the offline watermarking secret (default: MITNC_SECRET_KEY).",
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path.cwd(),
        help="Repository root used to compute relative file paths (default: cwd).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify files are already watermarked & idempotent without modifying them.",
    )
    parser.add_argument(
        "--skip-cmi",
        action="store_true",
        help="Embed AST channels and SPDX header without injecting __cmi_provenance__.",
    )
    parser.add_argument(
        "--emit-manifest",
        type=pathlib.Path,
        default=None,
        help="Optional JSON path to write anchor manifest for black-box auditing.",
    )
    parser.add_argument(
        "--emit-commitment",
        type=pathlib.Path,
        default=None,
        help="Optional path to write public SHA-256 commitment for Sigstore Rekor signing.",
    )
    parser.add_argument(
        "targets",
        nargs="+",
        type=pathlib.Path,
        help="Python files or directories to process.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    raw_key = os.environ.get(args.secret_env, "")
    if not raw_key:
        print(
            f"Error: environment variable {args.secret_env!r} is missing or empty.",
            file=sys.stderr,
        )
        return 2

    root = args.root.resolve()
    secret = derive_secret_key(raw_key)
    commitment = compute_commitment(args.repo_id, raw_key)
    py_files = iter_python_files(args.targets)

    all_anchors: List[AnchorRecord] = []
    changed_files: List[str] = []

    for py_file in py_files:
        try:
            rel_path = py_file.relative_to(root).as_posix()
        except ValueError:
            rel_path = py_file.name
        original = py_file.read_text(encoding="utf-8")
        updated, file_anchors = transform_source(
            original,
            rel_path=rel_path,
            secret=secret,
            repo_id=args.repo_id,
            commitment_hex=commitment,
            is_test_file=is_test_path(pathlib.Path(rel_path)),
            license_id=args.license_id,
            skip_cmi=args.skip_cmi,
        )
        all_anchors.extend(file_anchors)
        if updated != original:
            changed_files.append(rel_path)
            if not args.check:
                py_file.write_text(updated, encoding="utf-8")

    if args.emit_commitment is not None:
        args.emit_commitment.parent.mkdir(parents=True, exist_ok=True)
        args.emit_commitment.write_text(f"{commitment}\n", encoding="utf-8")

    if args.emit_manifest is not None:
        args.emit_manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest_payload = {
            "schema": "mitnc-provenance-manifest/v1",
            "license_id": args.license_id,
            "repo_id": args.repo_id,
            "commitment_sha256": commitment,
            "anchor_count": len(all_anchors),
            "binary_anchor_count": sum(1 for a in all_anchors if a.expected_bit is not None),
            "anchors": [dataclasses.asdict(a) for a in all_anchors],
        }
        args.emit_manifest.write_text(
            json.dumps(manifest_payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    binary_count = sum(1 for a in all_anchors if a.expected_bit is not None)
    seed_count = sum(1 for a in all_anchors if a.expected_bit is None)

    if args.check:
        if changed_files:
            print(
                f"[MITNC-CHECK] FAILED: {len(changed_files)} file(s) out of sync: "
                + ", ".join(changed_files),
                file=sys.stderr,
            )
            return 1
        print(
            f"[MITNC-CHECK] OK | files={len(py_files)} | binary_anchors={binary_count} "
            f"| seed_anchors={seed_count} | commitment={commitment[:16]}..."
        )
        return 0

    print(
        f"[MITNC] Watermarked {len(py_files)} file(s) ({len(changed_files)} modified) | "
        f"binary_anchors={binary_count} | seed_anchors={seed_count} | "
        f"commitment={commitment[:16]}..."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
