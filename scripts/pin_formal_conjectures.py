"""Épingle 20 conjectures d'Erdős ouvertes depuis google-deepmind/formal-conjectures (T0-03).

Contrôle déterministe :
- Lit le commit Git exact et `lean-toolchain` du dépôt cloné.
- Ne retient que les fichiers portant `@[category research open` juste avant `theorem erdos_<N>`
  (exclut tout problème `research solved`).
- Exécute la porte de fidélité `F0 -> F1` (`check_lean_statement_fidelity`) sur chaque énoncé.
- Produit `manifests/formal-conjectures-erdos-20-2026-12-20.json` avec empreintes SHA-256.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from discoveria_core.fidelity_gate import check_lean_statement_fidelity, statement_sha256  # noqa: E402

OPEN_THEOREM_RE = re.compile(
    r"@\[category\s+research\s+open[^\]]*\]\s*(?:--[^\n]*\n\s*)*theorem\s+(erdos_(\d+)(?:\.[A-Za-z0-9_']+)*)\s*(.*?):=\s*by",
    re.DOTALL,
)


def _git_head(repo: pathlib.Path) -> str:
    out = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True)
    return out.strip()


def _numeric_sort_key(p: pathlib.Path) -> tuple[int, str]:
    stem = p.stem
    return (int(stem), stem) if stem.isdigit() else (10**9, stem)


def pin_erdos_20(repo_dir: pathlib.Path, out_path: pathlib.Path, count: int = 20) -> dict:
    commit = _git_head(repo_dir)
    toolchain_file = repo_dir / "lean-toolchain"
    upstream_toolchain = (
        toolchain_file.read_text(encoding="utf-8").strip() if toolchain_file.is_file() else "unknown"
    )
    erdos_dir = repo_dir / "FormalConjectures" / "ErdosProblems"
    if not erdos_dir.is_dir():
        raise FileNotFoundError(f"missing {erdos_dir}")

    lean_files = sorted(erdos_dir.glob("*.lean"), key=_numeric_sort_key)
    selected: list[dict] = []

    for lf in lean_files:
        if len(selected) >= count:
            break
        raw = lf.read_bytes()
        text = raw.decode("utf-8")
        m = OPEN_THEOREM_RE.search(text)
        if not m:
            continue
        thm_name = m.group(1)
        problem_num = int(m.group(2))
        stmt_body = f"theorem {thm_name} " + " ".join(m.group(3).split())
        rep = check_lean_statement_fidelity(
            f"{stmt_body} := by\n  trivial\n",
            stmt_body,
            toolchain_version="4.36.0",
        )
        if not rep.ok:
            continue
        rel_path = lf.relative_to(repo_dir).as_posix()
        selected.append(
            {
                "problem_number": problem_num,
                "theorem_name": thm_name,
                "erdos_url": f"https://www.erdosproblems.com/{problem_num}",
                "file_path": rel_path,
                "file_sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
                "statement_sha256": statement_sha256(stmt_body),
                "statement_preview": stmt_body[:240],
                "fidelity_gate_f1": "PASS",
            }
        )

    if len(selected) < count:
        raise RuntimeError(f"only found {len(selected)} clean open Erdos targets (need {count})")

    manifest = {
        "manifest_version": "discoveria.formal-conjectures-erdos/1",
        "target_id": "T0-03-formal-conjectures-erdos-20",
        "domain": "math.formal-conjectures",
        "upstream_repo": "https://github.com/google-deepmind/formal-conjectures",
        "commit": commit,
        "upstream_lean_toolchain": upstream_toolchain,
        "selection_rule": "First 20 numerically ordered @[category research open] ErdosProblems/*.lean passing F0->F1 fidelity gate",
        "target_count": len(selected),
        "targets": selected,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pin 20 open Erdos statements from FormalConjectures")
    parser.add_argument("--repo", default=r"d:\Kerval\repos\formal-conjectures")
    parser.add_argument(
        "--out",
        default=str(ROOT / "manifests" / "formal-conjectures-erdos-20-2026-12-20.json"),
    )
    parser.add_argument("--count", type=int, default=20)
    args = parser.parse_args(argv)
    m = pin_erdos_20(pathlib.Path(args.repo), pathlib.Path(args.out), count=args.count)
    nums = [t["problem_number"] for t in m["targets"]]
    print(
        json.dumps(
            {
                "status": "PINNED",
                "commit": m["commit"],
                "upstream_lean_toolchain": m["upstream_lean_toolchain"],
                "target_count": m["target_count"],
                "problem_numbers": nums,
                "manifest_path": args.out,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
