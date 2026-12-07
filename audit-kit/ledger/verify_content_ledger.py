#!/usr/bin/env python3
"""Verify an OMEGA content ledger. Standard library only.  python3 -I verify_content_ledger.py [LEDGER_DIR] [--evidence DIR]

Without --evidence: checks the ledger's own files and root. With it: re-hashes every bundle found under DIR."""
import hashlib
import json
import sys
from pathlib import Path


def content(d):
    ps = sorted(p.relative_to(d).as_posix() for p in d.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    h = hashlib.sha256()
    for p in ps:
        h.update(f"{hashlib.sha256((d / p).read_bytes()).hexdigest()}  {p}\n".encode())
    return h.hexdigest(), len(ps)


def main(a):
    ev = Path(a[a.index("--evidence") + 1]) if "--evidence" in a else None
    d = Path(a[0]) if a and a[0] != "--evidence" else Path(__file__).resolve().parent
    m = json.loads((d / "MANIFEST.json").read_text())
    bad = [k for k, v in m["files"].items() if hashlib.sha256((d / k).read_bytes()).hexdigest() != v]
    lv = sorted(m["files"].values())
    while len(lv) > 1:
        lv += lv[-1:] if len(lv) % 2 else []
        lv = [hashlib.sha256((lv[i] + lv[i + 1]).encode()).hexdigest() for i in range(0, len(lv), 2)]
    if not lv[0] == m["merkle_root"] == (d / "MERKLE_ROOT.txt").read_text().strip():
        bad.append("merkle_root")
    rows, seen, diff = json.loads((d / "LEDGER.json").read_text())["bundles"], 0, []
    for n, r in rows.items() if ev else ():
        if (ev / n).is_dir():
            seen += 1
            if content(ev / n)[0] != r["content_sha256"]:
                diff.append(n)
    print(json.dumps({"ok": not bad and not diff and (not ev or seen > 0), "ledger_bundles": len(rows), "bundles_rehashed": seen, "changed": diff, "ledger_problems": bad}))
    return 1 if bad or diff or (ev and not seen) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
