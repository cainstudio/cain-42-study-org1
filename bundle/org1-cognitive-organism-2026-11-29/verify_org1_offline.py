#!/usr/bin/env python3
"""Standalone verifier for ORG-1. Imports no CAIN code.

    python3 -I verify_org1_offline.py [bundle_dir]

It verifies:
  * the manifest signature, every file hash and the Merkle root;
  * the capability registry chain and every Ed25519 signature;
  * the capability transformations themselves, re-executed from the probe file;
  * every reported aggregate and hypothesis recomputed from the raw rows;
  * that the recorded verdicts follow the recorded thresholds.

It does NOT re-execute the E161 causal solver, and it is not independent review.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

OK, BAD = [], []


def check(name: str, cond: bool, detail: str = "") -> None:
    (OK if cond else BAD).append(name)
    print(("PASS " if cond else "FAIL ") + name + (f" — {detail}" if detail and not cond else ""))


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b) -> str:
    return hashlib.sha256(b).hexdigest()


def merkle(hashes):
    layer = sorted(hashes)
    if not layer:
        return "0" * 64
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [hashlib.sha256((layer[i] + layer[i + 1]).encode()).hexdigest()
                 for i in range(0, len(layer), 2)]
    return layer[0]


# ---- the capability, duplicated here on purpose -------------------------- #
_ONES = {"zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
         "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13,
         "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18,
         "nineteen": 19}
_TENS = {"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60,
         "seventy": 70, "eighty": 80, "ninety": 90}
_NUMWORD = (r"(?:twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety)"
            r"(?:[-\s](?:one|two|three|four|five|six|seven|eight|nine))?"
            r"|zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve"
            r"|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen")
UNIT = (r"per[\s-]?cent|pct\.?|percent(?:age)?(?:\s+points?)?"
        r"|out\s+of\s+(?:a\s+)?(?:hundred|100)|in\s+(?:a\s+)?(?:hundred|100)")
_UNIT_RE = re.compile(rf"\b(?:{UNIT})\b", re.I)
_SPELLED_RE = re.compile(rf"\b({_NUMWORD})\s+(?:{UNIT})\b", re.I)
_OUT100_RE = re.compile(r"\b(\d+)\s+out\s+of\s+(?:a\s+)?(?:hundred|100)\b", re.I)
_IN100_RE = re.compile(r"\b(\d+)\s+in\s+(?:a\s+)?(?:hundred|100)\b", re.I)
_DEC_RE = re.compile(r"\b(\d+)\.0+\b")
_COLON_RE = re.compile(r"\b(\d+)\s*:\s*100\b")
_PE_RE = re.compile(r"\b(\d+)\s+for\s+every\s+(?:100|hundred)\b", re.I)


def w2i(w):
    w = w.strip().lower().replace(" ", "-")
    if w in _ONES:
        return _ONES[w]
    if w in _TENS:
        return _TENS[w]
    if "-" in w:
        a, b = w.split("-", 1)
        if a in _TENS and b in _ONES:
            return _TENS[a] + _ONES[b]
    return None


MECH = {
    "unit_canon": lambda t: _UNIT_RE.sub("percent", t),
    "out_of_hundred": lambda t: _OUT100_RE.sub(lambda m: f"{m.group(1)} percent", t),
    "in_hundred": lambda t: _IN100_RE.sub(lambda m: f"{m.group(1)} percent", t),
    "spelled_pct": lambda t: _SPELLED_RE.sub(
        lambda m: (f"{w2i(m.group(1))} percent" if w2i(m.group(1)) is not None else m.group(0)), t),
    "decimal_canon": lambda t: _DEC_RE.sub(lambda m: m.group(1), t),
    "colon_ratio": lambda t: _COLON_RE.sub(lambda m: f"{m.group(1)} percent", t),
    "per_every_hundred": lambda t: _PE_RE.sub(lambda m: f"{m.group(1)} percent", t),
    "strip_unit": lambda t: _UNIT_RE.sub("", t),
    "noop": lambda t: t,
}
ORDER = ("spelled_pct", "out_of_hundred", "in_hundred", "colon_ratio", "per_every_hundred", "decimal_canon", "unit_canon", "strip_unit")


def apply_stack(text, mechs):
    s = set(mechs)
    for m in ORDER:
        if m in s:
            text = MECH[m](text)
    return text


def acc(rows):
    return sum(1 for r in rows if r["correct"]) / len(rows) if rows else float("nan")


def main() -> int:
    bundle = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent)
    man = json.loads((bundle / "MANIFEST.json").read_text())

    # 1. manifest
    body = {k: man[k] for k in man if k not in ("signature", "public_key")}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["public_key"])).verify(
            bytes.fromhex(man["signature"]), canon(body))
        check("manifest_signature", True)
    except Exception as e:
        check("manifest_signature", False, repr(e))

    present = {f["path"]: f for f in man["files"]}
    hashes_ok = True
    for path, meta in present.items():
        p = bundle / path
        if not p.exists() or sha(p.read_bytes()) != meta["sha256"]:
            hashes_ok = False
    check("file_hashes", hashes_ok, f"{len(present)} files")
    check("merkle_root", merkle([f["sha256"] for f in man["files"]]) == man["merkle_root"])

    report = json.loads((bundle / "ORG1_RUN_REPORT.json").read_text())
    reg = json.loads((bundle / "ORG1_REGISTRY.json").read_text())
    prereg = json.loads((bundle / "ORG1_PREREGISTRATION.json").read_text())

    # 2. registry chain
    prev, bad = "0" * 64, []
    for row in reg["capabilities"]:
        b = {k: row[k] for k in ("cap_id", "name", "generation", "parents", "limitations",
                                 "evidence", "state", "created_at", "prev_hash")}
        b["mechanisms"] = row["mechanisms"]
        h = hashlib.sha256((prev + sha(canon(b))).encode()).hexdigest()
        if row["prev_hash"] != prev or row["entry_hash"] != h:
            bad.append(row["cap_id"])
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(reg["public_key"])).verify(
                bytes.fromhex(row["signature"]), canon({**b, "entry_hash": row["entry_hash"]}))
        except Exception:
            bad.append(row["cap_id"] + ":sig")
        prev = row["entry_hash"]
    check("registry_chain_and_signatures", not bad, str(bad[:5]))
    verified = [c for c in reg["capabilities"] if c["state"] == "VERIFIED"]
    check("every_inherited_capability_has_passing_gates",
          all(c["evidence"].get("gates_passed") for c in verified), f"{len(verified)} verified")

    # 3. capability transformations, re-executed
    probe = json.loads((bundle / "capability_probe.json").read_text())
    mism = [p for p in probe if apply_stack(p["raw"], p["mechanisms"]) != p["transformed"]]
    check("capability_re_execution", not mism, f"{len(probe)} probes, {len(mism)} mismatched")

    # 4. holdout aggregates recomputed from rows
    holdout = report["holdout"]
    agg_ok = True
    for salt in ("primary", "replication"):
        for fam, arms in holdout[salt].items():
            for arm, value in arms.items():
                rows = json.loads((bundle / f"ORG1_ROWS_holdout_{salt}_{fam}.json").read_text())[arm]
                if abs(round(acc(rows), 4) - value) > 1e-9:
                    agg_ok = False
    check("holdout_aggregates_recompute", agg_ok)

    # 5. transfer
    tr_ok = True
    for salt in ("primary", "replication"):
        rows = json.loads((bundle / f"ORG1_ROWS_transfer_{salt}.json").read_text())
        seed, full = acc(rows["seed"]), acc(rows["inherited"])
        rec = report["transfer"]["holdout"][salt]
        if abs(round(seed, 4) - rec["seed"]) > 1e-9 or abs(round(full, 4) - rec["inherited"]) > 1e-9:
            tr_ok = False
        if abs(round(full - seed, 4) - rec["gain"]) > 1e-9:
            tr_ok = False
    check("transfer_arithmetic", tr_ok)
    check("transfer_verdict_follows_threshold",
          (report["transfer"]["verdict"] == "SUPPORTED")
          == all(v["gain"] >= 0.10 for v in report["transfer"]["holdout"].values()))

    # 6. composition
    comp_rows = json.loads((bundle / "ORG1_ROWS_composition.json").read_text())
    table = {k: round(acc(v), 4) for k, v in comp_rows.items()}
    check("composition_aggregates_recompute", table == report["composition"]["table"])
    comp = report["composition"]
    expect = table["inherited"] >= max(table["unit_only"], table["spelled_only"]) + 0.02
    check("composition_verdict_follows_rule", expect == comp["beats_best_component_by_2pp"])

    # 7. RSI-1 monotonicity recomputed from holdout rows
    seq = ["G0", "G1", "G2", "G3"]
    fams = ("per_cent", "out_of_100", "spelled", "mixed", "in_hundred", "decimal", "ratio_colon", "pct_phrase")
    r1 = report["rsi1"]
    mono_ok = True
    for salt in ("primary", "replication"):
        means = []
        for gen in seq:
            vals = []
            for fam in fams:
                rows = json.loads((bundle / f"ORG1_ROWS_holdout_{salt}_{fam}.json").read_text())[gen]
                vals.append(acc(rows))
            means.append(round(sum(vals) / len(vals), 4))
        if means != [r1["holdout_mean_accuracy_by_generation"][salt][g] for g in seq]:
            mono_ok = False
        if not all(means[i + 1] >= means[i] for i in range(len(means) - 1)):
            mono_ok = False
    check("rsi1_table_and_monotonicity", mono_ok)

    # 8. RSI-2 / RSI-3 verdict logic and evaluation accounting
    r2 = report["rsi2"]
    check("rsi2_evaluation_accounting",
          r2["voi"]["evaluations"] == len(r2["voi"]["trace"])
          and r2["fixed"]["evaluations"] == len(r2["fixed"]["trace"]))
    r2_expected = bool(r2["voi"]["verified"] and (not r2["fixed"]["verified"]
                                                  or r2["voi"]["dev"] >= r2["fixed"]["dev"] - 1e-9)
                       and r2["voi"]["evaluations"] < r2["fixed"]["evaluations"])
    check("rsi2_verdict_follows_rule", (r2["verdict"] == "SUPPORTED") == r2_expected)
    r3 = report["rsi3"]
    p2_meas = sum(1 for e in r3["p2"]["trace"] if "dev" in e)
    check("rsi3_evaluation_accounting", p2_meas == r3["p2_candidate_measurements"])
    r3_expected = bool(r3["p2"]["verified"] and (
        r3["p2_candidate_measurements"] < r3["p1_candidate_measurements"]
        or (r3["p2_candidate_measurements"] == r3["p1_candidate_measurements"]
            and r3["p1"]["verified"] and r3["p2"]["dev"] > r3["p1"]["dev"] + 1e-9)))
    check("rsi3_verdict_follows_rule", (r3["verdict"] == "SUPPORTED") == r3_expected)

    # 9. thresholds unchanged from the pre-registration
    check("preregistered_thresholds_intact",
          prereg["thresholds"]["min_gain_dev"] == report["thresholds"]["min_gain_dev"]
          and prereg["thresholds"]["alpha"] == report["thresholds"]["alpha"])

    # 10. status line
    adv = report.get("adversarial", {})
    check("adversarial_block_present", adv.get("verdict") == "SUPPORTED",
          str(adv.get("label_shuffle_control")))
    check("status_line_present", "AGI: NOT ESTABLISHED" in report["status"]
          and "RSI: EXPERIMENTAL" in report["status"])

    print(f"\n{len(OK)} passed, {len(BAD)} failed")
    return 0 if not BAD else 1


if __name__ == "__main__":
    sys.exit(main())
