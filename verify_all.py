#!/usr/bin/env python3
"""Verify every CAIN-42 evidence bundle in this repo on your own machine.

    python3 -m venv v && v/bin/pip install -r requirements-audit.txt
    v/bin/python verify_all.py --full      # run every bundle's own verifier
    v/bin/python verify_all.py             # quick: all integrity checks, only verifiers measured under 3 s
    v/bin/python verify_all.py --full NAME # only bundles whose name contains NAME
    options: --json OUT   --jobs N   --timeout SECONDS (per verifier, default 600)

For each bundle:
  seal      Ed25519 signature of the OMEGA seal, against the key pinned in this file; the seal must name this bundle
  root      the Merkle root inside the signed seal is recomputed from the bundle's own file list
  files     every listed file is present with the listed SHA-256
  ledger    all bytes AND file names, including the verifier script, match the signed content ledger of 2026-12-07
  verifier  the bundle's own verifier runs on a clean copy with `python3 -I` and exits 0

States
  PASS         all five hold
  PARTIAL      nothing failed, but something was not checked or cannot be, or the record has no seal (reasons printed)
  UNSUPPORTED  integrity holds, but the bundle has no verifier that runs unattended outside the vendor's systems
  BLOCKED      could not be tested here: timeout, missing Python package, missing seal file
  FAIL         a check ran and failed. A published explanation never changes a FAIL.
Exit code: 0 only if every bundle is PASS; 1 if any FAIL; 2 otherwise (incomplete, including quick mode).

Limits: the seals, the ledger, the verifiers and this script all come from the same vendor. PASS means the published
records are intact and internally consistent. It does not re-run the experiments, and it is not a third-party review.
Verifiers are programs: run them in a container or VM if you do not trust them.
"""
import argparse, base64, hashlib, itertools, json, os, re, shutil, subprocess, sys, tempfile, time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

VERSION = "2.1.0"
HERE = Path(__file__).resolve().parent
PINNED = {"8fcdf85b4a675f0e": "FkHArqH0TyLOOqTFtDaJqUUWj8XhXF4EGmxkaaqoWFA="}   # also at cainstudio.online/fabric/omega-seal
LEDGER = "omega-content-ledger-2026-12-07"

HEX = re.compile(r"[0-9a-f]{64}$")
sha = lambda b: hashlib.sha256(b).digest()
NODE = {"hex": lambda a, b: sha((a.hex() + b.hex()).encode()), "bar": lambda a, b: sha((a.hex() + "|" + b.hex()).encode()),
        "raw": lambda a, b: sha(a + b), "01": lambda a, b: sha(b"\x01" + a + b), "weak": lambda a, b: sha(b"\x00" + a + b"\x01")}


def _hexnode_empty(a):
    return sha(a.hex().encode())


def compute(files: list, s: dict) -> str:
    """files: [(path, sha256hex)] in listing order."""
    it = {"hash": lambda: sorted(files, key=lambda x: x[1]), "path": lambda: sorted(files)}.get(s.get("order"), lambda: list(files))()
    text = {"k:v": lambda k, v: f"{k}:{v}", "v  k": lambda k, v: f"{v}  {k}", "k0v": lambda k, v: f"{k}\0{v}"}
    if "flat" in s:
        f = s["flat"]
        if f in ("json", "jsond"):
            return sha(json.dumps(dict(files), sort_keys=True, separators=(",", ":") if f == "json" else None).encode()).hex()
        if f == "hb":
            return sha(b"".join(bytes.fromhex(v) for _, v in it)).hex()
        parts = [v if f == "h" else text[f](k, v) for k, v in it]
        if s.get("order") == "leaf":
            parts.sort()
        return sha((s["sep"].join(parts) + s["end"]).encode()).hex()
    if s["leaf"] == "h":
        lv = [bytes.fromhex(v) for _, v in it]
    elif s["leaf"].startswith("00"):                      # 0x00 prefix directly on the text
        lv = [sha(b"\x00" + text[s["leaf"][2:]](k, v).encode()) for k, v in it]
    else:
        lv = [sha(text[s["leaf"]](k, v).encode()) for k, v in it]
    if s["order"] == "leaf":
        lv.sort()
    if s["pre"] == "00":
        lv = [sha(b"\x00" + x) for x in lv]
    node = NODE[s["node"]]
    while len(lv) > 1:
        nx = [node(lv[i], lv[i + 1]) for i in range(0, len(lv) - 1, 2)]
        if len(lv) % 2:
            nx.append(node(lv[-1], lv[-1]) if s["odd"] == "dup" else lv[-1] if s["odd"] == "up" else node(lv[-1], b""))
        lv = nx
    return lv[0].hex() if lv else sha(b"").hex()


def schemes():
    yield {"order": "hash", "leaf": "h", "pre": "", "node": "hex", "odd": "dup"}          # by far the most common
    for leaf, pre, node, odd, order in itertools.product(("h", "k:v", "v  k", "00k:v", "k0v"), ("", "00"), ("01", "hex", "raw", "bar", "weak"),
                                                         ("dup", "up", "empty"), ("hash", "path", "file", "leaf")):
        yield {"order": order, "leaf": leaf, "pre": pre, "node": node, "odd": odd}
    for f, order, sep, end in itertools.product(("h", "k:v", "v  k", "k0v"), ("hash", "path", "file", "leaf"), ("", "\n"), ("", "\n")):
        yield {"flat": f, "order": order, "sep": sep, "end": end}
    for order in ("hash", "path", "file"):
        yield {"flat": "hb", "order": order}
    yield {"flat": "json"}
    yield {"flat": "jsond"}


def parse_sums(t: str) -> list:
    out = []
    for ln in t.splitlines():
        p = ln.strip().split(None, 1)
        if len(p) == 2 and HEX.match(p[0]):
            out.append((re.sub(r"^\*?(\./)?", "", p[1]), p[0]))
    return out


def file_maps(d: Path):
    """Every (source file, [(path, hash)]) listing a bundle publishes at its top level."""
    names = ["MANIFEST.json", "manifest.json"] + sorted(p.name for p in d.glob("*MANIFEST*.json")) + ["MANIFEST.sha256", "SHA256SUMS"]
    for n in dict.fromkeys(names):
        p = d / n
        if not p.is_file():
            continue
        if not n.endswith(".json"):
            m = parse_sums(p.read_text(errors="replace"))
            if m:
                yield n, m
            continue
        try:
            j = json.loads(p.read_text())
        except ValueError:
            continue
        for o in (j, j.get("body") if isinstance(j, dict) else None):
            f = o.get("files") if isinstance(o, dict) else None
            m = []
            if isinstance(f, dict):
                m = [(k, v.get("sha256") if isinstance(v, dict) else v) for k, v in f.items()]
            elif isinstance(f, list) and f and all(isinstance(x, dict) for x in f):
                m = [(x.get("path") or x.get("name") or x.get("file"), x.get("sha256") or x.get("hash")) for x in f]
            elif isinstance(f, list) and f and all(isinstance(x, str) for x in f):   # names only: hash the files themselves
                m = [(x, hashlib.sha256((d / x).read_bytes()).hexdigest()) for x in f if (d / x).is_file()]
                m = m if len(m) == len(f) else []
            if m and all(isinstance(k, str) and isinstance(v, str) and HEX.match(v) for k, v in m):
                yield n, m


def norm(root: str) -> str:
    """One seal (OMEGA-000001315) recorded its root with a literal backslash-n suffix."""
    return (root or "").strip().removesuffix("\\n")


def sealed_root(seal: dict) -> str:
    """The root inside the signed seal: the last component of the signed action path."""
    return norm(((seal.get("action") or {}).get("path") or "").split("/")[-1])


def recompute(d: Path, root: str, hint: dict | None = None):
    """Find the published listing + formula that reproduces `root`. Returns {source, scheme, files} or None."""
    for pre, names in (("manifest-sha256:", [p.name for p in d.glob("*.json") if "MANIFEST" in p.name.upper()]), ("sha256sums:", ["SHA256SUMS"])):
        if root.startswith(pre):
            for n in names:
                if (d / n).is_file() and hashlib.sha256((d / n).read_bytes()).hexdigest() == root[len(pre):]:
                    m = dict(file_maps(d)).get(n)
                    return {"source": n, "scheme": {"file_sha256": n}, "files": m or []}
            return None
    root = norm(root)
    maps = list(file_maps(d))
    if hint:
        for n, m in maps:
            if n == hint.get("source") and "file_sha256" not in hint["scheme"] and compute(m, hint["scheme"]) == root:
                return {"source": n, "scheme": hint["scheme"], "files": m}
    for n, m in maps:
        for s in schemes():
            if compute(m, s) == root:
                return {"source": n, "scheme": s, "files": m}
        for s in ({"order": "hash", "leaf": "h", "pre": "", "node": "hex", "odd": "up"},):      # the listing itself is an extra leaf
            if compute(m + [(n, hashlib.sha256((d / n).read_bytes()).hexdigest())], s) == root:
                return {"source": n, "scheme": {**s, "self": True}, "files": m}
    p = d / "MANIFEST.json"                                # no file listing: root = SHA-256 of the canonical manifest
    if p.is_file():
        c = json.dumps(json.loads(p.read_text()), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if hashlib.sha256(c.encode()).hexdigest() == root:
            return {"source": p.name, "scheme": {"canonical_json": p.name}, "files": []}
    return None

# ---------------------------------------------------------------- published explanations (never change a result)
KNOWN = {
  "e165-self-improver-breakthrough-2026-11-24": "candidate source diffs are withheld from the public copy (IP); the bundle verifier requires them",
  "e295-complete-version-space-2026-11-25": "study WITHDRAWN before publication (unsound candidate filter); kept as a record, not cited as evidence",
  "frj-research-judgment-2026-11-29": "two files were added after sealing; its verifier requires the exact sealed file set",
  "gtx-governed-transfer-2026-11-29": "GTX_VERIFICATION_RESULTS.json was regenerated after sealing",
  "rsi-kit-2-2026-11-30": "a reviewer kit, not a study: it expects the vendor's clawx-site/evidence directory layout",
  "rsi-reviewer-kit-2026-11-30": "a reviewer kit, not a study: it expects the vendor's clawx-site/evidence directory layout",
  "clr-continual-governed-memory-2026-11-29": "its verifier recomputes from the vendor's private traffic database, so nobody outside can run it",
  "real-precision-repair-2026-11-29": "its verifier re-reads private key files that are never published, so nobody outside can run it fully",
}
HELPERS = re.compile(r"^verify_(qaas_receipt|pbft_qc_bundle|dag_bundle)\.py$")
OWN_FILES = {"__pycache__"}


def fsha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def content(d):
    ps = sorted(p.relative_to(d).as_posix() for p in d.rglob("*") if p.is_file() and not OWN_FILES & set(p.parts))
    return hashlib.sha256("".join(f"{fsha(d / p)}  {p}\n" for p in ps).encode()).hexdigest()


def seal_problem(s, name):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    key = PINNED.get(s.get("key_id"))
    if not key:
        return "seal_key_not_pinned"
    body = json.dumps({k: v for k, v in s.items() if k != "signature_b64"}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    msg = "cain42.omega-seal.v1\x1f" + hashlib.sha256(body.encode()).hexdigest()
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(key)).verify(base64.b64decode(s["signature_b64"]), msg.encode())
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return "seal_signature_invalid"
    if not s["action"]["path"].startswith(f"publish/evidence/{name}/"):
        return "seal_is_for_another_bundle"
    return None


def safe(d, k):
    """A listed path must stay inside the bundle."""
    p = (d / k)
    return not os.path.isabs(k) and d.resolve() in p.resolve().parents


def integrity(d, name, seal):
    """-> (fail reasons, partial reasons, info)"""
    fail, part, info = [], [], {}
    p = seal_problem(seal, name)
    if p:
        return [p], part, info
    info["seal"] = seal["seal_label"]
    if seal.get("verdict") != "ALLOWED" or seal.get("authorizes") is not True:
        part.append("sealed_NO")
    rc = recompute(d, sealed_root(seal))
    if not rc:
        return ["sealed_root_not_reproducible"], part, info
    info["listing"], listed = rc["source"], rc["files"]
    if rc["scheme"].get("node") == "weak":
        part.append("weak_root_covers_first_file_only")
    withheld = {}
    if (d / "SOURCE_WITHDRAWN.json").is_file():
        withheld = {f["path"]: f["sha256"] for f in json.loads((d / "SOURCE_WITHDRAWN.json").read_text())["files"]}
    n = 0
    for k, h in listed:
        if not safe(d, k):
            fail.append(f"unsafe_path:{k}")
        elif not (d / k).is_file():
            (part if withheld.get(k) == h else fail).append(f"{'withheld' if withheld.get(k) == h else 'missing'}:{k}")
        elif fsha(d / k) != h:
            fail.append(f"changed:{k}")
        else:
            n += 1
    info["files_verified"] = n
    return fail, part, info


def own_listing(d):
    """Unsealed record: only its own file list can be checked."""
    src, m = next(iter(file_maps(d)), (None, []))
    bad = [f"missing_or_changed:{k}" for k, h in m if not safe(d, k) or not (d / k).is_file() or fsha(d / k) != h]
    return bad, len(m) - len(bad)


def load_ledger():
    """The ledger is trusted only if its own seal, root and files verify. -> (rows or None, problem)"""
    d, s = HERE / "audit-kit/ledger", HERE / f"audit-kit/seals/{LEDGER}.json"
    if not d.is_dir() or not s.is_file():
        return None, "ledger_absent"
    fail, part, _ = integrity(d, LEDGER, json.loads(s.read_text()))
    return (None, "ledger_invalid:" + (fail + part)[0]) if fail or part else (json.loads((d / "LEDGER.json").read_text())["bundles"], None)


def pick_verifier(d):
    vs = [p.name for p in d.glob("verify*.py") if not HELPERS.match(p.name)]
    return next(iter(sorted([v for v in vs if "offline" in v] or vs, key=lambda v: (len(v), v))), None)


def classify(rc, out):
    if rc == 0:
        return "ok", None
    m = re.search(r"ModuleNotFoundError: No module named '([\w.]+)'", out)
    if m:
        top = m.group(1).split(".")[0]
        return ("unsupported", "verifier_imports_withheld_code:" + top) if top in ("cain", "scripts", "keystone") else ("blocked", "python_package_missing:" + top)
    if rc == 2 and re.search(r"\busage:", out):
        return "usage", None
    return "fail", f"verifier_exit_{rc}"


def run(argv, cwd, timeout):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(cwd), "LANG": "C.UTF-8", "OMP_NUM_THREADS": "1", "OPENBLAS_NUM_THREADS": "1"}
    for k in ("SYSTEMROOT", "TMPDIR", "TEMP", "LD_LIBRARY_PATH"):
        if k in os.environ:
            env[k] = os.environ[k]
    try:
        p = subprocess.run([sys.executable, "-I", *argv], cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=timeout)
        return p.returncode, (p.stdout + p.stderr)
    except subprocess.TimeoutExpired:
        return None, ""


def run_verifier(d, v, timeout):
    """-> (state, reason, last output line)"""
    tmp = Path(tempfile.mkdtemp(prefix="cain42-verify-"))
    try:
        c = tmp / d.name
        shutil.copytree(d, c, ignore=shutil.ignore_patterns(*OWN_FILES))
        if v == "verify_omega_seal.py" and (c / "live-seals").is_dir():
            return omega_bundle(c, timeout)
        for args in ([str(c)], []):              # some verifiers take no argument; retry only after a usage error, never after a failure
            rc, out = run([str(c / v), *args], c, timeout)
            if rc is None:
                return "blocked", f"timeout_{timeout:.0f}s", ""
            st, why = classify(rc, out)
            if st != "usage":
                return st, why, (out.strip().splitlines() or [""])[-1][:300]
        return "unsupported", "verifier_needs_arguments", ""
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def omega_bundle(c, timeout):
    """Every live seal must verify and the forged YES must be rejected."""
    seals, forged = sorted((c / "live-seals").glob("*.json")), c / "forged-yes-must-fail.json"
    call = lambda p: run([str(c / "verify_omega_seal.py"), str(p), "--keys", str(c / "pinned-keys.json")], c, timeout)[0]
    bad = [p.name for p in seals if call(p) != 0]
    if not seals or bad or not forged.is_file() or call(forged) in (0, None):
        return "fail", f"live_seals_bad:{len(bad)}_or_forged_seal_accepted", ""
    return "ok", None, f"{len(seals)} live seals valid; forged YES rejected"


def check(d, ledger, ledger_problem, do_run, timeout):
    t0, r = time.time(), {"bundle": d.name}
    blocked, unsup = [], []
    sp = HERE / f"audit-kit/seals/{d.name}.json"
    fail, part = [], []
    try:
        if sp.is_file():
            fail, part, info = integrity(d, d.name, json.loads(sp.read_text()))
            r.update(info)
        elif ledger is not None and d.name not in ledger:      # published as a record without an OMEGA seal
            part.append("no_omega_seal")
            fail, r["files_verified"] = own_listing(d)
        else:
            blocked.append("seal_file_missing")
        if ledger is None:
            part.append(ledger_problem)
        elif d.name not in ledger:
            part.append("not_in_content_ledger")
        elif content(d) != ledger[d.name]["content_sha256"]:
            fail.append("content_differs_from_ledger")
    except (ValueError, KeyError, TypeError, AttributeError, OSError) as e:
        fail.append(f"unreadable_record:{type(e).__name__}")
    v = pick_verifier(d)
    r["verifier"] = v
    if fail:                                     # never execute code from a bundle whose bytes do not check out
        r["verifier_state"] = "not_run_integrity_failed"
    elif not v:
        r["verifier_state"] = "none"; unsup.append("no_verifier")
    elif not do_run(d.name):
        r["verifier_state"] = "not_run_quick_mode"; part.append("verifier_not_run_quick_mode")
    else:
        st, why, r["tail"] = run_verifier(d, v, timeout)
        r["verifier_state"] = st
        {"fail": fail, "blocked": blocked, "unsupported": unsup}.get(st, []).append(why)
    r["state"] = "FAIL" if fail else "BLOCKED" if blocked else "UNSUPPORTED" if unsup else "PARTIAL" if part else "PASS"
    r["reasons"] = fail + blocked + unsup + part
    if d.name in KNOWN and r["state"] != "PASS":
        r["published_explanation"] = KNOWN[d.name]
    r["seconds"] = round(time.time() - t0, 2)
    return r


def main():
    ap = argparse.ArgumentParser(description="Verify CAIN-42 evidence bundles", epilog="states and limits: see the top of this file")
    ap.add_argument("name", nargs="?", default=""); ap.add_argument("--full", action="store_true")
    ap.add_argument("--json", default="VERIFY_RESULTS.json"); ap.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    ap.add_argument("--timeout", type=float, default=600)
    a = ap.parse_args()
    try:
        import cryptography  # noqa: F401
    except ImportError:
        print("BLOCKED: pip install cryptography (needed to check seal signatures)"); return 2
    ds = sorted(d for k in ("bundles", "bundle") for d in (HERE / k).glob("*") if d.is_dir() and a.name in d.name)
    if not ds:
        print("BLOCKED: no bundles matched; nothing was verified"); return 2
    try:
        timing = json.loads((HERE / "VERIFY_TIMING.json").read_text())
    except (OSError, ValueError):
        timing = {}
    ledger, lp = load_ledger()
    quick = lambda n: a.full or timing.get(n, 99) <= 3.0
    with ThreadPoolExecutor(a.jobs) as ex:
        res = list(ex.map(lambda d: check(d, ledger, lp, quick, a.timeout), ds))
    for r in res:
        print(f"{r['state']:<11} {r['bundle']}  {r.get('seal', '-')}  files={r.get('files_verified', 0)}  verifier={r['verifier_state']}"
              + (f"  {r['reasons'][:3]}" if r["reasons"] else "") + (f"  [published: {r['published_explanation']}]" if "published_explanation" in r else ""))
    c = Counter(r["state"] for r in res)
    summ = {"kit": VERSION, "mode": "full" if a.full else "quick", "bundles": len(res), **{s: c[s] for s in ("PASS", "PARTIAL", "UNSUPPORTED", "BLOCKED", "FAIL")},
            "verifiers_run_ok": sum(r["verifier_state"] == "ok" for r in res), "ledger": lp or "verified", "python": sys.version.split()[0]}
    Path(a.json).write_text(json.dumps({"summary": summ, "results": res}, indent=1))
    print(json.dumps(summ))
    return 1 if c["FAIL"] else 0 if c["PASS"] == len(res) else 2


if __name__ == "__main__":
    sys.exit(main())
