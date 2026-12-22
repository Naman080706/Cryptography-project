"""Pure-Python rule-aware crack harness (FR-4 / Experiment: timed crack).

For each synthetic test PDF in the manifest, mount the realistic attack: the
attacker knows the customer's name (leaked by the email) and brute-forces the
remaining documented fields. We measure this laptop's guess rate on the actual
file, then either run the attack to recovery and log the real wall-clock time, or
-- when full enumeration would take far longer than TIME_BUDGET -- log a
projection from the measured rate. Writes results.json.

No hashcat/GPU: a single-threaded CPU floor. hashcat on a GPU is orders of
magnitude faster, so a crack that falls here falls faster in practice. Synthetic
files only (PRD §10).

    python crack.py
"""
import calendar
import csv
import io
import itertools
import json
import os
import platform
import string
from datetime import datetime, timezone
from pathlib import Path
from statistics import median
from time import perf_counter

import pikepdf

from identities import generate_identities
from keyspace import rule_keyspace

TIME_BUDGET = 45.0          # run a real crack if the expected time is within this
CANDIDATE_CAP = 5_000_000   # never enumerate a space larger than this
RATE_WINDOW = 0.5           # seconds spent measuring this file's guess rate

YEARS = list(range(1940, 2007))
_DDMM = [f"{d:02d}{m:02d}" for m in range(1, 13)
         for d in range(1, calendar.monthrange(2000, m)[1] + 1)]   # 366 valid dates


def token_pool(tok, name):
    """All candidate strings for one rule token. NAME* is fixed (name known);
    every other field spans its full documented space."""
    if tok.startswith("NAME"):
        return [name.replace(" ", "")[:int(tok[4:])].upper()]
    if tok == "DDMM":
        return _DDMM
    if tok == "DDMMYY":
        return [dm + f"{y:02d}" for dm in _DDMM for y in range(100)]
    if tok == "DDMMYYYY":
        return [dm + str(y) for dm in _DDMM for y in YEARS]
    if tok == "MMYYYY":
        return [f"{m:02d}{y}" for m in range(1, 13) for y in YEARS]
    if tok == "YYYY":
        return [str(y) for y in YEARS]
    if tok == "YY":
        return [f"{y:02d}" for y in range(100)]
    if tok.startswith("DIGITS"):
        n = int(tok[6:])
        return [f"%0{n}d" % i for i in range(10 ** n)]
    if tok.startswith("ALNUM"):
        n = int(tok[5:])
        al = string.ascii_uppercase + string.digits
        return ["".join(p) for p in itertools.product(al, repeat=n)]
    raise ValueError(f"cannot enumerate token: {tok!r}")   # e.g. PAN (gated before here)


def candidates(rule_tokens, name):
    pools = [token_pool(t, name) for t in rule_tokens.split()]
    for combo in itertools.product(*pools):
        yield "".join(combo)


def _try(data, pw):
    try:
        with pikepdf.open(io.BytesIO(data), password=pw):
            return True
    except pikepdf.PasswordError:
        return False


def _rate(data):
    n = 0
    t0 = perf_counter()
    while perf_counter() - t0 < RATE_WINDOW:
        _try(data, f"{n:09d}")
        n += 1
    return n / (perf_counter() - t0)


def _run_attack(data, rule_tokens, name, time_cap):
    t0 = perf_counter()
    attempts = 0
    for cand in candidates(rule_tokens, name):
        attempts += 1
        if _try(data, cand):
            return True, attempts, perf_counter() - t0, cand
        if perf_counter() - t0 > time_cap:
            break
    return False, attempts, perf_counter() - t0, None


def crack(data, rule_tokens, name):
    """Attack one file; return a result dict (real recovery or measured-rate projection)."""
    ks = rule_keyspace(rule_tokens, name_known=True)
    rate = _rate(data)
    expected_seconds = max(1, ks // 2) / rate      # true value is on average mid-space

    if ks <= CANDIDATE_CAP and expected_seconds <= TIME_BUDGET:
        found, attempts, wall, pw = _run_attack(data, rule_tokens, name, time_cap=3 * TIME_BUDGET)
        if found:
            return {"recovered": True, "method": "recovered",
                    "wall_clock_seconds": round(wall, 3), "attempts": attempts,
                    "guesses_per_sec": round(attempts / wall, 1) if wall else round(rate, 1),
                    "recovered_password": pw, "projected_seconds": None}

    return {"recovered": False, "method": "projected",
            "wall_clock_seconds": round(RATE_WINDOW, 3), "attempts": 0,
            "guesses_per_sec": round(rate, 1), "recovered_password": None,
            "projected_seconds": round(expected_seconds, 1)}


def _fmt(s):
    if s < 90:
        return f"{s:.1f} s"
    if s < 5400:
        return f"{s / 60:.1f} min"
    if s < 172800:
        return f"{s / 3600:.1f} h"
    if s < 3.15e9:
        return f"{s / 86400:.1f} d"
    return f"{s / 3.15e7:,.0f} yr"


def _summary(results):
    groups = {}
    for r in results:
        secs = r["wall_clock_seconds"] if r["recovered"] else r["projected_seconds"]
        groups.setdefault((r["institution"], r["statement_type"], r["pdf_revision"]),
                          []).append((secs, r["recovered"]))
    print(f"\n{'institution':<20}{'type':<13}{'rev':<10}{'median time':>13}  result")
    print("-" * 78)
    for (inst, st, rev), v in groups.items():
        secs = median(s for s, _ in v)
        tag = "cracked" if all(rec for _, rec in v) else "projected (not run to completion)"
        print(f"{inst[:19]:<20}{st[:12]:<13}{rev:<10}{_fmt(secs):>13}  {tag}")


def main(manifest="test_pdfs/manifest.csv", out="results.json"):
    base = Path(__file__).parent
    rows = list(csv.DictReader(open(base / manifest, encoding="utf-8")))
    ids = sorted({r["synthetic_identity_id"] for r in rows})
    names = {i.id: i.name for i in generate_identities(len(ids))}
    hw = (f"{platform.processor() or platform.machine()} / {os.cpu_count()} cores / "
          f"Python {platform.python_version()} / pure-Python single-thread")

    results = []
    for r in rows:
        data = (base / "test_pdfs" / r["file"]).read_bytes()
        res = crack(data, r["rule_tokens"], names[r["synthetic_identity_id"]])
        if res["recovered"] and res["recovered_password"] != r["password"]:
            raise SystemExit(f"recovered wrong password for {r['file']}")   # ground-truth check
        results.append({
            "institution": r["institution"], "statement_type": r["statement_type"],
            "rule_tokens": r["rule_tokens"], "synthetic_identity_id": r["synthetic_identity_id"],
            "pdf_revision": r["pdf_revision"], "hashcat_mode": int(r["hashcat_mode"]),
            "keyspace_size": rule_keyspace(r["rule_tokens"], False),
            "keyspace_size_name_known": rule_keyspace(r["rule_tokens"], True),
            "hardware": hw,
            "run_timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            **res,
        })

    json.dump(results, open(base / out, "w", encoding="utf-8"), indent=2)
    n_real = sum(r["recovered"] for r in results)
    print(f"Wrote {out}: {len(results)} runs, {n_real} real timed cracks, "
          f"{len(results) - n_real} projected.")
    _summary(results)


if __name__ == "__main__":
    main()
