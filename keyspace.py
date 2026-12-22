"""Keyspace audit (FR-2 / Experiment 1).

Reads catalogue.csv, computes each documented rule's guess-space twice --
assuming the attacker already knows the customer's name, and assuming they do
not -- and writes keyspace_table.csv. Pure stdlib: no external tools.

The keyspace is driven by the `rule_tokens` column (a small semantic DSL), not
by `rule_mask`: a raw hashcat mask cannot express a valid-date count or the
name-known/unknown distinction FR-2 requires. `rule_mask` is kept for the later
hashcat harness (FR-4).
"""
import csv
import math
from pathlib import Path

# --- Assumptions (documented; edit here to re-run the audit under other ranges).
DOB_YEAR_MIN = 1940
DOB_YEAR_MAX = 2006                       # ~18+ as of statement date
YEAR_SPAN = DOB_YEAR_MAX - DOB_YEAR_MIN + 1
VALID_DDMM = 366                          # distinct valid (day, month) dates


def token_space(tok, name_known):
    """Guesses contributed by one rule token. A NAME* field collapses to 1 when
    the attacker knows the name (often leaked by the email itself); every other
    field is guessed regardless."""
    if tok.startswith("NAME"):
        return 1 if name_known else 26 ** int(tok[4:])
    if tok == "DDMM":
        return VALID_DDMM
    if tok == "DDMMYY":
        return VALID_DDMM * 100
    if tok == "DDMMYYYY":
        return VALID_DDMM * YEAR_SPAN
    if tok == "MMYYYY":
        return 12 * YEAR_SPAN
    if tok == "YYYY":
        return YEAR_SPAN
    if tok == "YY":
        return 100
    if tok == "PAN":                      # structure AAAAA9999A
        return 26 ** 6 * 10 ** 4
    if tok.startswith("DIGITS"):
        return 10 ** int(tok[6:])
    if tok.startswith("ALNUM"):
        return 36 ** int(tok[5:])
    raise ValueError(f"unknown rule token: {tok!r}")


def rule_keyspace(rule_tokens, name_known):
    """Product of token spaces for a whitespace-separated rule."""
    toks = rule_tokens.split()
    if not toks:
        raise ValueError("empty rule")
    space = 1
    for tok in toks:
        space *= token_space(tok, name_known)
    return space


def audit(catalogue="catalogue.csv", out="keyspace_table.csv"):
    base = Path(__file__).parent
    with open(base / catalogue, encoding="utf-8") as f:
        rows_in = [r for r in csv.DictReader(f) if r["rule_tokens"].strip()]

    rows_out = []
    for r in rows_in:
        kk = rule_keyspace(r["rule_tokens"], name_known=True)
        ku = rule_keyspace(r["rule_tokens"], name_known=False)
        rows_out.append({
            "institution": r["institution"],
            "statement_type": r.get("statement_type", ""),
            "rule_plain_english": r.get("rule_plain_english", ""),
            "keyspace_name_known": kk,
            "keyspace_name_unknown": ku,
            "bits_name_known": round(math.log2(kk), 1),
            "bits_name_unknown": round(math.log2(ku), 1),
        })

    with open(base / out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows_out[0].keys()))
        w.writeheader()
        w.writerows(rows_out)
    return rows_out


def _print(rows):
    print(f"{'institution':<22}{'rule':<38}{'name-known':<26}name-unknown")
    print("-" * 110)
    for r in rows:
        kk = f"{r['keyspace_name_known']:,} ({r['bits_name_known']}b)"
        ku = f"{r['keyspace_name_unknown']:,} ({r['bits_name_unknown']}b)"
        print(f"{r['institution'][:21]:<22}{r['rule_plain_english'][:37]:<38}{kk:<26}{ku}")


if __name__ == "__main__":
    rows = audit()
    _print(rows)
    print(f"\nWrote keyspace_table.csv ({len(rows)} rules). "
          f"DOB year range {DOB_YEAR_MIN}-{DOB_YEAR_MAX}. "
          f"Fix target for comparison: ~77 bits.")
