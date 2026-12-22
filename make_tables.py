"""FR-8: regenerate every paper table from source, in one command.

Also emits the FR-5 summary tables (keyspace by institution; crack time by
encryption revision) and the FR-7 fix-overhead table.

    python make_tables.py              # reuse test_pdfs/ and results.json if present
    python make_tables.py --recrack    # rebuild the test PDFs and re-run the crack too

Synthetic data only (PRD §10).
"""
import csv
import io
import json
import os
import sys
from collections import defaultdict
from pathlib import Path
from statistics import median

import pikepdf

import crack
import keyspace
import make_test_pdfs
from fix import generate_passphrase, measure

BASE = Path(__file__).parent


def sample_pdf(kb):
    """A plain single-page PDF padded with ~kb KB of incompressible data, for the
    FR-7 size/latency sweep."""
    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page(page_size=(612, 792))
    pdf.Root["/PadBlob"] = pdf.make_indirect(pikepdf.Stream(pdf, os.urandom(kb * 1024)))
    b = io.BytesIO()
    pdf.save(b)
    return b.getvalue()


def build_cracktime_table(results):
    """Crack time vs encryption revision, one row per rule, weakest keyspace first
    (FR-5). Time is the real wall-clock where recovered, else the projection."""
    cells = defaultdict(lambda: defaultdict(list))
    keyspace_known = {}
    for r in results:
        key = (r["institution"], r["statement_type"], r["rule_tokens"])
        keyspace_known[key] = r["keyspace_size_name_known"]
        secs = r["wall_clock_seconds"] if r["recovered"] else r["projected_seconds"]
        cells[key][r["pdf_revision"]].append((secs, r["recovered"]))

    rows = []
    for key in sorted(cells, key=lambda k: keyspace_known[k]):
        inst, st, rule = key
        row = {"institution": inst, "statement_type": st, "rule_tokens": rule,
               "keyspace_name_known": keyspace_known[key]}
        for rev in ("RC4-128", "AES-256"):
            v = cells[key].get(rev)
            row[f"{rev}_median_s"] = round(median(s for s, _ in v), 3) if v else ""
            row[f"{rev}_result"] = ("cracked" if all(rec for _, rec in v) else "projected") if v else ""
        rows.append(row)
    return rows


def fix_overhead(sizes_kb=(5, 10, 25, 50, 100, 200, 400, 800, 1600, 3200)):
    """Fix (AES-256 + passphrase) vs legacy (RC4-128 + weak pw): size and
    lock/unlock latency across >=10 varied PDFs (FR-7)."""
    rows = []
    for kb in sizes_kb:
        data = sample_pdf(kb)
        pp, _ = generate_passphrase()
        m = measure(data, pp)
        rows.append({
            "target_kb": kb, "original_bytes": m["original_bytes"],
            "legacy_bytes": m["legacy"]["bytes"], "fix_bytes": m["fix"]["bytes"],
            "fix_size_overhead_bytes": m["fix"]["bytes"] - m["original_bytes"],
            "legacy_lock_s": m["legacy"]["lock_s"], "fix_lock_s": m["fix"]["lock_s"],
            "legacy_unlock_s": m["legacy"]["unlock_s"], "fix_unlock_s": m["fix"]["unlock_s"],
        })
    return rows


def _write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main(recrack=False):
    print("1/4 keyspace table -> keyspace_table.csv")
    keyspace.audit()

    manifest = BASE / "test_pdfs" / "manifest.csv"
    if recrack or not manifest.exists():
        print("2/4 test PDFs -> test_pdfs/")
        make_test_pdfs.main()
    else:
        print("2/4 test PDFs (reusing test_pdfs/)")

    results_path = BASE / "results.json"
    if recrack or not results_path.exists():
        print("3/4 crack harness (slow) -> results.json")
        crack.main()
    else:
        print("3/4 crack (reusing results.json)")

    results = json.loads(results_path.read_text(encoding="utf-8"))
    tables = BASE / "tables"
    tables.mkdir(exist_ok=True)
    ct = build_cracktime_table(results)
    _write_csv(tables / "cracktime_by_revision.csv", ct)
    print("4/4 fix-overhead sweep -> tables/fix_overhead.csv")
    ov = fix_overhead()
    _write_csv(tables / "fix_overhead.csv", ov)

    print(f"\nDone. keyspace_table.csv, tables/cracktime_by_revision.csv ({len(ct)} rules), "
          f"tables/fix_overhead.csv ({len(ov)} sizes).")


if __name__ == "__main__":
    main(recrack="--recrack" in sys.argv[1:])
