"""Self-check for FR-8 / FR-5 / FR-7. Run: python test_make_tables.py"""
import io

import pikepdf

from make_tables import sample_pdf, build_cracktime_table, fix_overhead

# sample_pdf: plain and close to the requested size
d = sample_pdf(50)
with pikepdf.open(io.BytesIO(d)) as p:
    assert not p.is_encrypted
assert 50 * 1024 <= len(d) <= 60 * 1024, len(d)

# crack-time table: pivots RC4/AES, labels cracked vs projected, weakest first
fake = [
    {"institution": "X", "statement_type": "s", "rule_tokens": "NAME4 DDMM",
     "pdf_revision": "RC4-128", "recovered": True, "wall_clock_seconds": 0.1,
     "projected_seconds": None, "keyspace_size_name_known": 366},
    {"institution": "X", "statement_type": "s", "rule_tokens": "NAME4 DDMM",
     "pdf_revision": "AES-256", "recovered": True, "wall_clock_seconds": 1.6,
     "projected_seconds": None, "keyspace_size_name_known": 366},
    {"institution": "Y", "statement_type": "s", "rule_tokens": "PAN",
     "pdf_revision": "AES-256", "recovered": False, "wall_clock_seconds": 0.5,
     "projected_seconds": 9e9, "keyspace_size_name_known": 10 ** 12},
]
rows = build_cracktime_table(fake)
assert rows[0]["institution"] == "X"                 # weakest keyspace first
assert rows[0]["RC4-128_median_s"] == 0.1 and rows[0]["AES-256_result"] == "cracked"
y = next(r for r in rows if r["institution"] == "Y")
assert y["AES-256_result"] == "projected" and y["AES-256_median_s"] == 9e9
assert y["RC4-128_median_s"] == ""                   # no RC4 run for Y

# fix overhead: real, small; the fix adds bytes and has non-negative timings
ov = fix_overhead(sizes_kb=(5,))
assert len(ov) == 1 and ov[0]["fix_bytes"] > ov[0]["original_bytes"]
assert ov[0]["fix_lock_s"] >= 0 and ov[0]["fix_unlock_s"] >= 0

print("ok")
