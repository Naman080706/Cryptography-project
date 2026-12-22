"""Self-check for FR-4. Run: python test_crack.py"""
import tempfile
from pathlib import Path
from time import perf_counter

from identities import generate_identities
from make_test_pdfs import derive_password, build_locked_pdf
from crack import candidates, crack

a = generate_identities(3)[0]

# candidate space: right size and shape, and it contains the true password
space = list(candidates("NAME4 DDMM", a.name))
assert len(space) == 366
assert all(len(x) == 8 and x[:4].isalpha() and x[4:].isdigit() for x in space)
assert derive_password("NAME4 DDMM", a) in space

# real recovery against an AES-256 file, verified against the known password
d = Path(tempfile.mkdtemp())
pw = derive_password("NAME4 DDMM", a)
p = d / "t.pdf"
build_locked_pdf(p, pw, 6)
res = crack(p.read_bytes(), "NAME4 DDMM", a.name)
assert res["recovered"] and res["recovered_password"] == pw, res

# a ~41-bit PAN space must be projected, not enumerated -- so it returns quickly
t0 = perf_counter()
res2 = crack(p.read_bytes(), "PAN", a.name)
assert res2["method"] == "projected" and not res2["recovered"], res2
assert perf_counter() - t0 < 5, "projection should not try to enumerate 3e12 candidates"

print("ok")
