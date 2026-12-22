"""Self-check for FR-3. Run: python test_make_test_pdfs.py"""
import tempfile
from pathlib import Path

import pikepdf

from identities import generate_identities
from make_test_pdfs import derive_password, build_locked_pdf, REVISIONS

a = generate_identities(3)[0]

# same seed -> same identity (reproducibility NFR)
assert generate_identities(3)[0] == a

# derivation matches each field
assert derive_password("NAME4 DDMM", a) == \
    a.name.replace(" ", "")[:4].upper() + a.dob.strftime("%d%m")
assert len(derive_password("PAN", a)) == 10
assert derive_password("DIGITS5", a) == a.account[-5:]

# empty / unknown rules are rejected
for bad in ("", "WAT3"):
    try:
        derive_password(bad, a)
        raise AssertionError(f"expected ValueError for {bad!r}")
    except ValueError:
        pass

# round-trip: the locked file opens with the derived password and rejects a wrong
# one -- for BOTH revisions (FR-3 acceptance criterion)
d = Path(tempfile.mkdtemp())
pw = derive_password("NAME4 DDMM", a)
for rev, (R, _mode) in REVISIONS.items():
    p = d / f"{rev}.pdf"
    build_locked_pdf(p, pw, R)
    with pikepdf.open(p, password=pw):
        pass
    try:
        pikepdf.open(p, password=pw + "x")
        raise AssertionError(f"{rev}: wrong password opened the file")
    except pikepdf.PasswordError:
        pass

print("ok")
