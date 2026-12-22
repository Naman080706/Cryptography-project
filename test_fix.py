"""Self-check for FR-6. Run: python test_fix.py"""
import io
import re

import pikepdf

from fix import load_wordlist, generate_passphrase, relock_pdf, measure
import app as webapp


def blank_pdf():
    p = pikepdf.Pdf.new()
    p.add_blank_page(page_size=(612, 792))
    b = io.BytesIO()
    p.save(b)                      # plain, unencrypted
    return b.getvalue()


# wordlist is the full EFF list, so 6 words clear ~77 bits
words = load_wordlist()
assert len(words) == 7776, len(words)

# passphrase: right shape, honest entropy, and CSPRNG (two draws differ)
pp, bits = generate_passphrase(6, words)
assert len(pp.split("-")) == 6 and all(w in words for w in pp.split("-"))
assert 77 <= bits <= 78, bits
assert generate_passphrase(6, words)[0] != pp

# relock round-trip: AES-256 file opens with the passphrase, rejects a wrong one
plain = blank_pdf()
locked = relock_pdf(plain, pp)
with pikepdf.open(io.BytesIO(locked), password=pp) as doc:
    assert doc.is_encrypted
try:
    pikepdf.open(io.BytesIO(locked), password="wrong")
    raise AssertionError("wrong passphrase opened the file")
except pikepdf.PasswordError:
    pass

# an already-encrypted input is refused with a clear error
try:
    relock_pdf(locked, pp)
    raise AssertionError("expected ValueError for encrypted input")
except ValueError:
    pass

# metrics have the expected shape and positive timings
m = measure(plain, pp)
assert m["fix"]["scheme"].startswith("AES-256")
assert m["fix"]["lock_s"] > 0 and m["fix"]["unlock_s"] > 0

# Flask smoke test: form loads, lock returns a page + working download link
c = webapp.app.test_client()
assert c.get("/").status_code == 200
r = c.post("/lock",
           data={"pdf": (io.BytesIO(plain), "s.pdf"), "words": "6"},
           content_type="multipart/form-data")
assert r.status_code == 200 and b"AES-256" in r.data
token = re.search(rb"/download/([\w-]+)", r.data).group(1).decode()
d = c.get(f"/download/{token}")
assert d.status_code == 200 and d.mimetype == "application/pdf"

print("ok")
