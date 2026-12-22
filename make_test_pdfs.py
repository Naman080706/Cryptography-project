"""Generate synthetic locked test PDFs (FR-3).

For each catalogue rule and each synthetic identity: derive the rule's password,
build a blank single-page PDF, and lock it under both encryption revisions in
scope -- legacy RC4-128 and current AES-256. Writes test_pdfs/ and manifest.csv
(the ground truth the crack harness, FR-4, checks its recoveries against).

Synthetic data only -- no real person (PRD §10).

    python make_test_pdfs.py
"""
import csv
import re
from pathlib import Path

import pikepdf

from identities import generate_identities

# revision label -> (qpdf R value, hashcat mode for the FR-4 crack harness)
REVISIONS = {"RC4-128": (3, 10500), "AES-256": (6, 10700)}


def derive_password(rule_tokens, idn):
    """Instantiate a rule's password for one identity. Case is normalised to each
    field's canonical case; that does not change the keyspace or crack difficulty."""
    parts = []
    for tok in rule_tokens.split():
        if tok.startswith("NAME"):
            parts.append(idn.name.replace(" ", "")[:int(tok[4:])].upper())
        elif tok == "DDMM":
            parts.append(idn.dob.strftime("%d%m"))
        elif tok == "DDMMYY":
            parts.append(idn.dob.strftime("%d%m%y"))
        elif tok == "DDMMYYYY":
            parts.append(idn.dob.strftime("%d%m%Y"))
        elif tok == "MMYYYY":
            parts.append(idn.dob.strftime("%m%Y"))
        elif tok == "YYYY":
            parts.append(idn.dob.strftime("%Y"))
        elif tok == "YY":
            parts.append(idn.dob.strftime("%y"))
        elif tok == "PAN":
            parts.append(idn.pan)
        elif tok.startswith("DIGITS"):
            parts.append(idn.account[-int(tok[6:]):])
        elif tok.startswith("ALNUM"):
            parts.append(idn.customer_id[-int(tok[5:]):])
        else:
            raise ValueError(f"unknown rule token: {tok!r}")
    if not parts:
        raise ValueError("empty rule")
    return "".join(parts)


def build_locked_pdf(path, password, R):
    pdf = pikepdf.Pdf.new()
    pdf.add_blank_page(page_size=(612, 792))
    pdf.save(path, encryption=pikepdf.Encryption(
        user=password, owner=password, R=R, aes=(R >= 4), metadata=(R >= 4)))


def _slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def main(catalogue="catalogue.csv", outdir="test_pdfs", n_identities=3):
    base = Path(__file__).parent
    out = base / outdir
    out.mkdir(exist_ok=True)
    identities = generate_identities(n_identities)
    with open(base / catalogue, encoding="utf-8") as f:
        rules = [r for r in csv.DictReader(f) if r["rule_tokens"].strip()]

    manifest = []
    for r in rules:
        for idn in identities:
            pw = derive_password(r["rule_tokens"], idn)
            for rev, (R, mode) in REVISIONS.items():
                fname = f"{_slug(r['institution'])}_{_slug(r['statement_type'])}_{idn.id}_{rev}.pdf"
                build_locked_pdf(out / fname, pw, R)
                manifest.append({
                    "file": fname,
                    "institution": r["institution"],
                    "statement_type": r["statement_type"],
                    "rule_tokens": r["rule_tokens"],
                    "synthetic_identity_id": idn.id,
                    "pdf_revision": rev,
                    "hashcat_mode": mode,
                    "password": pw,
                })

    with open(out / "manifest.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(manifest[0].keys()))
        w.writeheader()
        w.writerows(manifest)

    print(f"Wrote {len(manifest)} locked PDFs to {out}/ "
          f"({len(rules)} rules x {n_identities} identities x {len(REVISIONS)} revisions) "
          f"and manifest.csv")


if __name__ == "__main__":
    main()
