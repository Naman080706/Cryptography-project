"""The fix (FR-6): re-lock a statement with a random, high-entropy passphrase
instead of a guessable personal-detail password.

A CSPRNG-backed passphrase from the EFF long wordlist (7776 words ~= 12.9
bits/word; 6 words ~= 77 bits) replaces the ~8-27 bit personal-detail keyspaces
the crack harness breaks in seconds. Word-based, so it stays easy to read aloud
or copy (usability NFR). AES-256 via pikepdf. Synthetic files only (PRD §10).

    python fix.py statement.pdf     # -> statement.locked.pdf + passphrase
"""
import io
import math
import secrets
import sys
from pathlib import Path
from time import perf_counter

import pikepdf

WORDLIST = Path(__file__).parent / "eff_large_wordlist.txt"


def load_wordlist(path=WORDLIST):
    """Read an EFF-format list ('11111<TAB>abacus') or a plain one-word-per-line list."""
    words = [ln.split()[-1] for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if len(words) < 2:
        raise ValueError(f"wordlist {path} has too few words")
    return words


def generate_passphrase(n_words=6, words=None, sep="-"):
    """CSPRNG passphrase; returns (passphrase, entropy_bits) for the actual list size."""
    words = words or load_wordlist()
    phrase = sep.join(secrets.choice(words) for _ in range(n_words))
    return phrase, round(n_words * math.log2(len(words)), 1)


def _lock(data, password, R):
    t = perf_counter()
    with pikepdf.open(io.BytesIO(data)) as pdf:
        out = io.BytesIO()
        pdf.save(out, encryption=pikepdf.Encryption(
            user=password, owner=password, R=R, aes=(R >= 4), metadata=(R >= 4)))
    return out.getvalue(), perf_counter() - t


def _unlock(data, password):
    t = perf_counter()
    with pikepdf.open(io.BytesIO(data), password=password):
        pass
    return perf_counter() - t


def relock_pdf(data, passphrase):
    """Return the AES-256 re-locked PDF bytes. Input must be an unencrypted PDF."""
    try:
        locked, _ = _lock(data, passphrase, R=6)
    except pikepdf.PasswordError:
        raise ValueError("input PDF is already password-protected; upload a plain PDF")
    return locked


def measure(data, passphrase, legacy_pw="PRIY0101"):
    """Size and lock/unlock latency of the fix (AES-256) vs the legacy approach
    (RC4-128 + a weak password) on the same PDF (§6.3 / FR-7)."""
    leg, leg_lock = _lock(data, legacy_pw, R=3)
    fix, fix_lock = _lock(data, passphrase, R=6)
    return {
        "original_bytes": len(data),
        "legacy": {"scheme": "RC4-128 + weak password", "bytes": len(leg),
                   "lock_s": round(leg_lock, 4), "unlock_s": round(_unlock(leg, legacy_pw), 4)},
        "fix": {"scheme": "AES-256 + random passphrase", "bytes": len(fix),
                "lock_s": round(fix_lock, 4), "unlock_s": round(_unlock(fix, passphrase), 4)},
    }


if __name__ == "__main__":
    if len(sys.argv) > 1:
        src = Path(sys.argv[1])
        raw = src.read_bytes()
        pp, bits = generate_passphrase()
        dst = src.with_suffix(".locked.pdf")
        dst.write_bytes(relock_pdf(raw, pp))
        print(f"passphrase: {pp}  ({bits} bits)")
        print(f"locked -> {dst}")
        print(measure(raw, pp))
    else:
        pp, bits = generate_passphrase()
        print(f"{pp}  ({bits} bits)")
