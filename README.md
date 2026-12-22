# Are Bank-Statement PDF Passwords Actually Safe?

Cryptography course project. See `Bank Statement Password PRD.pdf` for the full plan.

**All test data is synthetic. No real personal data is ever used (PRD §10).**

```
pip install -r requirements.txt
```

## 1. Keyspace audit (G1 / FR-1, FR-2)

- `catalogue.csv` — 18 documented password formats with `source_url` and
  `source_checked_on` (FR-1). Sources are mostly **third-party guides** compiled
  via web search on 2026-12-23 and they often conflict; the `notes` column flags
  confidence per row. Before citing any figure in the paper, confirm each format
  against the institution's **own** published documentation and get instructor
  sign-off (PRD §10 ethics; risk table).
- `keyspace.py` → `keyspace_table.csv` — each rule's guess-space with and without
  the attacker knowing the customer's name. Rules use the `rule_tokens` column
  (`NAME<n>`, `DDMM`, `DDMMYY`, `DDMMYYYY`, `MMYYYY`, `YYYY`, `YY`, `PAN`,
  `DIGITS<n>`, `ALNUM<n>`); date/year assumptions are constants in `keyspace.py`.

## 2. Synthetic identities + locked test PDFs (FR-3)

- `identities.py` — seeded, reproducible invented identities.
- `make_test_pdfs.py` → `test_pdfs/` + `manifest.csv` — a blank PDF locked under
  each rule, for both RC4-128 and AES-256.

## 3. Crack harness (FR-4)

- `crack.py` → `results.json` — rule-aware, name-known attack. Measures this
  machine's guess rate per file, then recovers where cheap or projects from the
  measured rate where full enumeration is absurd. Pure-Python single-thread CPU
  floor (no GPU); hashcat would be far faster.

## 4. The fix (FR-6)

- `fix.py` — CSPRNG passphrase from the EFF long wordlist (`eff_large_wordlist.txt`,
  7776 words; 6 words ~= 77 bits) + AES-256 re-lock + size/latency metrics vs the
  legacy approach. CLI: `python fix.py statement.pdf`.
- `app.py` — Flask demo: upload a plain PDF, get it re-locked with a random
  passphrase, see the cost table. `python app.py` → http://127.0.0.1:5000

## 5. Reproduce every table (FR-5 / FR-7 / FR-8)

`make_tables.py` regenerates everything from source in one command: the keyspace
table, the crack-time-by-revision table (`tables/cracktime_by_revision.csv`) and
the fix-overhead sweep (`tables/fix_overhead.csv`).

```
python make_tables.py             # reuse results.json
python make_tables.py --recrack   # rebuild test PDFs + re-run the crack too
```

## Tests

```
python test_keyspace.py && python test_make_test_pdfs.py && python test_crack.py \
  && python test_fix.py && python test_make_tables.py        # each -> ok
```

## Not built yet

- **hashcat path** (FR-4) — `pdf2john.py` + `hashcat` for GPU-comparable numbers
  (the `rule_mask` / `hashcat_mode` columns are already in the catalogue/manifest).
- **Official-source confirmation** — the 18 catalogue rules are web-researched
  (mostly third-party); confirm each against the institution's own documentation
  before publication (FR-1 / PRD §10).
- **Usability pilot** of the passphrase (journal phase).

`eff_large_wordlist.txt` is the EFF long wordlist (CC-BY, eff.org).
