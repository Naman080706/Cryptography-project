# Are Bank-Statement PDF Passwords Actually Safe?

Cryptography course project. See `Bank Statement Password PRD.pdf` for the full plan.

**All test data is synthetic. No real personal data is ever used (PRD §10).**

## Done so far: keyspace audit (G1 / FR-1, FR-2 / Experiment 1)

- `catalogue.csv` — documented password formats, one row per institution.
  Rules are **representative placeholders marked `TODO-verify`**: before use,
  confirm each against the institution's own published source and fill
  `source_url` / `source_checked_on` (FR-1, risk table).
- `keyspace.py` — computes each rule's guess-space with and without the
  attacker knowing the customer's name; writes `keyspace_table.csv`.
- `test_keyspace.py` — self-check.

```
python keyspace.py        # prints the table and writes keyspace_table.csv
python test_keyspace.py   # -> ok
```

Rules are expressed in the `rule_tokens` column (e.g. `NAME4 DDMM`): `NAME<n>`,
`DDMM`, `DDMMYY`, `DDMMYYYY`, `MMYYYY`, `YYYY`, `YY`, `PAN`, `DIGITS<n>`,
`ALNUM<n>`. Date and year assumptions are constants at the top of `keyspace.py`.

## Not built yet (needs deps / external tools)

- **Synthetic PDF generator + locker** (FR-3) — needs `pikepdf`.
- **Crack-timing harness** (FR-4) — needs `pdf2john.py` + `hashcat` (and a GPU
  for the benchmark numbers). The in-scope keyspaces are tiny, so a
  dependency-free pure-Python brute force is a viable alternative for the small
  cases; the PRD chose hashcat for benchmark comparability.
- **Fix demo** (FR-6) — Flask + `pikepdf` AES-256 + `secrets` + EFF wordlist.
- **Table generator** `make_tables.py` (FR-8).
