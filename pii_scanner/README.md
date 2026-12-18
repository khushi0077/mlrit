# BFSI-01 Phase 1 – PII Scanner

Automated PII scanner for PostgreSQL and MySQL.  Scans column names and
values, detects PII using configurable rules, and writes a `catalog.yaml`
with tags, evidence and confidence scores.  Never writes raw PII to disk,
logs, or console.

---

## Requirements

- Python 3.10+
- Docker / Podman with the Saffron Bank data pack running
- The `data_pack/` directory must be at `../B1_Smart_Data_Masking_PII/`
  relative to this folder (the data pack ships with this repo)

---

## Setup

```bash
# 1. Start the databases (from the data pack directory)
cd ../B1_Smart_Data_Masking_PII
podman run -d --name saffron_postgres \
  -e POSTGRES_DB=saffron_bank -e POSTGRES_USER=saffron \
  -e POSTGRES_PASSWORD=saffron_local_only \
  -p 127.0.0.1:55432:5432 \
  -v ./sql/postgres:/docker-entrypoint-initdb.d:ro,z \
  docker.io/library/postgres:16.15

podman run -d --name saffron_mysql \
  -e MYSQL_DATABASE=saffron_bank -e MYSQL_USER=saffron \
  -e MYSQL_PASSWORD=saffron_local_only -e MYSQL_ROOT_PASSWORD=root_local_only \
  -p 127.0.0.1:53306:3306 \
  -v ./sql/mysql:/docker-entrypoint-initdb.d:ro,z \
  docker.io/library/mysql:8.0.46 \
  --character-set-server=utf8mb4 --collation-server=utf8mb4_0900_ai_ci

# Wait ~2 minutes for init scripts to finish, then verify:
podman exec saffron_postgres psql -U saffron -d saffron_bank \
  -c "SELECT COUNT(*) FROM transactions;"   # → 100000
podman exec saffron_mysql mysql --default-character-set=utf8mb4 \
  -usaffron -psaffron_local_only saffron_bank \
  -e "SELECT COUNT(*) FROM transactions;"  # → 100000

# 2. Install the scanner
cd ../pii_scanner
pip install -e .

# 3. Configure credentials
cp .env.example .env
# Edit .env if your ports/passwords differ from the defaults.

# 4. Set the Phase 2 HMAC key (same value on both databases)
python3 -c "import secrets; print(secrets.token_hex(32))"
#   → put the printed value in .env as MASKING_HMAC_KEY=...
```

---

## Running the scanner

```bash
# Scan PostgreSQL
scan scan --db postgres

# Scan MySQL
scan scan --db mysql

# Custom output path
scan scan --db postgres --out results/catalog_pg.yaml

# Limit rows per column (useful for quick checks)
scan scan --db postgres --sample-size 1000
```

Output: `catalog_postgres.yaml` / `catalog_mysql.yaml` in the current directory.

---

## Evaluate against ground truth

```bash
# After labelling ground_truth.yaml by hand:
scan evaluate --catalog catalog_postgres.yaml --truth ground_truth.yaml
```

`ground_truth.yaml` ships as an empty template.  Fill it in manually; do
not populate it from scanner output.

---

## Running tests

```bash
pip install pytest
pytest tests/ -v
```

All tests use synthetic in-memory data; no live database connection needed.

---

## Package layout

```
pii_scanner/
├── adapters/
│   ├── base.py          AbstractAdapter interface
│   ├── postgres.py      PostgreSQL (psycopg2, server-side cursors)
│   └── mysql.py         MySQL (PyMySQL, paginated batches)
├── detectors/
│   ├── base.py          DetectorHit dataclass
│   ├── column_hint.py   Name-hint detector (reads rules.yaml)
│   ├── luhn.py          Luhn check-digit algorithm
│   ├── regex_detector.py  Regex detector + overlap resolver
│   └── freetext.py      JSON unpacker + free-text scanner + name matching
├── scanner.py           Orchestrator
├── catalog.py           catalog.yaml writer (no raw PII)
├── tagger.py            Fail-closed tag assignment
├── evaluate.py          evaluate command
├── cli.py               Click CLI (scan / evaluate)
└── config.py            .env + rules.yaml loader
rules.yaml               All detection rules (edit here, not in code)
ground_truth.yaml        Empty template for hand-labelling
tests/
├── test_luhn.py         Luhn pass/fail, txn_id not a card, rare card
├── test_regex.py        Regex detectors, overlap, fail-closed policy
├── test_freetext.py     Free-text and JSON scanning
└── test_scanner.py      Integration tests with stub adapter
```

---

## Detection rules summary

All rules live in `rules.yaml`.  To add a new PII type:

1. Add a `regex_detectors` entry with its `pattern`, `pii_type`, `tag`,
   and `validated` flag.
2. Optionally add column-name hints to `column_hints`.
3. No changes to Python code required.

### Threshold policy (fail-closed)

| Situation | Tag |
|---|---|
| `validated=true` detector fires (card Luhn, PAN, SSN, Aadhaar grouped) | base tag, even 1 hit |
| Any hit in a free-text or JSON column | base tag |
| Hits below `min_count` in a structured column | `REVIEW` |
| No hits, column matches safe hint | `NON_SENSITIVE` |
| No hits, no safe hint, no PII hint | `REVIEW` |

A column is never tagged `NON_SENSITIVE` from absence of evidence alone.

### Overlap disambiguation (applied per value)

| Priority | Condition | Winner |
|---|---|---|
| O1 | `+91` / `91` / `0091` prefix + 10-digit mobile | `PHONE` primary; `AADHAAR` also listed |
| O2 | Luhn-valid 13-19 digits | `CARD_NUMBER`; suppresses `AADHAAR` |
| O3 | 4-4-4 grouped format | `AADHAAR` (unambiguous) |
| O4 | Bare 12 digits, no hint, no prefix | `REVIEW`; both types listed |
| O6 | `@` present, not a known UPI handle | `EMAIL` wins over `UPI_ID` |

### Known limitations

- **Names not in the name set** (merchant names typed in narration,
  employer names in `remarks`) will not be caught as `PERSON_NAME`.
  Other PII types in the same field (phone, email) are still detected.
- **Devanagari / non-Latin names** are matched if they appear in the
  name set but the regex detectors do not cover script-specific patterns.
- **Bare 12-digit strings** without a column hint or grouped format are
  tagged `REVIEW` because the scanner cannot distinguish Aadhaar from a
  random reference number without additional context.
- **DOB detection on date columns** (`open_dt`, `last_login_ts`) fires
  because all date-shaped values match the DOB regex; these will be
  reviewed/overridden in Phase 2 masking rules.

---

# Phase 2 – Role-based dynamic masking

Admin, Support and Analyst run the **same SELECT** on PostgreSQL and MySQL
and get different results, enforced by the database itself.  Raw tables are
never modified; `apply` verifies checksums of every raw table before and
after it runs.

## Roles and what they see

| Role | Login users (data/users.csv) | PostgreSQL | MySQL |
|---|---|---|---|
| Admin | admin_anita, admin_farhan, admin_meera | schema `role_admin` | database `role_admin` |
| Support | support_ravi, support_neha, support_joseph | schema `role_support` | database `role_support` |
| Analyst | analyst_kavya, analyst_arnab, analyst_hetal | schema `role_analyst` | database `role_analyst` |

Login passwords come from `.env` (`ROLE_ADMIN_PASSWORD`, …).

| Value type | Admin | Support | Analyst |
|---|---|---|---|
| Card number | raw | `4111-XXXX-XXXX-1111` | HMAC token |
| Phone | raw | `+91-XXXXX-5380` | HMAC token |
| Email / UPI | raw | `****@domain` / `XXXX@handle` | HMAC token |
| PAN / Aadhaar / SSN | raw | first+last chars visible | HMAC token |
| Date of birth | raw | birth year only | `[DOB]` |
| Address | raw | `[ADDRESS]` | `[ADDRESS]` |
| Name | raw | `R*** S***` | `[NAME]` |
| Balances / amounts | raw | `<1L` / `1-10L` / `10-50L` / `>50L` | `[AMOUNT]` |
| customer / account / txn IDs | raw | raw (join keys for case lookup) | HMAC token (stable across tables) |
| REVIEW columns | raw | `[REVIEW]` | `[REVIEW]` |
| Free text (narration, tickets) | raw | PII masked in place | `[CONTENT REDACTED]` |
| JSON (kyc_meta) | raw | `[CONTENT REDACTED]` | `[CONTENT REDACTED]` |

Adding a role = adding a block in `policy.yaml`.  No code changes.

## Commands

```bash
scan apply  --db postgres         # create roles, views, users, key store
scan apply  --db mysql
scan apply  --db postgres --dry-run   # print SQL without executing
scan remove --db postgres         # drop everything apply created (idempotent)
scan remove --db mysql
scan audit  --db postgres         # residual-PII count through role views
scan audit  --db mysql
```

`apply` is safe to run repeatedly (`CREATE OR REPLACE` / `IF NOT EXISTS`
throughout) and aborts loudly if any raw-table checksum changes.

## How the same query works for every role

Each role gets views named exactly like the tables, in its own schema /
database, so `SELECT * FROM customers` resolves to the masked view when the
login's default schema / database is set:

```sql
-- PostgreSQL (as support_ravi)
SET search_path = role_support, public;   -- already set by ALTER ROLE
SELECT * FROM customers LIMIT 5;

-- MySQL (as support_ravi, connected to database role_support)
SELECT * FROM customers LIMIT 5;
```

## Security model

- **PostgreSQL**: views are `security_barrier`; `PUBLIC` privileges on raw
  tables and on the `_masking` schema are revoked; `SECURITY DEFINER`
  functions run with a locked `search_path`.  Support/Analyst have no
  privilege on `public` tables.
- **MySQL**: views are `SQL SECURITY DEFINER`; Support/Analyst hold only
  `SELECT` on their own view database — no grant on `saffron_bank` or
  `saffron_masking`.  MySQL DDL (CREATE USER / GRANT) is executed with the
  root account from `.env`.
- **Hashing**: keyed HMAC-SHA256 (pgcrypto on PostgreSQL, keyed SHA2
  function on MySQL).  The key lives in `_masking.hmac_key` /
  `saffron_masking.hmac_key`; restricted roles cannot read it and have no
  EXECUTE on the raw hash function, so they cannot hash a chosen value and
  compare tokens.  On PostgreSQL the public `mask_hash(table, pk_col, pk,
  col)` wrapper looks the plaintext up inside the function; on MySQL the
  views call the hash function as DEFINER.  Tokens are stable across tables
  after normalising spaces, dashes and country codes.

## Tests

```bash
pytest tests/ -m "not integration"   # unit tests, no DB needed
pytest tests/ -m integration         # live PostgreSQL + MySQL, masking applied
pytest tests/                        # everything (134 tests)
```

Integration tests cover: every role × masking type on both databases,
NULL preservation, raw-table denial for Support/Analyst, checksum
stability, hash-token stability across tables, rejection of arbitrary
`mask_hash` calls, and zero residual PII (cards gated by Luhn, phones
boundary-anchored) through restricted views.

## Layout additions for Phase 2

```
policy.yaml                    role × tag × pii_type → action matrix
pii_scanner/masking/
  policy.py                    policy resolver (strictest action wins)
  freetext_mask.py             PG/MySQL regex-replace chains + cross-validation
  apply.py / remove.py         orchestration + checksum verification
  audit.py                     residual-PII counting
  generators/{base,postgres,mysql}.py   per-backend DDL generators
  hash_fn/{postgres,mysql}.sql         reference SQL for the key stores
```
