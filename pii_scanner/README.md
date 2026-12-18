# Saffron Bank Smart Data Masking & Security Operations (BFSI-01)

**Saffron Bank Smart Data Masking & Security Operations (BFSI-01)** is a Python database security platform built for **PostgreSQL 16** and **MySQL 8.0**. It scans schemas and row data to classify PII and confidential financial fields, applies role-based dynamic masking through database views without altering raw records, enforces temporary single-field Break-Glass governance, analyzes cross-table card exposure with keyed HMAC-SHA256 tokens, and provides unified operational workflows across both a Rich terminal CLI and a Streamlit web dashboard.

---

## Key Features

The solution provides both a command-line interface (CLI) for operational workflows and a Streamlit-based web application for interactive role-specific dashboards.

| Area | Implemented Capabilities |
|---|---|
| **Sensitive Data Detection** | Automated metadata + row scanning (`scanner.py`); word-part column hints (`column_hint.py`); 12 regex detectors with Luhn check digits (`regex_detector.py`, `luhn.py`); nested JSON + free-text PII and word-indexed person-name matching (`freetext.py`); fail-closed tagging (`PII_HIGH`, `FINANCIAL_CONFIDENTIAL`, `REVIEW`, `NON_SENSITIVE`) driven by [`rules.yaml`](rules.yaml) and written to `catalog_<db>.yaml` with zero raw PII on disk. |
| **Database Masking Engine** | Policy-driven matrix in [`policy.yaml`](policy.yaml) (`role × tag × pii_type`) supporting `REVEAL`, `PARTIAL`, `HASH` (keyed HMAC-SHA256), `REDACT`, `MASK_IN_PLACE`, and `REDACT_ALL`; native PostgreSQL `security_barrier` views and MySQL `SQL SECURITY DEFINER` views; raw-table SHA-256 checksum checks before/after `apply`; zero-residual-PII verification via `scan audit`. |
| **Role-Based Access Control** | Four policy-defined roles loaded from [`policy.yaml`](policy.yaml): **Admin**, **Analyst**, **Support**, and **Auditor**. Enforced at both backend service (`require_roles`, `SQLGuard`) and database schema/user (`role_admin`, `role_analyst`, `role_support`, `role_auditor`) layers. |
| **Security & Governance** | Database-verified authentication (`AuthService`) + pre-apply Admin bootstrap; opaque server-side `ServerSessionRegistry` web session tokens; `SQLGuard` read-only SQL validation (`SELECT`/`WITH` only); database-enforced single-field Break-Glass expiry/revocation; cross-table HMAC Card Exposure Map; deterministic 10-rule Security Alert engine (`AI_PROVIDER=none` default) with outbound PII/secret sanitization; persistent security audit trail. |

---

## Problem and Solution

### Banking Data Security Challenge
Internal banking employees — support engineers, data analysts, compliance auditors, and administrators — often need to query the same core relational database (`customers`, `accounts`, `cards`, `transactions`, `kyc_records`, `loan_applications`, `support_tickets`). Exposing underlying tables directly risks leaking unmasked PII and cardholder data across roles, while maintaining duplicate copies introduces stale data and synchronization drift.

### Implemented Solution
- **Non-Destructive Masking in Place**: Raw banking tables stay locked and unmodified (verified by SHA-256 table checksums during `apply`). Each role connects using its own schema/database (`role_admin`, `role_support`, `role_analyst`, `role_auditor`), so the exact same SQL query dynamically resolves to role-specific masked views.
- **Cross-Engine Cryptographic Consistency**: Identical normalized values produce identical 64-character HMAC-SHA256 tokens across Python, PostgreSQL (`pgcrypto`), and MySQL (`SHA2` stored HMAC routines), enabling Analysts to join `customer_id`, `account_no`, and `CARD_NO` across tables without reading plaintext identifiers.
- **Shared Security Core**: Both the `scan`/`saffron` CLI and Streamlit UI delegate to identical backend services, enforcing the same authentication, `SQLGuard`, Break-Glass checks, Exposure Map scans, and audit logging.

---

## Use Cases

- **Banking Data Protection**: Scan PostgreSQL and MySQL banking schemas (`120` columns across `9` tables / `129,260` synthetic rows), classify sensitive fields fail-closed, and enforce role-appropriate view masking without duplicating data.
- **Secure Data Analytics**: Allow Analysts (`analyst_*`) to run `SELECT` / `WITH` queries over masked views with stable HMAC join keys while `SQLGuard` and read-only connections block raw schemas, system catalogs, comments, and writes.
- **Customer Support Case Lookup**: Let Support agents (`support_*`) inspect customer profiles, accounts, cards, and redacted support tickets by `CIF-*` identifier with partial masks (`4111-XXXX-XXXX-8928`, `+91-XXXXX-9509`, `****@webmail.example`, INR balance bands).
- **Controlled Sensitive Data Access (Break-Glass)**: Enable Support to submit a single-field reveal request with a mandatory business justification (`10–1,000` chars); Admin approves for `1–240` minutes (self-approval blocked); database views reveal only that field for that requester until expiry or immediate revocation.
- **Compliance and Auditing**: Provide strictly read-only Auditors (`auditor_vikram`) oversight into scan history, masking integrity verification, Break-Glass history, Exposure Map summaries, and security alerts.
- **Security Operations**: Allow Administrators (`admin_*`) to switch PostgreSQL/MySQL targets, tune [`policy.yaml`](policy.yaml), inspect card spread across tables and free text, and triage deterministic security alerts.

---

## System Architecture

Both frontends (**Terminal CLI** and **Streamlit Web App**) call the exact same authentication, authorization, query validation, Break-Glass, Exposure Map, and alert services:

```mermaid
flowchart TD
    User["Authenticated User (Admin / Analyst / Support / Auditor)"]
    CLI["Terminal CLI (scan / saffron via Click & Rich)"]
    Web["Streamlit Web App (webapp.py + WebController + views.py)"]

    Auth["Authentication & RBAC (auth.py: AuthService, require_roles, open_role_connection)"]
    Services["Shared Service Layer (AdminService, QueryService + SQLGuard, BreakGlassService, ExposureMapService, SecurityAlertService)"]
    Detect["PII Detection & Policy Engine (scanner.py, detectors/*, tagger.py, masking/policy.py, rules.yaml, policy.yaml)"]
    MaskGen["Database Masking Engine (apply.py, audit.py, remove.py, generators/postgres.py, generators/mysql.py)"]

    DB["PostgreSQL 16.15 & MySQL 8.0.46 (Locked Base Tables + _masking / saffron_masking Functions)"]
    Views["Role-Scoped Views (role_admin, role_support, role_analyst, role_auditor)"]
    Store["Security & Audit Store (security_store.py: _saffron_sec / saffron_security)"]

    User --> CLI
    User --> Web
    CLI --> Auth
    Web --> Auth
    Auth --> Services
    Services --> Detect
    Services --> MaskGen
    Detect --> MaskGen
    MaskGen --> DB
    DB --> Views
    Services --> Views
    Services --> Store
    Auth --> Store
```

---

## Technology Stack

| Layer | Verified Stack |
|---|---|
| **Runtime** | Python `3.10+` (verified on Python `3.14.10`) |
| **Web Interface** | Streamlit `>=1.38` (verified `1.68.0`), Altair (`6.4.0`), Pandas (`3.1.2`), `.streamlit/config.toml` + scoped `styles.css` |
| **CLI Interface** | Click (`>=8.1`), Rich (`>=13.0`) |
| **Databases & Drivers** | PostgreSQL `16.15` (`psycopg2-binary>=2.9`), Oracle MySQL `8.0.46` (`PyMySQL>=1.1`), Docker Compose |
| **Config & Transport** | PyYAML (`>=6.0`), `python-dotenv>=1.0`, `httpx>=0.27` (active only if optional external `AI_PROVIDER` is enabled) |
| **Cryptography** | Keyed RFC 2104 HMAC-SHA256 (`crypto.py`, PostgreSQL `pgcrypto`, MySQL `SHA2` stored HMAC routines) |
| **Testing** | `pytest>=8.0` (`257` unit, security, CLI, Streamlit `AppTest`, and live PostgreSQL/MySQL integration tests) |

---

## Installation and Environment Setup

### 1. Prerequisites
- Python `3.10+` with `venv`
- Docker Engine with Docker Compose (`docker compose`)
- Sibling dataset pack at `../B1_Smart_Data_Masking_PII/` relative to `pii_scanner/`

### 2. Environment Configuration
Copy [`.env.example`](.env.example) to `.env` inside `pii_scanner/` and configure credentials locally. **Never commit `.env` to Git.**

```bash
cd ~/mlrit/pii_scanner
cp .env.example .env
chmod 600 .env

# Generate a shared 64-character hex HMAC key for PostgreSQL and MySQL
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Environment variables defined in [`.env.example`](.env.example):

| Variable Group | Variable Names | Purpose |
|---|---|---|
| **PostgreSQL** | `PG_HOST`, `PG_PORT`, `PG_DB`, `PG_USER`, `PG_PASSWORD` | Owner/scanner connection (`127.0.0.1:55432`, `saffron_bank`) |
| **MySQL** | `MYSQL_HOST`, `MYSQL_PORT`, `MYSQL_DB`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_ROOT_PASSWORD` | Scanner connection (`127.0.0.1:53306`, `saffron_bank`) and root DDL account (`CREATE USER` / `GRANT`) |
| **Scanner** | `SCAN_BATCH_SIZE`, `SCAN_SAMPLE_SIZE` | Streaming row batch size (`500`) and sampling limit (`0` = full scan) |
| **Masking & Roles** | `MASKING_HMAC_KEY`, `ROLE_ADMIN_PASSWORD`, `ROLE_SUPPORT_PASSWORD`, `ROLE_ANALYST_PASSWORD`, `ROLE_AUDITOR_PASSWORD` | Shared HMAC secret and per-role credentials provisioned by `scan apply` |
| **Alert Engine** | `AI_PROVIDER`, `AI_API_BASE_URL`, `AI_API_KEY`, `AI_MODEL`, `AI_TIMEOUT_SECONDS` | Default `AI_PROVIDER=none` runs the deterministic 10-rule engine locally without outbound API calls |

### 3. Python Virtual Environment
```bash
cd ~/mlrit/pii_scanner
python3 -m venv .venv

# Install core CLI, Streamlit Web UI ([ui]), and pytest ([dev])
.venv/bin/pip install -e ".[ui,dev]"

# Or CLI + Streamlit UI only:
# .venv/bin/pip install -e ".[ui]"
```

---

## Database Setup

Start the local PostgreSQL `16.15` and MySQL `8.0.46` containers (loopback ports `127.0.0.1:55432` and `127.0.0.1:53306`) from [`docker-compose.yml`](../B1_Smart_Data_Masking_PII/docker-compose.yml):

```bash
cd ~/mlrit/B1_Smart_Data_Masking_PII

# Start both database containers (initial seed of 129,260 rows takes ~1-3 minutes)
docker compose up -d

# Check container status and healthchecks
docker compose ps

# Verify PostgreSQL connectivity & row load (expected: 100000)
docker compose exec postgres psql -U saffron -d saffron_bank -c "SELECT COUNT(*) FROM transactions;"

# Verify MySQL connectivity
docker compose exec mysql mysqladmin ping -h 127.0.0.1 -u root -p --silent
```

Stop containers cleanly without removing data volumes:

```bash
cd ~/mlrit/B1_Smart_Data_Masking_PII
docker compose stop
```

> Avoid `docker compose down -v` unless you intend to delete persistent volumes and re-seed initial SQL scripts.

---

## CLI Execution Guide

Run commands from `~/mlrit/pii_scanner` (or pass `--env PATH`). Recommended operational sequence: **Scan -> Evaluate -> Dry Run -> Apply -> Audit -> Role-Based Access**.

```bash
cd ~/mlrit/pii_scanner

# Help & command reference
.venv/bin/scan --help
.venv/bin/saffron --help

# 1. Scan databases and write catalog_<db>.yaml (requires Admin/owner DB credentials)
.venv/bin/scan scan --db postgres --out catalog_postgres.yaml
.venv/bin/scan scan --db mysql    --out catalog_mysql.yaml

# 2. Evaluate scan catalog against ground truth
.venv/bin/scan evaluate --catalog catalog_postgres.yaml --truth ground_truth.yaml

# 3. Preview generated masking SQL without executing DDL (safe dry run)
.venv/bin/scan apply --db postgres --dry-run

# 4. Deploy roles, views, HMAC functions, Break-Glass functions, and security store (PRIVILEGED)
.venv/bin/scan apply --db postgres
.venv/bin/scan apply --db mysql

# 5. Verify zero residual PII visible across restricted role views
.venv/bin/scan audit --db postgres --sample 0
.venv/bin/scan audit --db mysql    --sample 0

# 6. Launch authenticated interactive Rich CLI (equivalent commands)
.venv/bin/saffron --db postgres
# Or: .venv/bin/scan console --db postgres

# Optional: remove masking views, roles, and key store (DESTRUCTIVE to masking layer)
# .venv/bin/scan remove --db postgres
# .venv/bin/scan remove --db mysql
```

Verified options:
- `scan --env TEXT`: override `.env` path
- `scan scan --db [postgres|mysql] [--out TEXT] [--batch-size INT] [--sample-size INT]`
- `scan apply --db [postgres|mysql] [--dry-run] [--catalog TEXT]`
- `scan audit --db [postgres|mysql] [--catalog TEXT] [--sample INT]`
- `scan evaluate [--catalog TEXT] [--truth TEXT]`
- `scan remove --db [postgres|mysql] [--catalog TEXT]`
- `saffron [--env TEXT] [--db [postgres|mysql]]` / `scan console [--db [postgres|mysql]]`

---

## Streamlit Web App Execution Guide

```bash
cd ~/mlrit/pii_scanner
.venv/bin/streamlit run pii_scanner/webapp.py
```

- **Default URL**: `http://127.0.0.1:8501` (bound to loopback with `headless = true` and `gatherUsageStats = false` in [`.streamlit/config.toml`](.streamlit/config.toml))
- **Alternate port** (if `8501` is in use):
  ```bash
  .venv/bin/streamlit run pii_scanner/webapp.py --server.port 8502 --server.address 127.0.0.1
  ```
- **Stop server**: `Ctrl+C` in the terminal running Streamlit.
- **Exposure caution**: Keep bound to `127.0.0.1` for local demos; do not expose directly on untrusted networks without TLS termination and reverse-proxy access controls.

---

## Demo Accounts and Roles

Usernames are loaded from [`../B1_Smart_Data_Masking_PII/data/users.csv`](../B1_Smart_Data_Masking_PII/data/users.csv) (`Admin`, `Support`, `Analyst`) and [`users_extra.csv`](users_extra.csv) (`Auditor`). No plaintext passwords are stored in CSV or repository files.

| Role | Verified Demo Usernames | DB Schema / Database | Password Configuration | Access Scope |
|---|---|---|---|---|
| **Admin** | `admin_anita`, `admin_farhan`, `admin_meera` | `role_admin` | Local `.env` credential (`ROLE_ADMIN_PASSWORD`) | Governance, scan/apply/remove, Break-Glass approval/revocation, Exposure Map, alerts, audit logs |
| **Analyst** | `analyst_kavya`, `analyst_arnab`, `analyst_hetal` | `role_analyst` | Local `.env` credential (`ROLE_ANALYST_PASSWORD`) | Masked SQL queries (`SELECT`/`WITH`), view listing, scoped Exposure Map, personal audit trail |
| **Support** | `support_ravi`, `support_neha`, `support_joseph` | `role_support` | Local `.env` credential (`ROLE_SUPPORT_PASSWORD`) | Masked customer lookup, support view browser, Break-Glass requests & active grant duration |
| **Auditor** | `auditor_vikram` | `role_auditor` | Local `.env` credential (`ROLE_AUDITOR_PASSWORD`) | Strictly read-only scans, masking integrity history, Break-Glass history, exposure summaries, alerts, audit logs |

**Password Configuration Area**:

```text
Admin Password:   Configured locally in .env via ROLE_ADMIN_PASSWORD   (provisioned by scan apply)
Analyst Password: Configured locally in .env via ROLE_ANALYST_PASSWORD (provisioned by scan apply)
Support Password: Configured locally in .env via ROLE_SUPPORT_PASSWORD (provisioned by scan apply)
Auditor Password: Configured locally in .env via ROLE_AUDITOR_PASSWORD (provisioned by scan apply)
```

---

## Sample Customer IDs

Verified synthetic Customer IDs present in [`customers.csv`](../B1_Smart_Data_Masking_PII/data/csv/customers.csv) and both live PostgreSQL and MySQL `saffron_bank.customers` tables:

| Customer ID | Segment | Verified Related Records | Recommended Workflow |
|---|---|---|---|
| `CIF-04PDRBUU` | Self-Employed | `accounts` (2), `cards` (2), `kyc_records` (1) | Primary Support Case Lookup (`PARTIAL` masks on name/phone/cards/email) & Break-Glass request on `customers.mob_no` or `cards.CARD_NO` |
| `CIF-00YMOYB7` | Retail | `accounts` (1), `cards` (1), `support_tickets` (1), `kyc_records` (1) | Complete 4-table Support lookup including `MASK_IN_PLACE` free-text support ticket masking |
| `CIF-01R0EPMZ` | Self-Employed | `accounts` (1), `cards` (2), `support_tickets` (1), `kyc_records` (2) | Multi-card Support lookup and Analyst cross-table `JOIN` via HMAC `customer_id` |
| `CIF-01ZBX2HA` | Premium | `accounts` (1), `cards` (1), `support_tickets` (1), `kyc_records` (1) | Balance-band partial masking in Support vs `[AMOUNT]` redaction in Analyst |
| `CIF-02VMBFSG` | Senior Citizen | `accounts` (1), `cards` (1), `support_tickets` (1), `kyc_records` (1) | Year-only `dob_dt` (`Support`) vs `[DOB]` redaction (`Analyst`) verification |
| `CIF-0MRLQD5M` | NRI | `accounts` (1), `cards` (1), `support_tickets` (2), `loan_applications` (1), `international_customers` (1) | NRI/loan record verification (`ssn`, `loan_applications.col_7`) |
| `CIF-007IS5OP` | Salaried | `accounts` (2), `support_tickets` (1), `kyc_records` (1) | Customer lookup edge case with zero issued cards (`cards = 0`) |

Retrieve additional IDs safely via Analyst SQL (`SELECT customer_id, segment FROM customers LIMIT 20;`) or inspect IDs directly from the synthetic pack:

```bash
python3 -c "import csv; print([r['customer_id'] for _, r in zip(range(10), csv.DictReader(open('../B1_Smart_Data_Masking_PII/data/csv/customers.csv')))])"
```

> **Synthetic Data Notice**: All customers, accounts, cards (Luhn-valid test prefixes), non-Verhoeff Aadhaar values, `0000` PAN digits, `900–999` SSN area numbers, `.example` emails, and `SAFF` IFSC codes in `B1_Smart_Data_Masking_PII` are synthetic demonstration data. Do not call or message any phone numbers from the dataset.

---

## Role Capabilities

| Role | CLI & Web Workspaces | Security Boundaries |
|---|---|---|
| **Admin** | Dashboard & DB status (PG/MySQL switcher), PII Scanner & Inventory, Masking Policy & Enforcement (`policy.yaml` update, `--dry-run`, `apply`, `audit`, double-confirmed `remove`), Break-Glass Governance (`1–240` min approval/rejection, immediate revocation), Card Exposure Map scan/lookup, AI Security Alert Center (10 deterministic rules + ack/resolve), Audit Logs. | Privileged DDL (`apply` / `remove`) runs through Admin DB credentials; raw `MASKING_HMAC_KEY` and passwords are never displayed in CLI or Web outputs. |
| **Analyst** | Analyst Dashboard, Permitted Masked Views, Masked SQL Query editor (`1–500` row cap), Card Exposure Map (read-only view), My Audit Trail. | Strictly `role_analyst` read-only connection; `SQLGuard` denies DML/DDL, stacked `;` queries, SQL comments (`--`, `/*`, `#`), `$dollar$` quoting, and direct access to `public`, `saffron_bank`, `_masking`, or system catalogs. |
| **Support** | Support Dashboard (active grant countdowns), Customer Case Lookup (`[BG]` highlight badges), Browse Support Views, Request Break-Glass Access (`10–1,000` char justification, single masked column only), Break-Glass Request & Grant History. | No arbitrary SQL interface; cannot select wildcards, raw tables, or `REVEAL` columns; cannot self-approve requests; expired or revoked grants stop revealing immediately in database views. |
| **Auditor** | Oversight Dashboard, Scan & Compliance History, Break-Glass History, Card Exposure Summary, Alerts & Audit Logs. | Strictly read-only across services (`require_roles`) and DB (`role_auditor`); views operational `NON_SENSITIVE` fields and `[AUDIT]` placeholders with zero mutating permissions. |

---

## Web Application Screenshots

Representative live screenshots of the Streamlit web interface running against the local synthetic database (all credentials hidden; only synthetic/masked demonstration data shown):

### Admin Dashboard & Card Exposure Map (`admin_anita`)
Administrators inspect cluster health, run live HMAC-correlated card exposure scans across `transactions.ref_no`, `cards.CARD_NO`, `support_tickets`, and narrations, verify cross-role protection status, and manage masking policies, Break-Glass approvals, and security alerts.

![Web Admin Dashboard - Card Exposure Map](../Screenshots/WebAdminpage1.png)

### Analyst Workspace (`analyst_kavya`)
Analysts inspect permitted `role_analyst` views, view per-column masking actions (`HASH`, `REVEAL`, `REDACT`, `REDACT_ALL`), and execute guarded read-only `SELECT`/`WITH` queries through `SQLGuard`.

![Web Analyst Workspace](../Screenshots/Webanalystpage1.png)

### Customer Support Workspace (`support_ravi` on `CIF-04PDRBUU`)
Support agents perform customer case lookups across permitted views with masking enforced in PostgreSQL/MySQL (`J*** K***`, `****@webmail.example`, `[ADDRESS]`, year-only `dob_dt`), and can request time-bounded Break-Glass access for one masked column at a time.

![Web Support Workspace - Customer Case Lookup](../Screenshots/Websupportpage2.png)

### Auditor Dashboard (`auditor_vikram` — Read-Only)
Auditors monitor scan history (`120` classified columns), masking integrity runs, Break-Glass audit trails, exposure snapshots, and alerts from a strictly read-only oversight workspace.

![Web Auditor Dashboard - Scan and Compliance History](../Screenshots/Webauditorpage1.png)

---

## CLI Screenshots

Representative captures of the interactive Rich CLI (`scan console` / `saffron`) running against live MySQL databases:

### Admin Console & Control Center (`scan console --db mysql`)
Authenticated Admin launch banner, active DB metrics (`SCN-*`, Break-Glass queues, alerts), and the 8-item Admin Control Center menu (`admin_anita`; password hidden at prompt).

![CLI Admin Control Center](../Screenshots/CliAdmin_anita.png)

### Admin PII Scanner Execution & Classification Summary
Full database scan (`9` tables, `120` columns, `5,094`-name index) writing `catalog_mysql.yaml` and summarizing counts for `FINANCIAL_CONFIDENTIAL` (`20`), `PII_HIGH` (`39`), `NON_SENSITIVE` (`47`), and `REVIEW` (`14`).

![CLI Admin PII Scan Results](../Screenshots/CliAdmin_anita4.png)

### Admin Deterministic Security Alert Center (`AI_PROVIDER=none`)
On-demand execution of the 10 deterministic security alert rules reporting `ALT-*` incidents with severity, source, target resource, and evidence descriptions without external AI calls.

![CLI Admin Deterministic Security Alerts](../Screenshots/CliAdmin_anita6.png)

### Analyst Card Exposure Map Summary
Analyst console (`analyst_kavya`) inspecting snapshot `EXP-*` showing `6,000` unique valid cards, `2,628` multi-location cards, `13,470` total occurrences, and `MASKED` protection status.

![CLI Analyst Exposure Map Summary](../Screenshots/CLiAnalyst_kavya3.png)

### Analyst Individual Card HMAC Correlation (Top 20 Occurrences)
Cross-table spread mapped strictly through truncated HMAC tokens (`HMAC: xxxx...yyyy`) and verified `MASKED` status without revealing any raw card number.

![CLI Analyst Card HMAC Exposure Table](../Screenshots/CliAnalyst_kavya4.png)

### Analyst Personal Audit Trail & `SQLGuard` Enforcement
Personal audit log view (`analyst_kavya`) recording successful queries (`QUERY_EXECUTED`) alongside blocked bypass attempts (`SUSPICIOUS_SQL_ATTEMPT` -> `HIGH / DENIED`).

![CLI Analyst Audit Log](../Screenshots/CliAnalyst_kavya5.png)

### Support Operations Console & Break-Glass Request History
Authenticated Support console (`support_ravi`) displaying dashboard grant counters and historical Break-Glass requests (`BGR-*`), requesters, target columns, and mandatory justifications.

![CLI Support Console and Break-Glass Requests](../Screenshots/Support_Ravi1.png)

### Support Masked Customer Profile Lookup (`CIF-04PDRBUU`)
Customer record rendered through `role_support` views showing partial masking (`J*** K***`, `+91-XXXXX-9509`, `****@webmail.example`), `[ADDRESS]`, `[REVIEW]`, and year-only `dob_dt`.

![CLI Support Masked Customer Profile](../Screenshots/Support-Ravi3.png)

### Support Masked Card View (`CIF-04PDRBUU`)
Linked debit and credit card records rendered through `role_support` showing `4111-XXXX-XXXX-8928` / `5555-XXXX-XXXX-1139`, redacted card expiry (`XX/XXXX`), masked cardholder name (`J*** K***`), and INR limit bands (`>50L`, `1-10L`).

![CLI Support Masked Cards View](../Screenshots/Support_Ravi5.png)

---

## Testing and Validation

```bash
cd ~/mlrit/pii_scanner

# Offline unit, RBAC, SQLGuard, Break-Glass, CLI & Streamlit AppTest suite (no live DB required)
.venv/bin/pytest tests/ -m "not integration" -v --tb=short

# Live PostgreSQL 16.15 & Oracle MySQL 8.0.46 integration suite (requires healthy containers + .env)
set -a && . ./.env && set +a
.venv/bin/pytest tests/ -m integration -v --tb=short

# Combined suite (257 tests)
set -a && . ./.env && set +a
.venv/bin/pytest tests/ -v --tb=short
```

### Verified Validation Summary
- **Automated Offline Suite**: `173 passed, 84 deselected` (`tests/ -m "not integration"`), verified after the final documentation updates.
- **Automated Live Database Integration Suite**: `84 passed, 173 deselected` (`tests/ -m integration`) against live **PostgreSQL 16.15** and **Oracle MySQL 8.0.46**, covering role views, cross-engine HMAC parity, Break-Glass DB expiry/revocation, `SQLGuard` enforcement, raw-table SHA-256 checksum invariance, CLI/Web parity, and residual-PII `audit`.
- **Combined Baseline**: `257 / 257 passed` (`0` failures, `0` skipped).
- **UI & CLI Verification**: Verified `22 / 22` role navigation pages via Streamlit `AppTest` sweep (`Admin` 7, `Analyst` 5, `Support` 5, `Auditor` 5), `.venv/bin/scan --help`, `.venv/bin/saffron --help`, and live browser captures across PostgreSQL and MySQL workflows.

---

## Project Directory Structure

```text
mlrit/
├── B1_Smart_Data_Masking_PII/     # Synthetic dataset (129,260 rows, 9 tables), Docker Compose PG/MySQL pack, demo users.csv
├── Screenshots/                   # Verified CLI and Streamlit Web screenshots referenced by README.md
└── pii_scanner/
    ├── .env.example               # Local environment variable template (never commit .env)
    ├── .streamlit/config.toml     # Loopback bind (127.0.0.1:8501) and enterprise light theme settings
    ├── pyproject.toml             # Package definition, `scan` / `saffron` scripts, `[ui]` & `[dev]` extras
    ├── rules.yaml                 # Centralized detection regexes, column hints, and fail-closed thresholds
    ├── policy.yaml                # Role × tag × pii_type masking rules and role definitions
    ├── ground_truth.yaml          # Annotated evaluation reference
    ├── users_extra.csv            # Supplemental user roster (Auditor `auditor_vikram`)
    ├── README.md                  # Documentation and visual walkthrough
    ├── pii_scanner/
    │   ├── cli.py                 # Click CLI (`scan scan/apply/audit/evaluate/remove/console`, `saffron`)
    │   ├── webapp.py              # Streamlit entrypoint (`streamlit run pii_scanner/webapp.py`)
    │   ├── auth.py                # DB authentication, RBAC guards, and role-scoped connections
    │   ├── config.py              # .env, rules.yaml, policy.yaml, and user roster loader
    │   ├── crypto.py              # Shared HMAC-SHA256 normalization and digest helpers
    │   ├── scanner.py / catalog.py / tagger.py / evaluate.py   # PII scanning, catalog YAML, evaluation
    │   ├── security_store.py      # Shared SQL base + Memory/PostgreSQL/MySQL stores
    │   ├── adapters/              # AbstractAdapter + PostgreSQL/MySQL streaming adapters
    │   ├── detectors/             # Column hints, Luhn check digits, regex overlap resolver, JSON/free-text scanner
    │   ├── masking/               # PolicyResolver, free-text SQL mask builder, apply/audit/remove, PG & MySQL generators
    │   ├── services/              # AdminService, QueryService (SQLGuard), BreakGlassService, ExposureMapService
    │   ├── alerts/                # Deterministic 10-rule alert engine, outbound sanitizer, AI analyzer hook
    │   ├── ui/                    # Rich console renderer and SaffronCLIApp interactive loops
    │   └── web/                   # WebController, ServerSessionRegistry, theme, styles.css, and role views
    └── tests/                     # 173 offline unit/component tests + 84 live PostgreSQL & MySQL integration tests
```

---

## Security Notes & Limitations

- **Local Transport Binding**: `.streamlit/config.toml` binds strictly to `127.0.0.1:8501` over local HTTP for localhost evaluation; production or multi-host exposure requires a TLS-terminating reverse proxy and external network controls.
- **Process-Local Web Session Store**: `ServerSessionRegistry` holds opaque `web_token` -> `AuthSession` mappings inside the local Streamlit server process; restarting Streamlit invalidates active sessions cleanly.
- **Oversight Store Scoping**: Audit logs, alerts, and Break-Glass grants are persisted in the database engine chosen at login (`postgres` or `mysql`); Admin switching target DB operates scans/masking on that engine, whereas approving Break-Glass requests on the other backend requires signing in against that backend.
- **AI Alert Engine Behavior**: `AI_PROVIDER` defaults to `none` (zero outbound calls, deterministic rules only). Enabling an optional external provider passes every payload through `alerts/sanitizer.py` to block PII, credentials, and HMAC keys.
- **Scanner Coverage Boundaries**: Free-text `PERSON_NAME` matching depends on the loaded name-set index (external unindexed merchant/employer names are skipped, while adjacent phone/email/ID PII in the same text is still caught); date columns matching DOB formats rely on [`policy.yaml`](policy.yaml) rules; bare 12-digit numbers without context default fail-closed to `REVIEW`.
- **Scope**: Built for local evaluation and security engineering demonstration on synthetic banking records rather than certified production compliance.
