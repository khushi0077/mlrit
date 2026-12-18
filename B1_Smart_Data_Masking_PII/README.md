# B1 — Smart Data Masking System for PII Protection

**Scenario.** **Saffron Bank Ltd** is a fictional Indian retail bank. Its web domain is `saffronbank.example` and its UPI handle is `@saffronupi`. It runs about 60 branches across India. It also serves a small segment of non-resident Indians (NRIs) who live in the USA. Like most banks, its data has grown over years of system migrations (moves from old computer systems to new ones). This pack is a copy of its core customer database: customers, KYC records, accounts, cards, a year of transactions, support tickets and loan applications. The same database is provided for **SQLite, PostgreSQL and MySQL**, plus plain CSV files. This way, every team works on the same data.

> **In short**

> - **What you get:** one synthetic bank database with 9 tables and 129,260 rows. It comes ready for SQLite, PostgreSQL and MySQL, and as plain CSV files.  
> - **What you build and show:** your task, expected outcomes and demonstration are **exactly as in the published problem statement** below. This pack only provides data. It adds no requirement.  
> - **First file to open:** `sql/sqlite/saffron_bank.db`, the ready-to-use SQLite database. It needs no installation. Follow **Option 1** in **Loading the data**.  
> - **Safety rule:** all data is synthetic, but **never call or message any phone number in this pack**.  
> - **Submitting your solution:** follow the *Participant Coding Guidelines* and the organisers' instructions. They are the same for every problem statement.

## The problem statement (as published)

> **Problem Statement 1: Smart Data Masking System for PII Protection**

> **Problem Statement**

> Financial institutions process millions of sensitive customer records daily across multi-database environments. Ingesting raw Personally Identifiable Information (PII)—such as Credit Card Numbers, Social Security Numbers, and Account Balances—without dynamic column-level access controls exposes sensitive data to unauthorized internal users and creates severe regulatory compliance risks under standards like GDPR and HIPAA. The core challenge is to build an automated, database-agnostic security system that can automatically identify sensitive fields and dynamically mask them at query execution time based on the querying user's access permissions, without altering the underlying raw data.

> **Student Goal**

> Design and develop a lightweight data protection engine that connects to a target database, scans schema metadata and row samples to automatically auto-tag PII fields, and enforces role-based dynamic data masking (e.g., Redaction, Partial Masking, Hashing) whenever a query is executed by a specific user role.

> **Expected Outcome**

> **Automated PII Scanner:** A background worker/module that scans column headers and data samples using pattern matching (Regex/rules) to tag sensitive fields with tags like PII\_HIGH or FINANCIAL\_CONFIDENTIAL.

> **Dynamic Masking Engine:** A database abstraction layer (compatible with at least two database backends, e.g., PostgreSQL, SQLite, MySQL) that intercepts queries or applies view logic to dynamically alter returned values based on user roles (Admin gets full view; Support gets partial masking like 4111-XXXX-XXXX-1111; Analyst gets full redaction or hashes).

> **Demonstration Mechanism:** An interactive Interface (CLI tool, API Postman suite, or low-code Streamlit dashboard) where evaluators can toggle user roles and verify that query results reflect the correct masking policies in real time while leaving underlying database tables intact.

**This pack only provides data.** It gives every team the same synthetic bank database to build and demonstrate on. It does not add any requirement, rule or policy to the published statement above. How you scan, tag and mask is up to you.

---

## Synthetic data notice

**Every person, number and record in this pack is synthetic.** Saffron Bank Ltd, its branches, customers, merchants and employers are fictional. Real Indian cities, states and pincode areas are used for realism, but house and street names are invented. Identifiers were built so that they **cannot be real**. Mobile numbers are the one exception; see below.

- **Card numbers** are Luhn-valid (they pass the check-digit test that card numbers use). They use only published payment-gateway *test-card* prefixes: the first 8 digits of well-known test cards (for example 4111 1111… and 5555 5555…). They are not intended to match any issued card.  
- **Aadhaar-format numbers** (12 digits) all deliberately **fail the Verhoeff check digit** (a built-in error-check digit) that every real Aadhaar number passes. They can never be real Aadhaar numbers.  
- **PAN-format values** follow the `AAAAA9999A` layout, but their four digits are always `0000`. Real PANs use the running number 0001–9999, so these can never be real.  
- **SSN-format values** use area numbers **900–999**. These are never issued as US Social Security Numbers. Their middle digits are also outside the ranges used for ITINs (US taxpayer ID numbers).  
- **Indian mobile numbers** use only the `90000 xxxxx` and `99999 xxxxx` blocks, by hackathon convention. India has no range reserved for fiction, so a number like this could be in service somewhere. **Never call or message any number in this pack.**  
- **US phone numbers** use the `555-0100` to `555-0199` range, which is reserved for fiction.  
- **E-mail addresses** use `.example` domains, which are reserved and can never receive mail.  
- **IFSC codes** (Indian Financial System Codes) use the made-up bank code `SAFF`. Account numbers, UPI IDs and reference numbers are random.  
- **No CVV, card PIN, OTP or password exists anywhere in this pack.** Real banks must never store those, and neither does this one.

---

## What's in the box

| File | Rows | Size | What it holds |
| :---- | ----: | ----: | :---- |
| `data/csv/branches.csv` | 60 | 11 KB | Bank branches |
| `data/csv/customers.csv` | 5,000 | 1.1 MB | Retail customers of the bank |
| `data/csv/kyc_records.csv` | 5,400 | 1.3 MB | KYC (know-your-customer) records; some customers have more than one |
| `data/csv/international_customers.csv` | 300 | 33 KB | Extra details for customers living in the USA (NRI segment) |
| `data/csv/accounts.csv` | 8,000 | 0.9 MB | Deposit accounts (savings, salary, current, NRE/NRO, FD, RD) |
| `data/csv/cards.csv` | 6,000 | 0.7 MB | Debit and credit cards |
| `data/csv/transactions.csv` | 100,000 | 16.3 MB | Account transactions, 1 Oct 2025 – 30 Sep 2026 |
| `data/csv/support_tickets.csv` | 3,000 | 0.9 MB | Customer-support tickets, 1 Oct 2025 – 30 Sep 2026 |
| `data/csv/loan_applications.csv` | 1,500 | 0.2 MB | Loan applications |
| `data/users.csv` | 9 | 1 KB | Sample application users for your demo (see below) |
| `sql/sqlite/saffron_bank.db` | – | 29.5 MB | Ready-to-use SQLite database (all 9 tables) |
| `sql/sqlite/saffron_bank.sql` | – | 26.4 MB | Same database as one SQLite script (schema \+ data) |
| `sql/postgres/01_schema.sql` | – | 7 KB | PostgreSQL schema |
| `sql/postgres/02_data.sql` | – | 26.4 MB | PostgreSQL data |
| `sql/mysql/01_schema.sql` | – | 6 KB | MySQL schema (creates database `saffron_bank`) |
| `sql/mysql/02_data.sql` | – | 26.4 MB | MySQL data |
| `docker-compose.yml`, `.env.example` | – | – | Starts PostgreSQL 16 and MySQL 8.0 locally with the data pre-loaded |
| `load/load_sqlite.py`, `load/README.md` | – | – | Rebuild a fresh SQLite database (standard-library Python) |

Total: 129,260 rows across 9 tables.

- All CSV files are UTF-8, comma-separated, with a header row.  
- Empty cells are NULL (no value).  
- Dates are `YYYY-MM-DD`. Timestamps are `YYYY-MM-DDTHH:MM:SS` (Indian Standard Time).  
- Money is in Indian Rupees.

**Tip:** many columns hold numbers that are really text (account numbers, pincodes, references). If you load the CSVs with pandas, use `pd.read_csv(path, dtype=str, keep_default_na=False)`. This keeps leading zeros and long digit strings exactly as they are.

## How the tables connect

```mermaid
erDiagram
    branches ||--o{ customers : "home_branch"
    branches ||--o{ accounts : "branch_code"
    customers ||--o{ kyc_records : "customer_id"
    customers ||--o| international_customers : "customer_id"
    customers ||--o{ accounts : "customer_id"
    customers ||--o{ cards : "CUSTOMER_ID"
    accounts ||--o{ cards : "LINKED_ACCT"
    accounts ||--o{ transactions : "account_no"
    customers ||--o{ support_tickets : "customer_id"
    customers ||--o{ loan_applications : "customer_id"
```

&nbsp;

Plain-text version. `A ──< B` means one row in A can have many rows in B. `──o` means zero or one. `>──` is the same link drawn from the other side. The column in brackets is the link.

```
branches  ──<  customers                  (customers.home_branch)
branches  ──<  accounts                   (accounts.branch_code)
customers ──<  kyc_records
customers ──o  international_customers    (zero or one per customer)
customers ──<  accounts  ──<  transactions
customers ──<  cards     >──  accounts    (cards.CUSTOMER_ID, cards.LINKED_ACCT)
customers ──<  support_tickets
customers ──<  loan_applications
```

## Tables and columns

The tables below list column names, SQL types and keys only. How to read them:

- **SQLite / PostgreSQL / MySQL:** the column's type in each database.  
- **NULL allowed:** `yes` means the cell can be empty.  
- **PK** (primary key): the unique ID of each row.  
- **UNIQUE:** no two rows have the same value.  
- **FK → `table.column`** (foreign key): the value points to that column in another table.

### `branches` (60 rows)

| Column | SQLite | PostgreSQL | MySQL | NULL allowed | Key |
| :---- | :---- | :---- | :---- | :---- | :---- |
| `branch_code` | VARCHAR(6) | VARCHAR(6) | VARCHAR(6) | no | PK |
| `ifsc` | VARCHAR(11) | VARCHAR(11) | VARCHAR(11) | no | UNIQUE |
| `branch_nm` | VARCHAR(80) | VARCHAR(80) | VARCHAR(80) | no |  |
| `addr` | VARCHAR(160) | VARCHAR(160) | VARCHAR(160) | no |  |
| `city` | VARCHAR(40) | VARCHAR(40) | VARCHAR(40) | no |  |
| `state` | VARCHAR(40) | VARCHAR(40) | VARCHAR(40) | no |  |
| `pincode` | VARCHAR(6) | VARCHAR(6) | VARCHAR(6) | no |  |
| `branch_phone` | VARCHAR(20) | VARCHAR(20) | VARCHAR(20) | no |  |
| `branch_email` | VARCHAR(80) | VARCHAR(80) | VARCHAR(80) | no |  |
| `region` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no |  |
| `opened_on` | DATE | DATE | DATE | no |  |

### `customers` (5,000 rows)

| Column | SQLite | PostgreSQL | MySQL | NULL allowed | Key |
| :---- | :---- | :---- | :---- | :---- | :---- |
| `customer_id` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no | PK |
| `cust_nm` | VARCHAR(80) | VARCHAR(80) | VARCHAR(80) | no |  |
| `gender` | VARCHAR(8) | VARCHAR(8) | VARCHAR(8) | yes |  |
| `dob_dt` | DATE | DATE | DATE | no |  |
| `mob_no` | VARCHAR(20) | VARCHAR(20) | VARCHAR(20) | no |  |
| `emailid` | VARCHAR(80) | VARCHAR(80) | VARCHAR(80) | yes |  |
| `addr_line1` | VARCHAR(120) | VARCHAR(120) | VARCHAR(120) | no |  |
| `addr_line2` | VARCHAR(120) | VARCHAR(120) | VARCHAR(120) | yes |  |
| `city` | VARCHAR(40) | VARCHAR(40) | VARCHAR(40) | no |  |
| `state` | VARCHAR(40) | VARCHAR(40) | VARCHAR(40) | no |  |
| `pincode` | VARCHAR(6) | VARCHAR(6) | VARCHAR(6) | no |  |
| `pita_nm` | VARCHAR(80) | VARCHAR(80) | VARCHAR(80) | yes |  |
| `alt_mob` | VARCHAR(20) | VARCHAR(20) | VARCHAR(20) | yes |  |
| `occupation` | VARCHAR(40) | VARCHAR(40) | VARCHAR(40) | yes |  |
| `segment` | VARCHAR(20) | VARCHAR(20) | VARCHAR(20) | no |  |
| `risk_cat` | VARCHAR(8) | VARCHAR(8) | VARCHAR(8) | no |  |
| `home_branch` | VARCHAR(6) | VARCHAR(6) | VARCHAR(6) | no | FK → `branches.branch_code` |
| `customer_since` | DATE | DATE | DATE | no |  |
| `preferred_lang` | VARCHAR(12) | VARCHAR(12) | VARCHAR(12) | yes |  |
| `last_login_ts` | TIMESTAMP | TIMESTAMP | DATETIME | yes |  |

### `kyc_records` (5,400 rows)

| Column | SQLite | PostgreSQL | MySQL | NULL allowed | Key |
| :---- | :---- | :---- | :---- | :---- | :---- |
| `kyc_id` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no | PK |
| `customer_id` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no | FK → `customers.customer_id` |
| `pan_no` | VARCHAR(10) | VARCHAR(10) | VARCHAR(10) | yes |  |
| `aadhaar_no` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | yes |  |
| `ovd_type` | VARCHAR(30) | VARCHAR(30) | VARCHAR(30) | yes |  |
| `kyc_status` | VARCHAR(12) | VARCHAR(12) | VARCHAR(12) | no |  |
| `kyc_mode` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no |  |
| `verified_on` | DATE | DATE | DATE | yes |  |
| `verified_by` | VARCHAR(12) | VARCHAR(12) | VARCHAR(12) | yes |  |
| `next_review_dt` | DATE | DATE | DATE | yes |  |
| `kyc_meta` | TEXT | JSONB | JSON | yes |  |

### `international_customers` (300 rows)

| Column | SQLite | PostgreSQL | MySQL | NULL allowed | Key |
| :---- | :---- | :---- | :---- | :---- | :---- |
| `customer_id` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no | PK, FK → `customers.customer_id` |
| `ssn` | VARCHAR(11) | VARCHAR(11) | VARCHAR(11) | no |  |
| `us_addr` | VARCHAR(120) | VARCHAR(120) | VARCHAR(120) | no |  |
| `us_city` | VARCHAR(40) | VARCHAR(40) | VARCHAR(40) | no |  |
| `us_state` | VARCHAR(2) | VARCHAR(2) | VARCHAR(2) | no |  |
| `us_zip` | VARCHAR(10) | VARCHAR(10) | VARCHAR(10) | no |  |
| `us_phone` | VARCHAR(24) | VARCHAR(24) | VARCHAR(24) | yes |  |
| `residency_status` | VARCHAR(20) | VARCHAR(20) | VARCHAR(20) | no |  |
| `fatca_flag` | VARCHAR(1) | VARCHAR(1) | VARCHAR(1) | no |  |
| `tax_form` | VARCHAR(8) | VARCHAR(8) | VARCHAR(8) | no |  |
| `tin_country` | VARCHAR(2) | VARCHAR(2) | VARCHAR(2) | no |  |
| `fatca_reported_on` | DATE | DATE | DATE | yes |  |

### `accounts` (8,000 rows)

| Column | SQLite | PostgreSQL | MySQL | NULL allowed | Key |
| :---- | :---- | :---- | :---- | :---- | :---- |
| `account_no` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no | PK |
| `customer_id` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no | FK → `customers.customer_id` |
| `branch_code` | VARCHAR(6) | VARCHAR(6) | VARCHAR(6) | no | FK → `branches.branch_code` |
| `ifsc` | VARCHAR(11) | VARCHAR(11) | VARCHAR(11) | no |  |
| `acct_type` | VARCHAR(12) | VARCHAR(12) | VARCHAR(12) | no |  |
| `curr_bal` | DECIMAL(15,2) | NUMERIC(15,2) | DECIMAL(15,2) | no |  |
| `open_dt` | DATE | DATE | DATE | no |  |
| `acct_status` | VARCHAR(10) | VARCHAR(10) | VARCHAR(10) | no |  |
| `nominee_nm` | VARCHAR(80) | VARCHAR(80) | VARCHAR(80) | yes |  |
| `nominee_rel` | VARCHAR(20) | VARCHAR(20) | VARCHAR(20) | yes |  |
| `od_limit_inr` | DECIMAL(15,2) | NUMERIC(15,2) | DECIMAL(15,2) | yes |  |
| `int_rate_pct` | DECIMAL(5,2) | NUMERIC(5,2) | DECIMAL(5,2) | no |  |
| `extra_info` | TEXT | TEXT | TEXT | yes |  |
| `last_txn_dt` | DATE | DATE | DATE | yes |  |

### `cards` (6,000 rows)

| Column | SQLite | PostgreSQL | MySQL | NULL allowed | Key |
| :---- | :---- | :---- | :---- | :---- | :---- |
| `CARD_REF` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no | PK |
| `CUSTOMER_ID` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no | FK → `customers.customer_id` |
| `LINKED_ACCT` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | yes | FK → `accounts.account_no` |
| `CARD_NO` | VARCHAR(19) | VARCHAR(19) | VARCHAR(19) | no |  |
| `CARD_NETWORK` | VARCHAR(12) | VARCHAR(12) | VARCHAR(12) | no |  |
| `CARD_TYPE` | VARCHAR(8) | VARCHAR(8) | VARCHAR(8) | no |  |
| `CARD_VARIANT` | VARCHAR(12) | VARCHAR(12) | VARCHAR(12) | no |  |
| `NAME_ON_CARD` | VARCHAR(26) | VARCHAR(26) | VARCHAR(26) | no |  |
| `EXP_MM` | INTEGER | INTEGER | INT | no |  |
| `EXP_YYYY` | INTEGER | INTEGER | INT | no |  |
| `CREDIT_LIMIT` | DECIMAL(15,2) | NUMERIC(15,2) | DECIMAL(15,2) | yes |  |
| `OUTSTANDING_AMT` | DECIMAL(15,2) | NUMERIC(15,2) | DECIMAL(15,2) | yes |  |
| `CARD_STATUS` | VARCHAR(12) | VARCHAR(12) | VARCHAR(12) | no |  |
| `ISSUED_ON` | DATE | DATE | DATE | no |  |

### `transactions` (100,000 rows)

| Column | SQLite | PostgreSQL | MySQL | NULL allowed | Key |
| :---- | :---- | :---- | :---- | :---- | :---- |
| `txn_id` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no | PK |
| `account_no` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no | FK → `accounts.account_no` |
| `txn_ts` | TIMESTAMP | TIMESTAMP | DATETIME | no |  |
| `amount_inr` | DECIMAL(15,2) | NUMERIC(15,2) | DECIMAL(15,2) | no |  |
| `dr_cr` | VARCHAR(2) | VARCHAR(2) | VARCHAR(2) | no |  |
| `channel` | VARCHAR(12) | VARCHAR(12) | VARCHAR(12) | no |  |
| `counterparty` | VARCHAR(80) | VARCHAR(80) | VARCHAR(80) | yes |  |
| `narration` | TEXT | TEXT | TEXT | no |  |
| `ref_no` | VARCHAR(24) | VARCHAR(24) | VARCHAR(24) | yes |  |
| `rrn` | VARCHAR(12) | VARCHAR(12) | VARCHAR(12) | yes |  |
| `bal_after` | DECIMAL(15,2) | NUMERIC(15,2) | DECIMAL(15,2) | yes |  |
| `txn_status` | VARCHAR(10) | VARCHAR(10) | VARCHAR(10) | no |  |

### `support_tickets` (3,000 rows)

| Column | SQLite | PostgreSQL | MySQL | NULL allowed | Key |
| :---- | :---- | :---- | :---- | :---- | :---- |
| `ticket_id` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no | PK |
| `customer_id` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | yes | FK → `customers.customer_id` |
| `created_ts` | TIMESTAMP | TIMESTAMP | DATETIME | no |  |
| `channel` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no |  |
| `category` | VARCHAR(32) | VARCHAR(32) | VARCHAR(32) | no |  |
| `priority` | VARCHAR(8) | VARCHAR(8) | VARCHAR(8) | no |  |
| `ticket_text` | TEXT | TEXT | TEXT | no |  |
| `notes` | TEXT | TEXT | TEXT | yes |  |
| `status` | VARCHAR(12) | VARCHAR(12) | VARCHAR(12) | no |  |
| `resolved_ts` | TIMESTAMP | TIMESTAMP | DATETIME | yes |  |
| `assigned_to` | VARCHAR(20) | VARCHAR(20) | VARCHAR(20) | yes |  |

### `loan_applications` (1,500 rows)

| Column | SQLite | PostgreSQL | MySQL | NULL allowed | Key |
| :---- | :---- | :---- | :---- | :---- | :---- |
| `app_id` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no | PK |
| `customer_id` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no | FK → `customers.customer_id` |
| `loan_type` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no |  |
| `applied_on` | DATE | DATE | DATE | no |  |
| `amt_requested_inr` | DECIMAL(15,2) | NUMERIC(15,2) | DECIMAL(15,2) | no |  |
| `tenure_mths` | INTEGER | INTEGER | INT | no |  |
| `declared_income_inr` | DECIMAL(15,2) | NUMERIC(15,2) | DECIMAL(15,2) | yes |  |
| `employer_nm` | VARCHAR(60) | VARCHAR(60) | VARCHAR(60) | yes |  |
| `emp_type` | VARCHAR(16) | VARCHAR(16) | VARCHAR(16) | no |  |
| `credit_score` | INTEGER | INTEGER | INT | yes |  |
| `decision` | VARCHAR(12) | VARCHAR(12) | VARCHAR(12) | no |  |
| `sanctioned_amt_inr` | DECIMAL(15,2) | NUMERIC(15,2) | DECIMAL(15,2) | yes |  |
| `roi_pct` | DECIMAL(5,2) | NUMERIC(5,2) | DECIMAL(5,2) | yes |  |
| `col_7` | VARCHAR(12) | VARCHAR(12) | VARCHAR(12) | yes |  |
| `remarks` | TEXT | TEXT | TEXT | yes |  |

## Know your data

- **Column names and documentation are inconsistent, as in real systems.** Names may be abbreviated, generic, in a mix of languages, or in a different letter case from table to table.  
- **The `cards` table uses UPPER-CASE column names.** SQLite and MySQL accept them in any case. In PostgreSQL they are quoted identifiers, so write `SELECT "CARD_REF" FROM cards;` with the double quotes.  
- **The same kind of value can appear in different formats** in different places. For example, a value may be written with or without spaces, dashes or country codes.  
- **Some columns are mostly empty.**  
- **Free-text columns are written by people and legacy systems.** Expect English and Hinglish (Hindi and English mixed), typos, SMS-style short forms and emoji.  
- JSON columns are `JSONB` in PostgreSQL, `JSON` in MySQL and `TEXT` in SQLite.  
- Free-text fields can contain line breaks inside quoted CSV cells. So count rows with a real CSV parser, not `wc -l`.  
- All three database versions and the CSVs hold exactly the same rows and values. Display can differ slightly between backends (database systems):  
  - Without `ORDER BY`, rows come back in different orders.  
  - PostgreSQL/MySQL reorder JSON keys and print timestamps with a space instead of `T`.  
  - SQLite returns money as a plain number (`13652.3` rather than `13652.30`).

---

## Loading the data

**Start with Option 1 (SQLite).** It is the easiest and fastest way. It needs only Python, with nothing extra to install. Options 2, 3 and 4 give you the same data in other forms.

| Option | Database | What you need |
| :---- | :---- | :---- |
| **1 (start here)** | SQLite | Python only |
| 2 | PostgreSQL 16 and MySQL 8.0 | Docker Desktop, about 1.3 GB download |
| 3 | PostgreSQL and MySQL | Your own PostgreSQL or MySQL install |
| 4 | CSV files | Any tool you like |

### Option 1 — SQLite (recommended start: no install, fastest)

The database is ready to use at `sql/sqlite/saffron_bank.db`. Python's built-in `sqlite3` module is enough.

On Mac/Linux, type `python3` instead of `python`. Each command below is shown both ways.

**Step 1\.** Open a terminal inside your problem folder (the folder that has this `README.md`). The hackathon Data Guide (Step 5: Open a terminal inside your problem folder) shows how.

**Step 2\.** Check that the database opens. Copy the command for your computer and press Enter.

Windows (Command Prompt):

```
python -c "import sqlite3; c=sqlite3.connect('sql/sqlite/saffron_bank.db'); print(c.execute('SELECT COUNT(*) FROM transactions').fetchone())"
```

Mac or Linux (Terminal):

```
python3 -c "import sqlite3; c=sqlite3.connect('sql/sqlite/saffron_bank.db'); print(c.execute('SELECT COUNT(*) FROM transactions').fetchone())"
```

It should print `(100000,)`. That is the number of rows in the `transactions` table. If you see it, you are ready. You can now open this file from your own code.

**Step 3 (only when you need it): get a fresh copy.** You can rebuild the database from the script at any time, for example after a demo.

1. Close any program that has the `.db` open (for example, a DB browser).  
2. Run the command for your computer. It replaces `sql/sqlite/saffron_bank.db` with a fresh build and prints row counts.

Windows:

```
python load/load_sqlite.py
```

Mac or Linux:

```
python3 load/load_sqlite.py
```

To build a separate copy instead, add `--out my.db`. This leaves the shipped file alone.

Windows:

```
python load/load_sqlite.py --out my.db
```

Mac or Linux:

```
python3 load/load_sqlite.py --out my.db
```

### Option 2 — PostgreSQL 16 and MySQL 8.0 with Docker

You need Docker Desktop (or Docker Engine with the compose plugin). The first start downloads the official `postgres:16.15` and `mysql:8.0.46` images, about 1.3 GB together. Run `docker compose pull` once on a good connection before the event.

Run these steps from this folder.

**Step 1\.** Start both databases. The first start loads all data: allow 1–3 minutes after the images are downloaded.

```sh
docker compose up -d
```

**Step 2\.** Check the status. Wait until both services show "healthy".

```sh
docker compose ps
```

**Step 3\.** Connect with these details:

|  | PostgreSQL | MySQL |
| :---- | :---- | :---- |
| Host / port | `127.0.0.1:55432` | `127.0.0.1:53306` |
| Database | `saffron_bank` | `saffron_bank` |
| User / password | `saffron` / `saffron_local_only` | `saffron` / `saffron_local_only` (root: `root_local_only`) |

**Step 4\.** Check that the data is loaded. Both commands should print `100000`.

```sh
docker compose exec postgres psql -U saffron -d saffron_bank -c "SELECT COUNT(*) FROM transactions;"
docker compose exec mysql mysql --default-character-set=utf8mb4 -usaffron -psaffron_local_only saffron_bank -e "SELECT COUNT(*) FROM transactions;"
```

Keep `--default-character-set=utf8mb4` on every `mysql` command. Without it, the MySQL command-line client shows emoji and other non-Latin characters as `?`. The stored data is still correct.

**Passwords and ports.** These are throwaway passwords for a database on your own laptop. The ports listen on `127.0.0.1` (your own computer) only. To change the ports, user names or passwords, copy `.env.example` to `.env` and edit it. Port changes take effect on the next `docker compose up -d`. User names and passwords are set only when the databases are first created. So after changing them, run `docker compose down -v && docker compose up -d`.

**Starting again from scratch.** The data-loading scripts run only on the very first start. To wipe both databases and reload them from scratch, run:

```sh
docker compose down -v && docker compose up -d
```

### Option 3 — your own PostgreSQL / MySQL install

PostgreSQL (any recent version; tested on 16):

```sh
createdb saffron_bank
psql -d saffron_bank -f sql/postgres/01_schema.sql
psql -d saffron_bank -f sql/postgres/02_data.sql
```

On a fresh PostgreSQL database, the schema script prints harmless `NOTICE: table ... does not exist, skipping` lines. You can ignore them.

MySQL 8.0. The schema script creates the `saffron_bank` database itself. The `source` command works on Windows, macOS and Linux:

```sh
mysql --default-character-set=utf8mb4 -u root -p -e "source sql/mysql/01_schema.sql"
mysql --default-character-set=utf8mb4 -u root -p -e "source sql/mysql/02_data.sql"
```

### Option 4 — CSV only

Every table is also in `data/csv/`. Load it into anything you like. If you use pandas, see the **Tip** under **What's in the box**.

---

## Sample users (`data/users.csv`)

`data/users.csv` holds 9 **sample users for your demo; you may define your own.** There are three for each of the three roles named in the problem statement: `Admin`, `Support` and `Analyst`. Its columns are `username`, `display_name`, `role` and `email`. These users are not stored inside the database.

---

## Licence

Synthetic data generated.