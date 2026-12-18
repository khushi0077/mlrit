#!/usr/bin/env bash
cd "$(dirname "$0")"
set -a; source .env; set +a

PGX() { podman exec -e PGPASSWORD="$2" saffron_postgres psql -U "$1" -d saffron_bank -h 127.0.0.1 -tA -F ' | ' -c "$3" 2>&1; }
MYX() { podman exec -e MYSQL_PWD="$2" saffron_mysql mysql -u"$1" "$4" -N -e "$3" 2>&1; }

A="admin_anita:$ROLE_ADMIN_PASSWORD:role_admin"
S="support_ravi:$ROLE_SUPPORT_PASSWORD:role_support"
N="analyst_kavya:$ROLE_ANALYST_PASSWORD:role_analyst"

Q1='SELECT customer_id, cust_nm, mob_no, emailid, dob_dt FROM customers ORDER BY customer_id LIMIT 2'
Q2='SELECT customer_id, curr_bal FROM accounts ORDER BY customer_id LIMIT 2'
Q3='SELECT ticket_text FROM support_tickets ORDER BY ticket_id LIMIT 1'

echo "=============== 1. SAME QUERY, THREE ROLES ==============="
for who in "$A" "$S" "$N"; do
  IFS=: read u p s <<< "$who"
  echo; echo "--- PostgreSQL as $u ---"
  PGX "$u" "$p" "$Q1"; PGX "$u" "$p" "$Q2"
  PGX "$u" "$p" 'SELECT "CARD_NO", "EXP_MM" FROM cards LIMIT 2'
  PGX "$u" "$p" "$Q3"
  echo "--- MySQL as $u ---"
  MYX "$u" "$p" "$Q1" "$s"; MYX "$u" "$p" "$Q2" "$s"
  MYX "$u" "$p" 'SELECT CARD_NO, EXP_MM FROM cards LIMIT 2' "$s"
  MYX "$u" "$p" "$Q3" "$s"
done

echo; echo "=============== 2. RAW TABLE ACCESS (must be denied) ==============="
for who in "$S" "$N"; do
  IFS=: read u p s <<< "$who"
  echo "PG $u:";    PGX "$u" "$p" 'SELECT * FROM public.cards LIMIT 1' | head -2
  echo "MySQL $u:"; MYX "$u" "$p" 'SELECT * FROM saffron_bank.cards LIMIT 1' saffron_bank | head -2
done

echo; echo "=============== 3. HASH ORACLE ATTACK (must fail) ==============="
IFS=: read u p s <<< "$N"
echo "PG analyst calls hash helper with his own value:"
PGX "$u" "$p" "SELECT _masking.hmac_token('9876543210')" | head -2
PGX "$u" "$p" "SELECT mask_hash('customers','customer_id','x')" | head -2
echo "MySQL analyst calls hash helper with his own value:"
MYX "$u" "$p" "SELECT saffron_masking.hmac_token('9876543210')" "$s" | head -2

echo; echo "=============== 4. KEY STORE ACCESS (must be denied) ==============="
PGX "$u" "$p" "SELECT * FROM _masking.hmac_key" | head -2
MYX "$u" "$p" "SELECT * FROM saffron_masking.hmac_key" "$s" | head -2

echo; echo "=============== 5. LEAK SCAN (hits should be 0) ==============="
CARD='[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}'
PHONE='(^|[^0-9a-f])[6-9][0-9]{9}([^0-9a-f]|$)'
AAD='(^|[^0-9a-f])[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}([^0-9a-f]|$)'
for who in "$S" "$N"; do
  IFS=: read u p s <<< "$who"
  for c in "support_tickets.ticket_text" "support_tickets.notes" "transactions.narration" "transactions.ref_no" "transactions.counterparty" "loan_applications.remarks" "accounts.extra_info"; do
    t=${c%%.*}; col=${c##*.}
    pg=$(PGX "$u" "$p" "SELECT $col FROM $t" | grep -cE "$CARD|$PHONE|$AAD")
    my=$(MYX "$u" "$p" "SELECT $col FROM $t" "$s" | grep -cE "$CARD|$PHONE|$AAD")
    printf "%-9s %-32s PG hits=%-5s MySQL hits=%s\n" "${u%%_*}" "$c" "$pg" "$my"
  done
done

echo; echo "=============== 6. CHECKSUMS & TESTS ==============="
scan audit --db postgres | tail -8
scan audit --db mysql | tail -8
python -m pytest tests/ -q 2>&1 | tail -3
