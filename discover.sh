#!/usr/bin/env bash
set -euo pipefail

###############################################################################
# discover.sh — Discover all shared drives and user drives, export to CSV
#
# Output: reports/drives.csv
# Format: type,id,name
#
# This CSV is consumed by audit.sh. You can edit it before running audit
# to include/exclude specific drives.
###############################################################################

CONFIG_FILE="${1:-config.json}"

if [[ ! -f "$CONFIG_FILE" ]]; then
  echo "ERROR: Config file not found: $CONFIG_FILE"
  exit 1
fi

ADMIN_EMAIL=$(python -c "import json; print(json.load(open('$CONFIG_FILE'))['admin_email'])")
DRIVES_FILE=$(python -c "import json; print(json.load(open('$CONFIG_FILE')).get('drives_file','./reports/drives.csv'))")

mkdir -p "$(dirname "$DRIVES_FILE")"

echo "=== Drive Discovery ==="
echo "Admin: $ADMIN_EMAIL"
echo ""

# Start the output CSV
echo "type,id,name" > "$DRIVES_FILE"

###############################################################################
# 1. Shared drives (org-wide admin query)
###############################################################################
echo "--- Discovering shared drives ---"
SHARED_CSV="./reports/_tmp_shared.csv"
gam print shareddrive 2>/dev/null > "$SHARED_CSV" || true

SHARED_COUNT=0
if [[ -s "$SHARED_CSV" ]]; then
  python -c "
import csv, sys, os
csv_path = os.path.abspath('$SHARED_CSV')
with open(csv_path, encoding='utf-8') as f:
    reader = csv.DictReader(f)
    for row in reader:
        drive_id = row.get('id','')
        name = row.get('name','').replace(',','_')
        if drive_id:
            print(f'shared_drive,{drive_id},{name}')
" >> "$DRIVES_FILE"
  SHARED_COUNT=$(python -c "
import csv, os
csv_path = os.path.abspath('$SHARED_CSV')
with open(csv_path, encoding='utf-8') as f:
    print(sum(1 for _ in csv.DictReader(f)))
")
fi
rm -f "$SHARED_CSV"
echo "    Found: $SHARED_COUNT shared drives"

###############################################################################
# 2. User drives (all users in the org)
###############################################################################
echo ""
echo "--- Discovering user drives ---"
USERS_CSV="./reports/_tmp_users.csv"
gam print users fields primaryEmail 2>/dev/null > "$USERS_CSV" || true

USER_COUNT=0
if [[ -s "$USERS_CSV" ]]; then
  python -c "
import csv, os
csv_path = os.path.abspath('$USERS_CSV')
with open(csv_path, encoding='utf-8') as f:
    reader = csv.DictReader(f)
    for row in reader:
        email = row.get('primaryEmail','')
        if email:
            print(f'user_drive,{email},{email}')
" >> "$DRIVES_FILE"
  USER_COUNT=$(python -c "
import csv, os
csv_path = os.path.abspath('$USERS_CSV')
with open(csv_path, encoding='utf-8') as f:
    print(sum(1 for _ in csv.DictReader(f)))
")
fi
rm -f "$USERS_CSV"
echo "    Found: $USER_COUNT user drives"

###############################################################################
# Summary
###############################################################################
TOTAL=$((SHARED_COUNT + USER_COUNT))
echo ""
echo "=== Discovery Complete ==="
echo "Total drives: $TOTAL ($SHARED_COUNT shared + $USER_COUNT personal)"
echo "Saved to: $DRIVES_FILE"
echo ""
echo "--- $DRIVES_FILE ---"
cat "$DRIVES_FILE"
echo ""
echo "Edit this file to include/exclude drives before auditing."
echo "Next step: bash audit.sh"
