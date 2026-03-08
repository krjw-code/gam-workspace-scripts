#!/usr/bin/env bash
set -euo pipefail

echo "=== GAM Drive Audit - Setup Check ==="

# Check for jq
if ! command -v jq &>/dev/null; then
  echo "ERROR: jq is required."
  echo "Install: winget install jqlang.jq"
  echo "Or download from: https://jqlang.github.io/jq/download/"
  exit 1
else
  echo "jq:  $(jq --version)"
fi

# Check for GAM
if ! command -v gam &>/dev/null; then
  echo "ERROR: GAM is not installed."
  echo "Install from: https://github.com/GAM-team/GAM/wiki/How-to-Install-GAM"
  exit 1
else
  echo "GAM: $(gam version 2>&1 | head -1)"
fi

# Create reports directory
mkdir -p reports

# Test GAM auth
echo ""
echo "Testing GAM authentication..."
if gam info domain 2>&1 | grep -qi "error\|not authorized"; then
  echo "WARNING: GAM may not be properly authenticated."
  echo "Run: gam oauth create"
else
  echo "GAM authentication looks good."
fi

# Check Drive API
echo ""
echo "Testing Drive API access..."
ADMIN_EMAIL=$(jq -r '.admin_email // empty' config.json 2>/dev/null)
if [[ -n "$ADMIN_EMAIL" ]]; then
  if gam user "$ADMIN_EMAIL" show fileinfo root id 2>&1 | grep -qi "not enabled\|error"; then
    echo "WARNING: Drive API may not be enabled for $ADMIN_EMAIL"
    echo "Enable it in Google Cloud Console > APIs & Services > Drive API"
  else
    echo "Drive API access OK for $ADMIN_EMAIL"
  fi
else
  echo "Set admin_email in config.json first."
fi

echo ""
echo "Setup check complete. Edit config.json with your drive IDs, then run:"
echo "  bash audit.sh"
