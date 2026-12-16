#!/usr/bin/env bash
# Start the locked-down server for the browser extension (port 8001).
# Needs EXTENSION_TOKEN (16+ characters), ideally set as a Codespaces secret. Run inside your activated venv.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -z "${EXTENSION_TOKEN:-}" ]; then
  echo "EXTENSION_TOKEN is not set."
  echo "Quick fix for this terminal only:  export EXTENSION_TOKEN=\$(python -c \"import secrets; print(secrets.token_hex(16))\")"
  echo "Better: save it once as a Codespaces secret named EXTENSION_TOKEN, then restart the Codespace."
  exit 1
fi
export SEMANTIC="${SEMANTIC:-1}"
echo "Starting on port 8001. Then check in the Ports tab that 8001 is Public (and set it back to Private afterwards)."
exec python -m uvicorn app.ext_api:app --port 8001
