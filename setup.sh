#!/usr/bin/env bash
# Installs the backend and frontend packages and creates backend/.env.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

command -v node >/dev/null 2>&1 || { echo "Node.js is not installed (sudo apt install -y nodejs npm)"; exit 1; }
if [ "$(node -p 'process.versions.node.split(".")[0]')" -lt 18 ]; then
  echo "Node.js 18 or newer is required (found $(node -v))"; exit 1
fi

if [ ! -f backend/.env ]; then
  cp backend/.env.example backend/.env
  chmod 600 backend/.env
  echo "Created backend/.env from the example. Add your API keys there."
fi

echo "Installing backend packages..."
(cd backend && npm install --no-audit --no-fund --loglevel=error)
echo "Installing frontend packages..."
(cd frontend && npm install --no-audit --no-fund --loglevel=error)

echo
echo "Done. Start the dashboard with: bash start.sh"
