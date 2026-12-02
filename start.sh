#!/usr/bin/env bash
# Starts the backend and the dashboard together. Ctrl+C stops both.
set -u
cd "$(dirname "$(readlink -f "$0")")"

if [ ! -d backend/node_modules ] || [ ! -d frontend/node_modules ] || [ ! -f backend/.env ]; then
  bash setup.sh || exit 1
fi

PORT="$(grep -E '^PORT=' backend/.env 2>/dev/null | tail -1 | cut -d= -f2 | tr -cd '0-9')"
PORT="${PORT:-5000}"
export CTI_BACKEND="http://127.0.0.1:$PORT"
busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

# MongoDB is optional: without it the backend stores data in backend/data/*.json
if command -v systemctl >/dev/null 2>&1 && systemctl cat mongod >/dev/null 2>&1 && ! systemctl is-active --quiet mongod; then
  echo "Starting MongoDB (sudo may ask for your password; press Ctrl+C to skip)..."
  sudo systemctl start mongod || echo "MongoDB not started - using JSON file storage instead."
fi

if busy "$PORT"; then
  echo "Port $PORT is already in use (probably an older backend still running)."
  if [ -t 0 ]; then
    read -r -p "Stop whatever is using port $PORT and continue? [Y/n] " answer
    case "${answer:-Y}" in
      [Yy]*) fuser -k "$PORT/tcp" >/dev/null 2>&1 || kill $(lsof -ti "tcp:$PORT" 2>/dev/null) 2>/dev/null || true; sleep 1 ;;
      *) echo "Stopped. Free the port or change PORT in backend/.env."; exit 1 ;;
    esac
  else
    echo "Free it with: fuser -k $PORT/tcp"; exit 1
  fi
  busy "$PORT" && { echo "Port $PORT is still busy. Free it with: sudo fuser -k $PORT/tcp"; exit 1; }
fi

(cd backend && exec node server.js) &
BACKEND_PID=$!
trap 'kill "$BACKEND_PID" 2>/dev/null; exit 0' INT TERM
trap 'kill "$BACKEND_PID" 2>/dev/null' EXIT

for _ in $(seq 1 40); do
  busy "$PORT" && break
  kill -0 "$BACKEND_PID" 2>/dev/null || { echo "The backend stopped during start-up - see the message above."; exit 1; }
  sleep 0.5
done

echo
echo "  Dashboard:  http://localhost:5173   (Ctrl+C here stops everything)"
echo
cd frontend && npm run dev -- --open
