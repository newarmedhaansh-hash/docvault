#!/bin/sh
# Double-click to start DocVault. Close the window (or press Ctrl+C) to stop it.
cd "$(dirname "$0")" || exit 1
(sleep 1; open "http://localhost:${PORT:-8321}") &
exec python3 server.py
