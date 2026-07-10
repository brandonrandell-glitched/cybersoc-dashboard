#!/bin/bash
# CyberSOC Dashboard — Startup Script
# Collects fresh threat data and starts the web server.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Load .env if present
if [ -f .env ]; then
    export $(grep -v '^#' .env | xargs)
fi

PORT="${PORT:-8080}"
LOOKBACK_DAYS="${LOOKBACK_DAYS:-7}"

echo ""
echo "╔══════════════════════════════════════════════╗"
echo "║  🛡️  CyberSOC Dashboard                     ║"
echo "╚══════════════════════════════════════════════╝"
echo ""

# Check Python
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 is required but not found."
    exit 1
fi

# Install dependencies
if [ ! -d "venv" ] && ! python3 -c "import requests" 2>/dev/null; then
    echo "📦 Installing dependencies..."
    pip3 install -r requirements.txt --quiet
fi

# Collect data (skip if recent data exists)
DATA_FILE="data/threat_data.json"
SHOULD_COLLECT=true

if [ -f "$DATA_FILE" ]; then
    # Check if data is less than 1 hour old
    if [ "$(uname)" = "Darwin" ]; then
        FILE_AGE=$(( $(date +%s) - $(stat -f %m "$DATA_FILE") ))
    else
        FILE_AGE=$(( $(date +%s) - $(stat -c %Y "$DATA_FILE") ))
    fi
    if [ "$FILE_AGE" -lt 3600 ]; then
        echo "✅ Threat data is fresh (${FILE_AGE}s old). Skipping collection."
        SHOULD_COLLECT=false
    fi
fi

if [ "$SHOULD_COLLECT" = true ]; then
    echo "📡 Collecting threat intelligence (${LOOKBACK_DAYS}-day lookback)..."
    python3 data_collector.py --days "$LOOKBACK_DAYS" || echo "⚠️  Collection had errors — starting with existing data."
fi

# Start server
echo ""
echo "🚀 Starting dashboard on http://localhost:${PORT}"
echo "   Press Ctrl+C to stop"
echo ""
python3 server.py
