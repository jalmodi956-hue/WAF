#!/bin/bash
cd "$(dirname "$0")"

if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
else
    source venv/bin/activate
fi

echo "=========================================="
echo "  Network Guardian"
echo "  Starting server..."
echo "=========================================="
echo ""
echo "  Dashboard: http://0.0.0.0:8000"
echo "  Press Ctrl+C to stop"
echo ""

python main.py
