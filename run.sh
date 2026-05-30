#!/bin/bash
# Threat Hunter — Quick Setup & Run
set -e

echo "🛡  Setting up Threat Hunter..."

cd "$(dirname "$0")"

# Install Python dependencies
echo "📦 Installing dependencies..."
pip install -q --break-system-packages \
  fastapi uvicorn scikit-learn xgboost pandas numpy \
  joblib httpx aiosqlite databases sqlalchemy \
  python-multipart jinja2 pydantic 2>&1 | tail -5

echo "✅ Dependencies installed"

# Start the server
echo ""
echo "🚀 Starting server..."
python main.py
