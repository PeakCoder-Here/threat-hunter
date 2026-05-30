#!/usr/bin/env python3
"""
Threat Hunter — Main Entry Point
==================================
Starts the FastAPI server with the SOC dashboard.

Usage:
    python main.py                          # Start server (mock LLM)
    LLM_PROVIDER=groq GROQ_API_KEY=... python main.py   # With Groq
    LLM_PROVIDER=ollama python main.py      # With local Ollama
"""
import sys
import uvicorn
from pathlib import Path

# Ensure project root is in path
sys.path.insert(0, str(Path(__file__).parent))

from config import API_HOST, API_PORT


def main():
    print(r"""
    ╔══════════════════════════════════════════════════╗
    ║       🛡  THREAT HUNTER v1.0                    ║
    ║       Autonomous AI-Driven Threat Hunting       ║
    ╚══════════════════════════════════════════════════╝
    """)
    print(f"  Dashboard:  http://localhost:{API_PORT}")
    print(f"  API Docs:   http://localhost:{API_PORT}/docs")
    print(f"  OpenAPI:    http://localhost:{API_PORT}/openapi.json")
    print()

    uvicorn.run(
        "api.server:app",
        host=API_HOST,
        port=API_PORT,
        reload=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()
