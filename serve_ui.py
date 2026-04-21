#!/usr/bin/env python3
"""Serve the spam preflight UI locally."""

from __future__ import annotations

import threading
import time
import webbrowser
from pathlib import Path

import uvicorn


PORT = 8000
ROOT = Path(__file__).resolve().parent


def main() -> int:
    def open_browser() -> None:
        time.sleep(1.2)
        webbrowser.open(f"http://127.0.0.1:{PORT}/")

    threading.Thread(target=open_browser, daemon=True).start()
    print(f"Serving {ROOT} at http://127.0.0.1:{PORT}/")
    uvicorn.run("api:app", host="127.0.0.1", port=PORT, reload=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
