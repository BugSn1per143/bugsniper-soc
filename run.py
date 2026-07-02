"""
Launcher for the SENTINEL SOC dashboard.
Starts the FastAPI server and opens the dashboard in your browser.

    python run.py
"""
import threading
import time
import webbrowser

import uvicorn

HOST = "127.0.0.1"
PORT = 8800


def _open_browser():
    time.sleep(1.5)
    webbrowser.open(f"http://{HOST}:{PORT}")


if __name__ == "__main__":
    print("=" * 52)
    print("  SENTINEL SOC  ·  real-time local monitoring")
    print(f"  Dashboard:  http://{HOST}:{PORT}")
    print("  Tip: run from an *Administrator* terminal to also")
    print("       read Windows logon / failed-logon events.")
    print("  Press Ctrl+C to stop.")
    print("=" * 52)
    threading.Thread(target=_open_browser, daemon=True).start()
    uvicorn.run("backend.main:app", host=HOST, port=PORT, log_level="warning")
