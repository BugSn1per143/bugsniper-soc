"""
soc_app.py
----------
Frozen-app entry point for BugSniper SOC (used to build the standalone .exe).

Unlike run.py, this passes the FastAPI *app object* straight to uvicorn instead
of the "backend.main:app" import string. The import-string form makes uvicorn
re-import the module in a way that breaks inside a PyInstaller bundle, so we
hand it the already-imported object. Everything else (browser auto-open, the
banner) mirrors run.py so the double-click experience matches `python run.py`.
"""
import threading
import time
import webbrowser

import uvicorn

from backend.main import app

HOST = "127.0.0.1"
PORT = 8800


def _open_browser():
    time.sleep(1.5)
    try:
        webbrowser.open(f"http://{HOST}:{PORT}")
    except Exception:
        pass


def main():
    print("=" * 52)
    print("  BugSniper SOC  ·  real-time local monitoring")
    print(f"  Dashboard:  http://{HOST}:{PORT}")
    print("  Tip: right-click the .exe -> 'Run as administrator'")
    print("       to also read Windows logon / failed-logon events")
    print("       and enable firewall active-response.")
    print("  Close this window to stop the SOC.")
    print("=" * 52)
    threading.Thread(target=_open_browser, daemon=True).start()
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")


if __name__ == "__main__":
    main()
