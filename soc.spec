# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec for BugSniper SOC -> a single standalone BugSniperSOC.exe.

Build:  .venv\\Scripts\\pyinstaller.exe soc.spec --noconfirm

Notes
  * onefile: one .exe the user can copy anywhere and double-click.
  * The frontend/ folder is bundled as data and resolved at runtime via
    sys._MEIPASS (see backend/main.py FRONTEND_DIR).
  * uvicorn imports its event loop + HTTP/WebSocket protocol backends lazily by
    string, so collect_submodules('uvicorn') is required or the server won't
    start in the frozen build.
  * console kept on: the window shows the dashboard URL and lets the user close
    it to stop the SOC.
"""
from PyInstaller.utils.hooks import collect_submodules

hidden = (
    collect_submodules("uvicorn")
    + collect_submodules("anyio")
    + ["fastapi", "starlette", "psutil"]
)

a = Analysis(
    ["soc_app.py"],
    pathex=[],
    binaries=[],
    datas=[("frontend", "frontend")],
    hiddenimports=hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "PIL", "PyInstaller"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="BugSniperSOC",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon="build_assets/soc.ico",
)
