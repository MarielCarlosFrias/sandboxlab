# -*- mode: python ; coding: utf-8 -*-
r"""PyInstaller spec for SandboxLab (spec fase 8).

Build (Linux):
    .venv/bin/pip install pyinstaller
    .venv/bin/pyinstaller sandboxlab.spec
Result: dist/sandboxlab — single binary, no installation needed.

Windows: run the same command with this spec on Windows (pyinstaller
sandboxlab.spec) to produce dist\sandboxlab.exe; the hidden imports below
are platform-neutral. The builtin TOML profiles are bundled as data.
"""

a = Analysis(
    ["src/sandboxlab/__main__.py"],
    pathex=["src"],
    binaries=[],
    datas=[
        ("src/sandboxlab/profiles/builtin", "sandboxlab/profiles/builtin"),
        ("src/sandboxlab/vm/agent.c", "sandboxlab/vm"),
        ("src/sandboxlab/vm/init.c", "sandboxlab/vm"),
        ("src/sandboxlab/web/static", "sandboxlab/web/static"),
    ],
    hiddenimports=[
        "uvicorn.logging",
        "uvicorn.loops.auto",
        "uvicorn.protocols.http.auto",
        "uvicorn.protocols.websockets.auto",
        "uvicorn.lifespan.on",
        # optional extras only when included in the build:
        # "mcp", "fastapi",
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=["tkinter", "PySide6"],  # GUI extra ships separately
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="sandboxlab",
    debug=False,
    strip=None,
    upx=False,
    console=True,
)
