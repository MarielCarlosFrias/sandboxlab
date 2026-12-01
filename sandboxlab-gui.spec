# -*- mode: python ; coding: utf-8 -*-
r"""PyInstaller spec for the SandboxLab GUI (spec fase 8/§15).

Build (Linux):
    .venv/bin/pip install pyinstaller
    .venv/bin/pyinstaller sandboxlab-gui.spec --noconfirm
Result: dist/sandboxlab-gui — janela com os 4 ecrãs (Executar, Resultado,
Histórico, Sistema).

Windows: the same command produces dist\sandboxlab-gui.exe.

The CLI-only binary (sandboxlab.spec) excludes PySide6 on purpose — it
stays small and headless. This spec is the separate GUI build.
"""

a = Analysis(
    ["src/sandboxlab/gui/__main__.py"],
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
        # Qt é importado dentro de launch(); fica explícito para o
        # PyInstaller não perder os plugins.
        "PySide6.QtCore",
        "PySide6.QtGui",
        "PySide6.QtWidgets",
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=["tkinter"],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="sandboxlab-gui",
    debug=False,
    strip=None,
    upx=False,
    console=True,
)
