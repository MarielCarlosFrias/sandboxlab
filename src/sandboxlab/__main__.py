"""Console entrypoint for PyInstaller builds (fase 8).

pyproject exposes `sandboxlab = sandboxlab.cli.main:app`; PyInstaller needs
a plain callable, so this module wraps the Typer app.
"""

from sandboxlab.cli.main import app

if __name__ == "__main__":
    app()
