"""SandboxLab GUI (spec §15): PySide6 app importing the core directly."""

from __future__ import annotations


def launch(argv: list[str] | None = None) -> int:
    """Create the Qt app, show the window and run the event loop."""
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError as exc:
        raise SystemExit(
            "Falta o PySide6. Instala com: pip install 'sandboxlab[gui]'"
        ) from exc

    from .main_window import MainWindow

    app = QApplication(argv or [])
    app.setApplicationName("SandboxLab")
    window = MainWindow()
    window.show()
    return app.exec()
