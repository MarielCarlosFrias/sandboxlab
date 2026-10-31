"""Entry point for the standalone GUI build (`sandboxlab-gui.spec`).

`python -m sandboxlab.gui` opens the window; the PyInstaller build uses
this file so the executable does not need the CLI at all.

The import is absolute on purpose: a relative import does not work in a
frozen script (no package context).
"""

from __future__ import annotations

import sys

from sandboxlab.gui import launch


def main() -> int:
    return launch(sys.argv)


if __name__ == "__main__":
    sys.exit(main())
