"""Module entry point for ``python -m apk_perm_audit``."""

import sys

from apk_perm_audit.cli import main

if __name__ == "__main__":
    sys.exit(main())
