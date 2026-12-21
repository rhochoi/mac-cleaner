"""Allow running via `python3 -m mac_cleaner`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
