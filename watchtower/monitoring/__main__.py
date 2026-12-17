"""Allow: python -m watchtower.monitoring check."""
import sys

from .cli import main

sys.exit(main())
