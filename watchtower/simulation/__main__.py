"""Allow: python -m watchtower.simulation <command>."""
import sys

from .cli import main

sys.exit(main())
