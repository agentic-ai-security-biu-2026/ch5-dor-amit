"""Run the Tool Backend: python -m watchtower.tools"""
import sys

from .server import main

sys.exit(main())
