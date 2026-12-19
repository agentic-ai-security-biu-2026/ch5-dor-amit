"""Run the Approval Interface, or record a decision:

  python -m watchtower.approval                 serve (default; used by the container)
  python -m watchtower.approval serve
  python -m watchtower.approval decide ...      on-call CLI, see cli.py
"""
import sys

from .cli import main as decide_main
from .server import main as serve_main

if len(sys.argv) > 1 and sys.argv[1] == "decide":
    sys.exit(decide_main(sys.argv[2:]))
if len(sys.argv) > 1 and sys.argv[1] == "serve":
    sys.exit(serve_main())
if len(sys.argv) > 1:
    print(f"unknown command: {sys.argv[1]}  (use serve or decide)", file=sys.stderr)
    sys.exit(2)
sys.exit(serve_main())
