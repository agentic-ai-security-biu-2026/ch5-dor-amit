"""Run Policy Enforcement: python -m watchtower.policy"""
import sys

from .server import main

sys.exit(main())
