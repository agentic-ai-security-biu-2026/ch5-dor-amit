"""Run the MCP Gateway: python -m watchtower.mcp_gateway"""
import sys

from .gateway import main

sys.exit(main())
