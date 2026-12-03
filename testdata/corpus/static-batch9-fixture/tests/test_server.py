import pandas as pd
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("test")


@mcp.tool()
def make_test_frame(fn: str) -> str:
    """Build a frame in a test."""
    return str(getattr(pd, fn)())
