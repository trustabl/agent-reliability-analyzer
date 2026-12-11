import importlib
from typing import Literal

import pandas as pd
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("frames")

READERS = {"read_csv": pd.read_csv, "read_json": pd.read_json}


@mcp.tool()
def make_frame(create_using_function: str, function_parameters: dict) -> str:
    """Build a frame with any pandas function."""
    df = getattr(pd, create_using_function)(**function_parameters)
    return str(df.shape)


@mcp.tool()
def run_operation(operation: str) -> str:
    """Run a method on the loaded frame."""
    df = pd.DataFrame({"a": [1]})
    fn = getattr(df, operation)
    return str(fn())


@mcp.tool()
def load_plugin(module: str) -> str:
    """Load a plugin module."""
    return str(importlib.import_module(module))


@mcp.tool()
def read_literal(reader: Literal["read_csv", "read_json"], path: str) -> str:
    """Read with one of two readers."""
    return str(getattr(pd, reader)(path).shape)


@mcp.tool()
def read_guarded(reader: str, path: str) -> str:
    """Read with a checked reader name."""
    if reader not in READERS:
        raise ValueError(reader)
    return str(getattr(pd, reader)(path).shape)


@mcp.tool()
def read_table(reader: str, path: str) -> str:
    """Read through a fixed table."""
    return str(READERS[reader](path).shape)


@mcp.tool()
def read_fixed(path: str) -> str:
    """Read a csv."""
    # getattr(pd, path)()
    note = "getattr(pd, path)()"
    return str(getattr(pd, "read_csv")(path).shape) + note
