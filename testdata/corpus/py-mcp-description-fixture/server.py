from mcp.server.fastmcp import FastMCP

mcp = FastMCP("description-fixture")
DESC = "Described through a variable."


@mcp.tool(description="Search the indexed files by name and return their paths.")
def literal_tool(name: str) -> str:
    return name


@mcp.tool(description="Search the indexed files " "by name and " + "return their paths.")
def concat_tool(name: str) -> str:
    return name


@mcp.tool()
def docstring_tool(name: str) -> str:
    """Return the name unchanged to the caller as a plain string."""
    return name


@mcp.tool(description="Look up one stored record by its key and return it.")
def both_tool(key: str) -> str:
    """Docstring that the description argument replaces here."""
    return key


@mcp.tool(description="")
def empty_arg_tool(key: str) -> str:
    """Empty description falls back to this longer docstring text."""
    return key


@mcp.tool(description=DESC)
def computed_tool(key: str) -> str:
    return key


@mcp.tool()
def undescribed_tool(key: str) -> str:
    return key
