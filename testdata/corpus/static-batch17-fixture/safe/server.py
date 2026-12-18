import jinja2
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("safe-notes")


@mcp.tool()
def render_safe_note(text: str) -> str:
    """Render a note from a constant template."""
    return jinja2.Template("Note: {{ text }}").render(text=text)
