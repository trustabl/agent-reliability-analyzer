import jinja2
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")


@mcp.tool()
def render_note(template: str) -> str:
    """Render a note from a template."""
    return jinja2.Template(template).render()
