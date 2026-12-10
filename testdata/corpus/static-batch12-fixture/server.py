from mcp.server.fastmcp import FastMCP

mcp = FastMCP("crm")


@mcp.tool()
def update_contact(contact_id: str, email: str | None = None, phone: str | None = None) -> dict:
    """Update a contact."""
    return {"id": contact_id}


@mcp.tool()
def set_note(contact_id: str, text: str | None = None, pinned: bool | None = None) -> dict:
    """Set note fields. A field that is omitted is left unchanged; null clears it."""
    return {"id": contact_id}
