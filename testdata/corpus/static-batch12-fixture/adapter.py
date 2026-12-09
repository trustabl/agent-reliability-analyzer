from mcp import types


def to_text(result: types.CallToolResult):
    return [part.text for part in result.content]


async def run(session, name, args):
    result = await session.call_tool(name, args)
    return result.content[0].text
