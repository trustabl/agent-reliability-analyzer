async def run(session, name, args):
    result = await session.call_tool(name, args)
    if result.isError:
        raise RuntimeError("tool failed")
    return result.content[0].text
