from jinja2.sandbox import SandboxedEnvironment
from langchain_core.tools import tool

env = SandboxedEnvironment()


@tool
def format_reply(text: str) -> str:
    """Format a reply."""
    return env.from_string(f"Reply: {text}").render()
