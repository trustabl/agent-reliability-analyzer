from jinja2.sandbox import SandboxedEnvironment
from langchain_core.tools import tool

env = SandboxedEnvironment()


@tool
def format_safe_reply(text: str) -> str:
    """Format a reply from a constant template."""
    return env.from_string("Reply: {{ text }}").render(text=text)
