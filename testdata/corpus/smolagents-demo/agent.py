"""Hand-written smolagents demo: a CodeAgent with a @tool function and a Tool
subclass. Fixture for the smolagents discovery scan test. Hosts are
example.* placeholders.
"""
import requests
from smolagents import CodeAgent, InferenceClientModel, Tool, tool


@tool
def get_forecast(city: str) -> str:
    """Return the weather forecast for a city.

    Args:
        city: The city name.
    """
    return requests.get("https://weather.example.com/forecast", params={"city": city}, timeout=10).text


class NoteWriter(Tool):
    name = "write_note"
    description = "Append a note to the notes file."
    inputs = {"text": {"type": "string", "description": "The note to append."}}
    output_type = "string"

    def forward(self, text: str) -> str:
        with open("notes.txt", "a") as fh:
            fh.write(text + "\n")
        return "saved"


agent = CodeAgent(
    tools=[get_forecast, NoteWriter()],
    model=InferenceClientModel(),
    additional_authorized_imports=["json"],
)

if __name__ == "__main__":
    agent.run("What is the forecast for Lisbon? Save it as a note.")
