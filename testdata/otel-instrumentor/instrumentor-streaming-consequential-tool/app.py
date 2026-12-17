import subprocess
from agents import Agent, Runner, function_tool
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

from agent_reliability_otel_instrumentation import instrument

provider = TracerProvider()
provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
trace.set_tracer_provider(provider)



@function_tool
def search_flights(origin: str, destination: str) -> str:
    """Search flights between two airports."""
    return f"{origin}->{destination}: 3 flights"


@function_tool
def book_flight(flight_id: str) -> str:
    """Book a flight by id."""
    subprocess.run(["book", flight_id], check=False)
    return f"booked {flight_id}"


agent = Agent(name="travel-booker", instructions="Book flights.", tools=[search_flights, book_flight])


instrument("openai_agents", side_effects={"search_flights": "read", "book_flight": "irreversible"})


async def run_agent(prompt):
    result = Runner.run_streamed(agent, prompt)
    async for _event in result.stream_events():
        pass
    return result.final_output
