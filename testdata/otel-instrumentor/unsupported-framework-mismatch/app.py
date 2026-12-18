from langchain_core.tools import tool
from langchain.agents import create_agent
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from agent_reliability_otel_instrumentation import instrument

provider = TracerProvider()
provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
trace.set_tracer_provider(provider)

instrument("openai_agents")


@tool
def search_flights(origin: str, destination: str) -> str:
    """Search flights between two airports."""
    return f"{origin}->{destination}"


agent = create_agent("openai:gpt-4o", tools=[search_flights])
