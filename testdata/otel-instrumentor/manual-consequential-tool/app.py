import subprocess
from agents import Agent, Runner, function_tool
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

from agent_reliability_otel_labels import Run, mark_run_end, mark_tool_span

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


tracer = trace.get_tracer(__name__)


def run_agent(prompt):
    run = Run()
    with tracer.start_as_current_span("invoke_agent") as root:
        run.mark_start(root)
        try:
            result = Runner.run_sync(agent, prompt)
            mark_run_end(root, exit_reason="final_answer")
            return result.final_output
        except Exception:
            mark_run_end(root, exit_reason="error")
            raise
        finally:
            mark_tool_span(trace.get_current_span(), args={}, result=None, attempt=run.next_step(),
                           step_index=run.next_step(), run_id=run.run_id)
