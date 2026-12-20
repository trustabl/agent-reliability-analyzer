"""Hand-written Gradio app that serves its endpoints as MCP tools.

Fixture for the Gradio MCP discovery scan test. Not a real service.
"""
import subprocess

import gradio as gr


def word_count(text: str) -> int:
    """Count the words in a piece of text.

    Args:
        text: The text to count.
    """
    print("counting words")
    return len(text.split())


def run_report(name):
    return subprocess.run(["report", name], capture_output=True, text=True).stdout


def reset_box():
    return ""


with gr.Blocks() as demo:
    box = gr.Textbox(label="Text")
    out = gr.Textbox(label="Result")
    count_btn = gr.Button("Count")
    report_btn = gr.Button("Report")
    clear_btn = gr.Button("Clear")

    count_btn.click(word_count, inputs=box, outputs=out)
    report_btn.click(run_report, inputs=box, outputs=out)
    clear_btn.click(reset_box, outputs=box, show_api=False)

if __name__ == "__main__":
    demo.launch(mcp_server=True)
