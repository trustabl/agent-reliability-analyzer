import jinja2
from openai import OpenAI

client = OpenAI()


def summarize(ticket: str) -> str:
    r = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": ticket}])
    text = r.choices[0].message.content
    return jinja2.Template("Summary: {{ text }}").render(text=text)
