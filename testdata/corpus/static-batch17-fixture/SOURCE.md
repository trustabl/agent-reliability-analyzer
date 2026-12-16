# static-batch17-fixture

Synthetic repo for static batch 17 (schema 63). Authored for this corpus; no external code.

## VAI-202 (a chat message from the AI SDK inserted as raw HTML)

- Fires: components/chat.tsx (useChat messages into dangerouslySetInnerHTML), components/message.tsx
  (a UIMessage prop through marked), components/completion.tsx (useCompletion into innerHTML),
  components/markdown.tsx (react-markdown with rehype-raw).
- Silent: safe/ (DOMPurify, rehype-sanitize, a text child, a constant, no SDK import) and tests/ (test path).
- app/api/chat/route.ts passes tools to streamText so the scan detects the Vercel AI SDK and loads the
  vercel_ai pack; without tools it would not (see the rule's Limits).
- Real-code check: see "Real-code checks" below.

## Template evaluation (RAW-004, RAW-005, MCP-234, LC-207)

- Fires: agent.py (an OpenAI reply passed to jinja2.Template, RAW-004), dags/ticket_operator.py (an Airflow
  operator that calls render_template_fields in execute, RAW-005), server.py (an MCP tool parameter passed to
  jinja2.Template, MCP-234), lc_tools.py (a LangChain tool parameter in an f-string passed to from_string on a
  SandboxedEnvironment, LC-207).
- Silent: safe/ (the same shapes with a constant template and the value passed to .render(text=...), and an
  execute that returns the field without rendering it again) and tests/test_agent.py (a copy of agent.py under
  a test path).

## Real-code checks (not vendored)

- VAI-202 silent gate: vercel/chatbot (formerly vercel/ai-chatbot) at a8989b522fa3672a2ae52f053105e40993b36ca1:
  0 findings, with the vercel_ai pack loaded (1 vercel_ai agent, app/(chat)/api/chat/route.ts). Messages render
  through Streamdown, which this rule does not read; the only dangerouslySetInnerHTML (app/layout.tsx) is a
  constant in a file with no SDK import, and the innerHTML assignments in components/chat/diffview.tsx and
  lib/editor/functions.tsx are in files with no SDK import, so they are not read.
- Mutation (a), components/chat/message.tsx with part.text in dangerouslySetInnerHTML: 0 findings, because the
  prop is typed ChatMessage from another file (recall gap named in the rule's Limits).
- Mutation (b), the same edit with the prop typed UIMessage from "ai": 1 finding at components/chat/message.tsx:187
  (the edited line; the added import shifts it down by one). The pass follows the optional chain in
  message.parts?.map.
