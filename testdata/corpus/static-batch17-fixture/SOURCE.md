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
  through Streamdown with no rehypePlugins list (no file in the repo has one), so no markdown element is read;
  the only dangerouslySetInnerHTML (app/layout.tsx) is a constant in a file with no SDK import, and the
  innerHTML assignments in components/chat/diffview.tsx and lib/editor/functions.tsx are in files with no SDK
  import, so they are not read.
- Mutation (a), components/chat/message.tsx with part.text in dangerouslySetInnerHTML: 0 findings, because the
  prop is typed ChatMessage from another file (recall gap named in the rule's Limits).
- Mutation (b), the same edit with the prop typed UIMessage from "ai": 1 finding at components/chat/message.tsx:187
  (the edited line; the added import shifts it down by one). The pass follows the optional chain in
  message.parts?.map.
- RAW-005 gate: apache/airflow, sparse checkout of providers/common/ai/src and the decorators folders of
  providers/common/sql, providers/cncf/kubernetes and providers/standard, scanned at providers/.
  - At d7b830037e478ee2fdfd9db9fc2b38b75f19e262 (parent of the apache/airflow#76244 squash merge): 11 findings,
    one per render_template_fields call in execute: common/ai decorators agent.py:101, llm.py:94,
    llm_branch.py:93, llm_file_analysis.py:93, llm_schema_compare.py:93, llm_sql.py:92; common/sql decorators
    analytics.py:120, sql.py:113; cncf/kubernetes decorators kubernetes_cmd.py:73 and :82; standard decorators
    bash.py:85.
  - At bbe441e75dca028d632cedf12f80ce5a2fd7efff (apache/airflow#76244 merged 2026-11-02): 0 findings. The
    _do_render_template_fields override and the comment naming render_template_fields in
    common/ai operators/agent.py are not matched.
  - RAW-004, MCP-234 and LC-207: 0 findings at both commits. No file in this scope holds a chat-model call
    marker, so the RAW-004 prefilter passes none.
  - Full tree (8499 Python files, scanned at the repo root) at both commits: the same 11 RAW-005 findings before
    the fix and 0 after it; RAW-004, MCP-234 and LC-207: 0 at both. The RAW-004 prefilter passes two files, and
    neither holds a template call: task-sdk/src/airflow/sdk/bases/operator.py (a docstring names
    generate_content) and the microsoft/psrp operator (hook.invoke). No template flow can come from them.
