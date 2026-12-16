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
