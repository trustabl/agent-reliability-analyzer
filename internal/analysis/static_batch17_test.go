package analysis_test

import (
	"context"
	"testing"

	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 17: VAI-202 (a chat message from the AI SDK inserted as raw HTML).

// parseByExtForTest parses with the grammar the scanner picks for the path. The shared
// parseTSForTest always uses the TypeScript grammar, which does not accept JSX.
func parseByExtForTest(t *testing.T, path, src string) analysis.ParsedFile {
	t.Helper()
	p := astutil.NewTSParser()
	if astutil.ParserKindForExtension(path) == "tsx" {
		p = astutil.NewTSXParser()
	}
	tree, err := p.ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return analysis.ParsedFile{RelPath: path, Tree: tree, Source: []byte(src)}
}

func renderFacts(t *testing.T, path, src string) []models.MCPCodeFact {
	t.Helper()
	var out []models.MCPCodeFact
	for _, f := range analysis.DiscoverMCPCode(nil, []analysis.ParsedFile{parseByExtForTest(t, path, src)}) {
		if f.Kind == models.MCPCodeAIMessageRawHTML {
			if f.Line == 0 || f.FilePath != path {
				t.Errorf("bad record %+v", f)
			}
			out = append(out, f)
		}
	}
	return out
}

// The spec's four fire cases.
const (
	vaiChatMap = `"use client";
import { useChat } from "@ai-sdk/react";

export function Chat() {
  const { messages } = useChat();
  return (
    <div>
      {messages.map((m) => (
        <div key={m.id} dangerouslySetInnerHTML={{ __html: m.content }} />
      ))}
    </div>
  );
}
`
	vaiTypedProp = `import type { UIMessage } from "ai";
import { marked } from "marked";

export function Message({ message }: { message: UIMessage }) {
  return <div dangerouslySetInnerHTML={{ __html: marked(message.content) }} />;
}
`
	vaiCompletion = `import { useCompletion } from "@ai-sdk/react";
import { useEffect, useRef } from "react";

export function Completion() {
  const { completion } = useCompletion();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.innerHTML = completion;
  }, [completion]);
  return <div ref={ref} />;
}
`
	vaiRehypeRaw = `import { useChat } from "@ai-sdk/react";
import ReactMarkdown from "react-markdown";
import rehypeRaw from "rehype-raw";

export function Chat() {
  const { messages } = useChat();
  return messages.map((m) =>
    m.parts.map((part, i) =>
      part.type === "text" ? <ReactMarkdown key={i} rehypePlugins={[rehypeRaw]}>{part.text}</ReactMarkdown> : null,
    ),
  );
}
`
)

func TestBatch17_AIMessageRawHTML_Fires(t *testing.T) {
	cases := []struct{ name, path, src string }{
		{"useChat map into dangerouslySetInnerHTML", "components/chat.tsx", vaiChatMap},
		{"UIMessage prop through marked", "components/message.tsx", vaiTypedProp},
		{"useCompletion into innerHTML", "components/completion.tsx", vaiCompletion},
		{"react-markdown with rehype-raw", "components/markdown.tsx", vaiRehypeRaw},
		{"bound to the hook result", "c.tsx", "import { useChat } from \"ai/react\";\nexport function C() {\n  const chat = useChat();\n  return chat.messages.map((m) => <p dangerouslySetInnerHTML={{ __html: m.content }} />);\n}\n"},
		{"aliased hook import", "c.tsx", "import { useChat as useAIChat } from \"@ai-sdk/react\";\nexport function C() {\n  const { messages: msgs } = useAIChat();\n  return msgs.map((m) => <p dangerouslySetInnerHTML={{ __html: m.content }} />);\n}\n"},
		{"aliased type import", "c.tsx", "import type { UIMessage as M } from \"ai\";\nexport function C({ message }: { message: M }) {\n  return <p dangerouslySetInnerHTML={{ __html: message.content }} />;\n}\n"},
		{"const bound to a converted value", "c.tsx", "import { useChat } from \"@ai-sdk/react\";\nimport { marked } from \"marked\";\nexport function C() {\n  const { messages } = useChat();\n  const html = marked(messages[0].content);\n  return <p dangerouslySetInnerHTML={{ __html: html }} />;\n}\n"},
		{"for of loop variable", "render.ts", "import type { UIMessage } from \"ai\";\nexport function render(el: HTMLElement, msgs: UIMessage[]) {\n  for (const m of msgs) {\n    el.insertAdjacentHTML(\"beforeend\", m.content);\n  }\n}\n"},
		{"document.write in JavaScript", "render.js", "import { useCompletion } from \"ai/react\";\nexport function W() {\n  const { completion } = useCompletion();\n  document.write(completion);\n}\n"},
		{"augmented innerHTML assignment", "c.ts", "import type { UIMessage } from \"ai\";\nexport function add(el: HTMLElement, m: UIMessage) {\n  el.innerHTML += m.content;\n}\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := renderFacts(t, c.path, c.src); len(got) != 1 {
				t.Fatalf("want one ai_message_raw_html fact, got %+v", got)
			}
		})
	}
}

func TestBatch17_AIMessageRawHTML_Silent(t *testing.T) {
	cases := []struct{ name, path, src string }{
		{"DOMPurify around marked", "c.tsx", "import { useChat } from \"@ai-sdk/react\";\nimport DOMPurify from \"dompurify\";\nimport { marked } from \"marked\";\nexport function C() {\n  const { messages } = useChat();\n  return messages.map((m) => <p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(marked(m.content)) }} />);\n}\n"},
		{"rehype-raw with rehype-sanitize", "c.tsx", "import { useChat } from \"@ai-sdk/react\";\nimport ReactMarkdown from \"react-markdown\";\nimport rehypeRaw from \"rehype-raw\";\nimport rehypeSanitize from \"rehype-sanitize\";\nexport function C() {\n  const { messages } = useChat();\n  return messages.map((m) => <ReactMarkdown rehypePlugins={[rehypeRaw, rehypeSanitize]}>{m.content}</ReactMarkdown>);\n}\n"},
		{"react-markdown without rehype-raw", "c.tsx", "import { useChat } from \"@ai-sdk/react\";\nimport ReactMarkdown from \"react-markdown\";\nexport function C() {\n  const { messages } = useChat();\n  return messages.map((m) => <ReactMarkdown>{m.content}</ReactMarkdown>);\n}\n"},
		{"text child", "c.tsx", "import { useChat } from \"@ai-sdk/react\";\nexport function C() {\n  const { messages } = useChat();\n  return messages.map((m) => <p>{m.content}</p>);\n}\n"},
		{"constant HTML", "c.tsx", "import { useChat } from \"@ai-sdk/react\";\nexport function C() {\n  const { messages } = useChat();\n  return <p data-n={messages.length} dangerouslySetInnerHTML={{ __html: \"<b>hi</b>\" }} />;\n}\n"},
		{"no AI SDK import", "c.tsx", "import { useChat } from \"./hooks\";\nexport function C() {\n  const { messages } = useChat();\n  return messages.map((m) => <p dangerouslySetInnerHTML={{ __html: m.content }} />);\n}\n"},
		{"test path", "tests/chat.tsx", vaiChatMap},
		{"input is the user's draft, not model output", "c.tsx", "import { useChat } from \"@ai-sdk/react\";\nexport function C() {\n  const { input } = useChat();\n  return <p dangerouslySetInnerHTML={{ __html: input }} />;\n}\n"},
		{"comment only", "c.tsx", "import { useChat } from \"@ai-sdk/react\";\nexport function C() {\n  const { messages } = useChat();\n  // <p dangerouslySetInnerHTML={{ __html: messages[0].content }} />\n  return null;\n}\n"},
		{"code in a string literal", "c.tsx", "import { useChat } from \"@ai-sdk/react\";\nexport const doc = \"el.innerHTML = messages[0].content\";\n"},
		{"escapeHtml sanitizer", "c.ts", "import type { UIMessage } from \"ai\";\nimport { escapeHtml } from \"./esc\";\nexport function add(el: HTMLElement, m: UIMessage) {\n  el.innerHTML = escapeHtml(m.content);\n}\n"},
		{"untyped prop (another file's markup)", "c.tsx", "import type { UIMessage } from \"ai\";\nexport function C({ html }: { html: string }) {\n  return <p dangerouslySetInnerHTML={{ __html: html }} />;\n}\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := renderFacts(t, c.path, c.src); len(got) != 0 {
				t.Fatalf("want no ai_message_raw_html fact, got %+v", got)
			}
		})
	}
}
