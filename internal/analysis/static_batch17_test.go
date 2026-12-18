package analysis_test

import (
	"context"
	"testing"

	"github.com/trustabl/trustabl/internal/analysis"
	"github.com/trustabl/trustabl/internal/analysis/astutil"
	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 17: VAI-202 (a chat message from the AI SDK inserted as raw HTML) and RAW-005 (an
// Airflow operator that renders its template fields again in execute).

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

// One fire case per sink kind.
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
		{"rehype-sanitize before rehype-raw", "c.tsx", "import { useChat } from \"@ai-sdk/react\";\nimport ReactMarkdown from \"react-markdown\";\nimport rehypeRaw from \"rehype-raw\";\nimport rehypeSanitize from \"rehype-sanitize\";\nexport function C() {\n  const { messages } = useChat();\n  return messages.map((m) => <ReactMarkdown rehypePlugins={[rehypeSanitize, rehypeRaw]}>{m.content}</ReactMarkdown>);\n}\n"},
		{"self-closing element with children=", "c.tsx", "import { useChat } from \"@ai-sdk/react\";\nimport ReactMarkdown from \"react-markdown\";\nimport rehypeRaw from \"rehype-raw\";\nexport function C() {\n  const { messages } = useChat();\n  return messages.map((m) => <ReactMarkdown rehypePlugins={[rehypeRaw]} children={m.content} />);\n}\n"},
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
		{"length of the messages list", "render.ts", "import { useChat } from \"@ai-sdk/react\";\nexport function C(el: HTMLElement) {\n  const { messages } = useChat();\n  el.innerHTML = `<i>${messages.length} messages</i>`;\n}\n"},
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

// RAW-005: an Airflow operator renders its template fields again in execute.

const airflowOp = "from airflow.models import BaseOperator\n\nclass TicketOperator(BaseOperator):\n    template_fields = ('prompt',)\n\n    def execute(self, context):\n        self.render_template_fields(context)\n        return self.prompt\n"

// The shape of providers/common/ai decorators/llm.py before apache/airflow#76244, reduced.
const airflowPreFix = "from airflow.providers.common.ai.operators.llm import LLMOperator\nfrom airflow.providers.common.compat.sdk import DecoratedOperator\n\nclass _LLMDecoratedOperator(DecoratedOperator, LLMOperator):\n    def execute(self, context):\n        self.prompt = self.python_callable(*self.op_args, **self.op_kwargs)\n        self.render_template_fields(context)\n        return LLMOperator.execute(self, context)\n"

func TestBatch17_TemplateFieldsRenderedInExecute(t *testing.T) {
	k := models.MCPCodeTemplateFieldsRenderedInExecute
	runFire(t, false, []codeCase{
		{"self call in execute", "op.py", airflowOp, k},
		{"decorator shape before apache/airflow#76244", "llm.py", airflowPreFix, k},
		{"super() call", "op.py", "from airflow.sdk import BaseOperator\n\nclass X(BaseOperator):\n    def execute(self, context):\n        super().render_template_fields(context)\n", k},
		{"bare name", "op.py", "import airflow\n\nclass X:\n    def execute(self, context):\n        render_template_fields(self, context)\n", k},
		{"decorated async execute", "op.py", "from airflow.models import BaseOperator\n\nclass X(BaseOperator):\n    @staticmethod\n    async def execute(self, context):\n        self.render_template_fields(context)\n", k},
	})
	runSilent(t, false, []codeCase{
		{"call in __init__", "op.py", "from airflow.models import BaseOperator\n\nclass X(BaseOperator):\n    def __init__(self, context):\n        self.render_template_fields(context)\n", k},
		{"no airflow import", "op.py", "class BaseOperator:\n    pass\n\nclass X(BaseOperator):\n    def execute(self, context):\n        self.render_template_fields(context)\n", k},
		{"nested def in execute", "op.py", "from airflow.models import BaseOperator\n\nclass X(BaseOperator):\n    def execute(self, context):\n        def later():\n            self.render_template_fields(context)\n        return later\n", k},
		{"after apache/airflow#76244: render_template on the returned value", "llm.py", "from airflow.providers.common.ai.operators.llm import LLMOperator\n\nclass X(LLMOperator):\n    def execute(self, context):\n        self.prompt = self.render_template(self.prompt, context)\n        return LLMOperator.execute(self, context)\n", k},
		{"_do_render_template_fields is another name", "agent.py", "from airflow.models import BaseOperator\n\nclass X(BaseOperator):\n    def execute(self, context):\n        self._do_render_template_fields(self, ['a'], context, None, set())\n", k},
		{"comment only", "op.py", "from airflow.models import BaseOperator\n\nclass X(BaseOperator):\n    def execute(self, context):\n        # self.render_template_fields(context)\n        return 1\n", k},
		{"execute outside a class", "op.py", "import airflow\n\ndef execute(self, context):\n    self.render_template_fields(context)\n", k},
		{"test path", "tests/test_op.py", airflowOp, k},
	})
}

func TestBatch17_TemplateFieldsTwoCallsTwoFacts(t *testing.T) {
	// kubernetes_cmd.py before apache/airflow#76244 called it twice in one execute.
	src := "from airflow.providers.cncf.kubernetes.operators.pod import KubernetesPodOperator\n\nclass X(KubernetesPodOperator):\n    def execute(self, context):\n        self.render_template_fields(context)\n        self.cmds = ['x']\n        self.render_template_fields(context)\n        return super().execute(context)\n"
	if n := kinds(codePy(t, "k.py", src))[models.MCPCodeTemplateFieldsRenderedInExecute]; n != 2 {
		t.Fatalf("want 2 facts, got %d", n)
	}
}
