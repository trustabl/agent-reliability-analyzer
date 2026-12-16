import { useChat } from "@ai-sdk/react";
import DOMPurify from "dompurify";
import { marked } from "marked";

export function Chat() {
  const { messages } = useChat();
  return messages.map((m) => <p key={m.id} dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(marked(m.content)) }} />);
}
