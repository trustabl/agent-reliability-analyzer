import { useChat } from "@ai-sdk/react";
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
