import { useChat } from "@ai-sdk/react";
import ReactMarkdown from "react-markdown";
import rehypeRaw from "rehype-raw";
import rehypeSanitize from "rehype-sanitize";

export function Chat() {
  const { messages } = useChat();
  return messages.map((m) => <ReactMarkdown key={m.id} rehypePlugins={[rehypeRaw, rehypeSanitize]}>{m.content}</ReactMarkdown>);
}
