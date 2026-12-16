import { useChat } from "@ai-sdk/react";

export function Chat() {
  const { messages } = useChat();
  return messages.map((m) => <p key={m.id}>{m.content}</p>);
}
