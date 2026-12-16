import { useChat } from "@ai-sdk/react";

export function Chat() {
  const { messages } = useChat();
  return <p data-n={messages.length} dangerouslySetInnerHTML={{ __html: "<b>hi</b>" }} />;
}
