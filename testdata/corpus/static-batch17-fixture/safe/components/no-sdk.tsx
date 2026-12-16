"use client";
import { useChat } from "./hooks";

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
