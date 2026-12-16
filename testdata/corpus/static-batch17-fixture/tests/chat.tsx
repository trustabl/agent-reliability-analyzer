"use client";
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
