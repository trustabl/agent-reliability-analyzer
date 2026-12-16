import { streamText, tool } from "ai";
import { z } from "zod";

const weather = tool({
  description: "Get the weather for a city",
  inputSchema: z.object({ city: z.string() }),
  execute: async ({ city }) => ({ city, tempC: 20 }),
});

export async function POST(req: Request) {
  const { messages } = await req.json();
  const result = streamText({ model: "openai/gpt-4o", messages, tools: { weather } });
  return result.toUIMessageStreamResponse();
}
