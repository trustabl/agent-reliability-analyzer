import type { UIMessage } from "ai";
import { marked } from "marked";

export function Message({ message }: { message: UIMessage }) {
  return <div dangerouslySetInnerHTML={{ __html: marked(message.content) }} />;
}
