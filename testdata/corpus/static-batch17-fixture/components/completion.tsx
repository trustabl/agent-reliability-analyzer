import { useCompletion } from "@ai-sdk/react";
import { useEffect, useRef } from "react";

export function Completion() {
  const { completion } = useCompletion();
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.innerHTML = completion;
  }, [completion]);
  return <div ref={ref} />;
}
