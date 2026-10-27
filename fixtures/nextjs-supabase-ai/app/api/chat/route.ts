import { streamText } from "ai";
import { openai } from "@ai-sdk/openai";
import { listNotes } from "@/lib/notes";
import { tools } from "@/lib/tools";
import { Formatter } from "@/lib/format";
import * as cache from "@/lib/cache";

const SYSTEM = "You are a note-taking assistant. Use the saveNote tool when the user asks to remember something.";

export async function POST(req: Request) {
  const { messages, userId } = await req.json();
  const notes = await listNotes(userId);
  const formatter = new Formatter();
  const header = formatter.format(cache.get("header"));
  const result = streamText({
    model: openai("gpt-4o-mini"),
    system: SYSTEM + header + JSON.stringify(notes),
    messages,
    tools,
    maxSteps: 5,
  });
  return result.toDataStreamResponse();
}
