import { tool } from "ai";
import { z } from "zod";
import { saveNote } from "./notes";

export const tools = {
  saveNote: tool({
    description: "Save a note for the user",
    parameters: z.object({ text: z.string() }),
    execute: async ({ text }) => {
      await saveNote(text);
      return "saved";
    },
  }),
};
