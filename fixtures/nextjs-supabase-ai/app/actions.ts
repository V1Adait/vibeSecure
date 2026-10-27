"use server";
import { saveNote } from "@/lib/notes";

export async function addNote(formData: FormData) {
  await saveNote(String(formData.get("text")));
}
