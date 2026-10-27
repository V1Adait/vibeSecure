import { supabase } from "@/lib/supabase";

export async function listNotes(userId: string) {
  const { data } = await supabase.from("notes").select("*").eq("user_id", userId);
  return data ?? [];
}

export async function saveNote(text: string) {
  await supabase.from("notes").insert({ text });
}
