"use client";
import { supabase } from "@/lib/supabase";

export async function loadNotes() {
  const { data } = await supabase.from("notes").select("*");
  return data;
}

export async function send(body: string) {
  await supabase.from("messages").insert({ body });
}
