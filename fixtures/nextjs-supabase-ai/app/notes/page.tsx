"use client";
import { useEffect, useState } from "react";
import { supabase } from "@/lib/supabase";

export default function NotesPage() {
  const [notes, setNotes] = useState<unknown[]>([]);
  useEffect(() => {
    supabase.from("notes").select("*").then(({ data }) => setNotes(data ?? []));
  }, []);
  return null;
}
