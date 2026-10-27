import { db } from "./db";

export async function loadTodos() {
  const { data } = await db.from("todos").select("*");
  return data;
}
