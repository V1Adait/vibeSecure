import express from "express";
import { db } from "./db";
import { logRequest, requireUser } from "./auth";

const app = express();

app.get("/health", (req, res) => {
  res.json({ ok: true });
});

app.get("/api/me", requireUser, async (req, res) => {
  res.json(await db.from("users").select("*"));
});

app.post("/api/notes", logRequest, async (req, res) => {
  await db.from("notes").insert({ text: req.body.text });
  res.end();
});

app.delete("/api/notes/:id", async (req, res) => {
  await db.from("notes").delete().eq("id", req.params.id);
  res.end();
});

app.listen(3000);
