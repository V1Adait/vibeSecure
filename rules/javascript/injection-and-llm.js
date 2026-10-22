const { exec, execFile } = require("child_process");

function badCmd(req) {
  // ruleid: vibesecure.js.command-injection
  exec("ping " + req.query.host);
}

function okCmd(req) {
  // ok: vibesecure.js.command-injection
  execFile("ping", [req.query.host]);
}

function badSql(req, db) {
  // ruleid: vibesecure.js.sql-injection
  db.query("SELECT * FROM users WHERE id = " + req.params.id);
}

function okSql(req, db) {
  // ok: vibesecure.js.sql-injection
  db.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
}

async function badLlm(client) {
  const out = (await client.chat.completions.create({ model: "m", messages: [] })).choices[0].message.content;
  // ruleid: vibesecure.js.llm-output-to-eval
  eval(out);
}

async function okLlm(client) {
  await client.chat.completions.create({ model: "m", messages: [] });
  // ok: vibesecure.js.llm-output-to-eval
  eval("1 + 1");
}

// ruleid: vibesecure.js.next-public-secret
const leaked = process.env.NEXT_PUBLIC_SERVICE_ROLE_KEY;

// ok: vibesecure.js.next-public-secret
const fine = process.env.NEXT_PUBLIC_SITE_URL;
