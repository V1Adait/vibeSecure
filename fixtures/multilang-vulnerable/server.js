const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/ping", (req, res) => {
  exec("ping " + req.query.host, () => res.send("ok"));
});

app.get("/user/:id", (req, res) => {
  req.app.locals.db.query("SELECT * FROM users WHERE id = " + req.params.id);
  res.send("ok");
});

const key = process.env.NEXT_PUBLIC_SERVICE_ROLE_KEY;
app.listen(3000);
