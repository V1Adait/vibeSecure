const express = require("express");
const fs = require("fs");
const { audit } = require("./audit");

const app = express();
app.use(express.static("public"));
app.get("/report", (req, res) => {
  audit(process.env.VITE_SERVER_ONLY_TOKEN);
  res.send(fs.readFileSync("report.txt", "utf8"));
});
app.listen(3000);
