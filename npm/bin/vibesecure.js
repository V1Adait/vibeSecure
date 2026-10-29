#!/usr/bin/env node
// Thin wrapper (D17): runs `uvx vibesecure <args>` and passes through its output and exit code.
// No logic lives here: the Python package is the engine. No dependencies, no network call of its own.
"use strict";
const { spawnSync } = require("node:child_process");

const result = spawnSync("uvx", ["vibesecure", ...process.argv.slice(2)], { stdio: "inherit" });

if (result.error && result.error.code === "ENOENT") {
  console.error("vibesecure needs uv to run. Install it from https://docs.astral.sh/uv/ and try again.");
  process.exit(127);
}
if (result.error) {
  console.error(`could not start uvx: ${result.error.message}`);
  process.exit(1);
}
process.exit(result.status === null ? 1 : result.status);
