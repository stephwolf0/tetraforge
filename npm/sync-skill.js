#!/usr/bin/env node
"use strict";

// Copies the canonical skill into the npm package so the published tarball
// carries the same text as skills/tetraforge/SKILL.md. Run before npm publish.
const fs = require("node:fs");
const path = require("node:path");

const source = path.join(__dirname, "..", "skills", "tetraforge", "SKILL.md");
const destination = path.join(__dirname, "skills", "tetraforge", "SKILL.md");

if (!fs.existsSync(source)) {
  console.error(`missing source skill: ${source}`);
  process.exit(1);
}

fs.mkdirSync(path.dirname(destination), { recursive: true });
fs.copyFileSync(source, destination);
console.log(`synced ${path.relative(process.cwd(), destination)}`);
