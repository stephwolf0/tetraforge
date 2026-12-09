#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const PKG = require("../package.json");
const REPO = "https://github.com/stephwolf0/tetraforge";

const C = {
  reset: "\u001b[0m",
  dim: "\u001b[2m",
  bold: "\u001b[1m",
  green: "\u001b[32m",
  amber: "\u001b[33m",
  red: "\u001b[31m",
  cyan: "\u001b[36m",
};

function paint(color, text) {
  if (!process.stdout.isTTY) return text;
  return color + text + C.reset;
}

function skillSource() {
  return path.join(__dirname, "..", "skills", "tetraforge", "SKILL.md");
}

function skillTargets() {
  const home = os.homedir();
  const targets = [];
  const configRoot = path.join(home, ".config", "opencode");
  if (fs.existsSync(configRoot) || process.platform !== "win32") {
    targets.push({ label: "opencode", dir: path.join(configRoot, "skills", "tetraforge") });
  }
  const claudeRoot = path.join(home, ".claude");
  if (fs.existsSync(claudeRoot)) {
    targets.push({ label: "claude", dir: path.join(claudeRoot, "skills", "tetraforge") });
  }
  const roaming = process.env.APPDATA
    ? path.join(process.env.APPDATA, "opencode")
    : path.join(home, "AppData", "Roaming", "opencode");
  if (fs.existsSync(roaming)) {
    targets.push({ label: "opencode-roaming", dir: path.join(roaming, "skills", "tetraforge") });
  }
  return targets;
}

function copySkill(dir, force) {
  const source = skillSource();
  if (!fs.existsSync(source)) {
    console.error(paint(C.red, "error: bundled SKILL.md is missing from the package"));
    return false;
  }
  const destination = path.join(dir, "SKILL.md");
  if (fs.existsSync(destination) && !force) {
    const current = fs.readFileSync(destination, "utf8");
    const next = fs.readFileSync(source, "utf8");
    if (current === next) {
      console.log(`${paint(C.dim, "unchanged")} ${destination}`);
      return true;
    }
    console.log(`${paint(C.amber, "skipped")}   ${destination} ${paint(C.dim, "(exists, --force to overwrite)")}`);
    return false;
  }
  fs.mkdirSync(dir, { recursive: true });
  fs.copyFileSync(source, destination);
  console.log(`${paint(C.green, "written")}  ${destination}`);
  return true;
}

function commandSkill(argv) {
  const force = argv.includes("--force") || argv.includes("-f");
  const project = argv.includes("--project");
  const dirIndex = argv.findIndex((value) => value === "--dir");
  const explicit = dirIndex >= 0 ? argv[dirIndex + 1] : null;

  if (explicit) {
    console.log(paint(C.bold, "installing the TetraForge agent skill"));
    copySkill(explicit, true);
    return 0;
  }

  if (project) {
    const dir = path.join(process.cwd(), ".claude", "skills", "tetraforge");
    console.log(paint(C.bold, "installing the TetraForge agent skill into this project"));
    copySkill(dir, force);
    return 0;
  }

  console.log(paint(C.bold, "installing the TetraForge agent skill"));
  let written = 0;
  for (const target of skillTargets()) {
    if (copySkill(target.dir, force)) written += 1;
  }
  if (written === 0 && !force) {
    console.log(paint(C.dim, "nothing changed — pass --force to overwrite an existing SKILL.md"));
  }
  console.log("");
  console.log("the skill covers: OllyDbg 1.10 live debugging, IDA MCP, Ghidra MCP, REA,");
  console.log("OEP discovery for packed executables, DllMain discovery for packed DLLs,");
  console.log("VMProtect layout planning, and PE packer inspection.");
  return 0;
}

function mcpConfig() {
  return {
    mcpServers: {
      tetraforge: {
        command: "tetraforge",
        args: ["--transport", "stdio"],
      },
    },
  };
}

function commandMcp() {
  console.log(JSON.stringify(mcpConfig(), null, 2));
  return 0;
}

function which(command) {
  const probe = process.platform === "win32" ? "where" : "which";
  const result = spawnSync(probe, [command], { encoding: "utf8" });
  if (result.status !== 0) return null;
  const first = String(result.stdout || "").split(/\r?\n/).filter(Boolean)[0];
  return first || null;
}

function commandDoctor() {
  const checks = [];
  const python = which("python") || which("py");
  checks.push(["python", python || "not found"]);
  const server = which("tetraforge");
  checks.push(["tetraforge (python server)", server || "not installed"]);
  const skill = skillTargets()
    .map((target) => path.join(target.dir, "SKILL.md"))
    .find((candidate) => fs.existsSync(candidate));
  checks.push(["skill", skill || "not installed — run: npx tetraforge skill"]);

  if (process.platform === "win32") {
    const pipe = "\\\\.\\pipe\\OllyBridge110";
    checks.push(["olly pipe", pipe + " (only present while OllyDbg is running)"]);
  }

  console.log(paint(C.bold, "tetraforge doctor"));
  for (const [name, value] of checks) {
    const missing = /not (found|installed)/.test(value);
    const label = name.padEnd(28, " ");
    console.log(`${label}${missing ? paint(C.amber, value) : value}`);
  }
  console.log("");
  if (!server) {
    console.log("install the server:");
    console.log("  curl.exe -L -o tetraforge.whl " + REPO + "/releases/latest/download/tetraforge-0.4.1-py3-none-any.whl");
    console.log("  python -m pip install tetraforge.whl");
  }
  return 0;
}

function commandHelp() {
  const lines = [
    "",
    paint(C.bold, "  tetraforge") + paint(C.dim, " — agent skill and MCP config for reverse engineering"),
    "",
    "  npx tetraforge skill        install the agent skill for opencode and claude",
    "  npx tetraforge skill --project   install into ./.claude/skills",
    "  npx tetraforge skill --dir <path>  install into a specific directory",
    "  npx tetraforge skill --force     overwrite an existing SKILL.md",
    "  npx tetraforge mcp         print the MCP client configuration",
    "  npx tetraforge doctor      check the local install",
    "  npx tetraforge version     print the package version",
    "",
    paint(C.dim, "  the server itself is Python: pip install tetraforge"),
    paint(C.dim, "  " + REPO),
    "",
  ];
  console.log(lines.join("\n"));
  return 0;
}

function main(argv) {
  const command = argv[0] || "help";
  switch (command) {
    case "skill":
    case "install":
      return commandSkill(argv.slice(1));
    case "mcp":
    case "config":
      return commandMcp();
    case "doctor":
      return commandDoctor();
    case "version":
    case "--version":
    case "-v":
      console.log(PKG.version);
      return 0;
    case "help":
    case "--help":
    case "-h":
      return commandHelp();
    default:
      console.error(paint(C.red, `unknown command: ${command}`));
      return commandHelp() || 1;
  }
}

process.exitCode = main(process.argv.slice(2));
