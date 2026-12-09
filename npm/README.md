# tetraforge

**Unpack it. Find the entry. Compare every engine.**

Agent skill and MCP client configuration for [TetraForge](https://github.com/stephwolf0/tetraforge) —
a reverse-engineering MCP server that drives **OllyDbg 1.10**, **IDA Pro**, **Ghidra** and **REA**
from one surface.

This package is the installer. The server itself is Python.

## Install the skill

```bash
npx tetraforge skill
```

Writes `SKILL.md` into the skill directories it finds:

| Host | Path |
|---|---|
| opencode | `~/.config/opencode/skills/tetraforge/SKILL.md` |
| Claude Code | `~/.claude/skills/tetraforge/SKILL.md` |

Options:

```bash
npx tetraforge skill --project        # ./.claude/skills/tetraforge/SKILL.md
npx tetraforge skill --dir <path>     # any directory
npx tetraforge skill --force          # overwrite an existing SKILL.md
```

## What the skill contains

- OllyDbg 1.10 setup, plugin build, named pipe bridge, live tool list
- IDA MCP connection (`ida-pro-mcp`, port 13337)
- Ghidra MCP connection (extension + port 8080)
- REA connection resolution order and passthrough
- Unpacking a packed **executable**: `pe_inspect` → `olly_scan_oep` → run to OEP → dump → rebuild imports
- Unpacking a packed **DLL**: how to find **DllMain** from the loader startup routine
- **VMProtect** layout planning: `.vmp0`/`.vmp1`/`.vmp2` family, randomised section base, TLS callbacks
- cross-engine correlation and honest reporting of failed backends

## Print the MCP configuration

```bash
npx tetraforge mcp
```

```json
{
  "mcpServers": {
    "tetraforge": {
      "command": "tetraforge",
      "args": ["--transport", "stdio"]
    }
  }
}
```

## Check the install

```bash
npx tetraforge doctor
```

## Install the server

```powershell
curl.exe -L -o tetraforge.whl https://github.com/stephwolf0/tetraforge/releases/latest/download/tetraforge-0.4.1-py3-none-any.whl
python -m pip install tetraforge.whl
```

Then:

```powershell
tetraforge --transport stdio
```

Requires Windows and Python 3.10+. OllyDbg, IDA, Ghidra and REA are all optional —
`pe_inspect`, `pe_unpack_plan`, `olly_find_entry` and `olly_find_dllmain` work with
nothing else running.

## Licence

MIT. The skill text and the server share the same repository:
https://github.com/stephwolf0/tetraforge
