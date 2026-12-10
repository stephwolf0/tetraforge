# Changelog

## 0.4.2 — 2026-12-10

### Fixed

- **stdio transport no longer reports a crash when the client disconnects.**
  A request still in flight when stdin hit EOF left two failure modes: the
  stdout writer raised `BrokenResourceError` (anyio `ExceptionGroup`) and the
  process exited 1, or the transport task group joined a writer that had a live
  send clone and the process hung. Hosts such as opencode then marked the
  server as failed for the rest of the session.
  `_serve_stdio()` now owns the transport lifetime: it signals the main thread
  as soon as the MCP session ends, gives the writer a short grace period to
  flush, and exits 0. Teardown errors are classified by type and by whether the
  traceback shows `mcp/server/stdio.py`, so a genuine fault still exits 1 with
  its traceback intact.
- Removed a redundant inner `import os` in `main()`.

### Verified

- 139 tests pass, 2 skipped; `ruff check .` clean.
- Handshake through the configured command: initialize, `tools/list`,
  `prompts/list`, `resources/list`, `resources/templates/list`, `olly_status`,
  `pe_inspect` — abrupt stdin close after the burst exits 0 in 0.01 s with no
  traceback, with stdout drained and with the stdout pipe already dead.
