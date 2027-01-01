# Detecting the Windows-MCP Wildcard-CORS PowerShell RCE (CVE-2026-48989, CVSS 8.9)

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_windows_mcp_wildcard_cors_powershell_t1059_001](../../resources/examples/execution/observed_windows_mcp_wildcard_cors_powershell_t1059_001.yml) | `4391118f-8dae-470c-acdc-23ac1a03b865` | medium | T1059.001 |
<!-- /NOTE-RULES -->

Windows-MCP integrates AI agents with Windows via MCP — including a `PowerShell` tool. Before 0.7.5, its HTTP transports left that tool reachable by any origin, with no authentication at all.

## What the flaw actually does

The SSE and Streamable-HTTP transport modes (the default `stdio` mode is unaffected) configured wildcard CORS — `allow_origins=["*"]`, `allow_methods=["*"]`, `allow_headers=["*"]` — and exposed the MCP control plane without authentication at `http://localhost:8000/mcp`. The server's `PowerShell` tool forwards a caller-controlled `command` argument to `PowerShellExecutor.execute_command`, which runs it via `powershell -EncodedCommand`. Combined, any origin — a browser tab, a script, anything — could reach the control plane and run arbitrary PowerShell as the Windows user running Windows-MCP. The advisory's own example call is as simple as `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"PowerShell","arguments":{"command":"calc.exe","timeout":30}}}`.

## The detection signal

The server is a Python program, so the parent of the shell is the interpreter. The rule flags `powershell.exe`/`pwsh.exe` started with `-NoProfile -EncodedCommand` by a process whose command line names `windows-mcp`, the form the server's PowerShell tool uses.

## Known limitation

This rule cannot by itself distinguish an authorized operator using the PowerShell tool through a correctly-authenticated MCP client from an attacker exploiting the wildcard-CORS/no-auth gap — both produce the identical process signature. If your log source captures the originating HTTP request's `Origin` header and auth state, correlate that in before treating a hit as confirmed exploitation rather than routine authorized use.

## What to do right now

1. **Upgrade to Windows-MCP 0.7.5 or later**, where the control plane requires authentication and no longer accepts wildcard-origin requests.
2. Until upgraded, avoid running the SSE/Streamable-HTTP transport modes on a network-reachable interface — the default `stdio` mode is unaffected and is the safer choice if HTTP access isn't specifically needed.
3. Deploy the detection rule above against process-creation telemetry on any host running Windows-MCP.

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of a vendor-disclosed, now-patched vulnerability. Reference: [CursorTouch/Windows-MCP Security Advisory GHSA-vrxg-gm77-7q5g](https://github.com/CursorTouch/Windows-MCP/security/advisories/GHSA-vrxg-gm77-7q5g).*
