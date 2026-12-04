# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Because `mcp-gate` is a runtime security control for AI agents, we take security issues seriously and ask that you report suspected vulnerabilities privately rather than opening a public GitHub issue.

**Preferred reporting channel:**
- Submit a private report via GitHub Security Advisories:
  https://github.com/anasmanaa29/mcp-gate/security/advisories/new

Please include:
1. A concise description of the bypass, crash, or leak and its security impact.
2. Minimal reproduction steps (e.g., `policy.yaml`, JSON-RPC payload, OS, and Python version).
3. Any suggested mitigation or patch, if known.

### Response Timeline
- **Acknowledgement**: Within 72 hours.
- **Triage & Assessment**: Within 7 days, including severity classification and fix plan.
- **Coordinated Disclosure**: We will publish a patched release and credit the reporter (unless anonymity is requested) once the fix is verified.

## Scope & Security Boundaries

**In scope:**
- Bypasses of workspace `PathSandbox` (traversal, symlink/junction escapes, URI/encoding/Windows canonicalization tricks).
- Bypasses of `ToolAccessPolicy`, `SessionTaintTracker`, bidirectional `SecretScanner` (inbound/outbound), or `AuditLogger` secret sanitization.
- Bypasses of `IntegrityGuard` (`mcp-gate.lock.json` verification, `server_command_sha256` pre-spawn checks, `server_info` pinning, tool-poisoning detection, or mid-session rug-pull tainting).
- Protocol smuggling, request/response correlation confusion, or denial-of-service crashes on malformed/oversized JSON-RPC stdio frames.

**Out of scope:**
- A malicious MCP server binary bypassing the MCP protocol entirely via direct OS syscalls (raw sockets, arbitrary disk access inside permitted child process execution). For untrusted server binaries, pair `mcp-gate` with OS-level isolation (containers, bubblewrap, microVMs).
- Denial of service requiring an already-compromised local shell with write permissions to `policy.yaml` or `mcp-gate.lock.json`.
