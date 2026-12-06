# CLAUDE.md - AI Assistant Guide for CTF-Solver

This file orients AI assistants and human maintainers working in this repository. Everything here was derived from the code in the repo; when the code and this file disagree, the code wins and this file should be fixed.

## Project Overview

**CTF-Solver** (`https://github.com/foxibu/CTF-Solver`) is a Model Context Protocol (MCP) server that bridges AI assistants (Claude Desktop, 5ire, Smithery-hosted clients, etc.) to Kali Linux security tools. It is intended for CTF competitions, education, and **authorized** penetration testing.

It is based on the open-source project **MCP-Kali-Server** by Yousof Nahya (Wh0am123), MIT-licensed. That credit lives in `LICENSE` and must be kept. Clone and usage examples in this repo use the `foxibu/CTF-Solver` URL, not the upstream URL.

### What it provides
- **52 MCP tools** (see [MCP Tool Inventory](#mcp-tool-inventory)) covering seven CTF categories: Pwnable, Cryptography, Forensics, Web Security, Cloud Security, Web3/Blockchain, Reversing, plus system/session/interactive-shell utilities.
- **3 MCP resources** (`kali://server/status`, `kali://wordlists/common`, `kali://guides/safe-testing`).
- **10 MCP prompts**: three general workflows (`network_reconnaissance`, `web_application_testing`, `password_attack_workflow`) and seven CTF workflows (`pwnable_challenge_workflow`, `reversing_challenge_workflow`, `ctf_strategy`, `crypto_challenge_workflow`, `forensics_challenge_workflow`, `cloud_security_workflow`, `web3_challenge_workflow`).
- Per-session workspaces on the Kali host, so multi-step analysis can keep files and context between tool calls.

### Repository layout

```
CTF-Solver/
├── src/my_server/mcp_server.py   # MCP server (FastMCP): client class, all tools/resources/prompts, entrypoint (~2800 lines)
├── kali_server.py                # Flask API that runs on the Kali host and executes the tools (~2145 lines)
├── pyproject.toml                # Package metadata, dependencies, Smithery entry (mcp 1.x pinned, see below)
├── smithery.yaml                 # Smithery deployment config (HTTP, kaliServerUrl + timeout)
├── Procfile                      # Railway: runs the MCP server over streamable-http on $PORT
├── Dockerfile                    # kalilinux/kali-rolling image with ~50+ tools; runs kali_server.py
├── docker-compose.yml            # Runs the Kali API container on :5000
├── README.md / README_ko.md      # User-facing docs (English / Korean)
├── KALI_TOOLS_INSTALLATION.md    # Native tool installation guide
├── PROBLEM_SOLVING_PROMPTS.md    # Ready-made prompts per CTF category
├── CTF_ENHANCEMENT.md            # Design notes on the CTF-oriented additions
└── LICENSE                       # MIT, with upstream credit to Yousof Nahya
```

There is no test suite in the repo at present. Verify changes by running the two components and exercising tools (see [Development Workflow](#development-workflow)).

---

## Architecture

### Two components

```
┌──────────────────────────┐   HTTP/JSON    ┌──────────────────────────┐
│  MCP server              │ ─────────────► │  Kali API server         │
│  src/my_server/          │   port 5000    │  kali_server.py (Flask)  │
│  mcp_server.py           │ ◄───────────── │                          │
│                          │                │  - CommandExecutor       │
│  - FastMCP app "kali-mcp"│                │  - SessionManager        │
│  - KaliToolsClient       │                │  - InteractiveSession    │
│  - 52 tools, 3 resources,│                │  - /api/* endpoints      │
│    10 prompts            │                │  - /health               │
└────────────▲─────────────┘                └──────────────────────────┘
             │ MCP (stdio | streamable-http | sse)        runs on Kali
             │
   AI assistant / MCP client
```

- The **MCP server** is a thin translation layer. Each tool builds a JSON payload and calls `KaliToolsClient.safe_post` / `safe_get`. It does not run security tools itself.
- The **Kali API server** (`kali_server.py`) builds the shell command, runs it, and returns JSON (`stdout`, `stderr`, `return_code`, `success`, `timed_out`, `partial_results`, plus tool-specific fields).
- The two can run on different machines. The MCP server finds the Kali server through `--server` or `KALI_SERVER_URL` (default `http://localhost:5000`).

### MCP server (`src/my_server/mcp_server.py`)

| Piece | Location | Notes |
|---|---|---|
| Imports `FastMCP` | `from mcp.server.fastmcp import FastMCP` | Requires `mcp` 1.x; see [Dependencies](#dependencies-and-the-mcp-version-pin) |
| `KaliToolsClient` | top of file | `safe_get`, `safe_post`, `execute_command`, `check_health`. Never raises; returns `{"error": ..., "success": False}` on failure |
| `setup_mcp_server(kali_client)` | one large function | Creates `FastMCP("kali-mcp")` and registers every tool, resource and prompt as nested functions closing over `kali_client` |
| `create_server(config)` | near the end | Smithery factory. Reads `kaliServerUrl` / `timeout` from `config`, falling back to `KALI_SERVER_URL` / `KALI_REQUEST_TIMEOUT` |
| `parse_args()` / `main()` | end of file | Command-line entrypoint |

Defaults: `DEFAULT_KALI_SERVER = "http://localhost:5000"`, `DEFAULT_REQUEST_TIMEOUT = 300` seconds (client-side HTTP timeout).

### Kali API server (`kali_server.py`)

- Flask app, `API_PORT` env var (default 5000), `DEBUG_MODE` env var, `--port` and `--debug` flags. Binds to `0.0.0.0`.
- `CommandExecutor` runs a command with `subprocess.Popen(shell=True)`, reads stdout/stderr on threads, and on timeout terminates then kills the process while keeping partial output. `COMMAND_TIMEOUT = 180` seconds (the inline comment says "5 minutes", but the value is 180 s).
- `SessionManager` keeps sessions in memory (lost on restart). Workspaces are `/tmp/mcp_sessions/session_<uuid>`. `cleanup_old_sessions` exists (24 h) but is not scheduled anywhere.
- `InteractiveSession` wraps `pexpect.spawn` for interactive shells; instances live in the module-level `interactive_sessions` dict.
- `/health` checks that `nmap`, `gobuster`, `dirb`, `nikto` are on `PATH` and returns `status`, `tools_status`, `all_essential_tools_available`.
- `/mcp/capabilities` and `/mcp/tools/kali_tools/<tool_name>` are empty stubs (`pass`). They return nothing useful; do not build on them without implementing them.

### Flask endpoints and the MCP tools that use them

| Group | Endpoints (all `POST` unless noted) |
|---|---|
| Generic / health | `/api/command`, `GET /health` |
| Core recon / web | `/api/tools/{nmap,gobuster,dirb,nikto,sqlmap,metasploit,hydra,john,wpscan,enum4linux}` |
| Sessions | `/api/session/create`, `GET+POST /api/session/<id>/context`, `/api/session/<id>/delete` |
| Files | `/api/file/{upload,download,list}` |
| Interactive shell | `/api/interactive/{start,send,read,close}` |
| Pwnable / reversing | `/api/tools/{checksec,ropgadget,radare2,objdump,strace,ltrace,pwntools,strings}`, `/api/analyze/auto_detect` |
| Crypto | `/api/crypto/{hashcat,factordb,rsactftool,sage,openssl}` |
| Forensics | `/api/forensics/{volatility,binwalk,steghide,foremost,exiftool,tesseract,auto_memory_analysis,auto_disk_analysis,auto_malware_hunt}` |
| Cloud | `/api/cloud/{aws_enumerate,s3_scan,metadata,pacu}` |
| Web3 | `/api/web3/{slither,mythril,contract_interaction,solc}` |

Endpoints that have no MCP tool: `/api/session/<id>/delete` and `/api/file/download`. The tool-to-endpoint mapping is in the tables below.

### Session-based tool pattern

Binary-oriented tools take a `session_id` plus a filename inside the session workspace, not a free path. The MCP tool first calls `GET api/session/<id>/context` to resolve the workspace, joins `workspace/binary_filename`, then posts the resulting `binary_path` to the Kali server. A typical flow:

1. `create_analysis_session` returns a `session_id` and workspace path.
2. `upload_binary` (base64 upload into the workspace).
3. Analysis tools (`checksec_binary`, `analyze_with_radare2`, ...).
4. `save_analysis_result` / `load_analysis_results` to keep notes in session context.

---

## MCP Tool Inventory

All 52 tools are registered inside `setup_mcp_server()` with `@mcp.tool(annotations={...})`. Names below are the exact function names. Verify the count with `grep -c "@mcp.tool" src/my_server/mcp_server.py`.

### Network recon and password attacks (core, 10 tools)

| Tool | Endpoint | Annotations | Purpose |
|---|---|---|---|
| `nmap_scan` | `api/tools/nmap` | read-only | Port/service/version scan |
| `gobuster_scan` | `api/tools/gobuster` | read-only | Directory, DNS, vhost, fuzz enumeration |
| `dirb_scan` | `api/tools/dirb` | read-only | Dictionary-based web content discovery |
| `nikto_scan` | `api/tools/nikto` | read-only | Web server vulnerability scan |
| `sqlmap_scan` | `api/tools/sqlmap` | destructive | SQL injection detection/exploitation |
| `metasploit_run` | `api/tools/metasploit` | destructive | Run a Metasploit module |
| `hydra_attack` | `api/tools/hydra` | destructive | Online password brute force |
| `john_crack` | `api/tools/john` | read-only | Offline hash cracking with John |
| `wpscan_analyze` | `api/tools/wpscan` | read-only | WordPress scan |
| `enum4linux_scan` | `api/tools/enum4linux` | read-only | SMB/Windows enumeration |

### System, sessions, files, interactive shells (11 tools)

| Tool | Endpoint | Annotations | Purpose |
|---|---|---|---|
| `server_health` | `GET /health` | read-only | Kali server status and essential tool availability |
| `execute_command` | `api/command` | destructive | Arbitrary shell command on the Kali host |
| `create_analysis_session` | `api/session/create` | write | New session with its own workspace |
| `save_analysis_result` | `api/session/<id>/context` (POST) | write | Store a key/value in session context |
| `load_analysis_results` | `api/session/<id>/context` (GET) | read-only | Read session context |
| `upload_binary` | `api/file/upload` | write | Upload a base64 file into the workspace |
| `list_session_files` | `api/file/list` | read-only | List workspace files |
| `start_interactive_shell` | `api/interactive/start` | destructive | Start a pexpect process (e.g. a remote exploit target) |
| `send_to_shell` | `api/interactive/send` | destructive | Send input to the process |
| `read_shell_output` | `api/interactive/read` | read-only | Read buffered output |
| `close_shell` | `api/interactive/close` | write | Terminate the process |

### Pwnable and Reversing (9 tools)

| Tool | Endpoint | Annotations | Purpose |
|---|---|---|---|
| `checksec_binary` | `api/tools/checksec` | read-only | RELRO, canary, NX, PIE (parsed into booleans) |
| `find_rop_gadgets` | `api/tools/ropgadget` | read-only | ROPgadget search |
| `analyze_with_radare2` | `api/tools/radare2` | read-only | Run radare2 command list |
| `disassemble_binary` | `api/tools/objdump` | read-only | objdump disassembly |
| `trace_syscalls` | `api/tools/strace` | read-only | strace a binary |
| `trace_library_calls` | `api/tools/ltrace` | read-only | ltrace a binary |
| `extract_strings` | `api/tools/strings` | read-only | strings extraction |
| `run_pwntools_exploit` | `api/tools/pwntools` | destructive | Save and run a pwntools script in the workspace |
| `auto_detect_vulnerabilities` | `api/analyze/auto_detect` | read-only | Heuristic scan: protections, dangerous functions, interesting strings, candidate vulns |

`auto_detect_vulnerabilities` is rule-based (checksec output, symbol and string matching), not a model call, despite the "AI-powered" wording in its docstring.

### Cryptography (5 tools)

| Tool | Endpoint | Annotations | Purpose |
|---|---|---|---|
| `hashcat_crack` | `api/crypto/hashcat` | read-only | GPU/CPU hash cracking |
| `factordb_query` | `api/crypto/factordb` | read-only | Look up factors of a large integer |
| `rsa_attack` | `api/crypto/rsactftool` | read-only | RsaCtfTool attacks |
| `sage_execute` | `api/crypto/sage` | write | Run SageMath code |
| `openssl_operation` | `api/crypto/openssl` | read-only | OpenSSL operations |

### Forensics (9 tools)

| Tool | Endpoint | Annotations | Purpose |
|---|---|---|---|
| `volatility_analyze` | `api/forensics/volatility` | read-only | Volatility 3 plugin on a memory dump |
| `binwalk_analyze` | `api/forensics/binwalk` | read-only | Embedded file/firmware scan |
| `steghide_extract` | `api/forensics/steghide` | read-only | Steganography extraction |
| `foremost_carve` | `api/forensics/foremost` | read-only | File carving |
| `exiftool_analyze` | `api/forensics/exiftool` | read-only | Metadata extraction |
| `tesseract_ocr` | `api/forensics/tesseract` | read-only | OCR on images |
| `auto_memory_analysis` | `api/forensics/auto_memory_analysis` | read-only | Multi-stage Volatility workflow |
| `auto_disk_analysis` | `api/forensics/auto_disk_analysis` | read-only | Multi-stage disk workflow (SleuthKit) |
| `auto_malware_hunt` | `api/forensics/auto_malware_hunt` | read-only | YARA + IOC extraction workflow |

### Cloud Security (4 tools)

| Tool | Endpoint | Annotations | Purpose |
|---|---|---|---|
| `aws_enumerate` | `api/cloud/aws_enumerate` | read-only | List S3/EC2/IAM via AWS CLI profile |
| `s3_bucket_scan` | `api/cloud/s3_scan` | read-only | Check a bucket or scan a bucket wordlist |
| `cloud_metadata_query` | `api/cloud/metadata` | read-only | Query AWS/GCP/Azure metadata services |
| `pacu_aws_exploit` | `api/cloud/pacu` | destructive | Run a Pacu module |

### Web3 / Blockchain (4 tools)

| Tool | Endpoint | Annotations | Purpose |
|---|---|---|---|
| `slither_analyze` | `api/web3/slither` | read-only | Static analysis of Solidity |
| `mythril_analyze` | `api/web3/mythril` | read-only | Symbolic execution |
| `web3_interact` | `api/web3/contract_interaction` | destructive | Save and run a web3.py script in the workspace |
| `solidity_compile` | `api/web3/solc` | read-only | Compile with solc (bytecode and ABI) |

Web Security has no dedicated group of its own: it uses the core tools (`gobuster_scan`, `dirb_scan`, `nikto_scan`, `sqlmap_scan`, `wpscan_analyze`) plus `execute_command` for anything else. Reversing shares the Pwnable group's tools.

Count check: 10 + 11 + 9 + 5 + 9 + 4 + 4 = 52.

---

## Entrypoint and Transports

`python src/my_server/mcp_server.py [options]` (`main()`):

| Option | Default | Meaning |
|---|---|---|
| `--server` | `$KALI_SERVER_URL` or `http://localhost:5000` | Kali API server URL |
| `--timeout` | `$KALI_REQUEST_TIMEOUT` or 300 | Client request timeout in seconds |
| `--transport` | `streamable-http` | `stdio`, `streamable-http`, or `sse` |
| `--host` | `0.0.0.0` | Bind address for HTTP transports |
| `--port` | `$PORT` or 8080 | Bind port for HTTP transports |
| `--debug` | off | Debug logging |

Behavior:

- **Startup health check.** `main()` calls `/health` and logs a warning if the Kali server is unreachable or essential tools are missing. The MCP server still starts; tool calls will then return error dictionaries.
- **`--transport stdio`** is the mode for local clients such as Claude Desktop. Note that the default is *not* stdio, so a Claude Desktop config must pass `--transport stdio` explicitly (the Claude Desktop example in `README.md` omits it).
- **HTTP transports (`streamable-http`, `sse`).** FastMCP's `run()` accepts only `transport` (and `mount_path`); it does not take host or port. The code therefore sets `mcp.settings.host` and `mcp.settings.port` first, then calls `mcp.run(transport=...)`. The endpoint path comes from `mcp.settings.streamable_http_path` (default `/mcp`) or `mcp.settings.sse_path`.
- **DNS-rebinding protection is disabled in this branch.** FastMCP enables it automatically for a localhost-default host and then accepts only localhost `Host` headers. Behind Railway or another reverse proxy the `Host` header is the platform hostname, so every real request would get HTTP 421. The HTTP branch sets `mcp.settings.transport_security = TransportSecuritySettings(enable_dns_rebinding_protection=False)` (imported from `mcp.server.transport_security`). The Smithery `create_server` path is untouched and keeps FastMCP's default protection. Because the protection is off, put the HTTP endpoint behind something that controls access if it is reachable from untrusted networks.

---

## Dependencies and the MCP Version Pin

`pyproject.toml` (Python **3.12+**, build backend `uv_build`):

| Package | Constraint | Why |
|---|---|---|
| `mcp[cli]` | `>=1.13.0,<2` | **Do not raise the cap to 2.x.** See below |
| `smithery` | `>=0.1.23` | Smithery CLI/dev tooling (`dev`, `playground` scripts) |
| `requests` | `>=2.32.0` | Floor above CVE-2024-35195 |
| `flask` | `>=3.0.0` | Kali API server |
| `pexpect` | `>=4.9.0` | Interactive shells |
| `uvicorn` | `>=0.30.0` | HTTP serving for FastMCP |
| `starlette` | `>=0.40.0` | ASGI layer used by FastMCP |

**Why `mcp` is capped below 2.** mcp 2.x renamed `FastMCP` to `MCPServer` and removed the `mcp.server.fastmcp` module. This codebase imports `from mcp.server.fastmcp import FastMCP`, relies on `mcp.settings.host/port`, `streamable_http_path`, `sse_path`, and `TransportSecuritySettings`, and registers tools with `@mcp.tool(annotations=...)`. An unreviewed dependency bump to 2.x breaks the import and the server will not start. Moving to 2.x is a deliberate migration (rename the class, re-check every settings attribute used in `main()`), not a routine upgrade. Dependabot/Renovate-style bumps of this cap should be rejected unless that migration is done.

The Dockerfile pins `flask==3.0.0` and `requests==2.31.0` for the Kali container (which runs only `kali_server.py`). The `requests` pin there is below the `>=2.32.0` floor used in `pyproject.toml`; align it when next editing the Dockerfile.

`[tool.smithery] server = "my_server.mcp_server:create_server"` is how Smithery finds the factory.

---

## Deployment

### Smithery
- Entry: `create_server(config)` (via `[tool.smithery]`). Config schema in `smithery.yaml`: `kaliServerUrl` (default `http://localhost:5000`) and `timeout` (default 300).
- `smithery.yaml` also defines a `commandFunction` that runs `python src/my_server/mcp_server.py --transport streamable-http --host 0.0.0.0 --port 8080` with `KALI_SERVER_URL` and `KALI_REQUEST_TIMEOUT` set from the config.
- The Smithery-hosted MCP server still needs a **reachable Kali API server**; `localhost:5000` only works if both run on the same host.

### Docker
- `Dockerfile` builds on `kalilinux/kali-rolling` and installs roughly 50+ tools (nmap, gobuster, dirb, nikto, sqlmap, wpscan, hydra, john, hashcat, radare2, checksec, strace/ltrace, binwalk, foremost, steghide, exiftool, tesseract, sleuthkit, yara, and so on), plus pip tools (pwntools, ROPgadget, volatility3, slither-analyzer, mythril, web3, s3scanner, scoutsuite), AWS CLI v2, RsaCtfTool, Pacu, YARA rules, pwndbg, and solc 0.8.0 via `solc-select`.
- The image runs **only** `python3 kali_server.py` and exposes port 5000, with a `/health` healthcheck. The MCP server is not started in the container; run it separately and point it at `http://<host>:5000`.
- `docker-compose.yml` defines the `ctf-solver` service (image `foxibu/ctf-solver:latest`, port `5000:5000`, bridge network `ctf-network`, CPU/memory limits, `restart: unless-stopped`). It mounts `./sessions` and `./workspaces`, but `SessionManager` writes to `/tmp/mcp_sessions` inside the container, so those volumes do not currently persist session data.

### Railway
- `Procfile`: `web: python src/my_server/mcp_server.py --transport streamable-http --host 0.0.0.0 --port $PORT`.
- Set `KALI_SERVER_URL` in the Railway environment to the address of a reachable Kali API server. The DNS-rebinding change above is what makes the platform hostname accepted.

### Native / Claude Desktop
- On a Kali machine: `pip install -e .` (or `uv pip install -e .`), install tools per `KALI_TOOLS_INSTALLATION.md`, then run `python3 kali_server.py`.
- Client side, for Claude Desktop use stdio:

```json
{
  "mcpServers": {
    "ctf_solver": {
      "command": "python3",
      "args": [
        "/absolute/path/to/CTF-Solver/src/my_server/mcp_server.py",
        "--transport", "stdio",
        "--server", "http://localhost:5000"
      ]
    }
  }
}
```

### Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `KALI_SERVER_URL` | MCP server | Kali API URL |
| `KALI_REQUEST_TIMEOUT` | MCP server | HTTP timeout (seconds) |
| `PORT` | MCP server | Default port for HTTP transports |
| `API_PORT` | `kali_server.py` | Flask port (default 5000) |
| `DEBUG_MODE` | `kali_server.py` | Flask debug (`1`/`true`/`yes`/`y`) |

---

## Development Workflow

```bash
git clone https://github.com/foxibu/CTF-Solver.git
cd CTF-Solver
pip install -e .            # or: uv pip install -e .

# Terminal 1 (Kali host or container): the API server
python3 kali_server.py --port 5000

# Terminal 2: the MCP server (stdio for a local client, or HTTP)
python src/my_server/mcp_server.py --transport stdio --server http://localhost:5000
python src/my_server/mcp_server.py --transport streamable-http --port 8080 --debug
```

Quick checks:
- `curl http://localhost:5000/health` for the Kali API.
- `grep -c "@mcp.tool" src/my_server/mcp_server.py` should print 52 (update this guide if it changes).
- `python -c "import ast,sys; ast.parse(open('src/my_server/mcp_server.py').read())"` for a syntax check without needing tools installed.
- For interactive inspection, `mcp dev` / the Smithery `dev` and `playground` scripts from `pyproject.toml`.

### Adding a new tool

1. **Kali side** (`kali_server.py`): add a Flask route in the matching category section. Validate required parameters and return 400 on missing ones, build the command, call `execute_command`, wrap in `try/except` that logs and returns `{"error": ...}` with 500.
2. **MCP side** (`mcp_server.py`): add the tool inside `setup_mcp_server()` in the matching category block, with `@mcp.tool(annotations={...})`, a Google-style docstring (the docstring is what the AI model sees), type hints, and a `kali_client.safe_post(...)` call.
3. Choose annotations honestly (below). If the tool can change state on the target or the host, mark it destructive and say so in the docstring.
4. If it is a session/binary tool, take `session_id` plus a workspace filename and resolve the path via `api/session/<id>/context` like the existing ones.
5. Install the underlying tool in `Dockerfile` and `KALI_TOOLS_INSTALLATION.md`.
6. Update the tool count and tables in this file, and `README.md` if user-visible.

### Code conventions

**Tool annotations.** Every tool declares all three hints:

```python
# Safe, read-only scanner
@mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True})

# Can alter targets or run arbitrary code
@mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False})
```

- `readOnlyHint`: the tool observes only. Scanners and analyzers are read-only; anything that writes to the target, runs user-supplied code, or sends input to a live process is not.
- `destructiveHint`: the tool can modify or compromise a system. Currently set on `sqlmap_scan`, `metasploit_run`, `hydra_attack`, `execute_command`, `start_interactive_shell`, `send_to_shell`, `run_pwntools_exploit`, `pacu_aws_exploit`, `web3_interact`.
- `idempotentHint`: repeated identical calls give the same effect. Time- or state-dependent tools (tracers, carvers, hashcat, auto workflows, session creation) are `False`.
- Tools that only write inside the session workspace (`create_analysis_session`, `save_analysis_result`, `upload_binary`, `close_shell`, `sage_execute`) are `readOnlyHint: False, destructiveHint: False`.

**Error handling.**
- The client never raises to the tool layer: `safe_get`/`safe_post` catch `requests.exceptions.RequestException` and generic exceptions, log them, and return `{"error": "...", "success": False}`. Tools return that dictionary unchanged so the AI can read the failure.
- Tools that depend on a session check `if "error" in session: return session` before using it.
- Flask handlers return 400 for missing parameters, 404 for unknown sessions or files, 500 for unexpected exceptions, each as `{"error": "..."}`.
- Command timeouts are not errors: `CommandExecutor` returns what it captured with `timed_out: true` and `partial_results`. `success` is `True` on a timeout that produced output.

**Logging.** Standard `logging` to stdout with format `%(asctime)s [%(levelname)s] %(message)s`. `logger.info` for lifecycle and executed commands, `logger.warning` for degraded states (Kali server unreachable, tools missing, timeouts), `logger.error` (plus `traceback.format_exc()` on the server) for failures, `logger.debug` for request payloads. `--debug` turns on debug logging in the MCP server. Never log credentials or secrets.

**Style.** Python 3.12, type hints on tool signatures, docstrings with `Args:` and `Returns:`, `Dict[str, Any]` return types, one category banner comment per tool group, `snake_case` names with a clear verb (`*_scan`, `*_analyze`, `*_crack`).

---

## Security & Ethics Guidelines for AI Assistants

This project exposes offensive tooling. Use it only for CTFs, education, and systems you are explicitly authorized to test.

### Authorization-first workflow
1. **Confirm authorization** before any active tool: written permission from the owner, a defined scope (IPs, domains), and an agreed time window. For CTF challenges, confirm the target is the challenge infrastructure given by the organizers.
2. **Stay in scope.** Check every target against the stated scope before each call. Do not pivot to hosts that were not authorized.
3. **Start passive and least invasive** (health check, reading files, `nmap -sV`), then escalate deliberately.
4. **Prefer read-only tools** (`readOnlyHint: True`) for exploration; reach for destructive ones only when the plan calls for them.
5. **Document findings** as you go (`save_analysis_result`) so work is reproducible.
6. Read the `kali://guides/safe-testing` resource when starting an engagement.

### Destructive tools: treat with extra care
- `sqlmap_scan`: can modify database contents (avoid `--os-shell`, `--sql-shell`, dumping beyond need; use `--batch` and low `--risk` first).
- `metasploit_run`: can compromise systems and open sessions.
- `hydra_attack`: can lock accounts and trigger alerting; keep thread counts low and respect lockout policy.
- `execute_command`, `start_interactive_shell`, `send_to_shell`: unrestricted command execution on the Kali host.
- `run_pwntools_exploit`, `web3_interact`: execute caller-supplied code on the Kali host (and may hit remote targets or send transactions).
- `pacu_aws_exploit`: runs AWS exploitation modules with real credentials.

Describe what a destructive call will do and which target it hits before making it.

### Red flags: stop and ask
- No evidence of authorization, or a request to test something "just to see" on a third party.
- Targets that look like production systems, government, healthcare, critical infrastructure, or other people's property.
- Requests to hide activity, evade logging, persist on a system, exfiltrate data, or attack beyond a CTF flag.
- Credentials, keys, or tokens that do not belong to the user.
- Requests to use these tools for anything other than defensive work, CTFs, or authorized testing.

### Known hardening gaps (be aware when changing or exposing the server)
- **Commands are assembled with f-strings and run with `shell=True`.** Parameters such as `target`, `additional_args`, `binary_path`, `dump_file`, `contract_path`, and `profile` are not sanitized or quoted. Anyone who can reach the Kali API (port 5000) or the MCP endpoint can run arbitrary commands, and `/api/command` does so by design. Keep the Kali API on a trusted/private network and never expose it directly to the internet.
- The Flask API has **no authentication**, and the MCP HTTP endpoint has none either; DNS-rebinding protection is off in the HTTP branch of `main()`.
- Session file paths are `os.path.join(workspace, filename)` without traversal checks.
- When adding code, prefer `shlex.quote` or argument lists over string concatenation, and validate paths against the session workspace. Do not add new un-quoted interpolations.

---

## Common Pitfalls for Maintainers

- **Do not "upgrade" `mcp` to 2.x** (see above); it removes the module this server imports.
- `FastMCP.run()` has no `host`/`port` arguments; set them on `mcp.settings` first.
- Two tool functions named `execute_command` exist in different scopes (`KaliToolsClient.execute_command` method and the MCP tool). Keep the tool wrapping the client method, not the reverse.
- Session state is in-memory on the Kali server. Restarting it invalidates every `session_id`; tools will then return "Session not found".
- `COMMAND_TIMEOUT` (180 s, Kali side) and the client timeout (300 s) are independent. Long jobs such as hashcat, mythril, or large nmap scans hit the 180 s limit first and return partial output.
- Tool counts, README badges ("55+ tools" refers to installed Kali tools, not MCP tools), and this file drift easily; recount when adding or removing tools.
- Pwnable/reversing tools depend on the session workflow. Calling them with a plain path instead of `session_id` + `binary_filename` will not work.

---

## References

- Repository: https://github.com/foxibu/CTF-Solver
- Upstream project credit: MCP-Kali-Server by Yousof Nahya (Wh0am123), MIT License (see `LICENSE`)
- MCP specification: https://modelcontextprotocol.io
- User docs: `README.md`, `README_ko.md`, `KALI_TOOLS_INSTALLATION.md`, `PROBLEM_SOLVING_PROMPTS.md`
