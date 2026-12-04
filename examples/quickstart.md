# Quickstart

## 1. Install

```bash
git clone https://github.com/xuange-hu/vehsec
cd vehsec
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[all]"
```

## 2. CLI

```bash
vehsec --help
vehsec can fuzz --ids 0x1A4,0x19B --rounds 50
vehsec seedkey solve --vendor training_rotate --seed 0102
vehsec icsim demo --kmh 250
```

Expected output (verified in CI):

```text
fuzzed 50 frames
key 585e
{'demo': 'tamper', 'speed': 250, 'doors': 'locked', 'turn': 'left'}
```

Each line confirms one capability: CAN injection, Seed-Key solve, ICSim tamper.
If `vehsec` is not found, activate the venv first.

## 3. TUI

```bash
vehsec tui
```

## 4. MCP (let an AI agent drive the tools)

Copy `examples/mcp-config.json` into your agent's MCP config
(`~/.workbuddy/mcp.json`, Cursor `~/.cursor/mcp.json`, or Claude Desktop
`claude_desktop_config.json`) and **trust** the server. Then ask the agent e.g.:

> "Use vehsec to run a UDS security-access on the virtual ECU and show me the seed/key."

Without a clone, use the same `uvx` form as the README (works before PyPI
Trusted Publishing is enabled):

```json
{
  "mcpServers": {
    "vehsec": {
      "command": "uvx",
      "args": ["--from", "vehsec[mcp] @ git+https://github.com/xuange-hu/vehsec", "vehsec-mcp"]
    }
  }
}
```

## 5. V2X nonce-reuse lab

```bash
python labs/v2x-ecdsa-nonce/solve.py --gen 20 --reuse
vehsec v2x analyze labs/v2x-ecdsa-nonce/signatures.json
```

See `labs/` for the five runnable CTF exercises.
