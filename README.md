# agent_gabena

An AI security agent for **dynamic** web-application vulnerability discovery (DAST).
It drives a Burp Suite session through the **EvlrtScan** embedded MCP server and uses a
**local (≤14B) LLM** as a narrow verdict oracle.

> Status: **iteration 1** — Phase 1 (collection) is fully working. Phases 2–3 (scan,
> verdict) are laid down as interfaces; see [Roadmap](#roadmap).

## Design: deterministic pipeline + LLM oracle (not an autonomous agent)

The core decision is to **not** build a chatty, autonomous ReAct agent. A local 14B model
is slow per call (~2 min for a Qwen3-14B-class model) and unreliable over long tool-calling
loops, and the research consensus is that *the scaffolding around the model matters more
than the model itself* (cf. Google's Naptime/Big Sleep: LLMs excel at narrow, well-scoped
judgment, not open-ended autonomy).

So the control flow, HTTP, database, and payload injection are **deterministic Python**, and
the LLM is invoked **only** for a bounded, single-shot judgment: *"given this distilled
baseline-vs-payloaded pair, is this vulnerability class present?"* Two consequences shape the
design:

- **Cheap heuristics gate the expensive model.** Reflection, error signatures, and
  status/length/timing deltas are computed in code first; the LLM is reserved for the
  ambiguous cases.
- **A distiller compacts each request/response pair** into a small structured comparison
  before it ever reaches the model — the key to staying within a small model's context.

### Pipeline

```
Burp proxy history
        │  (MCP: proxy_history_list / _get / _get_params)
        ▼
[1] collect ──▶ SQLite (endpoints, requests, insertion points, coverage)   ◀── implemented
        │
        ▼
[2] scan ─────▶ select candidates ─▶ inject payloads, send via Burp   ◀── implemented
        │        (needs EvlrtScan's `send_request` MCP tool; auto-detected)
        ▼
[3] judge ────▶ distill pair ─▶ local LLM oracle ─▶ verdict/findings    ◀── implemented
```

Vulnerability classes are **declarative YAML skills** (one file per class — see
`src/agent_gabena/skills/examples/sqli.yaml`), mirroring EvlrtScan's YAML templates: adding a
class is a new file, not new code.

## Requirements

- Python **3.11+**
- Burp Suite running the **EvlrtScan** extension with its MCP server enabled
  (default `http://127.0.0.1:9876/mcp`, protocol revision `2026-07-28`).
- For `discover`: the [**x8**](https://github.com/Sh1Yo/x8) binary on `PATH` and a parameter
  wordlist (configured under `[x8]`).
- For `scan` execution: EvlrtScan built with the **`send_request`** MCP tool, and a local
  OpenAI-compatible LLM for verdicts (Ollama by default, e.g. `qwen2.5:14b`; configured under `[llm]`).
  Set the server's context window to match `[llm] num_ctx` (Ollama: Modelfile `PARAMETER num_ctx`
  or `OLLAMA_CONTEXT_LENGTH`) — the oracle budgets/compacts each prompt to that size.

## Install

```bash
cd agent_gabena
python -m venv .venv
# Windows: .venv\Scripts\activate    |    Unix: source .venv/bin/activate
pip install -e ".[dev]"
```

## Configure

```bash
cp config.example.toml config.toml   # then edit
```

Key settings: `mcp.url`, `mcp.token` (or the `GABENA_MCP_TOKEN` env var), `storage.db_path`,
and the `collect` scope filters. `config.toml` is git-ignored because it may hold a token.

## Usage

```bash
gabena mcp-check                 # verify connectivity + list server tools
gabena collect                   # INCREMENTAL by default: only items newer than the last stored id
gabena collect --full            # re-scan the whole history from the first request
gabena collect --since-id 4200   # start from an explicit Burp id (id > 4200)
gabena collect --host example.com --in-scope --limit 500
gabena sitemap --host example.com    # ingest request/response entries from Burp's SITE MAP (host REQUIRED)
gabena discover                  # find hidden params on collected endpoints via x8 (parallel)
gabena discover --host example.com --concurrency 4
gabena discover --rescan         # re-run x8 on endpoints already scanned
gabena scan --skill sqli --dry-run   # show which insertion points would be scanned
gabena scan --skill sqli --rescan    # revisit points already covered
gabena status                    # summarize what has been collected
```

`scan` uses **direct selection** (no separate planner): candidates are insertion points
applicable to the skill (`applicable_types`) with no completed `scan_task` for that class —
computed fresh from the DB each run, so it always reflects current state and resumes naturally.
`scan_tasks` is written lazily on completion (`done`/`error`); an interrupted unit leaves no row
and is simply re-selected next run. Coverage is per `(insertion_point, vuln_class)`, so multiple
skills can target the same point independently. Execution (inject payload → send via Burp with
`send_request` → distill → LLM verdict → write findings) runs when `scan` detects the
`send_request` tool at runtime; otherwise it just previews candidates. Cheap deterministic
signals gate the LLM so only suspicious pairs cost a verdict. Project-independent: it replays
the request bytes stored at collect time, so the loaded Burp project need not be the one you
collected from. `--dry-run` always previews without sending.

`discover` runs **x8** (configure `[x8]` in `config.toml` — at least `binary` and `wordlist`)
in parallel across endpoints not yet scanned, recording coverage on `endpoints.x8_status` and
tagging discovered points with `insertion_points.source = 'x8'` (vs `history`). **Ctrl+C stops
cleanly**: in-flight x8 processes are killed, and every endpoint that already finished keeps its
results (each is committed the moment it completes, so nothing done is lost; unfinished
endpoints stay `pending` and are retried next run).

By default `collect` is **incremental** — it reads `MAX(burp_id)` from the DB and asks Burp
(via the MCP `id_gt` filter) only for items with a greater id, so repeated runs pick up just
the fresh traffic. (`--since-id`/incremental control which items are *listed*; insertion-point
extraction still completes any request left unprocessed by an earlier interrupted run.)

Collection is **idempotent** and **endpoint-centric**: requests hitting the same
method+host+path collapse into one endpoint, and each injectable insertion point is
stored once (deduped) rather than repeated per history entry. Re-running updates
existing rows and skips already-extracted requests.

## Project layout

```
src/agent_gabena/
  config.py            # TOML config (+ GABENA_MCP_TOKEN override)
  models.py            # domain models (Parameter, CandidateRequest, enums)
  cli.py               # `gabena` CLI (collect / status / mcp-check)
  mcp/                 # thin async client for the 2026-07-28 protocol
  storage/             # SQLite schema + repository
  collect/             # phase 1 collection pipeline
  skills/              # declarative YAML skills + loader (examples/sqli.yaml)
  scan/                # phase 2 orchestrator + distiller (interfaces)
  llm/                 # phase 3 oracle contract (VerdictRequest/Verdict)
tests/                 # offline unit tests (mock transport, in-memory sqlite)
```

## Test

```bash
pytest
```

All tests run **offline** — no Burp required (httpx MockTransport, in-memory SQLite, a fake
MCP client).

## Roadmap

Next steps, to be built incrementally:

1. **Server-side `send_request` MCP tool** in EvlrtScan (via `api.http().sendRequest()`) —
   the prerequisite for phases 2–3.
2. **Scan phase**: seed `scan_tasks` per enabled skill, inject payloads, send through Burp,
   record attempts + cheap signals.
3. **Distiller + oracle**: compact each pair and call the local LLM for a strict-JSON verdict;
   write `findings`.
4. Reporting and additional skills (XSS, SSTI, path traversal, …).
```
