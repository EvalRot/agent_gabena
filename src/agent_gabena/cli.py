"""Command-line interface for agent_gabena.

Commands:
  * ``gabena mcp-check`` — verify connectivity to the EvlrtScan MCP server.
  * ``gabena collect``   — pull candidate requests + parameters into SQLite.
  * ``gabena status``    — summarize what has been collected so far.
"""

from __future__ import annotations

import asyncio
import logging
from typing import List, Optional

import httpx
import typer

from .collect import collect as run_collect
from .collect import collect_sitemap as run_collect_sitemap
from .config import Config
from .llm import LocalOracle
from .mcp import AsyncMcpClient, McpError
from .scan import (
    UNAVAILABLE_REASON,
    SkillExecutor,
    run_scan,
    select_targets,
)
from .skills import default_skills_dir, load_skills_dir
from .storage import connect, init_db
from .storage import repository as repo
from .x8 import discover as run_discover

app = typer.Typer(
    add_completion=False,
    help="agent_gabena — DAST agent over Burp Suite via the EvlrtScan MCP server.",
)

ConfigOpt = typer.Option(None, "--config", "-c", help="Path to a TOML config file.")


@app.callback()
def _setup(
    verbose: int = typer.Option(
        0, "--verbose", "-v", count=True,
        help="Log verbosity: -v = INFO (gate hits + why, LLM calls, verdicts), "
             "-vv = DEBUG (full LLM prompts, per-payload similarity, gate misses).",
    )
) -> None:
    """agent_gabena — DAST agent over Burp Suite via the EvlrtScan MCP server."""
    level = logging.WARNING if verbose == 0 else logging.INFO if verbose == 1 else logging.DEBUG
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")


def _load(config: Optional[str]) -> Config:
    try:
        return Config.load(config)
    except (FileNotFoundError, ValueError) as exc:
        typer.secho(f"Config error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)


def _client(cfg: Config) -> AsyncMcpClient:
    return AsyncMcpClient(
        cfg.mcp.url,
        token=cfg.mcp.token,
        protocol_version=cfg.mcp.protocol_version,
        timeout=cfg.mcp.timeout,
        concurrency=cfg.mcp.concurrency,
        min_interval=cfg.mcp.min_interval,
    )


@app.command("mcp-check")
def mcp_check(config: Optional[str] = ConfigOpt) -> None:
    """Ping the MCP server: print its identity and available tools."""
    cfg = _load(config)

    async def _run():
        async with _client(cfg) as client:
            info = await client.discover()
            tools = await client.list_tools()
            return info, tools

    try:
        info, tools = asyncio.run(_run())
    except (McpError, httpx.HTTPError, OSError) as exc:
        typer.secho(f"MCP check failed ({cfg.mcp.url}): {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    server = info.get("_meta", {}).get("io.modelcontextprotocol/serverInfo", {})
    name = server.get("name", "?")
    version = server.get("version", "?")
    typer.secho(f"Connected to {name} v{version} at {cfg.mcp.url}", fg=typer.colors.GREEN)
    typer.echo(f"Tools ({len(tools)}):")
    for tool in tools:
        typer.echo(f"  - {tool.get('name')}: {tool.get('title', '')}")


@app.command()
def collect(
    config: Optional[str] = ConfigOpt,
    host: Optional[List[str]] = typer.Option(
        None, "--host", "-H", help="Restrict to these hosts (repeatable)."
    ),
    in_scope: Optional[bool] = typer.Option(
        None, "--in-scope/--all-scope", help="Override the config scope filter."
    ),
    limit: Optional[int] = typer.Option(
        None, "--limit", "-n", help="Stop after ingesting this many requests."
    ),
    full: bool = typer.Option(
        False, "--full",
        help="Collect the whole history from the first request (ignore the "
             "incremental cursor).",
    ),
    since_id: Optional[int] = typer.Option(
        None, "--since-id",
        help="Only collect Burp history items with id greater than this "
             "(overrides the default incremental cursor).",
    ),
) -> None:
    """Collect candidate requests and parameters from Burp proxy history.

    By default this is INCREMENTAL: only items with a Burp id greater than the
    highest one already stored are fetched. Use --full to re-scan from the first
    request, or --since-id N to start from an explicit id.
    """
    cfg = _load(config)
    conn = connect(cfg.storage.db_path)
    init_db(conn)

    if full and since_id is not None:
        conn.close()
        typer.secho("Use either --full or --since-id, not both.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    if since_id is not None:
        cursor: Optional[int] = since_id
        mode = f"explicit cursor: id > {since_id}"
    elif full:
        cursor = None
        mode = "full (from the first request)"
    else:
        cursor = repo.max_burp_id(conn)
        mode = f"incremental: id > {cursor}" if cursor is not None else "first run (empty DB)"
    typer.secho(f"Collecting [{mode}]", fg=typer.colors.CYAN)

    async def _run():
        async with _client(cfg) as client:
            return await run_collect(
                cfg, conn, client,
                hosts=host, in_scope=in_scope, limit=limit, since_id=cursor,
            )

    try:
        stats = asyncio.run(_run())
    except (McpError, httpx.HTTPError, OSError) as exc:
        typer.secho(f"Collection failed ({cfg.mcp.url}): {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)
    finally:
        conn.close()

    typer.secho("Collection complete.", fg=typer.colors.GREEN)
    typer.echo(f"  requests seen:        {stats.requests_seen}")
    typer.echo(f"  requests new:         {stats.requests_new}")
    typer.echo(f"  endpoints new:        {stats.endpoints_new}")
    typer.echo(f"  insertion points new: {stats.insertion_points_new}")
    if stats.param_errors:
        typer.secho(f"  param errors:         {stats.param_errors}", fg=typer.colors.YELLOW)


@app.command()
def sitemap(
    config: Optional[str] = ConfigOpt,
    host: Optional[List[str]] = typer.Option(
        None, "--host", "-H", help="Host(s) to pull from the Burp site map (REQUIRED, repeatable)."
    ),
    in_scope: Optional[bool] = typer.Option(
        None, "--in-scope/--all-scope", help="Override the config scope filter."
    ),
    limit: Optional[int] = typer.Option(
        None, "--limit", "-n", help="Stop after ingesting this many site-map entries."
    ),
) -> None:
    """Collect request/response entries from the Burp site map for the given host(s).

    Unlike `collect` (proxy history), this reads Burp's site map and requires at
    least one --host. Entries are stored as endpoints/requests/insertion points in
    the same database, so `discover` and `scan` work on them unchanged.
    """
    if not host:
        typer.secho("At least one --host is required for sitemap.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    cfg = _load(config)
    conn = connect(cfg.storage.db_path)
    init_db(conn)
    typer.secho(f"Collecting site map for host(s): {', '.join(host)}", fg=typer.colors.CYAN)

    async def _run():
        async with _client(cfg) as client:
            return await run_collect_sitemap(
                cfg, conn, client, hosts=host, in_scope=in_scope, limit=limit,
            )

    try:
        stats = asyncio.run(_run())
    except (McpError, httpx.HTTPError, OSError) as exc:
        typer.secho(f"Site map collection failed ({cfg.mcp.url}): {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)
    finally:
        conn.close()

    typer.secho("Site map collection complete.", fg=typer.colors.GREEN)
    typer.echo(f"  requests seen:        {stats.requests_seen}")
    typer.echo(f"  requests new:         {stats.requests_new}")
    typer.echo(f"  endpoints new:        {stats.endpoints_new}")
    typer.echo(f"  insertion points new: {stats.insertion_points_new}")
    if stats.errors:
        typer.secho(f"  errors:               {len(stats.errors)}", fg=typer.colors.YELLOW)


@app.command()
def discover(
    config: Optional[str] = ConfigOpt,
    host: Optional[List[str]] = typer.Option(
        None, "--host", "-H", help="Restrict to these hosts (repeatable)."
    ),
    limit: Optional[int] = typer.Option(
        None, "--limit", "-n", help="Scan at most this many endpoints."
    ),
    concurrency: Optional[int] = typer.Option(
        None, "--concurrency", "-j", help="Parallel x8 runs (default from config)."
    ),
    rescan: bool = typer.Option(
        False, "--rescan", help="Re-run x8 on endpoints already scanned."
    ),
) -> None:
    """Discover hidden parameters on collected endpoints using x8.

    Runs x8 in parallel across endpoints not yet scanned. Ctrl+C stops cleanly:
    in-flight x8 processes are killed, while every endpoint that already finished
    keeps its results (each is committed as it completes).
    """
    cfg = _load(config)
    conn = connect(cfg.storage.db_path)
    init_db(conn)

    async def _run():
        async with _client(cfg) as client:
            return await run_discover(
                cfg, conn, client,
                hosts=host, limit=limit, concurrency=concurrency, rescan=rescan,
            )

    interrupted = False
    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        interrupted = True
    except (McpError, httpx.HTTPError, OSError) as exc:
        conn.close()
        typer.secho(f"Discovery failed ({cfg.mcp.url}): {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    if interrupted:
        typer.secho(
            "\nInterrupted — in-flight x8 scans aborted; completed endpoints saved.",
            fg=typer.colors.YELLOW,
        )
    else:
        typer.secho("Discovery complete.", fg=typer.colors.GREEN)

    x8 = repo.endpoints_x8_by_status(conn)
    src = repo.insertion_points_by_source(conn)
    typer.echo(f"  endpoints scanned (done): {x8.get('done', 0)}")
    typer.echo(f"  endpoints pending:        {x8.get('pending', 0)}")
    if x8.get("error"):
        typer.secho(f"  endpoints errored:        {x8['error']}", fg=typer.colors.YELLOW)
    typer.echo(f"  params from x8:            {src.get('x8', 0)}")
    typer.echo(f"  params from history:      {src.get('history', 0)}")
    conn.close()


@app.command()
def scan(
    config: Optional[str] = ConfigOpt,
    skill: Optional[List[str]] = typer.Option(
        None, "--skill", "-s", help="Vuln class(es) to scan; default = all skills found."
    ),
    skills_dir: Optional[str] = typer.Option(
        None, "--skills-dir", help="Directory of skill YAMLs (overrides config)."
    ),
    host: Optional[List[str]] = typer.Option(
        None, "--host", "-H", help="Restrict to these hosts (repeatable)."
    ),
    limit: Optional[int] = typer.Option(
        None, "--limit", "-n", help="Max candidates per skill."
    ),
    rescan: bool = typer.Option(
        False, "--rescan", help="Re-scan insertion points already covered."
    ),
    retry_errors: bool = typer.Option(
        False, "--retry-errors", help="Also re-scan points that previously errored."
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Show candidates without scanning."
    ),
) -> None:
    """Scan collected insertion points for a vulnerability class.

    Candidates are selected directly from the DB (no separate planner): insertion
    points applicable to the skill with no completed scan_task for the class. Use
    --rescan to revisit covered points, --retry-errors to include errored ones.
    """
    cfg = _load(config)
    conn = connect(cfg.storage.db_path)
    init_db(conn)

    sdir = skills_dir or cfg.scan.skills_dir or str(default_skills_dir())
    try:
        skills = load_skills_dir(sdir)
    except Exception as exc:  # missing dir / bad YAML / invalid skill
        conn.close()
        typer.secho(f"Failed to load skills from {sdir}: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    if not skills:
        conn.close()
        typer.secho(f"No skills found in {sdir}.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    if skill:
        unknown = [s for s in skill if s not in skills]
        if unknown:
            conn.close()
            typer.secho(
                f"Unknown skill(s): {', '.join(unknown)}. Available: {', '.join(sorted(skills))}",
                fg=typer.colors.RED, err=True,
            )
            raise typer.Exit(code=2)
        selected = {k: skills[k] for k in skill}
    else:
        selected = skills

    typer.secho(f"Scan candidates (skills dir: {sdir}):", fg=typer.colors.CYAN)
    all_targets = []
    for vc, sk in selected.items():
        targets = select_targets(
            conn, sk, hosts=host, limit=limit, rescan=rescan, retry_errors=retry_errors
        )
        all_targets.extend(targets)
        types = ",".join(t.value for t in sk.applicable_types)
        typer.echo(f"  {vc}: {len(targets)} candidate(s)  [types: {types}]")
        for t in targets[:5]:
            typer.echo(f"      - {t.method} {t.url}  ¶ {t.type.value}:{t.name}")
        if len(targets) > 5:
            typer.echo(f"      ... +{len(targets) - 5} more")
    typer.echo(f"Total candidates: {len(all_targets)}")

    if dry_run:
        conn.close()
        return
    if not all_targets:
        typer.secho("Nothing to scan.", fg=typer.colors.GREEN)
        conn.close()
        return

    oracle = LocalOracle(
        cfg.llm.base_url, cfg.llm.model,
        api_key=cfg.llm.api_key, temperature=cfg.llm.temperature,
        num_ctx=cfg.llm.num_ctx, max_output_tokens=cfg.llm.max_output_tokens,
        chars_per_token=cfg.llm.chars_per_token,
    )

    async def _run():
        async with _client(cfg) as client:
            tool_names = {t.get("name") for t in await client.list_tools()}
            if "send_request" not in tool_names:
                return None  # server lacks the tool → caller reports gated
            executor = SkillExecutor(
                client, selected, oracle,
                confirm_with_llm=cfg.scan.confirm_with_llm,
            )
            return await run_scan(conn, all_targets, executor, concurrency=cfg.scan.concurrency)

    interrupted = False
    try:
        stats = asyncio.run(_run())
    except KeyboardInterrupt:
        interrupted, stats = True, None
    except (McpError, httpx.HTTPError, OSError) as exc:
        conn.close()
        typer.secho(f"Scan failed ({cfg.mcp.url}): {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    if stats is None and not interrupted:
        typer.secho(f"\nExecution not available — {UNAVAILABLE_REASON}.", fg=typer.colors.YELLOW)
        typer.echo("The EvlrtScan MCP server does not expose 'send_request'. Showed candidates only.")
        conn.close()
        return

    if interrupted:
        typer.secho("\nInterrupted — in-flight scans aborted; completed units saved.", fg=typer.colors.YELLOW)
    else:
        typer.secho("Scan complete.", fg=typer.colors.GREEN)
    typer.echo(f"  findings: {repo.count_findings(conn)}  {dict(repo.findings_by_class(conn))}")
    for vc2, by_status in repo.scan_coverage_by_class(conn).items():
        typer.echo(f"  {vc2}: " + "  ".join(f"{k}={v}" for k, v in by_status.items()))
    conn.close()


@app.command()
def status(config: Optional[str] = ConfigOpt) -> None:
    """Summarize the local database (endpoints, insertion points, coverage)."""
    cfg = _load(config)
    conn = connect(cfg.storage.db_path)
    init_db(conn)
    try:
        typer.secho(f"Database: {cfg.storage.db_path}", fg=typer.colors.CYAN)
        typer.echo(f"Endpoints:        {repo.count_endpoints(conn)}")
        typer.echo(f"Requests:         {repo.count_requests(conn)}")
        typer.echo(f"Insertion points: {repo.count_insertion_points(conn)}")

        by_type = repo.insertion_points_by_type(conn)
        if by_type:
            typer.echo("Insertion points by type:")
            for ptype, n in by_type.items():
                typer.echo(f"  {ptype:8} {n}")

        by_source = repo.insertion_points_by_source(conn)
        if by_source:
            typer.echo("Insertion points by source:")
            for source, n in by_source.items():
                typer.echo(f"  {source:8} {n}")

        x8 = repo.endpoints_x8_by_status(conn)
        if x8:
            typer.echo("x8 discovery (endpoints):")
            for st, n in x8.items():
                typer.echo(f"  {st:8} {n}")

        hosts = repo.endpoints_by_host(conn)
        if hosts:
            typer.echo("Top hosts (by endpoints):")
            for host, n in list(hosts.items())[:10]:
                typer.echo(f"  {n:5}  {host}")

        coverage = repo.scan_coverage_by_class(conn)
        if coverage:
            typer.echo("Scan coverage by class:")
            for vc, by_status in coverage.items():
                parts = "  ".join(f"{k}={v}" for k, v in by_status.items())
                typer.echo(f"  {vc}: {parts}")

        findings = repo.count_findings(conn)
        if findings:
            typer.echo(f"Findings: {findings}  {dict(repo.findings_by_class(conn))}")
    finally:
        conn.close()


def main() -> None:
    app()


if __name__ == "__main__":
    main()
