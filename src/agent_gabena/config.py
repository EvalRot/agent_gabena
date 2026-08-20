"""Configuration models and loading.

Config is TOML-first (``config.toml`` in the working directory by default), with
a small environment-variable override for the MCP bearer token so the secret can
stay out of files. Everything is a plain pydantic model for validation.
"""

from __future__ import annotations

import os
import tomllib
from pathlib import Path

from pydantic import BaseModel, Field


class McpConfig(BaseModel):
    url: str = "http://127.0.0.1:9876/mcp"
    token: str = ""
    protocol_version: str = "2026-07-28"
    concurrency: int = 4
    min_interval: float = 0.05
    timeout: float = 30.0


class StorageConfig(BaseModel):
    db_path: str = "agent_gabena.db"


class CollectConfig(BaseModel):
    in_scope_only: bool = True
    hosts: list[str] = Field(default_factory=list)
    methods: list[str] = Field(default_factory=list)
    exclude_static: bool = True
    has_response_only: bool = True


class LlmConfig(BaseModel):
    base_url: str = "http://127.0.0.1:11434/v1"
    model: str = "qwen3:14b"
    api_key: str = "ollama"
    temperature: float = 0.0
    # Prompt-fitting budget. The prompt is trimmed so it fits `num_ctx`; the server
    # (e.g. Ollama) must be configured with the same context window.
    num_ctx: int = 16384             # model context window (prompt + output)
    max_output_tokens: int = 512     # reserved for the verdict (sent as max_tokens)
    chars_per_token: float = 3.0     # conservative estimate used to size the prompt


class X8Config(BaseModel):
    binary: str = "x8"           # path to the x8 executable
    wordlist: str = ""           # parameter wordlist (x8 requires one); empty = rely on extra_args
    concurrency: int = 3         # number of x8 processes to run in parallel
    timeout: float = 300.0       # per-endpoint x8 timeout, seconds
    extra_args: list[str] = Field(default_factory=list)  # passthrough flags for your x8 version


class ScanConfig(BaseModel):
    skills_dir: str = ""         # directory of skill YAMLs; empty = bundled examples
    concurrency: int = 4         # parallel scan workers (single process)
    confirm_with_llm: bool = True  # send suspicious pairs to the LLM oracle for the verdict


class Config(BaseModel):
    mcp: McpConfig = Field(default_factory=McpConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    collect: CollectConfig = Field(default_factory=CollectConfig)
    llm: LlmConfig = Field(default_factory=LlmConfig)
    x8: X8Config = Field(default_factory=X8Config)
    scan: ScanConfig = Field(default_factory=ScanConfig)

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Config":
        """Load config from a TOML file.

        If *path* is given it must exist. If omitted, ``config.toml`` in the
        current directory is used when present; otherwise built-in defaults
        apply. The ``GABENA_MCP_TOKEN`` env var, if set, overrides the token.
        """
        data: dict = {}
        if path is not None:
            p = Path(path)
            if not p.exists():
                raise FileNotFoundError(f"Config file not found: {p}")
            data = tomllib.loads(p.read_text(encoding="utf-8"))
        else:
            default = Path("config.toml")
            if default.exists():
                data = tomllib.loads(default.read_text(encoding="utf-8"))

        cfg = cls(**data)

        env_token = os.environ.get("GABENA_MCP_TOKEN")
        if env_token:
            cfg.mcp.token = env_token
        return cfg
