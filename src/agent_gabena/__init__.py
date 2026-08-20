"""agent_gabena — AI security agent for dynamic web vulnerability discovery.

The agent drives a Burp Suite session through the EvlrtScan embedded MCP server
and uses a local (<=14B) LLM as a narrow verdict oracle. The design is a
deterministic Python pipeline (collect -> scan -> judge), NOT an autonomous
ReAct agent: the LLM is invoked only for bounded, single-shot judgments so a
small local model stays fast and reliable.
"""

__version__ = "0.1.0"
