#!/usr/bin/env python3
"""Query the Stimulsoft Docs MCP server with no MCP client and no dependencies.

The vendor runs an MCP (Model Context Protocol) server over streamable HTTP at
https://devs.stimulsoft.com/mcp-docs that serves the official Stimulsoft
Reports & Dashboards developer documentation (FAQ, Programming Manual, API
Reference, How-to Guides). It exposes exactly two tools:

    sti_get_platforms()                                -> platform ids
    sti_search(query, platform?, category?, limit?)    -> ranked doc sections

This script speaks the JSON-RPC/SSE wire protocol directly with urllib so it
works in a plain terminal, in CI, or from an agent shell that has no MCP
transport. See docs/stimulsoft-docs-mcp.md for the full reference.

Usage
-----
    python tools/sti_docs.py platforms
    python tools/sti_docs.py search "export report to PDF in code" --platform NET
    python tools/sti_docs.py search "StiLicense.Key trial" --category faq --limit 3
    python tools/sti_docs.py search "DataBand expression dictionary" --json

Exit codes: 0 success, 1 transport/protocol error, 2 bad arguments.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

DEFAULT_URL = "https://devs.stimulsoft.com/mcp-docs"
PROTOCOL_VERSION = "2025-03-26"
CLIENT_INFO = {"name": "sti-docs-cli", "version": "1.0.0"}

# Accepted `platform` values for sti_search (from sti_get_platforms).
PLATFORMS = (
    "NET",
    "WPF",
    "AVALONIA",
    "WEB",
    "BLAZOR",
    "ANGULAR",
    "REACT",
    "JS",
    "PHP",
    "JAVA",
    "PYTHON",
    "SERVER_API",
)

# Accepted `category` values for sti_search.
CATEGORIES = ("faq", "manual", "api", "guide")


class McpError(RuntimeError):
    """A transport failure or a JSON-RPC error returned by the server."""


class DocsClient:
    """Minimal streamable-HTTP MCP client, scoped to the two Stimulsoft tools."""

    def __init__(self, url: str | None = None, timeout: float = 60.0) -> None:
        self.url = url or os.environ.get("STI_DOCS_MCP_URL") or DEFAULT_URL
        self.timeout = timeout
        self.session_id: str | None = None
        self._next_id = 0
        self.server_info: dict = {}

    # -- wire -------------------------------------------------------------
    def _post(self, payload: dict) -> dict:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(self.url, data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        # The server may answer with plain JSON or with an SSE stream; accept both.
        req.add_header("Accept", "application/json, text/event-stream")
        if self.session_id:
            req.add_header("Mcp-Session-Id", self.session_id)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    self.session_id = sid
                ctype = (resp.headers.get("Content-Type") or "").lower()
                text = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:400]
            raise McpError(f"HTTP {exc.code} from {self.url}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise McpError(f"cannot reach {self.url}: {exc.reason}") from exc

        if not text.strip():
            return {}
        if "text/event-stream" in ctype:
            return self._parse_sse(text, payload.get("id"))
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise McpError(f"server sent non-JSON body: {text[:400]!r}") from exc

    @staticmethod
    def _parse_sse(text: str, want_id) -> dict:
        """Return the JSON-RPC message carrying `want_id` (else the last one)."""
        found: dict | None = None
        for line in text.splitlines():
            if not line.startswith("data:"):
                continue
            chunk = line[5:].strip()
            if not chunk or chunk == "[DONE]":
                continue
            try:
                obj = json.loads(chunk)
            except json.JSONDecodeError:
                continue
            if want_id is not None and obj.get("id") == want_id:
                return obj
            found = obj
        if found is None:
            raise McpError("event stream contained no JSON-RPC message")
        return found

    @staticmethod
    def _check(msg: dict) -> dict:
        if "error" in msg:
            err = msg["error"]
            raise McpError(f"JSON-RPC error {err.get('code')}: {err.get('message')}")
        return msg.get("result") or {}

    # -- MCP --------------------------------------------------------------
    def initialize(self) -> dict:
        self._next_id += 1
        result = self._check(
            self._post(
                {
                    "jsonrpc": "2.0",
                    "id": self._next_id,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {},
                        "clientInfo": CLIENT_INFO,
                    },
                }
            )
        )
        self.server_info = result.get("serverInfo") or {}
        # Handshake completion notification; harmless if the server ignores it.
        try:
            self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except McpError:
            pass
        return result

    def list_tools(self) -> list[dict]:
        self._next_id += 1
        return self._check(
            self._post({"jsonrpc": "2.0", "id": self._next_id, "method": "tools/list"})
        ).get("tools") or []

    def call_tool(self, name: str, arguments: dict | None = None) -> str:
        """Call a tool and return its concatenated text content."""
        self._next_id += 1
        result = self._check(
            self._post(
                {
                    "jsonrpc": "2.0",
                    "id": self._next_id,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": arguments or {}},
                }
            )
        )
        text = "".join(
            item.get("text", "")
            for item in result.get("content") or []
            if item.get("type") == "text"
        )
        if result.get("isError"):
            raise McpError(f"{name} reported an error: {text[:400]}")
        return text

    def search(
        self,
        query: str,
        platform: str | None = None,
        category: str | None = None,
        limit: int = 5,
    ) -> list[dict]:
        args: dict = {"query": query, "limit": limit}
        if platform:
            args["platform"] = platform
        if category:
            args["category"] = category
        text = self.call_tool("sti_search", args)
        try:
            hits = json.loads(text)
        except json.JSONDecodeError as exc:
            raise McpError(f"sti_search returned non-JSON: {text[:400]!r}") from exc
        return hits if isinstance(hits, list) else []


# -- rendering ------------------------------------------------------------
def field(hit: dict, name: str, default=None):
    """Case-insensitive field read.

    The server emits PascalCase keys (Platform, Question, Score, SourcePath)
    even though the tool description advertises lowercase ones, so normalise
    rather than trusting either spelling.
    """
    if name in hit:
        return hit[name]
    lowered = name.lower()
    for key, value in hit.items():
        if key.lower() == lowered:
            return value
    return default


def render_hits(hits: list[dict], width: int = 100) -> str:
    if not hits:
        return "No matches. Rephrase with Stimulsoft API names (StiReport, StiViewer, ...)."
    out: list[str] = []
    for index, hit in enumerate(hits, 1):
        score = field(hit, "score")
        head = f"### {index}. score={score:.3f}" if isinstance(score, (int, float)) else f"### {index}."
        out.append(head + f"  [{field(hit, 'platform', '?')} / {field(hit, 'category', '?')}]")
        out.append(f"Q: {field(hit, 'question', '')}")
        source = field(hit, "sourcepath") or field(hit, "source_path")
        if source:
            out.append(f"src: {source}")
        out.append((field(hit, "content") or "").rstrip())
        out.append("-" * width)
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    # Doc text carries arrows/em dashes; a cp1252 console would crash on print().
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

    parser = argparse.ArgumentParser(
        prog="sti_docs.py",
        description="Query the Stimulsoft Docs MCP server (official documentation search).",
    )
    parser.add_argument("--url", help=f"MCP endpoint (default {DEFAULT_URL})")
    parser.add_argument("--timeout", type=float, default=60.0, help="per-request seconds")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("platforms", help="list searchable platform ids")
    sub.add_parser("tools", help="dump the server's tool list as JSON")

    p_search = sub.add_parser("search", help="semantic search over the official docs")
    p_search.add_argument("query", help="question, in any language; keep it close to the original")
    p_search.add_argument("--platform", choices=PLATFORMS, help="restrict to one platform")
    p_search.add_argument("--category", choices=CATEGORIES, help="restrict to a doc section")
    p_search.add_argument("--limit", type=int, default=5, help="max hits, 1-20 (default 5)")
    p_search.add_argument("--json", action="store_true", help="emit raw JSON instead of text")

    args = parser.parse_args(argv)

    client = DocsClient(url=args.url, timeout=args.timeout)
    try:
        client.initialize()
        if args.command == "tools":
            print(json.dumps(client.list_tools(), indent=2))
            return 0
        if args.command == "platforms":
            rows = json.loads(client.call_tool("sti_get_platforms"))
            for row in rows:
                print(f"{row['id']:<12} {row['name']:<28} {row.get('description', '')}")
            return 0

        limit = max(1, min(20, args.limit))
        hits = client.search(args.query, args.platform, args.category, limit)
        if args.json:
            print(json.dumps(hits, indent=2, ensure_ascii=False))
        else:
            print(render_hits(hits))
        return 0
    except McpError as exc:
        print(f"sti_docs: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
