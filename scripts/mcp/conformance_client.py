#!/usr/bin/env python3
"""Independent MCP conformance check for `nxdb mcp` using the official MCP Python SDK.

Purpose
    The nxdb MCP server (crates/nxdb/src/mcp.rs, plan row NXDB-19) is tested by its own Rust
    unit and stdio tests. Those tests were written by the same author as the server, so they can
    share its mistakes. This script drives the server with a client nobody here wrote: the
    official `mcp` Python SDK (pinned in docs/commands/mcp-conformance-client.md). If the SDK
    can initialize, list tools, call them and see refusals, the wire format is right.

Inputs
    --nxdb       path to the built nxdb binary (trusted: you built it).
    --store      NAME=DIR of an nxdb-store-v1 folder (repeatable is not needed here: one store).
    --partitions DIR passed to the server as its partition root.
    --query      one query phrase to send to nxdb_store_query.
    --verify     file name (relative to --partitions) to check with nxdb_partition_verify.
    --out        optional path for a JSON report; created with mode "x" (never overwrites).

Outputs
    A JSON report on stdout (and --out): every check with pass/fail and the details seen.
    Exit code 0 when every check passed, 1 when any failed, 2 on bad arguments.

Trust boundaries and security
    - The server is started as a child process with an EMPTY environment plus PATH only
      (no tokens or keys leak into it; CWE-526 / NIST AC-6 least privilege).
    - No shell is used; argv is a list (CWE-78).
    - The report holds only tool names, error codes and counts, never file contents, so it is
      safe to commit as evidence (CWE-532).
    - Run with `python3 -I` from a venv that holds only the SDK (see the command page).

Dependencies
    mcp (official MCP Python SDK) and its anyio dependency. Test-only: never shipped.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import platform
import os
import sys
import time
from typing import Any

import anyio
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

# The tools that every `nxdb mcp --store ... --partitions ...` has offered since the first version. More may be listed.
BASIC_TOOLS = frozenset(
    {
        "nxdb_store_list",
        "nxdb_store_query",
        "nxdb_partition_ls",
        "nxdb_partition_verify",
        "nxdb_guards_list",
        "nxdb_bound",
    }
)


def _check(report: list[dict[str, Any]], name: str, ok: bool, **details: Any) -> None:
    """Record one named check with its verdict and small, non-sensitive details."""
    report.append({"check": name, "pass": bool(ok), **details})


def _text_json(result: Any) -> Any:
    """Return the JSON object a tool result carries (structuredContent first, else text)."""
    structured = getattr(result, "structured_content", None)
    if structured is not None:
        return structured
    for item in getattr(result, "content", []) or []:
        text = getattr(item, "text", None)
        if text:
            try:
                return json.loads(text)
            except ValueError:
                return {"text": text[:200]}
    return None


async def run(args: argparse.Namespace) -> list[dict[str, Any]]:
    """Drive one nxdb MCP session through every check and return the report rows."""
    report: list[dict[str, Any]] = []
    store_name = args.store.split("=", 1)[0]
    params = StdioServerParameters(
        command=args.nxdb,
        args=["mcp", "--store", args.store, "--partitions", args.partitions],
        # SECURITY: start the server with PATH only, so no secrets in our environment reach it.
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            t0 = time.perf_counter()
            init = await session.initialize()
            _check(
                report,
                "initialize",
                init.protocol_version in ("2025-06-18",) and init.capabilities.tools is not None,
                protocol_version=init.protocol_version,
                server=init.server_info.name,
                ms=round((time.perf_counter() - t0) * 1000, 2),
            )

            tools = await session.list_tools()
            names = sorted(t.name for t in tools.tools)
            read_only = all(
                t.annotations is not None and t.annotations.read_only_hint is True for t in tools.tools
            )
            # The server gains tools over time, so the check asks for the basic set and not for a fixed count.
            # SECURITY: without a write switch every listed tool must say that it only reads (NIST AC-6).
            missing = sorted(BASIC_TOOLS.difference(names))
            _check(report, "tools/list", not missing and read_only, tools=names, missing=missing, all_read_only=read_only)

            res = await session.call_tool("nxdb_store_list", {})
            body = _text_json(res)
            _check(report, "nxdb_store_list", not res.is_error and store_name in json.dumps(body), is_error=res.is_error)

            t0 = time.perf_counter()
            res = await session.call_tool("nxdb_store_query", {"store": store_name, "query": args.query, "limit": 3})
            body = _text_json(res) or {}
            _check(
                report,
                "nxdb_store_query",
                not res.is_error and isinstance(body.get("matches"), list) and len(body["matches"]) >= 1,
                is_error=res.is_error,
                path=body.get("path"),
                partitions_read=body.get("partitions_read"),
                matches=len(body.get("matches", [])),
                ms=round((time.perf_counter() - t0) * 1000, 2),
            )

            # Refusals: each must come back as a tool error (isError) or a JSON-RPC error,
            # never as a success and never as a crash of the server.
            refusals = {
                "unknown_store": ("nxdb_store_query", {"store": "nope", "query": "x"}),
                "unknown_argument": ("nxdb_store_query", {"store": store_name, "query": "x", "evil": 1}),
                "k_out_of_range": ("nxdb_store_query", {"store": store_name, "query": "x", "k": 100000}),
                "path_traversal": ("nxdb_partition_ls", {"file": "../etc/passwd"}),
                "absolute_path": ("nxdb_partition_ls", {"file": "/etc/passwd"}),
            }
            for label, (tool, tool_args) in refusals.items():
                try:
                    res = await session.call_tool(tool, tool_args)
                    body = _text_json(res) or {}
                    _check(report, f"refuse:{label}", res.is_error, is_error=res.is_error, error=body.get("error"))
                except Exception as exc:  # noqa: BLE001 - a JSON-RPC error is also a valid refusal
                    _check(report, f"refuse:{label}", True, jsonrpc_error=type(exc).__name__)

            if args.verify:
                t0 = time.perf_counter()
                res = await session.call_tool("nxdb_partition_verify", {"file": args.verify})
                body = _text_json(res) or {}
                _check(
                    report,
                    "nxdb_partition_verify",
                    not res.is_error and body.get("ok") is True,
                    is_error=res.is_error,
                    segments=body.get("segments"),
                    ms=round((time.perf_counter() - t0) * 1000, 2),
                )

            # The server must still answer after all the refusals above.
            res = await session.call_tool("nxdb_guards_list", {})
            _check(report, "alive_after_refusals", not res.is_error)
    return report


def main() -> int:
    """Parse bounded arguments, run the session, print and optionally save the report."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--nxdb", required=True)
    ap.add_argument("--store", required=True, help="NAME=DIR")
    ap.add_argument("--partitions", required=True)
    ap.add_argument("--query", required=True)
    ap.add_argument("--verify", default=None)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    # SECURITY: allow-list the inputs we pass on (CWE-20); the server validates them again.
    if "=" not in args.store or len(args.query) > 4096:
        print("bad --store (NAME=DIR) or --query (max 4096 chars)", file=sys.stderr)
        return 2
    report = anyio.run(run, args)
    passed = sum(1 for r in report if r["pass"])
    out = {
        "format": "nxdb-mcp-conformance-v1",
        "client": {"mcp_sdk": importlib.metadata.version("mcp"), "python": platform.python_version()},
        "passed": passed,
        "total": len(report),
        "checks": report,
    }
    text = json.dumps(out, indent=2)
    print(text)
    if args.out:
        # SECURITY: mode "x" never overwrites an existing evidence file.
        with open(args.out, "x", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return 0 if passed == len(report) else 1


if __name__ == "__main__":
    sys.exit(main())
