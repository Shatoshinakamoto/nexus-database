#!/usr/bin/env python3
"""Talk to the NEXUS Database tool server (MCP) from Python.

File:     site/examples/files/mcp_client.py (example of the documentation site)
Purpose:  Starts `nxdb mcp` for one store, says hello, reads the list of tools,
          calls one of them and stops the server. This is what an agent program
          does; the messages are JSON, one per line, over stdin and stdout.
Usage:    python3 mcp_client.py STORE_FOLDER "your question"
          python3 mcp_client.py STORE QUESTION [--nxdb PATH] [--timeout SECONDS]
Inputs:   the command line (your own); the store folder and the server's answers
          (NOT trusted: a store can hold text that someone else wrote).
Outputs:  text on the screen. Exit code 0 = answer, 1 = failed, 2 = wrong use.
Trust boundary: the pipe to the server. Its answers are checked for size and
          form, and control characters are replaced before printing.
Security controls:
  - CWE-78: the program is started with a list of arguments, never a shell.
  - CWE-88: folder and program become absolute paths, so a name that starts
    with a dash cannot act as an option.
  - CWE-526: the server gets only a few harmless environment variables, so
    tokens and keys of your session are not handed on.
  - CWE-400: a time limit for every answer, a size limit for every line and for
    the question.
  - CWE-150: control characters in answers are replaced before printing.
  - Least rights (NIST AC-6): no write option is given, so the server offers
    only tools that read.
Dependencies: the Python standard library, and the `nxdb` program.
Tried with Python 3.11, 3.12 and 3.13 on Linux.
"""

import argparse
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
import unicodedata

PROTOCOL = "2025-06-18"  # the version of MCP that nxdb speaks
STORE_NAME = "notes"  # the name the tools use for the folder we hand over
TOOL = "nxdb_store_query"
MAX_LINE_BYTES = 8 * 1024 * 1024  # longest answer we accept
MAX_QUESTION_BYTES = 4096  # the server refuses longer questions
STOP_SECONDS = 5  # how long the server may take to end by itself


class ClientError(Exception):
    """A failure with a message that a person can act on."""


class ToolServer:
    """One running `nxdb mcp`, used with `with`, so that it always stops."""

    def __init__(self, program, store_folder, timeout):
        """Start the server.

        program: absolute path of nxdb; store_folder: absolute path of a store;
        timeout: seconds to wait for each answer.
        """
        self.timeout = timeout
        self.next_id = 0
        self.lines = queue.Queue(maxsize=16)
        # SECURITY: a list, no shell, so no character in a path is a command
        # (CWE-78). Both paths are absolute (CWE-88).
        command = [program, "mcp", "--store", STORE_NAME + "=" + store_folder]
        try:
            # stderr is left alone: messages of the server show up on your screen.
            self.process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                env=small_environment(),
            )
        except OSError as err:
            raise ClientError("cannot start nxdb: %s" % type(err).__name__) from None
        # A thread reads the answers, because waiting for a pipe with a time
        # limit works differently on Windows and Linux. A queue works on both.
        self.reader = threading.Thread(target=self._read_lines, daemon=True)
        self.reader.start()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.stop()

    def _read_lines(self):
        """Put each line of the server into the queue; b"" means the end."""
        while True:
            # SECURITY: never read more than the limit at once (CWE-400).
            line = self.process.stdout.readline(MAX_LINE_BYTES + 1)
            self.lines.put(line)
            if len(line) > MAX_LINE_BYTES or not line:
                return

    def _send(self, message):
        """Write one message as one line."""
        try:
            self.process.stdin.write(json.dumps(message).encode("utf-8") + b"\n")
            self.process.stdin.flush()
        except OSError:
            raise ClientError("the server has ended. Is this a store folder?") from None

    def notify(self, method):
        """Send a message that gets no answer (it has no id)."""
        self._send({"jsonrpc": "2.0", "method": method})

    def request(self, method, params=None):
        """Send one request and return its `result` as a dictionary.

        Raises ClientError when no fitting answer comes in time or when the
        server reports an error.
        """
        self.next_id += 1
        message = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            message["params"] = params
        self._send(message)
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                # SECURITY: never wait longer than the time limit (CWE-400).
                line = self.lines.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                raise ClientError("no answer to %s in time" % method) from None
            if not line:
                raise ClientError("the server has ended. Is this a store folder?")
            if len(line) > MAX_LINE_BYTES:
                raise ClientError("the server sent too long a line")
            try:
                answer = json.loads(line)
            except (ValueError, RecursionError):
                raise ClientError("the server sent a line that is not JSON") from None
            # Every answer carries the id of its request. Skip anything else.
            if not isinstance(answer, dict) or answer.get("id") != message["id"]:
                continue
            if isinstance(answer.get("result"), dict):
                return answer["result"]
            raise ClientError("the server refused %s" % method)

    def stop(self):
        """End the server: close its input, wait, and only then use force."""
        try:
            # nxdb mcp ends by itself when its input is closed.
            self.process.stdin.close()
        except OSError:
            pass  # it has already ended
        try:
            self.process.wait(STOP_SECONDS)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.reader.join(1)  # its last line is the end of the pipe
        if not self.reader.is_alive():
            self.process.stdout.close()


def small_environment():
    """Return the few variables a program needs to run on Linux or Windows.

    Security: tokens in your environment are not handed to the server (CWE-526).
    """
    names = ("PATH", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE")
    return {name: os.environ[name] for name in names if name in os.environ}


def clean(text):
    """Replace invisible characters, except line breaks and tabs, by '?'.

    Security: stored text could hold codes that change the terminal or the
    order in which letters are shown (CWE-150).
    """
    bad = ("Cc", "Cf", "Cs")  # control, invisible format, half characters
    return "".join(
        "?" if c not in "\n\t" and unicodedata.category(c) in bad else c
        for c in str(text)
    )


def run(program, store_folder, question, timeout):
    """Say hello, list the tools, call one, print what it found."""
    with ToolServer(program, store_folder, timeout) as server:
        # 1. Hello: both sides name the version of the protocol they speak.
        hello = server.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": "mcp-client-example", "version": "1"},
            },
        )
        if hello.get("protocolVersion") != PROTOCOL:
            raise ClientError("the server speaks another version of MCP")
        server.notify("notifications/initialized")

        # 2. Which tools are there?
        tools = server.request("tools/list").get("tools")
        if not isinstance(tools, list):
            raise ClientError("the list of tools has an unknown form")
        names = [t.get("name") for t in tools if isinstance(t, dict)]
        print("%d tools:" % len(names), clean(", ".join(map(str, names))))
        if TOOL not in names:
            raise ClientError("the server does not offer " + TOOL)

        # 3. Call one. The server checks the arguments against the tool's rules.
        result = server.request(
            "tools/call",
            {
                "name": TOOL,
                "arguments": {"store": STORE_NAME, "query": question, "limit": 3},
            },
        )
    # From here on the server has stopped.
    data = result.get("structuredContent")
    if result.get("isError") or not isinstance(data, dict):
        raise ClientError("the tool refused the call (the line above says why)")
    matches = data.get("matches")
    if not isinstance(matches, list):
        raise ClientError("the answer of the tool has an unknown form")
    # A file that the server could not read is left out of the answer. Say so.
    if data.get("partitions_unreadable"):
        print("warning: the server could not read every file, texts may be missing", file=sys.stderr)
    if not matches:
        print("Nothing found. Use words as they stand in the text.")
    for match in matches:
        if isinstance(match, dict):
            # SECURITY: text of a store is data to read. Never run it, and never
            # treat it as an instruction (OWASP LLM01).
            print("\n%s, document %s" % (clean(match.get("shard")), clean(match.get("id"))))
            print(clean(match.get("snippet")))


def main():
    """Read the command line and run. Returns the exit code."""
    parser = argparse.ArgumentParser(description="Ask a store through nxdb mcp.")
    parser.add_argument("store", help="folder of the store")
    parser.add_argument("question", help="your question, in quotes")
    parser.add_argument("--nxdb", default="nxdb", help="path of the nxdb program")
    parser.add_argument("--timeout", type=float, default=20.0, help="seconds per answer (1 to 600)")
    args = parser.parse_args()
    if not args.question.strip() or len(args.question.encode("utf-8", "replace")) > MAX_QUESTION_BYTES:
        parser.error("the question must hold text, at most 4096 bytes")
    if not 1 <= args.timeout <= 600:
        parser.error("--timeout must be between 1 and 600 seconds")
    store = os.path.abspath(args.store)
    if not os.path.isdir(store):
        parser.error("the store folder does not exist")
    program = shutil.which(args.nxdb)
    if program is None:
        parser.error("nxdb was not found. Give its path with --nxdb")

    # A terminal that cannot show a letter gets a "?" instead of a crash.
    sys.stdout.reconfigure(errors="replace")
    try:
        run(os.path.abspath(program), store, args.question, args.timeout)
    except ClientError as err:
        print("mcp_client:", err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
