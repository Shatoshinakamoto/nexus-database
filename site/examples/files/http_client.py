#!/usr/bin/env python3
"""Ask a NEXUS Database store over HTTP.

File:     site/examples/files/http_client.py (example of the documentation site)
Purpose:  Sends one question to `nxdb serve` and prints the text it found, with
          the source of each piece. Copy it and change it.
Usage:    python3 http_client.py "How long do I bake the bread?"
          python3 http_client.py QUESTION [--url URL] [--ca CERT.pem]
                                 [--budget TOKENS] [--timeout SECONDS]
Inputs:   the command line (your own), the token in the environment variable
          NXDB_SERVE_TOKEN (secret), the server's answer (NOT trusted).
Outputs:  text on the screen. Exit code 0 = answer, 1 = failed, 2 = wrong use.
Trust boundary: the network. The answer is checked for size, form and control
          characters before any of it is shown.
Security controls:
  - CWE-214 / CWE-798: the token comes from the environment, never from the
    command line, and is never printed.
  - CWE-319: plain HTTP only to 127.0.0.1; every other address needs https.
  - CWE-295: certificates are always checked; there is no switch to turn it off.
  - CWE-113: a token or address with line breaks or odd characters is refused.
  - CWE-400: one time limit for the whole exchange, also when the server sends a
    single byte now and then, and a limit for the size of the answer.
  - CWE-150: control characters in the answer are replaced before printing.
  - CWE-601: redirects are not followed, so the token goes to one address only.
  - CWE-636: when the server could not read a file of its store, this is said.
Dependencies: the Python standard library, nothing to install.
Tried with Python 3.11, 3.12 and 3.13 on Linux.
"""

import argparse
import http.client
import json
import os
import queue
import re
import ssl
import sys
import threading
import unicodedata
from urllib.parse import urlsplit

ROUTE = "/v1/snapshot/query"
MAX_ANSWER_BYTES = 2 * 1024 * 1024  # ordinary answers are far smaller
MAX_QUESTION_BYTES = 64 * 1024  # the server refuses longer questions

# What a status of the server means for the person who runs this program.
MESSAGES = {
    400: "the server did not accept the question or the budget (64 to 32768)",
    401: "wrong token. Is NXDB_SERVE_TOKEN the same in both windows?",
    404: "this server has no such address. Is it really nxdb serve?",
    429: "too many questions in one minute. Wait a little",
    503: "the server is busy or cannot read its store",
}


class ClientError(Exception):
    """A failure with a message that a person can act on."""


def read_token():
    """Return the token from the environment.

    Raises ClientError when it is missing or cannot be sent in a header.
    Security: the message never holds the token itself (CWE-532).
    """
    token = os.environ.get("NXDB_SERVE_TOKEN", "")
    if not token:
        raise ClientError("set NXDB_SERVE_TOKEN to the token of the server")
    # SECURITY: visible ASCII only, so it cannot add a header line (CWE-113).
    if len(token) > 4096 or not all("!" <= c <= "~" for c in token):
        raise ClientError("the token may hold only visible ASCII characters")
    return token


def parse_url(url):
    """Split an address into (use_tls, host, port).

    Raises ClientError for everything but https://HOST[:PORT] and
    http://127.0.0.1[:PORT].
    """
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise ClientError("the address is not valid") from None
    if parts.scheme not in ("http", "https") or not host:
        raise ClientError("the address must start with http:// or https://")
    # A name or password in the address would end up in logs; a path is fixed.
    if "@" in parts.netloc or parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ClientError("give only the server, such as http://127.0.0.1:8787")
    # SECURITY: names and numbers only, no spaces or odd characters (CWE-20).
    if not re.fullmatch(r"[A-Za-z0-9.:-]+", host):
        raise ClientError("the address is not valid")
    # SECURITY: plain HTTP never leaves this computer (CWE-319). The number is
    # compared, not the name "localhost", because a name can point elsewhere.
    if parts.scheme == "http" and host != "127.0.0.1":
        raise ClientError("plain http is only for 127.0.0.1; use https")
    return parts.scheme == "https", host, port


def in_time(seconds, work):
    """Run work() in a second thread and wait for it at most `seconds`.

    Returns what work() returns and raises what it raises. When the time is
    over it raises TimeoutError.
    Security: the limit of a connection counts for each single wait only, so a
    server that sends one byte now and then would never reach it. This limit
    counts for everything together: finding the server, connecting, the
    certificate and the whole answer (CWE-400).
    """
    outcome = queue.Queue()

    def run():
        try:
            outcome.put((work(), None))
        except Exception as err:  # handed on to the caller, not hidden
            outcome.put((None, err))

    # A daemon thread cannot keep the program alive after we gave up on it.
    threading.Thread(target=run, daemon=True).start()
    try:
        result, err = outcome.get(timeout=seconds)
    except queue.Empty:
        raise TimeoutError from None
    if err is not None:
        raise err
    return result


def read_limited(response):
    """Read the body piece by piece, with a limit for its size."""
    pieces, size = [], 0
    while True:
        piece = response.read1(64 * 1024)
        if not piece:
            return b"".join(pieces)
        size += len(piece)
        # SECURITY: stop before a huge answer fills the memory (CWE-400).
        if size > MAX_ANSWER_BYTES:
            raise ClientError("the answer is too large")
        pieces.append(piece)


def ask(url, token, question, budget, timeout, ca_file=None):
    """Send one question and return the checked answer as a dictionary.

    url: address of the server; token: its token; question: text; budget: how
    much text may come back, in tokens; timeout: seconds; ca_file: certificate
    file to trust when the server uses one that you made yourself.
    Raises ClientError with a clear message when anything goes wrong.
    """
    use_tls, host, port = parse_url(url)
    if use_tls:
        try:
            # SECURITY: checks the certificate and the name (CWE-295).
            context = ssl.create_default_context(cafile=ca_file)
        except OSError:
            raise ClientError("cannot read the certificate file of --ca") from None
        # nxdb serve speaks TLS 1.3 only, so nothing older is needed.
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        conn = http.client.HTTPSConnection(
            host, port or 443, timeout=timeout, context=context
        )
    else:
        conn = http.client.HTTPConnection(host, port or 80, timeout=timeout)

    body = json.dumps({"query": question, "budget": budget}).encode("utf-8")
    headers = {
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
    }
    where = "%s port %d" % (host, conn.port)

    def exchange():
        """Send the question and return (status, body)."""
        try:
            # SECURITY: http.client follows no redirect and uses no proxy (CWE-601).
            conn.request("POST", ROUTE, body, headers)
            response = conn.getresponse()
            return response.status, read_limited(response)
        finally:
            conn.close()

    try:
        status, raw = in_time(timeout, exchange)
    except ConnectionRefusedError:
        raise ClientError("nobody answers at %s. Is nxdb serve running?" % where) from None
    except ssl.SSLCertVerificationError as err:
        raise ClientError("certificate not accepted: %s" % err.verify_message) from None
    except TimeoutError:
        raise ClientError("no full answer from %s in time" % where) from None
    except (OSError, UnicodeError, http.client.HTTPException) as err:
        raise ClientError("talking to %s failed: %s" % (where, type(err).__name__)) from None

    if status != 200:
        meaning = MESSAGES.get(status, "unexpected answer")
        raise ClientError("%s (status %d)" % (meaning, status))
    return check_answer(raw)


def check_answer(raw):
    """Return the answer when it has the form we expect, else ClientError.

    Security: the answer is data from the network. Its form is checked before
    use, so a wrong server gives a message and not a crash (CWE-20).
    """
    try:
        answer = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ClientError("the answer is not JSON") from None
    if not isinstance(answer, dict) or not isinstance(answer.get("render"), str):
        raise ClientError("the answer has a form this program does not know")
    sources = answer.get("sources")
    if not isinstance(sources, list) or not all(isinstance(s, dict) for s in sources):
        raise ClientError("the answer has a form this program does not know")
    return answer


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


def main():
    """Read the command line, ask, print. Returns the exit code."""
    parser = argparse.ArgumentParser(description="Ask a store served by nxdb serve.")
    parser.add_argument("question", help="your question, in quotes")
    parser.add_argument("--url", default="http://127.0.0.1:8787", help="address of the server")
    parser.add_argument("--ca", help="certificate file (PEM) to trust for https")
    parser.add_argument("--budget", type=int, default=400, help="most tokens to get back")
    parser.add_argument("--timeout", type=float, default=10.0, help="seconds to wait (1 to 120)")
    args = parser.parse_args()
    if not args.question.strip() or len(args.question.encode("utf-8", "replace")) > MAX_QUESTION_BYTES:
        parser.error("the question must hold text, at most 64 KiB")
    if not 1 <= args.timeout <= 120:
        parser.error("--timeout must be between 1 and 120 seconds")

    # A terminal that cannot show a letter gets a "?" instead of a crash.
    sys.stdout.reconfigure(errors="replace")
    try:
        answer = ask(args.url, read_token(), args.question, args.budget, args.timeout, args.ca)
    except ClientError as err:
        print("http_client:", err, file=sys.stderr)
        return 1
    # A file that the server could not read is left out of the answer. Say so.
    if answer.get("partitions_unreadable"):
        print("warning: the server could not read every file, texts may be missing", file=sys.stderr)
    if not answer["sources"]:
        print("No text came back for this question.")
        return 0
    print(clean(answer["render"]))
    print("Where each piece came from, with the root hash of its file:")
    for source in answer["sources"]:
        name, root = clean(source.get("source")), clean(source.get("partition_root"))
        print("  [%s] %s  %s..." % (clean(source.get("n")), name, root[:16]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
