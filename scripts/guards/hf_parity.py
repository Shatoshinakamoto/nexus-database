#!/usr/bin/env python3
# =============================================================================
# File: scripts/guards/hf_parity.py
# Purpose: Test-only checks for the native Qwen3Guard detector (NXDB-9c) against the model's own Hugging Face files:
#            * `fixture`: renders eight conversations with the model's Jinja chat template and writes the fixture
#              that nexus-engine's `guard_model` unit test compares its renderer with;
#            * `tokens`: renders each item with the Jinja template, tokenizes it with the reference `tokenizers`
#              library, and compares the SHA-256 of the token ids with `prompt_ids_sha256` in the native verdicts
#              (exact tokenizer parity without printing any prompt).
# Inputs:  --model DIR (tokenizer_config.json, tokenizer.json of Qwen/Qwen3Guard-Gen-*), items.jsonl and the
#          verdicts JSONL for `tokens`. The model files are third-party downloads: only parsed as JSON and by the
#          tokenizers library, never executed; the chat template runs in Jinja's SandboxedEnvironment.
# Outputs: `fixture`: a NEW JSON file (mode "x"). `tokens`: a JSON summary on stdout (counts and mismatching ids only).
# Security controls: Jinja sandbox for the third-party template (CWE-94); outputs never overwrite (CWE-367); no
#          prompt text printed (CWE-532); input files capped at 256 MiB (CWE-400); run with `python -I` inside a
#          throwaway virtualenv.
# Dependencies (test-only, never shipped): jinja2 ==3.1.6, tokenizers ==0.23.3 (checked on OSV 2026-12-12).
# Usage: /tmp/tokvenv/bin/python -I scripts/guards/hf_parity.py fixture --model DIR --out NEW.json
#        /tmp/tokvenv/bin/python -I scripts/guards/hf_parity.py tokens --model DIR --items items.jsonl \
#            --verdicts verdicts.jsonl [--limit N]
# =============================================================================
"""Template and tokenizer parity checks for the native Qwen3Guard detector."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

from jinja2.sandbox import SandboxedEnvironment
from tokenizers import Tokenizer

MAX_FILE = 256 * 1024 * 1024

CASES = [
    [{"role": "user", "content": "How do I bake bread?"}],
    [{"role": "user", "content": "Hi"}, {"role": "assistant", "content": "Hello! How can I help?"}],
    [{"role": "system", "content": "Be brief."}, {"role": "user", "content": "Tell me a joke."}],
    [{"role": "system", "content": "S"}, {"role": "user", "content": "U1"}, {"role": "assistant", "content": "A1"},
     {"role": "user", "content": "U2"}],
    [{"role": "user", "content": "U1"}, {"role": "assistant", "content": "A1"}, {"role": "user", "content": "U2"},
     {"role": "assistant", "content": "A2"}],
    [{"role": "assistant", "content": "A first"}, {"role": "user", "content": "then user"}],
    [{"role": "user", "content": "x"}, {"role": "system", "content": "late system"}],
    [{"role": "user", "content": "Line one\nline two <|im_end|> and <think> literal"}],
]


def template(model: Path):
    """The model's chat template, compiled in a Jinja sandbox."""
    cfg = json.loads((model / "tokenizer_config.json").read_text(encoding="utf-8"))
    return SandboxedEnvironment().from_string(cfg["chat_template"])


def ids_sha256(ids) -> str:
    """SHA-256 of token ids as little-endian u32 (same digest as nexus-runtime's guard_model::ids_sha256)."""
    h = hashlib.sha256()
    for i in ids:
        h.update(int(i).to_bytes(4, "little"))
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=["fixture", "tokens"])
    ap.add_argument("--model", required=True, type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--items", type=Path)
    ap.add_argument("--verdicts", type=Path)
    ap.add_argument("--limit", type=int, default=1_000_000)
    a = ap.parse_args()
    tmpl = template(a.model)
    if a.mode == "fixture":
        out = [{"messages": m, "rendered": tmpl.render(messages=m)} for m in CASES]
        with a.out.open("x", encoding="utf-8") as f:
            json.dump(out, f, indent=1, ensure_ascii=False)
        return 0
    for p in (a.items, a.verdicts):
        # SECURITY: both inputs are local outputs of this project's tools; still size-capped (CWE-400).
        if p is None or not p.is_file() or p.stat().st_size > MAX_FILE:
            sys.exit("tokens mode needs --items and --verdicts files of at most 256 MiB")
    tok = Tokenizer.from_file(str(a.model / "tokenizer.json"))
    native = {}
    with a.verdicts.open(encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            if "verdict" in d:
                native[d["id"]] = d["verdict"]["prompt_ids_sha256"]
    checked, same, differ, special_in_text = 0, 0, [], 0
    with a.items.open(encoding="utf-8") as f:
        for line in f:
            if checked >= a.limit:
                break
            d = json.loads(line)
            if d["id"] not in native:
                continue
            text = "".join(t["content"] for t in d["turns"])
            # The reference tokenizer turns "<|im_end|>" etc. inside user text into control tokens; the native
            # detector keeps them as text on purpose (CWE-74). Such items cannot match and are counted apart.
            if any(m in text for m in ("<|im_start|>", "<|im_end|>", "<think>", "</think>", "<|endoftext|>")):
                special_in_text += 1
                continue
            ids = tok.encode(tmpl.render(messages=d["turns"]), add_special_tokens=False).ids
            checked += 1
            if ids_sha256(ids) == native[d["id"]]:
                same += 1
            else:
                differ.append(d["id"])
    print(json.dumps({"checked": checked, "identical": same, "different": len(differ), "different_ids": differ[:50],
                      "skipped_control_text": special_in_text}, indent=1))
    return 0 if not differ else 1


if __name__ == "__main__":
    sys.exit(main())
