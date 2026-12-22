#!/usr/bin/env python3
"""NXDB-41 real adapter-routing set from the public Civitai API (no login, no downloads of weights).

Purpose: builds a labelled prompt set for `imagegen::AdapterTable` routing: for each safe-for-work LoRA the
creator's own name, trigger words and tags (what a store registers as keywords) and the prompts of the creator's
own sample images for that version (the label is the LoRA). Base-model sample prompts (checkpoints, no LoRA) are
collected as negatives: a router should pick nothing for them.

Inputs: the Civitai public REST API (https://civitai.com/api/v1). Output: one JSON file (scratch, NOT committed:
it holds third-party prompt text; only counts and scores go into docs/research).

Security:
  - Network input is untrusted: parsed with json (no eval/pickle), every field type- and length-checked, text cut
    to 2,000 chars, control characters dropped (CWE-20, CWE-117).
  - Safe content only: models with `nsfw` true or images with nsfwLevel > 1 are skipped; the API is also asked for
    nsfw=false. Nothing is printed except counts (no prompts in logs, CWE-532).
  - Bounded: page and item caps, 20 s timeouts, 1 request per 0.5 s (polite use, CWE-400).
  - TLS verification stays on (default urllib context, proxy CA from the environment).
Dependencies: Python 3 standard library only.
Usage: python3 -I nxdb41_civitai_set.py OUT.json [--loras 40] [--bases 8] [--per 6]
"""
import argparse
import json
import re
import sys
import time
import urllib.parse
import urllib.request

API = "https://civitai.com/api/v1"
CTRL = re.compile(r"[\x00-\x1f\x7f]")


def get(path, params):
    """GET one API page as JSON (bounded, polite)."""
    url = f"{API}/{path}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(url, headers={"User-Agent": "nxdb-research/1"})
    with urllib.request.urlopen(req, timeout=20) as r:  # SECURITY: default TLS verification
        body = r.read(8 << 20)  # SECURITY: CWE-400 cap
    time.sleep(0.5)
    return json.loads(body)


def clean(s, n=2000):
    """Type-checked, control-free, length-capped text (CWE-20/117)."""
    return CTRL.sub(" ", s)[:n].strip() if isinstance(s, str) else ""


def sfw(v):
    """True for the API's safe level, numeric (1) or named ("None"); anything else is skipped."""
    return v in (None, 0, 1, "None", False)


def sample_prompts(version_id, per):
    """Prompts of the creator's own SFW sample images for one model version."""
    out = []
    try:
        d = get("images", {"modelVersionId": version_id, "limit": 40, "nsfw": "None", "withMeta": "true", "sort": "Most Reactions"})
    except Exception:
        return out
    for im in d.get("items", []):
        if not isinstance(im, dict) or not sfw(im.get("nsfwLevel")) or not sfw(im.get("nsfw")):
            continue
        meta = im.get("meta") if isinstance(im.get("meta"), dict) else {}
        p = clean(meta.get("prompt"))
        if len(p) >= 10 and p not in out:
            out.append(p)
        if len(out) >= per:
            break
    return out


def models(kind, want, per):
    """`want` SFW models of `kind` (LORA or Checkpoint) with at least 2 sample prompts each."""
    got, cursor = [], None
    for _ in range(30):
        params = {"types": kind, "limit": 50, "sort": "Most Downloaded", "nsfw": "false"}
        if cursor:
            params["cursor"] = cursor
        d = get("models", params)
        for m in d.get("items", []):
            # SECURITY: model nsfwLevel is a bit mask of its images' levels; 1 = every image rated PG. Only those are used.
            if not isinstance(m, dict) or m.get("nsfw") or m.get("nsfwLevel") != 1:
                continue
            vs = [v for v in m.get("modelVersions", []) if isinstance(v, dict)]
            if not vs:
                continue
            v = vs[0]
            prompts = sample_prompts(v.get("id"), per)
            if len(prompts) < 2:
                continue
            got.append({
                "name": clean(m.get("name"), 120),
                "tags": [clean(t, 40) for t in (m.get("tags") or [])[:16] if isinstance(t, str)],
                "trained_words": [clean(t, 120) for t in (v.get("trainedWords") or [])[:16] if isinstance(t, str)],
                "base_model": clean(v.get("baseModel"), 40),
                "prompts": prompts,
            })
            print(f"{kind}: {len(got)}/{want}", file=sys.stderr)
            if len(got) >= want:
                return got
        cursor = (d.get("metadata") or {}).get("nextCursor")
        if not cursor:
            break
    return got


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--loras", type=int, default=40)
    ap.add_argument("--bases", type=int, default=8)
    ap.add_argument("--per", type=int, default=6)
    a = ap.parse_args()
    a.loras, a.bases, a.per = min(a.loras, 200), min(a.bases, 50), min(a.per, 20)
    data = {"source": "civitai public API", "fetched_unix": int(time.time()),
            "loras": models("LORA", a.loras, a.per), "bases": models("Checkpoint", a.bases, a.per)}
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(data, f)
    print(f"loras {len(data['loras'])} bases {len(data['bases'])}", file=sys.stderr)


if __name__ == "__main__":
    main()
