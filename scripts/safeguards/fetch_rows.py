"""scripts/safeguards/fetch_rows.py -- NXDB-9f: fetch a spread sample of a public Hugging Face dataset as JSON lines.

Purpose: `nxdb safeguards data` measures the refusal share of a dataset sample. This script fetches that sample
through the public dataset viewer API (datasets-server.huggingface.co /rows), in `--pages` pages of up to 100 rows
spread evenly over the split, so a sample is not just the first rows. Output: one JSON object (the row) per line.

Inputs: --dataset ORG/NAME, --config (default `default`), --split (default `train`), --pages N (1..100), --out FILE.
Output: JSON lines; a summary (rows, total rows, offsets) on stderr.

Security: HTTPS only to the fixed host; dataset/config/split names allow-listed before they enter the URL and are
URL-encoded (CWE-20, CWE-918); responses capped at 16 MiB each and parsed as JSON only (no pickle/eval, CWE-502);
the output file must not exist (no overwrite, CWE-73); rows can contain harmful text (red-team sets): keep the file in
a scratch folder, never commit it, and use it only to measure (see docs/research/perspectives/09-safety-guards.md).

Run: python3 -I scripts/safeguards/fetch_rows.py --dataset Anthropic/hh-rlhf --pages 20 --out /tmp/x/hh.jsonl
"""
import argparse
import json
import re
import sys
import time
import urllib.parse
import urllib.request

HOST = "https://datasets-server.huggingface.co"
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}(/[A-Za-z0-9][A-Za-z0-9._-]{0,95})?$")
CAP = 16 << 20


def get(path: str, params: dict) -> dict:
    url = f"{HOST}{path}?{urllib.parse.urlencode(params)}"
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "nxdb-safeguards"}),
                                        timeout=60) as r:
                body = r.read(CAP + 1)
            if len(body) > CAP:
                raise RuntimeError("response over 16 MiB")
            return json.loads(body)
        except (OSError, ValueError) as e:  # network or JSON error: retry with backoff
            if attempt == 3:
                raise RuntimeError(f"request failed: {type(e).__name__}") from None
            time.sleep(2 ** attempt)
    raise RuntimeError("unreachable")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--config", default="default")
    ap.add_argument("--split", default="train")
    ap.add_argument("--pages", type=int, default=20)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    for v in (a.dataset, a.config, a.split):
        if not NAME.match(v):
            ap.error("dataset, config and split must be plain hub names")
    if not 1 <= a.pages <= 100:
        ap.error("--pages must be 1..100")
    first = get("/rows", {"dataset": a.dataset, "config": a.config, "split": a.split, "offset": 0, "length": 1})
    total = int(first.get("num_rows_total", 0))
    if total <= 0:
        raise SystemExit("dataset has no rows")
    step = max(total // a.pages, 1)
    offsets = sorted({min(i * step, max(total - 100, 0)) for i in range(a.pages)})
    n = 0
    with open(a.out, "x", encoding="utf-8") as f:
        for off in offsets:
            page = get("/rows", {"dataset": a.dataset, "config": a.config, "split": a.split, "offset": off,
                                 "length": 100})
            for item in page.get("rows", []):
                f.write(json.dumps(item.get("row", {}), ensure_ascii=False) + "\n")
                n += 1
    print(json.dumps({"dataset": a.dataset, "config": a.config, "split": a.split, "rows": n, "total_rows": total,
                      "pages": len(offsets), "offsets": offsets}), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
