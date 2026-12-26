#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/make_table_fixtures.py
# Purpose: writes the small Parquet files that the tests of `nxdb view` read (crates/nxdb/tests/data/table/*.parquet),
#          and `parquet.expected`: the rows as text, made from the same Python values, so the Rust reader is compared
#          with Arrow and not with itself. Run it by hand only when a case is added; the files are committed.
# Inputs:  the output folder (first argument).
# Outputs: snappy, zstd-v2, plain, rowgroups (same rows, stored in different ways), gzip and nested (must be refused).
# Security: writes only its own file names into the folder given; no network, no shell (NIST AC-6).
# Dependencies: pyarrow 27.0.0 in a throw-away virtual environment (test tool only, never shipped).
# Usage:   python3 -I scripts/bench/make_table_fixtures.py crates/nxdb/tests/data/table
# =============================================================================
"""Make the Parquet fixtures of the table tests."""

import sys
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

N = 40


def value(fn, i: int, every: int):
    """`fn(i)`, or None in every `every`-th row, so optional columns have gaps."""
    return None if i % every == every - 1 else fn(i)


def columns() -> dict:
    """The columns: name -> (Arrow type, values, how a value is written as text)."""
    utc = timezone.utc
    iso = lambda t: t.isoformat().replace("+00:00", "Z")
    return {
        "host": (pa.string(), [f"h|{i % 3}" for i in range(N)], lambda v: v.replace("|", "\\|")),
        "small": (pa.int32(), [value(lambda i: i * 7 - 90, i, 5) for i in range(N)], str),
        "large": (pa.int64(), [i * 10**15 - 5 for i in range(N)], str),
        "count": (pa.uint32(), [2**32 - 1 - i for i in range(N)], str),
        "ratio": (pa.float64(), [value(lambda i: i / 8, i, 7) for i in range(N)], lambda v: f"{v:.3f}"),
        "rate": (pa.float32(), [i * 0.5 for i in range(N)], lambda v: f"{v:.1f}"),
        "price": (pa.decimal128(12, 2), [Decimal(i * 5 - 60) / 100 for i in range(N)], lambda v: f"{v:.2f}"),
        "ok": (pa.bool_(), [value(lambda i: i % 3 == 0, i, 11) for i in range(N)], lambda v: str(v).lower()),
        "day": (pa.date32(), [date(1969, 12, 20 + i % 12) for i in range(N)], str),
        "at": (pa.timestamp("ms", tz="UTC"), [datetime(2024, 2, 29, 23, i, tzinfo=utc) for i in range(N)], iso),
    }


def main() -> int:
    """Write every fixture into the folder named on the command line."""
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_dir():
        print("usage: make_table_fixtures.py EXISTING-FOLDER", file=sys.stderr)
        return 2
    out = Path(sys.argv[1])
    cols = columns()
    table = pa.table({k: pa.array(v, type=t) for k, (t, v, _) in cols.items()})
    pq.write_table(table, out / "snappy.parquet", compression="snappy")
    pq.write_table(table, out / "zstd-v2.parquet", compression="zstd", data_page_version="2.0",
                   version="2.6", column_encoding=None, use_dictionary=["host", "small"])
    pq.write_table(table, out / "plain.parquet", compression="none", use_dictionary=False)
    pq.write_table(table, out / "rowgroups.parquet", compression="snappy", row_group_size=13, data_page_size=64)
    pq.write_table(table.select(["host"]), out / "gzip.parquet", compression="gzip")
    pq.write_table(pa.table({"a": [[1, 2], [3]]}), out / "nested.parquet")
    lines = []
    for i in range(N):
        cells = [("" if v[i] is None else text(v[i])) for (_, v, text) in cols.values()]
        lines.append(",".join(cells) + "\n")
    (out / "parquet.expected").write_text("".join(lines), encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
