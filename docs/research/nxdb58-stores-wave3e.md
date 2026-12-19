# NXDB-58.25: the document twin against nexus-embodb

Date 2026-12-19. Row NXDB-58.25 ([feature page](../features/body-doctwin.md)). Same `stores` bench as the earlier wave 3
parts (`--only doctwin`), seeds 59-61, release build, 4-core cloud container. Raw numbers:
[data/nxdb58/stores-wave3e.json](data/nxdb58/stores-wave3e.json).

## Method

Two roots get the same 120 documents: 30 CSV sheets (quoted cells with commas and doubled quotes, CRLF in some),
30 JSON configs (nested values, strings holding `,}`, repeated keys), 30 INI files (sections, comments, repeated
keys) and 30 Markdown notes (heading levels, repeated titles, fenced code with `#` and `---` inside, slides).
Both twins index their root; the stats must be equal. Then 2,000 rounds: outline a random document, read a random
unit, and then either replace it with the hash just read (60 %), try a stale hash (10 %), undo a random earlier
edit (20 %, once there are edits), or let "the person" append a line to the file outside the twin (10 %). Every
outline, unit text, edit result, refusal code and undo answer must be equal; at the end the stats and every
file's bytes must be equal.

## Results

All answers equal on all three seeds: 2,340-2,687 units indexed, 686-711 edits and 65-85 undos, the
every refusal code equal, byte-identical files.

| Operation | NXDB p50 (us) | embodb p50 | NXDB p99 | embodb p99 |
|---|---|---|---|---|
| outline | 15-16 | 71-72 | 681-847 | 1,586-1,823 |
| read one unit | 19-22 | 33-35 | 267-320 | 117-137 |
| replace one unit | 734-831 | 1,860-2,073 | 4,964-5,337 | 4,716-5,652 |

Index of all 120 documents: NXDB 34.0-36.0 ms vs embodb 104.1-118.2 ms. Folder bytes: NXDB
6.41-6.86 MB vs embodb 0.66-0.73 MB.

## Reading

* Outlines are 4-5x faster and replaces 2.5x faster at p50: one body record per document against SQLite rows per
  unit, and the outline sorts a list already in memory.
* Single-unit reads: the first version kept every unit list as a kept file and decoded the stored record through
  `serde_json::Value` several times per read (52-58 us p50 vs embodb's 35-38). Unit lists up to 12 KiB now live in
  the record, and reads decode the stored text directly (new `Records::get_text`): 19-22 us p50.
* Read p99 is above embodb's: a read right after an outside edit re-indexes the document, and the body syncs every
  journal record (`sync_data`) where embodb's WAL commit does not wait for the disk. That is a durability choice,
  kept.
* Disk is the open gap again (every re-index journals the unit list; old list files wait for `files_gc`).
