# `nxdb share`: several model files, each identical tensor kept once (NXDB-62)

Keeps GGUF and safetensors files in one folder. A file is split at its tensor boundaries; a part that the store
already holds is not written again. Any added file can be rebuilt bit for bit. The source file is never changed, so
disk is only saved once the copies outside the store are deleted.

```
nxdb share add <store> <model-id> <model.gguf|model.safetensors>
nxdb share list <store>
nxdb share export <store> <model-id> <new-model-file>
nxdb share remove <store> <model-id>
```

Runs as a normal user. No options, no environment variables.

| Word | Meaning |
|---|---|
| `<store>` | Folder of the shared store. `add` creates it; the other commands refuse a folder that is not one |
| `<model-id>` | 1 to 128 of `A-Z a-z 0-9 . _ : -`. An id already in the store is refused: remove it first |
| `<model-file>` | A GGUF (version 2 or 3) or safetensors file. It is read in chunks, never loaded whole |
| `<new-model-file>` | Where to rebuild the file. It must not exist |

Output is one JSON object. `add`: `total_bytes`, `stored_new_bytes`, `deduplicated_bytes`, `unique_blobs`. `list`:
each model, `model_bytes` (what the files add up to) and `stored_bytes` (what is held). `export`: `bytes`,
`verified`. `remove`: `removed_blobs`, `reclaimed_bytes`, `remaining_blobs`. Exit codes: 0 done, 1 failed, 2 wrong
usage.

## Example

```
nxdb share add ~/models-store coder-q4 coder-q4_k_m.gguf
nxdb share add ~/models-store coder-q8 coder-q8_0.gguf
nxdb share list ~/models-store
nxdb share export ~/models-store coder-q8 /tmp/coder-q8_0.gguf
```

## What it saves

It saves only tensors that are byte-identical: several quantisations of one model share their unquantised or
equally quantised tensors (20 % on the family measured in
[research/nxdb62-shared-tensors.md](../research/nxdb62-shared-tensors.md)); a fine-tune that changed every weight
shares nothing.

## Security

* Model files are untrusted: the bounded GGUF and safetensors readers check counts, offsets and overlaps (CWE-20,
  CWE-787). Ids are allow-listed (CWE-117).
* Every blob is re-hashed before it is shared again and while it is read back, and a rebuilt file is published only
  when its SHA-256 equals that of the added file (NIST SI-7, CWE-345). Nothing existing is overwritten (CWE-59).
* One writer at a time (`share.lock`, an OS advisory lock). `remove` saves the index before it deletes, and deletes
  only files named like a blob of the store (CWE-367, CWE-73).
* The store is as private as its folder: it holds the model files' bytes unencrypted.

## Limits

* `export` and `remove` hold the lock while they work, so another writer waits up to 5 s and then gives up.
* Split GGUF files are added one by one; export each under its own name.
* A crash during `add` can leave blobs no model uses. The next `remove` deletes them.
