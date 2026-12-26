# Converting public model formats (`nxdb convert`)

Every model file can be put into an NXDB partition and rebuilt byte for byte. Nothing is turned away.

| Format | Mode | What becomes a segment |
|---|---|---|
| GGUF | tensor-aware | each tensor (existing `gguf` module) |
| safetensors | tensor-aware | each tensor, plus header, gaps, tail |
| ONNX | tensor-aware | each embedded initialiser of 4 KiB or more (protobuf framing only) |
| PyTorch zip (`.pt`, `.pth`, `.bin`) | tensor-aware | each stored zip entry of 4 KiB or more except `*.pkl` |
| Model folder (diffusers / Hugging Face) | tensor-aware / mixed | splits safetensors/ONNX/PyTorch zip files per tensor; configs and other files stored as verified segments |
| `.dbrt` | tensor-aware | each tensor extent in the DBRT header |
| `.nexus` v1 | tensor-aware | each tensor entry in the NEXUS manifest |
| `.nxm` v2 | tensor-aware | each non-empty segment (`seg0_superblock` .. `seg7_cow_episodic_adapter_ring`) |
| TFLite | tensor-aware | each FlatBuffer `Buffer.data` of 4 KiB or more |
| Old pickles, unknown | stored whole | one `raw/file` segment |

Stored whole means archived and verified, not yet split per tensor. A file whose framing does not parse (hostile or
truncated) is also stored whole, never refused.

## Commands
```
nxdb convert detect <file>              # format name from the bytes
nxdb convert import <file> <out.nxdbp>  # detect, split, store
nxdb convert export <in.nxdbp> <file>   # rebuild; deleted again if its SHA-256 differs from the source
nxdb convert tensor <in.nxdbp> <name>   # one tensor's bytes to stdout (verified chunks only)
```
`export` and `tensor` also read the partitions that the image and adapter stores make
([image-vision-stores.md](image-vision-stores.md)); those name a tensor's segment `t/<name>`, `convert import` names it `tensor/<name>`. The
stores themselves take only their own layout: rebuild the file with `convert export` and import that. A tensor whose name
cannot be a segment name (a space, for example) is found by its real name.

Export never overwrites. Tensor names for zip entries use `:` for `/` (`a/data/0` is `a:data:0`).

## Safety
The model file is untrusted. Pickle streams are never unpickled, ONNX graphs and operators are never interpreted, and
no file is executed. Only the safetensors JSON header, ONNX/zip framing lengths are read, all bounds-checked.
