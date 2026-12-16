# PirateFace packing cross-check vectors

Source inspected: `github.com/pirateface/pirateface_cli` (`PACKING_SPEC.md`,
v1.1) and live torrents from `https://api.pirateface.co/api/torrents/<btih>.torrent`.

## Canonical Packing Standard v1.1

- **Piece-length schedule:** same integer curve as OpenFace v1.1:
  `exp=18; while exp<26 and S>2000*(1<<exp): exp++; while exp<28 and S>57000*(1<<exp): exp++; L=1<<exp`,
  range `256 KiB`–`256 MiB`.
- **`info` dictionary:** six keys, sorted: `file tree`, `files`,
  `meta version` (2), `name`, `piece length`, `pieces`. Hybrid v1+v2 even for
  a single file; no torrent root `piece layers` entry needed for single-file
  vectors unless a file exceeds `L`.
- **Root name v1.1:** `<org>--<repo>@<commit_12>` (e.g.
  `unsloth--Qwen4-35B-A3B-GGUF@3ef64303abd0`).
- **Padding conventions observed live:**
  - **bare:** `[".pad", "<pad_len>"]` — `DeepNarra/Paham`.
  - **indexed:** `[".pad", "<1-based-index>-<pad_len>"]` — `unsloth/Qwen4-35B-A3B-GGUF`.

## Live torrent vectors

| Vector | Repo@commit | Piece length | Total bytes | Files / pads (v1 stream) | `btih` | `btmh` |
|---|---|---:|---:|---:|---|---|
| `paham.json` | `DeepNarra/Paham@3e22aa0741b856d64e3276538d9822e8550a5c16` | 256 KiB (`262144`) | 21,118,717 | 9 / 9 (88 pieces) | `c7675652631519ca0ef73ae9b76d459ef8edc9a9` | `1220b6f5d19e7cc1838941b37126347519651e062cc0e8cfa065bd1e6f4b82be6caf` |
| `qwen4-35b-a3b-gguf.json` | `unsloth/Qwen4-35B-A3B-GGUF@3ef64303abd0e81681d257437fc35d1ab0d49519` | 64 MiB (`67108864`) | 992,164,357,110 | 61 / 61 (14,811 pieces) | `235f158a6f230d3447e7b7563e952997c712fccb` | `12209c770b7552f2467ec226a9ed9322bb1ef2cd80ca50268a5377634e11ef8bd4b9` |

Notes: `DeepNarra/Paham` is the bare-pad v1.0 live swarm (root name `Paham`,
9 files + 9 bare pads). `unsloth/Qwen4-35B-A3B-GGUF` is the indexed-pad live
swarm (root name `Qwen4-35B-A3B-GGUF`, 61 files + 61 indexed pads, v1.1
piece-length schedule at 64 MiB). Both are hybrid 6-key `info` dictionaries;
`piece_count_v1_stream = ceil(sum(files + pads) / L)`.

## Offline v1.1 golden vector

`v1.1-golden.json` records the shared OpenFace/PirateFace v1.1 golden vector
(`a/b = "x"*16385`, `a.txt = "hello"`): 477-byte `info`, `.pad/1-245759` and
`.pad/2-262139`, `btih = 74315edc8eadb7c1473b4d10134190175f932a36`,
`btmh = d0ec013e7d72f63c5e181f81e1d0defffdb2a0343fb1d72621c678af412d0815`,
plus the single-file no-pad golden vector. OpenFace v1.1 reproduces the same
hashes as PirateFace v1.1 for this vector.
