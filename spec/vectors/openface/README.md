# OpenFace packing conformance vectors

Source inspected: `github.com/openface-ai/openface` at commit
`d5d0af3d18a5f46e9475a526c8b1f26dc8b85955` (`spec/CANONICAL_PACKING.md`,
`spec/test_vectors.json`, `spec/verify_packing.py`, `pkg/torrentpack/`).

## Piece-length schedule

`L` is a power of two. Two profiles exist in the live corpus:

- **Legacy v1.0** (2,141 of 2,191 live OpenFace catalog entries; `packing_version` omitted):
  - `S <= 64 MiB` → `256 KiB` (`262144`)
  - `S <= 512 MiB` → `1 MiB`
  - `S <= 4 GiB` → `4 MiB`
  - `S <= 32 GiB` → `8 MiB`
  - `S > 32 GiB` → `16 MiB`
- **Packing Standard v1.1** (50 live entries; default for newly indexed repos):
  - `exp = 18`; `while exp < 26 and S > 2000 * (1 << exp): exp += 1`;
    `while exp < 28 and S > 57000 * (1 << exp): exp += 1`; `L = 1 << exp`.
  - Range `256 KiB`–`256 MiB`; identical curve to PirateFace v1.1.
  - SPEC v3.0.3 §2.2 names the legacy `[256 KiB, 16 MiB]` window as the
    compatibility target; v1.1 extends the ceiling to `256 MiB`.

## Canonical hybrid `info` dictionary

Exactly six keys, bencoded in sorted order (hybrid BEP-3 v1 + BEP-52 v2):

```
file tree, files, meta version (2), name, piece length, pieces
```

`piece layers` lives at the torrent root (outside `info`) for files larger
than one piece. `name` is `<org>--<repo>@<commit_12>` (or
`<model>@<commit_12>` for bare repo IDs; `--<subset>` retained for
partitioned datasets). Files sort lexicographically per path component by raw
UTF-8 bytes; `a/b` precedes `a.txt`.

## BEP-47 padding path convention

- **v1.0 (bare):** non-empty file not a multiple of `L`, only when a later
  non-empty file follows, is followed by `{"attr":"p","length":pad,"path":[".pad","<pad_len>"]}`.
- **v1.1 (indexed):** every non-empty real file in a multi-file torrent
  (including the final one) not a multiple of `L` is followed by
  `{"attr":"p","length":pad,"path":[".pad","<1-based-real-file-index>-<pad_len>"]}`.
  Single-file v1.1 torrents have no `.pad` entries and do not zero-pad the
  final v1 SHA-1 piece.

## Reference vectors (real small permissive repos@commit)

Fetched live from OpenFace (`GET https://openface.co/api/v1/repos/{model|dataset}/{repo_id}/torrent`)
and verified byte-identical to the catalog manifest infohashes with
`spec/verify_packing.py --torrent`. Each JSON records the sorted real file
list, every `.pad` entry, exact `btih` / `btmh`, `L`, piece count, torrent
byte length and SHA-256, and source URL/revision.

| Vector | Repo@commit | License | Total bytes | `L` | Files / pads | `btih` | `btmh` |
|---|---|---|---:|---:|---:|---|---|
| `gsm8k.json` | `openai/gsm8k@740312add88f781978c0658806c59bc2815b9866` | MIT | 5,900,352 | 262,144 | 7 / 6 | `36df2e8ca00b8c5b29126146e2e474184637a1dc` | `12209b05751783629433a3015e0228cb081635dd97e4f2caf8aa8e849f20bb27e74d` |
| `mmlu-pro.json` | `TIGER-Lab/MMLU-Pro@b189ec765aa7ed75c8acfea42df31fdae71f97be` | MIT | 4,207,360 | 262,144 | 7 / 6 | `c796a2c6ae626096aab91bba31ee880922f5bbea` | `1220f65069754f0ded3bccd7299ebc91cab595f68dfd8dce99d6b0e886353a4ec8d4` |
| `qwen-fixed-chat-templates.json` | `froggeric/Qwen-Fixed-Chat-Templates@855bffc49448e299789730ff92c9b8d834d6cc14` | Apache-2.0 | 1,293,713 | 262,144 | 85 / 84 | `cc6ee7ea9752cde7fd77c0f071faf9901fe75486` | `12201f9c0680e2ef72972349a1e324e7123f002954356e3094256f62a3f8978a2453` |

All three live torrents use the legacy v1.0 profile (bare `.pad/<pad_len>`,
`created by: openface/1.0`). v1.1 golden vectors live in the upstream
`spec/test_vectors.json` and are mirrored in `../pirateface/v1.1-golden.json`.
