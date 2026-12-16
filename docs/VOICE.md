# TreasureFace Voice & Framing Guide

**Version 1.0.0 · Grounded in Spec v3.0.4 §0.4, §4, §7 & `D39`**

> **The governing rule (`D39`):** *Keep the nouns, police the verbs.*

Every README, Field Guide page, Sponsor Kit card, release note, CLI message, and social post for TreasureFace follows this guide. It exists to prevent accidental Rule 5 violations and keep our public claims narrower than—or equal to—what the tests actually prove.

---

## 1. The Rule: Keep the Nouns, Police the Verbs

TreasureFace borrows conservation and folklore vocabulary because it makes archive health legible at a glance. Those names describe the **measured condition of the corpus**—a fact—not the power of the protocol.

### Nouns You May Keep
- **TreasureFace** (`tface`, `tf-*`) — never `CypherFace` in forward-facing copy (`D40`).
- **Extinction Detector** — the classifier measuring live seeder health.
- **The four-tier ladder (`D42`):** `DEAD`, `ENDANGERED`, `VULNERABLE`, `IMMORTAL`.
- **Lazarus** (`tf-lazarus`) — cold-storage vault and restoration layer.
- **Tombstone** — factual public record that an archive went unavailable or lost quorum.
- **Arsonist–Firefighter** — name of the economic failure mode solved by removing rescue jackpots.

### Verbs and Claims That Are Banned
Never write a sentence claiming or implying that TreasureFace, its operators, or its software:
- **defeats**, **circumvents**, **overrides**, **bypasses**, or **is immune to** a removal, takedown, policy change, or legal order;
- **guarantees survival**, **guarantees permanence**, or **makes a model impossible to delete**;
- **censorship-proofs** or **uncensors** content;
- **recommends**, **ranks**, **prioritizes**, or **endorses** specific models on the board;
- **holds**, **custodies**, **escrows**, or **pools** sponsor funds.

### Plain Substitutions

| Don't write | Write instead |
|---|---|
| "TreasureFace makes open AI models unstoppable / impossible to remove." | "TreasureFace funds verifiable backups for open-weight models: funded redundancy targets are met, or the funding stops." |
| "This model is now IMMORTAL and preserved forever." | "This archive currently meets the `IMMORTAL` tier threshold (reachable seeders at or above `R* + margin`, across multiple hosts)." |
| "Sponsor the most important endangered models on our priority board." | "Browse open quorum gaps sorted by `btmh`, or load an attributed `kind:30004` curation list to pick archives you want to sponsor." |
| "Donate to the TreasureFace fund / treasury." | "Pay storage operators directly in quarterly arrears—no party holds your money." |
| "Defeats Hugging Face takedowns." | "Reduces single-hub dependency by funding independent, verifiable copies alongside existing mirrors." |
| "Guaranteed 100% uptime via Google Drive." | "Optional cloud-agnostic encrypted cold vaults (`tf-lazarus`) act as personal insurance alongside multi-provider homelab and object-storage hosts." |

---

## 2. The Four-Tier Ladder Lexicon (`D42`)

Whenever the four tiers appear in UI or prose, tie each label to its **operational definition** (never present a tier name as a mood or promise):

| Tier | IUCN Analogue | Plain-English Meaning | Operational Criterion |
|---|---|---|---|
| **`DEAD`** | Extinct in the Wild (EW) | No live copies or webseeds left; exists only in cold backup vaults. | `0` reachable seeders across `N` consecutive multi-ASN rounds AND webseed dead (`404`/`410` verified per `M3`). Triggers `tf-lazarus` restore duty. |
| **`ENDANGERED`** | Critically Endangered / Endangered (CR/EN) | Few live copies remain and shrinking; retainer-eligible. | Reachable seeders below durability threshold `R*` and declining. |
| **`VULNERABLE`** | Vulnerable (VU) | Survives only because a central hub still serves it; retainer-eligible. | `0` reachable P2P seeders while an upstream webseed remains alive. |
| **`IMMORTAL`** | Least Concern (LC) | Currently self-sustaining across independent hosts; **not** paid a retainer. | Reachable seeders `≥ R* + margin` with no single-holder / single-provider dependency. *(Tier name only—never a literal promise of permanence.)* |

---

## 3. Honesty Rules for Numbers & Scope

1. **Date every catalog figure.** Catalog sizes and seeder counts shift daily. Never quote an undated snapshot in public copy; re-fetch or stamp the exact ISO date (`measured YYYY-MM-DD`).
2. **Use decimal TB (`1 TB = 1000 GB`, `M23`).** State the unit and formula when quoting storage economics; if prose disagrees with `tests/quantities.rs`, fix the prose.
3. **Never hide caveats.** Every public proof asset (Lazarus Run, Census Report, `D17` reachability study) includes an explicit **"What this does not prove"** block.
4. **Separate personal insurance and Blossom direct hosting from verified custody (`D44`, `D50`).** Describe `tf-lazarus` cloud vaults honestly (personal zero-retainer insurance is clean and cloud-agnostic; paid consumer-cloud slots are labeled best-effort `C3`), and distinguish operator-trusted Blossom `BUD-07` pinning/egress from `tf-probe`-verified quarterly arrears custody.
5. **No legal or financial advice.** Keep the stance plain, technical, and operational—never pitch the architecture as a legal shield.

---

## 4. Tone Checklist (Before Merging Any Public Copy)

- [ ] Does a non-technical reader understand what is happening in plain English?
- [ ] Are zero banned resistance/permanence/custody verbs present?
- [ ] If `IMMORTAL` appears, is it clearly presented as a thresholded status label?
- [ ] Are board references strictly `btmh`-sorted (with curation attributed to `kind:30004`)?
- [ ] Are all catalog numbers dated, and do economic numbers match `tests/quantities.rs`?
- [ ] Is there zero mention of `CypherFace` except in historical audit links?
