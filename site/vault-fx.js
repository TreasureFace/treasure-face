/**
 * TreasureFace Vault FX — zero-dependency progressive enhancement.
 * Pure DOM APIs only: textContent, createElement, replaceChildren, classList.
 * All CLI console outputs are labeled synthetic local rehearsal fixtures.
 */

const REDUCED_MOTION =
  typeof window !== "undefined" &&
  typeof window.matchMedia === "function" &&
  window.matchMedia("(prefers-reduced-motion: reduce)").matches;

const VAULT_MODES = {
  pack: {
    id: "pack",
    tabShort: "Pack",
    tabLabel: "01 Pack & Parity",
    command: "tface pack ./fixture-archive --profile openface-v1.1",
    stripNote: "Deterministic BEP-52 pack + M14′ Cauchy parity · local synthetic fixture",
    headerTag: "REHEARSAL 01 · CANONICAL PACK & PARITY",
    lines: [
      { kind: "meta", key: "INPUT", val: "3 files · 286,214 B (model/weights.bin, tokenizer.json, README.md)" },
      { kind: "meta", key: "PROFILE", val: "openface-v1.1 · hybrid v1+v2 · byte-identical across packers" },
      { kind: "teal", key: "BTIH", val: "613164a24fc5d10a8eb7814115b3d82a8b4c8e37" },
      { kind: "teal", key: "BTMH", val: "1220bce932127c981e7d1b055e65c9d626bc168b34c85e6bed0e7b74d8feac6195b8" },
      { kind: "brass", key: "PARITY", val: "4 systematic + 4 M14′ Cauchy parity pieces (mid-tier target: 10+3)" },
      { kind: "ok", key: "STATUS", val: "FIXTURE VERIFIED · 0 network calls · deterministic local output" },
    ],
  },
  probe: {
    id: "probe",
    tabShort: "Probe",
    tabLabel: "02 Verify CLAIM",
    command: "tface probe verify-claim ./fixtures/claim-sample.json",
    stripNote: "Drand quicknet round 100000 · 40-challenge verification check · local fixture",
    headerTag: "REHEARSAL 02 · CLAIM & DRAND SCHEDULE",
    lines: [
      { kind: "meta", key: "BEACON", val: "drand quicknet · round 100000 · 2023-08-27T02:29:24Z" },
      { kind: "teal", key: "SEED", val: "81e264f1ef3f8bb9ffacffa8c28ec64b59717e3c127998934b08a3883d95813b" },
      { kind: "meta", key: "SCHEDULE", val: "32 sweep + 8 spot = 40 unpredictable block checks · 5s window" },
      { kind: "brass", key: "CLAIM", val: "kind:32031 signature check required before payment builder accepts" },
      { kind: "meta", key: "BUDGET", val: "probe traffic capped <= 0.2 GB per archive-month" },
      { kind: "ok", key: "STATUS", val: "SYNTHETIC REPLAY 40/40 · no live relay event or real npub" },
    ],
  },
  lazarus: {
    id: "lazarus",
    tabShort: "Lazarus",
    tabLabel: "03 Lazarus Drill",
    command:
      "tface lazarus restore --state ./g4.json --source-dir ./src --replica-a ./a --replica-b ./b --key-file ./key --staging-parent ./stage",
    stripNote: "G4 local cold-vault drill · 2 encrypted replicas · byte-identical restore",
    headerTag: "REHEARSAL 03 · D44 COLD-VAULT RESCUE DRILL",
    lines: [
      { kind: "meta", key: "GATE", val: "3-ASN 404/410 DEAD trigger · 401/403/451 review latches stay blocked" },
      { kind: "meta", key: "VAULT", val: "2 encrypted LocalStore replicas · 524,358 B · distinct providers/ASNs" },
      { kind: "brass", key: "ERASURE", val: "2 of 4 systematic pieces erased -> rebuilt from surviving + parity" },
      { kind: "teal", key: "STAGING", val: "mode 0o700 · byte-identical btih, btmh, and per-file pieces_root" },
      { kind: "meta", key: "SLA", val: "M12 allows 4 included wakes/slab-year · $0 rescue jackpot" },
      { kind: "ok", key: "STATUS", val: "G4 LOCAL DRILL PASSED · not live G5 custody" },
    ],
  },
  pay: {
    id: "pay",
    tabShort: "Pay Dry-Run",
    tabLabel: "04 Quarterly Pay",
    command:
      "tface pay --claims ./claims.json --facts ./facts.json --policy ./policy.json --xmr-rate-usd 200 --dry-run",
    stripNote: "Direct quarterly arrears dry-run · 90% proof floor · 0 bps protocol rake",
    headerTag: "REHEARSAL 04 · DIRECT ARREARS DRY-RUN",
    lines: [
      { kind: "meta", key: "MODE", val: "--dry-run enforced · offline payment instruction only (0 broadcast)" },
      { kind: "meta", key: "FLOOR", val: "exact >= 90% passing rounds · 89/100 rounds yields $0 payout" },
      { kind: "brass", key: "MIN_OUT", val: "$0.02 (20,000 micro-USD) · no dust · no carry-over IOU balance" },
      { kind: "teal", key: "BATCH", val: "max 15 payees per tx · direct sponsor-to-operator settlement" },
      { kind: "meta", key: "RAKE", val: "0 bps protocol fee · Monero default, Lightning opt-in" },
      { kind: "ok", key: "STATUS", val: "INSTRUCTION READY · funded targets met, or funding stops" },
    ],
  },
};

function setupVisibilityPause() {
  const root = document.documentElement;
  const sync = () => {
    if (document.hidden) {
      root.setAttribute("data-page-hidden", "true");
    } else {
      root.removeAttribute("data-page-hidden");
    }
  };
  document.addEventListener("visibilitychange", sync, { passive: true });
  sync();
}

function fallbackCopyText(text) {
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.left = "-9999px";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  area.remove();
  return ok;
}

async function copyText(text) {
  if (
    typeof navigator !== "undefined" &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === "function"
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return fallbackCopyText(text);
    }
  }
  return fallbackCopyText(text);
}

function bindCopyButton(button, getText) {
  if (!button) return;
  const defaultLabel = button.dataset.label || button.textContent.trim() || "Copy";
  button.dataset.label = defaultLabel;
  let timer = 0;

  button.addEventListener("click", async () => {
    const value = getText();
    const ok = await copyText(value);
    if (timer) window.clearTimeout(timer);
    button.classList.remove("is-copied", "is-copy-failed");
    // Force reflow so stepped flash replays cleanly on rapid clicks.
    void button.offsetWidth;
    if (ok) {
      button.classList.add("is-copied");
      button.textContent = "COPIED ✓";
    } else {
      button.classList.add("is-copy-failed");
      button.textContent = "SELECT TEXT";
    }
    timer = window.setTimeout(() => {
      button.classList.remove("is-copied", "is-copy-failed");
      button.textContent = defaultLabel;
      timer = 0;
    }, 1250);
  });
}

function wireArrowKeys(tabs, activate) {
  const modeKeys = { ArrowRight: 1, ArrowLeft: -1 };
  tabs.forEach((tab, index) => {
    tab.addEventListener("keydown", (event) => {
      let next = -1;
      if (event.key in modeKeys) next = (index + modeKeys[event.key] + tabs.length) % tabs.length;
      else if (event.key === "Home") next = 0;
      else if (event.key === "End") next = tabs.length - 1;
      if (next < 0) return;
      event.preventDefault();
      tabs[next].focus();
      activate(tabs[next].dataset.vaultMode || "pack");
    });
  });
}

function renderConsoleLines(container, lines) {
  const fragment = document.createDocumentFragment();
  lines.forEach((entry, index) => {
    const row = document.createElement("div");
    row.className = `vault-out-line vault-out-${entry.kind}`;
    row.style.setProperty("--line-i", String(index));

    const key = document.createElement("span");
    key.className = "vault-out-key";
    key.textContent = entry.key;

    const sep = document.createElement("span");
    sep.className = "vault-out-sep";
    sep.textContent = "::";

    const val = document.createElement("span");
    val.className = "vault-out-val";
    val.textContent = entry.val;

    row.append(key, sep, val);
    fragment.appendChild(row);
  });
  container.replaceChildren(fragment);
}

function wireVaultWidget(selector, onActivate) {
  const root = document.querySelector(selector);
  if (!root) return;
  const tabs = Array.from(root.querySelectorAll("[data-vault-mode]"));
  const cmdEl = root.querySelector("[data-vault-cmd]");
  const copyBtn = root.querySelector("[data-vault-copy]");
  let activeMode = "pack";

  const activate = (modeId) => {
    const mode = VAULT_MODES[modeId];
    if (!mode) return;
    activeMode = mode.id;
    tabs.forEach((tab) => {
      const selected = tab.dataset.vaultMode === activeMode;
      tab.setAttribute("aria-selected", selected ? "true" : "false");
      tab.setAttribute("tabindex", selected ? "0" : "-1");
    });
    if (cmdEl) cmdEl.textContent = mode.command;
    onActivate(root, mode);
  };

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => activate(tab.dataset.vaultMode || "pack"));
  });
  wireArrowKeys(tabs, activate);
  bindCopyButton(copyBtn, () => (VAULT_MODES[activeMode] || VAULT_MODES.pack).command);
  activate(activeMode);
}

function setupVaultStrip() {
  wireVaultWidget("[data-vault-strip]", (root, mode) => {
    const noteEl = root.querySelector("[data-vault-note]");
    if (noteEl) noteEl.textContent = mode.stripNote;
  });
}

function setupVaultConsole() {
  wireVaultWidget("[data-vault-console]", (root, mode) => {
    const tagEl = root.querySelector("[data-vault-tag]");
    const outEl = root.querySelector("[data-vault-output]");
    if (tagEl) tagEl.textContent = mode.headerTag;
    if (!outEl) return;
    renderConsoleLines(outEl, mode.lines);
    if (!REDUCED_MOTION) {
      outEl.classList.remove("is-stepping");
      void outEl.offsetWidth;
      outEl.classList.add("is-stepping");
    }
  });
}

function setupScrollReveals() {
  if (REDUCED_MOTION || typeof window.IntersectionObserver !== "function") {
    return;
  }

  const selector = [
    ".stat",
    ".tier-card",
    ".step-card",
    ".track-card",
    ".tour-card",
    ".glossary-item",
    ".eco-node",
    ".eco-packing",
    ".vault-console",
    ".vault-strip",
  ].join(", ");

  const targets = Array.from(document.querySelectorAll(selector));
  if (targets.length === 0) return;

  const viewportCutoff = window.innerHeight * 0.96;
  const pending = [];

  targets.forEach((el, idx) => {
    const rect = el.getBoundingClientRect();
    if (rect.top < viewportCutoff) {
      el.classList.add("tf-revealed");
      return;
    }
    el.setAttribute("data-tf-reveal", "pending");
    el.style.setProperty("--tf-delay", `${(idx % 6) * 55}ms`);
    pending.push(el);
  });

  if (pending.length === 0) return;

  document.documentElement.classList.add("tf-reveal-ready");

  const observer = new window.IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        const target = entry.target;
        target.setAttribute("data-tf-reveal", "shown");
        target.classList.add("tf-revealed");
        observer.unobserve(target);
        const delayMs = parseInt(target.style.getPropertyValue("--tf-delay"), 10) || 0;
        window.setTimeout(() => {
          target.removeAttribute("data-tf-reveal");
          target.style.removeProperty("--tf-delay");
        }, delayMs + 600);
      });
    },
    { threshold: 0.08, rootMargin: "0px 0px -24px 0px" },
  );

  pending.forEach((el) => observer.observe(el));
}

function initVaultFx() {
  setupVisibilityPause();
  setupVaultStrip();
  setupVaultConsole();
  setupScrollReveals();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initVaultFx, { once: true });
} else {
  initVaultFx();
}
