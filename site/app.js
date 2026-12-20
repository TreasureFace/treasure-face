import {
  MIN_OUTPUT_MICROUSD,
  MAX_PAYEES_PER_TX,
  quarterlyPayoutMicroUsd,
  preflightPilot,
  resolveSubMinimum,
  formatMicroUsd,
} from "./calculator.js";

const STATE = {
  shard: "0",
  shardCache: new Map(),
  rows: [],
  selectedKey: null,
  summary: null,
  lenses: null,
  lazarus: null,
  replayMode: "pass",
};

function byId(id) {
  const element = document.getElementById(id);
  if (!element) {
    throw new Error(`Missing required element #${id}`);
  }
  return element;
}

function optionalById(id) {
  return document.getElementById(id);
}

function createElement(tag, options = {}) {
  const element = document.createElement(tag);
  if (options.className) {
    element.className = options.className;
  }
  if (options.text !== undefined) {
    element.textContent = String(options.text);
  }
  if (options.title) {
    element.title = options.title;
  }
  if (options.attrs) {
    for (const [key, value] of Object.entries(options.attrs)) {
      element.setAttribute(key, String(value));
    }
  }
  return element;
}

function appendText(parent, tag, className, text) {
  const child = createElement(tag, { className, text });
  parent.append(child);
  return child;
}

function formatInteger(value) {
  return String(value).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

function formatDecimalGb(bytes) {
  return `${(Number(bytes) / 1_000_000_000).toFixed(3)} decimal GB`;
}

function formatBytes(bytes) {
  return `${formatInteger(bytes)} B · ${formatDecimalGb(bytes)}`;
}

function recordKey(record) {
  return record.b || record.h;
}

function tierForRecord(record) {
  if (record.p === 0 && record.w === 0) {
    return { key: "DEAD_proxy", label: "DEAD proxy", badge: "warn" };
  }
  if (record.p === 0 && record.w === 1) {
    return { key: "VULNERABLE_proxy", label: "VULNERABLE proxy", badge: "warn" };
  }
  if (record.p < 6) {
    return { key: "ENDANGERED", label: "ENDANGERED", badge: "brass" };
  }
  return {
    key: "IMMORTAL_threshold",
    label: "IMMORTAL threshold",
    badge: "teal",
  };
}

async function fetchJson(relativePath) {
  const response = await fetch(relativePath, { cache: "no-store" });
  if (!response.ok) {
    throw new Error(`Could not load ${relativePath} (HTTP ${response.status})`);
  }
  return response.json();
}

function setStatus(id, message, tone = "") {
  const node = optionalById(id);
  if (!node) {
    return;
  }
  node.textContent = message;
  node.className = tone ? `callout ${tone}` : "callout";
}

/* --------------------------------------------------------------------------
 * Board: strict btmh-only shard browsing, filters, detail panel, Tombstone
 * ------------------------------------------------------------------------ */

function renderSummary(summary) {
  STATE.summary = summary;
  const totals = summary.totals;
  const archives = optionalById("summary-archives");
  const bytes = optionalById("summary-bytes");
  const notice = optionalById("summary-claims");
  if (archives) {
    archives.textContent = formatInteger(totals.archives);
  }
  if (bytes) {
    bytes.textContent = `${totals.decimal_tb.toFixed(3)} decimal TB`;
  }
  if (notice) {
    notice.textContent = summary.pre_g5_notice;
  }
  const tierMap = {
    DEAD_proxy: summary.tier_counts.DEAD_proxy,
    VULNERABLE_proxy: summary.tier_counts.VULNERABLE_proxy,
    ENDANGERED: summary.tier_counts.ENDANGERED,
    IMMORTAL_threshold: summary.tier_counts.IMMORTAL_threshold,
  };
  for (const [key, value] of Object.entries(tierMap)) {
    const node = document.querySelector(`[data-tier-count="${key}"]`);
    if (node) {
      node.textContent = formatInteger(value);
    }
  }
  for (const [key, text] of Object.entries(summary.tier_notes || {})) {
    const node = document.querySelector(`[data-tier-note="${key}"]`);
    if (node) {
      node.textContent = text;
    }
  }
}

function buildArchiveRow(record) {
  const tier = tierForRecord(record);
  const key = recordKey(record);
  const item = createElement("li");
  const button = createElement("button", {
    className: "archive-row",
    attrs: {
      type: "button",
      "aria-pressed": STATE.selectedKey === key ? "true" : "false",
      "data-key": key,
    },
  });
  const titleBlock = createElement("span");
  appendText(titleBlock, "span", "archive-title", record.t);
  const subText = record.b
    ? record.b
    : `v1-only · ${record.h}`;
  appendText(titleBlock, "span", "archive-sub", subText);
  button.append(titleBlock);

  const meta = createElement("span", { className: "archive-meta" });
  meta.append(
    createElement("span", {
      className: "tag",
      text: record.k === "m" ? "model" : "dataset",
    }),
    createElement("span", {
      className: "tag",
      text: formatDecimalGb(record.s),
    }),
    createElement("span", {
      className: "tag",
      text: record.l,
    }),
    createElement("span", {
      className: "tag",
      text: `${formatInteger(record.p)} seeders`,
    }),
    createElement("span", {
      className: `tag ${tier.badge}`,
      text: tier.label,
      title: tier.key === "IMMORTAL_threshold"
        ? "Operational threshold tier label only"
        : undefined,
    }),
  );
  button.append(meta);
  button.addEventListener("click", () => {
    selectArchive(record);
  });
  item.append(button);
  return item;
}

function filteredRows() {
  const textFilter = optionalById("board-filter-text");
  const tierFilter = optionalById("board-filter-tier");
  const typeFilter = optionalById("board-filter-type");
  const query = (textFilter?.value || "").trim().toLowerCase();
  const tier = tierFilter?.value || "all";
  const type = typeFilter?.value || "all";
  /* Filtering preserves the loaded shard's strict btmh/btih order. */
  return STATE.rows.filter((record) => {
    const recordTier = tierForRecord(record).key;
    if (tier !== "all" && recordTier !== tier) {
      return false;
    }
    if (type !== "all" && record.k !== type) {
      return false;
    }
    if (!query) {
      return true;
    }
    const haystack = [
      record.t,
      record.b,
      record.h,
      record.l,
      record.k === "m" ? "model" : "dataset",
      record.d,
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(query);
  });
}

function renderBoardList() {
  const list = optionalById("board-list");
  const count = optionalById("board-count");
  if (!list) {
    return;
  }
  const rows = filteredRows();
  if (count) {
    count.textContent = `${formatInteger(rows.length)} shown of ${formatInteger(STATE.rows.length)} in shard ${STATE.shard}`;
  }
  list.replaceChildren();
  if (rows.length === 0) {
    const empty = createElement("li", {
      className: "table-empty",
      text: "No records match the current filters in this shard.",
    });
    list.append(empty);
    return;
  }
  for (const record of rows) {
    list.append(buildArchiveRow(record));
  }
  const selected = rows.find((record) => recordKey(record) === STATE.selectedKey);
  if (selected) {
    renderArchiveDetail(selected);
  }
}

function selectArchive(record) {
  STATE.selectedKey = recordKey(record);
  renderArchiveDetail(record);
  for (const button of document.querySelectorAll(".archive-row")) {
    button.setAttribute(
      "aria-pressed",
      button.getAttribute("data-key") === STATE.selectedKey ? "true" : "false",
    );
  }
}

function renderArchiveDetail(record) {
  const empty = optionalById("detail-empty");
  const content = optionalById("detail-content");
  if (empty) {
    empty.classList.add("hidden");
  }
  if (content) {
    content.classList.remove("hidden");
  }
  const tier = tierForRecord(record);
  const mapping = {
    "detail-title": record.t,
    "detail-type": record.k === "m" ? "model" : "dataset",
    "detail-btmh": record.b || "(none — v1-only record)",
    "detail-btih": record.h,
    "detail-size": formatBytes(record.s),
    "detail-license": record.l,
    "detail-seeders": `${formatInteger(record.p)} seeders · webseed ${record.w ? "present" : "absent"}`,
    "detail-pickle": record.x ? "pickle flag true" : "pickle flag false",
    "detail-d46": record.d,
    "detail-tier": `${tier.label} (${tier.key})`,
  };
  for (const [id, value] of Object.entries(mapping)) {
    const node = optionalById(id);
    if (node) {
      node.textContent = value;
    }
  }
}

async function loadShard(shard) {
  STATE.shard = shard;
  for (const tab of document.querySelectorAll("[data-shard]")) {
    const selected = tab.getAttribute("data-shard") === shard;
    tab.setAttribute("aria-selected", selected ? "true" : "false");
    tab.setAttribute("tabindex", selected ? "0" : "-1");
  }
  const note = optionalById("board-order-note");
  if (note) {
    note.textContent = shard === "v1-only"
      ? "v1-only shard · 25 records without btmh · ordered strictly by btih ascending"
      : `btmh prefix ${shard} after 1220 · ordered strictly by btmh ascending`;
  }
  setStatus("board-status", `Loading shard ${shard}…`);
  const rows = STATE.shardCache.has(shard)
    ? STATE.shardCache.get(shard)
    : await fetchJson(`./data/shards/${shard}.json`);
  STATE.shardCache.set(shard, rows);
  STATE.rows = rows;
  setStatus("board-status", `Loaded shard ${shard}: ${formatInteger(rows.length)} records in strict ${shard === "v1-only" ? "btih" : "btmh"} ascending order.`);
  renderBoardList();
  const first = filteredRows()[0];
  if (first) {
    if (!STATE.selectedKey || !STATE.rows.some((record) => recordKey(record) === STATE.selectedKey)) {
      selectArchive(first);
    } else {
      const selected = STATE.rows.find((record) => recordKey(record) === STATE.selectedKey);
      if (selected) {
        renderArchiveDetail(selected);
      }
    }
  }
}

function initBoard() {
  if (!document.body || document.body.dataset.page !== "board") {
    return;
  }
  const tabs = byId("prefix-tabs");
  tabs.addEventListener("click", (event) => {
    const target = event.target.closest("[data-shard]");
    if (!target) {
      return;
    }
    loadShard(target.getAttribute("data-shard")).catch((error) => {
      setStatus("board-status", error.message, "danger");
    });
  });
  for (const controlId of ["board-filter-text", "board-filter-tier", "board-filter-type"]) {
    const control = optionalById(controlId);
    if (control) {
      control.addEventListener("input", renderBoardList);
      control.addEventListener("change", renderBoardList);
    }
  }
  const errorHandler = (error) => {
    setStatus("board-status", error.message, "danger");
  };
  fetchJson("./data/summary.json")
    .then(renderSummary)
    .catch(errorHandler);
  loadShard("0").catch(errorHandler);
}

/* --------------------------------------------------------------------------
 * Lenses: attributed illustrative kind:30004 fixtures
 * ------------------------------------------------------------------------ */

function renderLenses(data) {
  STATE.lenses = data;
  const notice = optionalById("lenses-notice");
  if (notice) {
    notice.textContent = data.curator_attribution_notice;
  }
  const container = optionalById("lenses-list");
  if (!container) {
    return;
  }
  container.replaceChildren();
  for (const lens of data.lenses || []) {
    const card = createElement("article", { className: "card section" });
    appendText(card, "h2", "", lens.name);
    const tags = createElement("div", { className: "tag-row" });
    tags.append(
      createElement("span", { className: "tag teal", text: "kind:30004" }),
      createElement("span", { className: "tag brass", text: `illustrative: ${String(lens.illustrative)}` }),
      createElement("span", { className: "tag warn", text: `published: ${String(lens.published)}` }),
      createElement("span", { className: "tag", text: "no real npub / no signature" }),
    );
    card.append(tags);
    appendText(card, "p", "muted", lens.curator_attribution);
    appendText(card, "p", "small muted", `Selection: ${lens.selection}`);
    appendText(
      card,
      "div",
      "callout brass small",
      "Third-party editorial fixture only — separate from the btmh-only board. Fixture item order is btmh ascending for deterministic display, not board ordering.",
    );
    const wrap = createElement("div", { className: "table-wrap" });
    const table = createElement("table");
    const thead = createElement("thead");
    const headRow = createElement("tr");
    for (const heading of ["Title", "Type", "Size (decimal)", "License", "Seeders", "btmh", "btih"]) {
      headRow.append(createElement("th", { text: heading, attrs: { scope: "col" } }));
    }
    thead.append(headRow);
    table.append(thead);
    const tbody = createElement("tbody");
    for (const item of lens.items || []) {
      const row = createElement("tr");
      const titleCell = createElement("td");
      appendText(titleCell, "strong", "", item.title);
      row.append(titleCell);
      row.append(createElement("td", { text: item.type }));
      row.append(createElement("td", { text: formatBytes(item.size_bytes) }));
      row.append(createElement("td", { text: item.license }));
      row.append(createElement("td", { text: formatInteger(item.seeders) }));
      row.append(createElement("td", { className: "mono", text: item.btmh }));
      row.append(createElement("td", { className: "mono", text: item.btih }));
      tbody.append(row);
    }
    table.append(tbody);
    wrap.append(table);
    card.append(wrap);
    container.append(card);
  }
}

function initLenses() {
  if (!document.body || document.body.dataset.page !== "lenses") {
    return;
  }
  fetchJson("./data/lenses.json")
    .then((data) => {
      renderLenses(data);
      setStatus(
        "lenses-status",
        "Loaded illustrative kind:30004 lens fixtures (illustrative: true · published: false · no real npub/signature).",
      );
    })
    .catch((error) => setStatus("lenses-status", error.message, "danger"));
}

/* --------------------------------------------------------------------------
 * Sponsor: exact BigInt calculator and badge snippet
 * ------------------------------------------------------------------------ */

function parseDecimalScaled(raw, scaleDigits) {
  const text = String(raw ?? "").trim();
  if (!/^\d+(?:\.\d+)?$/.test(text)) {
    return null;
  }
  const [whole, fraction = ""] = text.split(".");
  if (fraction.length > scaleDigits) {
    return null;
  }
  const padded = fraction.padEnd(scaleDigits, "0");
  const factor = 10n ** BigInt(scaleDigits);
  const scaled = BigInt(whole) * factor + (padded ? BigInt(padded) : 0n);
  return scaled;
}

function parseNonNegativeInteger(raw) {
  const text = String(raw ?? "").trim();
  if (!/^\d+$/.test(text)) {
    return null;
  }
  return BigInt(text);
}

function setCalculatorError(message) {
  const error = optionalById("calc-error");
  if (error) {
    error.textContent = message || "";
    error.classList.toggle("hidden", !message);
  }
}

function setOutput(id, text, className = "") {
  const node = optionalById(id);
  if (!node) {
    return;
  }
  node.textContent = text;
  node.className = className;
}

function updateCustomRateVisibility() {
  const tierSelect = optionalById("calc-rate-tier");
  const field = optionalById("custom-rate-field");
  if (!tierSelect || !field) {
    return;
  }
  field.classList.toggle("hidden", tierSelect.value !== "custom");
}

function calculateSponsor() {
  const archiveGbInput = optionalById("calc-archive-gb");
  const rateTierInput = optionalById("calc-rate-tier");
  const customRateInput = optionalById("calc-custom-rate");
  const passedInput = optionalById("calc-passed");
  const totalInput = optionalById("calc-total");
  const capInput = optionalById("calc-cap");
  const policyInput = optionalById("calc-policy");
  if (!archiveGbInput || !rateTierInput || !passedInput || !totalInput || !capInput || !policyInput) {
    return;
  }
  setCalculatorError("");
  const archiveBytes = parseDecimalScaled(archiveGbInput.value, 9);
  const passedRounds = parseNonNegativeInteger(passedInput.value);
  const totalRounds = parseNonNegativeInteger(totalInput.value);
  const capMicroUsd = parseDecimalScaled(capInput.value, 6);
  if (archiveBytes === null || archiveBytes < 0n) {
    setCalculatorError("Enter a non-negative decimal archive size in decimal GB.");
    return;
  }
  if (passedRounds === null || totalRounds === null) {
    setCalculatorError("Enter non-negative whole numbers for passed and total rounds.");
    return;
  }
  if (passedRounds > totalRounds) {
    setCalculatorError("Passed rounds cannot exceed total rounds.");
    return;
  }
  if (capMicroUsd === null || capMicroUsd < 0n) {
    setCalculatorError("Enter a non-negative decimal monthly cap in USD.");
    return;
  }

  let rateMicroUsd;
  if (rateTierInput.value === "systematic") {
    rateMicroUsd = 2_000_000n;
  } else if (rateTierInput.value === "parity") {
    rateMicroUsd = 3_000_000n;
  } else if (rateTierInput.value === "floor") {
    rateMicroUsd = 1_280_000n;
  } else {
    rateMicroUsd = parseDecimalScaled(customRateInput?.value, 6);
    if (rateMicroUsd === null || rateMicroUsd <= 0n) {
      setCalculatorError("Enter a positive custom rate in dollars per decimal TB-month.");
      return;
    }
  }

  const policy = policyInput.value;
  const preflight = preflightPilot(archiveBytes, rateMicroUsd);
  const earned = quarterlyPayoutMicroUsd(rateMicroUsd, archiveBytes, passedRounds, totalRounds);

  let settlementText;
  let settlementTone = "";
  if (earned === 0n) {
    settlementText = "No payout — zero rounds or below the 90% D47 floor";
    settlementTone = "status-warn";
  } else if (earned >= MIN_OUTPUT_MICROUSD) {
    if (earned <= capMicroUsd) {
      settlementText = `Emit ${formatMicroUsd(earned)} (${earned.toString()} micro-USD)`;
      settlementTone = "status-ok";
    } else {
      settlementText = `SpendCapExceeded — earned ${formatMicroUsd(earned)} exceeds monthly cap ${formatMicroUsd(capMicroUsd)}`;
      settlementTone = "status-danger";
    }
  } else {
    const decision = resolveSubMinimum(earned, policy, capMicroUsd);
    if (decision.emit) {
      settlementText = `Emit ${formatMicroUsd(decision.amountMicroUsd)} (${decision.amountMicroUsd.toString()} micro-USD) via ${policy}`;
      settlementTone = "status-ok";
    } else if (decision.warning) {
      settlementText = decision.warning;
      settlementTone = "status-warn";
    } else {
      settlementText = "No payout";
      settlementTone = "status-warn";
    }
  }

  setOutput("out-rate", `${formatMicroUsd(rateMicroUsd)} / TB-month (${rateMicroUsd.toString()} micro-USD)`);
  setOutput("out-lowest", formatMicroUsd(preflight.lowestQualifyingMicroUsd));
  setOutput("out-shortfall", formatMicroUsd(preflight.shortfallMicroUsd));
  setOutput("out-clears", preflight.clearsFloor ? "Yes — clears $0.02 floor" : "No — below $0.02 floor", preflight.clearsFloor ? "status-ok" : "status-warn");
  setOutput("out-preflight-warning", preflight.warning || "None");
  setOutput("out-earned", `${formatMicroUsd(earned)} (${earned.toString()} micro-USD)`);
  setOutput("out-settlement", settlementText, settlementTone);
  setOutput("out-policy", policy);
  setOutput("out-cap", formatMicroUsd(capMicroUsd));
  setOutput("out-utils", `MIN_OUTPUT_MICROUSD=${MIN_OUTPUT_MICROUSD.toString()} · max ${MAX_PAYEES_PER_TX} payees/tx`);
}

function initSponsor() {
  if (!document.body || document.body.dataset.page !== "sponsor") {
    return;
  }
  const form = optionalById("sponsor-calculator");
  if (form) {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      calculateSponsor();
    });
  }
  for (const id of ["calc-archive-gb", "calc-rate-tier", "calc-custom-rate", "calc-passed", "calc-total", "calc-cap", "calc-policy"]) {
    const control = optionalById(id);
    if (control) {
      control.addEventListener("input", () => {
        updateCustomRateVisibility();
        calculateSponsor();
      });
      control.addEventListener("change", () => {
        updateCustomRateVisibility();
        calculateSponsor();
      });
    }
  }
  const presetTwo = optionalById("preset-2gb");
  if (presetTwo) {
    presetTwo.addEventListener("click", () => {
      optionalById("calc-archive-gb").value = "2";
      optionalById("calc-passed").value = "9";
      optionalById("calc-total").value = "10";
      calculateSponsor();
    });
  }
  const presetFour = optionalById("preset-4gb");
  if (presetFour) {
    presetFour.addEventListener("click", () => {
      optionalById("calc-archive-gb").value = "4";
      optionalById("calc-passed").value = "9";
      optionalById("calc-total").value = "10";
      calculateSponsor();
    });
  }
  const copyButton = optionalById("copy-badge");
  const snippet = optionalById("badge-snippet");
  const copyStatus = optionalById("copy-status");
  if (copyButton && snippet && copyStatus) {
    copyButton.addEventListener("click", async () => {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(snippet.textContent);
          copyStatus.textContent = "Badge snippet copied.";
        } else {
          const selection = window.getSelection();
          const range = document.createRange();
          range.selectNodeContents(snippet);
          selection.removeAllRanges();
          selection.addRange(range);
          copyStatus.textContent = "Snippet selected — copy from the code block.";
        }
      } catch {
        copyStatus.textContent = "Could not copy automatically — select and copy the code block.";
      }
    });
  }
  updateCustomRateVisibility();
  calculateSponsor();
}

/* --------------------------------------------------------------------------
 * Lazarus: real drand card + synthetic local replay toggle + challenge table
 * ------------------------------------------------------------------------ */

function renderLazarusDrand(data) {
  const drand = data.drand_quicknet_round_100000;
  const mapping = {
    "drand-round": drand.round,
    "drand-chain-hash": drand.chain_hash,
    "drand-round-time": `${drand.round_time} (${drand.round_time_utc})`,
    "drand-signature": drand.signature_hex,
    "drand-seed": drand.seed_sha256_hex,
    "drand-source": drand.source_vector,
    "drand-beacon": drand.beacon_id,
  };
  for (const [id, value] of Object.entries(mapping)) {
    const node = optionalById(id);
    if (node) {
      node.textContent = String(value);
    }
  }
  const schedule = data.probe_schedule_round_100000?.vector;
  const scheduleSummary = optionalById("schedule-summary");
  if (scheduleSummary && schedule?.standard_archive) {
    scheduleSummary.textContent =
      `${schedule.standard_archive.challenge_count ?? 40} challenges · ${schedule.standard_archive.sweep_challenges} sweep + ${schedule.standard_archive.spot_challenges} spot · piece length ${formatInteger(schedule.piece_length)} B · source ${data.probe_schedule_round_100000.source_vector}`;
  }
  const fixtureNote = optionalById("lazarus-fixture-note");
  if (fixtureNote) {
    fixtureNote.textContent = data.fixture_note;
  }
  const notProveList = optionalById("not-prove-list");
  if (notProveList && Array.isArray(data.what_this_does_not_prove)) {
    notProveList.replaceChildren();
    for (const item of data.what_this_does_not_prove) {
      if (typeof item === "string" && item.length > 0) {
        notProveList.append(createElement("li", { text: item }));
      }
    }
  }
  renderLazarusG4(data);
}

function renderLazarusG4(data) {
  const drill = data.g4_rescue_drill;
  if (!drill || typeof drill !== "object") {
    return;
  }
  const statusChip = optionalById("g4-status-chip");
  if (statusChip) {
    statusChip.textContent = data.g4_status;
  }
  const heading = optionalById("g4-heading");
  if (heading) {
    heading.textContent = `G4 End-to-End Rescue — ${data.g4_status}`;
  }
  const mapping = {
    "g4-summary": `Status: ${data.g4_status}. ${drill.summary}`,
    "g4-test-command": drill.test_command,
    "g4-archive-bytes": formatInteger(drill.archive_bytes),
    "g4-cold-vault-bytes": formatInteger(drill.cold_vault_bytes),
    "g4-file-count": String(drill.files),
    "g4-piece-count": String(drill.pieces),
    "g4-parity-piece-count": String(drill.parity_pieces),
    "g4-file-paths": (drill.file_paths || []).join(" · "),
    "g4-erased-count": String(drill.erased),
    "g4-surviving-count": String(drill.surviving),
    "g4-real-blob-hashes": String(drill.real_blob_hashes),
    "g4-parity-blob-hashes": String(drill.parity_blob_hashes),
    "g4-btih": drill.btih,
    "g4-btmh": drill.btmh,
  };
  for (const [id, text] of Object.entries(mapping)) {
    const node = optionalById(id);
    if (node) {
      node.textContent = text;
    }
  }
  const findings = optionalById("g4-findings");
  if (findings) {
    findings.replaceChildren();
    const sections = [
      ["3-ASN DEAD gate", drill.scanner_dead_gate?.summary],
      ["D44 cold reconstruction", drill.d44_cold_reconstruction?.summary],
      ["M12 wake SLA", drill.m12_wake_sla?.summary],
      ["BUD-07 paid retries", drill.bud07_paid_retries?.summary],
    ];
    for (const [label, summary] of sections) {
      if (typeof summary !== "string" || summary.length === 0) {
        continue;
      }
      const item = createElement("li");
      appendText(item, "strong", "", `${label}: `);
      appendText(item, "span", "", summary);
      findings.append(item);
    }
  }
}

function renderReplayTable(data, mode) {
  const tbody = optionalById("replay-table-body");
  if (!tbody) {
    return;
  }
  const schedule = data.probe_schedule_round_100000?.vector;
  const archive = schedule?.standard_archive;
  const files = archive?.files || [];
  const challenges = archive?.challenges || [];
  tbody.replaceChildren();
  for (const challenge of challenges) {
    const failed = mode === "delete" && challenge.index === 0;
    const row = createElement("tr", {
      className: failed ? "replay-row-fail" : "replay-row-pass",
    });
    row.append(
      createElement("td", { text: String(challenge.index) }),
      createElement("td", { text: challenge.kind }),
      createElement("td", { text: files[challenge.file_index]?.path || `file ${challenge.file_index}` }),
      createElement("td", { text: String(challenge.piece_index) }),
      createElement("td", { text: String(challenge.block_index) }),
      createElement("td", { className: failed ? "status-danger" : "status-ok", text: failed ? "FAIL (corrupted block)" : "PASS" }),
    );
    tbody.append(row);
  }
}

function renderLazarusReplay(mode) {
  const data = STATE.lazarus;
  if (!data) {
    return;
  }
  STATE.replayMode = mode;
  const passButton = optionalById("replay-pass");
  const deleteButton = optionalById("replay-delete");
  if (passButton) {
    passButton.setAttribute("aria-pressed", mode === "pass" ? "true" : "false");
  }
  if (deleteButton) {
    deleteButton.setAttribute("aria-pressed", mode === "delete" ? "true" : "false");
  }
  const view = mode === "pass" ? data.passing_replay : data.deliberate_deletion_replay;
  const mapping = {
    "replay-label": view.label,
    "replay-result": view.round_passed ? "PASS — 40/40" : "FAIL — 39/40",
    "replay-result-status": view.round_passed ? "40/40 PASS" : "39/40 DELIBERATE DELETION",
    "replay-passed": String(view.passed_challenges),
    "replay-failed": String(view.failed_challenges),
    "replay-elapsed": mode === "pass" ? `${data.passing_replay.elapsed_ms} ms` : "n/a (deletion proof)",
    "replay-timeout": `${data.passing_replay.timeout_ms} ms deadline`,
    "replay-payout": `$${view.payout_usd}`,
    "replay-payout-micro": `${String(view.payout_micro_usd)} micro-USD`,
    "replay-attestation": `kind:${view.attestation_kind} · passed ${view.attestation_passed_challenges} · round_passed ${String(view.attestation_round_passed)} · replay_verified ${String(view.attestation_replay_verified)}`,
    "replay-claim": mode === "pass"
      ? `kind:${data.passing_replay.claim_kind} · verified ${String(data.passing_replay.claim_verified)}`
      : "kind:32031 verified claim + 0/1 failed round facts → $0",
    "replay-execution": view.execution,
  };
  for (const [id, text] of Object.entries(mapping)) {
    const node = optionalById(id);
    if (node) {
      node.textContent = text;
    }
  }
  const resultNode = optionalById("replay-result");
  if (resultNode) {
    resultNode.className = view.round_passed ? "status-ok" : "status-danger";
  }
  const payoutNode = optionalById("replay-payout");
  if (payoutNode) {
    payoutNode.className = view.round_passed ? "status-ok" : "status-danger";
  }
  const replayTableNote = optionalById("replay-table-note");
  if (replayTableNote) {
    replayTableNote.textContent = mode === "pass"
      ? "Synthetic local G3 passing replay: all 40 challenges PASS (40 passed, 0 failed)."
      : "Synthetic local G3 deliberate-deletion replay: one challenged block is corrupted; row 0 is marked FAIL for display (39 passed, 1 failed).";
  }
  renderReplayTable(data, mode);
}

function initLazarus() {
  if (!document.body || document.body.dataset.page !== "lazarus") {
    return;
  }
  const passButton = optionalById("replay-pass");
  const deleteButton = optionalById("replay-delete");
  if (passButton) {
    passButton.addEventListener("click", () => renderLazarusReplay("pass"));
  }
  if (deleteButton) {
    deleteButton.addEventListener("click", () => renderLazarusReplay("delete"));
  }
  fetchJson("./data/lazarus-g3.json")
    .then((data) => {
      STATE.lazarus = data;
      renderLazarusDrand(data);
      renderLazarusReplay("pass");
      setStatus(
        "lazarus-status",
        "Loaded real drand round 100000 vector, pinned 40-challenge schedule, and G4 PASSED local deterministic rescue drill; all replay and rescue views are synthetic local fixtures.",
      );
    })
    .catch((error) => setStatus("lazarus-status", error.message, "danger"));
}

/* --------------------------------------------------------------------------
 * Boot
 * ------------------------------------------------------------------------ */

function boot() {
  try {
    initBoard();
    initLenses();
    initSponsor();
    initLazarus();
  } catch (error) {
    console.error(error);
  }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
}
