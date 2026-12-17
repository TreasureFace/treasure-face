export const MICRO_USD_PER_USD = 1_000_000n;
export const MIN_OUTPUT_MICROUSD = 20_000n;
export const BYTES_PER_DECIMAL_TB = 1_000_000_000_000n;
export const MONTHS_PER_QUARTER = 3n;
export const MAX_PAYEES_PER_TX = 15;
export const ARCHIVE_MONTH_CENTS_EXACT = "25.375";
export const FULL_CORPUS_MONTHLY_USD = "304.50";
export const FULL_CORPUS_ANNUAL_STORAGE_USD = "3,654";
export const FULL_CORPUS_ANNUAL_ALLIN_USD = "4,842";

const MAX_U64 = (1n << 64n) - 1n;
const DEFAULT_POLICY = "RoundUpWithinCap";

export function clampRateMicroUsd(rate, minRate, maxRate) {
  if (rate < minRate) {
    return minRate;
  }
  if (rate > maxRate) {
    return maxRate;
  }
  return rate;
}

export function quarterlyPayoutMicroUsd(
  rateMicroUsd,
  shardBytes,
  passedRounds,
  totalRounds,
) {
  if (totalRounds === 0n) {
    return 0n;
  }
  if (passedRounds > totalRounds) {
    throw new RangeError("passedRounds must not exceed totalRounds");
  }
  if (passedRounds * 10n < totalRounds * 9n) {
    return 0n;
  }
  const numerator =
    rateMicroUsd * shardBytes * MONTHS_PER_QUARTER * passedRounds;
  const denominator = BYTES_PER_DECIMAL_TB * totalRounds;
  const payout = numerator / denominator;
  if (payout > MAX_U64) {
    throw new RangeError("AmountOverflow");
  }
  return payout;
}

export function preflightPilot(archiveBytes, rateMicroUsd) {
  const lowest = quarterlyPayoutMicroUsd(rateMicroUsd, archiveBytes, 9n, 10n);
  const shortfall =
    MIN_OUTPUT_MICROUSD > lowest ? MIN_OUTPUT_MICROUSD - lowest : 0n;
  const clearsFloor = shortfall === 0n;
  const warning = clearsFloor
    ? null
    : `preflight shortfall: lowest qualifying quarterly payout ${lowest} micro-USD is ${shortfall} micro-USD below the $0.02 minimum`;
  return {
    archiveBytes,
    rateMicroUsd,
    lowestQualifyingMicroUsd: lowest,
    shortfallMicroUsd: shortfall,
    clearsFloor,
    warning,
  };
}

export function resolveSubMinimum(
  earnedMicroUsd,
  policy = DEFAULT_POLICY,
  remainingCapMicroUsd = 0n,
) {
  const effectivePolicy = policy == null ? DEFAULT_POLICY : policy;
  if (earnedMicroUsd === 0n) {
    return {
      emit: false,
      amountMicroUsd: 0n,
      skipped: false,
      warning: null,
      iouMicroUsd: 0n,
    };
  }
  if (earnedMicroUsd >= MIN_OUTPUT_MICROUSD) {
    return {
      emit: true,
      amountMicroUsd: earnedMicroUsd,
      skipped: false,
      warning: null,
      iouMicroUsd: 0n,
    };
  }
  if (effectivePolicy === "SkipStrictCap") {
    return {
      emit: false,
      amountMicroUsd: 0n,
      skipped: true,
      warning: `skipped sub-minimum earned payout ${earnedMicroUsd} micro-USD: strict-cap policy`,
      iouMicroUsd: 0n,
    };
  }
  if (effectivePolicy !== "RoundUpWithinCap") {
    throw new RangeError(`Unsupported sub-minimum policy: ${String(effectivePolicy)}`);
  }
  if (remainingCapMicroUsd >= MIN_OUTPUT_MICROUSD) {
    return {
      emit: true,
      amountMicroUsd: MIN_OUTPUT_MICROUSD,
      skipped: false,
      warning: null,
      iouMicroUsd: 0n,
    };
  }
  return {
    emit: false,
    amountMicroUsd: 0n,
    skipped: true,
    warning: `skipped sub-minimum earned payout ${earnedMicroUsd} micro-USD: rounding to $0.02 exceeds spend cap`,
    iouMicroUsd: 0n,
  };
}

export function formatMicroUsd(microUsd) {
  const negative = microUsd < 0n;
  const abs = negative ? -microUsd : microUsd;
  const whole = abs / MICRO_USD_PER_USD;
  const fraction = abs % MICRO_USD_PER_USD;
  let fractionText = fraction.toString().padStart(6, "0").replace(/0+$/, "");
  if (fractionText.length < 2) {
    fractionText = fractionText.padEnd(2, "0");
  }
  const sign = negative ? "-" : "";
  return `${sign}$${whole.toString()}.${fractionText}`;
}
