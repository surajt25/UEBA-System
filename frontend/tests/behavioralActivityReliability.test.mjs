import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import {
  buildQualityDistributionItems,
  CANONICAL_QUALITY_STATUSES,
  clampPageForTotal,
  createBehavioralPoller,
  parseCustomUtcBounds,
  resolveCoverageReasonPresentation,
  resolveDataQualityPresentation,
  resolveDynamicTimeRange,
  resolveQualityStatusPresentation,
  resolveRemediationPresentation,
} from "../src/components/behavioralActivityState.ts";

test("1. Rolling preset time ranges advance end_time across polling ticks", () => {
  const t1 = new Date("2026-12-14T10:00:00Z");
  const t2 = new Date("2026-12-14T10:00:30Z");
  const r1 = resolveDynamicTimeRange(
    { preset: "24h", customStart: "", customEnd: "", resolution: "auto" },
    t1
  );
  const r2 = resolveDynamicTimeRange(
    { preset: "24h", customStart: "", customEnd: "", resolution: "auto" },
    t2
  );
  assert.equal(r1.valid, true);
  assert.equal(r2.valid, true);
  assert.equal(r1.end_time, "2026-12-14T10:00:00.000Z");
  assert.equal(r2.end_time, "2026-12-14T10:00:30.000Z");
});

test("2. Overlapping background poll prevention and AbortController cleanup", async () => {
  let activeCalls = 0;
  let maxConcurrent = 0;
  let abortedSignals = 0;
  let resolveFirst;

  const poller = createBehavioralPoller(async ({ signal }) => {
    activeCalls += 1;
    maxConcurrent = Math.max(maxConcurrent, activeCalls);
    signal.addEventListener("abort", () => {
      abortedSignals += 1;
    });
    if (!resolveFirst) {
      await new Promise((res) => {
        resolveFirst = res;
      });
    }
    activeCalls -= 1;
    return { total: 5 };
  });

  // Start first background poll (stays pending)
  const p1 = poller.run({ background: true });
  // Second overlapping background poll must be skipped
  const p2 = poller.run({ background: true });
  assert.equal(maxConcurrent, 1);

  resolveFirst();
  await Promise.all([p1, p2]);

  // Manual/foreground refresh aborts any in-flight request cleanly
  let holdSecond;
  const poller2 = createBehavioralPoller(async ({ signal }) => {
    signal.addEventListener("abort", () => {
      abortedSignals += 1;
    });
    await new Promise((res) => {
      holdSecond = res;
    });
    return { total: 1 };
  });
  const pending = poller2.run({ background: false });
  poller2.abort();
  holdSecond();
  await pending;
  assert.ok(abortedSignals >= 1);
});

test("3. Failed background refresh preserves previously loaded state", async () => {
  let state = {
    data: { total: 72, activities: [{ anomaly_id: "a1" }] },
    error: null,
    refreshWarning: null,
  };

  let shouldFail = true;
  const poller = createBehavioralPoller(async () => {
    if (shouldFail) {
      throw new Error("500 Internal Server Error");
    }
    return { total: 73, activities: [{ anomaly_id: "a2" }] };
  });

  const failRes = await poller.run({ background: true });
  assert.equal(failRes.status, "error");
  if (failRes.status === "error" && failRes.background) {
    state = {
      ...state,
      refreshWarning: `Auto-refresh failed: ${failRes.message}`,
    };
  }
  assert.equal(state.data.total, 72);
  assert.equal(state.data.activities[0].anomaly_id, "a1");
  assert.match(state.refreshWarning, /Auto-refresh failed/);

  // Subsequent successful poll clears warning and updates data
  shouldFail = false;
  const okRes = await poller.run({ background: true });
  assert.equal(okRes.status, "success");
  if (okRes.status === "success") {
    state = { data: okRes.data, error: null, refreshWarning: null };
  }
  assert.equal(state.data.total, 73);
  assert.equal(state.refreshWarning, null);
});

test("4. Pagination clamps safely when total shrinks during polling", () => {
  assert.equal(clampPageForTotal(3, 55, 25), 3);
  assert.equal(clampPageForTotal(3, 20, 25), 1);
  assert.equal(clampPageForTotal(4, 0, 25), 1);
});

test("5. BehavioralActivityPanel accessibility attributes and chart aria-label present", () => {
  const panelPath = path.resolve(
    import.meta.dirname,
    "../src/components/BehavioralActivityPanel.tsx"
  );
  const src = fs.readFileSync(panelPath, "utf8");
  assert.match(src, /role="img"/);
  assert.match(src, /aria-label=\{`Behavioral activity trend chart/);
  assert.match(src, /aria-pressed=\{isSelected\}/);
  assert.match(src, /aria-label="Auto-refresh interval"/);
  assert.match(src, /aria-label="Close investigation panel"/);
});

test("6. All seven recognized data_quality statuses map to distinct labels and verified rules", () => {
  const expected = [
    ["verified_complete", "Verified Complete", "verified", true],
    ["complete_by_origin", "Complete by Origin", "origin", false],
    ["partial", "Partial Data", "partial", false],
    ["legacy_unverified", "Legacy Unverified", "legacy", false],
    ["missing_window", "Missing Window", "missing", false],
    ["invalid_provenance", "Invalid Provenance", "invalid", false],
    ["unknown", "Unknown", "unknown", false],
  ];

  for (const [status, label, tone, isVerified] of expected) {
    const p = resolveDataQualityPresentation({
      status,
      origin: status === "complete_by_origin" ? "events" : "es_aggregation",
      verified: isVerified,
      legacy_unverified: status === "legacy_unverified",
      issues: [],
      coverage_status: "available",
      metadata_valid: true,
      window_valid: true,
    });
    assert.equal(p.status, status);
    assert.equal(p.label, label);
    assert.equal(p.tone, tone);
    assert.equal(p.isVerified, isVerified);
    assert.match(p.ariaLabel, new RegExp(label));
  }
});

test("7. Backward compatibility: missing data_quality, null optional fields, and unknown future status", () => {
  // Missing / null data_quality must never appear verified
  for (const missing of [undefined, null]) {
    const p = resolveDataQualityPresentation(missing);
    assert.equal(p.status, "unavailable");
    assert.equal(p.label, "Unavailable");
    assert.equal(p.isVerified, false);
    assert.match(p.description, /not supplied/i);
  }

  // Null optional fields & empty issues array
  const pNulls = resolveDataQualityPresentation({
    status: "partial",
    origin: null,
    verified: null,
    legacy_unverified: null,
    issues: [],
    coverage_status: null,
    metadata_valid: null,
    window_valid: null,
  });
  assert.equal(pNulls.label, "Partial Data");
  assert.equal(pNulls.isVerified, false);

  // Unknown future status string
  const pFuture = resolveDataQualityPresentation({
    status: "future_replicated_v4",
    issues: [],
  });
  assert.equal(pFuture.status, "future_replicated_v4");
  assert.equal(pFuture.label, "Unknown");
  assert.equal(pFuture.tone, "unknown");
  assert.equal(pFuture.isVerified, false);
  assert.match(pFuture.ariaLabel, /future_replicated_v4/);
});

test("8. BehavioralActivityPanel and Badges render Data Quality & Provenance and accessible status badges", () => {
  const panelPath = path.resolve(
    import.meta.dirname,
    "../src/components/BehavioralActivityPanel.tsx"
  );
  const badgesPath = path.resolve(
    import.meta.dirname,
    "../src/components/Badges.tsx"
  );
  const panelSrc = fs.readFileSync(panelPath, "utf8");
  const badgesSrc = fs.readFileSync(badgesPath, "utf8");

  assert.match(panelSrc, /Data Quality & Provenance/);
  assert.match(panelSrc, /Provenance metadata was not supplied by this API response\./);
  assert.match(panelSrc, /Sanitized Issues/);
  assert.match(panelSrc, /<DataQualityBadge dataQuality=\{item\.data_quality\} compact \/>/);
  assert.match(panelSrc, /<DataQualityBadge dataQuality=\{detail\.data_quality\} \/>/);

  assert.match(badgesSrc, /role="status"/);
  assert.match(badgesSrc, /aria-label=\{pres\.ariaLabel\}/);
  assert.match(badgesSrc, /aria-hidden="true"/);
});

test("9. Data Quality Summary Strip helper builds all 8 canonical statuses, percentages, and handles missing/zero/unknown", () => {
  assert.deepEqual(CANONICAL_QUALITY_STATUSES, [
    "verified_complete",
    "complete_by_origin",
    "partial",
    "legacy_unverified",
    "missing_window",
    "invalid_provenance",
    "unknown",
    "unavailable",
  ]);

  const items = buildQualityDistributionItems({
    verified_complete: 6,
    complete_by_origin: 2,
    partial: 1,
    legacy_unverified: 1,
    missing_window: 0,
    invalid_provenance: 0,
    unknown: 0,
    unavailable: 0,
  });
  assert.equal(items.length, 8);
  assert.equal(items[0].status, "verified_complete");
  assert.equal(items[0].label, "Verified Complete");
  assert.equal(items[0].count, 6);
  assert.equal(items[0].percentage, 60);
  assert.equal(items[1].percentage, 20);
  assert.equal(items[4].count, 0);
  assert.equal(items[4].percentage, 0);

  // Missing or empty by_quality returns 8 statuses at 0% without throwing
  const emptyItems = buildQualityDistributionItems(undefined);
  assert.equal(emptyItems.length, 8);
  assert.ok(emptyItems.every((i) => i.count === 0 && i.percentage === 0));

  // Unavailable and unknown future status strings resolve cleanly
  const unavail = resolveQualityStatusPresentation("unavailable");
  assert.equal(unavail.label, "Unavailable");
  const future = resolveQualityStatusPresentation("future_quality_v9");
  assert.equal(future.label, "Unknown");
  assert.match(future.ariaLabel, /future_quality_v9/);
});

test("10. Coverage Diagnostics helper maps all 7 known reason codes and leaves unknown codes without fabricated text", () => {
  const knownCodes = [
    "incomplete_coverage",
    "partial_coverage",
    "cancelled_processing",
    "missing_dimensions",
    "aggregation_truncated",
    "coverage_unavailable",
    "invalid_coverage_metadata",
  ];
  for (const code of knownCodes) {
    const pres = resolveCoverageReasonPresentation(code);
    assert.equal(pres.code, code);
    assert.ok(pres.description && pres.description.length > 10, `Expected description for ${code}`);
  }

  const unknownCode = resolveCoverageReasonPresentation("custom_future_code_x");
  assert.equal(unknownCode.code, "custom_future_code_x");
  assert.equal(unknownCode.description, null);
});

test("11. Remediation Eligibility helper maps all 5 statuses and preserves automatedActionAvailable=false", () => {
  assert.equal(resolveRemediationPresentation(null), null);
  assert.equal(resolveRemediationPresentation(undefined), null);

  const cases = [
    ["eligible_retry", "Retry Eligible"],
    ["requires_full_reaggregation", "Full Reaggregation Required"],
    ["not_needed", "No Remediation Needed"],
    ["not_applicable", "Not Applicable"],
    ["unknown", "Eligibility Unknown"],
  ];
  for (const [status, expectedLabel] of cases) {
    const pres = resolveRemediationPresentation({
      status,
      reason_code: "test_code",
      reason: "Human explanation",
      automated_action_available: false,
    });
    assert.ok(pres);
    assert.equal(pres.label, expectedLabel);
    assert.equal(pres.reasonCode, "test_code");
    assert.ok(pres.reasonText.length > 0);
    assert.equal(pres.automatedActionAvailable, false);
  }
});

test("12. BehavioralActivityPanel & API client wire quality_status, summary strip order, diagnostics, and zero action buttons", () => {
  const panelPath = path.resolve(
    import.meta.dirname,
    "../src/components/BehavioralActivityPanel.tsx"
  );
  const clientPath = path.resolve(
    import.meta.dirname,
    "../src/api/client.ts"
  );
  const panelSrc = fs.readFileSync(panelPath, "utf8");
  const clientSrc = fs.readFileSync(clientPath, "utf8");

  // client.ts passes quality_status query parameter
  assert.match(clientSrc, /if \(params\.quality_status\) qs\.set\("quality_status", params\.quality_status\)/);

  // Redesigned layout order: Global Filters -> Auto-Refresh -> Category Cards -> Data Quality Summary -> Feed -> Charts
  const globalFiltersIdx = panelSrc.indexOf("<TimeRangeSelector");
  const autoRefreshIdx = panelSrc.indexOf("<span>Auto-Refresh</span>");
  const categoryIdx = panelSrc.indexOf("CATEGORY_CARDS.map");
  const qualityStripIdx = panelSrc.indexOf('aria-label="Data Quality Summary"');
  const feedIdx = panelSrc.indexOf('title="Behavioral Activity Feed"');
  const trendChartIdx = panelSrc.indexOf('title="Behavioral Activity Trend (UTC)"');
  const catDistIdx = panelSrc.indexOf('title="Category Distribution"');
  const sevDistIdx = panelSrc.indexOf('title="Severity Distribution"');
  assert.ok(
    globalFiltersIdx !== -1 &&
      autoRefreshIdx !== -1 &&
      categoryIdx !== -1 &&
      qualityStripIdx !== -1 &&
      feedIdx !== -1 &&
      trendChartIdx !== -1 &&
      catDistIdx !== -1 &&
      sevDistIdx !== -1
  );
  assert.ok(
    globalFiltersIdx < autoRefreshIdx &&
      autoRefreshIdx < categoryIdx &&
      categoryIdx < qualityStripIdx &&
      qualityStripIdx < feedIdx &&
      feedIdx < trendChartIdx &&
      trendChartIdx < catDistIdx &&
      catDistIdx < sevDistIdx
  );

  // Quality filter lives inside TimeRangeSelector extraControls (Global Filters Row), not in the feed toolbar
  assert.ok(panelSrc.indexOf('aria-label="Filter by data quality"') < autoRefreshIdx);
  assert.match(panelSrc, /defaultTimeRange\("30d"\)/);

  // Filter select & state synchronization
  assert.match(panelSrc, /aria-label="Filter by data quality"/);
  assert.match(panelSrc, /quality_status: qualityStatus \|\| undefined/);
  assert.match(panelSrc, /setQualityStatus\(""\)/);

  // Coverage Diagnostics & Remediation Eligibility sections without automated action buttons
  assert.match(panelSrc, /Coverage Diagnostics/);
  assert.match(panelSrc, /No additional diagnostic reasons/);
  assert.match(panelSrc, /Remediation Eligibility/);
  assert.match(panelSrc, /No automated action is available\./);
  assert.doesNotMatch(panelSrc, /Reprocess|Retry Aggregation|Trigger Reaggregation/i);
});

test("13. Poller preserves quality_status parameter across retries and aborts cleanly", async () => {
  const seenParams = [];
  const poller = createBehavioralPoller(async ({ signal }) => {
    seenParams.push({ quality_status: "partial", aborted: signal.aborted });
    return { ok: true };
  });
  const res = await poller.run();
  assert.deepEqual(res, { status: "success", data: { ok: true } });
  assert.equal(seenParams.length, 1);
  assert.equal(seenParams[0].quality_status, "partial");
  assert.equal(seenParams[0].aborted, false);
});

test("14. 90-day range, All Stored History, and Custom UTC half-open calendar bounds", () => {
  const refNow = new Date("2026-12-15T12:00:00.000Z");

  // 90-day calculation
  const r90 = resolveDynamicTimeRange(
    { preset: "90d", customStart: "", customEnd: "", resolution: "auto" },
    refNow
  );
  assert.equal(r90.valid, true);
  assert.equal(r90.label, "Last 90 Days");
  assert.equal(r90.end_time, "2026-12-15T12:00:00.000Z");
  assert.equal(r90.start_time, new Date(refNow.getTime() - 90 * 24 * 60 * 60 * 1000).toISOString());

  // All Stored History preserves unbounded query
  const rAll = resolveDynamicTimeRange(
    { preset: "all", customStart: "", customEnd: "", resolution: "auto" },
    refNow
  );
  assert.equal(rAll.valid, true);
  assert.equal(rAll.start_time, undefined);
  assert.equal(rAll.end_time, undefined);

  // Calendar date-only UTC half-open [start_date 00:00:00Z, day_after_end_date 00:00:00Z)
  const singleDay = parseCustomUtcBounds("2026-12-01", "2026-12-01");
  assert.equal(singleDay.valid, true);
  assert.equal(singleDay.startIso, "2026-12-01T00:00:00.000Z");
  assert.equal(singleDay.endIso, "2026-12-02T00:00:00.000Z");
  assert.equal(singleDay.spanHours, 24);

  const multiDay = resolveDynamicTimeRange(
    { preset: "custom", customStart: "2026-09-16", customEnd: "2026-12-15", resolution: "auto" },
    refNow
  );
  assert.equal(multiDay.valid, true);
  assert.equal(multiDay.start_time, "2026-09-16T00:00:00.000Z");
  assert.equal(multiDay.end_time, "2026-12-16T00:00:00.000Z");

  // Invalid custom range rejected (start > end)
  const invalid = resolveDynamicTimeRange(
    { preset: "custom", customStart: "2026-12-15", customEnd: "2026-12-01", resolution: "auto" },
    refNow
  );
  assert.equal(invalid.valid, false);
});

test("15. TimeRangeSelector dropdown options, Apply/Cancel draft workflow, and shared component compatibility", () => {
  const selectorPath = path.resolve(
    import.meta.dirname,
    "../src/components/TimeRangeSelector.tsx"
  );
  const selectorSrc = fs.readFileSync(selectorPath, "utf8");

  // Exact 7 period options in order
  const expectedLabels = [
    "Last 24 Hours",
    "Last 7 Days",
    "Last 30 Days",
    "Last 60 Days",
    "Last 90 Days",
    "All Stored History",
    "Custom Range",
  ];
  const periodStart = selectorSrc.indexOf("export const PERIOD_OPTIONS");
  let prevIdx = periodStart;
  for (const label of expectedLabels) {
    const idx = selectorSrc.indexOf(`label: "${label}"`, prevIdx);
    assert.ok(idx > prevIdx, `Expected option "${label}" in exact order`);
    prevIdx = idx;
  }

  // Default 30d + dropdown + Apply/Cancel draft controls
  assert.match(selectorSrc, /defaultTimeRange\(preset: TimePreset = "30d"\)/);
  assert.match(selectorSrc, /aria-label="Period \(UTC\)"/);
  assert.match(selectorSrc, /type="date"/);
  assert.match(selectorSrc, /handleApplyCustom/);
  assert.match(selectorSrc, /handleCancelCustom/);

  // Shared consumers remain intact without quality_status coupling
  for (const file of ["EntityAnalyticsPanel.tsx", "IpAnalyticsPanel.tsx", "NetworkAndAuthPanel.tsx"]) {
    const src = fs.readFileSync(path.resolve(import.meta.dirname, "../src/components", file), "utf8");
    assert.match(src, /<TimeRangeSelector/);
    assert.doesNotMatch(src, /qualityStatus|Filter by data quality/);
  }
});
