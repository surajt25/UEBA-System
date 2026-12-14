import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import {
  clampPageForTotal,
  createBehavioralPoller,
  resolveDynamicTimeRange,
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
