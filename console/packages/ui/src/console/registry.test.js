import test from "node:test";
import assert from "node:assert/strict";
import { canWrite, makeContext, resolveCapabilities, visible } from "./registry.js";

test("capabilities fill in the defaults and merge retention", () => {
  const caps = resolveCapabilities({ identity: "sso", retention: { editable: true } });
  assert.equal(caps.identity, "sso");
  assert.equal(caps.kong_connections, false);
  assert.deepEqual(caps.retention, { editable: true, min_days: null, max_days: null });
  assert.equal(resolveCapabilities(null).identity, "single-admin");
});

test("entries are filtered by show() and sorted by order, then registration", () => {
  const ctx = makeContext({ capabilities: { kong_connections: false }, me: { actions: ["events.read"] }, mode: "live" });
  const items = [
    { id: "b", order: 20 },
    { id: "kong", order: 10, show: (c) => c.capabilities.kong_connections },
    { id: "a", order: 20 },
    { id: "first", order: 5, show: (c) => c.can("events.read") },
  ];
  assert.deepEqual(visible(items, ctx).map((i) => i.id), ["first", "b", "a"]);
});

test("writing needs config.write on a live console; the demo writes in the tab", () => {
  assert.equal(canWrite(makeContext({ me: { actions: ["config.write"] }, mode: "live" })), true);
  assert.equal(canWrite(makeContext({ me: { actions: ["config.read"] }, mode: "live" })), false);
  assert.equal(canWrite(makeContext({ me: null, mode: "demo" })), true);
  assert.equal(canWrite(makeContext({ me: { actions: ["config.write"] }, mode: "sample" })), false);
});
