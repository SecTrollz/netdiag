import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import test from "node:test";
import worker from "./worker.mjs";

const fixture = {
  schema_version: 1,
  case_id: "a".repeat(32),
  report_date_utc: "2026-12-10",
  status: "reported_unauthorized_device_management",
  statement: "A person reporting ownership stated that the device management was unexpected and unauthorized.",
  technical_observation: "management_status_unresolved",
  legal_determination: "not_assessed",
};

test("authenticated inbox and ingestion use separate credentials and SQLite deduplication", async () => {
  using database = new DatabaseSync(":memory:");
  database.exec(readFileSync(new URL("./schema.sql", import.meta.url), "utf8"));
  const env = {
    NETDIAG_INCIDENT_TOKEN: "A".repeat(40),
    NETDIAG_INBOX_TOKEN: "B".repeat(40),
    LEDGER: {
      prepare(sql) {
        const statement = database.prepare(sql);
        const attach = (...args) => ({
          first: async () => statement.get(...args),
          all: async () => ({ results: statement.all(...args) }),
        });
        return { ...attach(), bind: attach };
      },
    },
  };
  const call = (path, method = "GET", token, payload) => worker.fetch(new Request(
    "https://mdmcheck.byteswamp.com" + path, {
      method,
      headers: token ? { Authorization: "Bearer " + token, "Content-Type": "application/json" } : {},
      body: payload === undefined ? undefined : JSON.stringify(payload),
    },
  ), env);
  const submit = payload => call("/v1/incidents", "POST", env.NETDIAG_INCIDENT_TOKEN, payload);

  assert.equal((await call("/healthz")).status, 200);
  assert.equal((await call("/v1/incidents")).status, 401);
  assert.equal((await call("/v1/incidents", "GET", env.NETDIAG_INCIDENT_TOKEN)).status, 401);
  assert.equal((await call("/v1/incidents", "POST", env.NETDIAG_INBOX_TOKEN, fixture)).status, 401);
  assert.equal((await submit({ ...fixture, private: "should not be stored" })).status, 400);
  assert.equal((await submit({ ...fixture, report_date_utc: "2026-02-30" })).status, 400);
  assert.equal((await submit("x".repeat(5000))).status, 413);
  assert.deepEqual(await (await submit(fixture)).json(), { case_id: fixture.case_id, status: "accepted" });
  assert.equal((await submit(fixture)).status, 200);
  assert.equal((await submit({ ...fixture, technical_observation: "local_probe_reported_absence" })).status, 409);

  const page = await (await call("/v1/incidents", "GET", env.NETDIAG_INBOX_TOKEN)).json();
  assert.deepEqual(page.notices, [fixture]);
  assert.ok(page.next_cursor >= 1);
  assert.deepEqual(await (await call("/v1/incidents?after=" + page.next_cursor, "GET", env.NETDIAG_INBOX_TOKEN)).json(), {
    notices: [],
    next_cursor: page.next_cursor,
  });
});
