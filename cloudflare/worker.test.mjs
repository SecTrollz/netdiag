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

test("CLI and confirmed browser intake share a private deduplicated ledger", async t => {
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

  env.TURNSTILE_SECRET = "test-only-secret";
  env.TURNSTILE_SITEKEY = "test-only-public-key";
  const config = await (await call("/v1/web/config")).json();
  assert.equal(config.sitekey, "test-only-public-key");
  assert.equal(JSON.stringify(config).includes(env.TURNSTILE_SECRET), false);
  let challengeHost = "too.example";
  let challengeAction = config.action;
  const siteverify = t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, "https://challenges.cloudflare.com/turnstile/v0/siteverify");
    assert.equal(options.body.get("secret"), env.TURNSTILE_SECRET);
    assert.equal(options.body.get("response"), "test-challenge");
    return Response.json({ success: true, hostname: challengeHost, action: challengeAction });
  });
  const web = (body, origin = "https://mdmcheck.byteswamp.com") => worker.fetch(new Request(
    "https://mdmcheck.byteswamp.com/v1/web/incidents",
    { method: "POST", headers: { Origin: origin, "Content-Type": "application/json" }, body: JSON.stringify(body) },
  ), env);
  const browserNotice = { ...fixture, case_id: "b".repeat(32) };
  const body = { notice: browserNotice, confirmed: true, challenge: "test-challenge" };
  assert.equal((await web(body, "https://wrong.example")).status, 403);
  assert.equal((await web({ ...body, confirmed: false })).status, 400);
  assert.equal((await web({ ...body, private_answers: { owns_device: true } })).status, 400);
  assert.equal((await web({ ...body, notice: { ...browserNotice, technical_observation: "local_probe_reported_absence" } })).status, 400);
  assert.equal(siteverify.mock.callCount(), 0);
  assert.equal((await web(body)).status, 403);
  challengeHost = "mdmcheck.byteswamp.com";
  challengeAction = "other_action";
  assert.equal((await web(body)).status, 403);
  challengeAction = config.action;
  assert.deepEqual(await (await web(body)).json(), { case_id: browserNotice.case_id, status: "accepted" });
  assert.equal((await web(body)).status, 200);
  const browserRows = await (await call("/v1/incidents?after=" + page.next_cursor, "GET", env.NETDIAG_INBOX_TOKEN)).json();
  assert.deepEqual(browserRows.notices, [browserNotice]);
});
