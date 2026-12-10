const PATH = "/v1/incidents";
const WEB_PATH = "/v1/web/incidents";
const WEB_HOST = "mdmcheck.byteswamp.com";
const WEB_ACTION = "incident_intake";
const WEB_OBSERVATION = "management_status_unresolved";
const MAX_BODY = 4096;
const STATUS = "reported_unauthorized_device_management";
const STATEMENT = "A person reporting ownership stated that the device management was unexpected and unauthorized.";
const OBSERVATIONS = new Set([
  "conflicting_management_indicators",
  "management_or_inventory_indicators_reported",
  "local_probe_reported_absence",
  "management_status_unresolved",
]);

function respond(status, body) {
  return Response.json(body, {
    status,
    headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
  });
}

async function authorized(request, token) {
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{32,256}$/.test(token)) return false;
  const header = request.headers.get("Authorization") ?? "";
  if (!/^Bearer [A-Za-z0-9_-]{32,256}$/.test(header)) return false;
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(token), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"],
  );
  const provided = await crypto.subtle.sign("HMAC", key, encoder.encode(header));
  return crypto.subtle.verify("HMAC", key, provided, encoder.encode("Bearer " + token));
}

async function boundedJson(request) {
  if (!request.body || Number(request.headers.get("Content-Length")) > MAX_BODY) {
    return { error: 413 };
  }
  const reader = request.body.getReader();
  const bytes = new Uint8Array(MAX_BODY);
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (length + value.byteLength > MAX_BODY) {
      await reader.cancel();
      return { error: 413 };
    }
    bytes.set(value, length);
    length += value.byteLength;
  }
  try {
    return { value: JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, length))) };
  } catch {
    return { error: 400 };
  }
}

function validDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith("0000")) return false;
  const day = new Date(value + "T00:00:00Z");
  return Number.isFinite(day.getTime()) && day.toISOString().slice(0, 10) === value;
}

function canonicalNotice(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw) || Object.keys(raw).length !== 7
      || raw.schema_version !== 1 || typeof raw.case_id !== "string" || !/^[0-9a-f]{32}$/.test(raw.case_id)
      || !validDate(raw.report_date_utc) || raw.status !== STATUS || raw.statement !== STATEMENT
      || !OBSERVATIONS.has(raw.technical_observation) || raw.legal_determination !== "not_assessed") {
    return null;
  }
  return {
    schema_version: 1,
    case_id: raw.case_id,
    report_date_utc: raw.report_date_utc,
    status: STATUS,
    statement: STATEMENT,
    technical_observation: raw.technical_observation,
    legal_determination: "not_assessed",
  };
}

async function ingest(request, ledger) {
  if (request.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase() !== "application/json") {
    return respond(415, { status: "unsupported_payload" });
  }
  const body = await boundedJson(request);
  if (body.error) return respond(body.error, { status: "invalid_notice" });
  const notice = canonicalNotice(body.value);
  if (!notice) return respond(400, { status: "invalid_notice" });

  return saveNotice(notice, ledger);
}

async function saveNotice(notice, ledger) {
  const payload = JSON.stringify(notice);
  const inserted = await ledger.prepare(
    "INSERT INTO notices (case_id, payload) VALUES (?, ?) ON CONFLICT(case_id) DO NOTHING RETURNING case_id",
  ).bind(notice.case_id, payload).first();
  if (!inserted) {
    const previous = await ledger.prepare("SELECT payload FROM notices WHERE case_id = ?")
      .bind(notice.case_id).first();
    if (previous?.payload !== payload) return respond(409, { status: "conflicting_notice" });
  }
  return respond(200, { case_id: notice.case_id, status: "accepted" });
}

async function webIntake(request, env, url) {
  if (url.hostname !== WEB_HOST || request.headers.get("Origin") !== url.origin) {
    return respond(403, { status: "origin_denied" });
  }
  if (!env.TURNSTILE_SECRET || !env.TURNSTILE_SITEKEY) {
    return respond(503, { status: "intake_unavailable" });
  }
  if (request.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase() !== "application/json") {
    return respond(415, { status: "unsupported_payload" });
  }
  const body = await boundedJson(request);
  if (body.error) return respond(body.error, { status: "invalid_notice" });
  const input = body.value;
  if (!input || typeof input !== "object" || Object.keys(input).length !== 3
      || input.confirmed !== true || typeof input.challenge !== "string"
      || input.challenge.length === 0 || input.challenge.length > 2048) {
    return respond(400, { status: "invalid_notice" });
  }
  const notice = canonicalNotice(input.notice);
  if (!notice || notice.technical_observation !== WEB_OBSERVATION) {
    return respond(400, { status: "invalid_notice" });
  }
  let result;
  try {
    const verified = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body: new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: input.challenge }),
      signal: AbortSignal.timeout(8000),
    });
    if (!verified.ok) return respond(503, { status: "verification_unavailable" });
    result = await verified.json();
  } catch {
    return respond(503, { status: "verification_unavailable" });
  }
  if (!result || result.success !== true || result.hostname !== WEB_HOST || result.action !== WEB_ACTION) {
    return respond(403, { status: "verification_failed" });
  }
  return saveNotice(notice, env.LEDGER);
}

async function inbox(url, ledger) {
  const value = url.searchParams.get("after") ?? "0";
  const cursor = Number(value);
  if (!/^\d{1,16}$/.test(value) || !Number.isSafeInteger(cursor)) {
    return respond(400, { status: "invalid_cursor" });
  }
  const { results } = await ledger.prepare(
    "SELECT sequence, payload FROM notices WHERE sequence > ? ORDER BY sequence LIMIT 100",
  ).bind(cursor).all();
  return respond(200, {
    notices: results.map(row => JSON.parse(row.payload)),
    next_cursor: results.at(-1)?.sequence ?? cursor,
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/v1/web/config") {
      return respond(200, {
        sitekey: env.TURNSTILE_SECRET ? env.TURNSTILE_SITEKEY ?? null : null,
        action: WEB_ACTION,
        observation: WEB_OBSERVATION,
        statement: STATEMENT,
        status: STATUS,
      });
    }
    if (request.method === "POST" && url.pathname === WEB_PATH) {
      try {
        return await webIntake(request, env, url);
      } catch {
        return respond(503, { status: "ledger_unavailable" });
      }
    }
    if (request.method === "GET" && url.pathname === "/healthz") {
      try {
        await env.LEDGER.prepare("SELECT sequence FROM notices LIMIT 1").first();
        return respond(200, { status: "ready" });
      } catch {
        return respond(503, { status: "ledger_unavailable" });
      }
    }
    if (url.pathname !== PATH) return respond(404, { status: "not_found" });
    if (request.method !== "GET" && request.method !== "POST") {
      return respond(405, { status: "method_not_allowed" });
    }
    const token = request.method === "POST" ? env.NETDIAG_INCIDENT_TOKEN : env.NETDIAG_INBOX_TOKEN;
    if (!await authorized(request, token)) return respond(401, { status: "unauthorized" });
    try {
      return request.method === "POST" ? await ingest(request, env.LEDGER) : await inbox(url, env.LEDGER);
    } catch {
      return respond(503, { status: "ledger_unavailable" });
    }
  },
};
