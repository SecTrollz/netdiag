import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  accountId: "4bbe9710b1357f0c9bee06b4d809fd30",
  worker: {
    name: "netdiag-incident-receiver",
    entrypoint: "./web-worker.mjs",
    compatibilityDate: "2026-12-10",
    domains: ["mdmcheck.byteswamp.com"],
    workersDev: false,
    previewUrls: false,
    observability: {
      enabled: true,
      redactQueryString: true,
      logs: { enabled: true, invocationLogs: false },
      traces: { enabled: false },
    },
    env: {
      LEDGER: bindings.d1({ id: "2bcbe652-5891-43de-8be3-4debd7987534", name: "netdiag-incidents" }),
      NETDIAG_INCIDENT_TOKEN: bindings.secret(),
      NETDIAG_INBOX_TOKEN: bindings.secret(),
      TURNSTILE_SECRET: bindings.secret(),
      TURNSTILE_SITEKEY: bindings.text("0x4AAAAAAGoqx0x8NNmP5T17"),
    },
  },
});
