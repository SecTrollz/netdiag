import receiver from "./worker.mjs";
import page from "./web/index.html?raw";
import style from "./web/styles.css?raw";
import script from "./web/intake.js?raw";

const assets = {
  "/": [page, "text/html; charset=utf-8"],
  "/styles.css": [style, "text/css; charset=utf-8"],
  "/intake.js": [script, "application/javascript; charset=utf-8"],
};

export default {
  fetch(request, env) {
    const path = new URL(request.url).pathname;
    const asset = Object.hasOwn(assets, path) ? assets[path] : null;
    if (!asset || !["GET", "HEAD"].includes(request.method)) return receiver.fetch(request, env);
    return new Response(request.method === "HEAD" ? null : asset[0], {
      headers: {
        "Content-Type": asset[1],
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; style-src 'self'; frame-src https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
      },
    });
  },
};
