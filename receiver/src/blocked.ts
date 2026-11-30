// GET /blocked: where a Cloudflare Access application sends a person it did
// not let in (the application's "custom deny URL"), for applications whose
// policy requires the BorderCheck posture score.
//
// Access tells this page nothing: not who was refused, not from which
// machine, not why (wrong account, no client certificate, score too low all
// land here). So the page is static and public, looks nothing up, and says
// what to check rather than what is wrong. Without device posture configured
// (POSTURE_ACCESS_AUD) there is nothing to explain: 404 like any unknown path.

import type { Env } from "./env";
import { html, layout, MARK, page } from "./html";
import type { I18n } from "./i18n";
import { json } from "./ingest";

export function blockedPage(req: Request, env: Env, L: I18n): Response {
  if (!env.POSTURE_ACCESS_AUD || !env.ACCESS_TEAM_DOMAIN) return json({ error: "not found" }, 404);
  if (req.method !== "GET" && req.method !== "HEAD") return new Response("method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  const body = html`<div class="blocked"><div class="head"><span class="mark lg">${MARK}</span><p class="eyebrow">${L.t("blocked.eyebrow")}</p></div><h1>${L.t("blocked.h1")}</h1>
<p class="lead">${L.t("blocked.lead")}</p>
<div class="panel"><ol class="steps"><li><span>${L.t("blocked.warp")}</span></li><li><span>${L.t("blocked.cert")}</span></li><li><span>${L.t("blocked.check")}</span></li><li><span>${L.t("blocked.send")}</span></li><li><span>${L.t("blocked.account")}</span></li></ol></div>
<p class="muted small">${L.t("blocked.help")}</p></div>`;
  // 403: this is what the person got instead of the application.
  return page(layout(L, L.s("blocked.title"), null, body), 403);
}
