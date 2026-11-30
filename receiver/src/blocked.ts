// GET /blocked: where a Cloudflare Access application sends a person it did
// not let in (the application's custom deny URLs), for applications whose
// policy requires the BorderCheck posture score.
//
// Access tells this page nothing: not who was refused, not from which
// machine, not why (wrong account, no client certificate, score too low all
// land here). So the page is public, looks nothing up, and lists what to
// check. Without device posture configured (POSTURE_ACCESS_AUD) there is
// nothing to explain: 404 like any unknown path.
//
// One thing it can see for itself, with BLOCKED_MTLS=1 and the portal's own
// hostname in its zone's mTLS hosts: whether this browser presents the
// device's client certificate, which is how Access tells devices apart in
// Posture only mode. Then the page says which half of the list applies: no
// certificate (the client, or the certificate prompt), or a recognised device
// (BorderCheck's result, or the account). Cloudflare verified the certificate;
// its common name, the device ID, is shown and used for nothing else. Without
// the var the page cannot tell "not sent" from "this hostname never asks",
// and says nothing.

import type { Env } from "./env";
import { html, layout, MARK, note, page } from "./html";
import type { I18n } from "./i18n";
import { json } from "./ingest";

export type Cert = { state: "none" } | { state: "rejected"; why: string } | { state: "ok"; device: string };

// certOf reads what Cloudflare's edge says about the client certificate
// (request.cf.tlsClientAuth). Anything unexpected reads as "none".
export function certOf(req: Request): Cert {
  const t = (req as { cf?: { tlsClientAuth?: Record<string, unknown> } }).cf?.tlsClientAuth;
  const s = (v: unknown) => (typeof v === "string" ? v : "");
  if (!t || s(t.certPresented) !== "1") return { state: "none" };
  const verified = s(t.certVerified);
  if (verified !== "SUCCESS") return { state: "rejected", why: verified.slice(0, 80) || "?" };
  const cn = /(?:^|,)\s*CN=([^,]{1,80})/.exec(s(t.certSubjectDN));
  return { state: "ok", device: cn ? cn[1].trim() : "?" };
}

export function blockedPage(req: Request, env: Env, L: I18n): Response {
  if (!env.POSTURE_ACCESS_AUD || !env.ACCESS_TEAM_DOMAIN) return json({ error: "not found" }, 404);
  if (req.method !== "GET" && req.method !== "HEAD") return new Response("method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  const cert = env.BLOCKED_MTLS === "1" ? certOf(req) : undefined;
  const found =
    cert?.state === "none"
      ? note(L.t("blocked.noCert"), "s-warn")
      : cert?.state === "rejected"
        ? note(L.t("blocked.badCert", { why: cert.why }), "s-fail")
        : cert?.state === "ok"
          ? note(L.t("blocked.recognised", { device: cert.device }), "s-pass")
          : "";
  // The steps the finding rules out are dimmed, not removed: it is one request's view.
  const off = (n: number) => (cert?.state === "ok" ? n <= 2 : cert ? n >= 3 : false);
  const step = (n: number, body: unknown) => html`<li${off(n) ? html` class="off"` : ""}><span>${body}</span></li>`;
  const body = html`<div class="blocked"><div class="head"><span class="mark lg">${MARK}</span><p class="eyebrow">${L.t("blocked.eyebrow")}</p></div><h1>${L.t("blocked.h1")}</h1>
<p class="lead">${L.t(cert ? "blocked.leadSeen" : "blocked.lead")}</p>
${found}<div class="panel"><ol class="steps">${step(1, L.t("blocked.warp"))}${step(2, L.t("blocked.cert"))}${step(3, L.t("blocked.check"))}${step(4, L.t("blocked.send"))}${step(5, L.t("blocked.account"))}</ol></div>
<p class="muted small">${L.t("blocked.help")}</p></div>`;
  // 403: this is what the person got instead of the application.
  return page(layout(L, L.s("blocked.title"), null, body), 403);
}
