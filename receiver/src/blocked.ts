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
// One thing it can see for itself, on a hostname that is in its zone's mTLS
// hosts (BLOCKED_MTLS_HOST names it): whether this browser presents the
// device's client certificate, which is how Access tells devices apart in
// Posture only mode. A browser asks the person to pick a certificate as soon
// as it connects to such a hostname, so the page does not do that on its
// own: opened on any other hostname of the portal (workers.dev, say) it is
// the plain list with a "Diagnose" button, a link to the same page on the
// mTLS hostname. There it says which half of the list applies: no
// certificate (the client, or the certificate prompt), one Cloudflare did
// not accept, or a recognised device (BorderCheck's result, or the account).
// Cloudflare verified the certificate; its common name, the device ID, is
// shown and used for nothing else. Unset: no button, no diagnosis.

import { accessClaims } from "./auth";
import type { Env } from "./env";
import { html, layout, MARK, note, page } from "./html";
import type { I18n } from "./i18n";
import { json } from "./ingest";
import { GLYPH_OK } from "./selfreport";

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

// mtlsHost: the configured hostname, if it is a plain hostname.
const mtlsHost = (env: Env) => (/^[a-z0-9.-]{1,253}$/.test(env.BLOCKED_MTLS_HOST ?? "") ? env.BLOCKED_MTLS_HOST! : "");
// seesCert: this request came in on the hostname where browsers present the certificate.
const seesCert = (req: Request, env: Env) => !!mtlsHost(env) && new URL(req.url).hostname === mtlsHost(env);

// macKeychain: Cloudflare's client puts the device certificate in the macOS
// System keychain, where a browser needs an administrator's name and password
// every time it uses the key, with no "Always Allow". Opening the key to all
// applications, once, ends that. Folded: only Mac users with the prompt need it.
const macKeychain = (L: I18n) =>
  html`<details class="alt"><summary>${L.t("mac.summary")}</summary><div><p class="muted small">${L.t("mac.lead")}</p><p class="muted small">${L.t("mac.cmd")}</p><ol class="steps">${(["mac.s1", "mac.s2", "mac.s3", "mac.s4", "mac.s5", "mac.s6"] as const).map(
    (k) => html`<li><span>${L.t(k)}</span></li>`,
  )}</ol><img class="shot" src="/img/keychain-key.webp" width="1068" height="777" loading="lazy" alt="${L.s("mac.imgAlt")}"><p class="muted small">${L.t("mac.cancelled")}</p></div></details>`;

export function blockedPage(req: Request, env: Env, L: I18n): Response {
  if (!env.POSTURE_ACCESS_AUD || !env.ACCESS_TEAM_DOMAIN) return json({ error: "not found" }, 404);
  if (req.method !== "GET" && req.method !== "HEAD") return new Response("method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  const cert = seesCert(req, env) ? certOf(req) : undefined;
  const diagnose =
    !cert && mtlsHost(env)
      ? html`<div class="diag"><a class="btn primary" href="https://${mtlsHost(env)}/blocked">${L.t("blocked.diagnose")}</a><p class="muted small">${L.t("blocked.diagnoseHint")}</p></div>`
      : "";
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
${diagnose}${macKeychain(L)}<p class="muted small">${L.t("blocked.help")}</p></div>`;
  // 403: this is what the person got instead of the application.
  return page(layout(L, L.s("blocked.title"), null, body), 403);
}

// GET /test (and /passed, its first name): the other half. An Access application in front of this path,
// with the same device posture requirement and /blocked as its deny URLs,
// makes one link to hand people: a machine that qualifies lands here, one
// that does not lands on /blocked. The page shows nothing about the machine;
// that Access let the request through is the whole message.
//
// The portal is also reachable without Access (workers.dev, or a mistake in
// the application), so the Access JWT is checked here: signed by
// ACCESS_TEAM_DOMAIN's keys, for PASSED_ACCESS_AUD, a person (an email).
// Anything else: 404, as if the page were not there. Unset
// PASSED_ACCESS_AUD: 404 too.
export async function passedPage(req: Request, env: Env, L: I18n, now = Date.now()): Promise<Response> {
  if (!env.PASSED_ACCESS_AUD || !env.ACCESS_TEAM_DOMAIN) return json({ error: "not found" }, 404);
  if (req.method !== "GET" && req.method !== "HEAD") return new Response("method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  const claims = await accessClaims(req, env, env.PASSED_ACCESS_AUD, now);
  const email = typeof claims?.email === "string" ? claims.email.slice(0, 254) : "";
  if (!email) return json({ error: "not found" }, 404);
  const cert = seesCert(req, env) ? certOf(req) : undefined;
  const body = html`<div class="blocked"><div class="status-mark s-pass">${GLYPH_OK}</div><p class="eyebrow">${L.t("blocked.eyebrow")}</p><h1>${L.t("passed.h1")}</h1>
<p class="lead">${L.t("passed.lead", { email })}</p>
${cert?.state === "ok" ? html`<p class="muted small">${L.t("passed.device", { device: cert.device })}</p>` : ""}
<p class="muted small">${L.t("passed.keep")}</p>${macKeychain(L)}</div>`;
  return page(layout(L, L.s("passed.title"), null, body));
}
