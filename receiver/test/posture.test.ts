import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { resetAccessKeys } from "../src/auth";
import { adminPost, BASE, call, enrolled, env, post, report, result } from "./helpers";

// Cloudflare Zero Trust custom device posture: /posture/cloudflare.

const TEAM = "sample.cloudflareaccess.com";
const AUD = "posture-aud-5678";
const CLIENT = "abc123.access";
const E = { ACCESS_TEAM_DOMAIN: TEAM, POSTURE_ACCESS_AUD: AUD };

let keys: CryptoKeyPair;
let jwk: JsonWebKey;
const b64url = (b: ArrayBuffer | Uint8Array) =>
  btoa(String.fromCharCode(...new Uint8Array(b instanceof Uint8Array ? b : new Uint8Array(b))))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
const text = (o: unknown) => b64url(new TextEncoder().encode(JSON.stringify(o)));
async function jwt(claims: Record<string, unknown>) {
  const head = text({ alg: "RS256", kid: "k1", typ: "JWT" });
  const body = text(claims);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", keys.privateKey, new TextEncoder().encode(`${head}.${body}`));
  return `${head}.${body}.${b64url(sig)}`;
}
const service = (extra: Record<string, unknown> = {}) => ({
  aud: [AUD], iss: `https://${TEAM}`, exp: Math.floor(Date.now() / 1000) + 600, common_name: CLIENT, ...extra,
});

beforeAll(async () => {
  keys = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  jwk = (await crypto.subtle.exportKey("jwk", keys.publicKey)) as JsonWebKey;
});

const realFetch = globalThis.fetch;
function stubCerts() {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url === `https://${TEAM}/cdn-cgi/access/certs`) return Response.json({ keys: [{ ...jwk, kid: "k1", alg: "RS256" }] });
    return realFetch(input, init);
  });
}
afterEach(() => {
  vi.restoreAllMocks();
  resetAccessKeys();
});

async function ask(devices: unknown[], claims = service(), e: Record<string, string> = E) {
  const res = await call(
    new Request(`${BASE}/posture/cloudflare`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-access-jwt-assertion": await jwt(claims) },
      body: JSON.stringify({ devices }),
    }),
    e,
  );
  return { status: res.status, body: res.status === 200 ? await res.json<any>() : null };
}

const dev = (id: string, o: Record<string, string> = {}) => ({ device_id: id, email: "", serial_number: "", mac_address: "", virtual_ipv4: "", hostname: "", ...o });
const host = (serial: string, hostname = "an-mbp") => ({ host: { os: "darwin", arch: "arm64", hostname, serial } });

describe("device posture for Cloudflare Zero Trust", () => {
  it("scores machines by serial, then by email and hostname", async () => {
    stubCerts();
    const ok = await enrolled("ok@domain.com", "Dev");
    const failing = await enrolled("fail@domain.com", "Dev");
    const warn = await enrolled("warn@domain.com", "Dev");
    const comp = await enrolled("comp@domain.com", "Dev");
    const revoked = await enrolled("rev@domain.com", "Dev");
    const silent = await enrolled("old@domain.com", "Dev");
    const byName = await enrolled("name@domain.com", "Dev");
    const send = (m: { token: string }, extra: Record<string, unknown>, results: unknown[]) => post(report(extra, results), { token: m.token });
    await send(ok, host("C02OK"), [result("firewall", "pass")]);
    await send(failing, host("C02FAIL"), [result("firewall", "fail", { severity: "high" })]);
    await send(warn, host("C02WARN"), [result("firewall", "warn")]);
    await send(comp, { ...host("C02COMP"), compromised: true, compromise_checks: ["startup"] }, [result("startup", "fail", { compromise: [{ what: { key: "compromise.startupDownloadRun" } }] })]);
    await send(revoked, host("C02REV"), [result("firewall", "pass")]);
    await send(silent, host("C02OLD"), [result("firewall", "pass")]);
    await send(byName, host("", "Name-MBP"), [result("firewall", "pass")]);
    await adminPost(`/admin/machine/${revoked.install_id}/revoke`);
    await env.DB.prepare("UPDATE machines SET last_seen = '2020-01-01T00:00:00Z' WHERE install_id = ?").bind(silent.install_id).run();

    const r = await ask([
      dev("d-ok", { serial_number: "c02ok" }), // case does not matter
      dev("d-fail", { serial_number: "C02FAIL" }),
      dev("d-warn", { serial_number: "C02WARN" }),
      dev("d-comp", { serial_number: "C02COMP" }),
      dev("d-rev", { serial_number: "C02REV" }),
      dev("d-old", { serial_number: "C02OLD" }),
      dev("d-name", { email: "Name@domain.com", hostname: "name-mbp.local" }),
      dev("d-unknown", { serial_number: "NOPE", email: "x@domain.com" }),
      dev("d-blank"),
    ]);
    expect(r.status).toBe(200);
    const score = Object.fromEntries(Object.entries(r.body.result).map(([k, v]: [string, any]) => [k, v.score]));
    // Fresh fail and warning: within their grace; compromised: never.
    expect(score).toEqual({ "d-ok": 100, "d-fail": 70, "d-warn": 90, "d-comp": 0, "d-rev": 0, "d-old": 0, "d-name": 100, "d-unknown": 0, "d-blank": 0 });
    expect(r.body.result["d-ok"].s2s_id).toBe("");

    // Past the grace (defaults: 3 days for a fail, 7 for a warning): 0.
    const back = (id: string, days: number) =>
      env.DB.prepare("UPDATE checks SET since = ? WHERE install_id = ?").bind(new Date(Date.now() - days * 86400_000).toISOString(), id).run();
    await back(failing.install_id, 2.9);
    await back(warn.install_id, 6.9);
    let s2 = (await ask([dev("f", { serial_number: "C02FAIL" }), dev("w", { serial_number: "C02WARN" })])).body.result;
    expect([s2.f.score, s2.w.score]).toEqual([70, 90]);
    await back(failing.install_id, 3.1);
    await back(warn.install_id, 7.1);
    s2 = (await ask([dev("f", { serial_number: "C02FAIL" }), dev("w", { serial_number: "C02WARN" })])).body.result;
    expect([s2.f.score, s2.w.score]).toEqual([0, 0]);
  });

  it("takes the grace periods from the role's access section", async () => {
    stubCerts();
    const m = await enrolled("an@domain.com", "Strict");
    await env.DB.prepare("UPDATE roles SET policy = ? WHERE id = ?")
      .bind(JSON.stringify({ access: { warn_grace: "720h", fail_grace: "0" } }), m.roleId).run();
    await post(report(host("C02S"), [result("firewall", "fail", { severity: "high" })]), { token: m.token });
    expect((await ask([dev("d", { serial_number: "C02S" })])).body.result.d.score).toBe(0); // no grace for a fail
    await post(report(host("C02S"), [result("firewall", "warn")]), { token: m.token });
    await env.DB.prepare("UPDATE checks SET since = ? WHERE install_id = ?").bind(new Date(Date.now() - 20 * 86400_000).toISOString(), m.install_id).run();
    expect((await ask([dev("d", { serial_number: "C02S" })])).body.result.d.score).toBe(90); // 30 days for a warning
  });

  it("installed again on the same computer: the install that reported last counts, not the one left behind", async () => {
    stubCerts();
    const old = await enrolled("an@domain.com", "Dev");
    const again = await enrolled("an@domain.com", "Dev");
    await post(report(host("C02AGAIN"), [result("firewall", "fail", { severity: "high" })]), { token: old.token });
    await env.DB.prepare("UPDATE checks SET since = '2020-01-01T00:00:00Z' WHERE install_id = ?").bind(old.install_id).run();
    await env.DB.prepare("UPDATE machines SET last_seen = ? WHERE install_id = ?").bind(new Date(Date.now() - 3600_000).toISOString(), old.install_id).run();
    expect((await ask([dev("d", { serial_number: "C02AGAIN" })])).body.result.d.score).toBe(0);
    await post(report(host("C02AGAIN"), [result("firewall", "pass")]), { token: again.token });
    expect((await ask([dev("d", { serial_number: "C02AGAIN" })])).body.result.d.score).toBe(100);
  });

  it("a warning of low severity never takes access away; one above low does, after its grace", async () => {
    stubCerts();
    const m = await enrolled("an@domain.com", "Dev");
    const score = async () => (await ask([dev("d", { serial_number: "C02LOW" })])).body.result.d.score;
    const old = () => env.DB.prepare("UPDATE checks SET since = '2020-01-01T00:00:00Z' WHERE install_id = ?").bind(m.install_id).run();
    await post(report(host("C02LOW"), [result("firewall", "warn", { severity: "low" })]), { token: m.token });
    await old();
    expect(await score()).toBe(100);
    await post(report(host("C02LOW"), [result("firewall", "warn", { severity: "low" }), result("sharing", "warn", { severity: "medium" })]), { token: m.token });
    expect(await score()).toBe(90); // the medium one began just now: the old low one does not start the clock
    await old();
    expect(await score()).toBe(0);
  });

  it("the serial from enrollment counts before the first report: still 0 (never reported)", async () => {
    stubCerts();
    const m = await enrolled("an@domain.com", "Dev");
    await env.DB.prepare("UPDATE enrollments SET serial = 'C02NEW' WHERE install_id = ?").bind(m.install_id).run();
    expect((await ask([dev("d", { serial_number: "C02NEW" })])).body.result.d.score).toBe(0);
  });

  it("only a service token through the posture Access app gets an answer", async () => {
    stubCerts();
    expect((await ask([dev("d")], service(), {})).status).toBe(404); // not set up
    expect((await ask([dev("d")], service({ email: "someone@domain.com" }))).status).toBe(401); // a person
    expect((await ask([dev("d")], service({ aud: ["other"] }))).status).toBe(401);
    expect((await ask([dev("d")], service({ common_name: "other.access" }), { ...E, POSTURE_CLIENT_ID: CLIENT })).status).toBe(401);
    expect((await ask([dev("d")], service(), { ...E, POSTURE_CLIENT_ID: CLIENT })).status).toBe(200);
    // Several organisations: a list of client IDs.
    const two = { ...E, POSTURE_CLIENT_ID: `${CLIENT}, second.access` };
    expect((await ask([dev("d")], service({ common_name: "second.access" }), two)).status).toBe(200);
    expect((await ask([dev("d")], service(), two)).status).toBe(200);
    expect((await ask([dev("d")], service({ common_name: "other.access" }), two)).status).toBe(401);
    const none = await call(new Request(`${BASE}/posture/cloudflare`, { method: "POST", body: "{}" }), E);
    expect(none.status).toBe(401);
    expect((await ask(Array.from({ length: 1001 }, (_, i) => dev(`d${i}`)))).status).toBe(400);
  });
});

describe("the access section of a role", () => {
  it("is validated, and never served to machines", async () => {
    const { validateRolePolicy } = await import("../src/roles");
    const now = new Date();
    expect(validateRolePolicy({ access: { warn_grace: "168h", fail_grace: "0" } }, now)).toEqual([]);
    for (const bad of [{ fail_grace: "3d" }, { warn_grace: "2161h" }, { extra: "1h" }]) {
      expect(validateRolePolicy({ access: bad }, now).length).toBeGreaterThan(0);
    }
    const m = await enrolled("an@domain.com", "Dev");
    await env.DB.prepare("UPDATE roles SET policy = ? WHERE id = ?").bind(JSON.stringify({ access: { fail_grace: "24h" } }), m.roleId).run();
    const { getPolicy } = await import("./helpers");
    const served = await (await getPolicy(m.token)).json<Record<string, unknown>>();
    expect(served.access).toBeUndefined();
    expect(served.report).toBeTruthy();
  });
});

describe("who may change the grace periods", () => {
  it("not MCP, not a named admin; spelling out the defaults is no change", async () => {
    const { MCP_ROLE_RULES, policyGuard } = await import("../src/fleet");
    expect(policyGuard({ access: { warn_grace: "168h", fail_grace: "72h" } }, {}, MCP_ROLE_RULES)).toEqual([]);
    expect(policyGuard({ access: { fail_grace: "720h" } }, {}, MCP_ROLE_RULES).join()).toContain("access");

    const { saveRole } = await import("../src/portal");
    const adminId = (await env.DB.prepare("INSERT INTO admins (name, token_hash, created_at, created_by) VALUES ('Kien', 'x', '2026-01-01', 'test') RETURNING id").first<number>("id"))!;
    const scope = { admin: adminId, roles: [] as number[] };
    const ok = await saveRole(env, "Kien", { name: "Mine", policyText: JSON.stringify({ access: { warn_grace: "168h" } }) }, {}, scope);
    expect(ok.ok).toBe(true);
    const longer = await saveRole(env, "Kien", { name: "Mine2", policyText: JSON.stringify({ access: { fail_grace: "720h" } }) }, {}, scope);
    expect(longer.ok).toBe(false);
    const owner = await saveRole(env, "admin token", { name: "Mine3", policyText: JSON.stringify({ access: { fail_grace: "720h" } }) });
    expect(owner.ok).toBe(true);
  });
});

describe("silence follows the role's report interval", () => {
  it("a weekly role gets interval + 2 days, a daily one SILENT_DAYS", async () => {
    const { silentAfter } = await import("../src/roles");
    const day = 86400_000;
    expect(silentAfter(JSON.stringify({ report: { interval: "168h" } }), 7)).toBe(9 * day);
    expect(silentAfter(JSON.stringify({ report: { interval: "24h" } }), 7)).toBe(7 * day);
    expect(silentAfter("{}", 7)).toBe(7 * day);
    expect(silentAfter("not json", 3)).toBe(3 * day);

    stubCerts();
    const m = await enrolled("an@domain.com", "Weekly");
    await env.DB.prepare("UPDATE roles SET policy = ? WHERE id = ?").bind(JSON.stringify({ report: { interval: "168h" } }), m.roleId).run();
    await post(report(host("C02W"), [result("firewall", "pass")]), { token: m.token });
    const ago = (days: number) => env.DB.prepare("UPDATE machines SET last_seen = ? WHERE install_id = ?").bind(new Date(Date.now() - days * day).toISOString(), m.install_id).run();
    await ago(8); // past SILENT_DAYS, before the weekly report + 2 days
    expect((await ask([dev("d", { serial_number: "C02W" })])).body.result.d.score).toBe(100);
    await ago(9.1);
    expect((await ask([dev("d", { serial_number: "C02W" })])).body.result.d.score).toBe(0);
  });
});

describe("/blocked: where an Access application sends a refused person", () => {
  it("is not there without device posture configured", async () => {
    expect((await call(new Request(`${BASE}/blocked`))).status).toBe(404);
  });

  it("says what to check, in the person's language, and looks nothing up", async () => {
    const res = await call(new Request(`${BASE}/blocked`, { headers: { cookie: "bc_lang=vi" } }), { ...env, ...E });
    expect(res.status).toBe(403);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const body = await res.text();
    expect(body).toContain("Máy này chưa đủ điều kiện truy cập");
    expect(body).toContain("<code>bordercheck send -force</code>");
    expect(body).not.toContain('href="/admin');
    const en = await (await call(new Request(`${BASE}/blocked`), { ...env, ...E })).text();
    expect(en).toContain("This device does not yet qualify for access");
  });

  it("carries the folded Mac instructions for the keychain password prompt", async () => {
    const t = await (await call(new Request(`${BASE}/blocked`, { headers: { cookie: "bc_lang=vi" } }), { ...env, ...E })).text();
    expect(t).toContain("<details");
    expect(t).toContain("Imported Private Key");
    expect(t).toContain("Allow all applications to access this item");
    expect(t).toContain('src="/img/keychain-key.webp"');
    const img = await call(new Request(`${BASE}/img/keychain-key.webp`), { ...env, ...E });
    expect(img.headers.get("content-type")).toBe("image/webp");
    expect(new TextDecoder().decode((await img.arrayBuffer()).slice(0, 4))).toBe("RIFF");
  });

  it("only answers GET", async () => {
    expect((await call(new Request(`${BASE}/blocked`, { method: "POST" }), { ...env, ...E })).status).toBe(405);
  });
});

describe("/blocked on BLOCKED_MTLS_HOST: what this browser's client certificate says", () => {
  const M = { ...E, BLOCKED_MTLS_HOST: "bordercheck.example.com" };
  const withCert = (tls?: Record<string, string>) => {
    const req = new Request(`${BASE}/blocked`);
    if (tls) Object.defineProperty(req, "cf", { value: { tlsClientAuth: tls } });
    return req;
  };

  it("no certificate: the client and the certificate prompt, the rest dimmed", async () => {
    for (const tls of [undefined, { certPresented: "0", certVerified: "NONE" }]) {
      const body = await (await call(withCert(tls), { ...env, ...M })).text();
      expect(body).toContain("did not send this computer");
      expect(body.match(/<li class="off">/g)?.length).toBe(3);
    }
  });

  it("a verified certificate: the device is named and the first two steps are dimmed", async () => {
    const body = await (await call(withCert({ certPresented: "1", certVerified: "SUCCESS", certSubjectDN: "CN=01a1ef3c-bb78-1493-a545-880f660a4a74" }), { ...env, ...M })).text();
    expect(body).toContain("This computer was recognised");
    expect(body).toContain("<code>01a1ef3c-bb78-1493-a545-880f660a4a74</code>");
    expect(body.match(/<li class="off">/g)?.length).toBe(2);
  });

  it("a certificate Cloudflare did not accept, and a common name with markup, are text", async () => {
    const bad = await (await call(withCert({ certPresented: "1", certVerified: "FAILED:certificate has expired" }), { ...env, ...M })).text();
    expect(bad).toContain("was not accepted");
    expect(bad).toContain("FAILED:certificate has expired");
    const odd = await (await call(withCert({ certPresented: "1", certVerified: "SUCCESS", certSubjectDN: "CN=<script>x</script>" }), { ...env, ...M })).text();
    expect(odd).not.toContain("<script>x");
  });

  it("on another hostname of the portal: no diagnosis, a Diagnose link to the mTLS hostname", async () => {
    const req = new Request("https://portal.example.workers.dev/blocked");
    Object.defineProperty(req, "cf", { value: { tlsClientAuth: { certPresented: "1", certVerified: "SUCCESS", certSubjectDN: "CN=abc" } } });
    const body = await (await call(req, { ...env, ...M })).text();
    expect(body).not.toContain("This computer was recognised");
    expect(body).not.toContain('class="off"');
    expect(body).toContain('<a class="btn primary" href="https://bordercheck.example.com/blocked">Diagnose</a>');
    // On the mTLS hostname the certificate was already asked for: no button.
    expect(await (await call(withCert(), { ...env, ...M })).text()).not.toContain(">Diagnose<");
    // A value that is not a hostname is ignored.
    expect(await (await call(req, { ...env, ...E, BLOCKED_MTLS_HOST: "x/y\"><" })).text()).not.toContain(">Diagnose<");
  });

  it("without the var it says nothing about certificates", async () => {
    const body = await (await call(withCert({ certPresented: "1", certVerified: "SUCCESS", certSubjectDN: "CN=abc" }), { ...env, ...E })).text();
    expect(body).not.toContain("recognised");
    expect(body).not.toContain('class="off"');
  });
});

describe("/passed: what a machine that qualifies sees, behind its own Access application", () => {
  const PAUD = "passed-aud-9012";
  const P = { ...E, PASSED_ACCESS_AUD: PAUD };
  const person = (extra: Record<string, unknown> = {}) => ({
    aud: [PAUD], iss: `https://${TEAM}`, exp: Math.floor(Date.now() / 1000) + 600, email: "an@domain.com", ...extra,
  });
  const get = async (claims?: Record<string, unknown>, e: Record<string, string> = P) =>
    call(new Request(`${BASE}/passed`, { headers: claims ? { "cf-access-jwt-assertion": await jwt(claims) } : {} }), { ...env, ...e });

  it("is not there without its Access application, without a token, or for another application's token", async () => {
    stubCerts();
    expect((await get(person(), E)).status).toBe(404);
    expect((await get()).status).toBe(404);
    expect((await get(person({ aud: [AUD] }))).status).toBe(404);
    expect((await get(person({ exp: Math.floor(Date.now() / 1000) - 10 }))).status).toBe(404);
    // A service token is not a person at a computer.
    expect((await get(service({ aud: [PAUD] }))).status).toBe(404);
  });

  it("tells the person Access let in that the machine qualifies", async () => {
    stubCerts();
    const res = await get(person({ email: "<b>an</b>@domain.com" }));
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const body = await res.text();
    expect(body).toContain("This device qualifies for access");
    expect(body).toContain("&lt;b&gt;an&lt;/b&gt;@domain.com");
    const viaTest = await call(new Request(`${BASE}/test`, { headers: { "cf-access-jwt-assertion": await jwt(person()) } }), { ...env, ...P });
    expect(viaTest.status).toBe(200);
    expect((await call(new Request(`${BASE}/test`), { ...env, ...P })).status).toBe(404);
  });
});
