import { describe, expect, it } from "vitest";
import { prune } from "../src/alerts";
import { forgetMachine } from "../src/dashboard";
import { machineDetail } from "../src/fleet";
import { machineAction } from "../src/portal";
import { decideWaiverRequest } from "../src/waiverrequests";
import { adminGet, adminPost, BASE, call, enrolled, env, getPolicy, post, report } from "./helpers";

const day = (n: number) => new Date(Date.now() + n * 86400_000).toISOString().slice(0, 10);

function ask(token: string | null, body: unknown, method = "POST", path = "/waiver-requests") {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  return call(new Request(`${BASE}${path}`, { method, headers, body: method === "GET" ? undefined : typeof body === "string" ? body : JSON.stringify(body) }));
}

const good = (o: Record<string, unknown> = {}) => ({ check: "listeners", until: day(30), reason: "Postgres for the billing project", accept_risk: true, ...o });

describe("waiver requests from a machine", () => {
  it("creates a pending request with the machine's token, and lists it back", async () => {
    const m = await enrolled();
    const res = await ask(m.token, good());
    expect(res.status).toBe(201);
    const body = await res.json<{ request_id: number; status: string }>();
    expect(body.status).toBe("pending");
    const row = await env.DB.prepare("SELECT * FROM waiver_requests WHERE id = ?").bind(body.request_id).first<Record<string, unknown>>();
    expect(row).toMatchObject({ install_id: m.install_id, check_id: "listeners", until: day(30), accept_risk: 1, status: "pending" });
    expect(await env.DB.prepare("SELECT action FROM audit WHERE action = 'waiver_request.create'").first("action")).toBe("waiver_request.create");

    const list = await (await ask(m.token, null, "GET")).json<{ data: { request_id: number; check: string; status: string }[] }>();
    expect(list.data).toEqual([expect.objectContaining({ request_id: body.request_id, check: "listeners", status: "pending" })]);
    // Nothing reaches the policy until IT approves it.
    expect((await (await getPolicy(m.token)).json<{ waivers: unknown[] }>()).waivers).toEqual([]);
  });

  it("refuses requests without a valid token, from a revoked machine, or with bad fields", async () => {
    const m = await enrolled();
    expect((await ask(null, good())).status).toBe(401);
    expect((await ask("bc_" + "x".repeat(43), good())).status).toBe(401);
    for (const [o, text] of [
      [{ check: "no-such-check" }, "Check must be one of"],
      [{ check: "*" }, "Check must be one of"],
      [{ until: "2001-01-01" }, "in the past"],
      [{ until: day(400) }, "365 days"],
      [{ until: "soon" }, "date like"],
      [{ reason: "  " }, "reason is required"],
      [{ reason: "x".repeat(301) }, "longer than 300"],
      [{ accept_risk: false }, "accept the risk"],
      [{ accept_risk: "yes" }, "accept the risk"],
    ] as const) {
      const res = await ask(m.token, good(o));
      expect(res.status, JSON.stringify(o)).toBe(400);
      expect((await res.json<{ message: string }>()).message).toContain(text);
    }
    expect((await ask(m.token, "[1]")).status).toBe(400);
    expect((await ask(m.token, "x".repeat(5000))).status).toBe(413);
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM waiver_requests").first("n")).toBe(0);

    await adminPost(`/admin/machine/${m.install_id}/revoke`);
    const res = await ask(m.token, good());
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "revoked" });
  });

  it("allows one pending request per check", async () => {
    const m = await enrolled();
    expect((await ask(m.token, good())).status).toBe(201);
    const again = await ask(m.token, good({ reason: "again" }));
    expect(again.status).toBe(409);
    expect((await again.json<{ error: string }>()).error).toBe("already_requested");
    expect((await ask(m.token, good({ check: "firewall" }))).status).toBe(201);
  });
});

describe("deciding waiver requests", () => {
  it("approve adds the waiver through the usual path and delivers it in the policy", async () => {
    const m = await enrolled();
    const { request_id } = await (await ask(m.token, good())).json<{ request_id: number }>();
    const page = await (await adminGet(`/admin/machine/${m.install_id}`)).text();
    expect(page).toContain("Waiver requests");
    expect(page).toContain(`/waiver-requests/${request_id}/approve`);
    expect(await (await adminGet("/admin")).text()).toContain("1 waiver request is waiting for a decision.");

    const res = await adminPost(`/admin/machine/${m.install_id}/waiver-requests/${request_id}/approve`);
    expect(res.status).toBe(303);
    const row = await env.DB.prepare("SELECT status, decided_by, waiver_id FROM waiver_requests WHERE id = ?").bind(request_id).first<{ status: string; decided_by: string; waiver_id: number }>();
    expect(row).toMatchObject({ status: "approved", decided_by: "admin token" });
    // The waiver's reason is admin-side text; the requester's stays in the request.
    const reason = `Requested from the machine (request #${request_id})`;
    const w = await env.DB.prepare("SELECT id, check_id, until, reason, created_by FROM machine_waivers").first<Record<string, unknown>>();
    expect(w).toMatchObject({ id: row!.waiver_id, check_id: "listeners", until: day(30), reason });
    const add = JSON.parse((await env.DB.prepare("SELECT detail FROM audit WHERE action = 'waiver.add'").first<string>("detail"))!);
    expect(add).toMatchObject({ request: request_id, reason });
    expect(JSON.parse((await env.DB.prepare("SELECT detail FROM audit WHERE action = 'waiver_request.approve'").first<string>("detail"))!)).toMatchObject({ request: request_id, waiver: row!.waiver_id });
    const audits = (await env.DB.prepare("SELECT detail FROM audit").all<{ detail: string }>()).results.map((r) => r.detail).join("\n");
    expect(audits).not.toContain("billing project");
    expect((await (await getPolicy(m.token)).json<{ waivers: unknown[] }>()).waivers).toEqual([{ check: "listeners", install_id: m.install_id, until: day(30), reason }]);
    const d = (await machineDetail(env, m.install_id, {}, new Date())) as unknown as { data: { waivers: Record<string, unknown>[]; waiver_requests: Record<string, unknown>[] } };
    expect(d.data.waivers[0]).toMatchObject({ reason });
    expect(d.data.waiver_requests[0]).toMatchObject({ status: "approved", untrusted: { reason: "Postgres for the billing project" } });
    // Decided once only.
    expect((await adminPost(`/admin/machine/${m.install_id}/waiver-requests/${request_id}/approve`)).status).toBe(404);
    expect((await adminPost(`/admin/machine/${m.install_id}/waiver-requests/${request_id}/reject`)).status).toBe(404);
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM machine_waivers").first("n")).toBe(1);
  });

  it("reject records the decision and its note, and adds no waiver", async () => {
    const m = await enrolled();
    const { request_id } = await (await ask(m.token, good())).json<{ request_id: number }>();
    expect((await adminPost(`/admin/machine/${m.install_id}/waiver-requests/${request_id}/reject`, { note: "Use the shared database instead" })).status).toBe(303);
    expect(await env.DB.prepare("SELECT status, decision_note FROM waiver_requests").first()).toEqual({ status: "rejected", decision_note: "Use the shared database instead" });
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM machine_waivers").first("n")).toBe(0);
    expect(await env.DB.prepare("SELECT action FROM audit WHERE action = 'waiver_request.reject'").first("action")).toBe("waiver_request.reject");
    const list = await (await ask(m.token, null, "GET")).json<{ data: { status: string; decision_note: string }[] }>();
    expect(list.data[0]).toMatchObject({ status: "rejected", decision_note: "Use the shared database instead" });
    // A new request for the same check is possible again.
    expect((await ask(m.token, good())).status).toBe(201);
  });

  it("an approval with the admin's note uses it as the waiver's reason", async () => {
    const m = await enrolled();
    const { request_id } = await (await ask(m.token, good())).json<{ request_id: number }>();
    expect((await adminPost(`/admin/machine/${m.install_id}/waiver-requests/${request_id}/approve`, { note: "Billing DB until the migration" })).status).toBe(303);
    expect(await env.DB.prepare("SELECT reason FROM machine_waivers").first("reason")).toBe("Billing DB until the migration");
    expect(await env.DB.prepare("SELECT decision_note FROM waiver_requests").first("decision_note")).toBe("Billing DB until the migration");
  });

  it("an approval machineAction refuses leaves the request pending", async () => {
    const m = await enrolled();
    const { request_id } = await (await ask(m.token, good())).json<{ request_id: number }>();
    await env.DB.prepare("DELETE FROM enrollments WHERE install_id = ?").bind(m.install_id).run();
    expect((await adminPost(`/admin/machine/${m.install_id}/waiver-requests/${request_id}/approve`)).status).toBe(409);
    expect(await env.DB.prepare("SELECT status, decided_at FROM waiver_requests").first()).toEqual({ status: "pending", decided_at: null });
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM machine_waivers").first("n")).toBe(0);
  });

  it("an approval whose waiver insert fails leaves the request pending, not approved without a waiver", async () => {
    const m = await enrolled();
    const { request_id } = await (await ask(m.token, good())).json<{ request_id: number }>();
    await env.DB.prepare("CREATE TRIGGER fail_waiver BEFORE INSERT ON machine_waivers BEGIN SELECT RAISE(ABORT, 'boom'); END").run();
    try {
      await expect(decideWaiverRequest(env, "admin token", m.install_id, request_id, "approve", "")).rejects.toThrow();
    } finally {
      await env.DB.prepare("DROP TRIGGER fail_waiver").run();
    }
    expect(await env.DB.prepare("SELECT status, decided_at, waiver_id FROM waiver_requests").first()).toEqual({ status: "pending", decided_at: null, waiver_id: null });
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM machine_waivers").first("n")).toBe(0);
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM audit WHERE action IN ('waiver.add', 'waiver_request.approve')").first("n")).toBe(0);
    // And it can still be approved.
    expect((await decideWaiverRequest(env, "admin token", m.install_id, request_id, "approve", "")).status).toBe(200);
  });

  it("a request still pending after its end date is expired: it frees its place and cannot be decided", async () => {
    const m = await enrolled();
    const { request_id } = await (await ask(m.token, good())).json<{ request_id: number }>();
    await env.DB.prepare("UPDATE waiver_requests SET until = ? WHERE id = ?").bind(day(-1), request_id).run();
    const list = await (await ask(m.token, null, "GET")).json<{ data: { status: string }[] }>();
    expect(list.data[0].status).toBe("expired");
    expect(await (await adminGet(`/admin/machine/${m.install_id}`)).text()).toContain("expired");
    expect(await (await adminGet("/admin")).text()).not.toContain("waiting for a decision");
    expect((await adminPost(`/admin/machine/${m.install_id}/waiver-requests/${request_id}/approve`)).status).toBe(404);
    expect((await adminPost(`/admin/machine/${m.install_id}/waiver-requests/${request_id}/reject`)).status).toBe(404);
    // A new request for that check is possible, and expired ones do not count toward the limit.
    expect((await ask(m.token, good())).status).toBe(201);
    await env.DB.prepare("UPDATE waiver_requests SET until = ?").bind(day(-1)).run();
    for (let i = 0; i < 25; i++) {
      await env.DB.prepare("INSERT INTO waiver_requests (install_id, check_id, until, reason, accept_risk, created_at) VALUES (?, 'firewall', ?, 'r', 1, '2026-01-01')").bind(m.install_id, day(-2)).run();
    }
    expect((await ask(m.token, good({ check: "firewall" }))).status).toBe(201);
  });

  it("counts the reason in code points, like bordercheck: 300 emoji fit, 301 do not", async () => {
    const m = await enrolled();
    expect((await ask(m.token, good({ reason: "🔥".repeat(300) }))).status).toBe(201);
    const res = await ask(m.token, good({ check: "firewall", reason: "🔥".repeat(301) }));
    expect(res.status).toBe(400);
    expect((await res.json<{ message: string }>()).message).toContain("longer than 300");
  });

  it("revoked machines' requests are not listed as waiting", async () => {
    const m = await enrolled();
    await ask(m.token, good());
    expect(await (await adminGet("/admin")).text()).toContain("1 waiver request is waiting");
    await adminPost(`/admin/machine/${m.install_id}/revoke`);
    expect(await (await adminGet("/admin")).text()).not.toContain("waiting for a decision");
  });

  it("forgetting a machine deletes its requests; pruning drops old decided and expired ones", async () => {
    const a = await enrolled("an@domain.com");
    const b = await enrolled("binh@domain.com");
    await ask(a.token, good());
    await ask(b.token, good());
    await forgetMachine(env, a.install_id);
    expect((await env.DB.prepare("SELECT install_id FROM waiver_requests").all()).results).toEqual([{ install_id: b.install_id }]);

    const old = "2020-01-01T00:00:00.000Z";
    await env.DB.batch([
      env.DB.prepare("INSERT INTO waiver_requests (install_id, check_id, until, reason, accept_risk, status, created_at, decided_at) VALUES (?, 'firewall', '2020-02-01', 'old rejected', 1, 'rejected', ?, ?)").bind(b.install_id, old, old),
      env.DB.prepare("INSERT INTO waiver_requests (install_id, check_id, until, reason, accept_risk, created_at) VALUES (?, 'firewall', '2020-02-01', 'old expired', 1, ?)").bind(b.install_id, old),
      env.DB.prepare("INSERT INTO waiver_requests (install_id, check_id, until, reason, accept_risk, status, created_at, decided_at) VALUES (?, 'secrets', ?, 'recent', 1, 'rejected', ?, ?)").bind(b.install_id, day(10), new Date().toISOString(), new Date().toISOString()),
    ]);
    await prune(env, new Date());
    expect((await env.DB.prepare("SELECT reason FROM waiver_requests ORDER BY id").all()).results).toEqual([{ reason: "Postgres for the billing project" }, { reason: "recent" }]);
  });

  it("only decides a request of that machine", async () => {
    const a = await enrolled("an@domain.com");
    const b = await enrolled("binh@domain.com");
    const { request_id } = await (await ask(a.token, good())).json<{ request_id: number }>();
    expect((await adminPost(`/admin/machine/${b.install_id}/waiver-requests/${request_id}/approve`)).status).toBe(404);
    expect(await env.DB.prepare("SELECT status FROM waiver_requests").first("status")).toBe("pending");
  });

  it("escapes the requester's text in the dashboard and keeps it under untrusted in machine detail", async () => {
    const m = await enrolled();
    await ask(m.token, good({ reason: '<script>alert(1)</script> "x"' }));
    for (const path of [`/admin/machine/${m.install_id}`, "/admin"]) {
      const page = await (await adminGet(path)).text();
      expect(page).not.toContain("<script>alert(1)");
      expect(page).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    }
    const d = (await machineDetail(env, m.install_id, {}, new Date())) as unknown as { data: { waiver_requests: Record<string, unknown>[] } };
    expect(d.data.waiver_requests[0]).toMatchObject({ check_id: "listeners", status: "pending", untrusted: { reason: '<script>alert(1)</script> "x"' } });
    expect(d.data.waiver_requests[0]).not.toHaveProperty("reason");
  });

  it("the machine's report page says a waiver is pending for that check", async () => {
    const m = await enrolled();
    const sent = await post(report({}, [{ id: "listeners", title: "Listeners", status: "fail", severity: "high", summary: "5432 open" }]), { token: m.token });
    const url = (await sent.json<{ report_url: string }>()).report_url;
    await ask(m.token, good());
    const page = await (await call(new Request(url.replace("https://bordercheck.example.com", BASE)))).text();
    expect(page).toContain("You asked for a waiver until");
  });
});

describe("browser exception requests", () => {
  async function browserPolicy(token: string) {
    const response = await call(new Request(`${BASE}/policy`, {
      headers: { authorization: `Bearer ${token}`, "X-BorderCheck-Browser-Exceptions": "1" },
    }));
    return response.json<{ browser_exceptions?: unknown[]; waivers: { until: string }[] }>();
  }

  const path = "/browser-exception-requests";
  const id = "a".repeat(32);
  const extension = good({ check: "extensions", target_kind: "allow-all-sites", target_id: id });

  it("rejects wildcard, wrong check and the whole-check route for targeted requests", async () => {
    const m = await enrolled();
    for (const body of [{ ...extension, target_id: "*" }, { ...extension, check: "browser-passwords" }, good()]) {
      expect((await ask(m.token, body, "POST", path)).status).toBe(400);
    }
    expect((await ask(m.token, extension)).status).toBe(400);
    expect((await ask(null, extension, "POST", path)).status).toBe(401);
  });

  it("allows separate targets and applies only the approved machine exception until revoked", async () => {
    const m = await enrolled();
    const other = await enrolled();
    const request = (body: unknown) => ask(m.token, body, "POST", path);
    const res = await request(extension);
    expect(res.status).toBe(201);
    const { request_id } = await res.json<{ request_id: number }>();
    const storedCheck = await env.DB.prepare("SELECT check_id FROM waiver_requests WHERE id = ?")
      .bind(request_id).first<string>("check_id");
    expect(storedCheck).toBe("browser-exception:extensions");
    // An old worker would pass the stored check directly to machineAction.
    const legacy = await machineAction(env, "admin token", m.install_id, "waivers", { check: storedCheck ?? undefined, until: day(30), reason: "test" });
    expect(legacy.status).toBe(400);
    expect((await request(extension)).status).toBe(409);
    expect((await request({ ...extension, target_kind: "allow-unpacked" })).status).toBe(201);
    expect((await request({ ...extension, target_id: "b".repeat(32) })).status).toBe(201);
    const target = `/admin/machine/${m.install_id}/waiver-requests/${request_id}`;
    const options = async (token: string) => {
      const policy = await browserPolicy(token);
      expect(policy.waivers).toEqual([]);
      return policy.browser_exceptions;
    };
    expect(await options(m.token)).toBeUndefined();
    expect(await (await adminGet(`/admin/machine/${m.install_id}`)).text()).toContain(id);
    expect((await adminPost(`${target}/approve`, { permanent: "1" })).status).toBe(303);
    const approved = [{ target_kind: "allow-all-sites", target_id: id, approved_until: null }];
    expect(await options(m.token)).toEqual(approved);
    expect(await options(other.token)).toBeUndefined();
    expect(await (await getPolicy(m.token)).json()).not.toHaveProperty("browser_exceptions");
    await prune(env, new Date(Date.now() + 400 * 86400_000));
    expect(await options(m.token)).toEqual(approved);
    expect((await adminPost(`${target}/revoke`)).status).toBe(303);
    expect(await options(m.token)).toBeUndefined();
    const list = await (await ask(m.token, null, "GET")).json<{ data: unknown[] }>();
    expect(list.data).toContainEqual(expect.objectContaining({ request_id, status: "revoked", target_id: id }));
  });

  it("asked and approved twice for one target: revoking either ends both, and keeps who and why", async () => {
    const m = await enrolled();
    const request = async () => (await (await ask(m.token, extension, "POST", path)).json<{ request_id: number }>()).request_id;
    const first = await request();
    // A second request for the same target is refused only while the first is pending.
    const dup = await ask(m.token, extension, "POST", path);
    expect(dup.status).toBe(409);
    expect((await dup.json<{ message: string }>()).message).toContain(`allow-all-sites ${id}`);
    const approve = (n: number, until: string) => decideWaiverRequest(env, "admin token", m.install_id, n, "approve", "ok", {}, new Date(), until);
    const a = await approve(first, day(10));
    expect(a.detail).toMatchObject({ until: extension.until, approved_until: day(10) });
    const second = await request();
    // Permanent: `until` stays the date asked, approved_until says the decision.
    const b = await approve(second, "permanent");
    expect(b.detail).toMatchObject({ until: extension.until, approved_until: null });
    expect((await browserPolicy(m.token)).browser_exceptions).toHaveLength(2);

    const r = await decideWaiverRequest(env, "ops@example.com", m.install_id, first, "revoke", "Extension was compromised");
    expect(r.detail).toMatchObject({ request_id: first, status: "revoked", target_kind: "allow-all-sites", target_id: id, also_revoked: [second] });
    expect((await browserPolicy(m.token)).browser_exceptions).toBeUndefined();
    const rows = await env.DB.prepare("SELECT revoked_by, revoke_note, decided_by, decision_note FROM waiver_requests ORDER BY id").all<Record<string, string>>();
    for (const row of rows.results) expect(row).toMatchObject({ revoked_by: "ops@example.com", revoke_note: "Extension was compromised", decided_by: "admin token", decision_note: "ok" });
    const audit = await env.DB.prepare("SELECT detail FROM audit WHERE action = 'waiver_request.revoke'").first<string>("detail");
    expect(JSON.parse(audit!)).toMatchObject({ request: first, target_kind: "allow-all-sites", target_id: id, note: "Extension was compromised", also: [second] });
    // The person sees the revoker's note; the admin sees who revoked.
    const mine = await (await ask(m.token, null, "GET")).json<{ data: { status: string; decision_note: string }[] }>();
    for (const row of mine.data) expect(row).toMatchObject({ status: "revoked", decision_note: "Extension was compromised" });
    expect(await (await adminGet(`/admin/machine/${m.install_id}`)).text()).toContain("Extension was compromised");
    expect((await decideWaiverRequest(env, "ops@example.com", m.install_id, second, "revoke", "")).status).toBe(404);
  });

  it("uses the admin deadline for browser exceptions and whole-check waivers", async () => {
    const m = await enrolled();
    const password = good({ check: "browser-passwords", target_kind: "allow-browser", target_id: "chrome" });
    const browser = await (await ask(m.token, password, "POST", path)).json<{ request_id: number }>();
    const whole = await (await ask(m.token, good())).json<{ request_id: number }>();
    const base = `/admin/machine/${m.install_id}/waiver-requests`;
    expect((await adminPost(`${base}/${browser.request_id}/approve`, { approval_until: day(10) })).status).toBe(303);
    expect((await adminPost(`${base}/${whole.request_id}/approve`, { permanent: "1" })).status).toBe(400);
    expect((await adminPost(`${base}/${whole.request_id}/approve`, { approval_until: day(180) })).status).toBe(303);
    const policy = await browserPolicy(m.token);
    expect(policy.browser_exceptions).toEqual([
      { target_kind: "allow-browser", target_id: "chrome", approved_until: day(10) },
    ]);
    expect(policy.waivers[0].until).toBe(day(180));
    await env.DB.prepare("UPDATE waiver_requests SET approved_until = ? WHERE id = ?").bind(day(-1), browser.request_id).run();
    expect((await browserPolicy(m.token)).browser_exceptions).toBeUndefined();
  });
});
