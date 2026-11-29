// Role policies and how /policy composes a machine's policy from its role and
// its waivers.
//
// validateRolePolicy is a structural check, not the client's validator: it
// catches what would make bordercheck reject the whole file (unknown fields at
// the levels it knows, wrong types, bad durations, a waiver the client would
// refuse) and what must never be in a role (a report token). It does not look
// inside each check's settings beyond `enabled` and `on_problem`: globs,
// regexes, version strings and per-check lists are left to bordercheck, which
// keeps its last good policy when a new one is invalid. Check a role locally
// with `bordercheck -policy role.json -print-policy`.

import { DAY } from "./env";
import { type Msg, msg } from "./i18n";
import { SAMPLE_RULES } from "./samples";

type Obj = Record<string, unknown>;

// The check IDs bordercheck's policy knows (internal/policy/policy.go, Checks).
// A waiver or checks key outside this list makes the client reject the file.
export const POLICY_CHECKS = [
  "firewall", "disk-encryption", "listeners", "tailscale", "docker", "secrets", "ssh-keys", "tunnels", "ai-agents",
  "os-updates", "screen-lock", "remote-access", "cracked-software",
  "admin-rights", "os-protections", "sharing",
  "extensions", "browser-passwords", "trust-store",
  "package-managers", "startup-items", "backup",
  "mesh-vpn", // took over "tailscale" (kept: policies for older clients still set it)
  "warp", // from v0.5.21 (WARP_SINCE): left out of the policy older clients get
];

// WARP_SINCE is the first client that knows checks.warp; composePolicy leaves
// the check, and waivers of it, out of the policy an older client gets.
export const WARP_SINCE = [0, 5, 21];
// AI_INSTRUCTIONS_SINCE is the first client that knows checks["ai-agents"].instructions;
// composePolicy leaves the field out of the policy an older client gets (it would refuse it).
export const AI_INSTRUCTIONS_SINCE = [0, 5, 25];
// ALLOW_ALL_SITES_SINCE is the first client that knows checks.extensions.allow_all_sites;
// composePolicy leaves the field out of the policy an older client gets.
export const ALLOW_ALL_SITES_SINCE = [0, 5, 25];
const WARP_TEAM_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;

// clientVersion reads "bordercheck/v0.5.21" from a User-Agent: the numbers, or
// "new" for a build without a release number (a developer's), or null when the
// request is not from a client that says its version (before v0.5.21).
export function clientVersion(ua: string | null): number[] | "new" | null {
  const m = /^bordercheck\/(\S+)/.exec(ua ?? "");
  if (!m) return null;
  const v = /^v?(\d+)\.(\d+)\.(\d+)/.exec(m[1]);
  return v ? [Number(v[1]), Number(v[2]), Number(v[3])] : "new";
}

export function atLeast(v: number[] | "new" | null, min: number[]): boolean {
  if (v === "new") return true;
  if (!v) return false;
  for (let i = 0; i < min.length; i++) if (v[i] !== min[i]) return v[i] > min[i];
  return true;
}

// The checks whose findings the person at the machine may mark as not
// sensitive (bordercheck ignore), each with its own user_ignore switch.
export const USER_IGNORE_CHECKS = ["secrets", "ai-agents", "ssh-keys"];

export const MAX_WAIVER_DAYS = 365;
export const CHECK_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);

// goDuration parses a Go time.Duration string ("24h", "1h30m", "0") into ms, or null.
// The longest grace a role's access section may give (internal/policy MaxGrace).
export const MAX_GRACE_MS = 90 * DAY;

// accessGrace: a role's grace periods in ms (posture.ts): "0" = none, unset or
// unreadable = the defaults, 7 days for warnings or errors, 3 days for a fail.
export function accessGrace(policyText: string | null | undefined): { warn: number; fail: number } {
  const out = { warn: 7 * DAY, fail: 3 * DAY };
  try {
    const a = (JSON.parse(policyText ?? "{}") as Obj).access;
    if (isObj(a)) {
      for (const [k, key] of [["warn", "warn_grace"], ["fail", "fail_grace"]] as const) {
        const v = a[key];
        if (v === "0") out[k] = 0;
        else if (v !== undefined) {
          const d = goDuration(v);
          if (d !== null && d >= 0 && d <= MAX_GRACE_MS) out[k] = d;
        }
      }
    }
  } catch {
    // keep the defaults
  }
  return out;
}

// silentAfter: how long without a report before a machine of this role counts
// as silent for device posture: SILENT_DAYS, but never less than the role's
// report.interval plus 2 days, so a machine reporting weekly is not cut off
// every week just before its next report (or over a weekend with the lid shut).
export function silentAfter(policyText: string | null | undefined, silentDays: number): number {
  let interval = DAY; // bordercheck's default report.interval, 24h
  try {
    const r = (JSON.parse(policyText ?? "{}") as Obj).report;
    const d = isObj(r) ? goDuration(r.interval) : null;
    if (d !== null && d > 0) interval = d;
  } catch {
    // the default
  }
  return Math.max(silentDays * DAY, interval + 2 * DAY);
}

// sameGrace: two policies give the same grace periods (unset = the defaults).
export function sameGrace(a: string | null | undefined, b: string | null | undefined): boolean {
  const x = accessGrace(a);
  const y = accessGrace(b);
  return x.warn === y.warn && x.fail === y.fail;
}

export function goDuration(s: unknown): number | null {
  if (typeof s !== "string" || s === "") return null;
  if (s === "0") return 0;
  const unit: Record<string, number> = { ns: 1e-6, us: 1e-3, "µs": 1e-3, ms: 1, s: 1e3, m: 6e4, h: 3.6e6 };
  const re = /(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|ms|s|m|h)/y;
  let total = 0;
  let i = 0;
  while (i < s.length) {
    re.lastIndex = i;
    const m = re.exec(s);
    if (!m) return null;
    total += Number(m[1]) * unit[m[2]];
    i = re.lastIndex;
  }
  return total;
}

export function today(now: Date): string {
  return now.toISOString().slice(0, 10);
}

// waiverDateError says what is wrong with a waiver end date, or null. It is a
// message (Msg), shown in the reader's language on pages and in English to MCP.
export function waiverDateError(until: string, now: Date): Msg | null {
  if (!DATE_RE.test(until) || Number.isNaN(Date.parse(until + "T00:00:00Z")) || new Date(until + "T00:00:00Z").toISOString().slice(0, 10) !== until) {
    return msg("v.untilFormat");
  }
  if (until < today(now)) return msg("v.untilPast");
  const latest = today(new Date(Date.parse(today(now) + "T00:00:00Z") + MAX_WAIVER_DAYS * DAY));
  if (until > latest) return msg("v.untilFar", { n: MAX_WAIVER_DAYS });
  return null;
}

function keysIn(o: Obj, allowed: string[], where: string, errs: Msg[]) {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) errs.push(msg("v.unknownField", { where, field: k }));
}

function strList(v: unknown, where: string, errs: Msg[], allowed?: string[]) {
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) {
    errs.push(msg("v.strList", { where }));
    return;
  }
  if (allowed) for (const x of v) if (!allowed.includes(x)) errs.push(msg("v.notOneOf", { where, value: x, list: allowed.join(", ") }));
}

// Each machine sends its own token, so a role never carries one.
const isAuthHeader = (name: string): boolean => name.toLowerCase() === "authorization";

// validateRolePolicy returns problems that would stop bordercheck from
// accepting the policy, or that must not be in a role; [] means it passed what
// is checked here (see the comment at the top of this file). The messages
// name JSON paths and fields, which stay as they are in every language.
export function validateRolePolicy(p: unknown, now: Date): Msg[] {
  const errs: Msg[] = [];
  const must = (key: "v.mustString" | "v.mustObject" | "v.mustBool" | "v.mustList", where: string) => errs.push(msg(key, { where }));
  if (!isObj(p)) return [msg("v.notObject")];
  keysIn(p, ["name", "report", "update", "notify", "access", "waivers", "checks"], "policy", errs);
  if (p.access !== undefined) {
    if (!isObj(p.access)) must("v.mustObject", "access");
    else {
      keysIn(p.access, ["warn_grace", "fail_grace"], "access", errs);
      for (const k of ["warn_grace", "fail_grace"]) {
        const v = p.access[k];
        if (v === undefined || v === "0") continue;
        const d = goDuration(v);
        if (d === null || d < 0 || d > MAX_GRACE_MS) errs.push(msg("v.grace", { where: `access.${k}` }));
      }
    }
  }
  if (p.name !== undefined && typeof p.name !== "string") must("v.mustString", "name");

  if (p.report !== undefined) {
    if (!isObj(p.report)) must("v.mustObject", "report");
    else {
      const r = p.report;
      keysIn(r, ["url", "headers", "interval", "check_interval", "fail_interval", "include_evidence", "email_domains", "include_ips", "include_location", "fix_prompt", "compromise_alert"], "report", errs);
      if (r.url !== undefined && typeof r.url !== "string") must("v.mustString", "report.url");
      if (r.headers !== undefined) {
        if (!isObj(r.headers)) must("v.mustObject", "report.headers");
        else
          for (const [k, v] of Object.entries(r.headers)) {
            if (typeof v !== "string") must("v.mustString", `report.headers.${k}`);
            if (isAuthHeader(k)) errs.push(msg("v.noToken", { where: `report.headers.${k}` }));
          }
      }
      if (r.interval !== undefined) {
        const d = goDuration(r.interval);
        if (d === null || d < 15 * 60 * 1000) errs.push(msg("v.minDuration", { where: "report.interval", min: "15m" }));
      }
      if (r.check_interval !== undefined && r.check_interval !== "") {
        const d = goDuration(r.check_interval);
        if (d === null || d < 15 * 60 * 1000) errs.push(msg("v.minDuration", { where: "report.check_interval", min: "15m" }));
      }
      if (r.fail_interval !== undefined && r.fail_interval !== "" && r.fail_interval !== "0") {
        const d = goDuration(r.fail_interval);
        if (d === null || d < 60 * 60 * 1000) errs.push(msg("v.minDuration", { where: "report.fail_interval", min: "1h" }));
      }
      for (const k of ["include_evidence", "include_ips", "include_location", "fix_prompt", "compromise_alert"]) {
        if (r[k] !== undefined && typeof r[k] !== "boolean") must("v.mustBool", `report.${k}`);
      }
      if (r.email_domains !== undefined) strList(r.email_domains, "report.email_domains", errs);
    }
  }

  if (p.update !== undefined) {
    if (!isObj(p.update)) must("v.mustObject", "update");
    else {
      const u = p.update;
      keysIn(u, ["binary", "policy_url", "interval", "repo", "public_key"], "update", errs);
      if (u.binary !== undefined && typeof u.binary !== "boolean") must("v.mustBool", "update.binary");
      if (u.policy_url !== undefined && typeof u.policy_url !== "string") must("v.mustString", "update.policy_url");
      if (u.interval !== undefined) {
        const d = goDuration(u.interval);
        if (d === null || d < 60 * 60 * 1000) errs.push(msg("v.minDuration", { where: "update.interval", min: "1h" }));
      }
      if (u.repo !== undefined && (typeof u.repo !== "string" || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(u.repo))) {
        errs.push(msg("v.repo", { where: "update.repo" }));
      }
      if (u.public_key !== undefined && u.public_key !== "") {
        let ok = false;
        try {
          ok = typeof u.public_key === "string" && atob(u.public_key).length === 32;
        } catch {
          ok = false;
        }
        if (!ok) errs.push(msg("v.publicKey", { where: "update.public_key" }));
      }
    }
  }

  if (p.notify !== undefined) {
    if (!isObj(p.notify)) must("v.mustObject", "notify");
    else {
      const n = p.notify;
      keysIn(n, ["enabled", "statuses", "severities", "remind_every", "open_report", "first_full_scan_nudge", "full_scan_nudge_every"], "notify", errs);
      if (n.open_report !== undefined && typeof n.open_report !== "boolean") must("v.mustBool", "notify.open_report");
      if (n.enabled !== undefined && typeof n.enabled !== "boolean") must("v.mustBool", "notify.enabled");
      if (n.statuses !== undefined) strList(n.statuses, "notify.statuses", errs, ["fail", "warn"]);
      if (n.severities !== undefined) strList(n.severities, "notify.severities", errs);
      if (n.remind_every !== undefined && goDuration(n.remind_every) === null) errs.push(msg("v.duration", { where: "notify.remind_every" }));
      for (const [k, min, minMs] of [["first_full_scan_nudge", "1h", 3600e3], ["full_scan_nudge_every", "24h", 24 * 3600e3]] as const) {
        if (n[k] === undefined) continue;
        const d = typeof n[k] === "string" ? goDuration(n[k]) : null;
        if (d === null) errs.push(msg("v.duration", { where: `notify.${k}` }));
        else if (d !== 0 && d < minMs) errs.push(msg("v.minDuration", { where: `notify.${k}`, min }));
      }
    }
  }

  if (p.waivers !== undefined) {
    if (!Array.isArray(p.waivers)) must("v.mustList", "waivers");
    else
      p.waivers.forEach((w, i) => {
        const at = `waivers[${i}]`;
        if (!isObj(w)) return must("v.mustObject", at);
        keysIn(w, ["check", "email", "install_id", "hostname", "until", "reason"], at, errs);
        if (typeof w.check !== "string" || !POLICY_CHECKS.includes(w.check)) errs.push(msg("v.waiverCheck", { where: at, list: POLICY_CHECKS.join(", ") }));
        if (!w.email && !w.install_id) errs.push(msg("v.waiverWho", { where: at }));
        if (w.email !== undefined && (typeof w.email !== "string" || !w.email.includes("@"))) errs.push(msg("v.waiverEmail", { where: at }));
        if (typeof w.reason !== "string" || !w.reason.trim()) errs.push(msg("v.waiverReason", { where: at }));
        const e = typeof w.until === "string" ? waiverDateError(w.until, now) : msg("v.untilRequired");
        if (e && e.key !== "v.untilPast") errs.push(msg("v.at", { where: at, problem: e }));
      });
  }

  if (p.checks !== undefined) {
    if (!isObj(p.checks)) must("v.mustObject", "checks");
    else
      for (const [id, c] of Object.entries(p.checks)) {
        if (!POLICY_CHECKS.includes(id)) {
          errs.push(msg("v.unknownCheck", { id }));
          continue;
        }
        if (!isObj(c)) {
          must("v.mustObject", `checks.${id}`);
          continue;
        }
        if (c.enabled !== undefined && typeof c.enabled !== "boolean") must("v.mustBool", `checks.${id}.enabled`);
        if (c.on_problem !== undefined && c.on_problem !== "fail" && c.on_problem !== "warn") {
          errs.push(msg("v.onProblem", { where: `checks.${id}.on_problem` }));
        }
        // Whether the person at the machine may mark secrets as not sensitive
        // (bordercheck ignore); needs a client that knows the field.
        if (USER_IGNORE_CHECKS.includes(id) && c.user_ignore !== undefined && typeof c.user_ignore !== "boolean") must("v.mustBool", `checks.${id}.user_ignore`);
        // Which rules set a secret aside as a likely sample key; needs a client that knows the field.
        if (id === "secrets" && c.sample_rules !== undefined) strList(c.sample_rules, "checks.secrets.sample_rules", errs, SAMPLE_RULES);
        if (id === "warp") {
          if (c.posture_only !== undefined && typeof c.posture_only !== "boolean") must("v.mustBool", "checks.warp.posture_only");
          const team = c.team;
          if ((c.enabled === true || (team !== undefined && team !== "")) && (typeof team !== "string" || !WARP_TEAM_RE.test(team))) {
            errs.push(msg("v.warpTeam"));
          }
        }
      }
  }
  return errs;
}

export interface MachineIdentity {
  install_id: string;
  email: string;
}

export interface WaiverRow {
  check_id: string;
  until: string;
  reason: string;
}

// composePolicy builds the policy one machine gets from /policy: its role's
// policy, pointed at this deployment, with no token in it, and with the
// waivers that apply to this machine. Role waivers for other people are left
// out (they would tell this machine about colleagues); machine waivers are
// keyed by install_id. Waivers that ended more than 30 days ago are dropped;
// recently ended ones stay so bordercheck can say they ended.
export function composePolicy(
  rolePolicy: Obj,
  roleName: string,
  m: MachineIdentity,
  waivers: WaiverRow[],
  origin: string,
  now: Date,
  client: number[] | "new" | null = "new",
): Obj {
  const p = structuredClone(rolePolicy);
  // A client older than WARP_SINCE refuses a policy that names the check.
  const noWarp = !atLeast(client, WARP_SINCE);
  if (noWarp && isObj(p.checks)) delete p.checks.warp;
  const ai = isObj(p.checks) ? p.checks["ai-agents"] : undefined;
  if (!atLeast(client, AI_INSTRUCTIONS_SINCE) && isObj(ai)) delete ai.instructions;
  // Likewise checks.extensions.allow_all_sites before ALLOW_ALL_SITES_SINCE.
  if (!atLeast(client, ALLOW_ALL_SITES_SINCE) && isObj(p.checks) && isObj(p.checks.extensions)) {
    delete p.checks.extensions.allow_all_sites;
  }
  if (typeof p.name !== "string" || !p.name) p.name = roleName;
  // For the portal only (posture.ts): a machine older than v0.5.19 would refuse a policy with it.
  delete p.access;

  const report = isObj(p.report) ? p.report : {};
  const headers: Obj = {};
  if (isObj(report.headers)) {
    for (const [k, v] of Object.entries(report.headers)) if (!isAuthHeader(k)) headers[k] = v;
  }
  p.report = { ...report, url: `${origin}/report`, headers };

  p.update = { ...(isObj(p.update) ? p.update : {}), policy_url: `${origin}/policy` };

  const oldest = today(new Date(now.getTime() - 30 * DAY));
  const latest = today(new Date(Date.parse(today(now) + "T00:00:00Z") + MAX_WAIVER_DAYS * DAY));
  const fits = (until: unknown, check: unknown) =>
    typeof until === "string" && DATE_RE.test(until) && until >= oldest && until <= latest &&
    typeof check === "string" && POLICY_CHECKS.includes(check);

  const out: Obj[] = [];
  if (Array.isArray(p.waivers)) {
    for (const w of p.waivers) {
      if (!isObj(w) || !fits(w.until, w.check) || typeof w.reason !== "string" || !w.reason.trim()) continue;
      const email = typeof w.email === "string" ? w.email : "";
      const id = typeof w.install_id === "string" ? w.install_id : "";
      if (!email && !id) continue;
      if (email && email.toLowerCase() !== m.email.toLowerCase()) continue;
      if (id && id !== m.install_id) continue;
      if (noWarp && w.check === "warp") continue;
      out.push(w);
    }
  }
  for (const w of waivers) {
    if (!fits(w.until, w.check_id) || (noWarp && w.check_id === "warp")) continue;
    out.push({ check: w.check_id, install_id: m.install_id, until: w.until, reason: w.reason });
  }
  p.waivers = out;
  return p;
}
