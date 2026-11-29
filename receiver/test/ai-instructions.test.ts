import { describe, expect, it } from "vitest";
import { AI_INSTRUCTIONS_SINCE, atLeast, composePolicy } from "../src/roles";
import { BASE, call } from "./helpers";
import { enrolled, makeRole } from "./portal";

const AI = { tokens: true, guardrails: true, instructions: true };

describe("ai-agents instructions field", () => {
  it("knows the first client that reads it", () => {
    expect(atLeast([0, 5, 25], AI_INSTRUCTIONS_SINCE)).toBe(true);
    expect(atLeast([0, 5, 24], AI_INSTRUCTIONS_SINCE)).toBe(false);
    expect(atLeast([0, 6, 0], AI_INSTRUCTIONS_SINCE)).toBe(true);
    expect(atLeast("new", AI_INSTRUCTIONS_SINCE)).toBe(true);
    expect(atLeast(null, AI_INSTRUCTIONS_SINCE)).toBe(false);
  });

  it("is left out of the policy an older client gets", () => {
    const now = new Date("2026-11-29T12:00:00Z");
    const role = { checks: { "ai-agents": AI, docker: { enabled: false } } };
    const m = { install_id: "abc", email: "an@domain.com" };
    const old = composePolicy(role, "Dev", m, [], BASE, now, [0, 5, 24]);
    expect(old.checks).toEqual({ "ai-agents": { tokens: true, guardrails: true }, docker: { enabled: false } });
    expect((composePolicy(role, "Dev", m, [], BASE, now, null).checks as Record<string, unknown>)["ai-agents"])
      .toEqual({ tokens: true, guardrails: true });
    const fresh = composePolicy(role, "Dev", m, [], BASE, now, [0, 5, 25]);
    expect((fresh.checks as Record<string, unknown>)["ai-agents"]).toEqual(AI);
    expect(role.checks["ai-agents"]).toEqual(AI); // the role itself is untouched
  });

  it("is served by version over /policy", async () => {
    await makeRole("AIGated", { checks: { "ai-agents": AI } });
    const { token } = await enrolled("ai@domain.com", "AIGated");
    const get = (ua?: string) =>
      call(new Request(`${BASE}/policy`, { headers: { authorization: `Bearer ${token}`, ...(ua ? { "user-agent": ua } : {}) } }))
        .then((r) => r.json<{ checks?: Record<string, Record<string, unknown>> }>());
    expect((await get()).checks?.["ai-agents"]?.instructions).toBeUndefined();
    expect((await get("bordercheck/v0.5.24")).checks?.["ai-agents"]?.instructions).toBeUndefined();
    expect((await get("bordercheck/v0.5.25")).checks?.["ai-agents"]?.instructions).toBe(true);
    expect((await get("bordercheck/dev")).checks?.["ai-agents"]).toEqual(AI);
  });
});
