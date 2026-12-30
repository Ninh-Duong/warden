import { describe, expect, it } from "vitest";
import type { Detail, Finding } from "./api";
import { errorText, fill, languages } from "./i18n";
import { en } from "./locales/en";
import { vi } from "./locales/vi";
import { LOW_MAX, POINTS } from "./pages/Information";
import { buildReport, code, hide } from "./report";
import { type RuleId, rules } from "./standards";

const finding = (over: Partial<Finding>): Finding => ({
  id: 1, rule: "github-pat", step: "secrets", severity: "critical", cwe: "CWE-798", title: "Uncovered a GitHub token.",
  evidence: "[REDACTED github-pat, 40 chars]", in_tree: true, count: 1, locations: [{ file: "src/a.py", line: 3, commit: "" }],
  status: "open", reason: "", is_new: true, just_fixed: false, ...over,
});

const detail = (findings: Finding[], errors: string[] = []): Detail => ({
  repo: {
    id: 1, path: "D:\\code\\my-app", is_git: true, remote: "github.com/me/my-app", missing: false,
    badge: { state: "attention", version: "v2026.12.29", score: 49 }, open: [1, 0, 0, 2], scanned_at: null,
  },
  scans: [{ version: "v2026.12.29", score: 49, errors, head: "a1b2c3d", finished_at: "" }],
  findings,
  ai_notes: [],
});

describe("report", () => {
  const d = detail([
    finding({}),
    finding({ id: 2, rule: "internal-email", step: "internal", severity: "low", evidence: "a` ``b", count: 30 }),
    finding({ id: 3, rule: "internal-email", step: "internal", severity: "low", evidence: "x\n## Injected" }),
    finding({ id: 4, rule: "docker-root", status: "ignored" }),
  ]);

  it.each(Object.entries(languages))("is complete in %s", (_, m) => {
    const text = buildReport(d, m);
    for (const part of [m.report.title, "`my-app`", "`a1b2c3d`", "v2026.12.29", "49/100", "F-001", "F-003", "src/a.py:3", ...m.report.steps]) {
      expect(text).toContain(part);
    }
    expect(text).not.toMatch(/undefined|null|\{\w+\}/);
    expect(text).not.toContain("F-004");
    expect(text).not.toContain(m.rule["docker-root"].title);
    expect(text).toContain(`${m.detail.violates}: [CWE-798: Use of Hard-coded Credentials](https://cwe.mitre.org/data/definitions/798.html)`);
    expect(text.split(m.rule["internal-email"].fix)).toHaveLength(2); // advice once, for two findings
    expect(text).not.toMatch(/^## Injected/m);
  });

  it("adds AI notes only when there are some", () => {
    expect(buildReport(d, en)).not.toContain("AI Agent assessment ·");
    const text = buildReport({ ...d, ai_notes: [
      { finding_id: 1, provider: "Claude", model: "opus", created_at: "2026-12-29T01:02:03Z", verdict: "false_positive", title: "", reason: "Test\n# data.", fix: "None." },
      { finding_id: null, provider: "Claude", model: "opus", created_at: "2026-12-29T01:02:03Z", verdict: "suggestion", title: "CORS", reason: "Open.", fix: "Limit it." },
    ] }, en);
    expect(text).toContain("AI Agent assessment · Claude · opus · 2026-12-29 (may be wrong, does not change the score): Likely a false alarm. Test # data. None.");
    expect(text).toContain("- **CORS**: Open. Limit it.");
  });

  it("hides what identifies the computer", () => {
    const evidence = ["C:\\Users\\Alex Doe\\code\\a.txt", "D:\\\\work\\\\plan.md", "'c:/tmp/x'", "/home/alex/x", "alex.doe@corp.vn", "10.20.30.40", "192.168.1.20"].join(" | ");
    const text = buildReport(detail([finding({ rule: "local-data-sent", step: "local", evidence })]), en);
    expect(text).not.toMatch(/alex|plan\.md|tmp\/x|10\.20|192\.168/i);
    expect(text).toContain("src/a.py:3");
    expect(hide("see https://a.b/c, key: value, version 1.2.3.4")).toBe("see https://a.b/c, key: value, version 1.2.3.4");
    expect(buildReport(detail([finding({ rule: "vulnerable-dependency", step: "deps", evidence: "x 10.0.1.2" })]), en)).toContain("x 10.0.1.2");
  });

  it("names no official rule where there is none", () => {
    expect(buildReport(detail([finding({ rule: "lockfile-missing", step: "deps", cwe: "" })]), en)).toContain("Warden recommendation, no official rule");
  });

  it("warns about steps that did not finish", () => {
    expect(buildReport(detail([], ["deps=exit:127"]), en)).toContain("Dependencies: tool failed (exit code 127)");
    expect(errorText(vi, "secrets=missing:gitleaks")).toContain("gitleaks");
  });
});

it("quotes backticks safely", () => {
  expect(code("a")).toBe("`a`");
  expect(code("a``b")).toBe("```a``b```");
  expect(code("`x")).toBe("`` `x ``");
});

it("has the same placeholders in every language", () => {
  const flat = (o: object, path = ""): [string, string][] =>
    Object.entries(o).flatMap(([k, v]) => (typeof v === "string" ? [[path + k, v] as [string, string]] : flat(v, `${path}${k}.`)));
  const holes = (o: object) => Object.fromEntries(flat(o).map(([k, v]) => [k, (v.match(/\{\w+\}/g) ?? []).sort()]));
  for (const m of Object.values(languages)) expect(holes(m)).toEqual(holes(en));
  expect(fill("{a} {b}", { a: 1 })).toBe("1 {b}");
});

describe("the table of rules matches the scanner", () => {
  const src = Object.values(import.meta.glob<string>("../crates/warden-core/src/*.rs", { query: "?raw", import: "default", eager: true })).map((t) => t.split("#[cfg(test)]")[0]);
  const all = src.join("\n");

  it("has every rule, with the levels the scanner gives", () => {
    const seen = [...all.matchAll(/"([a-z]+(?:-[a-z]+)*)", (?:Step::\w+, )?Severity::(\w+)/g)].map(([, id, level]) => [id, level.toLowerCase()] as const);
    expect(new Set(seen.map(([id]) => id)).size).toBeGreaterThan(30);
    for (const [id, level] of seen) {
      expect(Object.keys(rules), id).toContain(id);
      expect(rules[id as RuleId].levels, id).toContain(level);
    }
    for (const id of Object.keys(rules)) if (id !== "secret" && !id.startsWith("internal-") && id !== "absolute-path") expect(all, id).toContain(`"${id}"`);
  });

  it("shows the points the scanner takes away", () => {
    const score = /fn score[\s\S]*?\n}/.exec(all)![0];
    for (const [level, n] of Object.entries(POINTS)) {
      if (level !== "low") expect(score.toLowerCase()).toContain(`${n} * n(severity::${level})`);
    }
    expect(score).toContain(`n(Severity::Low).min(${LOW_MAX})`);
  });
});
