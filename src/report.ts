import { type AiNote, type Detail, type Finding, nameOf } from "./api";
import { errorText, fill, ruleText } from "./i18n";
import type { Messages } from "./locales/en";
import { ruleId, rules } from "./standards";

/** Inline code that text from a repository cannot break out of. */
export function code(text: string) {
  const flat = text.replace(/\s+/g, " ").trim();
  const longest = Math.max(0, ...(flat.match(/`+/g) ?? []).map((run) => run.length));
  const fence = "`".repeat(longest + 1);
  const pad = flat.startsWith("`") || flat.endsWith("`") ? " " : "";
  return `${fence}${pad}${flat}${pad}${fence}`;
}

/** The report is made to be passed on, so nothing of this computer or its network is in it. */
export const hide = (text: string) =>
  text
    .replace(/(?<![A-Za-z0-9])[A-Za-z]:(?:\\+|\/(?!\/))[^\s"'`<>|*?;,()]*(?: [^\s"'`<>|*?;,()\\]*\\[^\s"'`<>|*?;,()]*)*/g, "[path]")
    .replace(/(?<![\w.])\/(?:home|Users)\/[^\s"'`<>/]+/g, "[path]")
    .replace(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g, "[email]")
    .replace(/\b(?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){2,3}\b/g, "[ip]");

/** "AI Agent assessment · Claude · model · date" */
export const aiLabel = (m: Messages, n: AiNote) => [m.ai.label, n.provider, n.model, n.created_at.slice(0, 10)].filter(Boolean).join(" · ");

const flat = (text: string) => text.replace(/\s+/g, " ").trim();

export const verdict = (m: Messages, v: string) => (m.ai.verdict as Record<string, string>)[v] ?? v;

export function place(m: Messages, l: Finding["locations"][number]) {
  const at = l.line > 0 ? `${l.file}:${l.line}` : l.file;
  return l.commit ? `${code(at)} (${fill(m.detail.commit, { id: l.commit.slice(0, 10) })})` : code(at);
}

export function buildReport(d: Detail, m: Messages) {
  const r = m.report;
  const open = d.findings.filter((f) => f.status === "open"); // already sorted, worst first
  const last = d.scans[0];
  const counts = (["critical", "high", "medium", "low"] as const)
    .map((s, i) => [d.repo.open[i], m.severity[s]] as const)
    .filter(([n]) => n > 0)
    .map(([n, name]) => `${n} ${name}`)
    .join(", ");

  // One section per rule: the advice is written once, however many places need it.
  const groups = new Map<string, Finding[]>();
  for (const f of open) {
    const key = `${f.severity}|${f.rule}`;
    groups.set(key, [...(groups.get(key) ?? []), f]);
  }
  let n = 0;
  const sections = [...groups.values()].map((list) => {
    const text = ruleText(m, list[0]);
    const items = list.map((f) => {
      const id = `F-${String(++n).padStart(3, "0")}`;
      const where = f.locations.map((l) => place(m, l)).join(", ");
      const rest = f.count > f.locations.length ? ` ${fill(m.detail.more, { n: f.count - f.locations.length })}` : "";
      const state = f.step === "secrets" ? ` · ${f.in_tree ? m.detail.inTree : m.detail.inHistory}` : "";
      const note = d.ai_notes.find((a) => a.finding_id === f.id);
      const ai = note ? `\n  - ${aiLabel(m, note)} (${m.ai.warning}): ${verdict(m, note.verdict)}. ${hide(flat(`${note.reason} ${note.fix}`))}` : "";
      return `- **${id}**${state}\n  - ${r.where}: ${where}${rest}\n  - ${r.evidence}: ${code(f.step === "deps" ? f.evidence : hide(f.evidence))}${ai}`;
    });
    const { standards } = rules[ruleId(list[0].rule)];
    const official = standards.length ? `${m.detail.violates}: ${standards.map((s) => `[${s.code}: ${s.name}](${s.url})`).join("; ")}` : m.detail.recommendation;
    return `### [${m.severity[list[0].severity]}] ${text.title} (${code(list[0].rule)})\n\n${official}\n\n${r.fix}: ${text.fix}\n\n${items.join("\n")}`;
  });

  const extra = d.ai_notes.filter((a) => a.finding_id === null);
  if (extra.length) {
    sections.push(`### ${m.ai.extra}\n\n${aiLabel(m, extra[0])} (${m.ai.warning}):\n\n${extra.map((a) => `- **${hide(flat(a.title))}**: ${hide(flat(`${a.reason} ${a.fix}`))}`).join("\n")}`);
  }

  const target = d.repo.is_git ? `${r.commit} ${code(last?.head || "-")}` : r.noGit;
  const score = d.repo.badge.score === null ? "-" : `${d.repo.badge.score}/100`;
  return [
    `# ${r.title}`,
    [
      `- **${r.repo}:** ${code(nameOf(d.repo))}`,
      `- **${r.target}:** ${target}`,
      `- **${r.version}:** ${d.repo.badge.version ?? "-"}`,
      `- **${r.score}:** ${score}${counts && ` (${counts})`}`,
      ...(last?.errors.length ? [`- **${r.incomplete}:** ${last.errors.map((e) => errorText(m, e)).join("; ")}`] : []),
    ].join("\n"),
    `## ${r.role}`,
    r.intro,
    r.steps.map((s, i) => `${i + 1}. ${s}`).join("\n"),
    `## ${r.findings}`,
    `${r.source} ${r.masked}`,
    ...(sections.length ? sections : [r.none]),
    `_${r.limits}_`,
    `## ${r.output}`,
    r.outputText,
    `${r.columns}\n|---|---|---|---|`,
  ].join("\n\n") + "\n";
}
