import { useState } from "react";
import type { Severity, Step } from "../api";
import { fill, useText } from "../i18n";
import { type RuleId, type RuleInfo, rules } from "../standards";
import { Violates } from "./Violates";

/** Mirrors `score` in crates/warden-core/src/lib.rs; a test compares them. */
export const POINTS: Record<Severity, number> = { critical: 25, high: 10, medium: 4, low: 1 };
export const LOW_MAX = 20;
const CVSS: [string, Severity, Severity][] = [
  ["9.0 – 10.0", "critical", "high"],
  ["7.0 – 8.9", "high", "medium"],
  ["4.0 – 6.9", "medium", "low"],
  ["0.1 – 3.9", "low", "low"],
];
const CVSS_PAGE = { code: "CVSS v3.1", name: "Specification Document, section 5", url: "https://www.first.org/cvss/v3.1/specification-document" };
const levels = Object.keys(POINTS) as Severity[];
const all = Object.entries(rules) as [RuleId, RuleInfo][];
const steps = [...new Set(all.map(([, r]) => r.step))];

/** What a rule looks for and why it matters. Also shown under a finding, without leaving the page. */
export function RuleText({ id, fix }: { id: RuleId; fix?: boolean }) {
  const m = useText();
  const t = m.rule[id];
  return (
    <dl>
      <dt>{m.info.what}</dt><dd>{t.what}</dd>
      <dt>{m.info.why}</dt><dd>{t.why}</dd>
      {fix && <><dt>{m.info.fix}</dt><dd>{t.fix}</dd></>}
      <dt>{m.info.alarm}</dt><dd>{t.alarm}</dd>
    </dl>
  );
}

export function InformationPage() {
  const m = useText();
  const [text, setText] = useState("");

  const search = text.toLowerCase();
  const shown = all.filter(([id, r]) => {
    const t = m.rule[id];
    return !search || [id, t.title, t.what, t.why, t.fix, ...r.standards.map((s) => `${s.code} ${s.name}`)].some((x) => x.toLowerCase().includes(search));
  });
  const number = (s: Step) => steps.indexOf(s) + (s === "secrets" ? 1 : 2); // the history is a step of its own
  const title = (s: Step) => (s === "secrets" ? `1–2. ${m.step.secrets}, ${m.step.history}` : `${number(s)}. ${m.step[s]}`);

  return (
    <>
      <header>
        <div>
          <h1>{m.info.title}</h1>
          <p className="muted wide">{m.info.intro}</p>
        </div>
        <input type="search" placeholder={m.info.search} aria-label={m.info.search} value={text} onChange={(e) => setText(e.target.value)} />
      </header>

      {!search && (
        <>
          <section className="info">
            <h2>{m.info.levels}</h2>
            <table>
              <tbody>
                {levels.map((s) => (
                  <tr key={s}>
                    <td><span className={`sev ${s}`}>{m.severity[s]}</span></td>
                    <td>{m.info.level[s]}</td>
                    <td className="muted">{fill(s === "low" ? m.info.pointsLow : m.info.points, { n: POINTS[s], max: LOW_MAX })}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <ul className="bullets">{m.info.scoring.map((x) => <li key={x}>{x}</li>)}</ul>
          </section>
          <section className="info">
            <h2>{m.info.cvss}</h2>
            <p>{m.info.cvssText}</p>
            <table className="narrow">
              <thead><tr><th>{m.info.cvssScore}</th><th>{m.info.cvssOfficial}</th><th>{m.info.cvssWarden}</th></tr></thead>
              <tbody>
                {CVSS.map(([range, official, ours]) => (
                  <tr key={range}>
                    <td>{range}</td>
                    <td><span className={`sev ${official}`}>{m.severity[official]}</span></td>
                    <td><span className={`sev ${ours}`}>{m.severity[ours]}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Violates standards={[CVSS_PAGE]} plain />
          </section>
          <section className="info">
            <h2>{m.info.limits}</h2>
            <ul className="bullets">{m.info.limitList.map((x) => <li key={x}>{x}</li>)}</ul>
          </section>
        </>
      )}

      {steps.map((step) => {
        const list = shown.filter(([, r]) => r.step === step);
        return list.length > 0 && (
          <section key={step} className="info">
            <h2>{title(step)}</h2>
            {list.map(([id, r]) => (
              <article key={id} id={`rule-${id}`}>
                <div className="finding-head">
                  {r.levels.map((s) => <span key={s} className={`sev ${s}`}>{m.severity[s]}</span>)}
                  <strong>{m.rule[id].title}</strong>
                  <code className="muted">{id}</code>
                </div>
                <RuleText id={id} fix />
                <Violates standards={r.standards} />
              </article>
            ))}
          </section>
        );
      })}
      {!shown.length && <p className="muted">{m.info.none}</p>}
    </>
  );
}
