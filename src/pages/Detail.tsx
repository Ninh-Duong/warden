import { useCallback, useEffect, useState } from "react";
import { api, connected, type Detail, type Finding, nameOf, type Settings, type Status } from "../api";
import { errorText, fill, ruleText, useText } from "../i18n";
import { aiLabel, buildReport, verdict } from "../report";
import { ruleId, rules } from "../standards";
import { AiPanel } from "./AiPanel";
import { RuleText } from "./Information";
import { BadgeView, Counts } from "./Repos";
import { Violates } from "./Violates";

const SHOWN = 5;

function Places({ f }: { f: Finding }) {
  const m = useText();
  return (
    <ul className="places">
      {f.locations.slice(0, SHOWN).map((l, i) => (
        <li key={i}>
          <code>{l.line > 0 ? `${l.file}:${l.line}` : l.file}</code>
          {l.commit && <span className="muted"> {fill(m.detail.commit, { id: l.commit.slice(0, 10) })}</span>}
        </li>
      ))}
      {f.count > SHOWN && <li className="muted">{fill(m.detail.more, { n: f.count - Math.min(SHOWN, f.locations.length) })}</li>}
    </ul>
  );
}

interface Props {
  id: number;
  settings: Settings;
  busy: boolean;
  attempt: (action: () => Promise<unknown>) => Promise<void>;
  onBack: () => void;
  onScan: (id: number) => void;
  onChange: () => Promise<unknown>;
  onAgents: () => void;
}

export function DetailPage({ id, settings, busy, attempt, onBack, onScan, onChange, onAgents }: Props) {
  const m = useText();
  const [d, setDetail] = useState<Detail>();
  const [tab, setTab] = useState<Status>("open");
  const [text, setText] = useState("");
  const [picked, setPicked] = useState<Set<number>>(new Set());
  const [reason, setReason] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [explained, setExplained] = useState<number>();

  const load = useCallback(() => attempt(async () => setDetail(await api.detail(id))), [attempt, id]);
  useEffect(() => { void load(); }, [load, busy]);

  if (!d) return <button className="link" onClick={onBack}>← {m.common.back}</button>;

  const last = d.scans[0];
  const search = text.toLowerCase();
  const shown = d.findings.filter(
    (f) => f.status === tab
      && (!search || [ruleText(m, f).title, f.rule, f.evidence, ...f.locations.map((l) => l.file)].some((s) => s.toLowerCase().includes(search))),
  );
  const chosen = shown.filter((f) => picked.has(f.id));
  const added = d.findings.filter((f) => f.is_new && f.status !== "fixed").length;
  const fixed = d.findings.filter((f) => f.just_fixed).length;

  const setStatus = (status: Status, why = "") =>
    attempt(async () => {
      await api.setStatus(chosen.map((f) => f.id), status, why);
      setPicked(new Set());
      setReason(null);
      await load();
      await onChange();
    });
  const show = (status: Status) => { setTab(status); setPicked(new Set()); setReason(null); };

  // With an agent, its button belongs above the findings. Without one, it must not be in the way.
  const agent = connected(settings);
  const panel = (
    <AiPanel
      d={d}
      settings={settings}
      busy={busy}
      attempt={attempt}
      onDone={load}
      onAgents={onAgents}
      onPick={(ids) => { show("open"); setText(""); setPicked(new Set(ids)); setReason(""); }}
    />
  );

  return (
    <>
      <button className="link" onClick={onBack}>← {m.common.back}</button>
      <header>
        <div>
          <h1>{nameOf(d.repo)}</h1>
          <p className="muted path">{d.repo.path}{d.repo.remote && ` · ${d.repo.remote}`}</p>
          <p className="summary">
            <BadgeView repo={d.repo} />
            {d.repo.badge.score !== null && <strong>{d.repo.badge.score}/100</strong>}
            {last && <Counts open={d.repo.open} />}
          </p>
        </div>
        <div className="actions">
          <button disabled={d.repo.missing} onClick={() => attempt(() => api.openInEditor(id))}>{m.detail.editor}</button>
          <button disabled={busy || d.repo.missing} onClick={() => onScan(id)}>{m.detail.rescan}</button>
          <button
            className="primary"
            disabled={!last}
            onClick={() => attempt(async () => {
              await navigator.clipboard.writeText(buildReport(d, m));
              setCopied(true);
              setTimeout(() => setCopied(false), 2500);
            })}
          >
            <span role="status">{copied ? m.detail.copied : m.detail.copy}</span>
          </button>
        </div>
      </header>

      {d.repo.missing && <p className="alert">{m.detail.missing}</p>}
      {!last && <p>{m.detail.neverScanned}</p>}
      {last && last.errors.length > 0 && (
        <div className="alert">
          <div>
            {m.detail.incomplete}
            {d.repo.badge.version && ` (${fill(m.detail.lastFull, { version: d.repo.badge.version })})`}
            <ul>{last.errors.map((e) => <li key={e}>{errorText(m, e)}</li>)}</ul>
          </div>
        </div>
      )}
      {d.scans.length > 1 && <p className="muted">{fill(m.detail.changes, { added, fixed })}</p>}

      {last && (
        <>
          {agent && panel}
          <div className="filters">
            <div className="tabs">
              {(["open", "ignored", "rotated", "fixed"] as const).map((s) => (
                <button key={s} aria-pressed={tab === s} onClick={() => show(s)}>
                  {m.status[s]} {d.findings.filter((f) => f.status === s).length}
                </button>
              ))}
            </div>
            <input type="search" placeholder={m.detail.filter} aria-label={m.detail.filter} value={text} onChange={(e) => setText(e.target.value)} />
          </div>

          {tab !== "fixed" && shown.length > 0 && (
            <div className="bulk">
              <label>
                <input
                  type="checkbox"
                  checked={chosen.length === shown.length}
                  onChange={(e) => setPicked(e.target.checked ? new Set(shown.map((f) => f.id)) : new Set())}
                />{" "}
                {chosen.length ? fill(m.detail.selected, { n: chosen.length }) : m.detail.selectAll}
              </label>
              {!chosen.length && <span className="muted">{m.detail.tickHelp}</span>}
              {chosen.length > 0 && reason === null && (
                <>
                  {tab !== "ignored" && <button onClick={() => setReason("")}>{m.detail.ignore}</button>}
                  {tab === "open" && chosen.every((f) => f.step === "secrets") && <button onClick={() => setStatus("rotated")}>{m.detail.rotated}</button>}
                  {tab !== "open" && <button onClick={() => setStatus("open")}>{m.detail.reopen}</button>}
                </>
              )}
              {chosen.length > 0 && reason !== null && (
                <form onSubmit={(e) => { e.preventDefault(); void setStatus("ignored", reason); }}>
                  <input autoFocus required placeholder={m.detail.ignoreReason} aria-label={m.detail.ignoreReason} value={reason} onChange={(e) => setReason(e.target.value)} />
                  <button className="primary" disabled={!reason.trim()}>{m.detail.ignore}</button>
                  <button type="button" onClick={() => setReason(null)}>{m.common.cancel}</button>
                </form>
              )}
            </div>
          )}

          <ul className="findings">
            {shown.map((f) => {
              const rule = ruleText(m, f);
              return (
                <li key={f.id} className={f.severity}>
                  {tab !== "fixed" && (
                    <input
                      type="checkbox"
                      aria-label={`${rule.title} ${f.locations[0]?.file ?? ""}`}
                      checked={picked.has(f.id)}
                      onChange={(e) => {
                        const next = new Set(picked);
                        if (e.target.checked) next.add(f.id); else next.delete(f.id);
                        setPicked(next);
                      }}
                    />
                  )}
                  <div>
                    <div className="finding-head">
                      <span className={`sev ${f.severity}`}>{m.severity[f.severity]}</span>
                      <button className="link rule" title={m.detail.explain} aria-expanded={explained === f.id} onClick={() => setExplained(explained === f.id ? undefined : f.id)}>{rule.title}</button>
                      {f.is_new && d.scans.length > 1 && tab === "open" && <span className="tag">{m.detail.isNew}</span>}
                      <span className="muted">{m.detail.source} · {f.rule}{f.step === "secrets" && ` · ${f.in_tree ? m.detail.inTree : m.detail.inHistory}`}</span>
                    </div>
                    {explained === f.id && <div className="explain"><RuleText id={ruleId(f.rule)} /></div>}
                    <code className="evidence">{f.evidence}</code>
                    <Places f={f} />
                    <Violates standards={rules[ruleId(f.rule)].standards} />
                    {d.ai_notes.filter((n) => n.finding_id === f.id).map((n, i) => (
                      <div key={i} className="ai-note">
                        <p className="ai-label">{aiLabel(m, n)} ({m.ai.warning})</p>
                        <p><strong>{verdict(m, n.verdict)}.</strong> {n.reason} {n.fix}</p>
                      </div>
                    ))}
                    {f.reason && <p className="muted">{fill(m.detail.reason, { text: f.reason })}</p>}
                    {tab === "open" && <p className="fix">{rule.fix}</p>}
                  </div>
                </li>
              );
            })}
          </ul>
          {!shown.length && <p className="muted">{tab === "open" && !text ? m.detail.clean : m.detail.nothing}</p>}

          {!agent && panel}

          {d.scans.length > 1 && (
            <details>
              <summary>{m.detail.history}</summary>
              <table>
                <tbody>
                  {d.scans.map((s, i) => (
                    <tr key={i}>
                      <td>{s.version ?? m.badge.incomplete}</td>
                      <td className="num">{s.score ?? "–"}</td>
                      <td className="muted">{new Date(s.finished_at).toLocaleString(document.documentElement.lang)}</td>
                      <td><code>{s.head}</code></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </details>
          )}
        </>
      )}
    </>
  );
}
