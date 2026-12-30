import { useState } from "react";
import { api, connected, type Detail, type Settings } from "../api";
import { fill, useText } from "../i18n";
import { aiLabel } from "../report";

/** The choice for scans started from the list. Without a connected agent it leads to the page that connects one. */
export function IncludeAi({ settings, onSave, onAgents }: { settings: Settings; onSave: (s: Settings) => void; onAgents: () => void }) {
  const m = useText();
  const agent = connected(settings);
  return (
    <span className="include">
      {agent && (
        <label>
          <input type="checkbox" checked={settings.scan_with_ai} onChange={(e) => onSave({ ...settings, scan_with_ai: e.target.checked })} />{" "}
          {m.ai.include} ({agent})
        </label>
      )}
      {!agent && <button className="link" onClick={onAgents}>{m.ai.connect}</button>}
    </span>
  );
}

interface Props {
  d: Detail;
  settings: Settings;
  busy: boolean;
  attempt: (action: () => Promise<unknown>) => Promise<void>;
  onDone: () => Promise<unknown>;
  onAgents: () => void;
  /** Selects the findings the agent calls false alarms. The user still decides. */
  onPick: (ids: number[]) => void;
}

/** Optional extension. Without it and src-tauri/src/ai.rs, Warden still scans. */
export function AiPanel({ d, settings, busy, attempt, onDone, onAgents, onPick }: Props) {
  const m = useText();
  const [running, setRunning] = useState(false);
  const [sent, setSent] = useState<{ sent: number; total: number }>();
  const agent = connected(settings);

  const run = () =>
    attempt(async () => {
      setRunning(true);
      setSent(undefined);
      try {
        setSent(await api.aiScan(d.repo.id));
        await onDone();
      } catch (e) {
        if (e !== "cancelled") throw e === "timeout" ? "ai-timeout" : e;
      } finally {
        setRunning(false);
      }
    });

  const extra = d.ai_notes.filter((n) => n.finding_id === null);
  const open = new Set(d.findings.filter((f) => f.status === "open").map((f) => f.id));
  const wrong = d.ai_notes.flatMap((n) => (n.verdict === "false_positive" && n.finding_id !== null && open.has(n.finding_id) ? [n.finding_id] : []));

  return (
    <section className="ai">
      <div className="ai-head">
        <div>
          <h2>{m.ai.title}</h2>
          <p className="muted" role="status">
            {!agent ? m.ai.unavailable : fill(running ? m.ai.running : m.ai.about, { agent })}
            {sent && sent.sent < sent.total && ` ${fill(m.scan.aiSent, sent)}.`}
          </p>
        </div>
        {!agent && <button onClick={onAgents}>{m.ai.connect}</button>}
        {agent && !running && <button disabled={busy} onClick={run}>{d.ai_notes.length ? m.ai.again : m.ai.run}</button>}
        {running && <button onClick={() => api.aiStop()}>{m.common.cancel}</button>}
      </div>
      {wrong.length > 0 && <button className="link" onClick={() => onPick(wrong)}>{fill(m.ai.pick, { n: wrong.length })}</button>}
      {extra.length > 0 && (
        <>
          <strong>{m.ai.extra}</strong>
          <p className="ai-label">{aiLabel(m, extra[0])} ({m.ai.warning})</p>
          <ul className="ai-extra">
            {extra.map((n, i) => <li key={i}><strong>{n.title}</strong> {n.reason} {n.fix}</li>)}
          </ul>
        </>
      )}
    </section>
  );
}
