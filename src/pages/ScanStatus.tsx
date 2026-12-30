import { type ReactNode, useEffect, useState } from "react";
import { type AiJob, api, nameOf, type Progress, type Repo } from "../api";
import { fill, useText } from "../i18n";
import type { Messages } from "../locales/en";

/** How long the message of a good scan stays. */
const HOLD = 5000;

export const active = (p?: Progress): p is Progress & { status: "queued" | "scanning" } => p?.status === "queued" || p?.status === "scanning";
export const aiActive = (j?: AiJob) => j?.status === "queued" || j?.status === "running";

export const aiText = (m: Messages, j: AiJob, agent: string) =>
  j.status === "done" ? (j.sent! < j.total! ? fill(m.scan.aiSent, { sent: j.sent!, total: j.total! }) : m.scan.aiDone)
  : j.status === "failed" ? ((m.error as Record<string, string>)[j.error ?? ""] ?? m.scan.aiFailed)
  : j.status === "running" ? fill(m.ai.running, { agent })
  : j.status === "skipped" ? m.scan.aiSkipped
  : m.scan[j.status];

interface Props {
  progress: Progress[];
  repos: Repo[];
  running: boolean;
  ai: AiJob[];
  agent: string;
  onStopAi: () => void;
  onClose: () => void;
}

/** A short message in the same place. It goes away by itself. */
export function Note({ text, children, onClose }: { text: string; children?: ReactNode; onClose: () => void }) {
  const m = useText();
  useEffect(() => {
    const timer = setTimeout(onClose, 2 * HOLD);
    return () => clearTimeout(timer);
  }, []); // onClose is a new function on every render, the timer must not start again
  return (
    <div className="scan">
      <div className="scan-line">
        <strong role="status">{text}</strong>
        <span className="scan-side">{children}<button onClick={onClose}>{m.common.close}</button></span>
      </div>
    </div>
  );
}

/** One strip below every page while a scan runs. It never moves the user to another page, or the page itself. */
export function ScanStatus({ progress, repos, running, ai, agent, onStopAi, onClose }: Props) {
  const m = useText();
  const [stopping, setStopping] = useState(false);
  useEffect(() => { if (!running) setStopping(false); }, [running]);

  const over = !running && !ai.some(aiActive);
  const has = (...s: Progress["status"][]) => progress.some((p) => s.includes(p.status));
  const failed = ai.find((j) => j.status === "failed");
  const stopped = has("cancelled") || ai.some((j) => j.status === "cancelled");
  const good = over && !failed && !stopped && progress.every((p) => p.status === "done");
  useEffect(() => {
    if (!good) return;
    const timer = setTimeout(onClose, HOLD);
    return () => clearTimeout(timer);
  }, [good]); // onClose is a new function on every render, the timer must not start again

  const name = (id: number) => {
    const repo = repos.find((r) => r.id === id);
    return repo ? nameOf(repo) : "";
  };

  if (over) {
    const bad = progress.filter((p) => p.status === "incomplete" || p.status === "error").length;
    return (
      <div className={`scan ${good ? "good" : "bad"}`}>
        <div className="scan-line">
          <span role="status">
            <strong>{stopped ? m.scan.stopped : bad ? fill(m.scan.problems, { n: bad }) : fill(m.scan.finished, { n: progress.length })}</strong>
            {bad > 0 && ` ${m.scan.problemsText}`}
            {failed && ` ${aiText(m, failed, agent)}`}
          </span>
          <button onClick={onClose}>{m.common.close}</button>
        </div>
      </div>
    );
  }

  const list = running ? progress : ai.filter((j) => j.status !== "skipped");
  const done = running ? progress.filter((p) => !active(p)).length : ai.filter((j) => j.status !== "skipped" && !aiActive(j)).length;
  // A repository that ended early is finished too, so the total can reach 100%.
  const total = Math.floor(progress.reduce((sum, p) => sum + (active(p) ? p.pct : 100), 0) / progress.length);
  const now = running ? progress.filter((p) => p.status === "scanning").map((p) => name(p.repo_id)).join(", ") : name(ai.find((j) => j.status === "running")?.repo_id ?? 0);

  return (
    <div className="scan">
      <div className="scan-line">
        <span>
          <strong role="status">{fill(running ? m.scan.running : m.scan.ai, { done, total: list.length, agent })}</strong>
          <span className="muted"> {now}</span>
        </span>
        <span className="scan-side">
          {running && <strong className="num" title={m.scan.est}>{total}%</strong>}
          {running
            ? <button disabled={stopping} onClick={() => { setStopping(true); void api.stop(); }}>{stopping ? m.scan.stopping : m.scan.stop}</button>
            : <button onClick={onStopAi}>{m.scan.stop}</button>}
        </span>
      </div>
      {running ? <progress max={100} value={total} aria-label={m.scan.title} /> : <p className="muted">{m.scan.aiText}</p>}
    </div>
  );
}
