import type { MouseEvent } from "react";
import { type AiJob, type BadgeState, connected, folderOf, nameOf, ownerOf, type Progress, type Repo, type Settings } from "../api";
import { fill, useText } from "../i18n";
import { IncludeAi } from "./AiPanel";
import { active, aiText } from "./ScanStatus";

export function BadgeView({ repo, plain }: { repo: Repo; plain?: boolean }) {
  const m = useText();
  const { state, version } = repo.badge;
  const shown = !plain && (state === "safe" || state === "attention") ? version : null;
  return (
    <span className={`badge ${state}`}>
      {m.badge[state]}
      {shown && <span className="version"> · {shown}</span>}
    </span>
  );
}

export function Counts({ open }: { open: Repo["open"] }) {
  const m = useText();
  const names = ["critical", "high", "medium", "low"] as const;
  if (!open.some(Boolean)) return <span className="muted">{m.repos.noOpen}</span>;
  return (
    <span className="counts">
      {names.map((s, i) => open[i] > 0 && <span key={s} className={`sev ${s}`}>{open[i]} {m.severity[s]}</span>)}
    </span>
  );
}

type Column = "name" | "score" | "scanned";

/** How the user looks at the list. Kept in App, so that it is still there after looking at a repository. */
export interface View {
  text: string;
  owner: string;
  state: BadgeState | "";
  sort: Column;
  down: boolean;
  picked: number[];
}
export const FIRST_VIEW: View = { text: "", owner: "", state: "", sort: "name", down: false, picked: [] };

interface Props {
  repos: Repo[];
  settings: Settings;
  busy: boolean;
  checking: boolean;
  progress: Record<number, Progress>;
  ai: AiJob[];
  view: View;
  onView: (change: Partial<View>) => void;
  onOpen: (id: number) => void;
  onScan: (ids: number[]) => void;
  onChanged: () => void;
  onAdd: () => void;
  onRemove: (ids: number[]) => void;
  onSave: (s: Settings) => void;
  onAgents: () => void;
}

const NONE = "\0none";
const STATES: BadgeState[] = ["attention", "safe", "incomplete", "never"];

/** Empty values come last in both directions. */
function compare(a: Repo, b: Repo, sort: Column, down: boolean) {
  const value = (r: Repo) => (sort === "name" ? nameOf(r).toLowerCase() : sort === "score" ? r.badge.score : r.scanned_at);
  const [x, y] = [value(a), value(b)];
  if (x === y) return nameOf(a).localeCompare(nameOf(b));
  if (x === null) return 1;
  if (y === null) return -1;
  return (typeof x === "string" ? x.localeCompare(String(y)) : x - Number(y)) * (down ? -1 : 1);
}

export function ReposPage({ repos, settings, busy, checking, progress, ai, view, onView, onOpen, onScan, onChanged, onAdd, onRemove, onSave, onAgents }: Props) {
  const m = useText();
  const { text, owner, state, sort, down } = view;

  if (!repos.length) {
    return (
      <section className="welcome">
        <h1>{m.repos.welcome}</h1>
        <p>{m.repos.welcomeText}</p>
        <button className="primary" onClick={onAdd}>{m.repos.add}</button>
      </section>
    );
  }

  const owners = [...new Set(repos.map(ownerOf).filter(Boolean))].sort();
  const shown = repos
    .filter(
      (r) => r.path.toLowerCase().includes(text.toLowerCase())
        && (!owner || (owner === NONE ? !ownerOf(r) : ownerOf(r) === owner))
        && (!state || r.badge.state === state),
    )
    .sort((a, b) => compare(a, b, sort, down));
  // Only what is on screen, so that nothing hidden by a filter is scanned or removed.
  const picked = shown.filter((r) => view.picked.includes(r.id));
  const can = (list: Repo[]) => list.filter((r) => !r.missing).map((r) => r.id);
  const pick = (ids: number[], on: boolean) => onView({ picked: on ? [...view.picked, ...ids] : view.picked.filter((id) => !ids.includes(id)) });

  const head = (id: Column, label: string, className?: string) => (
    <th className={className} aria-sort={sort !== id ? undefined : down ? "descending" : "ascending"}>
      <button className="sort" onClick={() => onView(sort === id ? { down: !down } : { sort: id, down: id === "scanned" })}>
        {label}<span aria-hidden="true">{sort !== id ? "" : down ? " ▾" : " ▴"}</span>
      </button>
    </th>
  );

  return (
    <>
      <header>
        <div>
          <h1>{m.repos.title}</h1>
          <p className="muted" role="status">{checking ? m.repos.checking : m.repos.intro}</p>
        </div>
        {picked.length > 0 ? (
          <div className="actions">
            <button className="link" onClick={() => onView({ picked: [] })}>{m.repos.clear}</button>
            <button disabled={busy} onClick={() => onRemove(picked.map((r) => r.id))}>{m.repos.remove}</button>
            <button className="primary" disabled={busy || !can(picked).length} onClick={() => onScan(can(picked))}>{fill(m.repos.scanSelected, { n: picked.length })}</button>
          </div>
        ) : (
          <div className="actions">
            <button disabled={busy} onClick={onAdd}>{m.repos.add}</button>
            <button disabled={busy} title={m.repos.scanChangedHelp} onClick={onChanged}>{m.repos.scanChanged}</button>
            <button className="primary" disabled={busy || !can(repos).length} onClick={() => onScan(can(repos))}>{fill(m.repos.scanAll, { n: can(repos).length })}</button>
          </div>
        )}
      </header>

      <div className="filters">
        <div className="tabs">
          <button aria-pressed={!state} onClick={() => onView({ state: "" })}>{m.common.all} {repos.length}</button>
          {STATES.map((s) => {
            const n = repos.filter((r) => r.badge.state === s).length;
            return (n > 0 || state === s) && <button key={s} aria-pressed={state === s} onClick={() => onView({ state: s })}>{m.badge[s]} {n}</button>;
          })}
        </div>
        <input type="search" placeholder={m.repos.search} aria-label={m.repos.search} value={text} onChange={(e) => onView({ text: e.target.value })} />
        {owners.length > 1 && (
          <label>
            {m.repos.owner}{" "}
            <select value={owner} onChange={(e) => onView({ owner: e.target.value })}>
              <option value="">{m.common.all}</option>
              {owners.map((o) => <option key={o}>{o}</option>)}
              <option value={NONE}>{m.repos.noRemote}</option>
            </select>
          </label>
        )}
        <IncludeAi settings={settings} onSave={onSave} onAgents={onAgents} />
      </div>

      <table className="repos">
        <thead>
          <tr>
            <th className="tick">
              <input
                type="checkbox"
                aria-label={m.repos.tickAll}
                title={m.repos.tickAll}
                disabled={!shown.length}
                checked={shown.length > 0 && picked.length === shown.length}
                ref={(box) => { if (box) box.indeterminate = picked.length > 0 && picked.length < shown.length; }}
                onChange={(e) => pick(shown.map((r) => r.id), e.target.checked)}
              />
            </th>
            {head("name", m.repos.colRepo)}
            <th className="col-state">{m.repos.colState}</th>
            {head("score", m.repos.colScore, "num col-score")}
            <th className="col-open">{m.repos.colOpen}</th>
            {head("scanned", m.repos.colScanned, "col-scanned")}
            <th className="col-scan" />
          </tr>
        </thead>
        <tbody>
          {shown.map((r) => {
            const p = progress[r.id];
            const job = ai.find((j) => j.repo_id === r.id);
            const open = (e: MouseEvent) => { if (!(e.target as Element).closest("button, input, .tick")) onOpen(r.id); };
            return (
              <tr key={r.id} onClick={open}>
                <td className="tick">
                  <input type="checkbox" checked={view.picked.includes(r.id)} aria-label={fill(m.repos.tick, { name: nameOf(r) })} onChange={(e) => pick([r.id], e.target.checked)} />
                </td>
                <td>
                  <button className="link" onClick={() => onOpen(r.id)}>{nameOf(r)}</button>
                  {r.missing ? <span className="tag" title={m.detail.missing}>{m.repos.missing}</span> : !r.is_git && <span className="tag" title={m.repos.noGitHelp}>{m.repos.noGit}</span>}
                  <div className="muted path">{folderOf(r)}</div>
                </td>
                {active(p) ? (
                  <td colSpan={4} className={`job ${p.status}`}>
                    <div className="bar-label">
                      <span>{p.step ? m.step[p.step] : m.scan[p.status]}</span>
                      {p.status === "scanning" && <span className="num" title={m.scan.est}>~{p.pct}%</span>}
                    </div>
                    <progress max={100} value={p.pct} aria-label={nameOf(r)} />
                  </td>
                ) : (
                  <>
                    <td><BadgeView repo={r} plain /></td>
                    <td className="num">{r.badge.score ?? "–"}</td>
                    <td>
                      {r.badge.state !== "never" && <Counts open={r.open} />}
                      {job && <div className={`muted ai-job ${job.status}`}>AI: {aiText(m, job, connected(settings) ?? "")}</div>}
                    </td>
                    <td className="muted">{r.scanned_at ? new Date(r.scanned_at).toLocaleString(settings.language, { dateStyle: "short", timeStyle: "short" }) : "–"}</td>
                  </>
                )}
                <td className="num"><button disabled={busy || r.missing} aria-label={fill(m.repos.scanOne, { name: nameOf(r) })} onClick={() => onScan([r.id])}>{m.repos.scan}</button></td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {!shown.length && (
        <p className="muted empty">
          {m.repos.empty}{" "}
          <button className="link" onClick={() => onView({ text: "", owner: "", state: "" })}>{m.repos.showAll}</button>
        </p>
      )}
    </>
  );
}
