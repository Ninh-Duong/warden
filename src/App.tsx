import { listen } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { version } from "../package.json";
import { type AiJob, api, connected, type Progress, type Repo, type Settings } from "./api";
import { fill, Language, messages } from "./i18n";
import { AddRepos } from "./pages/AddRepos";
import { AgentsPage } from "./pages/Agents";
import { DetailPage } from "./pages/Detail";
import { InformationPage } from "./pages/Information";
import { FIRST_VIEW, ReposPage, type View } from "./pages/Repos";
import { active, aiActive, Note, ScanStatus } from "./pages/ScanStatus";
import { SettingsPage } from "./pages/Settings";

type Page = "repos" | "agents" | "information" | "settings" | { repo: number };

export function App() {
  const [settings, setSettings] = useState<Settings>();
  const [repos, setRepos] = useState<Repo[]>([]);
  const [page, setPage] = useState<Page>("repos");
  const [progress, setProgress] = useState<Record<number, Progress>>({});
  const [running, setRunning] = useState(false);
  const [ai, setAi] = useState<AiJob[]>([]);
  const [checking, setChecking] = useState(false);
  const [view, setView] = useState<View>(FIRST_VIEW);
  /** Folder the user is adding from. */
  const [adding, setAdding] = useState<string>();
  /** Nothing changed, or repositories that were just taken off the list. */
  const [note, setNote] = useState<"same" | number[]>();
  const [error, setError] = useState("");
  const m = messages(settings?.language ?? "en");
  const latest = useRef<Record<number, Progress>>({});
  const withAi = useRef(false);
  const stopAi = useRef(false);
  const aiRunning = ai.some(aiActive);
  const busy = running || checking || aiRunning;

  const refresh = useCallback(async () => {
    const o = await api.overview();
    setSettings(o.settings);
    setRepos(o.repos);
    return o;
  }, []);

  /** Runs an action and shows its error, whatever went wrong. */
  const attempt = useCallback(async (action: () => Promise<unknown>) => {
    setError("");
    try {
      await action();
    } catch (e) {
      setError(String(e));
    }
  }, []);

  const scan = useCallback(
    (ids: number[], ai = false) =>
      attempt(async () => {
        if (!ids.length) return;
        withAi.current = ai;
        latest.current = {};
        setNote(undefined);
        setView((v) => ({ ...v, picked: [] }));
        setProgress({});
        setAi([]);
        setRunning(true);
        try {
          await api.scan(ids);
        } catch (e) {
          setRunning(false);
          throw e;
        }
      }),
    [attempt],
  );

  /** Scans what changed. At the start of the app, a repository the user never scanned waits for the user. */
  const check = useCallback(
    (ai = false, start = false) =>
      attempt(async () => {
        setNote(undefined);
        setChecking(true);
        let ids: number[];
        try {
          const changed = await api.check();
          const { repos } = await refresh();
          ids = repos.filter((r) => changed.includes(r.id) && (!start || r.scanned_at)).map((r) => r.id);
        } finally {
          setChecking(false);
        }
        if (ids.length) await scan(ids, ai);
        else if (!start) setNote("same");
      }),
    [attempt, refresh, scan],
  );

  /** After the code scan: AI looks at one repository at a time. Whatever happens here changes no result. */
  const assess = useCallback(async (repos: Repo[]) => {
    const jobs: AiJob[] = Object.values(latest.current)
      .filter((p) => p.status === "done")
      .map(({ repo_id }) => ({ repo_id, status: repos.find((r) => r.id === repo_id)?.open.slice(0, 3).some(Boolean) ? "queued" : "skipped" }));
    const set = (id: number, change: Partial<AiJob>) => {
      jobs.splice(jobs.findIndex((j) => j.repo_id === id), 1, { ...jobs.find((j) => j.repo_id === id)!, ...change });
      setAi([...jobs]);
    };
    stopAi.current = false;
    setAi([...jobs]);
    for (const { repo_id } of jobs.filter((j) => j.status === "queued")) {
      if (stopAi.current) {
        set(repo_id, { status: "cancelled" });
        continue;
      }
      set(repo_id, { status: "running" });
      try {
        set(repo_id, { status: "done", ...(await api.aiScan(repo_id)) });
      } catch (e) {
        const error = e === "timeout" ? "ai-timeout" : String(e);
        set(repo_id, error === "cancelled" ? { status: "cancelled" } : { status: "failed", error });
        // The same thing would happen with the next repository.
        if (["ai-missing", "ai-signed-out", "ai-quota", "ai-model", "ai-off", "ai-consent"].includes(error)) stopAi.current = true;
      }
    }
  }, []);

  const finish = useCallback(
    async (failed: string | null) => {
      if (failed) setError(failed);
      const { repos } = await refresh();
      if (!withAi.current || failed) return setRunning(false);
      const done = assess(repos); // sets the queue before `running` ends, so the buttons stay off
      setRunning(false);
      await done;
      await refresh();
    },
    [assess, refresh],
  );

  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    void listen<Progress>("progress", ({ payload: p }) => {
      latest.current = { ...latest.current, [p.repo_id]: p };
      setProgress(latest.current);
      if (!active(p)) void refresh();
    });
    void listen<string | null>("scan-finished", ({ payload }) => void finish(payload));
    // Every start: scan what changed since the last time (FR-12).
    void attempt(async () => {
      const o = await refresh();
      if (o.repos.length) await check(false, true);
    });
  }, [attempt, check, finish, refresh]);

  const saveSettings = (next: Settings) =>
    attempt(async () => {
      await api.saveSettings(next);
      await refresh();
    });

  useEffect(() => {
    document.documentElement.lang = settings?.language ?? "en";
  }, [settings?.language]);

  // Every page starts at its top; the list comes back where it was.
  const main = useRef<HTMLElement>(null);
  const listTop = useRef(0);
  useLayoutEffect(() => {
    if (main.current) main.current.scrollTop = page === "repos" ? listTop.current : 0;
  }, [page]);

  const choose = () =>
    attempt(async () => {
      const dir = await open({ directory: true });
      if (typeof dir === "string") setAdding(dir);
    });

  if (!settings) return <main className="page">{error && <p role="alert">{fill(m.error.title, { code: error })}</p>}</main>;

  const list = Object.values(progress);
  const close = () => { setProgress({}); setAi([]); };
  const include = connected(settings) !== null && settings.scan_with_ai;
  const add = (paths: string[], now: boolean) =>
    attempt(async () => {
      setAdding(undefined);
      const ids = await api.add(paths);
      setView((v) => ({ ...FIRST_VIEW, sort: v.sort, down: v.down })); // no filter may hide what was just added
      await refresh();
      if (now) await scan(ids, include);
    });
  const setListed = (ids: number[], listed: boolean) =>
    attempt(async () => {
      await api.setListed(ids, listed);
      setNote(listed ? undefined : ids);
      setView((v) => ({ ...v, picked: [] }));
      await refresh();
    });
  const nav = (id: Exclude<Page, object>, extra?: string) => (
    <button className="nav" aria-current={page === id || (id === "repos" && typeof page === "object") ? "page" : undefined} onClick={() => setPage(id)}>
      {m.nav[id]}
      {extra && <span className="nav-extra">{extra}</span>}
    </button>
  );

  return (
    <Language value={m}>
      <div className="shell">
        <nav>
          <strong className="brand">Warden</strong>
          {nav("repos", repos.length ? String(repos.length) : undefined)}
          {nav("agents")}
          {nav("information")}
          {nav("settings")}
          <span className="app-version muted">v{version}</span>
        </nav>
        <main className="page" ref={main} onScroll={(e) => { if (page === "repos") listTop.current = e.currentTarget.scrollTop; }}>
          {error && (
            <p className="alert" role="alert">
              {((error === "busy" || error.startsWith("ai-")) && (m.error as Record<string, string>)[error]) || fill(m.error.title, { code: error })}
              <button onClick={() => setError("")}>{m.common.close}</button>
            </p>
          )}
          {page === "repos" && (
            <ReposPage
              repos={repos}
              settings={settings}
              busy={busy}
              checking={checking}
              progress={progress}
              ai={ai}
              view={view}
              onView={(change) => setView((v) => ({ ...v, ...change }))}
              onOpen={(id) => setPage({ repo: id })}
              onScan={(ids) => scan(ids, include)}
              onChanged={() => check(include)}
              onAdd={choose}
              onRemove={(ids) => setListed(ids, false)}
              onSave={saveSettings}
              onAgents={() => setPage("agents")}
            />
          )}
          {page === "agents" && <AgentsPage settings={settings} onSave={saveSettings} attempt={attempt} />}
          {page === "information" && <InformationPage />}
          {page === "settings" && <SettingsPage settings={settings} onSave={saveSettings} />}
          {typeof page === "object" && (
            <DetailPage
              key={page.repo}
              id={page.repo}
              settings={settings}
              busy={busy}
              attempt={attempt}
              onBack={() => setPage("repos")}
              onScan={(id) => scan([id])}
              onChange={refresh}
              onAgents={() => setPage("agents")}
            />
          )}
        </main>
        <div className="strips">
          {note && (
            <Note key={String(note)} text={note === "same" ? m.repos.upToDate : fill(m.repos.removed, { n: note.length })} onClose={() => setNote(undefined)}>
              {note !== "same" && <button onClick={() => setListed(note, true)}>{m.repos.undo}</button>}
            </Note>
          )}
          {list.length > 0 && (
            <ScanStatus
              progress={list}
              repos={repos}
              running={running}
              ai={ai}
              agent={connected(settings) ?? ""}
              onStopAi={() => { stopAi.current = true; void api.aiStop(); }}
              onClose={close}
            />
          )}
        </div>
        {adding && <AddRepos key={adding} folder={adding} onOther={choose} onAdd={add} onClose={() => setAdding(undefined)} />}
      </div>
    </Language>
  );
}
