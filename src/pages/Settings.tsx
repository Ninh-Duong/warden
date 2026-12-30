import { useEffect, useState } from "react";
import { api, type Settings, type Tool } from "../api";
import { languages, useText } from "../i18n";

const INSTALL: Record<string, string> = {
  git: "winget install Git.Git",
  gitleaks: "winget install Gitleaks.Gitleaks",
  "osv-scanner": "winget install Google.OSVScanner",
  opengrep: "https://github.com/opengrep/opengrep/releases → PATH",
};

export function SettingsPage({ settings, onSave }: { settings: Settings; onSave: (s: Settings) => Promise<void> }) {
  const m = useText();
  const [words, setWords] = useState(settings.keywords.join("\n"));
  const [tools, setTools] = useState<Tool[]>([]);
  const [saved, setSaved] = useState(false);
  const [data, setData] = useState("");
  useEffect(() => {
    void api.tools().then(setTools);
    void api.dataFolder().then(setData);
  }, []);

  const save = async (change: Partial<Settings>) => {
    await onSave({ ...settings, ...change });
    setSaved(true);
  };

  return (
    <>
      <header>
        <h1>{m.settings.title}</h1>
        <p className="muted" role="status">{saved && m.settings.saved}</p>
      </header>

      <section className="setting">
        <label htmlFor="language"><h2>{m.settings.language}</h2></label>
        <select id="language" value={settings.language} onChange={(e) => onSave({ ...settings, language: e.target.value })}>
          {Object.entries(languages).map(([id, l]) => <option key={id} value={id}>{l.languageName}</option>)}
        </select>
      </section>

      <section className="setting">
        <label htmlFor="words"><h2>{m.settings.keywords}</h2></label>
        <p className="muted">{m.settings.keywordsHelp}</p>
        <textarea id="words" rows={5} value={words} onChange={(e) => setWords(e.target.value)} />
        <button onClick={() => save({ keywords: words.split("\n").map((w) => w.trim()).filter(Boolean) })}>{m.settings.save}</button>
      </section>

      <section className="setting">
        <label>
          <input type="checkbox" checked={settings.check_deps} onChange={(e) => save({ check_deps: e.target.checked })} /> {m.settings.deps}
        </label>
        <p className="muted">{m.settings.depsHelp}</p>
      </section>

      <section className="setting">
        <h2>{m.settings.data}</h2>
        <code>{data}</code>
        <p className="muted">{m.settings.dataHelp}</p>
        <button onClick={() => void api.openDataFolder()}>{m.settings.openData}</button>
      </section>

      <section className="setting">
        <h2>{m.settings.tools}</h2>
        <ul className="plain">
          {tools.map((t) => (
            <li key={t.name}>
              <strong>{t.name}</strong>
              {t.version ? <span className="muted">{t.version}</span> : <span>{m.settings.toolMissing} <code>{INSTALL[t.name]}</code></span>}
            </li>
          ))}
        </ul>
      </section>
    </>
  );
}
