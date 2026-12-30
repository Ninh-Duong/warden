import { useCallback, useEffect, useState } from "react";
import { type Agent, api, type Settings } from "../api";
import { fill, useText } from "../i18n";

const COMPANY = { claude: "Anthropic", antigravity: "Google" } as const;

interface Props {
  settings: Settings;
  onSave: (s: Settings) => Promise<void>;
  attempt: (action: () => Promise<unknown>) => Promise<void>;
}

/** Optional extension: which agent may give an opinion, and what it may be sent. */
export function AgentsPage({ settings, onSave, attempt }: Props) {
  const m = useText();
  const [agents, setAgents] = useState<Agent[]>();
  const [checking, setChecking] = useState(false);

  const check = useCallback(
    () =>
      attempt(async () => {
        setChecking(true);
        try {
          setAgents(await api.aiAgents());
        } finally {
          setChecking(false);
        }
      }),
    [attempt],
  );
  useEffect(() => { void check(); }, [check]);

  const save = (change: Partial<Settings>) => onSave({ ...settings, ...change });

  return (
    <>
      <header>
        <div>
          <h1>{m.agents.title}</h1>
          <p className="muted wide">{m.agents.intro}</p>
        </div>
        <div className="actions">
          <button disabled={checking} onClick={check}>{checking ? m.agents.checking : m.agents.check}</button>
        </div>
      </header>
      <p className="muted" role="status">{checking ? m.agents.checking : m.agents.noPrompt}</p>

      {agents?.map((a) => {
        const consent = a.id === "claude" ? "ai_consent" : "agy_consent";
        return (
          <section key={a.id} className="agent">
            <div className="agent-head">
              <label>
                <input type="radio" name="agent" checked={settings.agent === a.id} onChange={() => save({ agent: a.id })} /> <strong>{a.name}</strong>
              </label>
              <span className={`badge ${a.state === "ready" ? "safe" : "incomplete"}`}>{m.agents.state[a.state]}</span>
              {a.version && <span className="muted">{a.version}</span>}
            </div>
            {a.state !== "ready" && <p>{m.agents.help[a.id][a.state]}</p>}
            {a.state === "ready" && (
              <label>
                {m.agents.model}{" "}
                <select value={settings.ai_models[a.id] ?? ""} onChange={(e) => save({ ai_models: { ...settings.ai_models, [a.id]: e.target.value } })}>
                  <option value="">{m.agents.defaultModel}</option>
                  {a.models.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
                </select>
              </label>
            )}
            <label>
              <input type="checkbox" checked={settings[consent]} onChange={(e) => save({ [consent]: e.target.checked })} />{" "}
              {fill(m.agents.consent, { company: COMPANY[a.id] })}
            </label>
            <p className="muted">{m.agents.consentText}</p>
            <ul className="bullets muted">{m.agents.notes[a.id].map((n) => <li key={n}>{n}</li>)}</ul>
          </section>
        );
      })}
      {agents && (
        <label>
          <input type="radio" name="agent" checked={!settings.agent} onChange={() => save({ agent: "" })} /> {m.agents.off}
        </label>
      )}
    </>
  );
}
