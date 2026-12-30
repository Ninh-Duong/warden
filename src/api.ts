// Types mirror crates/warden-core/src/store.rs and scan.rs.
import { invoke } from "@tauri-apps/api/core";

export type Severity = "critical" | "high" | "medium" | "low";
export type Step = "secrets" | "history" | "internal" | "gitignore" | "config" | "deps" | "code" | "local";
export type Status = "open" | "ignored" | "rotated" | "fixed";
export type BadgeState = "safe" | "attention" | "incomplete" | "never";

export interface Settings {
  language: string;
  keywords: string[];
  check_deps: boolean;
  ai_consent: boolean;
  agy_consent: boolean;
  agent: "claude" | "antigravity" | "";
  ai_models: Record<string, string>;
  scan_with_ai: boolean;
}
export interface Repo {
  id: number;
  path: string;
  is_git: boolean;
  remote: string;
  /** Not on the disk now. */
  missing: boolean;
  badge: { state: BadgeState; version: string | null; score: number | null };
  open: [number, number, number, number];
  scanned_at: string | null;
}
/** What the user can add from a folder. */
export interface Candidate {
  path: string;
  is_git: boolean;
  listed: boolean;
  scanned: boolean;
}
export interface Finding {
  id: number;
  rule: string;
  step: Step;
  severity: Severity;
  cwe: string;
  title: string;
  evidence: string;
  in_tree: boolean;
  count: number;
  locations: { file: string; line: number; commit: string }[];
  status: Status;
  reason: string;
  is_new: boolean;
  just_fixed: boolean;
}
export interface Scan {
  version: string | null;
  score: number | null;
  errors: string[];
  head: string;
  finished_at: string;
}
export interface AiNote {
  finding_id: number | null;
  provider: string;
  model: string;
  created_at: string;
  verdict: string;
  title: string;
  reason: string;
  fix: string;
}
export interface Detail {
  repo: Repo;
  scans: Scan[];
  findings: Finding[];
  ai_notes: AiNote[];
}
export interface Progress {
  repo_id: number;
  status: "queued" | "scanning" | "done" | "incomplete" | "cancelled" | "error";
  step: Step | null;
  pct: number;
}
/** One repository in the AI queue. The queue lives in App.tsx: the scan engine knows nothing about it. */
export interface AiJob {
  repo_id: number;
  status: "queued" | "running" | "done" | "skipped" | "failed" | "cancelled";
  error?: string;
  sent?: number;
  total?: number;
}
export interface Tool {
  name: string;
  version: string | null;
}

/** One agent on the AI Agents page. Mirrors src-tauri/src/ai.rs. */
export interface Agent {
  id: "claude" | "antigravity";
  name: string;
  state: "ready" | "missing" | "signed-out";
  version: string;
  models: [string, string][];
}

export const api = {
  overview: () => invoke<{ settings: Settings; repos: Repo[]; running: boolean }>("overview"),
  tools: () => invoke<Tool[]>("tools"),
  saveSettings: (settings: Settings) => invoke<void>("save_settings", { settings }),
  find: (folder: string) => invoke<Candidate[]>("find_repos", { folder }),
  add: (paths: string[]) => invoke<number[]>("add_repos", { paths }),
  setListed: (ids: number[], listed: boolean) => invoke<void>("set_listed", { ids, listed }),
  check: () => invoke<number[]>("check"),
  scan: (ids: number[]) => invoke<void>("scan", { ids }),
  stop: () => invoke<void>("stop"),
  detail: (id: number) => invoke<Detail>("detail", { id }),
  setStatus: (ids: number[], status: Status, reason = "") => invoke<void>("set_status", { ids, status, reason }),
  // AI deep scan: optional extension
  aiAgents: () => invoke<Agent[]>("ai_agents"),
  aiScan: (id: number) => invoke<{ sent: number; total: number }>("ai_scan", { id }),
  aiStop: () => invoke<void>("ai_stop"),
  dataFolder: () => invoke<string>("data_folder"),
  openDataFolder: () => invoke<void>("open_data_folder"),
  openLink: (url: string) => invoke<void>("open_link", { url }),
  openInEditor: (id: number) => invoke<void>("open_in_editor", { id }),
};

export const agentName = { claude: "Claude", antigravity: "Antigravity" } as const;

/** The chosen agent, if the user has agreed to send text to it. */
export const connected = (s: Settings) => (s.agent && (s.agent === "claude" ? s.ai_consent : s.agy_consent) ? agentName[s.agent] : null);

/** `github.com/owner/name` -> `owner` */
export const ownerOf = (r: Repo) => r.remote.split("/")[1] ?? "";
export const nameOf = (r: { path: string }) => r.path.split(/[\\/]/).pop() || r.path;
export const folderOf = (r: { path: string }) => r.path.slice(0, -nameOf(r).length - 1);
