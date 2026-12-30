import { createContext, useContext } from "react";
import type { Finding } from "./api";
import { en, type Messages } from "./locales/en";
import { vi } from "./locales/vi";
import { ruleId } from "./standards";

// To add a language: write locales/<code>.ts with the type `Messages`, then add it here.
export const languages: Record<string, Messages> = { en, vi };

export const messages = (language: string): Messages => languages[language] ?? en;

export const Language = createContext<Messages>(en);
export const useText = () => useContext(Language);

/** Fills `{name}` placeholders. */
export const fill = (text: string, values: Record<string, string | number>) =>
  text.replace(/\{(\w+)\}/g, (all, key: string) => String(values[key] ?? all));

/** Title and advice for a rule. Rules from gitleaks keep the tool's own English title. */
export function ruleText(m: Messages, f: Pick<Finding, "rule" | "title">) {
  const id = ruleId(f.rule);
  if (id !== "secret") return m.rule[id];
  return { ...m.rule.secret, title: f.title.split(", ")[0].replace(/\.$/, "") || m.rule.secret.title };
}

/** `secrets=missing:gitleaks` -> text */
export function errorText(m: Messages, error: string) {
  const [step, code = ""] = error.split("=");
  const [kind, arg = ""] = code.split(":");
  const name = (m.step as Record<string, string>)[step] ?? step;
  const why =
    kind === "missing" ? fill(m.error.missing, { tool: arg })
    : kind === "timeout" ? m.error.timeout
    : kind === "exit" ? fill(m.error.exit, { code: arg })
    : fill(m.error.other, { code });
  return `${name}: ${why}`;
}
