import type { Severity, Step } from "./api";

export interface Standard {
  code: string;
  name: string;
  url: string;
}

const cwe = (id: number, name: string): Standard => ({ code: `CWE-${id}`, name, url: `https://cwe.mitre.org/data/definitions/${id}.html` });
const owasp = (id: string, name: string): Standard => ({
  code: `OWASP Top 10:2025 ${id}`, name, url: `https://top10.owasp.org/2025/${id}_2025-${name.replace(/ /g, "_")}/`,
});
const docker = (rule: string, name: string): Standard => ({
  code: `OWASP Docker Cheat Sheet, rule ${rule}`, name, url: "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html",
});
const cis = (id: string, name: string): Standard => ({ code: `CIS Docker Benchmark ${id}`, name, url: "https://www.cisecurity.org/benchmark/docker" });
const github: Standard = { code: "GitHub", name: "Secure use reference", url: "https://docs.github.com/en/actions/reference/security/secure-use" };

const access = owasp("A01", "Broken Access Control");
const settings = owasp("A02", "Security Misconfiguration");
const supply = owasp("A03", "Software Supply Chain Failures");
const injection = owasp("A05", "Injection");
const login = owasp("A07", "Authentication Failures");
const integrity = owasp("A08", "Software or Data Integrity Failures");
const hardCoded = [cwe(798, "Use of Hard-coded Credentials"), login];
const exposed = [cwe(538, "Insertion of Sensitive Information into Externally-Accessible File or Directory"), access];
const system = [cwe(497, "Exposure of Sensitive System Information to an Unauthorized Control Sphere"), access];
const privileges = cwe(250, "Execution with Unnecessary Privileges");
const xss = [cwe(79, "Improper Neutralization of Input During Web Page Generation"), injection];
const command = cwe(78, "Improper Neutralization of Special Elements used in an OS Command");

/** The levels a rule can have, worst first, and the official rules it stands on. No official rule: a recommendation of Warden. */
export interface RuleInfo {
  step: Step;
  levels: Severity[];
  standards: Standard[];
}
const rule = (step: Step, levels: string, standards: Standard[] = []): RuleInfo => ({ step, levels: levels.split(" ") as Severity[], standards });

export const rules = {
  secret: rule("secrets", "critical high medium", hardCoded),
  "warden-connection-string": rule("secrets", "high", hardCoded),
  "warden-url-credentials": rule("secrets", "medium", hardCoded),
  "config-password": rule("secrets", "high medium", [cwe(260, "Password in Configuration File"), settings]),
  "internal-keyword": rule("internal", "medium", exposed),
  "internal-private-ip": rule("internal", "low", exposed),
  "internal-domain": rule("internal", "low", exposed),
  "internal-home-path": rule("internal", "low", exposed),
  "internal-email": rule("internal", "low", exposed),
  "absolute-path": rule("internal", "low", exposed),
  "sensitive-file-tracked": rule("gitignore", "high medium low", exposed),
  "sensitive-file-present": rule("gitignore", "high medium low", exposed),
  "sensitive-file-in-history": rule("gitignore", "medium low", exposed),
  "tracked-but-ignored": rule("gitignore", "low", exposed),
  "gitignore-missing": rule("gitignore", "low", exposed),
  "important-file-ignored": rule("gitignore", "low"),
  "docker-secret-env": rule("config", "high", [...hardCoded, cis("4.10", "Ensure secrets are not stored in Dockerfiles")]),
  "compose-docker-socket": rule("config", "high", [privileges, docker("1", "Do not expose the Docker daemon socket")]),
  "compose-privileged": rule("config", "high", [privileges, docker("3", "Limit capabilities")]),
  "workflow-injection": rule("config", "high", [command, injection, github]),
  "workflow-pr-target": rule("config", "high", [github]),
  "workflow-permissions": rule("config", "medium", [github]),
  "compose-open-port": rule("config", "medium", [docker("5a", "Be careful when mapping container ports to the host")]),
  "remote-script": rule("config", "medium", [cwe(494, "Download of Code Without Integrity Check"), integrity]),
  "docker-root": rule("config", "low", [privileges, cis("4.1", "Ensure that a user for the container has been created")]),
  "dockerignore-missing": rule("config", "low", exposed),
  "dockerignore-incomplete": rule("config", "low", exposed),
  "image-unpinned": rule("config", "low", [docker("9", "Integrate container scanning tools into your CI/CD pipeline")]),
  "action-unpinned": rule("config", "low", [cwe(829, "Inclusion of Functionality from Untrusted Control Sphere"), integrity, github]),
  "workflow-permissions-missing": rule("config", "low", [github]),
  "vulnerable-dependency": rule("deps", "critical high medium low", [cwe(1395, "Dependency on Vulnerable Third-Party Component"), supply]),
  "dependencies-not-checked": rule("deps", "medium"),
  "lockfile-missing": rule("deps", "low"),
  "command-injection": rule("code", "high", [command, injection]),
  xss: rule("code", "high", xss),
  "tls-check-off": rule("code", "high", [cwe(295, "Improper Certificate Validation"), login]),
  "cors-open": rule("code", "high", [cwe(942, "Permissive Cross-domain Security Policy with Untrusted Domains"), settings]),
  "unsafe-deserialization": rule("code", "high", [cwe(502, "Deserialization of Untrusted Data"), integrity]),
  "sql-injection": rule("code", "medium", [cwe(89, "Improper Neutralization of Special Elements used in an SQL Command"), injection]),
  "unsafe-html": rule("code", "medium", xss),
  "debug-on": rule("code", "medium", [cwe(489, "Active Debug Code"), settings]),
  "code-not-checked": rule("code", "low"),
  "private-store-sent": rule("local", "critical", system),
  "local-data-sent": rule("local", "high", system),
  "runs-by-itself": rule("local", "high"),
  "hidden-code": rule("local", "high"),
  "local-data-maybe-sent": rule("local", "medium", system),
  "local-path-in-response": rule("local", "medium", system),
  "decoded-code": rule("local", "medium"),
  "reads-local-data": rule("local", "low"),
} satisfies Record<string, RuleInfo>;

export type RuleId = keyof typeof rules;

/** Rules of gitleaks have their own names; all of them find secrets. */
export const ruleId = (name: string): RuleId => (Object.hasOwn(rules, name) ? (name as RuleId) : "secret");
