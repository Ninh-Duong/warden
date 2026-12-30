# Warden

A Windows app that scans the repositories on your computer for security problems. It only reads your code and never changes it.

Each repository gets a state (`Safe` or `Needs attention`), a score from 0 to 100, and a report you can paste into an AI assistant to fix the findings.

## What it does

- **Secrets:** keys and passwords in the current files and in the whole Git history
- **Internal information:** private addresses, internal hosts, personal folders, emails, and your own keywords
- **`.gitignore`:** missing patterns, needed files ignored by mistake, sensitive files that were committed
- **Docker and pipelines:** Dockerfile, Compose, GitHub Actions, GitLab, Bitbucket, Azure
- **Dependencies:** known vulnerabilities and missing lockfiles
- **Code problems:** injection, XSS, disabled certificate checks and more, in C#, JavaScript, TypeScript and Python
- **Local data:** code that sends data of your computer away, and hidden or encoded scripts (decoded in memory, never run)

## Install

You need Windows 11. There is no ready-made download: you build the app once.

**1. Install the scanners** (PowerShell)

```powershell
winget install Git.Git
winget install Gitleaks.Gitleaks
winget install Google.OSVScanner
irm https://raw.githubusercontent.com/opengrep/opengrep/main/install.ps1 | iex
```

The last line is the [official Opengrep installer](https://github.com/opengrep/opengrep). If you download the zip instead, keep `opengrep.exe` and its DLLs in one folder on your PATH.

**2. Install the build tools:** [Node.js 24](https://nodejs.org) and [Rust](https://rustup.rs). Rust needs a linker: either the Visual Studio C++ tools, or MinGW:

```powershell
winget install BrechtSanders.WinLibs.POSIX.UCRT
rustup default stable-x86_64-pc-windows-gnu
```

**3. Build and start**

```powershell
git clone https://github.com/Ninh-Duong/warden.git
cd warden
npm install
npx tauri build --no-bundle
.\target\release\warden.exe
```

If you move `warden.exe` and there is a `WebView2Loader.dll` beside it, move both.

## How to use

### Add and scan repositories

1. Click **Add repositories** and choose a folder. Warden lists the repositories inside it.
2. Tick the ones you want, then click **Add and scan**.
3. Later, use **Scan all**, **Scan changed**, or tick some rows and click **Scan selected**.

Each time the app opens, it scans the repositories that changed since their last scan.

### Read the result

| State | Meaning |
|---|---|
| Safe | Every step finished, and nothing of Medium severity or above is open |
| Needs attention | At least one open finding of Medium or above |
| Incomplete | A step failed, for example because a scanner is missing |
| Not scanned | No scan yet |

The score starts at 100, and each open finding takes points away. One open Critical finding limits it to 49.

### Handle the findings

Click a repository to see its findings. Tick one or more, then:

- **Ignore:** a false alarm. You must give a reason.
- **Key rotated:** the leaked key was replaced.
- **Reopen:** undo either of these.

A finding becomes **Fixed** by itself when a later scan no longer sees it.

### Fix with an AI assistant

Click **Copy report** and paste it into the AI assistant that works in that repository. Fix, then click **Scan again**.

### AI Agents (optional)

Connect Claude Code or Antigravity on the **AI Agents** page and tick **Include AI Agent** when you scan. The agent gives a second opinion on masked text. It never changes a score or a state, and everything else works without it.

### Information and Settings

- **Information** explains every rule: what it looks for, why it matters and how to fix it.
- **Settings** has the language (English, Vietnamese), your internal keywords, the dependency check and the installed tools.

## Privacy

Your code stays on your computer, with two exceptions that you control:

- The dependency check sends package names and versions to OSV.dev. You can turn it off in Settings.
- An AI agent gets masked excerpts through your own account (Anthropic or Google), only after you agree. Claude Code adds your account email and the date by itself; Antigravity adds the date and time.

Results are saved with secrets masked, in `data\` inside this folder. Git ignores `data\`, but **`git clean -fdx` or deleting this folder deletes your results.** If `warden.exe` is outside this folder, it uses `%APPDATA%\warden`.

## Limits

- Files over 5 MB, and files ignored by Git, are not searched in the working tree.
- A `.gitleaksignore` file in a repository hides the secrets it lists. Check that file in code you did not write.
- Do not scan a folder whose `.git` came from someone else, such as in a zip file. Git can run commands set in `.git\config`. A normal `git clone` does not copy that file.
- No findings does not prove that there are no problems.

## Project structure

| Folder | What is in it |
|---|---|
| `crates/warden-core` | Scan engine (Rust) |
| `src-tauri` | Desktop app, and the AI agents in `ai.rs` |
| `src` | Interface (React), translations in `src/locales` |
| `rules` | Default rules. Edit your own copy in `data\rules\` |
| `specs` | Specification (Vietnamese) |

## Develop

```powershell
npx tauri dev
cargo test --workspace     # needs the scanners and a network connection
npm test                   # use PowerShell, it can fail in Git Bash
```

## License

[MIT](LICENSE)
