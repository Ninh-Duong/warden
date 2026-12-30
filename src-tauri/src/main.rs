#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ai;

use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State};
use warden_core::proc::{Job, command};
use warden_core::scan::{Candidate, Engine, tool_version};
use warden_core::store::{Detail, Repo, Settings};

type App<'a> = State<'a, Arc<Engine>>;
type Res<T> = Result<T, String>;

fn db<T, E>(r: Result<T, E>) -> Res<T> {
    r.map_err(|_| "database".into())
}

#[derive(Serialize)]
struct Tool {
    name: &'static str,
    version: Option<String>,
}

#[derive(Serialize)]
struct Overview {
    settings: Settings,
    repos: Vec<Repo>,
    running: bool,
}

#[tauri::command(async)]
fn overview(app: App) -> Res<Overview> {
    let store = app.store();
    Ok(Overview { settings: db(store.settings())?, repos: db(store.repos())?, running: app.is_running() })
}

#[tauri::command(async)]
fn tools() -> Vec<Tool> {
    let cancel = AtomicBool::new(false);
    let job = Job { cancel: &cancel, timeout: Duration::from_secs(15), tick: &|| {} };
    ["git", "gitleaks", "osv-scanner", "opengrep"].map(|name| Tool { name, version: tool_version(name, &job).ok() }).into()
}

#[tauri::command(async)]
fn save_settings(app: App, settings: Settings) -> Res<()> {
    db(app.store().save_settings(&settings))
}

#[tauri::command(async)]
fn find_repos(app: App, folder: PathBuf) -> Res<Vec<Candidate>> {
    app.find(&folder)
}

#[tauri::command(async)]
fn add_repos(app: App, paths: Vec<String>) -> Res<Vec<i64>> {
    app.add(&paths)
}

#[tauri::command(async)]
fn set_listed(app: App, ids: Vec<i64>, listed: bool) -> Res<()> {
    db(app.store().set_listed(&ids, listed))
}

/// Returns the repositories that changed since their last scan.
#[tauri::command(async)]
fn check(app: App) -> Res<Vec<i64>> {
    app.check()
}

/// Returns at once; `progress` events follow, then `scan-finished`.
#[tauri::command]
fn scan(app: App, handle: AppHandle, ids: Vec<i64>) -> Res<()> {
    if app.is_running() {
        return Err("busy".into());
    }
    let engine = app.inner().clone();
    std::thread::spawn(move || {
        let error = engine
            .scan(&ids, &|p| {
                let _ = handle.emit("progress", p);
            })
            .err();
        let _ = handle.emit("scan-finished", error);
    });
    Ok(())
}

#[tauri::command]
fn stop(app: App) {
    app.stop();
}

#[tauri::command(async)]
fn detail(app: App, id: i64) -> Res<Detail> {
    db(app.store().detail(id))
}

#[tauri::command(async)]
fn set_status(app: App, ids: Vec<i64>, status: String, reason: String) -> Res<()> {
    app.store().set_status(&ids, &status, &reason)
}

#[tauri::command(async)]
fn open_in_editor(app: App, id: i64) -> Res<()> {
    let path = db(app.store().detail(id))?.repo.path.replace('\\', "/");
    let url: String = path
        .bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"/:-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect();
    command("explorer.exe").arg(format!("vscode://file/{url}")).spawn().map(drop).map_err(|_| "editor".into())
}

// AI deep scan: optional, and nothing above depends on it.
#[tauri::command(async)]
fn ai_agents() -> Vec<ai::Info> {
    ai::agents()
}

#[tauri::command(async)]
fn ai_scan(app: App, id: i64) -> Res<ai::Sent> {
    ai::deep_scan(&app, id)
}

#[tauri::command]
fn ai_stop() {
    ai::stop();
}

#[tauri::command]
fn data_folder(app: App) -> String {
    app.data().to_string_lossy().into()
}

#[tauri::command(async)]
fn open_data_folder(app: App) -> Res<()> {
    command("explorer.exe").arg(app.data()).spawn().map(drop).map_err(|_| "data-folder".into())
}

/// Opens a page of the official rules in the browser. Nothing else can be opened.
#[tauri::command(async)]
fn open_link(url: String) -> Res<()> {
    const SITES: [&str; 6] = [
        "https://cwe.mitre.org/", "https://top10.owasp.org/", "https://cheatsheetseries.owasp.org/", "https://docs.github.com/", "https://www.cisecurity.org/",
        "https://www.first.org/",
    ];
    if !SITES.iter().any(|s| url.starts_with(s)) || url.contains(['"', ' ']) {
        return Err("link".into());
    }
    command("explorer.exe").arg(url).spawn().map(drop).map_err(|_| "link".into())
}

/// `data` in Warden's own repository, found from where the program is. No path is built into the app.
fn repo_data(exe: &Path) -> Option<PathBuf> {
    exe.ancestors().find(|d| d.join("src-tauri/tauri.conf.json").is_file()).map(|d| d.join("data"))
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            // WARDEN_DATA keeps test runs away from the real database.
            let data = match std::env::var_os("WARDEN_DATA") {
                Some(dir) => dir.into(),
                None => {
                    let old = app.path().data_dir()?.join("warden");
                    match std::env::current_exe().ok().as_deref().and_then(repo_data) {
                        Some(new) => {
                            warden_core::store::move_in(&old, &new)?;
                            new
                        }
                        None => old,
                    }
                }
            };
            app.manage(Arc::new(Engine::open(&data)?));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            overview, tools, save_settings, find_repos, add_repos, set_listed, check, scan, stop, detail, set_status, open_in_editor, ai_agents, ai_scan, ai_stop,
            data_folder, open_data_folder, open_link
        ])
        .build(tauri::generate_context!())
        .expect("error while starting Warden")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                // Take the running scanners down with the app.
                let engine = app.state::<Arc<Engine>>();
                engine.stop();
                ai::stop();
                let start = Instant::now();
                while engine.is_running() && start.elapsed() < Duration::from_secs(3) {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_is_in_the_repository_of_the_program() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        assert_eq!(repo_data(&root.join("target/release/warden.exe")), Some(root.join("data")));
        assert_eq!(repo_data(&std::env::temp_dir().join("warden.exe")), None);
    }
}
