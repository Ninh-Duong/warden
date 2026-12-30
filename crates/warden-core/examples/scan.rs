//! Scans real folders without the app: `cargo run --example scan -- <data folder> <root>`.
//! Prints counts and file names, never evidence.

use std::collections::BTreeMap;
use std::time::Instant;
use warden_core::scan::Engine;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let engine = Engine::open(args[1].as_ref()).unwrap();

    let start = Instant::now();
    let found: Vec<String> = engine.find(args[2].as_ref()).unwrap().into_iter().map(|c| c.path).collect();
    engine.add(&found).unwrap();
    let ids = engine.check().unwrap();
    println!("check: {:.1}s, {} to scan", start.elapsed().as_secs_f32(), ids.len());
    let start = Instant::now();
    engine.scan(&ids, &|_| {}).unwrap();
    println!("scan: {:.1}s", start.elapsed().as_secs_f32());

    let repos = engine.store().repos().unwrap();
    for r in &repos {
        let d = engine.store().detail(r.id).unwrap();
        let mut rules: BTreeMap<&str, u32> = BTreeMap::new();
        d.findings.iter().filter(|f| f.status == "open").for_each(|f| *rules.entry(&f.rule).or_default() += 1);
        let errors = d.scans.first().map(|s| s.errors.join(",")).unwrap_or_default();
        println!("{:<10} {:>3} {:?} {} {errors}\n      {rules:?} {:?}", r.badge.state, r.badge.score.unwrap_or(0), r.open, r.path, engine.store().step_ms(r.id).unwrap());
    }
}
