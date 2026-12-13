// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! cargo xtask prove and gate: run every check and prints PASS / FAIL / SKIPPED per step.
//!
//! Rules: a skipped step is never a pass. The overall verdict is PASS only when every step ran
//! and passed. If no step could run at all, it prints "nothing was proven" and fails.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Outcome {
    Pass,
    Fail,
    Skipped,
}

struct Step {
    name: &'static str,
    outcome: Outcome,
    detail: String,
    secs: f64,
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn cargo() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string())
}

fn has_subcommand(sub: &str) -> bool {
    Command::new(cargo())
        .args([sub, "--version"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn has_program(p: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {p} >/dev/null 2>&1")])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Run a command from the workspace root; output streams to the terminal.
fn run(name: &'static str, program: &str, args: &[&str], envs: &[(&str, String)]) -> Step {
    println!("\n==> {name}: {program} {}", args.join(" "));
    let start = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(workspace_root());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let (outcome, detail) = match cmd.status() {
        Ok(s) if s.success() => (Outcome::Pass, "exit 0".to_string()),
        Ok(s) => (
            Outcome::Fail,
            format!(
                "exit {}",
                s.code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".into())
            ),
        ),
        Err(e) => (Outcome::Fail, format!("could not start: {e}")),
    };
    Step {
        name,
        outcome,
        detail,
        secs: start.elapsed().as_secs_f64(),
    }
}

fn skipped(name: &'static str, why: &str) -> Step {
    println!("\n==> {name}: SKIPPED ({why})");
    Step {
        name,
        outcome: Outcome::Skipped,
        detail: why.to_string(),
        secs: 0.0,
    }
}

fn target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root().join("target"))
}

fn prove(quick: bool) -> ExitCode {
    let c = cargo();
    let mut steps = Vec::new();
    steps.push(run("fmt", &c, &["fmt", "--all", "--", "--check"], &[]));
    steps.push(secret_key_fence());
    steps.push(guardian_shard_fence());
    steps.push(run(
        "clippy",
        &c,
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
        &[],
    ));
    steps.push(run(
        "build",
        &c,
        &["build", "--workspace", "--release", "--locked"],
        &[],
    ));
    steps.push(run("test", &c, &["test", "--workspace", "--locked"], &[]));
    steps.push(if has_subcommand("deny") {
        run(
            "deny (dependency policy)",
            &c,
            &["deny", "--locked", "check"],
            &[],
        )
    } else {
        skipped("deny (dependency policy)", "cargo-deny not installed")
    });
    steps.push(if has_subcommand("audit") {
        run(
            "audit (vulnerabilities)",
            &c,
            &["audit", "--deny", "warnings"],
            &[],
        )
    } else {
        skipped("audit (vulnerabilities)", "cargo-audit not installed")
    });
    let bin = target_dir().join("release").join("methalox");
    let tools_ok = ["bash", "curl", "jq", "ss", "python3"]
        .iter()
        .all(|p| has_program(p));
    steps.push(if quick {
        skipped("multinode simulation", "--quick given")
    } else if !bin.exists() {
        skipped(
            "multinode simulation",
            "release binary missing (build failed?)",
        )
    } else if !tools_ok {
        skipped("multinode simulation", "needs bash, curl, jq, ss, python3")
    } else {
        run(
            "multinode simulation",
            "bash",
            &["scripts/multinode_test.sh"],
            &[("METHALOX_BIN", bin.display().to_string())],
        )
    });
    let fuzz_dir = workspace_root().join("fuzz");
    steps.push(if !fuzz_dir.join("Cargo.toml").exists() {
        skipped("fuzz (decoders)", "no fuzz/ crate yet")
    } else if !has_subcommand("fuzz") {
        skipped("fuzz (decoders)", "cargo-fuzz not installed")
    } else {
        run("fuzz (decoders)", "bash", &["scripts/fuzz_all.sh"], &[])
    });

    println!("\n================ prove summary ================");
    for s in &steps {
        let label = match s.outcome {
            Outcome::Pass => "PASS",
            Outcome::Fail => "FAIL",
            Outcome::Skipped => "SKIPPED (not a pass)",
        };
        println!("{label:<22} {:<28} {:>7.1}s  {}", s.name, s.secs, s.detail);
    }
    let ran = steps
        .iter()
        .filter(|s| s.outcome != Outcome::Skipped)
        .count();
    let failed = steps.iter().filter(|s| s.outcome == Outcome::Fail).count();
    let skipped_n = steps.len() - ran;
    if ran == 0 {
        println!("RESULT: FAIL — nothing was proven (no step could run)");
        return ExitCode::FAILURE;
    }
    if failed == 0 && skipped_n == 0 {
        println!("RESULT: PASS — all {} steps ran and passed", steps.len());
        ExitCode::SUCCESS
    } else {
        println!("RESULT: FAIL — {failed} failed, {skipped_n} skipped (skipped steps never count as passes)");
        ExitCode::FAILURE
    }
}

/// Patterns that mean raw secret key material is handled. Only methalox-crypto may contain them.
const SECRET_PATTERNS: &[&str] = &[
    "mldsa44::SecretKey",
    "secp256k1::SecretKey",
    "SecretKey::from_bytes",
    "SecretKey::from_slice",
    "detached_sign(",
    "mldsa44::keypair(",
    "generate_keypair(",
    "DecapsulationKey",
    "sign_ecdsa(",
    // ML-KEM recipient secrets and what is derived from them (best-effort name checks: the node
    // must hold only an opaque MlKemSecret and never a shared secret or derived payload key).
    "decapsulate(",
    "secret_key_bytes",
    "shared_secret",
    "METHALOX_MLKEM768_",
];

/// Production source of a file: drops every item gated by a column-0 #[cfg(test)] (an inline
/// module up to its closing column-0 brace, or a single-line item), and reports file modules
/// declared that way so they are skipped too.
fn production_lines(text: &str) -> (Vec<(usize, String)>, Vec<String>) {
    let lines: Vec<&str> = text.lines().collect();
    let mut keep = Vec::new();
    let mut test_files = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim_end() == "#[cfg(test)]" && i + 1 < lines.len() {
            let next = lines[i + 1].trim_end();
            if let Some(rest) = next.strip_prefix("mod ") {
                if let Some(name) = rest.strip_suffix(';') {
                    test_files.push(name.trim().to_string());
                    i += 2;
                    continue;
                }
                if next.ends_with('{') {
                    i += 2;
                    while i < lines.len() && lines[i].trim_end() != "}" {
                        i += 1;
                    }
                    i += 1;
                    continue;
                }
            }
            i += 2;
            continue;
        }
        keep.push((i + 1, lines[i].to_string()));
        i += 1;
    }
    (keep, test_files)
}

/// Secret-key fence: no raw secret key type, loader or signing primitive outside
/// methalox-crypto (test code excluded). Pure Rust, no external tools.
fn secret_key_fence() -> Step {
    println!(
        "
==> secret-key fence: production code outside crates/methalox-crypto"
    );
    let start = Instant::now();
    let root = workspace_root();
    let mut hits = Vec::new();
    let mut scanned = 0usize;
    let mut stack = vec![root.join("crates"), root.join("xtask")];
    let mut files = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                if p.ends_with("methalox-crypto") || p.ends_with("tests") || p.ends_with("target") {
                    continue;
                }
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                files.push(p);
            }
        }
    }
    files.sort();
    let mut skip: Vec<PathBuf> = Vec::new();
    let mut parsed = Vec::new();
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap_or_default();
        let (lines, test_mods) = production_lines(&text);
        let dir = f.parent().unwrap_or(&root).to_path_buf();
        for m in test_mods {
            skip.push(dir.join(format!("{m}.rs")));
            skip.push(dir.join(&m).join("mod.rs"));
        }
        parsed.push((f.clone(), lines));
    }
    for (f, lines) in parsed {
        if skip.contains(&f) || f.ends_with("xtask/src/main.rs") {
            continue;
        }
        scanned += 1;
        for (n, l) in lines {
            let code = l.split("//").next().unwrap_or("");
            for p in SECRET_PATTERNS {
                if code.contains(p) {
                    let rel = f.strip_prefix(&root).unwrap_or(&f).display().to_string();
                    hits.push(format!("{rel}:{n}: {p}"));
                }
            }
        }
    }
    let secs = start.elapsed().as_secs_f64();
    for h in &hits {
        println!("  {h}");
    }
    if scanned == 0 {
        return Step {
            name: "secret-key fence",
            outcome: Outcome::Fail,
            detail: "no files scanned".into(),
            secs,
        };
    }
    Step {
        name: "secret-key fence",
        outcome: if hits.is_empty() {
            Outcome::Pass
        } else {
            Outcome::Fail
        },
        detail: format!("{scanned} files scanned, {} violations", hits.len()),
        secs,
    }
}

/// Guardian shard fence: no workspace crate whose name contains "guardian" may reach, through
/// any chain of workspace dependencies (normal, dev or build), methalox-spiritgraph or a
/// methalox-crypto dependency that enables the "scroll" feature. The Guardian never gets
/// shard access (spec O7, O8). Reads each crate's Cargo.toml; pure Rust.
fn guardian_violations(manifests: &[(String, String)]) -> (usize, Vec<String>) {
    use std::collections::{BTreeMap, BTreeSet};
    let mut graph: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
    for (name, toml) in manifests {
        let mut edges = Vec::new();
        let mut in_deps = false;
        for line in toml.lines() {
            let l = line.trim();
            if l.starts_with('[') {
                in_deps = l.contains("dependencies");
                continue;
            }
            if in_deps && l.starts_with("methalox-") {
                let dep = l.split([' ', '=']).next().unwrap_or("").to_string();
                edges.push((dep, l.contains("\"scroll\"")));
            }
        }
        graph.insert(name.clone(), edges);
    }
    let guardians: Vec<&String> = graph.keys().filter(|n| n.contains("guardian")).collect();
    let mut bad = Vec::new();
    for g in &guardians {
        let mut seen = BTreeSet::new();
        let mut stack = vec![((*g).clone(), vec![(*g).clone()])];
        while let Some((n, path)) = stack.pop() {
            if !seen.insert(n.clone()) {
                continue;
            }
            for (d, scroll) in graph.get(&n).cloned().unwrap_or_default() {
                let mut p = path.clone();
                p.push(d.clone());
                if d == "methalox-spiritgraph" || (d == "methalox-crypto" && scroll) {
                    bad.push(format!("{g} reaches shard code: {}", p.join(" -> ")));
                }
                stack.push((d, p));
            }
        }
    }
    (guardians.len(), bad)
}

fn guardian_shard_fence() -> Step {
    println!("\n==> guardian shard fence: no guardian crate may reach scroll shards");
    let start = Instant::now();
    let root = workspace_root();
    let mut manifests = Vec::new();
    for base in [root.join("crates"), root.clone()] {
        let Ok(rd) = std::fs::read_dir(&base) else {
            continue;
        };
        for e in rd.flatten() {
            let m = e.path().join("Cargo.toml");
            if let Ok(t) = std::fs::read_to_string(&m) {
                if let Some(name) = t.lines().find_map(|l| {
                    l.trim()
                        .strip_prefix("name = \"")
                        .and_then(|r| r.strip_suffix('"'))
                }) {
                    manifests.push((name.to_string(), t));
                }
            }
        }
    }
    let (guardians, bad) = guardian_violations(&manifests);
    for b in &bad {
        println!("  {b}");
    }
    Step {
        name: "guardian shard fence",
        outcome: if manifests.is_empty() {
            Outcome::Fail
        } else if bad.is_empty() {
            Outcome::Pass
        } else {
            Outcome::Fail
        },
        detail: format!(
            "{} crates, {guardians} guardian crates, {} violations",
            manifests.len(),
            bad.len()
        ),
        secs: start.elapsed().as_secs_f64(),
    }
}

/// Named tests of each phase gate, from docs/PHASED_PLAN.md. Only Phase 0 is registered: the later
/// phases name tests that are not written yet, and their lists mix test names with descriptions.
/// `ledger_props` is a test module, so it matches every test inside it.
const PHASE_GATES: &[(&str, &[&str])] = &[(
    "0",
    &[
        "deterministic_vectors_match_v13_5_1",
        "replay_recorded_multinode_chain_from_block_0",
        "replay_rejects_a_tampered_recorded_chain",
        "rustcrypto_verifies_every_signature_on_the_recorded_chain",
        "builtin_founder_key_has_the_owners_v13_address",
        "rejects_cross_chain_replay",
        "ledger_props",
    ],
)];

/// Test paths from `cargo test --workspace --locked -- --list [--ignored]`.
fn list_tests(ignored_only: bool) -> Result<Vec<String>, String> {
    let mut args = vec!["test", "--workspace", "--locked", "--", "--list"];
    if ignored_only {
        args.push("--ignored");
    }
    let out = Command::new(cargo())
        .args(&args)
        .current_dir(workspace_root())
        .output()
        .map_err(|e| format!("could not start cargo test --list: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo test --list failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.strip_suffix(": test"))
        .map(|l| l.trim().to_string())
        .collect())
}

/// A listed name matches a test path when it is the whole path, its last segment, or a module
/// segment inside it.
fn name_matches(path: &str, name: &str) -> bool {
    path == name
        || path.ends_with(&format!("::{name}"))
        || path.starts_with(&format!("{name}::"))
        || path.contains(&format!("::{name}::"))
}

#[derive(Debug, PartialEq, Eq)]
enum NamedTestState {
    Present(usize),
    Missing,
    Ignored(Vec<String>),
}

fn named_test_state(name: &str, all: &[String], ignored: &[String]) -> NamedTestState {
    let matching: Vec<&String> = all.iter().filter(|p| name_matches(p, name)).collect();
    if matching.is_empty() {
        return NamedTestState::Missing;
    }
    let ign: Vec<String> = matching
        .iter()
        .filter(|p| ignored.contains(p))
        .map(|p| (*p).clone())
        .collect();
    if !ign.is_empty() {
        return NamedTestState::Ignored(ign);
    }
    NamedTestState::Present(matching.len())
}

/// cargo xtask gate <phase> [--quick]: prove, then the phase's named tests. Fails if prove fails,
/// or if a named test is missing or ignored. A skipped prove step is never a pass.
fn gate(phase: &str, quick: bool) -> ExitCode {
    let Some((_, names)) = PHASE_GATES.iter().find(|(p, _)| *p == phase) else {
        eprintln!(
            "gate: phase {phase:?} has no registered named-test list (registered: {})",
            PHASE_GATES
                .iter()
                .map(|(p, _)| *p)
                .collect::<Vec<_>>()
                .join(", ")
        );
        return ExitCode::from(2);
    };
    println!(
        "== gate phase {phase}: cargo xtask prove, then {} named tests",
        names.len()
    );
    let prove_ok = prove(quick) == ExitCode::SUCCESS;

    println!("\n== gate phase {phase}: named tests");
    let mut named_ok = true;
    match (list_tests(false), list_tests(true)) {
        (Ok(all), Ok(ignored)) => {
            for name in *names {
                match named_test_state(name, &all, &ignored) {
                    NamedTestState::Present(n) => println!("PASS    {name} ({n} test(s))"),
                    NamedTestState::Missing => {
                        println!("FAIL    {name} (missing)");
                        named_ok = false;
                    }
                    NamedTestState::Ignored(which) => {
                        println!("FAIL    {name} (ignored: {})", which.join(", "));
                        named_ok = false;
                    }
                }
            }
        }
        (a, b) => {
            for e in [a.err(), b.err()].into_iter().flatten() {
                println!("FAIL    could not list tests: {e}");
            }
            named_ok = false;
        }
    }
    if prove_ok && named_ok {
        println!("GATE {phase}: PASS");
        ExitCode::SUCCESS
    } else {
        println!(
            "GATE {phase}: FAIL (prove {}, named tests {})",
            if prove_ok { "passed" } else { "failed" },
            if named_ok { "passed" } else { "failed" }
        );
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("prove") => prove(args.iter().any(|a| a == "--quick")),
        Some("gate") if args.len() >= 2 => gate(&args[1], args.iter().any(|a| a == "--quick")),
        _ => {
            eprintln!("usage: cargo xtask prove [--quick] | cargo xtask gate <phase> [--quick]");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod fence_tests {
    use super::*;

    #[test]
    fn test_items_are_excluded_and_production_kept() {
        let src = "fn a() {}
#[cfg(test)]
mod t {
    fn x() { mldsa44::keypair(); }
}
#[cfg(test)]
mod golden;
fn b(sk: &mldsa44::SecretKey) {}
";
        let (lines, files) = production_lines(src);
        assert_eq!(files, vec!["golden".to_string()]);
        assert!(lines.iter().all(|(_, l)| !l.contains("keypair")));
        assert!(lines
            .iter()
            .any(|(n, l)| *n == 8 && l.contains("mldsa44::SecretKey")));
    }

    #[test]
    fn guardian_fence_catches_direct_and_transitive_paths() {
        let m = |n: &str, t: &str| (n.to_string(), t.to_string());
        let ok = [
            m("methalox-guardian", "[dependencies]\nmethalox-types = { path = \"x\" }\nmethalox-crypto = { path = \"y\" }\n"),
            m("methalox-crypto", "[dependencies]\n"),
        ];
        assert_eq!(guardian_violations(&ok), (1, vec![]));
        let direct = [m(
            "methalox-guardian",
            "[dependencies]\nmethalox-crypto = { path = \"y\", features = [\"scroll\"] }\n",
        )];
        assert_eq!(guardian_violations(&direct).1.len(), 1);
        let via = [
            m(
                "methalox-guardian",
                "[dev-dependencies]\nmethalox-logos = { path = \"l\" }\n",
            ),
            m(
                "methalox-logos",
                "[dependencies]\nmethalox-spiritgraph = { path = \"s\" }\n",
            ),
        ];
        assert_eq!(guardian_violations(&via).1.len(), 1);
    }

    #[test]
    fn guardian_fence_passes_on_this_workspace() {
        assert_eq!(guardian_shard_fence().outcome, Outcome::Pass);
    }

    #[test]
    fn fence_passes_on_this_workspace() {
        assert_eq!(secret_key_fence().outcome, Outcome::Pass);
    }

    #[test]
    fn gate_named_test_matching_rules() {
        let all: Vec<String> = [
            "golden_vectors::deterministic_vectors_match_v13_5_1",
            "ledger_props::supply_is_conserved_and_nonces_advance_by_one",
            "ledger_props::fee_is_ten_bps_rounded_down_and_never_exceeds_amount",
            "tests::mode_dual::rejects_cross_chain_replay",
            "golden_vectors::capture",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let ignored = vec!["golden_vectors::capture".to_string()];
        assert_eq!(
            named_test_state("deterministic_vectors_match_v13_5_1", &all, &ignored),
            NamedTestState::Present(1)
        );
        assert_eq!(
            named_test_state("ledger_props", &all, &ignored),
            NamedTestState::Present(2)
        );
        assert_eq!(
            named_test_state("rejects_cross_chain_replay", &all, &ignored),
            NamedTestState::Present(1)
        );
        assert_eq!(
            named_test_state("not_written_yet", &all, &ignored),
            NamedTestState::Missing
        );
        assert_eq!(
            named_test_state("capture", &all, &ignored),
            NamedTestState::Ignored(vec!["golden_vectors::capture".to_string()])
        );
        // a prefix of a name is not a match
        assert!(!name_matches("ledger_props_extra::x", "ledger_props"));
        assert!(!name_matches("a::ledger_props_extra", "ledger_props"));
    }

    #[test]
    fn gate_phase_zero_lists_the_plan_tests() {
        let (_, names) = PHASE_GATES.iter().find(|(p, _)| *p == "0").unwrap();
        assert_eq!(names.len(), 7);
        assert!(names.contains(&"ledger_props"));
    }
}

// יְהֹוָה יִרְאֶה
