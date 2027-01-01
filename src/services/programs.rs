mod lookup;
mod output;

use serde::Serialize;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::models::ProxyMode;

pub use output::{Chunk, Sender};

const LIMIT: usize = 200;

#[derive(Clone, Default, Serialize)]
struct Program {
    name: String,
    path: String,
    running: bool,
    seen: bool,
    replaced: bool,
    #[serde(skip)]
    only_replaced: bool,
    last_at: u64,
    proxy: u64,
    direct: u64,
}

#[derive(Serialize)]
struct Diagnosis {
    name: String,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
}

#[derive(Serialize)]
pub struct Report {
    observing: bool,
    programs: Vec<Program>,
    names: Vec<Diagnosis>,
}

#[derive(Default)]
pub struct Programs {
    history: Arc<Mutex<History>>,
    sockets: Mutex<Option<(Instant, Vec<Program>)>>,
}

#[derive(Default)]
struct History {
    generation: u64,
    observing: bool,
    entries: VecDeque<Program>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn executable_name(path: &str) -> Option<&str> {
    let path = path.strip_suffix(" (deleted)").unwrap_or(path);
    let name = Path::new(path).file_name()?.to_str()?;
    (path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains('\0')
        && name.len() <= 255
        && name != "sing-box")
        .then_some(name)
}

impl History {
    fn restart(&mut self, mode: ProxyMode) {
        self.generation = self.generation.wrapping_add(1);
        self.observing = mode == ProxyMode::Process;
        for p in &mut self.entries {
            p.seen = false;
            p.proxy = 0;
            p.direct = 0;
        }
    }

    fn record(&mut self, path: &str, exit: Option<output::Exit>) {
        let Some(name) = executable_name(path) else {
            return;
        };
        let mut program = self
            .entries
            .iter()
            .position(|p| p.name == name)
            .and_then(|i| self.entries.remove(i))
            .unwrap_or_else(|| Program {
                name: name.into(),
                ..Default::default()
            });
        program.path.clear();
        program.path.push_str(path);
        program.seen = true;
        program.last_at = now();
        match exit {
            Some(output::Exit::Proxy) => program.proxy = program.proxy.saturating_add(1),
            Some(output::Exit::Direct) => program.direct = program.direct.saturating_add(1),
            None => {}
        }
        self.entries.push_front(program);
        self.entries.truncate(LIMIT);
    }

    fn merged(&self, running: Vec<Program>) -> Vec<Program> {
        let mut entries: Vec<_> = self.entries.iter().cloned().collect();
        for current in running {
            if let Some(p) = entries.iter_mut().find(|p| p.name == current.name) {
                p.running = true;
                p.replaced = current.replaced;
                p.only_replaced = current.only_replaced;
                if current.last_at > p.last_at {
                    p.path = current.path;
                    p.last_at = current.last_at;
                }
            } else {
                entries.push(current);
            }
        }
        entries.sort_by_key(|p| std::cmp::Reverse(p.last_at));
        entries.truncate(LIMIT);
        entries
    }
}

impl Programs {
    pub fn start(&self, mode: ProxyMode) -> Option<Sender> {
        let generation = {
            let mut history = self.history.lock().unwrap_or_else(|e| e.into_inner());
            history.restart(mode);
            history.generation
        };
        if mode != ProxyMode::Process {
            return None;
        }
        let history = self.history.clone();
        let (tx, mut rx) = tokio::sync::mpsc::channel(128);
        tokio::spawn(async move {
            let mut parser = output::Parser::default();
            while let Some(chunk) = rx.recv().await {
                parser.feed(chunk, |path, exit| {
                    let mut history = history.lock().unwrap_or_else(|e| e.into_inner());
                    // A previous child's pipes may still be draining after a restart.
                    if history.generation == generation {
                        history.record(path, exit);
                    }
                });
            }
        });
        Some(tx)
    }

    fn running(&self, proc: &Path) -> Vec<Program> {
        let mut cache = self.sockets.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, programs)) = cache.as_ref() {
            if at.elapsed() < Duration::from_secs(5) {
                return programs.clone();
            }
        }
        let programs = lookup::scan(proc);
        *cache = Some((Instant::now(), programs.clone()));
        programs
    }

    pub fn report(&self, names: Vec<String>) -> Report {
        let running = self.running(Path::new("/proc"));
        let (observing, programs) = {
            let history = self.history.lock().unwrap_or_else(|e| e.into_inner());
            (history.observing, history.merged(running))
        };
        let names = lookup::diagnose(names, &programs, &lookup::search_dirs());
        Report {
            observing,
            programs,
            names,
        }
    }
}

impl Report {
    pub fn set_running(&mut self, running: bool) {
        self.observing &= running;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    struct Root(PathBuf);

    impl Root {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "miao-programs-{}-{}",
                std::process::id(),
                std::thread::current().name().unwrap_or("test")
            ));
            fs::create_dir(&root).unwrap();
            fs::create_dir_all(root.join("self/ns")).unwrap();
            fs::create_dir(root.join("net")).unwrap();
            symlink("net:[10]", root.join("self/ns/net")).unwrap();
            symlink("/opt/miao", root.join("self/exe")).unwrap();
            Self(root)
        }

        fn process(&self, pid: u32, path: &str, ns: u32, inode: u32) {
            let dir = self.0.join(pid.to_string());
            fs::create_dir_all(dir.join("ns")).unwrap();
            fs::create_dir(dir.join("fd")).unwrap();
            symlink(path, dir.join("exe")).unwrap();
            symlink(format!("net:[{ns}]"), dir.join("ns/net")).unwrap();
            symlink(format!("socket:[{inode}]"), dir.join("fd/4")).unwrap();
        }

        fn table(&self, name: &str, rows: &[(&str, &str, u32)]) {
            let mut table =
                "sl local_address rem_address st tx_queue tr retrnsmt uid timeout inode\n"
                    .to_string();
            for (peer, state, inode) in rows {
                table.push_str(&format!(
                    "0: 00000000:1234 {peer} {state} 00:00 00:00 0 1000 0 {inode} 1\n"
                ));
            }
            fs::write(self.0.join("net").join(name), table).unwrap();
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sockets_require_a_peer_and_our_namespace_and_merge_by_name() {
        let root = Root::new();
        root.table(
            "tcp",
            &[
                ("017100CB:01BB", "01", 1),
                ("00000000:0050", "0A", 2),
                ("0100007F:0050", "01", 3),
            ],
        );
        root.table(
            "udp",
            &[("01010101:1111", "01", 4), ("00000000:0000", "07", 5)],
        );
        root.table(
            "tcp6",
            &[
                ("B80D0120000000000000000001000000:01BB", "01", 6),
                ("00000000000000000000000001000000:0050", "01", 7),
            ],
        );
        root.table(
            "udp6",
            &[
                ("B80D0120000000000000000002000000:1234", "01", 8),
                ("0000000000000000FFFF00000100007F:0050", "01", 9),
            ],
        );
        for i in 1..=9 {
            root.process(i, &format!("/bin/p{i}"), 10, i);
        }
        root.process(10, "/bin/foreign", 11, 1);
        root.process(11, "/bin/vanished", 10, 1);
        fs::remove_file(root.0.join("11/exe")).unwrap();
        root.process(12, "/opt/miao", 10, 1);
        root.process(13, "/opt/sing-box", 10, 1);
        root.process(14, "/new/p1", 10, 1);
        let mut history = History::default();
        history.record("/old/p1", Some(output::Exit::Proxy));
        history.entries[0].last_at = 0;
        history.record("/bin/stopped", None);
        let all = history.merged(lookup::scan(&root.0));
        let live: Vec<_> = all
            .iter()
            .filter(|p| p.running)
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(live, ["p1", "p8", "p6", "p4"]);
        let p1 = all.iter().find(|p| p.name == "p1").unwrap();
        assert_eq!((&*p1.path, p1.proxy), ("/new/p1", 1));
        assert_eq!(all.len(), 5);
        for program in all {
            assert_eq!(
                program.seen,
                matches!(program.name.as_str(), "p1" | "stopped")
            );
        }
    }

    #[test]
    fn diagnoses_exact_names_before_files_then_case_before_truncation() {
        let root = Root::new();
        root.table("tcp", &[("017100CB:01BB", "01", 1)]);
        root.process(1, "/bin/chrome (deleted)", 10, 1);
        root.process(2, "/old/mixed (deleted)", 10, 1);
        root.process(3, "/new/mixed", 10, 1);
        let mut history = History::default();
        for name in [
            "chrome",
            "Code",
            "abcdefghijklmnoTool",
            "ABCDEFGHIJKLMNO",
            "longprogramname-extra",
            "python3.12",
        ] {
            history.record(&format!("/opt/{name}"), None);
        }
        let programs = history.merged(lookup::scan(&root.0));
        let bin = root.0.join("bin");
        let git = root.0.join("git-core");
        fs::create_dir(&bin).unwrap();
        fs::create_dir(&git).unwrap();
        let dirs = [bin.clone(), git.clone()];
        for name in ["curl", "python3.12", "git", "snap", "chrome"] {
            fs::write(bin.join(name), b"\x7fELF").unwrap();
        }
        fs::write(git.join("git-remote-http"), "").unwrap();
        symlink("git-remote-http", git.join("git-remote-https")).unwrap();
        symlink("python3.12", bin.join("python3")).unwrap();
        symlink("snap", bin.join("editor")).unwrap();
        fs::write(bin.join("app.py"), "#!/usr/bin/env python3\n").unwrap();
        fs::write(
            bin.join("app2"),
            format!("#!{}/python3 -u\n", bin.display()),
        )
        .unwrap();
        fs::write(bin.join("google-chrome"), "#!/bin/sh\nexec chrome").unwrap();
        symlink("google-chrome", bin.join("launcher")).unwrap();
        let cases = [
            ("chrome", "replaced", None),
            ("mixed", "matched", None),
            ("python3.12", "matched", None),
            ("git", "helper", Some("git-remote-http")),
            ("git-remote-https", "link", Some("git-remote-http")),
            ("python3", "link", Some("python3.12")),
            ("app.py", "script", Some("python3.12")),
            ("app2", "script", Some("python3.12")),
            ("google-chrome", "script", None),
            ("launcher", "script", None),
            ("editor", "idle", None),
            ("curl", "idle", None),
            ("Curl", "case", Some("curl")),
            ("code", "case", Some("Code")),
            ("abcdefghijklmno", "case", Some("ABCDEFGHIJKLMNO")),
            (
                "longprogramname",
                "truncated",
                Some("longprogramname-extra"),
            ),
            ("longprogramnam", "unknown", None),
            ("missing", "unknown", None),
            ("../bin/curl", "unknown", None),
        ];
        let diagnoses = lookup::diagnose(
            cases.iter().map(|c| c.0.to_string()).collect(),
            &programs,
            &dirs,
        );
        for (d, expected) in diagnoses.iter().zip(cases) {
            assert_eq!((d.name.as_str(), d.state, d.target.as_deref()), expected);
        }
        fs::remove_file(git.join("git-remote-https")).unwrap();
        fs::write(git.join("git-remote-https"), b"\x7fELF").unwrap();
        let result = lookup::diagnose(vec!["git".into()], &programs, &dirs);
        assert_eq!(result[0].target.as_deref(), Some("git-remote-https"));
        history.record("/opt/git", None);
        assert_eq!(
            lookup::diagnose(vec!["git".into()], &history.merged(vec![]), &dirs)[0].state,
            "matched"
        );
    }

    #[tokio::test]
    async fn starts_clear_exits_keep_recent_names_and_disable_observation_in_other_modes() {
        let programs = Programs::default();
        assert!(programs.start(ProxyMode::Process).is_some());
        {
            let mut history = programs.history.lock().unwrap();
            for i in 0..=LIMIT {
                history.record(&format!("/bin/{i}"), Some(output::Exit::Direct));
            }
            history.record("/opt/1", Some(output::Exit::Proxy));
            assert_eq!(history.entries.len(), LIMIT);
            assert!(!history.entries.iter().any(|p| p.name == "0"));
            let p = &history.entries[0];
            assert_eq!((&*p.path, p.proxy, p.direct), ("/opt/1", 1, 1));
            assert!(p.seen);
        }
        assert!(programs.start(ProxyMode::Process).is_some());
        {
            let mut history = programs.history.lock().unwrap();
            assert!(history.observing);
            assert_eq!(history.entries.len(), LIMIT);
            assert!(history
                .entries
                .iter()
                .all(|p| !p.seen && p.proxy == 0 && p.direct == 0));
            history.record("/opt/1", None);
            let p = serde_json::to_value(&history.entries[0]).unwrap();
            assert_eq!(p["seen"], true);
            assert_eq!(p["direct"], 0);
            assert_eq!(p["proxy"], 0);
        }
        for mode in [ProxyMode::Pool, ProxyMode::Global] {
            assert!(programs.start(mode).is_none());
            assert!(!programs.history.lock().unwrap().observing);
        }
    }
}
