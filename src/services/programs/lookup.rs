use super::{executable_name, now, Diagnosis, Program, LIMIT};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

fn socket_inode(line: &str) -> Option<u64> {
    let mut fields = line.split_ascii_whitespace();
    let (addr, port) = fields.nth(2)?.split_once(':')?;
    if fields.next()? == "0A" || u16::from_str_radix(port, 16).ok()? == 0 {
        return None;
    }
    // /proc/net prints each 32-bit address word in host byte order.
    let mut bytes = [0; 16];
    if !matches!(addr.len(), 8 | 32) || !addr.is_ascii() {
        return None;
    }
    for (i, word) in addr.as_bytes().chunks_exact(8).enumerate() {
        let n = u32::from_str_radix(std::str::from_utf8(word).ok()?, 16).ok()?;
        bytes[4 * i..4 * i + 4].copy_from_slice(&n.to_ne_bytes());
    }
    let ip = if addr.len() == 8 {
        IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]])
    } else {
        IpAddr::from(bytes).to_canonical()
    };
    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }
    fields.nth(5)?.parse().ok().filter(|inode| *inode != 0)
}

fn has_socket(dir: &Path, sockets: &HashSet<u64>) -> bool {
    let Ok(files) = fs::read_dir(dir.join("fd")) else {
        return false;
    };
    files
        .flatten()
        .filter_map(|file| {
            let link = fs::read_link(file.path()).ok()?;
            link.to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')?
                .parse::<u64>()
                .ok()
        })
        .any(|inode| sockets.contains(&inode))
}

pub(super) fn scan(proc: &Path) -> Vec<Program> {
    let Ok(net) = fs::read_link(proc.join("self/ns/net")) else {
        return Vec::new();
    };
    let own = fs::read_link(proc.join("self/exe")).ok();
    let mut sockets = HashSet::new();
    for table in ["tcp", "tcp6", "udp", "udp6"] {
        if let Ok(file) = File::open(proc.join("net").join(table)) {
            sockets.extend(
                BufReader::new(file)
                    .lines()
                    .map_while(Result::ok)
                    .filter_map(|line| socket_inode(&line))
                    .take(65536),
            );
        }
    }
    let mut programs: Vec<Program> = Vec::new();
    if sockets.is_empty() {
        return programs;
    }
    let Ok(entries) = fs::read_dir(proc) else {
        return programs;
    };
    let mut pids: Vec<u32> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .take(65536)
        .collect();
    pids.sort_unstable_by(|a, b| b.cmp(a));
    let last_at = now();
    for pid in pids {
        let dir = proc.join(pid.to_string());
        if fs::read_link(dir.join("ns/net")).as_ref().ok() != Some(&net)
            || !has_socket(&dir, &sockets)
        {
            continue;
        }
        let Ok(exe) = fs::read_link(dir.join("exe")) else {
            continue;
        };
        if Some(&exe) == own.as_ref() {
            continue;
        }
        let Some(path) = exe.to_str() else { continue };
        let Some(name) = executable_name(path) else {
            continue;
        };
        let replaced = path.ends_with(" (deleted)");
        if let Some(p) = programs.iter_mut().find(|p| p.name == name) {
            p.replaced |= replaced;
            p.only_replaced &= replaced;
        } else if programs.len() < LIMIT {
            programs.push(Program {
                name: name.into(),
                path: path.into(),
                running: true,
                replaced,
                only_replaced: replaced,
                last_at,
                ..Default::default()
            });
        }
    }
    programs
}

pub(super) fn search_dirs() -> Vec<PathBuf> {
    let mut dirs = super::super::openwrt::command_search_dirs();
    for dir in [
        "/usr/local/bin",
        "/usr/local/sbin",
        "/usr/lib/git-core",
        "/usr/libexec/git-core",
    ] {
        if !dirs.iter().any(|p| p == Path::new(dir)) {
            dirs.push(dir.into());
        }
    }
    dirs
}

fn resolve(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    if name.contains('/') || name.is_empty() || matches!(name, "." | "..") {
        return None;
    }
    dirs.iter()
        .map(|dir| dir.join(name))
        .find(|file| file.is_file())?
        .canonicalize()
        .ok()
}

fn basename(path: &Path) -> Option<String> {
    Some(path.file_name()?.to_str()?.to_owned())
}

fn shell(name: &str) -> bool {
    matches!(
        name,
        "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" | "fish" | "csh" | "tcsh"
    )
}

fn interpreter(line: &str, dirs: &[PathBuf]) -> Option<String> {
    let mut words = line.split_whitespace();
    let mut command = words.next()?;
    if Path::new(command).file_name()? == "env" {
        command = words.find(|word| !word.starts_with('-') && !word.contains('='))?;
    }
    let path = Path::new(command);
    let name = basename(path)?;
    if shell(&name) {
        return None;
    }
    let resolved = if path.is_absolute() {
        path.canonicalize().ok()
    } else {
        resolve(dirs, command)
    };
    let target = resolved.as_deref().and_then(basename).unwrap_or(name);
    (!shell(&target)).then_some(target)
}

fn file_state(name: &str, path: &Path, dirs: &[PathBuf]) -> (&'static str, Option<String>) {
    let target = basename(path).filter(|target| target != name);
    if target.as_deref() == Some("snap") {
        return ("idle", None);
    }
    let mut header = [0; 512];
    if let Ok(n) = File::open(path).and_then(|mut file| file.read(&mut header)) {
        if let Some(script) = header[..n].strip_prefix(b"#!") {
            let line = script.split(|&b| b == b'\n').next().unwrap_or_default();
            return (
                "script",
                std::str::from_utf8(line)
                    .ok()
                    .and_then(|line| interpreter(line, dirs)),
            );
        }
    }
    if target.is_some() {
        ("link", target)
    } else {
        ("idle", None)
    }
}

fn check(name: &str, programs: &[Program], dirs: &[PathBuf]) -> (&'static str, Option<String>) {
    if let Some(p) = programs.iter().find(|p| p.name == name) {
        return (
            if p.only_replaced {
                "replaced"
            } else {
                "matched"
            },
            None,
        );
    }
    if name == "git" {
        if let Some(helper) =
            resolve(dirs, "git-remote-https").or_else(|| resolve(dirs, "git-remote-http"))
        {
            if let Some(target) = basename(&helper)
                .filter(|n| matches!(n.as_str(), "git-remote-http" | "git-remote-https"))
            {
                return ("helper", Some(target));
            }
        }
    }
    if let Some(path) = resolve(dirs, name) {
        return file_state(name, &path, dirs);
    }
    let folded = name.to_lowercase();
    if let Some(p) = programs.iter().find(|p| p.name.to_lowercase() == folded) {
        return ("case", Some(p.name.clone()));
    }
    if name.len() == 15 {
        if let Some(p) = programs.iter().find(|p| p.name.starts_with(name)) {
            return ("truncated", Some(p.name.clone()));
        }
    }
    ("unknown", None)
}

pub(super) fn diagnose(
    names: Vec<String>,
    programs: &[Program],
    dirs: &[PathBuf],
) -> Vec<Diagnosis> {
    let mut results = Vec::new();
    let mut missing = HashMap::new();
    for name in names {
        let (state, target) = check(&name, programs, dirs);
        if matches!(state, "unknown" | "truncated") {
            missing.insert(name.to_lowercase(), None);
        }
        results.push(Diagnosis {
            name,
            state,
            target,
        });
    }
    // Scan PATH once for all spelling suggestions. An exact-length case difference
    // takes priority over a possible 15-byte truncation.
    if !missing.is_empty() {
        for dir in dirs {
            let Ok(files) = fs::read_dir(dir) else {
                continue;
            };
            for file in files.flatten() {
                let Ok(name) = file.file_name().into_string() else {
                    continue;
                };
                if let Some(slot) = missing.get_mut(&name.to_lowercase()) {
                    if slot.is_none() && file.path().is_file() {
                        *slot = Some(name);
                    }
                }
            }
        }
        for result in &mut results {
            if matches!(result.state, "unknown" | "truncated") {
                if let Some(Some(target)) = missing.get(&result.name.to_lowercase()) {
                    result.state = "case";
                    result.target = Some(target.clone());
                }
            }
        }
    }
    results
}
