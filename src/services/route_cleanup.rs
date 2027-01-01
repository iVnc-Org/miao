//! Remember exact rules introduced by this activation, so SIGKILL cleanup cannot
//! delete pre-existing policy rules belonging to the administrator or another app.
use super::openwrt::{command_output, command_search_dirs, find_command};
use super::routing::{EffectiveRouting, RoutingPlan};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use nix::libc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Identity {
    pid: u32,
    start_ticks: u64,
}

#[derive(Serialize, Deserialize)]
struct Journal {
    boot: String,
    namespace: u64,
    pid: u32,
    start_ticks: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manager: Option<Identity>,
    tun: String,
    rules: BTreeSet<Vec<String>>,
    #[serde(default)]
    native_rules: Option<BTreeSet<Vec<u8>>>,
    nft_handle: Option<u64>,
    first_priority: u64,
    fallback_priority: u64,
    table: String,
}

fn journal_path() -> PathBuf {
    super::singbox::get_sing_box_home().join("network-ownership.json")
}
fn context() -> AppResult<(String, u64)> {
    Ok((
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .into(),
        std::fs::metadata("/proc/self/ns/net")?.ino(),
    ))
}
fn start_ticks(pid: u32) -> Option<u64> {
    read_ticks(pid).ok().flatten()
}

fn read_ticks(pid: u32) -> io::Result<Option<u64>> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let fields: Vec<_> = text
        .rsplit_once(") ")
        .ok_or_else(invalid)?
        .1
        .split_whitespace()
        .collect();
    if fields.first() == Some(&"Z") {
        return Ok(None);
    }
    fields
        .get(19)
        .and_then(|ticks| ticks.parse().ok())
        .map(Some)
        .ok_or_else(invalid)
}

fn pidfd(pid: u32) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

impl Identity {
    fn dead_or_self(self) -> bool {
        match read_ticks(self.pid) {
            Ok(ticks) => ticks != Some(self.start_ticks) || self.pid == std::process::id(),
            // A restricted /proc mount can hide live processes.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                pidfd(self.pid).is_err_and(|e| e.raw_os_error() == Some(libc::ESRCH))
            }
            Err(_) => false,
        }
    }
}

pub struct LeftoverCore {
    core: Identity,
    manager: Identity,
    home: PathBuf,
    handle: OwnedFd,
}

impl LeftoverCore {
    pub fn pid(&self) -> u32 {
        self.core.pid
    }

    pub fn find(home: &Path, child: Option<u32>) -> Option<Self> {
        let bytes = std::fs::read(home.join("network-ownership.json")).ok()?;
        let record: Journal = serde_json::from_slice(&bytes).ok()?;
        let manager = record.manager?;
        let pid = record.pid;
        if child == Some(pid)
            || pid == std::process::id()
            || pid == manager.pid
            || !(1..=i32::MAX as u32).contains(&manager.pid)
            || manager.start_ticks == 0
        {
            return None;
        }
        let (boot, namespace) = context().ok()?;
        if record.boot != boot || record.namespace != namespace || !manager.dead_or_self() {
            return None;
        }
        // Pin the process before checking its identity so PID reuse cannot redirect a signal.
        let handle = pidfd(pid).ok()?;
        if std::fs::metadata(format!("/proc/{pid}/ns/net")).ok()?.ino() != namespace {
            return None;
        }
        let link = format!("/proc/{pid}/exe");
        let exe = std::fs::read_link(&link).ok()?;
        let directory = home.canonicalize().ok()?;
        let deleted = exe == directory.join("sing-box (deleted)")
            && std::fs::metadata(link).ok()?.nlink() == 0;
        if (exe != directory.join("sing-box") && !deleted)
            || start_ticks(pid) != Some(record.start_ticks)
        {
            return None;
        }
        Some(Self {
            core: Identity {
                pid,
                start_ticks: record.start_ticks,
            },
            manager,
            home: home.to_owned(),
            handle,
        })
    }

    pub async fn terminate(self, state: &AppState, epoch: u64) -> AppResult<()> {
        let handle = tokio::io::unix::AsyncFd::new(self.handle)?;
        for signal in [libc::SIGTERM, libc::SIGKILL] {
            let slot = state.sing_process.lock().await;
            let proof = Self::find(&self.home, slot.as_ref().map(|process| process.pid));
            if !proof.is_some_and(|other| self.core == other.core && self.manager == other.manager)
            {
                return Err(AppError::message(
                    "Cannot confirm ownership of the previous sing-box",
                ));
            }
            super::routing::check_current(state, epoch)?;
            let result = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    handle.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if result < 0 {
                return Err(io::Error::last_os_error().into());
            }
            drop(slot);
            if let Ok(ready) = tokio::time::timeout(Duration::from_secs(3), handle.readable()).await
            {
                let _ready = ready?;
                return Ok(());
            }
        }
        Err(AppError::message(
            "Timed out waiting for the previous sing-box to exit",
        ))
    }
}

async fn nft_handle() -> AppResult<Option<u64>> {
    tokio::task::spawn_blocking(super::netfilter::table_handle)
        .await
        .map_err(|e| AppError::message(format!("NFT_OWNERSHIP_CHECK_FAILED: {e}")))?
        .map_err(|e| AppError::context("NFT_OWNERSHIP_CHECK_FAILED", e))
}

pub struct RouteOwnership {
    ip: Option<PathBuf>,
    before: BTreeSet<Vec<String>>,
    added: Mutex<Option<BTreeSet<Vec<String>>>>,
    native_before: BTreeSet<Vec<u8>>,
    native_added: Mutex<Option<BTreeSet<Vec<u8>>>>,
    first_priority: u64,
    fallback_priority: u64,
    table: String,
    tun: String,
    nft_required: bool,
    nft_handle: Mutex<Option<u64>>,
    identity: Mutex<Option<(u32, u64)>>,
}

impl RouteOwnership {
    pub async fn before(config: &Value, plan: &RoutingPlan) -> AppResult<Option<Arc<Self>>> {
        Self::recover().await?;
        let Some(tun) = config["inbounds"]
            .as_array()
            .and_then(|values| values.iter().find(|inbound| inbound["type"] == "tun"))
        else {
            return Ok(None);
        };
        let name = tun["interface_name"].as_str().unwrap_or("sing-tun");
        if std::path::Path::new("/sys/class/net").join(name).exists() {
            return Err(AppError::message(
                "TUN_IN_USE: another process already owns this TUN interface",
            ));
        }
        let ip = find_command(&command_search_dirs(), "ip");
        let mut owner = Self {
            ip,
            before: BTreeSet::new(),
            added: Mutex::new(None),
            native_before: BTreeSet::new(),
            native_added: Mutex::new(None),
            first_priority: tun["iproute2_rule_index"].as_u64().unwrap_or(9000),
            fallback_priority: tun["iproute2_auto_redirect_fallback_rule_index"]
                .as_u64()
                .unwrap_or(32768),
            table: tun["iproute2_table_index"]
                .as_u64()
                .unwrap_or(2022)
                .to_string(),
            tun: name.into(),
            nft_required: plan.effective == EffectiveRouting::Nftables,
            nft_handle: Mutex::new(None),
            identity: Mutex::new(None),
        };
        owner.before = owner.snapshot().await.ok_or_else(|| {
            AppError::message("ROUTING_INSPECTION_FAILED: a working ip -4 rule show is required to establish network ownership")
        })?;
        owner.native_before = native_rules().await?;
        if owner
            .before
            .iter()
            .any(|rule| rule.get(1).is_none_or(|priority| priority != "1"))
        {
            return Err(AppError::message("ROUTING_IN_USE: policy priorities/table already exist without Miao ownership; stop the conflicting proxy first"));
        }
        if owner.nft_required && nft_handle().await?.is_some() {
            return Err(AppError::message(
                "NFT_TABLE_IN_USE: an existing inet sing-box table is not owned by this activation",
            ));
        }
        Ok(Some(Arc::new(owner)))
    }

    fn selected_rule(&self, line: &str) -> Option<Vec<String>> {
        let (priority, fields) = line.split_once(':')?;
        let priority = priority.trim().parse::<u64>().ok()?;
        let fields: Vec<String> = fields
            .split_whitespace()
            .filter(|value| *value != "[detached]")
            .map(str::to_string)
            .collect();
        let fallback = priority == self.fallback_priority
            && fields
                .windows(2)
                .any(|pair| pair[0] == "lookup" && pair[1] == self.table);
        if !((self.nft_required && priority == 1)
            || (self.first_priority..=self.first_priority.saturating_add(10)).contains(&priority)
            || fallback)
        {
            return None;
        }
        let mut rule = vec!["priority".into(), priority.to_string()];
        rule.extend(fields);
        Some(rule)
    }

    async fn snapshot(&self) -> Option<BTreeSet<Vec<String>>> {
        let output = command_output(
            self.ip.as_ref()?,
            &["-4", "rule", "show"],
            Duration::from_secs(2),
        )
        .await
        .ok()?;
        if !output.status.success() {
            return None;
        }
        Some(
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .filter_map(|line| self.selected_rule(line))
                .collect(),
        )
    }

    async fn capture_memory(&self) -> AppResult<()> {
        let after = self.snapshot().await.ok_or_else(|| {
            AppError::message("ROUTING_INSPECTION_FAILED: unable to record the core's policy rules")
        })?;
        let current = native_rules().await?;
        *self.native_added.lock().unwrap_or_else(|e| e.into_inner()) = Some(
            current
                .difference(&self.native_before)
                .filter(|rule| self.selected_native(rule))
                .cloned()
                .collect(),
        );
        *self.added.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(after.difference(&self.before).cloned().collect());
        if self.nft_required {
            let handle = nft_handle().await?;
            *self.nft_handle.lock().unwrap_or_else(|e| e.into_inner()) = handle;
        }
        Ok(())
    }

    pub async fn capture(&self, pid: u32) -> AppResult<()> {
        self.capture_memory().await?;
        let ticks = start_ticks(pid).ok_or_else(|| {
            AppError::message("CORE_EXITED: process disappeared before ownership recording")
        })?;
        *self.identity.lock().unwrap_or_else(|e| e.into_inner()) = Some((pid, ticks));
        let (boot, namespace) = context()?;
        let manager_pid = std::process::id();
        let journal = Journal {
            boot,
            namespace,
            pid,
            start_ticks: ticks,
            manager: start_ticks(manager_pid).map(|start_ticks| Identity {
                pid: manager_pid,
                start_ticks,
            }),
            tun: self.tun.clone(),
            rules: self
                .added
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .unwrap_or_default(),
            nft_handle: *self.nft_handle.lock().unwrap_or_else(|e| e.into_inner()),
            native_rules: self
                .native_added
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            first_priority: self.first_priority,
            fallback_priority: self.fallback_priority,
            table: self.table.clone(),
        };
        super::write_file_atomic(
            &journal_path(),
            &serde_json::to_string(&journal)?,
            "network ownership",
        )
        .await
    }

    pub async fn cleanup(&self) -> AppResult<()> {
        if self
            .added
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_none()
        {
            self.capture_memory().await?;
        }
        let handle = *self.nft_handle.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(handle) = handle {
            tokio::task::spawn_blocking(move || super::netfilter::delete_owned_table(handle))
                .await
                .map_err(|e| AppError::message(format!("NFT_CLEANUP_FAILED: {e}")))?
                .map_err(|e| AppError::context("NFT_CLEANUP_FAILED", e))?;
        }
        // sing-tun also installs priority-1 rules pointing to a random table with
        // local 127.0.0.1 routes. Those routes reference physical devices, so the
        // kernel does not remove them when the TUN fd closes after SIGKILL.
        let tables = self.redirect_tables()?;
        tokio::task::spawn_blocking(move || super::route_netlink::cleanup_redirect_routes(&tables))
            .await
            .map_err(|e| AppError::message(format!("ROUTE_CLEANUP_FAILED: {e}")))?
            .map_err(|e| AppError::context("ROUTE_CLEANUP_FAILED", e))?;
        let owned = self
            .added
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_default();
        let present = match self.snapshot().await {
            Some(present) => present,
            None if owned.is_empty() => BTreeSet::new(),
            None => {
                return Err(AppError::message(
                    "ROUTE_CLEANUP_FAILED: unable to inspect owned policy rules",
                ))
            }
        };
        let current = native_rules().await?;
        let recorded = self
            .native_added
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let delete: BTreeSet<Vec<u8>> = if let Some(recorded) = recorded {
            current.intersection(&recorded).cloned().collect()
        } else {
            // Migrate old journals only when the exact displayed owned rule maps
            // unambiguously to a single kernel rule; never delete by priority alone.
            let mut delete = BTreeSet::new();
            for rule in owned.intersection(&present) {
                let key = legacy_rule_key(rule).ok_or_else(|| {
                    AppError::message("ROUTE_CLEANUP_FAILED: invalid legacy ownership record")
                })?;
                let candidates: Vec<_> = current
                    .iter()
                    .filter(|raw| {
                        (
                            super::route_netlink::priority(raw),
                            super::route_netlink::table(raw),
                        ) == key
                    })
                    .collect();
                if candidates.len() != 1 {
                    return Err(AppError::message(
                        "ROUTE_CLEANUP_FAILED: legacy policy rule ownership is ambiguous",
                    ));
                }
                delete.insert(candidates[0].clone());
            }
            delete
        };
        tokio::task::spawn_blocking(move || {
            for rule in delete {
                super::route_netlink::delete_rule(&rule)?;
            }
            Ok::<_, std::io::Error>(())
        })
        .await
        .map_err(|e| AppError::message(format!("ROUTE_CLEANUP_FAILED: {e}")))?
        .map_err(|e| AppError::context("ROUTE_CLEANUP_FAILED", e))?;
        let identity = *self.identity.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(bytes) = tokio::fs::read(journal_path()).await {
            if let Ok(journal) = serde_json::from_slice::<Journal>(&bytes) {
                if identity == Some((journal.pid, journal.start_ticks)) {
                    let _ = tokio::fs::remove_file(journal_path()).await;
                }
            }
        }
        Ok(())
    }

    fn redirect_tables(&self) -> AppResult<BTreeSet<u32>> {
        if let Some(rules) = self
            .native_added
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return Ok(rules
                .iter()
                .filter(|rule| super::route_netlink::priority(rule) == 1)
                .map(|rule| super::route_netlink::table(rule))
                .collect());
        }
        self.added
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .flatten()
            .filter(|rule| rule.get(1).is_some_and(|priority| priority == "1"))
            .filter_map(|rule| {
                rule.windows(2)
                    .find(|pair| pair[0] == "lookup")
                    .map(|pair| pair[1].clone())
            })
            .map(|table| {
                table.parse::<u32>().map_err(|_| {
                    AppError::message(
                        "ROUTE_CLEANUP_FAILED: legacy ownership record has no numeric table ID",
                    )
                })
            })
            .collect()
    }

    fn selected_native(&self, rule: &[u8]) -> bool {
        let priority = super::route_netlink::priority(rule) as u64;
        (self.nft_required && priority == 1)
            || (self.first_priority..=self.first_priority.saturating_add(10)).contains(&priority)
            || (priority == self.fallback_priority
                && super::route_netlink::table(rule).to_string() == self.table)
    }

    pub async fn recover() -> AppResult<()> {
        let bytes = match tokio::fs::read(journal_path()).await {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let journal: Journal = serde_json::from_slice(&bytes)?;
        let (boot, namespace) = context()?;
        if boot != journal.boot {
            tokio::fs::remove_file(journal_path()).await?;
            return Ok(());
        }
        // The previous manager may have just died and sent PDEATHSIG to its core.
        // Give that exact process a bounded chance to finish graceful cleanup.
        if namespace == journal.namespace {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while start_ticks(journal.pid) == Some(journal.start_ticks)
                && tokio::time::Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        if namespace != journal.namespace
            || start_ticks(journal.pid) == Some(journal.start_ticks)
            || std::path::Path::new("/sys/class/net")
                .join(&journal.tun)
                .exists()
        {
            return Err(AppError::message(
                "NETWORK_RESOURCES_IN_USE: the recorded core or network namespace is still active",
            ));
        }
        let owner = Self {
            ip: find_command(&command_search_dirs(), "ip"),
            before: BTreeSet::new(),
            added: Mutex::new(Some(journal.rules)),
            native_before: BTreeSet::new(),
            native_added: Mutex::new(journal.native_rules),
            first_priority: journal.first_priority,
            fallback_priority: journal.fallback_priority,
            table: journal.table,
            tun: journal.tun,
            nft_required: journal.nft_handle.is_some(),
            nft_handle: Mutex::new(journal.nft_handle),
            identity: Mutex::new(Some((journal.pid, journal.start_ticks))),
        };
        owner.cleanup().await
    }
}

async fn native_rules() -> AppResult<BTreeSet<Vec<u8>>> {
    tokio::task::spawn_blocking(super::route_netlink::rules)
        .await
        .map_err(|e| AppError::message(format!("ROUTING_INSPECTION_FAILED: {e}")))?
        .map_err(|e| AppError::context("ROUTING_INSPECTION_FAILED", e))
}

fn legacy_rule_key(rule: &[String]) -> Option<(u32, u32)> {
    let priority = rule.get(1)?.parse().ok()?;
    let table = rule
        .windows(2)
        .find(|pair| pair[0] == "lookup")
        .map(|pair| pair[1].as_str())
        .unwrap_or("unspec");
    let table = match table {
        "unspec" | "[none]" => 0,
        "default" => 253,
        "main" => 254,
        "local" => 255,
        table => table.parse().ok()?,
    };
    Some((priority, table))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::services::routing::{self, RuntimePhase};
    use crate::test_support::{app_state, set_child};
    use std::fs;
    use std::os::unix::process::ExitStatusExt;
    use tokio::process::{Child, Command};

    fn test_core(label: &str, ignore_term: bool) -> (PathBuf, Child, Value) {
        let home =
            std::env::temp_dir().join(format!("miao-leftover-{}-{label}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let exe = home.join("sing-box");
        fs::copy("/bin/sleep", &exe).unwrap();
        let mut command = Command::new(exe);
        if ignore_term {
            unsafe {
                command.pre_exec(|| {
                    libc::signal(libc::SIGTERM, libc::SIG_IGN);
                    Ok(())
                });
            }
        }
        command.arg("120").kill_on_drop(true);
        // A parallel test may fork while the copy is still open for writing (ETXTBSY).
        let child = loop {
            match command.spawn() {
                Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                result => break result.unwrap(),
            }
        };
        let pid = child.id().unwrap();
        let manager = std::process::id();
        let (boot, namespace) = context().unwrap();
        let record = serde_json::json!({
            "pid":pid, "start_ticks":start_ticks(pid), "boot":boot, "namespace":namespace,
            "manager":{"pid":manager, "start_ticks":start_ticks(manager)},
            "tun":"test", "table":"2022", "rules":[], "first_priority":9000, "fallback_priority":32768,
        });
        fs::write(home.join("network-ownership.json"), record.to_string()).unwrap();
        (home, child, record)
    }

    #[tokio::test]
    async fn every_signal_requires_a_current_record_and_complete_proof() {
        let (home, mut child, valid) = test_core("proof", false);
        let path = home.join("network-ownership.json");
        let state = app_state(Default::default());
        let mut manager = Command::new("sleep")
            .arg("120")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let manager_pid = manager.id().unwrap();
        for condition in [
            "boot",
            "namespace",
            "start",
            "manager",
            "old",
            "missing",
            "name",
            "directory",
        ] {
            let target = LeftoverCore::find(&home, None).expect("valid ownership");
            let mut record = valid.clone();
            let exe = home.join("sing-box");
            let moved = home.join("other").join("sing-box");
            match condition {
                "boot" => record["boot"] = "previous".into(),
                "namespace" => record["namespace"] = 0.into(),
                "start" => record["start_ticks"] = 0.into(),
                "manager" => {
                    record["manager"] = serde_json::json!({
                        "pid":manager_pid, "start_ticks":start_ticks(manager_pid),
                    })
                }
                "old" => {
                    record.as_object_mut().unwrap().remove("manager");
                    let old: Journal = serde_json::from_value(record.clone()).unwrap();
                    assert!(old.manager.is_none());
                }
                "missing" => fs::remove_file(&path).unwrap(),
                "name" => fs::rename(&exe, home.join("wrong")).unwrap(),
                "directory" => {
                    fs::create_dir(home.join("other")).unwrap();
                    fs::rename(&exe, &moved).unwrap();
                }
                _ => unreachable!(),
            }
            if condition != "missing" {
                fs::write(&path, record.to_string()).unwrap();
            }
            assert!(LeftoverCore::find(&home, None).is_none(), "{condition}");
            assert!(target.terminate(&state, 0).await.is_err(), "{condition}");
            assert!(child.try_wait().unwrap().is_none(), "{condition}");
            if condition == "name" {
                fs::rename(home.join("wrong"), &exe).unwrap();
            } else if condition == "directory" {
                fs::rename(&moved, &exe).unwrap();
            }
            fs::write(&path, valid.to_string()).unwrap();
        }
        manager.kill().await.unwrap();
        let target = LeftoverCore::find(&home, None).unwrap();
        let pid = set_child(&state, child).await;
        assert!(LeftoverCore::find(&home, Some(pid)).is_none());
        assert!(target.terminate(&state, 0).await.is_err());
        let mut process = state.sing_process.lock().await.take().unwrap();
        assert!(process.child.try_wait().unwrap().is_none());
        process.child.kill().await.unwrap();
        assert!(LeftoverCore::find(&home, None).is_none());
        fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn a_dead_manager_and_replaced_executable_are_recognized_only_in_failed_status() {
        let (home, mut child, mut record) = test_core("status", false);
        let mut manager = Command::new("sleep")
            .arg("120")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let manager_pid = manager.id().unwrap();
        record["manager"] =
            serde_json::json!({"pid":manager_pid, "start_ticks":start_ticks(manager_pid)});
        fs::write(home.join("network-ownership.json"), record.to_string()).unwrap();
        fs::remove_file(home.join("sing-box")).unwrap();
        let state = app_state(Default::default());
        let status = || async {
            let response = crate::handlers::service::status_in(state.clone(), &home).await;
            serde_json::to_value(response.0.data).unwrap()
        };
        routing::status(&state, RuntimePhase::Failed, None, None);
        assert!(status().await.get("leftover_core_pid").is_none());
        manager.kill().await.unwrap();
        for phase in [
            RuntimePhase::Stopped,
            RuntimePhase::Preparing,
            RuntimePhase::Starting,
            RuntimePhase::Ready,
        ] {
            routing::status(&state, phase, None, None);
            assert!(status().await.get("leftover_core_pid").is_none());
        }
        routing::status(&state, RuntimePhase::Failed, None, None);
        let failed = status().await;
        assert_eq!(failed["leftover_core_pid"], child.id().unwrap());
        assert_eq!(failed["running"], false);
        assert!(failed.get("pid").is_none());
        assert!(failed.get("core_unresponsive_secs").is_none());
        let core = LeftoverCore::find(&home, None).unwrap();
        core.terminate(&state, 0).await.unwrap();
        assert!(start_ticks(child.id().unwrap()).is_none());
        assert_eq!(child.wait().await.unwrap().signal(), Some(libc::SIGTERM));
        assert!(status().await.get("leftover_core_pid").is_none());
        fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn escalation_rechecks_ownership_after_the_grace_period() {
        for revoke in [false, true] {
            let (home, mut child, _) = test_core(&format!("kill-{revoke}"), true);
            let state = app_state(Default::default());
            let core = LeftoverCore::find(&home, None).unwrap();
            let stop = core.terminate(&state, 0);
            tokio::pin!(stop);
            assert!(futures::poll!(&mut stop).is_pending());
            if revoke {
                fs::remove_file(home.join("network-ownership.json")).unwrap();
                assert!(stop.await.is_err());
                assert!(child.try_wait().unwrap().is_none());
                child.kill().await.unwrap();
            } else {
                stop.await.unwrap();
                assert_eq!(child.wait().await.unwrap().signal(), Some(libc::SIGKILL));
            }
            fs::remove_dir_all(home).unwrap();
        }
    }

    fn owner() -> RouteOwnership {
        RouteOwnership {
            ip: Some("ip".into()),
            before: BTreeSet::new(),
            added: Mutex::new(None),
            native_before: BTreeSet::new(),
            native_added: Mutex::new(None),
            first_priority: 9000,
            fallback_priority: 32768,
            table: "2022".into(),
            tun: "sing-tun".into(),
            nft_required: false,
            nft_handle: Mutex::new(None),
            identity: Mutex::new(None),
        }
    }

    #[tokio::test]
    async fn failed_policy_inspection_does_not_record_empty_network_ownership() {
        let mut owner = owner();
        owner.ip = Some("/bin/false".into());
        let error = owner.capture_memory().await.unwrap_err();
        assert!(error.to_string().contains("ROUTING_INSPECTION_FAILED"));
        assert!(owner.added.lock().unwrap().is_none());
    }

    #[test]
    fn ownership_is_limited_to_the_configured_priority_range_and_table() {
        let owner = owner();
        assert!(owner.selected_rule("100: from all lookup 2022").is_none());
        assert!(owner.selected_rule("32768: from all lookup 1234").is_none());
        assert!(owner
            .selected_rule("9002: from all iif sing-tun [detached] goto 9010")
            .unwrap()
            .iter()
            .all(|field| field != "[detached]"));
        assert!(owner
            .selected_rule("32768: not from all fwmark 0x2024 lookup 2022")
            .is_some());
    }

    #[test]
    fn native_table_ids_do_not_depend_on_busybox_display_names() {
        let owner = owner();
        let id = 0xf1234567u32;
        let mut rule = vec![2, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        for (kind, value) in [(6u16, 1u32), (15, id)] {
            rule.extend_from_slice(&8u16.to_ne_bytes());
            rule.extend_from_slice(&kind.to_ne_bytes());
            rule.extend_from_slice(&value.to_ne_bytes());
        }
        *owner.added.lock().unwrap() = Some(BTreeSet::from([vec![
            "priority", "1", "from", "all", "lookup", "unknown",
        ]
        .into_iter()
        .map(str::to_string)
        .collect()]));
        *owner.native_added.lock().unwrap() = Some(BTreeSet::from([rule]));
        assert_eq!(owner.redirect_tables().unwrap(), BTreeSet::from([id]));
    }
}
