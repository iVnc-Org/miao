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
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::AsyncWriteExt;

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
    #[serde(default)]
    native_rules_v6: Option<BTreeSet<Vec<u8>>>,
    #[serde(default)]
    incomplete: bool,
    nft_handle: Option<u64>,
    first_priority: u64,
    fallback_priority: u64,
    table: String,
}

const JOURNAL_NAME: &str = "network-ownership.json";

fn journal_paths(home: &Path) -> Vec<PathBuf> {
    journal_paths_for(
        crate::embedding::enabled(),
        crate::paths::data_file(JOURNAL_NAME),
        home.join(JOURNAL_NAME),
    )
}

fn journal_paths_for(embedded: bool, data: PathBuf, runtime: PathBuf) -> Vec<PathBuf> {
    // A standalone Miao with the same HOME keeps its own record in the data directory.
    if embedded || data == runtime {
        vec![runtime]
    } else {
        vec![data, runtime]
    }
}

async fn write_journal_file(path: &Path, content: &str) -> AppResult<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let temporary = path.with_extension("tmp");
    let result = async {
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .await?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .await?;
        file.write_all(content.as_bytes()).await?;
        // Finish Tokio's pending write before rename. The record expires on reboot.
        file.flush().await?;
        tokio::fs::rename(&temporary, path).await?;
        Ok::<_, io::Error>(())
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&temporary).await;
    }
    result.map_err(AppError::from)
}

async fn write_journal_content(
    embedded: bool,
    primary: &Path,
    runtime: &Path,
    content: &str,
) -> AppResult<()> {
    if embedded {
        return write_journal_file(runtime, content).await;
    }
    match write_journal_file(primary, content).await {
        Ok(()) => Ok(()),
        Err(primary_error) => write_journal_file(runtime, content)
            .await
            .map_err(|runtime_error| {
                AppError::message(format!(
                    "Failed to write network ownership: {primary_error}; runtime fallback failed: {runtime_error}"
                ))
            }),
    }
}

async fn write_journal(journal: &Journal) -> AppResult<()> {
    let content = serde_json::to_string(journal)?;
    write_journal_content(
        crate::embedding::enabled(),
        &crate::paths::data_file(JOURNAL_NAME),
        &super::singbox::get_sing_box_home().join(JOURNAL_NAME),
        &content,
    )
    .await
}

async fn remove_journal(path: &Path) {
    if let Err(error) = tokio::fs::remove_file(path).await {
        if error.kind() != io::ErrorKind::NotFound {
            tracing::warn!(?path, %error, "Failed to remove network ownership record");
        }
    }
}

async fn read_journal(path: &Path, recover: bool) -> AppResult<Option<Journal>> {
    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None)
        }
        Err(error) => return Err(error.into()),
    };
    match serde_json::from_slice(&bytes) {
        Ok(journal) => Ok(Some(journal)),
        Err(error) => {
            if recover {
                tracing::warn!(?path, %error, "Ignoring invalid network ownership record");
                remove_journal(path).await;
            }
            Ok(None)
        }
    }
}

async fn remove_matching_journal(path: &Path, pid: u32, start_ticks: u64) {
    match read_journal(path, false).await {
        Ok(Some(journal)) if journal.pid == pid && journal.start_ticks == start_ticks => {
            remove_journal(path).await;
        }
        Err(error) => {
            tracing::warn!(?path, %error, "Failed to check finished network ownership record")
        }
        _ => {}
    }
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

fn foreign_namespace_abandoned(core: Identity, manager: Option<Identity>) -> bool {
    core.dead_or_self() && manager.is_none_or(Identity::dead_or_self)
}

impl Journal {
    fn obsolete(&self, boot: &str, namespace: u64) -> bool {
        let core = Identity {
            pid: self.pid,
            start_ticks: self.start_ticks,
        };
        self.boot != boot
            || (self.namespace != namespace && foreign_namespace_abandoned(core, self.manager))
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
        Self::find_in(home, child, journal_paths(home))
    }

    fn find_in(home: &Path, child: Option<u32>, paths: Vec<PathBuf>) -> Option<Self> {
        paths.into_iter().find_map(|path| {
            let bytes = std::fs::read(path).ok()?;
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

pub(crate) async fn leftover_lines_without_record(home: &Path) -> Option<Vec<String>> {
    if RouteOwnership::has_usable_record(home).await {
        return None;
    }
    match scan_leftovers(9000, 32768, "2022", "sing-tun").await {
        Ok(super::route_netlink::LeftoverProof::Owned(remains)) => Some(remains.lines),
        _ => None,
    }
}

pub(crate) async fn scan_leftovers(
    first_priority: u64,
    fallback_priority: u64,
    table: &str,
    tun: &str,
) -> AppResult<super::route_netlink::LeftoverProof> {
    let first = u32::try_from(first_priority)
        .map_err(|_| AppError::message("ROUTING_INSPECTION_FAILED: invalid first rule priority"))?;
    let fallback = u32::try_from(fallback_priority).map_err(|_| {
        AppError::message("ROUTING_INSPECTION_FAILED: invalid fallback rule priority")
    })?;
    let table_number = table
        .parse::<u32>()
        .map_err(|_| AppError::message("ROUTING_INSPECTION_FAILED: invalid routing table"))?;
    let tun = tun.to_string();
    tokio::task::spawn_blocking(move || {
        let facts = super::route_netlink::collect_facts(&tun)?;
        Ok(super::route_netlink::prove_leftovers(
            &facts,
            first,
            fallback,
            table_number,
            &tun,
        ))
    })
    .await
    .map_err(|error| AppError::message(format!("ROUTING_INSPECTION_FAILED: {error}")))?
    .map_err(|error: io::Error| AppError::context("ROUTING_INSPECTION_FAILED", error))
}

pub(crate) async fn delete_leftovers(
    remains: super::route_netlink::LeftoverRemains,
    tun: &str,
) -> AppResult<()> {
    let tun = tun.to_owned();
    let gone = tokio::task::spawn_blocking(move || {
        remains.delete()?;
        Ok::<_, io::Error>(remains.gone(&super::route_netlink::collect_facts(&tun)?))
    })
    .await
    .map_err(|error| AppError::message(format!("ROUTE_CLEANUP_FAILED: {error}")))?
    .map_err(|error| AppError::context("ROUTE_CLEANUP_FAILED", error))?;
    if !gone {
        return Err(AppError::message(
            "LEFTOVER_RULES_STILL_PRESENT: not all leftover network rules could be removed",
        ));
    }
    Ok(())
}

pub struct RouteOwnership {
    ip: Option<PathBuf>,
    before: BTreeSet<Vec<String>>,
    added: Mutex<Option<BTreeSet<Vec<String>>>>,
    native_before: BTreeSet<Vec<u8>>,
    native_added: Mutex<Option<BTreeSet<Vec<u8>>>>,
    native_before_v6: Option<BTreeSet<Vec<u8>>>,
    native_added_v6: Mutex<Option<BTreeSet<Vec<u8>>>>,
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
            native_before_v6: None,
            native_added_v6: Mutex::new(None),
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
        if !owner.nft_required {
            owner.native_before_v6 = native_rules_v6().await;
        }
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
        let current_v6 = if self.native_before_v6.is_some() {
            native_rules_v6().await
        } else {
            None
        };
        self.capture_native(&current, current_v6.as_ref());
        *self.added.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(after.difference(&self.before).cloned().collect());
        if self.nft_required {
            let handle = nft_handle().await?;
            *self.nft_handle.lock().unwrap_or_else(|e| e.into_inner()) = handle;
        }
        Ok(())
    }

    fn capture_native(&self, current: &BTreeSet<Vec<u8>>, current_v6: Option<&BTreeSet<Vec<u8>>>) {
        *self.native_added.lock().unwrap_or_else(|e| e.into_inner()) = Some(
            current
                .difference(&self.native_before)
                .filter(|rule| self.selected_native(rule))
                .cloned()
                .collect(),
        );
        if let (Some(before), Some(current)) = (&self.native_before_v6, current_v6) {
            let first = u32::try_from(self.first_priority).unwrap_or(u32::MAX);
            let added = current
                .difference(before)
                .filter(|rule| super::route_netlink::is_policy_v6_rule(rule, first))
                .cloned()
                .collect();
            *self
                .native_added_v6
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(added);
        }
    }

    fn journal(&self, pid: u32, ticks: u64, incomplete: bool) -> AppResult<Journal> {
        let (boot, namespace) = context()?;
        let manager_pid = std::process::id();
        Ok(Journal {
            boot,
            namespace,
            pid,
            start_ticks: ticks,
            manager: start_ticks(manager_pid).map(|start_ticks| Identity {
                pid: manager_pid,
                start_ticks,
            }),
            tun: self.tun.clone(),
            rules: if incomplete {
                BTreeSet::new()
            } else {
                self.added
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                    .unwrap_or_default()
            },
            nft_handle: if incomplete {
                None
            } else {
                *self.nft_handle.lock().unwrap_or_else(|e| e.into_inner())
            },
            native_rules: if incomplete {
                None
            } else {
                self.native_added
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
            },
            native_rules_v6: if incomplete {
                None
            } else {
                self.native_added_v6
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
            },
            incomplete,
            first_priority: self.first_priority,
            fallback_priority: self.fallback_priority,
            table: self.table.clone(),
        })
    }

    pub async fn begin(&self, pid: u32) -> AppResult<()> {
        // The readiness check reports an early exit together with the core's output.
        let Some(ticks) = start_ticks(pid) else {
            return Ok(());
        };
        *self.identity.lock().unwrap_or_else(|e| e.into_inner()) = Some((pid, ticks));
        write_journal(&self.journal(pid, ticks, true)?).await
    }

    pub async fn capture(&self, pid: u32) -> AppResult<()> {
        self.capture_memory().await?;
        let ticks = start_ticks(pid).ok_or_else(|| {
            AppError::message("CORE_EXITED: process disappeared before ownership recording")
        })?;
        *self.identity.lock().unwrap_or_else(|e| e.into_inner()) = Some((pid, ticks));
        write_journal(&self.journal(pid, ticks, false)?).await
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
        let mut delete: BTreeSet<Vec<u8>> = if let Some(recorded) = recorded {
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
        let recorded_v6 = self
            .native_added_v6
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(recorded) = recorded_v6.filter(|rules| !rules.is_empty()) {
            if let Some(current) = native_rules_v6().await {
                delete.extend(current.intersection(&recorded).cloned());
            }
        }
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
        if let Some((pid, ticks)) = identity {
            for path in journal_paths(&super::singbox::get_sing_box_home()) {
                remove_matching_journal(&path, pid, ticks).await;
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
        let table = super::route_netlink::table(rule);
        let action = rule.get(7).copied();
        if self.nft_required && priority == 1 {
            return action == Some(1);
        }
        if priority == self.fallback_priority {
            return action == Some(1) && table.to_string() == self.table;
        }
        // The core uses only part of the reserved range. Keep other additions
        // made during startup out of the snapshot, even when startup fails.
        match (priority.checked_sub(self.first_priority), action) {
            (Some(0 | 1 | 3), Some(1)) => table.to_string() == self.table,
            (Some(2), Some(1)) => table == 254,
            (Some(0 | 2), Some(2)) | (Some(2 | 10), Some(3)) => table == 0,
            _ => false,
        }
    }

    async fn recover_journal(path: &Path, journal: Journal) -> AppResult<()> {
        let (boot, namespace) = context()?;
        if journal.obsolete(&boot, namespace) {
            remove_journal(path).await;
            return Ok(());
        }
        if namespace != journal.namespace {
            return Err(AppError::message(
                "NETWORK_RESOURCES_IN_USE: the recorded core or network namespace is still active",
            ));
        }
        // The previous manager may have just died and sent PDEATHSIG to its core.
        // Give that exact process a bounded chance to finish graceful cleanup.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while start_ticks(journal.pid) == Some(journal.start_ticks)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if start_ticks(journal.pid) == Some(journal.start_ticks)
            || std::path::Path::new("/sys/class/net")
                .join(&journal.tun)
                .exists()
        {
            return Err(AppError::message(
                "NETWORK_RESOURCES_IN_USE: the recorded core or network namespace is still active",
            ));
        }
        if journal.incomplete {
            if let super::route_netlink::LeftoverProof::Owned(remains) = scan_leftovers(
                journal.first_priority,
                journal.fallback_priority,
                &journal.table,
                &journal.tun,
            )
            .await?
            {
                delete_leftovers(remains, &journal.tun).await?;
            }
            remove_matching_journal(path, journal.pid, journal.start_ticks).await;
            return Ok(());
        }
        let owner = Self {
            ip: find_command(&command_search_dirs(), "ip"),
            before: BTreeSet::new(),
            added: Mutex::new(Some(journal.rules)),
            native_before: BTreeSet::new(),
            native_added: Mutex::new(journal.native_rules),
            native_before_v6: None,
            native_added_v6: Mutex::new(journal.native_rules_v6),
            first_priority: journal.first_priority,
            fallback_priority: journal.fallback_priority,
            table: journal.table,
            tun: journal.tun,
            nft_required: journal.nft_handle.is_some(),
            nft_handle: Mutex::new(journal.nft_handle),
            // Recovery processes each file separately, even for the same PID.
            identity: Mutex::new(None),
        };
        owner.cleanup().await?;
        remove_matching_journal(path, journal.pid, journal.start_ticks).await;
        Ok(())
    }

    pub async fn has_usable_record(home: &Path) -> bool {
        Self::has_usable_record_in(&journal_paths(home)).await
    }

    async fn has_usable_record_in(paths: &[PathBuf]) -> bool {
        let Ok((boot, namespace)) = context() else {
            return true;
        };
        for path in paths {
            match read_journal(path, false).await {
                Ok(Some(journal)) if !journal.obsolete(&boot, namespace) => return true,
                Ok(_) => {}
                Err(_) => return true,
            }
        }
        false
    }

    async fn recover_paths(paths: &[PathBuf]) -> AppResult<()> {
        let mut first_error = None;
        for path in paths {
            match read_journal(path, true).await {
                Ok(Some(journal)) => {
                    if let Err(error) = Self::recover_journal(path, journal).await {
                        first_error.get_or_insert(error);
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub async fn recover() -> AppResult<()> {
        let paths = journal_paths(&super::singbox::get_sing_box_home());
        Self::recover_paths(&paths).await
    }
}

async fn native_rules() -> AppResult<BTreeSet<Vec<u8>>> {
    tokio::task::spawn_blocking(super::route_netlink::rules)
        .await
        .map_err(|e| AppError::message(format!("ROUTING_INSPECTION_FAILED: {e}")))?
        .map_err(|e| AppError::context("ROUTING_INSPECTION_FAILED", e))
}

async fn native_rules_v6() -> Option<BTreeSet<Vec<u8>>> {
    match tokio::task::spawn_blocking(|| super::route_netlink::rules_family(libc::AF_INET6 as u8))
        .await
    {
        Ok(Ok(rules)) => return Some(rules),
        Ok(Err(error)) => tracing::debug!(%error, "Unable to inspect IPv6 policy rules"),
        Err(error) => tracing::warn!(%error, "Unable to inspect IPv6 policy rules"),
    }
    None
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
pub(crate) mod tests {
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
    async fn a_record_with_missing_proc_metadata_does_not_hide_the_next_core() {
        let (home, mut child, mut record) = test_core("two-records", false);
        // An exited, unreaped child still has a pidfd but no network namespace link.
        let mut exited = std::process::Command::new("/bin/true").spawn().unwrap();
        let handle = tokio::io::unix::AsyncFd::new(pidfd(exited.id()).unwrap()).unwrap();
        let _ready = handle.readable().await.unwrap();
        let first = home.join("old.json");
        record["pid"] = exited.id().into();
        fs::write(&first, record.to_string()).unwrap();
        let found = LeftoverCore::find_in(&home, None, vec![first, home.join(JOURNAL_NAME)]);
        exited.wait().unwrap();
        assert_eq!(found.map(|core| core.pid()), child.id());
        child.kill().await.unwrap();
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

    pub(crate) fn owner() -> RouteOwnership {
        RouteOwnership {
            ip: Some("ip".into()),
            before: BTreeSet::new(),
            added: Mutex::new(None),
            native_before: BTreeSet::new(),
            native_added: Mutex::new(None),
            native_before_v6: None,
            native_added_v6: Mutex::new(None),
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

    #[test]
    fn failed_activation_selects_only_new_core_rules_even_with_a_foreign_addition() {
        let mut owner = owner();
        let preexisting =
            hex::decode("02000000fc0000010000000008000f00e60700000800060029230000").unwrap();
        owner.native_before.insert(preexisting.clone());
        owner.native_before_v6 = Some(BTreeSet::new());
        // A newer kernel may report an extra attribute on a rule we saw appear.
        let core = hex::decode("02000000000000030000000008000600322300000800630000000000").unwrap();
        let foreign =
            hex::decode("02002000fe00000100000000080006002d23000008000200c000024d").unwrap();
        let v6 = hex::decode("0a000000000000070000000008000f000000000008000e00ffffffff05001500000000000800060028230000").unwrap();
        let mut foreign_v6 = v6.clone();
        foreign_v6[7] = 8;
        let current = BTreeSet::from([preexisting, core.clone(), foreign]);
        let current_v6 = BTreeSet::from([v6.clone(), foreign_v6]);

        let early = owner.journal(123, 456, true).unwrap();
        assert!(
            early.incomplete && early.native_rules.is_none() && early.native_rules_v6.is_none()
        );
        owner.capture_native(&current, Some(&current_v6));
        let complete = owner.journal(123, 456, false).unwrap();
        let complete: Journal =
            serde_json::from_slice(&serde_json::to_vec(&complete).unwrap()).unwrap();
        assert!(!complete.incomplete);
        assert_eq!(complete.native_rules, Some(BTreeSet::from([core])));
        assert_eq!(complete.native_rules_v6, Some(BTreeSet::from([v6])));
    }

    #[test]
    fn ipv6_ownership_requires_two_snapshots_and_a_new_rule() {
        let v6 = BTreeSet::from([hex::decode("0a00000000000007000000000800060028230000").unwrap()]);
        let mut owner = owner();
        owner.capture_native(&BTreeSet::new(), Some(&v6));
        assert!(owner.native_added_v6.lock().unwrap().is_none());
        owner.native_before_v6 = Some(v6.clone());
        owner.capture_native(&BTreeSet::new(), None);
        assert!(owner.native_added_v6.lock().unwrap().is_none());
        owner.capture_native(&BTreeSet::new(), Some(&v6));
        assert_eq!(
            *owner.native_added_v6.lock().unwrap(),
            Some(BTreeSet::new())
        );
    }

    #[test]
    fn both_locations_are_considered_and_old_records_are_complete() {
        let data = Path::new("/home/miao/.miao").join(JOURNAL_NAME);
        let runtime = Path::new("/run/miao").join(JOURNAL_NAME);
        assert_eq!(
            journal_paths_for(false, data.clone(), runtime.clone()),
            vec![data.clone(), runtime]
        );
        assert_eq!(
            journal_paths_for(false, data.clone(), data.clone()),
            vec![data]
        );

        let old = br#"{"boot":"b","namespace":7,"pid":8,"start_ticks":9,"tun":"sing-tun","rules":[],"nft_handle":null,"first_priority":9000,"fallback_priority":32768,"table":"2022"}"#;
        let old: Journal = serde_json::from_slice(old).unwrap();
        assert!(!old.incomplete);
        assert!(old.native_rules.is_none());
        assert!(old.native_rules_v6.is_none());
        assert!(old.manager.is_none());

        let incomplete = serde_json::json!({
            "boot":"b","namespace":7,"pid":8,"start_ticks":9,"tun":"sing-tun",
            "rules":[],"nft_handle":null,"first_priority":9000,"fallback_priority":32768,
            "table":"2022","incomplete":true
        });
        let parsed: Journal = serde_json::from_value(incomplete).unwrap();
        assert!(parsed.incomplete);
    }

    #[tokio::test]
    async fn an_embedded_instance_ignores_the_record_of_a_standalone_one() {
        let (home, mut child, mut record) = test_core("embedded", false);
        let data = home.join(JOURNAL_NAME);
        let runtime = home.join("runtime").join(JOURNAL_NAME);
        let standalone = journal_paths_for(false, data.clone(), runtime.clone());
        let embedded = journal_paths_for(true, data.clone(), runtime);

        assert!(LeftoverCore::find_in(&home, None, standalone.clone()).is_some());
        assert!(LeftoverCore::find_in(&home, None, embedded.clone()).is_none());

        // A live core in another namespace is refused at once.
        record["namespace"] = (context().unwrap().1 + 1).into();
        fs::write(&data, record.to_string()).unwrap();
        assert!(RouteOwnership::has_usable_record_in(&standalone).await);
        assert!(!RouteOwnership::has_usable_record_in(&embedded).await);
        let refused = RouteOwnership::recover_paths(&standalone)
            .await
            .unwrap_err();
        assert!(refused.to_string().contains("NETWORK_RESOURCES_IN_USE"));
        RouteOwnership::recover_paths(&embedded).await.unwrap();

        // Once that core is dead, only its own instance may consume the record.
        child.kill().await.unwrap();
        RouteOwnership::recover_paths(&embedded).await.unwrap();
        assert!(data.exists());
        RouteOwnership::recover_paths(&standalone).await.unwrap();
        assert!(!data.exists());
        fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn records_in_both_places_are_processed_and_corrupt_files_do_not_block() {
        let directory =
            std::env::temp_dir().join(format!("miao-journal-recover-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let first = directory.join("data-network-ownership.json");
        let second = directory.join("runtime-network-ownership.json");
        let corrupt = directory.join("corrupt-network-ownership.json");
        let record = serde_json::json!({
            "boot":"previous-boot","namespace":1,"pid":2,"start_ticks":3,
            "tun":"sing-tun","rules":[],"nft_handle":null,
            "first_priority":9000,"fallback_priority":32768,"table":"2022",
        });
        fs::write(&first, record.to_string()).unwrap();
        fs::write(&second, record.to_string()).unwrap();
        fs::write(&corrupt, br#"{"boot":"truncated"#).unwrap();

        assert!(read_journal(&corrupt, false).await.unwrap().is_none());
        assert!(corrupt.exists());
        RouteOwnership::recover_paths(&[first.clone(), second.clone(), corrupt.clone()])
            .await
            .unwrap();

        assert!(!first.exists());
        assert!(!second.exists());
        assert!(!corrupt.exists());
        fs::write(&corrupt, "").unwrap();
        RouteOwnership::recover_paths(std::slice::from_ref(&corrupt))
            .await
            .unwrap();
        assert!(!corrupt.exists());
        assert!(
            RouteOwnership::recover_paths(std::slice::from_ref(&directory))
                .await
                .is_err()
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn failure_to_remove_a_stale_record_is_only_a_warning() {
        let directory =
            std::env::temp_dir().join(format!("miao-journal-stale-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let pid = std::process::id();
        let mut previous = owner().journal(pid, 1, true).unwrap();
        previous.boot = "previous".into();
        // Removing a directory as a file fails even when tests run as root.
        RouteOwnership::recover_journal(&directory, previous)
            .await
            .unwrap();
        let mut other = owner().journal(pid, 1, true).unwrap();
        other.namespace += 1;
        RouteOwnership::recover_journal(&directory, other)
            .await
            .unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[tokio::test]
    async fn another_namespace_is_abandoned_only_after_core_and_manager_exit() {
        let mut core = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut manager = Command::new("sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let core_identity = Identity {
            pid: core.id().unwrap(),
            start_ticks: start_ticks(core.id().unwrap()).unwrap(),
        };
        let manager_identity = Identity {
            pid: manager.id().unwrap(),
            start_ticks: start_ticks(manager.id().unwrap()).unwrap(),
        };
        let mut journal = owner()
            .journal(core_identity.pid, core_identity.start_ticks, true)
            .unwrap();
        journal.manager = Some(manager_identity);
        let (boot, namespace) = context().unwrap();
        journal.namespace = namespace + 1;
        assert!(!journal.obsolete(&boot, namespace));
        assert!(!foreign_namespace_abandoned(
            core_identity,
            Some(manager_identity)
        ));
        core.kill().await.unwrap();
        core.wait().await.unwrap();
        assert!(!journal.obsolete(&boot, namespace));
        assert!(!foreign_namespace_abandoned(
            core_identity,
            Some(manager_identity)
        ));
        assert!(foreign_namespace_abandoned(core_identity, None));
        manager.kill().await.unwrap();
        manager.wait().await.unwrap();
        assert!(journal.obsolete(&boot, namespace));
        assert!(!journal.obsolete(&boot, journal.namespace));
        assert!(foreign_namespace_abandoned(
            core_identity,
            Some(manager_identity)
        ));
    }

    #[tokio::test]
    async fn data_write_failure_falls_back_to_the_runtime_record() {
        let directory =
            std::env::temp_dir().join(format!("miao-journal-fallback-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let blocking_file = directory.join("not-a-directory");
        fs::write(&blocking_file, "file").unwrap();
        let primary = blocking_file.join(JOURNAL_NAME);
        let runtime = directory.join("runtime").join(JOURNAL_NAME);

        write_journal_content(false, &primary, &runtime, "record")
            .await
            .unwrap();

        assert!(!primary.exists());
        assert_eq!(fs::read_to_string(&runtime).unwrap(), "record");
        assert!(read_journal(&primary, true).await.unwrap().is_none());
        let writable = directory.join("data").join(JOURNAL_NAME);
        write_journal_content(true, &writable, &runtime, "embedded")
            .await
            .unwrap();
        assert!(!writable.exists());
        assert_eq!(fs::read_to_string(&runtime).unwrap(), "embedded");
        write_journal_content(false, &writable, &runtime, "standalone")
            .await
            .unwrap();
        assert_eq!(fs::read_to_string(&writable).unwrap(), "standalone");
        fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn ownership_record_writes_are_owner_only_and_atomic() {
        let directory =
            std::env::temp_dir().join(format!("miao-journal-write-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join(JOURNAL_NAME);
        let temporary = directory.join("network-ownership.tmp");
        write_journal_file(&path, "first").await.unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);

        fs::write(&temporary, "interrupted write").unwrap();
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644)).unwrap();
        let pending = fs::metadata(&temporary).unwrap().ino();
        write_journal_file(&path, "second").await.unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "second");
        let finished = fs::metadata(&path).unwrap();
        assert_eq!(finished.ino(), pending);
        assert_eq!(finished.mode() & 0o777, 0o600);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        fs::remove_dir_all(directory).unwrap();
    }
}
