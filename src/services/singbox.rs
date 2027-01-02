use nix::sys::signal::{kill, Signal};
use nix::unistd::Pid;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::Instant;
use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, Duration};
use tracing::info;

use super::programs;
use super::routing::{self, EffectiveRouting, RuntimePhase};
use crate::error::{AppError, AppResult};
use crate::models::ProxyMode;
use crate::state::{AppState, SingBoxProcess};

#[cfg(target_arch = "x86_64")]
const SING_BOX_BINARY: &[u8] = include_bytes!("../../embedded/sing-box-amd64");

#[cfg(target_arch = "aarch64")]
const SING_BOX_BINARY: &[u8] = include_bytes!("../../embedded/sing-box-arm64");

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("Unsupported architecture: only x86_64 and aarch64 are supported. Please add support for your target architecture in embedded/ directory.");

const IP_RULE_BINARY: &[u8] = include_bytes!("../../embedded/geoip-cn.srs");
const SITE_RULE_BINARY: &[u8] = include_bytes!("../../embedded/geosite-geolocation-cn.srs");

#[cfg(test)]
static PREPARATION_ERROR_FOR_TEST: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
pub(crate) fn fail_preparation_for_test(fail: bool) {
    PREPARATION_ERROR_FOR_TEST.store(fail, Ordering::SeqCst);
}

#[cfg(test)]
fn preparation_error_for_test() -> AppResult<()> {
    if PREPARATION_ERROR_FOR_TEST.load(Ordering::SeqCst) {
        return Err(AppError::message("TEST_PREPARATION_FAILED"));
    }
    Ok(())
}

pub fn get_sing_box_home() -> PathBuf {
    crate::embedding::runtime_dir()
}

pub fn extract_sing_box() -> AppResult<PathBuf> {
    let sing_box_home = get_sing_box_home();
    if !sing_box_home.exists() {
        fs::create_dir_all(&sing_box_home)
            .map_err(|e| AppError::context("Failed to create sing-box home directory", e))?;
    }
    fs::set_permissions(&sing_box_home, fs::Permissions::from_mode(0o700))?;

    let sing_box_path = sing_box_home.join("sing-box");
    let ip_rule_path = sing_box_home.join("chinaip.srs");
    let site_rule_path = sing_box_home.join("chinasite.srs");

    // Serialise extraction; rename replaces an old executable without truncating
    // an inode that a running sing-box process may still be using.
    static EXTRACTION_LOCK: Mutex<()> = Mutex::new(());
    let _guard = EXTRACTION_LOCK
        .lock()
        .map_err(|_| AppError::message("Core extraction lock poisoned"))?;
    sync_embedded_file(&sing_box_path, SING_BOX_BINARY, 0o755)?;
    sync_embedded_file(&ip_rule_path, IP_RULE_BINARY, 0o644)?;
    sync_embedded_file(&site_rule_path, SITE_RULE_BINARY, 0o644)?;
    let dashboard_dir = sing_box_home.join("dashboard");
    if !dashboard_dir.exists() {
        fs::create_dir_all(&dashboard_dir)
            .map_err(|e| AppError::context("Failed to create sing-box dashboard directory", e))?;
    }

    Ok(sing_box_home)
}

fn sync_embedded_file(path: &std::path::Path, bytes: &[u8], mode: u32) -> AppResult<()> {
    let matches = match fs::read(path) {
        Ok(existing) => Sha256::digest(&existing) == Sha256::digest(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(AppError::context("Failed to read embedded runtime file", e)),
    };
    if matches {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        return Ok(());
    }
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| AppError::message("System clock precedes Unix epoch"))?
        .as_nanos();
    let temporary = path.with_extension(format!("{}.{nonce}.new", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(|e| AppError::context("Failed to create embedded runtime file", e))?;
    let result = (|| -> AppResult<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(|e| AppError::context("Failed to replace embedded runtime file", e))?;
    info!(file = ?path, "Updated embedded runtime file");
    Ok(())
}

/// 在停止运行中的实例前验证 sing-box 配置，避免不必要的服务中断
pub async fn validate_sing_box_config() -> AppResult<()> {
    let _ = extract_sing_box()?;
    let sing_box_home = get_sing_box_home();
    let sing_box_path = sing_box_home.join("sing-box");
    let config_path = sing_box_home.join("config.json");

    let output = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::process::Command::new(&sing_box_path)
            .current_dir(&sing_box_home)
            .env_remove("DISABLE_NFTABLES")
            .kill_on_drop(true)
            .arg("check")
            .arg("-c")
            .arg(&config_path)
            .output(),
    )
    .await
    .map_err(|_| AppError::message("CONFIG_CHECK_TIMEOUT: sing-box check exceeded 10 seconds"))?
    .map_err(|e| AppError::context("Failed to run sing-box config check", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::message(format!(
            "Config validation failed: {}",
            stderr.trim()
        )));
    }

    Ok(())
}

/// 判断 sing-box 是否仍在运行。
///
/// try_wait 回收子进程；保留退出句柄，交给生命周期锁下的清理收回防火墙规则。
pub async fn sing_box_is_running(state: &Arc<AppState>) -> bool {
    running_child(state).await.is_some()
}

pub async fn running_child(state: &AppState) -> Option<(u32, Instant)> {
    let mut lock = state.sing_process.lock().await;
    let process = lock.as_mut()?;
    matches!(process.child.try_wait(), Ok(None)).then_some((process.pid, process.started_at))
}

#[cfg(test)]
fn startup_output_details(stdout: &[u8], stderr: &[u8]) -> String {
    let stdout = String::from_utf8_lossy(stdout);
    let stderr = String::from_utf8_lossy(stderr);
    let stdout = stdout.trim();
    let stderr = stderr.trim();

    match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => String::new(),
        (true, false) => stderr.to_string(),
        (false, true) => stdout.to_string(),
        (false, false) => format!("stderr: {stderr}\nstdout: {stdout}"),
    }
}

#[derive(Default)]
pub struct ChildOutput {
    tail: Mutex<VecDeque<u8>>,
    started: AtomicBool,
}

impl ChildOutput {
    fn append(&self, bytes: &[u8]) {
        let mut tail = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        tail.extend(bytes);
        let excess = tail.len().saturating_sub(64 * 1024);
        tail.drain(..excess);
        if String::from_utf8_lossy(tail.make_contiguous()).contains("sing-box started (") {
            self.started.store(true, Ordering::SeqCst);
        }
    }
    pub fn text(&self) -> String {
        let mut tail = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        String::from_utf8_lossy(tail.make_contiguous())
            .trim()
            .to_string()
    }
}

fn capture_child_output(
    child: &mut tokio::process::Child,
    observer: Option<programs::Sender>,
) -> Arc<ChildOutput> {
    let output = Arc::new(ChildOutput::default());
    let (sender, mut receiver) = tokio::sync::mpsc::channel::<bytes::Bytes>(32);
    tokio::spawn(async move {
        let mut destination = io::stderr();
        while let Some(bytes) = receiver.recv().await {
            let _ = destination.write_all(&bytes).await;
        }
    });
    fn capture(
        reader: impl tokio::io::AsyncRead + Unpin + Send + 'static,
        output: Arc<ChildOutput>,
        sender: tokio::sync::mpsc::Sender<bytes::Bytes>,
        observer: Option<programs::Sender>,
        stderr: bool,
    ) {
        tokio::spawn(async move {
            let mut reader = reader;
            let mut bytes = [0u8; 4096];
            let mut gap = false;
            loop {
                match reader.read(&mut bytes).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => {
                        output.append(&bytes[..count]);
                        let bytes = bytes::Bytes::copy_from_slice(&bytes[..count]);
                        if let Some(tx) = &observer {
                            gap = tx
                                .try_send(programs::Chunk {
                                    stderr,
                                    gap,
                                    bytes: bytes.clone(),
                                })
                                .is_err();
                        }
                        let _ = sender.try_send(bytes);
                    }
                }
            }
        });
    }
    if let Some(stdout) = child.stdout.take() {
        capture(
            stdout,
            output.clone(),
            sender.clone(),
            observer.clone(),
            false,
        );
    }
    if let Some(stderr) = child.stderr.take() {
        capture(stderr, output.clone(), sender, observer, true);
    }
    output
}

pub async fn start_sing_internal(state: &Arc<AppState>, epoch: u64) -> AppResult<()> {
    let mode = state.config.read().await.mode;
    start_sing_with_mode(state, mode, epoch).await
}

pub(super) async fn start_sing_with_mode(
    state: &Arc<AppState>,
    mode: ProxyMode,
    epoch: u64,
) -> AppResult<()> {
    let _lifecycle = state.sing_lifecycle.lock().await;
    start_locked(state, mode, epoch).await
}

pub(crate) async fn start_locked(
    state: &Arc<AppState>,
    mode: ProxyMode,
    epoch: u64,
) -> AppResult<()> {
    let _ = extract_sing_box()?;
    if sing_box_is_running(state).await {
        return Err(AppError::AlreadyRunning);
    }
    let mut epoch = epoch;
    let mut status_plan = None;
    let result = async {
        if let Some(error) = stop_locked(state).await {
            return Err(AppError::message(error));
        }
        let (mut config, mut plan, prepared_epoch) = routing::read_plan().await?;
        epoch = prepared_epoch;
        status_plan = Some(plan.clone());
        routing::check_current(state, epoch)?;
        #[cfg(test)]
        preparation_error_for_test()?;
        super::openwrt_dns::recover_stale(&get_sing_box_home()).await?;
        let dns_intent = crate::models::Config {
            mode: if config["inbounds"]
                .as_array()
                .is_some_and(|inbounds| inbounds.iter().any(|i| i["tag"] == "dns-in"))
            {
                crate::models::ProxyMode::Global
            } else {
                crate::models::ProxyMode::Pool
            },
            ..Default::default()
        };
        let dns_plan = super::openwrt_dns::preflight(&dns_intent).await?;
        if plan.effective != EffectiveRouting::None {
            super::openwrt::check_net_admin()?;
            if !super::openwrt::tun_available()? {
                return Err(AppError::message(
                    "TUN_UNAVAILABLE: host preparation is required before activation",
                ));
            }
        }
        for attempt in 0..2 {
            routing::check_current(state, epoch)?;
            routing::status_with_epoch(
                state,
                RuntimePhase::Starting,
                Some(plan.clone()),
                None,
                Some(epoch),
            );
            routing::cancellable(state, epoch, validate_sing_box_config()).await?;
            routing::check_current(state, epoch)?;
            let tun = config["inbounds"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|inbound| inbound["type"] == "tun")
                .and_then(|inbound| inbound["interface_name"].as_str())
                .unwrap_or("sing-tun");
            let routes = super::route_cleanup::RouteOwnership::before(&config, &plan).await?;
            super::firewall::Fw3Rules::cleanup_stale().await?;
            let firewall = super::firewall::Fw3Rules::install(&plan, tun).await?;
            if let Err(error) = routing::check_current(state, epoch) {
                if let Some(firewall) = firewall {
                    let _ = firewall.cleanup().await;
                }
                return Err(error);
            }
            let mut command = tokio::process::Command::new(get_sing_box_home().join("sing-box"));
            command
                .current_dir(get_sing_box_home())
                .env_remove("DISABLE_NFTABLES")
                .kill_on_drop(true)
                .arg("run")
                .arg("-c")
                .arg(get_sing_box_home().join("config.json"))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            // A dead manager must not leave an unmanaged core routing the host.
            let parent_pid = std::process::id() as nix::libc::pid_t;
            unsafe {
                command.pre_exec(move || {
                    if nix::libc::prctl(nix::libc::PR_SET_PDEATHSIG, nix::libc::SIGTERM) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if nix::libc::getppid() != parent_pid {
                        return Err(std::io::Error::other("Miao exited before core spawn"));
                    }
                    Ok(())
                });
            }
            let mut child = match command.spawn() {
                Ok(child) => child,
                Err(error) => {
                    if let Some(firewall) = firewall {
                        let _ = firewall.cleanup().await;
                    }
                    return Err(AppError::context("Failed to spawn sing-box", error));
                }
            };
            let pid = child
                .id()
                .ok_or_else(|| AppError::message("sing-box PID unavailable"))?;
            let output = capture_child_output(&mut child, state.programs.start(mode));
            *state.sing_process.lock().await = Some(SingBoxProcess {
                child,
                pid,
                started_at: Instant::now(),
                firewall: firewall.clone(),
                routes: routes.clone(),
                dns: None,
                sub_direct: super::sub_direct::Inbound::of(&config),
                output: output.clone(),
            });
            if let Some(routes) = &routes {
                routes.begin(pid).await?;
            }
            // Also monitor a core retained after a DNS rollback failure.
            watch_child(state, epoch, pid);
            match wait_for_ready(state, &config, &plan, epoch, pid, &output).await {
                Ok(()) => {
                    if let Some(routes) = &routes {
                        routes.capture(pid).await?;
                    }
                    if let Some(dns_plan) = dns_plan.clone() {
                        let lease = super::openwrt_dns::DnsLease::prepare(dns_plan, pid).await?;
                        if let Some(process) = state.sing_process.lock().await.as_mut() {
                            process.dns = Some(lease.clone());
                        }
                        routing::check_current(state, epoch)?;
                        lease.activate(state, epoch).await?;
                        state.runtime_status.lock().unwrap_or_else(|e| e.into_inner()).dns = Some(super::openwrt_dns::DnsStatus {
                            phase: "active", message: "dnsmasq 公网查询已自动接入代理 DNS".into(),
                        });
                    }
                    routing::check_current(state, epoch)?;
                    if plan.effective == EffectiveRouting::Nftables {
                        routing::remember_nft_rules(true);
                    }
                    if let Some(firewall) = firewall {
                        firewall.watch();
                    }
                    routing::status(state, RuntimePhase::Ready, Some(plan.clone()), None);
                    return Ok(());
                }
                Err(error) => {
                    if let Some(cleanup_error) = stop_locked(state).await {
                        return Err(AppError::message(format!(
                            "ROUTE_CLEANUP_FAILED: unable to clean failed activation: {cleanup_error}"
                        )));
                    }
                    let details = output.text();
                    if attempt == 0
                        && plan.effective == EffectiveRouting::Nftables
                        && known_nft_failure(&details)
                        && routing::is_current(state, epoch)
                    {
                        routing::remember_nft_rules(false);
                        plan.effective = EffectiveRouting::PolicyRoute;
                        plan.reason = Some(
                            "内核不支持启动所需 nftables 规则，已自动适配为策略路由"
                                .into(),
                        );
                        status_plan = Some(plan.clone());
                        routing::apply(&mut config, &plan)?;
                        routing::write_config(&config, &plan, epoch).await?;
                        continue;
                    }
                    return Err(error);
                }
            }
        }
        Err(AppError::message(
            "START_FAILED: routing fallback exhausted",
        ))
    }
    .await;
    if let Err(error) = &result {
        let cleanup = stop_locked(state).await;
        if routing::is_current(state, epoch) {
            routing::status(
                state,
                if sing_box_is_running(state).await {
                    RuntimePhase::Ready
                } else {
                    RuntimePhase::Failed
                },
                status_plan,
                Some(match cleanup {
                    Some(cleanup) => format!("{error}; cleanup failed: {cleanup}"),
                    None => error.to_string(),
                }),
            );
        }
    }
    result
}

pub(super) fn strip_ansi(text: &str) -> std::borrow::Cow<'_, str> {
    static ANSI: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]").expect("valid ANSI regex")
    });
    ANSI.replace_all(text, "")
}

fn useful_core_line(output: &str, include_error: bool) -> Option<String> {
    let stripped = strip_ansi(output);
    let lines = stripped
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();

    let crash = lines.iter().find_map(|line| {
        line.find("panic:")
            .or_else(|| line.find("fatal error:"))
            .map(|start| &line[start..])
    });
    let line = if let Some(crash) = crash {
        crash
    } else {
        let mut keys = vec!["FATAL", "PANIC", "SIGSEGV"];
        if include_error {
            keys.push("ERROR");
        }
        lines.iter().rev().find_map(|line| {
            let upper = line.to_ascii_uppercase();
            keys.iter()
                .filter_map(|key| upper.find(key))
                .min()
                .map(|start| &line[start..])
        })?
    };

    let mut useful = line.trim().to_string();
    if let Ok(prefix) = regex::Regex::new(r"^(?:FATAL|PANIC|ERROR)(?:\[[^\]]*\])?\s*:?\s*") {
        useful = prefix.replace(&useful, "").into_owned();
    }
    (!useful.is_empty()).then(|| useful.chars().take(300).collect())
}

fn signal_name(signal: i32) -> Option<&'static str> {
    match signal {
        1 => Some("SIGHUP"),
        2 => Some("SIGINT"),
        3 => Some("SIGQUIT"),
        6 => Some("SIGABRT"),
        9 => Some("SIGKILL"),
        11 => Some("SIGSEGV"),
        13 => Some("SIGPIPE"),
        15 => Some("SIGTERM"),
        _ => None,
    }
}

fn exit_status_text(exit: &std::process::ExitStatus) -> String {
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(exit) {
        return match signal_name(signal) {
            Some(name) => format!("signal {signal} ({name})"),
            None => format!("signal {signal}"),
        };
    }
    match exit.code() {
        Some(code) => format!("code {code}"),
        None => "unknown exit".to_string(),
    }
}

fn append_useful_line(mut reason: String, output: &str, include_error: bool) -> String {
    if let Some(line) = useful_core_line(output, include_error) {
        reason.push_str(": ");
        reason.push_str(&line);
    }
    reason
}

fn startup_exit_error(exit: &std::process::ExitStatus, output: &str) -> String {
    #[cfg(unix)]
    if std::os::unix::process::ExitStatusExt::signal(exit).is_some() {
        return append_useful_line(
            format!(
                "sing-box exited during startup with {}",
                exit_status_text(exit)
            ),
            output,
            true,
        );
    }
    append_useful_line(
        format!(
            "sing-box exited during startup with code {}",
            exit.code().unwrap_or(-1)
        ),
        output,
        true,
    )
}

fn core_exit_error(
    exit: &std::process::ExitStatus,
    output: &str,
    cleanup_errors: &[String],
) -> String {
    let mut reason = append_useful_line(
        format!("CORE_EXITED: {}", exit_status_text(exit)),
        output,
        false,
    );
    if !cleanup_errors.is_empty() {
        reason.push_str(&format!(
            "; network cleanup failed: {}",
            cleanup_errors.join("; ")
        ));
    }
    reason
}

fn known_nft_failure(details: &str) -> bool {
    (details.contains("auto-redirect: missing nftables support")
        || details.contains("setup nftables"))
        && [
            "invalid argument",
            "operation not supported",
            "protocol not supported",
            "no such file or directory",
        ]
        .iter()
        .any(|message| details.contains(message))
}

fn ready_timeout_error(output: &str) -> String {
    let detail = useful_core_line(output, true)
        .map(|line| format!(": {line}"))
        .unwrap_or_default();
    format!("READY_TIMEOUT: core data plane did not become ready within 8 seconds{detail}")
}

async fn wait_for_ready(
    state: &Arc<AppState>,
    config: &serde_json::Value,
    plan: &routing::RoutingPlan,
    epoch: u64,
    pid: u32,
    output: &ChildOutput,
) -> AppResult<()> {
    let controller = config["experimental"]["clash_api"]["external_controller"]
        .as_str()
        .unwrap_or("127.0.0.1:6262");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(250))
        .build()?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let socks = config["inbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|inbound| inbound["tag"] == "socks-in");
    let mut consecutive = 0;
    let mut route_checked = plan.effective != EffectiveRouting::PolicyRoute;
    loop {
        routing::check_current(state, epoch)?;
        {
            let mut slot = state.sing_process.lock().await;
            let process = slot
                .as_mut()
                .filter(|process| process.pid == pid)
                .ok_or_else(|| AppError::message("START_CANCELLED: child process replaced"))?;
            if let Some(exit) = process.child.try_wait()? {
                drop(slot);
                sleep(Duration::from_millis(25)).await;
                return Err(AppError::message(startup_exit_error(&exit, &output.text())));
            }
        }
        let started = output.started.load(Ordering::SeqCst);
        let api_ready = started
            && client
                .get(format!("http://{controller}/version"))
                .send()
                .await
                .is_ok_and(|response| response.status().is_success());
        let mut tun_ready = true;
        for inbound in config["inbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|inbound| inbound["type"] == "tun")
        {
            let name = inbound["interface_name"].as_str().unwrap_or("sing-tun");
            tun_ready &= std::path::Path::new("/sys/class/net").join(name).exists();
            if started && !route_checked {
                if let Some(ip) =
                    super::openwrt::find_command(&super::openwrt::command_search_dirs(), "ip")
                {
                    let route = super::openwrt::command_output(
                        &ip,
                        &["-4", "route", "get", "198.19.255.254"],
                        Duration::from_secs(2),
                    )
                    .await?;
                    route_checked = route.status.success()
                        && String::from_utf8_lossy(&route.stdout)
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .windows(2)
                            .any(|pair| pair == ["dev", name]);
                } else {
                    route_checked = true;
                } // The core's post-start receipt remains required.
            }
        }
        let socks_ready = if let Some(socks) = socks {
            let host = match socks["listen"].as_str().unwrap_or("127.0.0.1") {
                "0.0.0.0" => "127.0.0.1",
                "::" => "::1",
                host => host,
            };
            tokio::time::timeout(
                Duration::from_millis(150),
                tokio::net::TcpStream::connect((
                    host,
                    socks["listen_port"].as_u64().unwrap_or(1080) as u16,
                )),
            )
            .await
            .is_ok_and(|result| result.is_ok())
        } else {
            false
        };
        if api_ready && tun_ready && route_checked && socks_ready {
            consecutive += 1;
            if consecutive >= 2 {
                return Ok(());
            }
        } else {
            consecutive = 0;
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(AppError::message(ready_timeout_error(&output.text())));
        }
        sleep(Duration::from_millis(75)).await;
    }
}

fn watch_child(state: &Arc<AppState>, _epoch: u64, pid: u32) {
    let state = Arc::downgrade(state);
    tokio::spawn(async move {
        loop {
            sleep(Duration::from_millis(500)).await;
            let Some(state) = state.upgrade() else {
                break;
            };
            let Ok(_lifecycle) = state.sing_lifecycle.try_lock() else {
                continue;
            };
            let mut slot = state.sing_process.lock().await;
            let Some(process) = slot.as_mut().filter(|process| process.pid == pid) else {
                break;
            };
            if let Ok(Some(exit)) = process.child.try_wait() {
                let process = slot.take().unwrap();
                drop(slot);
                let mut cleanup_errors = Vec::new();
                if let Some(dns) = process.dns {
                    match dns.restore().await {
                        Ok(()) => {
                            state
                                .runtime_status
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .dns = Some(super::openwrt_dns::DnsStatus {
                                phase: "restored",
                                message: "核心退出，已恢复系统 DNS".into(),
                            })
                        }
                        Err(error) => {
                            state
                                .runtime_status
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .dns = Some(super::openwrt_dns::DnsStatus {
                                phase: "failed",
                                message: error.to_string(),
                            });
                            cleanup_errors.push(error.to_string());
                        }
                    }
                }
                if let Some(firewall) = process.firewall {
                    if let Err(error) = firewall.cleanup().await {
                        cleanup_errors.push(error.to_string());
                    }
                }
                if let Some(routes) = process.routes {
                    if let Err(error) = routes.cleanup().await {
                        tracing::error!(%error, "Failed to clean core network resources");
                        cleanup_errors.push(error.to_string());
                    }
                }
                if !state.shutting_down.load(Ordering::SeqCst)
                    && state
                        .runtime_status
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .phase
                        == RuntimePhase::Ready
                {
                    let reason = core_exit_error(&exit, &process.output.text(), &cleanup_errors);
                    #[cfg(unix)]
                    let signal = std::os::unix::process::ExitStatusExt::signal(&exit);
                    #[cfg(not(unix))]
                    let signal = None;
                    super::supervisor::note_unexpected_exit(&state, signal, reason.clone());
                    routing::status(&state, RuntimePhase::Failed, None, Some(reason));
                }
                break;
            }
        }
    });
}

pub async fn stop_sing_internal(state: &Arc<AppState>) -> AppResult<()> {
    let epoch = state.runtime_epoch.load(Ordering::SeqCst);
    let _lifecycle = state.sing_lifecycle.lock().await;
    let mut error = stop_locked(state).await;
    if error.is_none() {
        error = super::openwrt_dns::recover_stale(&get_sing_box_home())
            .await
            .err()
            .map(|e| e.to_string());
    }
    if error.is_none() {
        error = super::route_cleanup::RouteOwnership::recover()
            .await
            .err()
            .map(|error| error.to_string());
    }
    if error.is_none() {
        error = super::firewall::Fw3Rules::cleanup_stale()
            .await
            .err()
            .map(|error| error.to_string());
    }
    if routing::is_current(state, epoch) {
        routing::status(
            state,
            if error.is_some() && sing_box_is_running(state).await {
                RuntimePhase::Ready
            } else if error.is_some() {
                RuntimePhase::Failed
            } else {
                RuntimePhase::Stopped
            },
            None,
            error.clone(),
        );
    }
    match error {
        Some(e) => Err(AppError::message(e)),
        None => Ok(()),
    }
}

pub(crate) async fn stop_locked(state: &Arc<AppState>) -> Option<String> {
    let mut failure = None;
    let dns = state
        .sing_process
        .lock()
        .await
        .as_ref()
        .and_then(|process| process.dns.clone());
    if let Some(dns) = dns {
        if let Err(e) = dns.restore().await {
            state
                .runtime_status
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .dns = Some(super::openwrt_dns::DnsStatus {
                phase: "failed",
                message: e.to_string(),
            });
            return Some(e.to_string());
        }
        state
            .runtime_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dns = Some(super::openwrt_dns::DnsStatus {
            phase: "restored",
            message: "已恢复系统 DNS".into(),
        });
    }
    let process = state.sing_process.lock().await.take();
    if let Some(mut process) = process {
        if process.child.try_wait().ok().flatten().is_none() {
            if let Some(pid) = process.child.id() {
                let _ = kill(Pid::from_raw(pid as i32), Signal::SIGTERM);
            }
            if tokio::time::timeout(Duration::from_secs(3), process.child.wait())
                .await
                .is_err()
            {
                let _ = process.child.start_kill();
                let _ = process.child.wait().await;
            }
        }
        if let Some(firewall) = process.firewall {
            if let Err(error) = firewall.cleanup().await {
                tracing::error!(%error, "Failed to clean core firewall resources");
                failure = Some(error.to_string());
            }
        }
        if let Some(routes) = process.routes {
            if let Err(error) = routes.cleanup().await {
                tracing::error!(%error, "Failed to clean core network resources");
                failure = Some(error.to_string());
            }
        }
    }
    failure
}

#[cfg(test)]
mod tests {
    use super::{
        exit_status_text, ready_timeout_error, startup_output_details, sync_embedded_file,
        useful_core_line,
    };

    #[test]
    fn only_unsupported_nftables_failures_allow_automatic_retry() {
        assert!(super::known_nft_failure(
            "auto-redirect: missing nftables support: netlink receive: invalid argument"
        ));
        assert!(super::known_nft_failure(
            "auto-redirect: setup nftables: operation not supported"
        ));
        assert!(!super::known_nft_failure(
            "auto-redirect: missing nftables support: operation not permitted"
        ));
        assert!(!super::known_nft_failure("decode config: invalid argument"));
        assert!(!super::known_nft_failure(
            "listen tcp: address already in use"
        ));
    }

    #[test]
    fn core_log_capture_is_bounded_and_remembers_the_start_receipt() {
        let output = super::ChildOutput::default();
        output.append(b"sing-box start");
        output.append(b"ed (0.01s)\n");
        output.append(&vec![b'x'; 100_000]);
        assert!(output.started.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(output.text().len(), 64 * 1024);
    }

    #[test]
    fn core_replacement_preserves_old_inode_and_updates_contents() {
        let dir = std::env::temp_dir().join(format!("miao-extraction-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("core");
        let old_link = dir.join("old-core");
        std::fs::write(&path, b"old").unwrap();
        let _ = std::fs::remove_file(&old_link);
        std::fs::hard_link(&path, &old_link).unwrap();
        sync_embedded_file(&path, b"new", 0o755).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(std::fs::read(&old_link).unwrap(), b"old");
        sync_embedded_file(&path, b"new", 0o755).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o755
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    fn exit_status(raw: i32) -> std::process::ExitStatus {
        std::os::unix::process::ExitStatusExt::from_raw(raw)
    }

    #[test]
    fn core_reason_strips_colour_timestamp_and_uses_the_last_fatal_line() {
        let output = "+0000 2025-01-01 00:00:00 INFO started\n+0000 2025-01-01 00:00:01 \x1b[31mFATAL[0000]\x1b[0m listen tcp: address already in use\nordinary shutdown line\n";
        assert_eq!(
            useful_core_line(output, false).as_deref(),
            Some("listen tcp: address already in use")
        );
    }

    #[test]
    fn core_reason_reports_panic_and_empty_output_truthfully() {
        assert_eq!(
            useful_core_line(
                "goroutine 1\npanic: runtime error: invalid memory address\n",
                false
            ),
            Some("panic: runtime error: invalid memory address".to_string())
        );
        assert_eq!(useful_core_line("INFO only\n", false), None);
        assert_eq!(useful_core_line("", false), None);
    }

    #[cfg(unix)]
    #[test]
    fn core_reason_reports_signals_by_name() {
        let status = exit_status(9);
        assert!(exit_status_text(&status).contains("signal 9 (SIGKILL)"));
    }

    #[test]
    fn core_reason_limits_multibyte_text_to_300_characters_on_a_boundary() {
        let long = "核心配置错误".repeat(60);
        let line = useful_core_line(&format!("ERROR {long}"), true).unwrap();
        assert_eq!(line.chars().count(), 300);
        assert_eq!(line, "核心配置错误".repeat(50));
    }

    #[test]
    fn core_reason_avoids_connection_errors_and_prefers_the_first_go_crash_line() {
        let output = "ERROR connection: download: i/o timeout\npanic: runtime error: index out of range\ngoroutine 3\n[signal SIGSEGV: segmentation violation]\n";
        assert_eq!(
            useful_core_line(output, false).as_deref(),
            Some("panic: runtime error: index out of range")
        );
        assert_eq!(
            useful_core_line("ERROR connection: download: i/o timeout\n", true).as_deref(),
            Some("connection: download: i/o timeout")
        );
        assert_eq!(
            useful_core_line("ERROR connection: download: i/o timeout\n", false),
            None
        );
    }

    #[test]
    fn core_reason_unicode_before_a_keyword_cannot_shift_the_offset() {
        assert_eq!(
            useful_core_line("ßŉ prefix FATAL bad configuration", false).as_deref(),
            Some("bad configuration")
        );
        assert_eq!(
            useful_core_line("ßŉ prefix ERROR bad configuration", true).as_deref(),
            Some("bad configuration")
        );
    }

    #[test]
    fn ready_timeout_uses_only_the_useful_core_line() {
        let raw_noise = "INFO noise\n".repeat(1000);
        let reason = ready_timeout_error(&format!(
            "{raw_noise}+0000 \x1b[31mERROR\x1b[0m listen tcp: address already in use\n"
        ));
        assert_eq!(
            reason,
            "READY_TIMEOUT: core data plane did not become ready within 8 seconds: listen tcp: address already in use"
        );
        assert_eq!(
            ready_timeout_error(&raw_noise),
            "READY_TIMEOUT: core data plane did not become ready within 8 seconds"
        );
    }

    #[test]
    fn startup_output_details_prefers_stderr() {
        assert_eq!(
            startup_output_details(b"", b"listen tcp 0.0.0.0:50000: address already in use\n"),
            "listen tcp 0.0.0.0:50000: address already in use"
        );
    }

    #[test]
    fn startup_output_details_preserves_both_streams() {
        assert_eq!(
            startup_output_details(b"startup context\n", b"fatal error\n"),
            "stderr: fatal error\nstdout: startup context"
        );
    }

    #[tokio::test]
    async fn a_core_that_exits_before_it_is_recorded_reports_its_own_error() {
        let state = crate::test_support::app_state(Default::default());
        let mut child = tokio::process::Command::new("sh")
            .args([
                "-c",
                "echo 'FATAL[0000] listen tcp: address already in use' >&2; exit 1",
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let output = super::capture_child_output(&mut child, None);
        let pid = crate::test_support::set_child(&state, child).await;
        // Wait for the exit without reaping it, then for the output reader.
        tokio::task::spawn_blocking(move || {
            use nix::libc::{siginfo_t, waitid, P_PID, WEXITED, WNOWAIT};
            let mut info: siginfo_t = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { waitid(P_PID, pid, &mut info, WEXITED | WNOWAIT) },
                0
            );
        })
        .await
        .unwrap();
        while !output.text().contains("in use") {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }

        let routes = crate::services::route_cleanup::tests::owner();
        routes.begin(pid).await.unwrap();
        let plan = crate::services::routing::RoutingPlan {
            requested: crate::models::TunRouting::Auto,
            effective: super::EffectiveRouting::Nftables,
            reason: None,
            lan_interfaces: Vec::new(),
        };
        let error = super::wait_for_ready(&state, &serde_json::json!({}), &plan, 0, pid, &output)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "sing-box exited during startup with code 1: listen tcp: address already in use"
        );
    }

    #[tokio::test]
    async fn unreadable_prepared_config_is_recorded_as_failed() {
        let _lock = crate::test_support::runtime_dir_lock().lock().await;
        let state = crate::test_support::app_state(crate::models::Config::default());
        let epoch = state
            .runtime_epoch
            .load(std::sync::atomic::Ordering::SeqCst);
        super::routing::status_with_epoch(
            &state,
            super::RuntimePhase::Preparing,
            None,
            None,
            Some(epoch),
        );
        for name in ["config.json", "routing.json"] {
            let _ = std::fs::remove_file(super::get_sing_box_home().join(name));
        }

        let result = super::start_locked(&state, crate::models::ProxyMode::Pool, epoch).await;

        let error = result.unwrap_err().to_string();
        let runtime = state
            .runtime_status
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        assert_eq!(runtime.phase, super::RuntimePhase::Failed);
        assert_eq!(runtime.error.as_deref(), Some(error.as_str()));
    }

    #[tokio::test]
    async fn superseded_start_leaves_the_newer_state_untouched() {
        let _lock = crate::test_support::runtime_dir_lock().lock().await;
        let state = crate::test_support::app_state(crate::models::Config::default());
        let epoch = state
            .runtime_epoch
            .load(std::sync::atomic::Ordering::SeqCst);
        crate::test_support::write_pool_runtime_plan(epoch).await;
        let newer_epoch = super::routing::supersede(&state);
        super::routing::status_with_epoch(
            &state,
            super::RuntimePhase::Starting,
            None,
            None,
            Some(newer_epoch),
        );

        let result = super::start_locked(&state, crate::models::ProxyMode::Pool, epoch).await;

        assert!(result.unwrap_err().to_string().contains("START_CANCELLED"));
        let runtime = state
            .runtime_status
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        assert_eq!(runtime.phase, super::RuntimePhase::Starting);
        assert_eq!(runtime.phase_epoch, Some(newer_epoch));
        assert_eq!(runtime.error, None);
    }

    #[tokio::test]
    async fn already_running_leaves_phase_and_error_untouched() {
        let _lock = crate::test_support::runtime_dir_lock().lock().await;
        let state = crate::test_support::app_state(crate::models::Config::default());
        let epoch = state
            .runtime_epoch
            .load(std::sync::atomic::Ordering::SeqCst);
        crate::test_support::fake_core(&state).await;
        super::routing::status(
            &state,
            super::RuntimePhase::Failed,
            None,
            Some("existing error".into()),
        );

        let result = super::start_locked(&state, crate::models::ProxyMode::Pool, epoch).await;

        assert!(matches!(
            result,
            Err(crate::error::AppError::AlreadyRunning)
        ));
        let runtime = state
            .runtime_status
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        assert_eq!(runtime.phase, super::RuntimePhase::Failed);
        assert_eq!(runtime.error.as_deref(), Some("existing error"));
        assert!(super::stop_locked(&state).await.is_none());
    }
}
