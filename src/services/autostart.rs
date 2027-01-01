use std::{
    collections::BTreeMap,
    ffi::CString,
    fs,
    future::Future,
    io::Write,
    os::unix::ffi::OsStrExt,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use serde::Serialize;
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::sync::Mutex;
use tokio::io::AsyncReadExt;

use crate::error::{AppError, AppResult};
use crate::paths;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
const OUTPUT_LIMIT: usize = 64 * 1024;
const SYSTEMD_SERVICE: &str = "/etc/systemd/system/miao.service";
const OPENWRT_SERVICE: &str = "/etc/init.d/miao";
const OWNER_PREFIX: &str = "# Managed by Miao. Remove with: miao service uninstall. SHA256:";
static OPERATION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub type RunnerFuture = Pin<Box<dyn Future<Output = AppResult<CommandResult>> + Send>>;

pub trait CommandRunner: Send + Sync {
    fn run(&self, program: &str, args: &[&str], timeout: Duration) -> RunnerFuture;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandResult {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl CommandResult {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    #[cfg(test)]
    pub fn exit(code: i32, stdout: &str, stderr: &str) -> Self {
        Self {
            code: Some(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).trim().to_string()
    }
}

pub struct SystemRunner;

async fn read_bounded(mut reader: impl AsyncReadExt + Unpin) -> Vec<u8> {
    let mut output = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                let remaining = OUTPUT_LIMIT.saturating_sub(output.len());
                if remaining > 0 {
                    output.extend_from_slice(&buffer[..count.min(remaining)]);
                }
            }
        }
    }
    output
}

async fn run_system_command(
    program: String,
    args: Vec<String>,
    timeout: Duration,
) -> AppResult<CommandResult> {
    use std::os::unix::process::CommandExt;

    let mut command = tokio::process::Command::new(&program);
    command
        .args(&args)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    command.as_std_mut().process_group(0);
    let mut child = command
        .spawn()
        .map_err(|error| AppError::context(format!("无法执行 {program}"), error))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::message("无法读取标准输出"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AppError::message("无法读取标准错误"))?;
    let waited = tokio::time::timeout(timeout, async {
        tokio::join!(child.wait(), read_bounded(stdout), read_bounded(stderr))
    })
    .await;
    let (status, stdout, stderr) = waited.map_err(|_| {
        AppError::message(format!("{program} 超过 {} 秒没有结束", timeout.as_secs()))
    })?;
    let status = status.map_err(|error| AppError::context(format!("无法等待 {program}"), error))?;
    Ok(CommandResult {
        code: status.code(),
        stdout,
        stderr,
    })
}

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str], timeout: Duration) -> RunnerFuture {
        let program = program.to_owned();
        let args = args.iter().map(|value| (*value).to_owned()).collect();
        Box::pin(run_system_command(program, args, timeout))
    }
}

#[cfg(test)]
type FakeCommandHandler = dyn Fn(&str, &[String]) -> AppResult<CommandResult> + Send + Sync;

#[cfg(test)]
type CommandCall = (String, Vec<String>);

#[cfg(test)]
pub(crate) struct FakeRunner {
    handler: Arc<FakeCommandHandler>,
    calls: Arc<Mutex<Vec<CommandCall>>>,
}

#[cfg(test)]
impl FakeRunner {
    pub(crate) fn new(
        handler: impl Fn(&str, &[String]) -> AppResult<CommandResult> + Send + Sync + 'static,
    ) -> Self {
        Self {
            handler: Arc::new(handler),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub(crate) fn calls(&self) -> Vec<CommandCall> {
        self.calls
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

#[cfg(test)]
impl Clone for FakeRunner {
    fn clone(&self) -> Self {
        Self {
            handler: Arc::clone(&self.handler),
            calls: Arc::clone(&self.calls),
        }
    }
}

#[cfg(test)]
impl CommandRunner for FakeRunner {
    fn run(&self, program: &str, args: &[&str], _timeout: Duration) -> RunnerFuture {
        let program = program.to_owned();
        let args: Vec<String> = args.iter().map(|value| (*value).to_owned()).collect();
        let handler = Arc::clone(&self.handler);
        let calls = Arc::clone(&self.calls);
        Box::pin(async move {
            calls
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push((program.clone(), args.clone()));
            handler(&program, &args)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum InitKind {
    Systemd,
    Openwrt,
}

#[derive(Clone, Debug)]
struct InitSystem {
    kind: InitKind,
    systemctl: Option<PathBuf>,
}

#[derive(Clone)]
pub struct Context {
    pub(crate) root: PathBuf,
    pub(crate) runner: Arc<dyn CommandRunner>,
    pub(crate) binary: PathBuf,
    pub(crate) home: PathBuf,
    pub(crate) config: Option<PathBuf>,
    pub(crate) socks_listen: Option<String>,
    pub(crate) socks_port: Option<u16>,
    pub(crate) embedded: bool,
    pub(crate) process_id: u32,
}

fn executable_path(exe: &Path) -> PathBuf {
    let bytes = exe.as_os_str().as_bytes();
    PathBuf::from(std::ffi::OsStr::from_bytes(
        bytes.strip_suffix(b" (deleted)").unwrap_or(bytes),
    ))
}

impl Context {
    pub fn production(
        config: Option<PathBuf>,
        socks_listen: Option<String>,
        socks_port: Option<u16>,
        embedded: bool,
    ) -> Self {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/proc/self/exe"));
        let binary = executable_path(&exe);
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| PathBuf::from("/root"));
        Self {
            root: PathBuf::from("/"),
            runner: Arc::new(SystemRunner),
            binary,
            home,
            config,
            socks_listen,
            socks_port,
            embedded,
            process_id: std::process::id(),
        }
    }

    pub fn set_startup_arguments(
        &mut self,
        config: Option<PathBuf>,
        socks_listen: Option<String>,
        socks_port: Option<u16>,
    ) {
        self.config = config;
        self.socks_listen = socks_listen;
        self.socks_port = socks_port;
    }

    fn config_path(&self) -> PathBuf {
        config_for(self, &self.binary, &self.data_dir(), self.config.as_deref())
    }

    fn data_dir(&self) -> PathBuf {
        self.home.join(paths::DATA_DIR_NAME)
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Reason {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct ServiceError {
    pub reason: Reason,
    pub file: Option<PathBuf>,
    pub line: Option<usize>,
    pub refusal: bool,
}

impl ServiceError {
    fn refusal(code: &str, message: impl Into<String>) -> Self {
        Self {
            reason: Reason {
                code: code.into(),
                message: message.into(),
            },
            file: None,
            line: None,
            refusal: true,
        }
    }

    fn refusal_at(
        code: &str,
        message: impl Into<String>,
        file: impl Into<PathBuf>,
        line: Option<usize>,
    ) -> Self {
        let mut error = Self::refusal(code, message);
        error.file = Some(file.into());
        error.line = line;
        error
    }

    fn step(code: &str, step: &str, detail: impl Into<String>) -> Self {
        Self {
            reason: Reason {
                code: code.into(),
                message: format!("执行{step}失败：{}", detail.into()),
            },
            file: None,
            line: None,
            refusal: false,
        }
    }
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.reason.message)
    }
}

impl std::error::Error for ServiceError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StateName {
    Off,
    On,
    OtherProgram,
    Modified,
    Foreign,
    External,
}

#[derive(Clone, Debug, Serialize)]
pub struct Status {
    pub supported: bool,
    pub init: Option<InitKind>,
    pub state: StateName,
    pub running_as_service: bool,
    pub writable_by_others: bool,
    pub file: Option<String>,
    pub reason: Option<Reason>,
    #[serde(skip)]
    pub installed: bool,
    #[serde(skip)]
    pub enabled: bool,
    #[serde(skip)]
    pub service_pid: Option<u32>,
    #[serde(skip)]
    pub start_binary: Option<PathBuf>,
    #[serde(skip)]
    pub start_data_dir: Option<PathBuf>,
    #[serde(skip)]
    pub start_config: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Classification {
    Absent,
    Ours { body: String },
    Modified,
    Foreign,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StartCommand {
    binary: String,
    home: Option<String>,
    config: Option<String>,
    socks_listen: Option<String>,
    socks_port: Option<u16>,
}

fn host_path(root: &Path, logical: &Path) -> PathBuf {
    if root == Path::new("/") {
        return logical.to_path_buf();
    }
    if let Ok(relative) = logical.strip_prefix("/") {
        root.join(relative)
    } else {
        root.join(logical)
    }
}

fn logical_from_real(root: &Path, real: PathBuf) -> PathBuf {
    if root == Path::new("/") {
        return real;
    }
    if let Ok(relative) = real.strip_prefix(root) {
        let mut result = PathBuf::from("/");
        result.push(relative);
        result
    } else {
        real
    }
}

fn logical_metadata(ctx: &Context, logical: &Path) -> std::io::Result<fs::Metadata> {
    fs::metadata(host_path(&ctx.root, logical))
}

fn logical_symlink_metadata(ctx: &Context, logical: &Path) -> std::io::Result<fs::Metadata> {
    fs::symlink_metadata(host_path(&ctx.root, logical))
}

fn executable_exists(ctx: &Context, logical: &Path) -> bool {
    logical_metadata(ctx, logical)
        .map(|metadata| metadata.is_file() && metadata.mode() & 0o111 != 0)
        .unwrap_or(false)
}

fn detect_init(ctx: &Context) -> Option<InitSystem> {
    if host_path(&ctx.root, Path::new("/run/systemd/system")).is_dir() {
        let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).collect())
            .unwrap_or_default();
        for fallback in ["/bin", "/sbin", "/usr/bin", "/usr/sbin"] {
            let fallback = PathBuf::from(fallback);
            if !dirs.iter().any(|dir| dir == &fallback) {
                dirs.push(fallback);
            }
        }
        for dir in dirs {
            let candidate = if dir.is_absolute() {
                dir.join("systemctl")
            } else {
                PathBuf::from("/").join(dir).join("systemctl")
            };
            if executable_exists(ctx, &candidate) {
                return Some(InitSystem {
                    kind: InitKind::Systemd,
                    systemctl: Some(candidate),
                });
            }
        }
    }
    if host_path(&ctx.root, Path::new("/etc/rc.common")).is_file()
        && executable_exists(ctx, Path::new("/sbin/procd"))
    {
        return Some(InitSystem {
            kind: InitKind::Openwrt,
            systemctl: None,
        });
    }
    None
}

fn service_path(init: &InitSystem) -> &'static Path {
    match init.kind {
        InitKind::Systemd => Path::new(SYSTEMD_SERVICE),
        InitKind::Openwrt => Path::new(OPENWRT_SERVICE),
    }
}

fn valid_path_text(path: &Path) -> Option<&str> {
    let value = path.to_str()?;
    if value.is_empty() || value.chars().any(char::is_control) {
        None
    } else {
        Some(value)
    }
}

fn validate_paths(ctx: &Context, kind: InitKind) -> Result<(), ServiceError> {
    for (label, path) in [
        ("二进制文件", ctx.binary.as_path()),
        ("HOME", ctx.home.as_path()),
    ]
    .into_iter()
    .chain(
        ctx.config
            .as_deref()
            .map(|path| ("配置文件", path))
            .into_iter(),
    ) {
        let Some(value) = valid_path_text(path) else {
            return Err(ServiceError::refusal(
                "AUTOSTART_INVALID_PATH",
                format!(
                    "{label}路径 {} 不是 UTF-8 或含有控制字符，不能写入开机启动文件。",
                    path.display()
                ),
            ));
        };
        if !path.is_absolute() {
            return Err(ServiceError::refusal(
                "AUTOSTART_INVALID_PATH",
                format!("{label}路径 {value} 不是绝对路径，不能写入开机启动文件。"),
            ));
        }
    }
    if kind == InitKind::Systemd && ctx.binary.to_string_lossy().contains(['\'', '"', '\\']) {
        return Err(ServiceError::refusal(
            "AUTOSTART_INVALID_PATH",
            format!(
                "systemd 不支持二进制文件路径 {} 中的单引号 (')、双引号 (\") 或反斜杠 (\\)，请将文件移到不含这些字符的路径后再安装。",
                ctx.binary.display()
            ),
        ));
    }
    Ok(())
}

fn systemd_quote(value: &str) -> String {
    let mut quoted = String::from("\"");
    for character in value.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn command_arguments(ctx: &Context) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(config) = &ctx.config {
        args.push("--config".into());
        args.push(config.to_string_lossy().into_owned());
    }
    if let Some(listen) = &ctx.socks_listen {
        args.push("--socks-listen".into());
        args.push(listen.clone());
    }
    if let Some(port) = ctx.socks_port {
        args.push("--socks-port".into());
        args.push(port.to_string());
    }
    args
}

fn generate_systemd(ctx: &Context) -> String {
    let binary = ctx.binary.to_string_lossy();
    let home = ctx.home.to_string_lossy();
    let binary_dir = ctx
        .binary
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .to_string_lossy();
    let mut mounts = vec![binary_dir.into_owned(), home.clone().into_owned()];
    if let Some(config) = &ctx.config {
        if let Some(parent) = config.parent() {
            let parent = parent.to_string_lossy().into_owned();
            if !mounts.contains(&parent) {
                mounts.push(parent);
            }
        }
    }
    mounts.dedup();
    let mounts = mounts
        .iter()
        .map(|value| systemd_quote(value))
        .collect::<Vec<_>>()
        .join(" ");
    let environment = [
        systemd_quote(&format!("HOME={home}")),
        systemd_quote("NO_COLOR=1"),
    ]
    .join(" ");
    let mut exec = vec![systemd_quote(&binary)];
    exec.extend(
        command_arguments(ctx)
            .iter()
            .map(|value| systemd_quote(value).replace('$', "$$")),
    );
    // KillMode=process lets the core finish removing its rules on SIGTERM from PR_SET_PDEATHSIG.
    format!(
        "[Unit]\nDescription=Miao proxy manager\nAfter=network.target\nRequiresMountsFor={mounts}\nStartLimitIntervalSec=0\n\n[Service]\nType=simple\nEnvironment={environment}\nExecStart={}\nRestart=on-failure\nRestartSec=10\nRestartPreventExitStatus=75\nKillMode=process\nTimeoutStopSec=60\nOOMPolicy=continue\n\n[Install]\nWantedBy=multi-user.target\n",
        exec.join(" ")
    )
}

fn generate_openwrt(ctx: &Context) -> String {
    let binary = ctx.binary.to_string_lossy();
    let home = ctx.home.to_string_lossy();
    let mut command = vec![shell_quote(&binary)];
    command.extend(
        command_arguments(ctx)
            .iter()
            .map(|value| shell_quote(value)),
    );
    format!(
        "#!/bin/sh /etc/rc.common\n\nUSE_PROCD=1\nSTART=99\nSTOP=10\n\nstart_service() {{\n    procd_open_instance\n    procd_set_param command {}\n    procd_set_param env {} {}\n    procd_set_param respawn 3600 10 30\n    procd_set_param stdout 1\n    procd_set_param stderr 1\n    procd_set_param term_timeout 60\n    procd_close_instance\n}}\n",
        command.join(" "),
        shell_quote(&format!("HOME={home}")),
        shell_quote("NO_COLOR=1")
    )
}

fn generate_body(ctx: &Context, kind: InitKind) -> String {
    match kind {
        InitKind::Systemd => generate_systemd(ctx),
        InitKind::Openwrt => generate_openwrt(ctx),
    }
}

fn managed_content(body: &str) -> String {
    let digest = hex::encode(Sha256::digest(body.as_bytes()));
    let marker = format!("{OWNER_PREFIX}{digest}\n");
    if let Some(rest) = body.strip_prefix("#!") {
        if let Some((shebang, remainder)) = rest.split_once('\n') {
            return format!("#!{shebang}\n{marker}{remainder}");
        }
    }
    format!("{marker}{body}")
}

fn ownership(content: &str) -> Classification {
    let mut marker_hash = None;
    let mut body = String::new();
    for part in content.split_inclusive('\n') {
        let line = part.trim_end_matches(&['\r', '\n'][..]);
        if marker_hash.is_none() && line.starts_with(OWNER_PREFIX) {
            marker_hash = Some(line[OWNER_PREFIX.len()..].to_string());
        } else {
            body.push_str(part);
        }
    }
    let Some(hash) = marker_hash else {
        return Classification::Foreign;
    };
    if hash.len() != 64 || !hash.chars().all(|character| character.is_ascii_hexdigit()) {
        return Classification::Foreign;
    }
    if hex::encode(Sha256::digest(body.as_bytes())) == hash {
        Classification::Ours { body }
    } else {
        Classification::Modified
    }
}

fn classify(ctx: &Context, target: &Path) -> Classification {
    let real = host_path(&ctx.root, target);
    let metadata = match fs::symlink_metadata(&real) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Classification::Absent
        }
        Err(_) => return Classification::Foreign,
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Classification::Foreign;
    }
    match fs::read_to_string(&real) {
        Ok(content) => ownership(&content),
        Err(_) => Classification::Foreign,
    }
}

fn split_quoted(input: &str, systemd: bool) -> Option<Vec<String>> {
    let chars: Vec<char> = input.chars().collect();
    let mut result = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut single = false;
    let mut double = false;
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        if single {
            if character == '\'' {
                single = false;
            } else {
                current.push(character);
            }
            index += 1;
            continue;
        }
        if double {
            match character {
                '"' => double = false,
                '\\' => {
                    index += 1;
                    if index >= chars.len() {
                        return None;
                    }
                    current.push(chars[index]);
                }
                '%' if systemd && chars.get(index + 1) == Some(&'%') => {
                    current.push('%');
                    index += 1;
                }
                _ => current.push(character),
            }
            index += 1;
            continue;
        }
        if character.is_whitespace() {
            if started {
                result.push(std::mem::take(&mut current));
                started = false;
            }
            index += 1;
            continue;
        }
        started = true;
        match character {
            '\'' => single = true,
            '"' => double = true,
            '\\' => {
                index += 1;
                if index >= chars.len() {
                    return None;
                }
                current.push(chars[index]);
            }
            '%' if systemd && chars.get(index + 1) == Some(&'%') => {
                current.push('%');
                index += 1;
            }
            _ => current.push(character),
        }
        index += 1;
    }
    if single || double {
        return None;
    }
    if started {
        result.push(current);
    }
    Some(result)
}

fn parse_start_command(arguments: Vec<String>, home: Option<String>) -> Option<StartCommand> {
    let binary = arguments.first()?.clone();
    let mut config = None;
    let mut socks_listen = None;
    let mut socks_port = None;
    let mut index = 1;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--config" if index + 1 < arguments.len() => {
                config = Some(arguments[index + 1].clone());
                index += 2;
            }
            "--socks-listen" if index + 1 < arguments.len() => {
                socks_listen = Some(arguments[index + 1].clone());
                index += 2;
            }
            "--socks-port" if index + 1 < arguments.len() => {
                socks_port = arguments[index + 1].parse().ok();
                index += 2;
            }
            _ => index += 1,
        }
    }
    Some(StartCommand {
        binary,
        home,
        config,
        socks_listen,
        socks_port,
    })
}

fn parse_service(body: &str, kind: InitKind) -> Option<StartCommand> {
    match kind {
        InitKind::Systemd => {
            let mut exec = None;
            let mut home = None;
            for line in body.lines() {
                if let Some(value) = line.strip_prefix("ExecStart=") {
                    let mut words = split_quoted(value, true)?;
                    for argument in words.iter_mut().skip(1) {
                        *argument = argument.replace("$$", "$");
                    }
                    exec = Some(words);
                } else if let Some(value) = line.strip_prefix("Environment=") {
                    if let Some(values) = split_quoted(value, true) {
                        home = values
                            .iter()
                            .find_map(|entry| entry.strip_prefix("HOME=").map(str::to_string));
                    }
                }
            }
            parse_start_command(exec?, home)
        }
        InitKind::Openwrt => {
            let mut command = None;
            let mut home = None;
            for line in body.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("procd_set_param command") {
                    command = split_quoted(trimmed, false)
                        .and_then(|parts| parts.get(2..).map(<[_]>::to_vec));
                } else if trimmed.starts_with("procd_set_param env") {
                    if let Some(parts) = split_quoted(trimmed, false) {
                        home = parts
                            .iter()
                            .find_map(|entry| entry.strip_prefix("HOME=").map(str::to_string));
                    }
                }
            }
            parse_start_command(command?, home)
        }
    }
}

fn paths_match(command: &StartCommand, ctx: &Context) -> bool {
    command.binary == ctx.binary.to_string_lossy()
        && command.home.as_deref() == Some(ctx.home.to_string_lossy().as_ref())
        && command.config.as_deref()
            == ctx
                .config
                .as_ref()
                .map(|path| path.to_string_lossy())
                .as_deref()
}

fn desired_matches(command: &StartCommand, ctx: &Context) -> bool {
    paths_match(command, ctx)
        && command.socks_listen == ctx.socks_listen
        && command.socks_port == ctx.socks_port
}

fn whole_word(line: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    line.match_indices(needle).any(|(index, _)| {
        let before = line[..index].chars().next_back();
        let after = line[index + needle.len()..].chars().next();
        before.is_none_or(|ch| ch.is_whitespace() || "'\"=(;&|-@:+!".contains(ch))
            && after.is_none_or(|ch| ch.is_whitespace() || "'\";&|)<>".contains(ch))
    })
}

fn scan_file(ctx: &Context, logical: &Path, binary: &str) -> Option<(PathBuf, usize)> {
    let path = host_path(&ctx.root, logical);
    if !path.is_file() {
        return None;
    }
    let content = fs::read_to_string(path).ok()?;
    let unit = logical
        .parent()
        .is_some_and(|dir| dir.ends_with("systemd/system"));
    for (index, line) in content.lines().enumerate() {
        let line = line.trim_start();
        if line.starts_with('#') || (unit && line.starts_with(';')) {
            continue;
        }
        if whole_word(line, binary) {
            return Some((logical.to_path_buf(), index + 1));
        }
    }
    None
}

fn scan_external(ctx: &Context, target: &Path) -> Option<(PathBuf, usize)> {
    let binary = valid_path_text(&ctx.binary)?.to_string();
    let mut candidates = Vec::new();
    for (directory, suffix) in [
        ("/etc/systemd/system", Some(".service")),
        ("/lib/systemd/system", Some(".service")),
        ("/usr/lib/systemd/system", Some(".service")),
        ("/etc/init.d", None),
        ("/etc/cron.d", None),
    ] {
        let directory_path = Path::new(directory);
        if let Ok(entries) = fs::read_dir(host_path(&ctx.root, directory_path)) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if suffix.is_some_and(|suffix| !name.ends_with(suffix)) {
                    continue;
                }
                candidates.push(directory_path.join(name));
            }
        }
    }
    for file in [
        "/etc/rc.local",
        "/etc/crontab",
        "/var/spool/cron/root",
        "/var/spool/cron/crontabs/root",
        "/etc/crontabs/root",
    ] {
        candidates.push(PathBuf::from(file));
    }
    candidates.sort();
    candidates.dedup();
    candidates.into_iter().find_map(|candidate| {
        if candidate == target {
            None
        } else {
            scan_file(ctx, &candidate, &binary)
        }
    })
}

fn decode_mount_path(value: &str) -> String {
    value
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn canonical_logical(ctx: &Context, logical: &Path) -> PathBuf {
    let real = host_path(&ctx.root, logical);
    let root_real = ctx.root.canonicalize().unwrap_or_else(|_| ctx.root.clone());
    if let Ok(canonical) = real.canonicalize() {
        return logical_from_real(&root_real, canonical);
    }
    let mut ancestor = real.clone();
    let mut missing = Vec::new();
    while fs::symlink_metadata(&ancestor).is_err() {
        let Some(name) = ancestor.file_name().map(|name| name.to_os_string()) else {
            break;
        };
        missing.push(name);
        if !ancestor.pop() {
            break;
        }
    }
    let canonical = ancestor.canonicalize().unwrap_or(ancestor);
    let mut resolved = logical_from_real(&root_real, canonical);
    for name in missing.into_iter().rev() {
        resolved.push(name);
    }
    resolved
}

fn path_within(path: &Path, parent: &Path) -> bool {
    path == parent || path.starts_with(parent)
}

fn volatile_location(ctx: &Context, logical: &Path, openwrt: bool) -> Option<String> {
    let resolved = canonical_logical(ctx, logical);
    let mut fixed = vec!["/tmp", "/run", "/dev/shm"];
    if openwrt {
        fixed.push("/var");
    }
    for parent in fixed {
        if path_within(&resolved, Path::new(parent)) {
            return Some(parent.to_string());
        }
    }
    let mounts = fs::read_to_string(host_path(&ctx.root, Path::new("/proc/mounts"))).ok()?;
    let mut best: Option<(String, &str)> = None;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let Some(_device) = fields.next() else {
            continue;
        };
        let Some(mountpoint) = fields.next() else {
            continue;
        };
        let Some(filesystem) = fields.next() else {
            continue;
        };
        let mountpoint = decode_mount_path(mountpoint);
        if path_within(&resolved, Path::new(&mountpoint))
            && best
                .as_ref()
                .is_none_or(|(best_path, _)| mountpoint.len() >= best_path.len())
        {
            best = Some((mountpoint, filesystem));
        }
    }
    let (mountpoint, filesystem) = best?;
    (filesystem == "tmpfs" || filesystem == "ramfs").then(|| format!("{mountpoint} ({filesystem})"))
}

fn writable_by_others(ctx: &Context) -> bool {
    let mut current = Some(ctx.binary.as_path());
    while let Some(path) = current {
        if let Ok(metadata) = logical_symlink_metadata(ctx, path) {
            let mode = metadata.mode();
            if metadata.uid() != 0 || (mode & 0o022 != 0 && mode & 0o1000 == 0) {
                return true;
            }
        }
        current = path.parent();
    }
    false
}

fn selinux_label(ctx: &Context, logical: &Path) -> Option<String> {
    let real = host_path(&ctx.root, logical);
    let path = CString::new(real.as_os_str().as_bytes()).ok()?;
    let name = CString::new("security.selinux").ok()?;
    let size =
        unsafe { nix::libc::getxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
    if size > 0 {
        let mut value = vec![0_u8; size as usize];
        let read = unsafe {
            nix::libc::getxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
            )
        };
        if read > 0 {
            value.truncate(read as usize);
            if value.last() == Some(&0) {
                value.pop();
            }
            return Some(String::from_utf8_lossy(&value).into_owned());
        }
    }
    None
}

async fn selinux_refusal(ctx: &Context) -> Option<ServiceError> {
    let enforce = fs::read_to_string(host_path(&ctx.root, Path::new("/sys/fs/selinux/enforce")))
        .ok()
        .map(|value| value.trim() == "1")
        .unwrap_or(false);
    if !enforce {
        return None;
    }
    let mut label = selinux_label(ctx, &ctx.binary);
    if label.is_none() {
        let program = "stat".to_string();
        let binary = ctx.binary.to_string_lossy().into_owned();
        if let Ok(output) = ctx
            .runner
            .run(&program, &["-c", "%C", &binary], COMMAND_TIMEOUT)
            .await
        {
            if output.success() {
                label = Some(String::from_utf8_lossy(&output.stdout).trim().to_string());
            }
        }
    }
    let label = label?;
    let label_type = label.split(':').nth(2)?;
    if label_type.ends_with("_home_t") || matches!(label_type, "user_tmp_t" | "tmp_t") {
        return Some(ServiceError::refusal(
            "AUTOSTART_SELINUX_EXEC",
            format!(
                "SELinux 正在 enforcing，二进制文件 {} 的标签类型是 {label_type}，systemd 可能不能执行它；请移到 /usr/local/bin 并运行 restorecon。",
                ctx.binary.display()
            ),
        ));
    }
    None
}

async fn run_command(ctx: &Context, program: &Path, args: &[&str]) -> AppResult<CommandResult> {
    let timeout = if args.first() == Some(&"stop") {
        // Let the service manager wait for its full 60-second stop timeout.
        Duration::from_secs(75)
    } else {
        COMMAND_TIMEOUT
    };
    ctx.runner
        .run(&program.to_string_lossy(), args, timeout)
        .await
}

async fn run_systemctl(
    ctx: &Context,
    init: &InitSystem,
    args: &[&str],
) -> AppResult<CommandResult> {
    let Some(systemctl) = &init.systemctl else {
        return Err(AppError::message("systemctl 不可用"));
    };
    run_command(ctx, systemctl, args).await
}

fn systemd_show_values(output: &CommandResult) -> BTreeMap<String, String> {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

fn supported_init(ctx: &Context) -> Result<InitSystem, ServiceError> {
    if ctx.embedded {
        return Err(ServiceError::refusal(
            "AUTOSTART_EMBEDDED",
            "Miao 正嵌入在 iVnc 中运行，开机启动由宿主管理。",
        ));
    }
    detect_init(ctx).ok_or_else(|| {
        ServiceError::refusal(
            "AUTOSTART_UNSUPPORTED_INIT",
            "无法识别 systemd 或 OpenWrt procd，OpenRC、容器等环境需要自行启动 Miao。",
        )
    })
}

fn init_check_failed(error: impl std::fmt::Display) -> ServiceError {
    ServiceError::refusal(
        "AUTOSTART_INIT_CHECK_FAILED",
        format!("无法检查 miao.service 的 systemd 状态：{error}"),
    )
}

async fn systemd_service(
    ctx: &Context,
    init: &InitSystem,
    file: &Classification,
) -> (Option<u32>, Option<ServiceError>) {
    let output = run_systemctl(
        ctx,
        init,
        &[
            "show",
            "miao.service",
            "-p",
            "LoadState",
            "-p",
            "UnitFileState",
            "-p",
            "FragmentPath",
            "-p",
            "MainPID",
        ],
    )
    .await;
    let output = match output {
        Ok(output) => output,
        Err(error) => return (None, Some(init_check_failed(error))),
    };
    let values = systemd_show_values(&output);
    let property = |key: &str| values.get(key).map(String::as_str).unwrap_or_default();
    let fragment = property("FragmentPath");
    let load = property("LoadState");
    let pid = property("MainPID")
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 0);
    let conflict = if load == "masked"
        || matches!(property("UnitFileState"), "masked" | "masked-runtime")
        || fragment == "/dev/null"
    {
        let path = if fragment.is_empty() {
            SYSTEMD_SERVICE
        } else {
            fragment
        };
        Some(ServiceError::refusal_at(
            "AUTOSTART_MASKED_ELSEWHERE",
            format!("systemd 已屏蔽 {path}，请先解除屏蔽，Miao 不会改动它。"),
            path,
            None,
        ))
    } else if !fragment.is_empty() && fragment != SYSTEMD_SERVICE {
        Some(ServiceError::refusal_at(
            "AUTOSTART_LOADED_ELSEWHERE",
            format!("systemd 已从 {fragment} 加载 miao.service，Miao 不会改动它。"),
            fragment,
            None,
        ))
    } else if (!output.success() && load != "not-found") || load.is_empty() {
        Some(init_check_failed(output.stderr_text()))
    } else if fragment.is_empty()
        && (load == "loaded" || (pid.is_some() && *file != Classification::Absent))
    {
        Some(init_check_failed("无法确认服务文件的来源"))
    } else {
        None
    };
    (pid, conflict)
}

async fn procd_pid(ctx: &Context) -> Option<u32> {
    let output = run_command(
        ctx,
        Path::new("/bin/ubus"),
        &["call", "service", "list", "{\"name\":\"miao\"}"],
    )
    .await
    .ok()?;
    if !output.success() {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
    value
        .get("miao")?
        .get("instances")?
        .as_object()?
        .values()
        .find_map(|instance| {
            if instance.get("running").and_then(serde_json::Value::as_bool) == Some(false) {
                return None;
            }
            let pid = u32::try_from(instance.get("pid")?.as_u64()?).ok()?;
            (pid > 0).then_some(pid)
        })
}

struct ServiceInfo {
    init: InitSystem,
    file: Classification,
    pid: Option<u32>,
    conflict: Option<ServiceError>,
}

async fn inspect(ctx: &Context, init: InitSystem) -> ServiceInfo {
    let target = service_path(&init);
    let file = classify(ctx, target);
    let (pid, conflict) = match init.kind {
        InitKind::Systemd => systemd_service(ctx, &init, &file).await,
        InitKind::Openwrt => (procd_pid(ctx).await, None),
    };
    let conflict = match file {
        _ if conflict.as_ref().is_some_and(|error| error.file.is_some()) => conflict,
        Classification::Foreign => Some(ServiceError::refusal_at(
            "AUTOSTART_FOREIGN_FILE",
            format!(
                "{} 已存在且不是 Miao 管理的普通文件，未做任何更改。",
                target.display()
            ),
            target,
            None,
        )),
        Classification::Modified => Some(ServiceError::refusal_at(
            "AUTOSTART_MODIFIED_FILE",
            format!("{} 已被手工修改，未做任何更改。", target.display()),
            target,
            None,
        )),
        _ => conflict,
    };
    ServiceInfo {
        init,
        file,
        pid,
        conflict,
    }
}

async fn install_checks(ctx: &Context, init: &InitSystem) -> Result<(), ServiceError> {
    if let Some((file, line)) = scan_external(ctx, service_path(init)) {
        return Err(ServiceError::refusal_at(
            "AUTOSTART_EXTERNAL_START",
            format!(
                "{} 第 {line} 行已经会启动这个二进制文件，Miao 不会重复安装。",
                file.display()
            ),
            file,
            Some(line),
        ));
    }
    validate_paths(ctx, init.kind)?;
    if fs::read_link(host_path(&ctx.root, Path::new("/proc/self/exe")))
        .is_ok_and(|path| path.as_os_str().as_bytes().ends_with(b" (deleted)"))
    {
        return Err(ServiceError::refusal(
            "AUTOSTART_BINARY_REPLACED",
            format!(
                "正在运行的二进制文件 {} 已在磁盘上被替换，请先重启 Miao 再安装开机自动启动。",
                ctx.binary.display()
            ),
        ));
    }
    let data_dir = ctx.data_dir();
    for (code, label, path) in [
        (
            "AUTOSTART_VOLATILE_BINARY",
            "二进制文件",
            Some(ctx.binary.as_path()),
        ),
        (
            "AUTOSTART_VOLATILE_DATA",
            "数据目录",
            Some(data_dir.as_path()),
        ),
        (
            "AUTOSTART_VOLATILE_CONFIG",
            "配置文件",
            ctx.config.as_deref(),
        ),
    ] {
        let Some(path) = path else { continue };
        if let Some(location) = volatile_location(ctx, path, init.kind == InitKind::Openwrt) {
            let advice = if code == "AUTOSTART_VOLATILE_BINARY" {
                "（建议 /usr/local/bin）"
            } else {
                ""
            };
            return Err(ServiceError::refusal(
                code,
                format!(
                    "{label} {} 位于重启后会消失的 {location}，请先移到持久位置{advice}再安装。",
                    path.display()
                ),
            ));
        }
    }
    if let Some(error) = selinux_refusal(ctx).await {
        return Err(error);
    }
    Ok(())
}

fn write_bytes_atomic(
    ctx: &Context,
    logical: &Path,
    mode: u32,
    replace: bool,
    write: impl FnOnce(&mut fs::File) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let real = host_path(&ctx.root, logical);
    let parent = real
        .parent()
        .ok_or_else(|| std::io::Error::other("service file has no parent"))?;
    let sequence = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|time| time.as_nanos())
        .unwrap_or(0);
    let temp = parent.join(format!(
        ".{}.tmp.{}.{}",
        logical.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id(),
        sequence
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temp)?;
    let result = (|| {
        write(&mut file)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        drop(file);
        if replace {
            fs::rename(&temp, &real)?;
        } else {
            fs::hard_link(&temp, &real)?;
            fs::remove_file(&temp)?;
        }
        if let Ok(directory) = fs::File::open(parent) {
            let _ = directory.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn io_step(code: &str, step: &str, error: impl std::fmt::Display) -> ServiceError {
    ServiceError::step(code, step, error.to_string())
}

fn check_exit(output: CommandResult) -> AppResult<()> {
    if output.success() {
        return Ok(());
    }
    let detail = output.stderr_text();
    Err(AppError::message(match output.code {
        _ if !detail.is_empty() => detail,
        Some(code) => format!("退出码 {code}"),
        None => "命令被信号终止".into(),
    }))
}

async fn service_control(ctx: &Context, init: &InitSystem, action: &str) -> AppResult<()> {
    let output = match init.kind {
        InitKind::Systemd => run_systemctl(ctx, init, &[action, "miao.service"]).await?,
        InitKind::Openwrt => run_command(ctx, service_path(init), &[action]).await?,
    };
    check_exit(output)
}

async fn daemon_reload(ctx: &Context, init: &InitSystem) -> AppResult<()> {
    if init.kind == InitKind::Systemd {
        check_exit(run_systemctl(ctx, init, &["daemon-reload"]).await?)?;
    }
    Ok(())
}

async fn service_enabled(ctx: &Context, init: &InitSystem) -> AppResult<bool> {
    match init.kind {
        InitKind::Systemd => {
            let output = run_systemctl(ctx, init, &["is-enabled", "miao.service"]).await?;
            let state = String::from_utf8_lossy(&output.stdout);
            if state.trim() == "disabled" {
                return Ok(false);
            }
            let enabled = state.trim() == "enabled";
            check_exit(output)?;
            Ok(enabled)
        }
        InitKind::Openwrt => Ok(host_path(&ctx.root, Path::new("/etc/rc.d/S99miao")).exists()),
    }
}

struct PreviousFile {
    bytes: Vec<u8>,
    mode: u32,
    enabled: bool,
}

struct Installation {
    init: InitSystem,
    previous: Option<PreviousFile>,
    content: String,
}

fn unchanged(ctx: &Context, target: &Path, expected: &[u8]) -> Result<(), ServiceError> {
    let real = host_path(&ctx.root, target);
    if fs::symlink_metadata(&real).is_ok_and(|metadata| metadata.is_file())
        && fs::read(real).is_ok_and(|bytes| bytes == expected)
    {
        return Ok(());
    }
    Err(ServiceError::refusal_at(
        "AUTOSTART_MODIFIED_FILE",
        format!(
            "{} 在操作期间发生变化，Miao 不会覆盖或删除它。",
            target.display()
        ),
        target,
        None,
    ))
}

async fn restore_install(ctx: &Context, installation: &Installation) -> Result<(), String> {
    let init = &installation.init;
    let target = service_path(init);
    let check =
        || unchanged(ctx, target, installation.content.as_bytes()).map_err(|e| e.to_string());
    check()?;
    let mut problems = Vec::new();
    if let Err(error) = service_control(ctx, init, "disable").await {
        problems.push(format!("禁用服务失败：{error}"));
    }
    check()?;
    let file_result = match &installation.previous {
        Some(previous) => write_bytes_atomic(ctx, target, previous.mode, true, |file| {
            file.write_all(&previous.bytes)
        }),
        None => fs::remove_file(host_path(&ctx.root, target)),
    };
    if let Err(error) = file_result {
        problems.push(format!("无法恢复启动文件：{error}"));
    } else {
        if let Err(error) = daemon_reload(ctx, init).await {
            problems.push(format!("systemctl daemon-reload 失败：{error}"));
        }
        if installation
            .previous
            .as_ref()
            .is_some_and(|file| file.enabled)
        {
            if let Err(error) = service_control(ctx, init, "enable").await {
                problems.push(format!("无法恢复原来的启用状态：{error}"));
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("；"))
    }
}

async fn enable_install(ctx: &Context, init: &InitSystem) -> Result<(), ServiceError> {
    daemon_reload(ctx, init).await.map_err(|error| {
        io_step(
            "AUTOSTART_STEP_DAEMON_RELOAD",
            "systemctl daemon-reload",
            error,
        )
    })?;
    service_control(ctx, init, "enable")
        .await
        .map_err(|error| io_step("AUTOSTART_STEP_ENABLE", "启用服务", error))?;
    let enabled = service_enabled(ctx, init)
        .await
        .map_err(|error| io_step("AUTOSTART_STEP_VERIFY", "启用结果检查", error))?;
    if !enabled {
        return Err(ServiceError::step(
            "AUTOSTART_STEP_VERIFY",
            "启用结果检查",
            "服务未启用",
        ));
    }
    Ok(())
}

async fn install_locked(
    ctx: &Context,
    info: ServiceInfo,
    write: impl FnOnce(&mut fs::File, &[u8]) -> std::io::Result<()>,
) -> Result<Installation, ServiceError> {
    if let Some(error) = info.conflict {
        return Err(error);
    }
    let init = info.init;
    install_checks(ctx, &init).await?;
    let target = service_path(&init);
    let content = managed_content(&generate_body(ctx, init.kind));
    let mode = match init.kind {
        InitKind::Systemd => 0o644,
        InitKind::Openwrt => 0o755,
    };
    let previous = if let Classification::Ours { body } = info.file {
        let real = host_path(&ctx.root, target);
        let bytes = fs::read(&real)
            .map_err(|error| io_step("AUTOSTART_STEP_WRITE", "读取现有启动文件", error))?;
        if std::str::from_utf8(&bytes).map(ownership).ok() != Some(Classification::Ours { body }) {
            return Err(ServiceError::refusal_at(
                "AUTOSTART_MODIFIED_FILE",
                format!("{} 在安装前发生变化，Miao 不会覆盖它。", target.display()),
                target,
                None,
            ));
        }
        let mode = fs::metadata(&real)
            .map_err(|error| io_step("AUTOSTART_STEP_WRITE", "读取现有启动文件权限", error))?
            .mode()
            & 0o7777;
        let enabled = service_enabled(ctx, &init)
            .await
            .map_err(init_check_failed)?;
        unchanged(ctx, target, &bytes)?;
        Some(PreviousFile {
            bytes,
            mode,
            enabled,
        })
    } else {
        None
    };
    write_bytes_atomic(ctx, target, mode, previous.is_some(), |file| {
        write(file, content.as_bytes())
    })
    .map_err(|error| io_step("AUTOSTART_STEP_WRITE", "写入启动文件", error))?;

    let installation = Installation {
        init,
        previous,
        content,
    };
    if let Err(error) = enable_install(ctx, &installation.init).await {
        return Err(match restore_install(ctx, &installation).await {
            Ok(()) => error,
            Err(rollback) => ServiceError::step(
                "AUTOSTART_STEP_ROLLBACK",
                "失败恢复",
                format!("{}；{rollback}", error.reason.message),
            ),
        });
    }
    Ok(installation)
}

pub async fn install(ctx: &Context) -> Result<Status, ServiceError> {
    let _operation = OPERATION.lock().await;
    let info = inspect(ctx, supported_init(ctx)?).await;
    install_locked(ctx, info, fs::File::write_all).await?;
    Ok(status_locked(ctx).await)
}

async fn remove_locked(ctx: &Context, stop: bool) -> Result<bool, ServiceError> {
    let info = inspect(ctx, supported_init(ctx)?).await;
    if let Some(error) = info.conflict {
        return Err(error);
    }
    let Classification::Ours { body } = info.file else {
        return Ok(false);
    };
    let init = info.init;
    let target = service_path(&init);
    let expected = managed_content(&body);
    let check = || unchanged(ctx, target, expected.as_bytes());
    let enabled = service_enabled(ctx, &init)
        .await
        .map_err(init_check_failed)?;
    check()?;
    if stop && info.pid.is_some() {
        println!("服务正在运行，先停止它。其他方式启动的 Miao 不受影响。");
        service_control(ctx, &init, "stop")
            .await
            .map_err(|error| io_step("AUTOSTART_STEP_STOP", "停止服务", error))?;
        check()?;
    }
    if enabled {
        service_control(ctx, &init, "disable")
            .await
            .map_err(|error| io_step("AUTOSTART_STEP_DISABLE", "禁用服务", error))?;
        check()?;
    }
    fs::remove_file(host_path(&ctx.root, target))
        .map_err(|error| io_step("AUTOSTART_STEP_DELETE", "删除启动文件", error))?;
    if init.kind == InitKind::Systemd {
        daemon_reload(ctx, &init).await.map_err(|error| {
            io_step(
                "AUTOSTART_STEP_DAEMON_RELOAD",
                "systemctl daemon-reload",
                error,
            )
        })?;
        if let Ok(output) = run_systemctl(ctx, &init, &["is-failed", "miao.service"]).await {
            if output.success() {
                let _ = run_systemctl(ctx, &init, &["reset-failed", "miao.service"]).await;
            }
        }
    }
    Ok(true)
}

pub async fn remove(ctx: &Context) -> Result<Status, ServiceError> {
    let _operation = OPERATION.lock().await;
    remove_locked(ctx, false).await?;
    Ok(status_locked(ctx).await)
}

pub async fn status(ctx: &Context) -> Status {
    let _operation = OPERATION.lock().await;
    status_locked(ctx).await
}

async fn status_locked(ctx: &Context) -> Status {
    let init = match supported_init(ctx) {
        Ok(init) => init,
        Err(error) => {
            return Status {
                supported: false,
                init: None,
                state: StateName::Off,
                running_as_service: false,
                writable_by_others: false,
                file: None,
                reason: Some(error.reason),
                installed: false,
                enabled: false,
                service_pid: None,
                start_binary: None,
                start_data_dir: None,
                start_config: None,
            }
        }
    };
    let info = inspect(ctx, init).await;
    let target = service_path(&info.init);
    let installed = matches!(info.file, Classification::Ours { .. });
    let mut prevention = info.conflict;
    let enabled = if installed && prevention.is_none() {
        service_enabled(ctx, &info.init)
            .await
            .unwrap_or_else(|error| {
                prevention = Some(init_check_failed(error));
                false
            })
    } else {
        false
    };
    if prevention.is_none() {
        prevention = install_checks(ctx, &info.init).await.err();
    }
    let start = match &info.file {
        Classification::Ours { body } => parse_service(body, info.init.kind),
        _ => None,
    };
    let state = match prevention.as_ref().map(|error| error.reason.code.as_str()) {
        Some(
            "AUTOSTART_FOREIGN_FILE" | "AUTOSTART_LOADED_ELSEWHERE" | "AUTOSTART_MASKED_ELSEWHERE",
        ) => StateName::Foreign,
        Some("AUTOSTART_MODIFIED_FILE") => StateName::Modified,
        _ if enabled && start.as_ref().is_some_and(|start| paths_match(start, ctx)) => {
            StateName::On
        }
        _ if enabled => StateName::OtherProgram,
        Some("AUTOSTART_EXTERNAL_START") => StateName::External,
        _ => StateName::Off,
    };
    let file = match state {
        StateName::External | StateName::Foreign => prevention
            .as_ref()
            .and_then(|error| error.file.as_deref())
            .unwrap_or(target),
        _ => target,
    };
    Status {
        supported: true,
        init: Some(info.init.kind),
        state,
        running_as_service: info.pid == Some(ctx.process_id),
        writable_by_others: writable_by_others(ctx),
        file: Some(file.to_string_lossy().into_owned()),
        reason: prevention.map(|error| error.reason),
        installed,
        enabled,
        service_pid: info.pid,
        start_binary: start.as_ref().map(|start| PathBuf::from(&start.binary)),
        start_data_dir: start
            .as_ref()
            .and_then(|start| start.home.as_ref())
            .map(|home| Path::new(home).join(paths::DATA_DIR_NAME)),
        start_config: start.and_then(|start| start.config.map(PathBuf::from)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceCommand {
    Install,
    Uninstall,
    Status,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PanelProbe {
    Miao { pid: Option<u32> },
    Other,
    Unreachable,
}

pub async fn probe_panel(port: u16) -> PanelProbe {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(1))
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(client) => client,
        Err(_) => return PanelProbe::Unreachable,
    };
    let response = match client
        .get(format!("http://127.0.0.1:{port}/api/auth/status"))
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => return PanelProbe::Unreachable,
    };
    let Ok(value) = response.json::<serde_json::Value>().await else {
        return PanelProbe::Other;
    };
    if value
        .get("data")
        .and_then(|data| data.get("service"))
        .and_then(serde_json::Value::as_str)
        == Some("miao")
    {
        let pid = value
            .get("data")
            .and_then(|data| data.get("service_pid"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 0);
        PanelProbe::Miao { pid }
    } else {
        PanelProbe::Other
    }
}

pub fn port_owner_decision(probe: &PanelProbe) -> (String, i32) {
    match probe {
        PanelProbe::Miao { pid: Some(pid) } => (format!("Miao 已在运行（PID {pid}）"), 75),
        PanelProbe::Miao { pid: None } => ("Miao 已在运行".to_string(), 75),
        PanelProbe::Other | PanelProbe::Unreachable => (
            "面板端口已被其他程序占用，请更换端口或停止占用该端口的程序".to_string(),
            1,
        ),
    }
}

fn config_for(ctx: &Context, binary: &Path, data_dir: &Path, explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    let exists = |path: &Path| host_path(&ctx.root, path).exists();
    let beside_binary = binary.parent().map(|dir| dir.join(paths::CONFIG_FILENAME));
    let in_data = data_dir.join(paths::CONFIG_FILENAME);
    paths::resolve_config_path_from_parts(
        beside_binary.as_deref().is_some_and(exists),
        beside_binary,
        exists(&in_data),
        in_data,
        exists(Path::new(paths::ETC_CONFIG_PATH)),
    )
    .path
}

fn path_differences<'a>(
    ctx: &'a Context,
    binary: &'a Path,
    data: &'a Path,
    config: &'a Path,
) -> Vec<(&'static str, &'a Path, PathBuf)> {
    [
        ("二进制文件", binary, ctx.binary.clone()),
        ("数据目录", data, ctx.data_dir()),
        ("配置文件", config, ctx.config_path()),
    ]
    .into_iter()
    .filter(|(_, current, planned)| current != planned)
    .collect()
}

fn standalone_mismatch(ctx: &Context, pid: u32) -> AppResult<Vec<String>> {
    let proc = host_path(&ctx.root, Path::new(&format!("/proc/{pid}")));
    let binary = executable_path(&fs::read_link(proc.join("exe"))?);
    let environ = fs::read(proc.join("environ"))?;
    let home = environ
        .split(|byte| *byte == 0)
        .find_map(|entry| entry.strip_prefix(b"HOME="))
        .filter(|value| !value.is_empty())
        .unwrap_or(b"/root");
    let data = Path::new(std::ffi::OsStr::from_bytes(home)).join(paths::DATA_DIR_NAME);
    let cmdline = fs::read(proc.join("cmdline"))?;
    let mut args = cmdline.split(|byte| *byte == 0).skip(1);
    let mut config = None;
    while let Some(arg) = args.next() {
        let value = if arg == b"--config" {
            args.next()
        } else {
            arg.strip_prefix(b"--config=")
        };
        if let Some(value) = value {
            let mut path = PathBuf::from(std::ffi::OsStr::from_bytes(value));
            if path.is_relative() {
                path = fs::read_link(proc.join("cwd"))?.join(path);
            }
            config = Some(path);
        }
    }
    let config = config_for(ctx, &binary, &data, config.as_deref());
    Ok(path_differences(ctx, &binary, &data, &config)
        .into_iter()
        .map(|(label, current, planned)| {
            format!(
                "{label}（运行中：{}，服务将使用：{}）",
                current.display(),
                planned.display()
            )
        })
        .collect())
}

fn configured_panel_port(ctx: &Context) -> AppResult<u16> {
    let config = ctx.config_path();
    let error = |source: AppError| {
        AppError::context(
            format!(
                "无法读取或解析配置文件 {}，未安装开机自动启动",
                config.display()
            ),
            source,
        )
    };
    match fs::read_to_string(host_path(&ctx.root, &config)) {
        Ok(content) => {
            let parsed: crate::models::Config =
                serde_yaml::from_str(&content).map_err(|e| error(e.into()))?;
            Ok(parsed.port.unwrap_or(crate::models::DEFAULT_PORT))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(crate::models::DEFAULT_PORT),
        Err(e) => Err(error(e.into())),
    }
}

async fn panel_port_owner(port: u16) -> AppResult<Option<PanelProbe>> {
    match tokio::net::TcpListener::bind(("0.0.0.0", port)).await {
        Ok(_) => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            Ok(Some(probe_panel(port).await))
        }
        Err(error) => Err(AppError::context(
            format!("无法监听面板端口 {port}，未安装开机自动启动"),
            error,
        )),
    }
}

async fn wait_for_service_panel(ctx: &Context, port: u16) -> bool {
    let Some(init) = detect_init(ctx) else {
        return false;
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let PanelProbe::Miao { pid: Some(pid) } = probe_panel(port).await {
                let info = inspect(ctx, init.clone()).await;
                if info.conflict.is_none() && info.pid == Some(pid) {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await
    .is_ok()
}

fn status_text(ctx: &Context, status: &Status) -> String {
    let state = match status.state {
        StateName::On | StateName::OtherProgram => "开启",
        StateName::Off => "关闭",
        StateName::Modified => "已被手工修改",
        StateName::Foreign => "存在外来文件",
        StateName::External => "由其他启动项管理",
    };
    let yes = |value| if value { "是" } else { "否" };
    let mut lines = vec![
        format!("开机自动启动：{state}"),
        format!(
            "安装：{}，启用：{}，服务运行：{}",
            yes(status.installed),
            yes(status.enabled),
            yes(status.service_pid.is_some())
        ),
    ];
    if let Some(pid) = status.service_pid {
        lines.push(format!("服务 PID：{pid}"));
    }
    if let Some(init) = status.init {
        lines.push(format!(
            "init：{}",
            match init {
                InitKind::Systemd => "systemd",
                InitKind::Openwrt => "OpenWrt procd",
            }
        ));
    }
    if let Some(file) = &status.file {
        lines.push(format!("文件：{file}"));
    }
    if let (Some(binary), Some(data)) = (&status.start_binary, &status.start_data_dir) {
        let config = config_for(ctx, binary, data, status.start_config.as_deref());
        lines.push(format!("启动二进制：{}", binary.display()));
        lines.push(format!("数据目录：{}", data.display()));
        lines.push(format!("配置：{}", config.display()));
        let differences = path_differences(ctx, binary, data, &config)
            .into_iter()
            .map(|(label, _, path)| format!("{label}（{}）", path.display()))
            .collect::<Vec<_>>();
        if !differences.is_empty() {
            lines.push(format!(
                "当前命令使用的以下路径与服务不同：{}",
                differences.join("、")
            ));
        }
    }
    if status.writable_by_others {
        lines.push("警告：二进制文件或其父目录可被非 root 修改，建议移到 /usr/local/bin。".into());
    }
    if let Some(reason) = &status.reason {
        lines.push(format!("原因：{}", reason.message));
    }
    lines.join("\n")
}

async fn undo_failed_start(
    ctx: &Context,
    installation: &Installation,
    failure: String,
) -> AppError {
    let init = &installation.init;
    let log = match init.kind {
        InitKind::Openwrt => "logread -e miao",
        InitKind::Systemd => "journalctl -u miao",
    };
    let mut details = vec![failure];
    if let Err(error) = unchanged(ctx, service_path(init), installation.content.as_bytes()) {
        details.push(error.to_string());
    } else {
        if let Err(error) = service_control(ctx, init, "stop").await {
            details.push(format!("停止服务失败：{error}"));
        }
        details.push(match restore_install(ctx, installation).await {
            Ok(()) if installation.previous.is_some() => "已恢复原来的启动文件和启用状态".into(),
            Ok(()) => "已恢复为未安装".into(),
            Err(error) => format!("恢复安装失败：{error}"),
        });
    }
    AppError::message(format!("{}。日志请查看 {log}。", details.join("；")))
}

async fn install_cli(
    ctx: &Context,
    port: u16,
    owner: Option<PanelProbe>,
    ready: impl Future<Output = bool>,
) -> AppResult<&'static str> {
    if matches!(owner, Some(PanelProbe::Other | PanelProbe::Unreachable)) {
        return Err(AppError::message(format!(
            "面板端口 {port} 已被其他程序占用，请更换端口或停止占用该端口的程序。未安装开机自动启动。"
        )));
    }
    let init = supported_init(ctx).map_err(|e| AppError::message(e.to_string()))?;
    let info = inspect(ctx, init).await;
    if let Some(error) = &info.conflict {
        return Err(AppError::message(error.to_string()));
    }
    let running = info.pid.is_some() && matches!(info.file, Classification::Ours { .. });
    if let Some(PanelProbe::Miao { pid: Some(pid) }) = owner {
        if !running || info.pid != Some(pid) {
            let mismatch = standalone_mismatch(ctx, pid).map_err(|e| {
                AppError::context(
                    format!("无法核对运行中 Miao（PID {pid}）的启动路径，未安装开机自动启动"),
                    e,
                )
            })?;
            if !mismatch.is_empty() {
                return Err(AppError::message(format!(
                    "运行中的 Miao 与服务使用的路径不同：{}。请先停止它或统一路径，否则重启后可能看到空面板。",
                    mismatch.join("、")
                )));
            }
        }
    }
    let changed = match &info.file {
        Classification::Ours { body } => {
            parse_service(body, info.init.kind).is_none_or(|start| !desired_matches(&start, ctx))
        }
        _ => false,
    };
    let installation = install_locked(ctx, info, fs::File::write_all)
        .await
        .map_err(|error| AppError::message(error.to_string()))?;
    let init = &installation.init;
    println!("开机自动启动文件：{}", service_path(init).display());
    println!("二进制文件：{}", ctx.binary.display());
    println!("数据目录：{}", ctx.data_dir().display());
    println!("配置：{}", ctx.config_path().display());
    if writable_by_others(ctx) {
        println!(
            "警告：二进制文件或其父目录可被非 root 修改，建议移到 /usr/local/bin 后重新安装。"
        );
    }
    if running {
        return Ok(if changed {
            "Miao 已经作为服务运行，新的启动参数在下次启动服务时生效。"
        } else {
            "Miao 已经作为服务运行，无需再次启动。"
        });
    }
    if owner.is_some() {
        println!("检测到 Miao 已在服务外运行，本次运行不受影响，下次开机由服务接管。");
        return Ok(match init.kind {
            InitKind::Openwrt => "如需现在切换，请先停止当前 Miao，再运行 /etc/init.d/miao start。",
            InitKind::Systemd => "如需现在切换，请先停止当前 Miao，再运行 systemctl start miao。",
        });
    }
    println!("正在启动服务并等待面板响应…");
    if let Err(error) = service_control(ctx, init, "start").await {
        return Err(undo_failed_start(ctx, &installation, format!("服务启动失败：{error}")).await);
    }
    if !ready.await {
        return Err(
            undo_failed_start(ctx, &installation, "服务启动后 60 秒内面板没有响应".into()).await,
        );
    }
    Ok("服务已启动，面板可继续使用。")
}

pub async fn run_service_command(
    command: ServiceCommand,
    config: Option<PathBuf>,
    socks_listen: Option<String>,
    socks_port: Option<u16>,
) -> AppResult<i32> {
    let resolution = paths::resolve_config_path_with(config)?;
    let ctx = Context::production(
        (resolution.source == paths::ConfigPathSource::Explicit).then_some(resolution.path),
        socks_listen,
        socks_port,
        crate::embedding::enabled(),
    );
    if command != ServiceCommand::Status && !nix::unistd::Uid::effective().is_root() {
        return Err(AppError::message("安装或删除开机自动启动需要 root 权限。"));
    }
    let _operation = OPERATION.lock().await;
    match command {
        ServiceCommand::Status => println!("{}", status_text(&ctx, &status_locked(&ctx).await)),
        ServiceCommand::Uninstall => {
            if remove_locked(&ctx, true)
                .await
                .map_err(|e| AppError::message(e.to_string()))?
            {
                println!("开机自动启动已删除。");
            } else {
                println!("没有安装开机自动启动，无需删除。");
            }
        }
        ServiceCommand::Install => {
            let port = configured_panel_port(&ctx)?;
            let owner = panel_port_owner(port).await?;
            let message =
                install_cli(&ctx, port, owner, wait_for_service_panel(&ctx, port)).await?;
            println!("{message}");
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "miao-autostart-test-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn write_file(root: &Path, logical: &str, content: &str, mode: u32) {
        let path = host_path(root, Path::new(logical));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn base_context(root: PathBuf, runner: Arc<dyn CommandRunner>) -> Context {
        write_file(&root, "/proc/mounts", "", 0o644);
        write_file(&root, "/usr/local/bin/miao", "binary", 0o755);
        fs::create_dir_all(host_path(&root, Path::new("/root"))).unwrap();
        Context {
            root,
            runner,
            binary: PathBuf::from("/usr/local/bin/miao"),
            home: PathBuf::from("/root"),
            config: None,
            socks_listen: None,
            socks_port: None,
            embedded: false,
            process_id: 9999,
        }
    }

    const INITS: [InitKind; 2] = [InitKind::Systemd, InitKind::Openwrt];
    const WANTS: &str = "/etc/systemd/system/multi-user.target.wants/miao.service";
    const RC_LINKS: [&str; 2] = ["/etc/rc.d/S99miao", "/etc/rc.d/K10miao"];

    type Tree = BTreeMap<PathBuf, (u32, Vec<u8>)>;

    fn tree(root: &Path) -> Tree {
        fn visit(root: &Path, path: &Path, entries: &mut Tree) {
            let metadata = fs::symlink_metadata(path).unwrap();
            let bytes = if metadata.is_symlink() {
                fs::read_link(path).unwrap().as_os_str().as_bytes().to_vec()
            } else if metadata.is_dir() {
                for entry in fs::read_dir(path).unwrap() {
                    visit(root, &entry.unwrap().path(), entries);
                }
                Vec::new()
            } else {
                fs::read(path).unwrap()
            };
            entries.insert(
                path.strip_prefix(root).unwrap().into(),
                (metadata.mode(), bytes),
            );
        }
        let mut result = Tree::new();
        visit(root, root, &mut result);
        result
    }

    #[derive(Default)]
    struct Plan {
        pid: u32,
        unit: Option<String>,
        fail: std::collections::VecDeque<&'static str>,
        skip_enable: bool,
        edit_on_disable: bool,
        failed: bool,
    }

    struct Fixture {
        ctx: Context,
        runner: FakeRunner,
        plan: Arc<Mutex<Plan>>,
        kind: InitKind,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.ctx.root);
        }
    }

    fn set_links(root: &Path, kind: InitKind, enabled: bool) {
        let (links, destination): (&[&str], _) = match kind {
            InitKind::Systemd => (&[WANTS], "../miao.service"),
            InitKind::Openwrt => (&RC_LINKS, "../init.d/miao"),
        };
        for link in links {
            let real = host_path(root, Path::new(link));
            if real.is_symlink() {
                fs::remove_file(&real).unwrap();
            }
            if enabled {
                std::os::unix::fs::symlink(destination, &real).unwrap();
            }
        }
    }

    impl Fixture {
        fn new(kind: InitKind) -> Self {
            let root = temp_root("service");
            match kind {
                InitKind::Systemd => {
                    write_file(&root, "/run/systemd/system/private", "", 0o644);
                    write_file(&root, "/usr/bin/systemctl", "", 0o755);
                    write_file(
                        &root,
                        "/etc/systemd/system/miao.service.d/user.conf",
                        "[Service]",
                        0o640,
                    );
                    fs::create_dir_all(root.join("etc/systemd/system/multi-user.target.wants"))
                        .unwrap();
                }
                InitKind::Openwrt => {
                    write_file(&root, "/etc/rc.common", "", 0o755);
                    write_file(&root, "/sbin/procd", "", 0o755);
                    write_file(&root, "/etc/init.d/other", "user script", 0o755);
                    fs::create_dir_all(root.join("etc/rc.d")).unwrap();
                }
            }
            let plan = Arc::new(Mutex::new(Plan::default()));
            let commands = Arc::clone(&plan);
            let dir = root.clone();
            let runner = FakeRunner::new(move |program, args| {
                let mut plan = commands.lock().unwrap();
                let action = args[0].as_str();
                let unit = host_path(&dir, Path::new(SYSTEMD_SERVICE));
                let script = host_path(&dir, Path::new(OPENWRT_SERVICE));
                let enabled = host_path(&dir, Path::new(WANTS)).exists();
                if kind == InitKind::Openwrt && action != "call" {
                    assert_eq!(program, OPENWRT_SERVICE);
                    assert!(script.is_file());
                }
                if plan.fail.front().copied() == Some(action) {
                    plan.fail.pop_front();
                    if action == "enable" {
                        // A command can create links before it fails.
                        set_links(&dir, kind, true);
                    }
                    return Ok(CommandResult::exit(1, "", &format!("{action} failed")));
                }
                let success = || CommandResult::exit(0, "", "");
                Ok(match action {
                    "show" => {
                        assert!(args.iter().any(|arg| arg == "FragmentPath"));
                        assert!(args.iter().any(|arg| arg == "MainPID"));
                        let properties = plan.unit.clone().unwrap_or_else(|| {
                            if unit.exists() {
                                format!("LoadState=loaded\nFragmentPath={SYSTEMD_SERVICE}")
                            } else {
                                "LoadState=not-found\nFragmentPath=".into()
                            }
                        });
                        CommandResult::exit(0, &format!("{properties}\nMainPID={}\n", plan.pid), "")
                    }
                    "call" => {
                        assert_eq!(program, "/bin/ubus");
                        let reply = serde_json::json!({"miao":{"instances":{"instance1":{"pid":plan.pid}}}});
                        CommandResult::exit(0, &reply.to_string(), "")
                    }
                    "enable" => {
                        set_links(&dir, kind, !std::mem::take(&mut plan.skip_enable));
                        success()
                    }
                    "disable" => {
                        set_links(&dir, kind, false);
                        if plan.edit_on_disable {
                            fs::write(
                                if kind == InitKind::Systemd {
                                    unit
                                } else {
                                    script
                                },
                                "edited",
                            )
                            .unwrap();
                        }
                        success()
                    }
                    "is-enabled" if enabled => CommandResult::exit(0, "enabled\n", ""),
                    "is-enabled" => CommandResult::exit(1, "disabled\n", ""),
                    "start" => {
                        plan.pid = 5678;
                        success()
                    }
                    "stop" => {
                        plan.pid = 0;
                        success()
                    }
                    "daemon-reload" | "reset-failed" => success(),
                    "is-failed" => CommandResult::exit(i32::from(!plan.failed), "", ""),
                    _ => panic!("unexpected command {program} {args:?}"),
                })
            });
            let ctx = base_context(root, Arc::new(runner.clone()));
            Self {
                ctx,
                runner,
                plan,
                kind,
            }
        }

        fn target(&self) -> PathBuf {
            host_path(
                &self.ctx.root,
                service_path(&detect_init(&self.ctx).unwrap()),
            )
        }

        fn changes(&self) -> Vec<String> {
            self.runner
                .calls()
                .into_iter()
                .map(|(_, args)| args[0].clone())
                .filter(|action| {
                    !matches!(
                        action.as_str(),
                        "show" | "call" | "is-enabled" | "is-failed"
                    )
                })
                .collect()
        }

        fn snapshot(&self) -> Tree {
            tree(&self.ctx.root)
        }

        fn previous(&self, enabled: Option<bool>) {
            let Some(enabled) = enabled else { return };
            let mut old = self.ctx.clone();
            old.config = Some("/etc/miao/old.yaml".into());
            let file = self.target();
            fs::write(&file, managed_content(&generate_body(&old, self.kind))).unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o750)).unwrap();
            set_links(&self.ctx.root, self.kind, enabled);
        }

        async fn assert_restored(&self, before: Tree, previous: Option<bool>) {
            assert_eq!(self.snapshot(), before);
            let result = status(&self.ctx).await;
            assert_eq!(result.installed, previous.is_some());
            assert_eq!(result.enabled, previous == Some(true));
            assert_eq!(
                result.state,
                if result.enabled {
                    StateName::OtherProgram
                } else {
                    StateName::Off
                }
            );
        }

        async fn assert_protected(&self, code: &str) {
            let before = self.snapshot();
            assert_eq!(install(&self.ctx).await.unwrap_err().reason.code, code);
            assert_eq!(remove(&self.ctx).await.unwrap_err().reason.code, code);
            assert_eq!(
                remove_locked(&self.ctx, true)
                    .await
                    .unwrap_err()
                    .reason
                    .code,
                code
            );
            assert!(self.changes().is_empty());
            assert_eq!(self.snapshot(), before);
        }
    }

    #[test]
    fn generated_files_escape_difficult_paths_and_round_trip() {
        let mut fixture = Fixture::new(InitKind::Systemd);
        let ctx = &mut fixture.ctx;
        let simple = generate_systemd(ctx);
        assert!(simple.contains("ExecStart=\"/usr/local/bin/miao\"\n"));
        assert!(simple.contains("Environment=\"HOME=/root\" \"NO_COLOR=1\""));
        assert!(simple.contains("After=network.target"));
        assert!(!simple.contains("network-online.target"));
        assert!(simple.contains("KillMode=process\nTimeoutStopSec=60\nOOMPolicy=continue"));
        assert!(simple.contains("RestartPreventExitStatus=75"));
        assert!(simple.contains("WantedBy=multi-user.target"));
        assert!(generate_openwrt(ctx).contains("procd_set_param command '/usr/local/bin/miao'\n"));
        ctx.binary = "/opt/$dir%/miao bin%$$".into();
        ctx.home = r#"/home/a user%$$'\""#.into();
        ctx.config = Some(r#"/etc/a$ %'\"/config $file.yaml"#.into());
        ctx.socks_listen = Some("127.0.0.1".into());
        ctx.socks_port = Some(1080);
        let unit = generate_systemd(ctx);
        assert!(
            unit.contains(
                r#"RequiresMountsFor="/opt/$dir%%" "/home/a user%%$$'\\\"" "/etc/a$ %%'\\\"""#
            ),
            "{unit}"
        );
        assert!(unit.contains(r#"Environment="HOME=/home/a user%%$$'\\\"" "NO_COLOR=1""#));
        assert!(unit.contains(r#"ExecStart="/opt/$dir%%/miao bin%%$$" "--config" "/etc/a$$ %%'\\\"/config $$file.yaml" "--socks-listen" "127.0.0.1" "--socks-port" "1080""#));
        for kind in INITS {
            if kind == InitKind::Openwrt {
                ctx.binary = r#"/opt/miao bin'éxec%$\""#.into();
            }
            validate_paths(ctx, kind).unwrap();
            let body = generate_body(ctx, kind);
            let content = managed_content(&body);
            if kind == InitKind::Openwrt {
                assert!(content.starts_with("#!/bin/sh /etc/rc.common\n# Managed by Miao."));
                assert!(body.contains("USE_PROCD=1\nSTART=99\nSTOP=10"));
                assert!(body.contains("'\\''"));
                assert!(body.contains("respawn 3600 10 30"));
                assert!(body.contains("term_timeout 60"));
            }
            assert_eq!(
                ownership(&content),
                Classification::Ours { body: body.clone() }
            );
            assert_eq!(
                ownership(&format!("{content}# edit")),
                Classification::Modified
            );
            assert!(desired_matches(&parse_service(&body, kind).unwrap(), ctx));
        }
    }

    #[tokio::test]
    async fn unsupported_systemd_executable_characters_and_invalid_paths_are_refused() {
        let mut f = Fixture::new(InitKind::Systemd);
        let before = f.snapshot();
        for bad in ["'", "\"", "\\"] {
            f.ctx.binary = format!("/opt/mi{bad}ao").into();
            let error = install(&f.ctx).await.unwrap_err();
            assert_eq!(error.reason.code, "AUTOSTART_INVALID_PATH");
            assert!(error.reason.message.contains(bad));
            assert!(error.reason.message.contains("移到"));
        }
        for bad in [
            "/etc/\nconfig".into(),
            PathBuf::from(std::ffi::OsStr::from_bytes(b"/etc/\xff")),
        ] {
            f.ctx.config = Some(bad);
            assert_eq!(
                validate_paths(&f.ctx, InitKind::Openwrt)
                    .unwrap_err()
                    .reason
                    .code,
                "AUTOSTART_INVALID_PATH"
            );
        }
        assert_eq!(f.snapshot(), before);
        assert!(f.changes().is_empty());
    }

    #[tokio::test]
    async fn install_status_reinstall_move_and_repeated_removal_preserve_user_files() {
        for kind in INITS {
            let mut f = Fixture::new(kind);
            let initial = f.snapshot();
            assert_eq!(status(&f.ctx).await.state, StateName::Off);
            let installed = install(&f.ctx).await.unwrap();
            assert_eq!(installed.state, StateName::On);
            assert!(installed.enabled && installed.installed);
            let first = f.snapshot();
            let expected_mode = if kind == InitKind::Systemd {
                0o644
            } else {
                0o755
            };
            assert_eq!(
                fs::metadata(f.target()).unwrap().mode() & 0o777,
                expected_mode
            );
            if kind == InitKind::Openwrt {
                for link in RC_LINKS {
                    assert_eq!(
                        fs::read_link(host_path(&f.ctx.root, Path::new(link))).unwrap(),
                        Path::new("../init.d/miao")
                    );
                }
            }
            install(&f.ctx).await.unwrap();
            assert_eq!(first, f.snapshot());
            f.ctx.binary = if kind == InitKind::Openwrt {
                r#"/opt/miao'\""#
            } else {
                "/opt/miao"
            }
            .into();
            assert_eq!(status(&f.ctx).await.state, StateName::OtherProgram);
            let moved = install(&f.ctx).await.unwrap();
            assert_eq!(moved.state, StateName::On);
            assert_eq!(moved.start_binary.as_ref(), Some(&f.ctx.binary));
            f.plan.lock().unwrap().pid = f.ctx.process_id;
            assert!(status(&f.ctx).await.running_as_service);
            assert_eq!(remove(&f.ctx).await.unwrap().state, StateName::Off);
            remove(&f.ctx).await.unwrap();
            assert_eq!(f.snapshot(), initial);
            assert!(!f
                .changes()
                .iter()
                .any(|action| matches!(action.as_str(), "start" | "stop" | "reset-failed")));
        }
    }

    #[tokio::test]
    async fn failures_restore_absent_enabled_and_disabled_installations() {
        for kind in INITS {
            for previous in [None, Some(false), Some(true)] {
                for (step, code) in [
                    ("write", "AUTOSTART_STEP_WRITE"),
                    ("daemon-reload", "AUTOSTART_STEP_DAEMON_RELOAD"),
                    ("enable", "AUTOSTART_STEP_ENABLE"),
                    ("verify", "AUTOSTART_STEP_VERIFY"),
                ] {
                    if kind == InitKind::Openwrt && step == "daemon-reload" {
                        continue;
                    }
                    let f = Fixture::new(kind);
                    f.previous(previous);
                    let before = f.snapshot();
                    let error = if step == "write" {
                        let info = inspect(&f.ctx, supported_init(&f.ctx).unwrap()).await;
                        install_locked(&f.ctx, info, |file, bytes| {
                            file.write_all(&bytes[..10])?;
                            Err(std::io::Error::from_raw_os_error(nix::libc::ENOSPC))
                        })
                        .await
                        .err()
                        .unwrap()
                    } else {
                        if step == "verify" {
                            f.plan.lock().unwrap().skip_enable = true;
                        } else {
                            f.plan.lock().unwrap().fail.push_back(step);
                        }
                        install(&f.ctx).await.unwrap_err()
                    };
                    assert_eq!(error.reason.code, code, "{kind:?}, {previous:?}, {step}");
                    f.assert_restored(before, previous).await;
                    if kind == InitKind::Systemd && previous == Some(true) && step != "write" {
                        assert!(f.changes().ends_with(&[
                            "disable".into(),
                            "daemon-reload".into(),
                            "enable".into()
                        ]));
                    }
                }
            }
        }
    }

    #[test]
    fn atomic_write_does_not_clobber_a_new_file_or_leave_a_temporary_file() {
        let f = Fixture::new(InitKind::Systemd);
        fs::write(f.target(), "other").unwrap();
        let before = f.snapshot();
        assert!(
            write_bytes_atomic(&f.ctx, Path::new(SYSTEMD_SERVICE), 0o644, false, |file| {
                file.write_all(b"new")
            })
            .is_err()
        );
        assert_eq!(f.snapshot(), before);
    }

    #[tokio::test]
    async fn nonzero_rollback_commands_are_reported() {
        for command in ["disable", "daemon-reload", "enable"] {
            let f = Fixture::new(InitKind::Systemd);
            f.previous(Some(true));
            f.plan.lock().unwrap().fail.extend(["enable", command]);
            let error = install(&f.ctx).await.unwrap_err();
            assert_eq!(error.reason.code, "AUTOSTART_STEP_ROLLBACK");
            assert!(error.reason.message.contains(&format!("{command} failed")));
        }
    }

    #[tokio::test]
    async fn removal_preserves_failed_disable_and_concurrent_edit() {
        for kind in INITS {
            let f = Fixture::new(kind);
            f.previous(Some(true));
            let before = f.snapshot();
            f.plan.lock().unwrap().fail.push_back("disable");
            assert_eq!(
                remove(&f.ctx).await.unwrap_err().reason.code,
                "AUTOSTART_STEP_DISABLE"
            );
            assert_eq!(f.snapshot(), before);
            f.plan.lock().unwrap().edit_on_disable = true;
            assert_eq!(
                remove(&f.ctx).await.unwrap_err().reason.code,
                "AUTOSTART_MODIFIED_FILE"
            );
            let mut expected = before;
            for link in [WANTS, RC_LINKS[0], RC_LINKS[1]] {
                expected.remove(Path::new(link.trim_start_matches('/')));
            }
            expected
                .get_mut(f.target().strip_prefix(&f.ctx.root).unwrap())
                .unwrap()
                .1 = b"edited".to_vec();
            assert_eq!(f.snapshot(), expected);
        }
    }

    #[tokio::test]
    async fn cli_and_panel_leave_running_foreign_modified_and_symlink_services_alone() {
        for kind in INITS {
            let f = Fixture::new(kind);
            f.plan.lock().unwrap().pid = 1234;
            fs::write(f.target(), "foreign").unwrap();
            f.assert_protected("AUTOSTART_FOREIGN_FILE").await;
            fs::write(
                f.target(),
                format!("{}# edit", managed_content(&generate_body(&f.ctx, kind))),
            )
            .unwrap();
            f.assert_protected("AUTOSTART_MODIFIED_FILE").await;
            fs::rename(f.target(), f.ctx.root.join("other")).unwrap();
            std::os::unix::fs::symlink(f.ctx.root.join("other"), f.target()).unwrap();
            f.assert_protected("AUTOSTART_FOREIGN_FILE").await;
            fs::remove_file(f.target()).unwrap();
            fs::create_dir(f.target()).unwrap();
            f.assert_protected("AUTOSTART_FOREIGN_FILE").await;
        }
    }

    #[tokio::test]
    async fn failed_or_ambiguous_systemd_checks_do_not_allow_changes() {
        let f = Fixture::new(InitKind::Systemd);
        f.previous(Some(true));
        f.plan.lock().unwrap().fail.extend(["show"; 4]);
        let blocked = status(&f.ctx).await;
        assert_eq!(blocked.reason.unwrap().code, "AUTOSTART_INIT_CHECK_FAILED");
        f.assert_protected("AUTOSTART_INIT_CHECK_FAILED").await;
        f.plan.lock().unwrap().pid = 1234;
        f.plan.lock().unwrap().unit = Some("LoadState=loaded\nFragmentPath=".into());
        f.assert_protected("AUTOSTART_INIT_CHECK_FAILED").await;
    }

    #[tokio::test]
    async fn masked_loaded_elsewhere_and_sysv_units_win_even_over_a_local_managed_file() {
        for (load, fragment) in [
            ("masked", "/run/systemd/system/miao.service"),
            ("masked", "/dev/null"),
            ("loaded", "/usr/lib/systemd/system/miao.service"),
            ("loaded", "/run/systemd/system/miao.service"),
            ("loaded", "/run/systemd/generator.late/miao.service"),
        ] {
            let f = Fixture::new(InitKind::Systemd);
            f.plan.lock().unwrap().unit =
                Some(format!("LoadState={load}\nFragmentPath={fragment}"));
            f.plan.lock().unwrap().pid = 1234;
            if fragment.contains("generator") {
                write_file(
                    &f.ctx.root,
                    "/etc/init.d/miao",
                    "/usr/local/bin/miao",
                    0o755,
                );
            }
            let code = if load == "masked" {
                "AUTOSTART_MASKED_ELSEWHERE"
            } else {
                "AUTOSTART_LOADED_ELSEWHERE"
            };
            for previous in [None, Some(true)] {
                f.previous(previous);
                let result = status(&f.ctx).await;
                assert_eq!(result.state, StateName::Foreign);
                assert_eq!(result.file.as_deref(), Some(fragment));
                assert_eq!(result.service_pid, Some(1234));
                assert_eq!(result.reason.unwrap().code, code);
                f.assert_protected(code).await;
            }
        }
    }

    #[test]
    fn binary_matching_requires_command_boundaries_on_both_sides() {
        for prefix in [
            "", " ", "\t", "'", "\"", "=", "(", ";", "&", "|", "-", "@", ":", "+", "!",
        ] {
            for suffix in ["", " ", "\t", "'", "\"", ";", "&", "|", ")", "<", ">"] {
                assert!(whole_word(
                    &format!("{prefix}/root/miao{suffix}"),
                    "/root/miao"
                ));
            }
        }
        for line in [
            "/root/miao-backup.sh",
            "/root/miao.sh",
            "/root/miao/data",
            "/mnt-x/root/miao",
            "/root/miao2",
            "/root/miao=",
            ">/root/miao",
        ] {
            assert!(!whole_word(line, "/root/miao"), "{line}");
        }
    }

    #[tokio::test]
    async fn external_entries_ignore_comments_and_never_hide_enabled_services() {
        let mut f = Fixture::new(InitKind::Systemd);
        let other = "/etc/systemd/system/other.service";
        write_file(
            &f.ctx.root,
            other,
            " ; /usr/local/bin/miao\n # /usr/local/bin/miao\n",
            0o644,
        );
        assert_eq!(status(&f.ctx).await.state, StateName::Off);
        write_file(
            &f.ctx.root,
            other,
            " ; comment\nExecStart=-/usr/local/bin/miao --password secret",
            0o644,
        );
        let before = f.snapshot();
        let error = install(&f.ctx).await.unwrap_err();
        assert_eq!(error.reason.code, "AUTOSTART_EXTERNAL_START");
        assert_eq!(error.line, Some(2));
        assert!(!error.reason.message.contains("secret"));
        assert_eq!(before, f.snapshot());
        let external = status(&f.ctx).await;
        assert_eq!(external.state, StateName::External);
        assert_eq!(external.file.as_deref(), Some(other));
        f.previous(Some(true));
        for state in [StateName::OtherProgram, StateName::On] {
            let current = status(&f.ctx).await;
            assert_eq!(current.state, state);
            assert!(current.reason.unwrap().message.contains(other));
            f.ctx.config = Some("/etc/miao/old.yaml".into());
        }
        assert_eq!(remove(&f.ctx).await.unwrap().state, StateName::External);
        assert_eq!(before, f.snapshot());
    }

    #[test]
    fn last_mount_at_the_same_mountpoint_is_visible() {
        let f = Fixture::new(InitKind::Systemd);
        let path = Path::new("/mnt/config.yaml");
        let disk = "/dev/sda /mnt ext4 rw 0 0\n";
        let ram = "tmpfs /mnt tmpfs rw 0 0\n";
        write_file(&f.ctx.root, "/proc/mounts", &format!("{disk}{ram}"), 0o644);
        assert_eq!(
            volatile_location(&f.ctx, path, false).as_deref(),
            Some("/mnt (tmpfs)")
        );
        write_file(&f.ctx.root, "/proc/mounts", &format!("{ram}{disk}"), 0o644);
        assert_eq!(volatile_location(&f.ctx, path, false), None);
    }

    #[tokio::test]
    async fn volatile_explicit_config_refuses_install_without_changes() {
        for kind in INITS {
            let mut f = Fixture::new(kind);
            let path = match kind {
                InitKind::Systemd => "/tmp/x.yaml",
                InitKind::Openwrt => "/var/x.yaml",
            };
            write_file(&f.ctx.root, path, "port: 6161\n", 0o600);
            f.ctx.config = Some(path.into());
            let before = f.snapshot();
            let reason = install(&f.ctx).await.unwrap_err().reason;
            assert_eq!(reason.code, "AUTOSTART_VOLATILE_CONFIG");
            assert!(reason.message.contains(path));
            assert!(reason.message.contains("持久位置"));
            assert!(!reason.message.contains("/usr/local/bin"));
            assert_eq!(status(&f.ctx).await.reason, Some(reason));
            assert!(f.changes().is_empty());
            assert_eq!(f.snapshot(), before);
        }
    }

    #[tokio::test]
    async fn volatile_locations_runtime_replacement_and_embedding_are_checked_on_each_operation() {
        for kind in INITS {
            let mut f = Fixture::new(kind);
            let dir = f.ctx.root.clone();
            write_file(
                &dir,
                "/proc/mounts",
                "tmpfs /mnt/my\\040ram tmpfs rw 0 0\nramfs /volatile ramfs rw 0 0\n",
                0o644,
            );
            let exe = f.ctx.binary.clone();
            for path in [
                "/tmp/miao",
                "/run/miao",
                "/dev/shm/miao",
                "/mnt/my ram/miao",
                "/volatile/miao",
            ] {
                f.ctx.binary = path.into();
                let before = f.snapshot();
                let reason = install(&f.ctx).await.unwrap_err().reason;
                assert_eq!(reason.code, "AUTOSTART_VOLATILE_BINARY");
                assert!(reason.message.contains("/usr/local/bin"));
                assert_eq!(f.snapshot(), before);
            }
            f.ctx.binary = exe;
            fs::create_dir_all(dir.join("volatile")).unwrap();
            std::os::unix::fs::symlink("../volatile", dir.join("root/.miao")).unwrap();
            let before = f.snapshot();
            let reason = install(&f.ctx).await.unwrap_err().reason;
            assert_eq!(reason.code, "AUTOSTART_VOLATILE_DATA");
            assert!(reason.message.contains("持久位置"));
            assert!(!reason.message.contains("/usr/local/bin"));
            assert_eq!(f.snapshot(), before);
            fs::remove_file(dir.join("root/.miao")).unwrap();
            if kind == InitKind::Openwrt {
                f.ctx.home = "/var/home".into();
                assert_eq!(
                    install(&f.ctx).await.unwrap_err().reason.code,
                    "AUTOSTART_VOLATILE_DATA"
                );
                f.ctx.home = "/root".into();
            }
            fs::create_dir_all(dir.join("proc/self")).unwrap();
            let link = dir.join("proc/self/exe");
            std::os::unix::fs::symlink(&f.ctx.binary, &link).unwrap();
            assert!(status(&f.ctx).await.reason.is_none());
            fs::remove_file(&link).unwrap();
            std::os::unix::fs::symlink("/usr/local/bin/miao (deleted)", &link).unwrap();
            let before = f.snapshot();
            assert_eq!(
                status(&f.ctx).await.reason.unwrap().code,
                "AUTOSTART_BINARY_REPLACED"
            );
            assert_eq!(
                install(&f.ctx).await.unwrap_err().reason.code,
                "AUTOSTART_BINARY_REPLACED"
            );
            assert_eq!(f.snapshot(), before);
            f.previous(Some(true));
            f.ctx.embedded = true;
            f.assert_protected("AUTOSTART_EMBEDDED").await;
        }
    }

    #[tokio::test]
    async fn cli_start_failure_and_timeout_stop_before_restoring_installation() {
        for kind in INITS {
            for previous in [None, Some(false), Some(true)] {
                for fail_start in [true, false] {
                    let f = Fixture::new(kind);
                    f.previous(previous);
                    let before = f.snapshot();
                    if fail_start {
                        f.plan.lock().unwrap().fail.push_back("start");
                    }
                    let error = install_cli(&f.ctx, 6161, None, async { false })
                        .await
                        .unwrap_err()
                        .to_string();
                    assert!(error.contains(if fail_start { "start failed" } else { "60 秒" }));
                    assert!(error.contains(if kind == InitKind::Systemd {
                        "journalctl -u miao"
                    } else {
                        "logread -e miao"
                    }));
                    assert_eq!(error.contains("已恢复为未安装"), previous.is_none());
                    assert_eq!(
                        error.contains("已恢复原来的启动文件和启用状态"),
                        previous.is_some()
                    );
                    assert!(f
                        .changes()
                        .windows(3)
                        .any(|calls| calls == ["start", "stop", "disable"]));
                    assert_eq!(f.plan.lock().unwrap().pid, 0);
                    f.assert_restored(before, previous).await;
                }
            }
        }
    }

    #[tokio::test]
    async fn a_non_http_listener_is_busy_even_when_the_probe_cannot_connect() {
        assert_eq!(panel_port_owner(0).await.unwrap(), None);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            if let Ok((connection, _)) = listener.accept().await {
                drop(connection);
            }
        });
        assert_eq!(
            panel_port_owner(port).await.unwrap(),
            Some(PanelProbe::Unreachable)
        );
        server.abort();
    }

    #[tokio::test]
    async fn cli_refuses_busy_ports_and_reports_unreadable_or_invalid_config() {
        let mut f = Fixture::new(InitKind::Systemd);
        for owner in [PanelProbe::Unreachable, PanelProbe::Other] {
            let before = f.snapshot();
            let error = install_cli(&f.ctx, 8765, Some(owner), async { true })
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains("8765") && error.contains("其他程序"));
            assert_eq!(before, f.snapshot());
            assert!(f.runner.calls().is_empty());
        }
        write_file(&f.ctx.root, "/etc/bad.yml", "port: [42]", 0o644);
        for path in ["/etc/bad.yml", "/etc"] {
            f.ctx.config = Some(path.into());
            let before = f.snapshot();
            let error = configured_panel_port(&f.ctx).unwrap_err().to_string();
            assert!(error.contains("配置文件") && error.contains(path) && error.contains("未安装"));
            assert_eq!(before, f.snapshot());
        }
    }

    #[tokio::test]
    async fn cli_standalone_mismatch_names_both_values_and_missing_home_defaults_to_root() {
        let mut f = Fixture::new(InitKind::Systemd);
        let owner = Some(PanelProbe::Miao { pid: Some(42) });
        let dir = f.ctx.root.clone();
        write_file(&dir, "/proc/42/environ", "HOME=/home/user\0", 0o600);
        write_file(
            &dir,
            "/proc/42/cmdline",
            "miao\0--config=other.yaml\0",
            0o600,
        );
        std::os::unix::fs::symlink("/opt", dir.join("proc/42/cwd")).unwrap();
        std::os::unix::fs::symlink("/opt/miao", dir.join("proc/42/exe")).unwrap();
        f.ctx.config = Some("/etc/miao.yaml".into());
        let before = f.snapshot();
        let error = install_cli(&f.ctx, 6161, owner.clone(), async { true })
            .await
            .unwrap_err()
            .to_string();
        for value in [
            "/opt/miao",
            "/usr/local/bin/miao",
            "/home/user/.miao",
            "/root/.miao",
            "/opt/other.yaml",
            "/etc/miao.yaml",
        ] {
            assert!(error.contains(value), "{error}");
        }
        assert_eq!(f.snapshot(), before);
        assert!(f.changes().is_empty());
        write_file(&dir, "/proc/42/environ", "SHELL=/bin/sh\0", 0o600);
        write_file(
            &dir,
            "/proc/42/cmdline",
            "miao\0--config\0/etc/miao.yaml\0",
            0o600,
        );
        f.ctx.binary = "/opt/miao".into();
        let text = install_cli(&f.ctx, 6161, owner, async { false })
            .await
            .unwrap();
        assert!(text.contains("systemctl start miao"));
        assert_eq!(f.changes(), ["daemon-reload", "enable"]);
    }

    #[tokio::test]
    async fn cli_reports_actual_pid_and_paths_and_defers_running_service_option_changes() {
        for kind in INITS {
            let mut f = Fixture::new(kind);
            let before = f.snapshot();
            f.ctx.config = Some("/etc/miao.yaml".into());
            install_cli(&f.ctx, 6161, None, async { true })
                .await
                .unwrap();
            let mut other = f.ctx.clone();
            other.config = None;
            other.home = "/home/alice".into();
            other.binary = "/other/miao".into();
            let result = status(&other).await;
            assert!(!result.running_as_service);
            assert_eq!(result.state, StateName::OtherProgram);
            let text = status_text(&other, &result);
            assert!(text.contains("开机自动启动：开启"));
            assert!(text.contains("服务运行：是"));
            assert_eq!(text.matches("服务 PID：5678").count(), 1);
            assert!(text.contains("配置：/etc/miao.yaml"));
            let diff = text.lines().find(|line| line.contains("当前命令")).unwrap();
            for label in ["二进制文件", "数据目录", "配置文件"] {
                assert!(diff.contains(label));
            }
            f.ctx.socks_port = Some(1088);
            let msg = install_cli(
                &f.ctx,
                6161,
                Some(PanelProbe::Miao { pid: Some(5678) }),
                async { false },
            )
            .await
            .unwrap();
            assert!(msg.contains("新的启动参数在下次启动服务时生效"));
            f.ctx.config = Some("/etc/new.yaml".into());
            let msg = install_cli(&f.ctx, 7777, None, async { false })
                .await
                .unwrap();
            assert!(msg.contains("新的启动参数在下次启动服务时生效"));
            assert_eq!(status(&f.ctx).await.start_config, f.ctx.config);
            assert_eq!(f.changes().iter().filter(|s| *s == "start").count(), 1);
            f.plan.lock().unwrap().failed = true;
            assert!(remove_locked(&f.ctx, true).await.unwrap());
            assert!(f
                .changes()
                .windows(2)
                .any(|calls| calls == ["stop", "disable"]));
            assert_eq!(
                f.changes().contains(&"reset-failed".to_string()),
                kind == InitKind::Systemd
            );
            assert_eq!(before, f.snapshot());
        }
    }

    #[tokio::test]
    async fn api_states_and_writes_use_the_running_context_and_protect_other_units() {
        use crate::test_support::{
            app_state, authenticated_router, empty_request, json_request, response_json,
        };
        use axum::http::StatusCode;
        use serde_json::json;
        use tower::ServiceExt;

        let mut f = Fixture::new(InitKind::Systemd);
        f.ctx.config = Some("/etc/panel.yaml".into());
        f.ctx.socks_port = Some(1234);
        let state = app_state(Default::default());
        *state.autostart.lock().unwrap() = f.ctx.clone();
        let app = authenticated_router(state).await;
        let get = || async {
            let response = app
                .clone()
                .oneshot(empty_request("GET", "/api/autostart"))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            response_json(response).await["data"].clone()
        };
        let put = |enabled| {
            app.clone().oneshot(json_request(
                "PUT",
                "/api/autostart",
                json!({"enabled":enabled}),
            ))
        };
        let original = f.snapshot();
        assert_eq!(get().await["state"], "off");
        let response = put(true).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await["data"]["state"], "on");
        let service = fs::read_to_string(f.target()).unwrap();
        assert!(service.contains(r#""--config" "/etc/panel.yaml" "--socks-port" "1234""#));
        f.plan.lock().unwrap().pid = f.ctx.process_id;
        let on = get().await;
        assert_eq!(on["running_as_service"], true);
        assert_eq!(on["state"], "on");
        assert_eq!(on["file"], SYSTEMD_SERVICE);
        assert!(on.get("service_pid").is_none());
        let response = put(false).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_json(response).await["data"]["state"], "off");
        assert_eq!(f.snapshot(), original);
        assert_eq!(f.plan.lock().unwrap().pid, f.ctx.process_id);
        f.previous(Some(true));
        assert_eq!(get().await["state"], "other_program");
        set_links(&f.ctx.root, f.kind, false);
        assert_eq!(get().await["state"], "off");
        fs::write(f.target(), format!("{service}# changed")).unwrap();
        assert_eq!(get().await["state"], "modified");
        fs::write(f.target(), "foreign").unwrap();
        assert_eq!(get().await["state"], "foreign");
        fs::remove_file(f.target()).unwrap();
        write_file(&f.ctx.root, "/etc/rc.local", "/usr/local/bin/miao", 0o755);
        let external = get().await;
        assert_eq!(external["state"], "external");
        assert_eq!(external["file"], "/etc/rc.local");
        fs::remove_file(f.ctx.root.join("etc/rc.local")).unwrap();
        f.plan.lock().unwrap().unit =
            Some("LoadState=loaded\nFragmentPath=/run/systemd/system/miao.service".into());
        let foreign = get().await;
        assert_eq!(foreign["state"], "foreign");
        assert_eq!(foreign["file"], "/run/systemd/system/miao.service");
        for enabled in [true, false] {
            let response = put(enabled).await.unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT);
            assert_eq!(
                response_json(response).await["data"]["code"],
                "AUTOSTART_LOADED_ELSEWHERE"
            );
        }
        assert_eq!(f.snapshot(), original);
        assert_eq!(
            f.changes(),
            ["daemon-reload", "enable", "disable", "daemon-reload"]
        );
    }

    #[test]
    fn second_instance_decision_uses_pid_75_and_other_port_owner_1() {
        let (message, code) = port_owner_decision(&PanelProbe::Miao { pid: Some(1234) });
        assert_eq!(message, "Miao 已在运行（PID 1234）");
        assert_eq!(code, 75);
        for probe in [PanelProbe::Other, PanelProbe::Unreachable] {
            let (message, code) = port_owner_decision(&probe);
            assert!(message.contains("其他程序"));
            assert_eq!(code, 1);
        }
    }
}
