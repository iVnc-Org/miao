mod auth;
mod build_info;
mod embedding;
mod error;
mod handlers;
mod models;
mod paths;
mod responses;
mod router;
mod services;
mod state;
#[cfg(test)]
mod test_support;
mod validation;

use crate::build_info::current_version;
use crate::error::{AppError, AppResult};
use nix::unistd::Uid;
use std::{fs, net::IpAddr, sync::Arc};
use tracing::{error, info, warn};

use models::{Config, ProxyMode, DEFAULT_PORT, DEFAULT_SOCKS_LISTEN, DEFAULT_SOCKS_PORT};
use services::{
    config::{migrate_legacy_subscription_nodes, save_config_to},
    runtime::load_runtime_state_report,
    singbox::{extract_sing_box, stop_sing_internal},
    sub_nodes::hydrate_sub_status,
};
use state::AppState;

#[derive(Default, PartialEq, Eq)]
struct CliOptions {
    password: Option<String>,
    no_password: bool,
    config_path: Option<std::path::PathBuf>,
    password_command: bool,
    show_help: bool,
    show_version: bool,
    show_integration_version: bool,
    socks_listen: Option<String>,
    socks_port: Option<u16>,
    mode: Option<ProxyMode>,
    no_start: bool,
    vps_host: Option<String>,
    vps_ssh_port: Option<u16>,
    vps_password: Option<String>,
    service_command: Option<services::autostart::ServiceCommand>,
}

impl std::fmt::Debug for CliOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliOptions")
            .field("password_command", &self.password_command)
            .finish_non_exhaustive()
    }
}

fn print_help() {
    let version = current_version();
    println!(
        r#"miao {version}

Usage:
  miao [OPTIONS]
  miao [--config PATH] password set [PASSWORD]
  miao [--config PATH] service install [--socks-listen ADDR] [--socks-port PORT]
  miao [--config PATH] service uninstall
  miao [--config PATH] service status

Without startup options: first run starts the panel only; later runs restore saved state.

Options:
  -h, --help                    Show this help message
  -V, --version                 Show version information
      --config <PATH>           Configuration file path
      --password <PASSWORD>     Set persistent panel password and start
      --nopasswd                Enter the panel without a password for this run
      --mode <MODE>             Start proxy: global, process, pool
      --no-start                Start panel only; persist stopped state
      --vps-host <HOST>         Deploy/recover VPS and select it (--mode global)
      --vps-ssh-port <PORT>     VPS SSH port (default: 22; root user)
      --vps-password <PASSWORD> SSH password; omitted uses local SSH keys
                               Password arguments may appear in shell history/process listings
      --socks-listen <ADDR>     SOCKS5 listen address (default: {DEFAULT_SOCKS_LISTEN})
      --socks-port <PORT>       SOCKS5 listen port (default: {DEFAULT_SOCKS_PORT})

Examples:
  miao --mode global
  miao --mode global --vps-host 154.202.118.100
  miao --mode global --vps-host 154.202.118.100 --vps-ssh-port 22 --vps-password 'secret'
  miao --no-start
  miao --nopasswd --no-start
  miao --socks-listen 0.0.0.0 --socks-port 1080
  miao --socks-listen=0.0.0.0 --socks-port=1080
"#
    );
}

fn parse_cli_args<I, S>(args: I) -> AppResult<CliOptions>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut options = CliOptions::default();
    let mut args = args.into_iter().map(Into::into).skip(1).peekable();
    while let Some(arg) = args.next() {
        let (key, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
        if ["--mode", "--vps-host", "--vps-ssh-port", "--vps-password"].contains(&key) {
            let value = match inline {
                Some(value) => value.to_owned(),
                None => args
                    .next()
                    .ok_or_else(|| AppError::message(format!("{key} requires a value")))?,
            };
            let duplicate = match key {
                "--mode" => options.mode.is_some(),
                "--vps-host" => options.vps_host.is_some(),
                "--vps-ssh-port" => options.vps_ssh_port.is_some(),
                _ => options.vps_password.is_some(),
            };
            if duplicate || value.trim().is_empty() {
                return Err(AppError::message(format!(
                    "{key} must be specified once with a non-empty value"
                )));
            }
            match key {
                "--mode" => {
                    options.mode = Some(match value.as_str() {
                        "global" => ProxyMode::Global,
                        "process" => ProxyMode::Process,
                        "pool" => ProxyMode::Pool,
                        _ => {
                            return Err(AppError::message("--mode must be global, process or pool"))
                        }
                    })
                }
                "--vps-host" => {
                    validation::Validator::server_address(&value).map_err(AppError::message)?;
                    options.vps_host = Some(value);
                }
                "--vps-ssh-port" => {
                    options.vps_ssh_port = Some(
                        value
                            .parse::<u16>()
                            .ok()
                            .filter(|p| *p > 0)
                            .ok_or_else(|| {
                                AppError::message("--vps-ssh-port must be between 1 and 65535")
                            })?,
                    )
                }
                _ => options.vps_password = Some(value),
            }
            continue;
        }
        match arg.as_str() {
            "--nopasswd" => {
                if options.no_password {
                    return Err(AppError::message("--nopasswd specified more than once"));
                }
                options.no_password = true;
            }
            "--no-start" => {
                if options.no_start {
                    return Err(AppError::message("--no-start specified more than once"));
                }
                options.no_start = true;
            }
            "-h" | "--help" => options.show_help = true,
            "-V" | "--version" => options.show_version = true,
            "--ivnc-integration-version" => options.show_integration_version = true,
            "--config" => {
                let path = args
                    .next()
                    .filter(|v| !v.trim().is_empty())
                    .ok_or_else(|| AppError::message("--config requires a path"))?;
                options.config_path = Some(path.into());
            }
            "--password" => {
                if options.password.is_some() {
                    return Err(AppError::message("Password specified more than once"));
                }
                options.password = Some(
                    args.next()
                        .ok_or_else(|| AppError::message("--password requires a value"))?,
                );
            }
            "service" => {
                if options.service_command.is_some() {
                    return Err(AppError::message("service 只能指定一次"));
                }
                let action = args.next().ok_or_else(|| {
                    AppError::message("用法：miao service install|uninstall|status")
                })?;
                options.service_command = Some(match action.as_str() {
                    "install" => services::autostart::ServiceCommand::Install,
                    "uninstall" => services::autostart::ServiceCommand::Uninstall,
                    "status" => services::autostart::ServiceCommand::Status,
                    _ => {
                        return Err(AppError::message(
                            "用法：miao service install|uninstall|status",
                        ))
                    }
                });
            }
            "password" => {
                if options.password_command || args.next().as_deref() != Some("set") {
                    return Err(AppError::message("Usage: miao password set [PASSWORD]"));
                }
                options.password_command = true;
                if args.peek().is_some_and(|v| !v.starts_with('-')) {
                    if options.password.is_some() {
                        return Err(AppError::message("Password specified more than once"));
                    }
                    options.password = args.next();
                }
            }
            "--socks-listen" => {
                options.socks_listen =
                    Some(parse_socks_listen(&args.next().ok_or_else(|| {
                        AppError::message("--socks-listen requires an address")
                    })?)?)
            }
            "--socks-port" => {
                options.socks_port =
                    Some(parse_socks_port(&args.next().ok_or_else(|| {
                        AppError::message("--socks-port requires a port")
                    })?)?)
            }
            _ if arg.starts_with("--config=") => {
                let path = &arg[9..];
                if path.trim().is_empty() {
                    return Err(AppError::message("--config requires a path"));
                }
                options.config_path = Some(path.into());
            }
            _ if arg.starts_with("--password=") => {
                if options.password.is_some() {
                    return Err(AppError::message("Password specified more than once"));
                }
                options.password = Some(arg[11..].into());
            }
            _ if arg.starts_with("--socks-listen=") => {
                options.socks_listen = Some(parse_socks_listen(&arg[15..])?)
            }
            _ if arg.starts_with("--socks-port=") => {
                options.socks_port = Some(parse_socks_port(&arg[13..])?)
            }
            _ => return Err(AppError::message("Unknown argument. Use --help for usage.")),
        }
    }

    if options.no_password && (options.password.is_some() || options.password_command) {
        return Err(AppError::message(
            "--nopasswd cannot be combined with --password or password set",
        ));
    }
    if options.no_start && (options.mode.is_some() || options.vps_host.is_some()) {
        return Err(AppError::message(
            "--no-start cannot be combined with --mode or VPS deployment",
        ));
    }
    if options.vps_host.is_some() && options.mode != Some(ProxyMode::Global) {
        return Err(AppError::message(
            "VPS deployment requires explicit --mode global",
        ));
    }
    if options.vps_host.is_none()
        && (options.vps_ssh_port.is_some() || options.vps_password.is_some())
    {
        return Err(AppError::message("VPS SSH options require --vps-host"));
    }
    if options.password_command
        && (options.mode.is_some() || options.no_start || options.vps_host.is_some())
    {
        return Err(AppError::message(
            "password set cannot be combined with startup options",
        ));
    }
    if let Some(service_command) = options.service_command {
        if options.password.is_some()
            || options.password_command
            || options.no_password
            || options.no_start
            || options.mode.is_some()
            || options.vps_host.is_some()
            || options.vps_ssh_port.is_some()
            || options.vps_password.is_some()
            || options.show_help
            || options.show_version
            || options.show_integration_version
        {
            return Err(AppError::message("service 不能与其他启动选项同时使用"));
        }
        if service_command != services::autostart::ServiceCommand::Install
            && (options.socks_listen.is_some() || options.socks_port.is_some())
        {
            return Err(AppError::message(
                "只有 service install 可以使用 --socks-listen 和 --socks-port",
            ));
        }
    }
    Ok(options)
}

fn parse_socks_listen(value: &str) -> AppResult<String> {
    if value.trim().is_empty() {
        return Err(AppError::message("--socks-listen cannot be empty"));
    }

    value
        .parse::<IpAddr>()
        .map_err(|_| AppError::message("--socks-listen must be an IP address"))?;
    Ok(value.to_string())
}

fn parse_socks_port(value: &str) -> AppResult<u16> {
    let port = value
        .parse::<u16>()
        .map_err(|_| AppError::message("--socks-port must be between 1 and 65535"))?;
    if port == 0 {
        return Err(AppError::message(
            "--socks-port must be between 1 and 65535",
        ));
    }
    Ok(port)
}

fn apply_cli_overrides(config: &mut Config, options: &CliOptions) {
    if let Some(socks_listen) = &options.socks_listen {
        config.socks_listen = Some(socks_listen.clone());
    }
    if let Some(socks_port) = options.socks_port {
        config.socks_port = Some(socks_port);
    }
}

fn browser_launch_env() -> Vec<(String, String)> {
    let mut envs = Vec::new();

    for key in ["DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY"] {
        if let Ok(value) = std::env::var(key) {
            envs.push((key.to_string(), value));
        }
    }

    let runtime_dir = std::env::var("XDG_RUNTIME_DIR").ok().or_else(|| {
        std::env::var("SUDO_UID")
            .ok()
            .map(|uid| format!("/run/user/{uid}"))
    });

    if let Some(runtime_dir) = runtime_dir {
        envs.push(("XDG_RUNTIME_DIR".to_string(), runtime_dir.clone()));

        let bus_address = std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .ok()
            .unwrap_or_else(|| format!("unix:path={runtime_dir}/bus"));
        envs.push(("DBUS_SESSION_BUS_ADDRESS".to_string(), bus_address));
    } else if let Ok(bus_address) = std::env::var("DBUS_SESSION_BUS_ADDRESS") {
        envs.push(("DBUS_SESSION_BUS_ADDRESS".to_string(), bus_address));
    }

    envs
}

async fn open_onboarding_browser(url: String) {
    let has_graphical_session =
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
    if !has_graphical_session {
        return;
    }

    let launch_env = browser_launch_env();
    let sudo_user = std::env::var("SUDO_USER")
        .ok()
        .filter(|user| !user.is_empty());
    let use_runuser = sudo_user.is_some();
    let mut command = if let Some(sudo_user) = sudo_user {
        let mut command = tokio::process::Command::new("runuser");
        command.arg("-u").arg(sudo_user).arg("--").arg("env");
        for (key, value) in &launch_env {
            command.arg(format!("{key}={value}"));
        }
        command.arg("xdg-open");
        command
    } else {
        tokio::process::Command::new("xdg-open")
    };

    command.arg(&url);
    if !use_runuser {
        command.envs(launch_env);
    }

    match command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
    {
        Ok(status) if status.success() => {}
        Ok(status) => warn!(
            url = %url,
            status = ?status.code(),
            "Failed to auto-open onboarding URL in browser"
        ),
        Err(err) => warn!(url = %url, error = %err, "Failed to launch browser opener"),
    }
}

fn config_declares_key(content: &str, key: &str) -> bool {
    let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(content) else {
        return false;
    };

    value
        .as_mapping()
        .is_some_and(|mapping| mapping.contains_key(key))
}

fn migrate_proxy_mode(config: &mut Config, mode_declared: bool) -> (bool, Option<String>) {
    let legacy_process = config.tun_process.legacy_enabled;
    let legacy_pool = config.share.legacy_enabled;
    config.tun_process.legacy_enabled = false;
    config.share.legacy_enabled = false;

    if mode_declared {
        return (false, None);
    }

    config.mode = if legacy_pool {
        ProxyMode::Pool
    } else if legacy_process {
        ProxyMode::Process
    } else {
        ProxyMode::Global
    };

    let warning = if legacy_process && legacy_pool {
        Some("检测到旧配置同时启用了进程代理和分享模式，已迁移为代理池模式".to_string())
    } else {
        None
    };
    (true, warning)
}

fn config_backup_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".bak");
    backup.into()
}

async fn startup_config(
    explicit: Option<std::path::PathBuf>,
    recover: impl std::future::Future<Output = AppResult<()>>,
) -> AppResult<(paths::ConfigPathResolution, Config, bool, u16)> {
    let result = async {
        info!("Reading configuration...");
        let resolution = paths::resolve_config_path_with(explicit)?;
        let config_path = &resolution.path;
        info!(?config_path, source = ?resolution.source, "Resolved configuration path");
        let (config, mode_declared) = match tokio::fs::read_to_string(config_path).await {
            Ok(content) => (
                serde_yaml::from_str::<Config>(&content)?,
                config_declares_key(&content, "mode"),
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                info!(
                    ?config_path,
                    "No config file found, using in-memory default configuration"
                );
                (Config::default(), true)
            }
            Err(error) => return Err(error.into()),
        };
        // A host-provided panel port does not rewrite the user's standalone config.
        let port = embedding::panel_port(config.port.unwrap_or(DEFAULT_PORT))?;
        Ok((resolution, config, mode_declared, port))
    }
    .await;
    if result.is_err() {
        // An unreadable config must not leave the router using stale DNS.
        if let Err(error) = recover.await {
            warn!(%error, "Failed to recover stale DNS after configuration error");
        }
    }
    result
}

async fn panel_bind_failure(
    error: std::io::Error,
    embedded: bool,
    probe: impl std::future::Future<Output = services::autostart::PanelProbe>,
    recover: impl std::future::Future<Output = AppResult<()>>,
) -> AppResult<(String, i32)> {
    let result = if !embedded && error.kind() == std::io::ErrorKind::AddrInUse {
        let owner = probe.await;
        let decision = services::autostart::port_owner_decision(&owner);
        if matches!(owner, services::autostart::PanelProbe::Miao { .. }) {
            return Ok(decision);
        }
        Ok(decision)
    } else {
        Err(error.into())
    };
    if let Err(error) = recover.await {
        warn!(%error, "Failed to recover stale DNS after panel bind error");
    }
    result
}

#[tokio::main]
async fn main() -> AppResult<()> {
    // 初始化结构化日志
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::INFO.into()),
        )
        .init();

    // Recovery is a separate procd-supervised process, without panel/auth/data
    // initialization and without the core's parent-death signal.
    let internal: Vec<_> = std::env::args().collect();
    if internal.get(1).map(String::as_str) == Some("--internal-dns-guard") {
        if !Uid::effective().is_root() || internal.len() != 4 {
            return Err(AppError::message(
                "DNS_GUARD_INVALID: invalid recovery invocation",
            ));
        }
        return services::openwrt_dns::run_guard(internal[2].clone().into(), internal[3].clone())
            .await;
    }

    let cli_options = parse_cli_args(std::env::args())?;

    if cli_options.show_integration_version {
        println!("{}", embedding::INTEGRATION_VERSION);
        return Ok(());
    }

    if cli_options.show_help {
        print_help();
        return Ok(());
    }

    if cli_options.show_version {
        println!("miao {}", current_version());
        return Ok(());
    }

    if let Some(service_command) = cli_options.service_command {
        let result = services::autostart::run_service_command(
            service_command,
            cli_options.config_path.clone(),
            cli_options.socks_listen.clone(),
            cli_options.socks_port,
        )
        .await;
        match result {
            Ok(code) => std::process::exit(code),
            Err(error) => {
                eprintln!("[失败] {error}");
                std::process::exit(1);
            }
        }
    }

    if !Uid::effective().is_root() {
        error!("This application must be run as root");
        std::process::exit(1);
    }

    embedding::validate()?;
    if cli_options.password_command {
        let password = match &cli_options.password {
            Some(value) => value.clone(),
            None => auth::prompt_password()?,
        };
        let resolution = paths::resolve_config_path_with(cli_options.config_path.clone())?;
        auth::set_password(&resolution.path, &password, None)?;
        println!("Panel password updated.");
        return Ok(());
    }

    let runtime_dir = services::singbox::get_sing_box_home();
    let (config_resolution, mut config, mode_declared, port) = startup_config(
        cli_options.config_path.clone(),
        services::openwrt_dns::recover_stale(&runtime_dir),
    )
    .await?;
    let config_path = config_resolution.path;
    let embedded = embedding::enabled();
    let listen = if embedded { "127.0.0.1" } else { "0.0.0.0" };
    let listener = match tokio::net::TcpListener::bind((listen, port)).await {
        Ok(listener) => listener,
        Err(error) => {
            let (message, code) = panel_bind_failure(
                error,
                embedded,
                services::autostart::probe_panel(port),
                services::openwrt_dns::recover_stale(&runtime_dir),
            )
            .await?;
            eprintln!("{message}");
            std::process::exit(code);
        }
    };

    services::openwrt_dns::recover_stale(&runtime_dir).await?;
    if let Some(password) = &cli_options.password {
        auth::set_password(&config_path, password, None)?;
    }

    paths::prepare_data_dir().await?;

    if let Ok(current_exe) = std::env::current_exe() {
        let backup_path = format!("{}.bak", current_exe.display());
        if std::path::Path::new(&backup_path).exists() {
            let _ = fs::remove_file(&backup_path);
        }
    }

    let (migrate_mode, mut migration_warning) = migrate_proxy_mode(&mut config, mode_declared);
    if migrate_mode {
        let backup_path = config_backup_path(&config_path);
        tokio::fs::copy(&config_path, &backup_path)
            .await
            .map_err(|error| {
                AppError::context("Failed to back up config before mode migration", error)
            })?;
        save_config_to(&config_path, &config).await?;
        info!(config_path = ?config_path, backup_path = ?backup_path, mode = ?config.mode, "Migrated legacy proxy mode configuration");
        if let Some(message) = &migration_warning {
            warn!("{message}");
        }
    }

    apply_cli_overrides(&mut config, &cli_options);
    if let Err(error) = migrate_legacy_subscription_nodes(&config).await {
        warn!(error = %error, "Failed to import subscription nodes from legacy config cache");
    }
    let runtime_report = load_runtime_state_report().await;
    let runtime_state = runtime_report.state;
    if let Some(warning) = runtime_report.warning.clone() {
        migration_warning = Some(match migration_warning {
            Some(previous) => format!("{previous}; {warning}"),
            None => warning,
        });
    }
    let socks_listen = config
        .socks_listen
        .as_deref()
        .unwrap_or(DEFAULT_SOCKS_LISTEN);
    let socks_port = config.socks_port.unwrap_or(DEFAULT_SOCKS_PORT);
    let subs_count = config.subs.len();
    let nodes_count = config.nodes.len();

    info!(
        port = port,
        socks_listen = socks_listen,
        socks_port = socks_port,
        subs = subs_count,
        nodes = nodes_count,
        "Configuration loaded"
    );

    let _ = extract_sing_box()?;

    // 初始化应用状态
    let mut app_state =
        AppState::with_embedding(config.clone(), config_path.clone(), embedding::enabled())
            .map_err(|e| AppError::context("Failed to create HTTP client", e))?;
    app_state.no_password = cli_options.no_password;
    {
        let explicit_config = matches!(config_resolution.source, paths::ConfigPathSource::Explicit)
            .then(|| config_path.clone());
        let mut autostart = app_state
            .autostart
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        autostart.set_startup_arguments(
            explicit_config,
            cli_options.socks_listen.clone(),
            cli_options.socks_port,
        );
    }
    services::runtime::initialize_wanted_state(&app_state, runtime_report).await;
    let app_state = Arc::new(app_state);
    *app_state.config_warning.lock().await = migration_warning.clone();
    let state_for_init = app_state.clone();
    services::version::watch_upgrade_recovery(app_state.clone());
    tokio::spawn(services::failover::run(app_state.clone()));
    services::supervisor::spawn(app_state.clone());
    tokio::spawn(services::core_watch::run(app_state.clone()));
    tokio::spawn(services::sub_schedule::run(app_state.clone()));

    // Start web server immediately so the panel is accessible during initialization
    let app = router::build_router(app_state.clone());
    info!(port = port, url = %format!("http://localhost:{}", port), "Miao panel started");

    // Auto-open browser for onboarding when no subs/nodes configured
    if !app_state.embedded && config.subs.is_empty() && config.nodes.is_empty() {
        let url = format!("http://localhost:{}", port);
        tokio::spawn(async move {
            open_onboarding_browser(url).await;
        });
    }

    services::vps::recover_jobs(&app_state).await;
    if cli_options.no_start {
        services::runtime::record_no_start(&app_state).await?;
    }
    let requested_mode = cli_options.mode;
    let no_start = cli_options.no_start;
    let startup_request = cli_options.vps_host.map(|host| services::vps::Connection {
        host,
        ssh_port: cli_options.vps_ssh_port.unwrap_or(22),
        auth: if cli_options.vps_password.is_some() {
            "password"
        } else {
            "local_key"
        }
        .into(),
        secret: cli_options.vps_password.unwrap_or_default(),
        ..Default::default()
    });

    // Background: generate config, check dependencies, and start sing-box
    tokio::spawn(async move {
        let config_update = state_for_init.config_update.lock().await;
        // Remote provisioning runs separately and commits against the latest config.
        let config = state_for_init.config.read().await.clone();

        // 用本地缓存回填订阅状态。必须在下面两个提前返回之前做——服务处于停止
        // 状态时恰恰最需要它，否则面板上订阅节点数会是 0。
        if let Err(e) = services::sub_nodes::migrate_local_subscriptions().await {
            error!(error = %e, "Failed to migrate local subscription parsing, keeping cache");
        }
        hydrate_sub_status(&state_for_init, &config.subs).await;

        if let Some(mode) = requested_mode {
            drop(config_update);
            if let Err(error) =
                services::startup::run(state_for_init.clone(), mode, startup_request).await
            {
                eprintln!("[失败] {error}\n[面板] 服务继续运行，可在 Web 查看节点和 VPS 任务");
                if !state_for_init
                    .startup_cancelled
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    services::routing::status(
                        &state_for_init,
                        services::routing::RuntimePhase::Failed,
                        None,
                        Some(error.to_string()),
                    );
                    *state_for_init.config_warning.lock().await = Some(error.to_string());
                }
            }
            state_for_init
                .initializing
                .store(false, std::sync::atomic::Ordering::SeqCst);
            return;
        }

        if config.subs.is_empty() && config.nodes.is_empty() {
            info!("No subscriptions or nodes configured, waiting for onboarding");
            state_for_init
                .initializing
                .store(false, std::sync::atomic::Ordering::Relaxed);
            return;
        }

        if no_start || !runtime_state.running {
            info!("Previous runtime state was stopped, not starting sing-box");
            state_for_init
                .initializing
                .store(false, std::sync::atomic::Ordering::Relaxed);
            return;
        }

        drop(config_update);
        if state_for_init
            .startup_cancelled
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            state_for_init
                .initializing
                .store(false, std::sync::atomic::Ordering::SeqCst);
            return;
        }
        let epoch = state_for_init
            .runtime_epoch
            .load(std::sync::atomic::Ordering::SeqCst);
        match services::startup::start_from_cache_or_bootstrap(
            &state_for_init,
            epoch,
            migration_warning.clone(),
            true,
        )
        .await
        {
            Ok(()) => {}
            Err(error) => {
                error!("Failed to start sing-box: {}", error);
            }
        }
        state_for_init
            .initializing
            .store(false, std::sync::atomic::Ordering::Relaxed);
    });

    let vps_state = app_state.clone();
    tokio::spawn(async move {
        while vps_state
            .initializing
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        if requested_mode.is_none() && !no_start {
            services::vps::initialize_legacy(vps_state).await;
        }
    });
    let state_for_shutdown = app_state.clone();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal(state_for_shutdown))
    .await?;
    Ok(())
}

async fn shutdown_signal(state: Arc<AppState>) {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("failed to install SIGTERM handler");

    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            result.expect("failed to install Ctrl+C handler");
        }
        _ = sigterm.recv() => {}
    }

    state
        .shutting_down
        .store(true, std::sync::atomic::Ordering::SeqCst);
    if let Err(error) = stop_sing_internal(&state).await {
        error!(%error, "Shutdown cleanup failed; independent DNS guard remains responsible for recovery");
    }
    services::openwrt::finish_preparation().await;
    if let Ok(jobs) = services::vps::jobs(&state).await {
        for job in jobs.iter().filter(|job| job.active) {
            eprintln!("[VPS] 本机退出不保证远程任务终止；任务 {}，目标 {}:{}。重启后请核查原任务，勿重复部署。", job.id, job.host, job.ssh_port);
        }
    }
    let _config_update = state.config_update.lock().await;
    info!("Shutting down, stopping sing-box...");
    if let Err(error) = stop_sing_internal(&state).await {
        error!(%error, "Final shutdown cleanup failed");
    }
}

#[cfg(test)]
mod tests {
    use super::{config_declares_key, migrate_proxy_mode, parse_cli_args};
    use crate::models::{Config, ProxyMode};

    #[test]
    fn cli_modes_and_minimal_vps_options() {
        for (name, mode) in [
            ("global", ProxyMode::Global),
            ("process", ProxyMode::Process),
            ("pool", ProxyMode::Pool),
        ] {
            let opts = parse_cli_args(["miao", "--mode", name]).unwrap();
            assert_eq!(opts.mode, Some(mode));
        }
        let opts = parse_cli_args([
            "miao",
            "--mode=global",
            "--vps-host=154.202.118.100",
            "--vps-ssh-port=2222",
            "--vps-password",
            "中文 $ ' secret",
        ])
        .unwrap();
        assert_eq!(opts.vps_ssh_port, Some(2222));
        assert_eq!(opts.vps_password.as_deref(), Some("中文 $ ' secret"));
        assert!(!format!("{opts:?}").contains("secret"));
        let opts =
            parse_cli_args(["miao", "--mode", "global", "--vps-host", "2001:db8::1"]).unwrap();
        assert!(opts.vps_password.is_none());
        assert!(parse_cli_args(["miao"]).unwrap().mode.is_none());
        assert!(parse_cli_args(["miao", "--no-start"]).unwrap().no_start);
    }

    #[test]
    fn cli_rejects_ambiguous_startup_requests_without_echoing_secrets() {
        for args in [
            vec!["--mode", "invalid"],
            vec!["--mode"],
            vec!["--mode=global", "--mode=pool"],
            vec!["--no-start", "--mode=global"],
            vec!["--no-start", "--no-start"],
            vec!["--vps-host=154.202.118.100"],
            vec!["--mode=pool", "--vps-host=154.202.118.100"],
            vec!["--vps-ssh-port=22"],
            vec!["--vps-password=topsecret"],
            vec![
                "--mode=global",
                "--vps-host=154.202.118.100",
                "--vps-password=",
            ],
            vec![
                "--mode=global",
                "--vps-host=154.202.118.100",
                "--vps-ssh-port=0",
            ],
            vec![
                "--mode=global",
                "--vps-host=154.202.118.100",
                "--vps-ssh-port=65536",
            ],
            vec!["password", "set", "topsecret", "--mode=global"],
        ] {
            let error = parse_cli_args(std::iter::once("miao").chain(args)).unwrap_err();
            assert!(!error.to_string().contains("topsecret"));
        }
    }

    #[test]
    fn passwordless_startup_is_explicit_and_cannot_reset_saved_credentials() {
        let options = parse_cli_args(["miao", "--nopasswd", "--no-start"]).unwrap();
        assert!(options.no_password);
        assert!(options.no_start);
        assert!(!parse_cli_args(["miao"]).unwrap().no_password);
        for args in [
            vec!["miao", "--nopasswd", "--nopasswd"],
            vec!["miao", "--nopasswd", "--password", "private-password"],
            vec!["miao", "--password=private-password", "--nopasswd"],
            vec!["miao", "password", "set", "private-password", "--nopasswd"],
        ] {
            let error = parse_cli_args(args).unwrap_err();
            assert!(!error.to_string().contains("private-password"));
        }
    }

    #[test]
    fn config_declares_top_level_key() {
        let yaml = r#"
port: 6161
mode: global
subs: []
"#;

        assert!(config_declares_key(yaml, "mode"));
    }

    #[test]
    fn config_declares_key_ignores_nested_key() {
        let yaml = r#"
custom_rules:
  - '{"mode":"global"}'
"#;

        assert!(!config_declares_key(yaml, "mode"));
    }

    #[test]
    fn config_declares_key_handles_invalid_yaml() {
        assert!(!config_declares_key("mode: [", "mode"));
    }

    #[test]
    fn cli_password_commands_preserve_values_and_config_paths() {
        let options = parse_cli_args([
            "miao",
            "--config",
            "/tmp/instance.yaml",
            "password",
            "set",
            "中文 $ ' pass",
        ])
        .unwrap();
        assert!(options.password_command);
        assert_eq!(options.password.as_deref(), Some("中文 $ ' pass"));
        assert_eq!(
            options.config_path.unwrap(),
            std::path::PathBuf::from("/tmp/instance.yaml")
        );
        let options = parse_cli_args(["miao", "--password", "--config"]).unwrap();
        assert_eq!(options.password.as_deref(), Some("--config"));
        assert!(options.config_path.is_none());
        let options = parse_cli_args(["miao", "password", "set", "--config=/tmp/x.yaml"]).unwrap();
        assert!(options.password_command);
        assert!(options.password.is_none());
        assert!(parse_cli_args(["miao", "password", "set", "a", "b"]).is_err());
        assert!(parse_cli_args(["miao", "password", "set", "a", "--password=b"]).is_err());
    }
    #[test]
    fn cli_accepts_config_path_forms() {
        assert!(parse_cli_args(["miao", "--config", "/tmp/miao.yaml"]).is_ok());
        assert!(parse_cli_args(["miao", "--config=/tmp/miao.yaml"]).is_ok());
    }

    #[test]
    fn cli_rejects_missing_config_path() {
        let error = parse_cli_args(["miao", "--config"]).unwrap_err();
        assert_eq!(error.to_string(), "--config requires a path");

        let error = parse_cli_args(["miao", "--config="]).unwrap_err();
        assert_eq!(error.to_string(), "--config requires a path");
    }

    #[test]
    fn legacy_mode_migration_prefers_pool_and_warns_on_conflict() {
        let mut config = Config::default();
        config.tun_process.legacy_enabled = true;
        config.share.legacy_enabled = true;

        let (migrated, warning) = migrate_proxy_mode(&mut config, false);

        assert!(migrated);
        assert_eq!(config.mode, ProxyMode::Pool);
        assert!(warning.is_some());
        assert!(!config.tun_process.legacy_enabled);
        assert!(!config.share.legacy_enabled);
    }

    #[test]
    fn explicit_mode_wins_over_legacy_flags() {
        let mut config = Config {
            mode: ProxyMode::Process,
            ..Default::default()
        };
        config.share.legacy_enabled = true;

        let (migrated, warning) = migrate_proxy_mode(&mut config, true);

        assert!(!migrated);
        assert!(warning.is_none());
        assert_eq!(config.mode, ProxyMode::Process);
    }

    #[tokio::test]
    async fn config_errors_attempt_dns_recovery_and_keep_the_original_error() {
        let root = std::env::temp_dir().join(format!("miao-startup-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let invalid = root.join("config.yaml");
        std::fs::write(&invalid, "port: [6161]").unwrap();
        for path in [&root, &invalid] {
            let mut attempted = false;
            let result = super::startup_config(Some(path.clone()), async {
                attempted = true;
                Err(crate::error::AppError::message("recovery failed"))
            })
            .await;
            assert!(attempted);
            match result {
                Err(crate::error::AppError::Io(_)) if path == &root => {}
                Err(crate::error::AppError::Yaml(_)) if path == &invalid => {}
                _ => panic!("expected the original configuration error"),
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn bind_conflict_with_miao_skips_dns_recovery() {
        use crate::services::autostart::PanelProbe;

        for (pid, message) in [
            (Some(1234), "Miao 已在运行（PID 1234）"),
            (None, "Miao 已在运行"),
        ] {
            let decision = super::panel_bind_failure(
                std::io::ErrorKind::AddrInUse.into(),
                false,
                async { PanelProbe::Miao { pid } },
                async { panic!("the running Miao owns DNS") },
            )
            .await
            .unwrap();
            assert_eq!(decision, (message.to_string(), 75));
        }
    }

    async fn fake_bind_recovery(finished: &mut bool, fail: bool) -> super::AppResult<()> {
        tokio::task::yield_now().await;
        *finished = true;
        if fail {
            Err(super::AppError::message("recovery failed"))
        } else {
            Ok(())
        }
    }

    #[tokio::test]
    async fn other_port_owners_finish_dns_recovery_before_exit() {
        use crate::services::autostart::PanelProbe;

        for owner in [PanelProbe::Other, PanelProbe::Unreachable] {
            for fail in [false, true] {
                let mut finished = false;
                let (message, code) = super::panel_bind_failure(
                    std::io::ErrorKind::AddrInUse.into(),
                    false,
                    async { owner.clone() },
                    fake_bind_recovery(&mut finished, fail),
                )
                .await
                .unwrap();
                assert!(finished);
                assert_eq!(code, 1);
                assert_eq!(
                    message,
                    "面板端口已被其他程序占用，请更换端口或停止占用该端口的程序"
                );
            }
        }
    }

    #[tokio::test]
    async fn bind_errors_preserve_the_original_io_error_after_dns_recovery() {
        for (embedded, errno) in [(false, nix::libc::EACCES), (true, nix::libc::EADDRINUSE)] {
            for fail in [false, true] {
                let mut finished = false;
                let result = super::panel_bind_failure(
                    std::io::Error::from_raw_os_error(errno),
                    embedded,
                    async { panic!("unexpected panel probe") },
                    fake_bind_recovery(&mut finished, fail),
                )
                .await;
                assert!(finished);
                let Err(super::AppError::Io(error)) = result else {
                    panic!("expected the original bind error");
                };
                assert_eq!(error.raw_os_error(), Some(errno));
            }
        }
    }

    #[test]
    fn cli_parses_service_commands_and_rejects_forbidden_combinations() {
        let options = parse_cli_args([
            "miao",
            "--config",
            "/tmp/miao.yaml",
            "service",
            "install",
            "--socks-listen",
            "127.0.0.1",
            "--socks-port=1081",
        ])
        .unwrap();
        assert_eq!(
            options.service_command,
            Some(crate::services::autostart::ServiceCommand::Install)
        );
        assert_eq!(options.socks_listen.as_deref(), Some("127.0.0.1"));
        assert_eq!(options.socks_port, Some(1081));
        assert_eq!(
            parse_cli_args(["miao", "service", "uninstall"])
                .unwrap()
                .service_command,
            Some(crate::services::autostart::ServiceCommand::Uninstall)
        );
        assert_eq!(
            parse_cli_args(["miao", "service", "status"])
                .unwrap()
                .service_command,
            Some(crate::services::autostart::ServiceCommand::Status)
        );
        for args in [
            vec!["miao", "service"],
            vec!["miao", "service", "restart"],
            vec!["miao", "service", "install", "--mode", "global"],
            vec!["miao", "service", "install", "--no-start"],
            vec!["miao", "service", "install", "--nopasswd"],
            vec!["miao", "service", "install", "--password=secret"],
            vec!["miao", "service", "status", "password", "set"],
            vec!["miao", "--help", "service", "status"],
            vec!["miao", "service", "install", "--version"],
            vec!["miao", "service", "install", "--vps-host", "198.51.100.2"],
            vec!["miao", "service", "uninstall", "--socks-port", "1080"],
            vec!["miao", "service", "status", "--socks-listen", "127.0.0.1"],
        ] {
            assert!(parse_cli_args(args).is_err());
        }
    }
}
