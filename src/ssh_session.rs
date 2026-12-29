use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, AuthResult, Config, Handle, Handler, KeyboardInteractiveAuthResponse};
use russh::keys::{HashAlg, PublicKey};
use russh::{ChannelMsg, Disconnect, MethodKind};
use tokio::sync::mpsc;

use crate::protocol::{
    STATUS_SSH_AUTH_FAILED, STATUS_SSH_CONNECT_FAILED, STATUS_SSH_HOST_KEY_FAILED,
    STATUS_SSH_START_FAILED, STATUS_SSH_TERMINATED,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const STOP_TIMEOUT: Duration = Duration::from_secs(2);
const SSH_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const SSH_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(300);
/// SSH 输入命令队列长度，队列满时对 WebSocket 读取形成背压。
const SSH_INPUT_QUEUE: usize = 128;

/// 网关侧维护的 SSH 主机指纹记录（OpenSSH known_hosts 行格式）。
/// 未知主机首次连接时按 TOFU 自动信任并记录，已记录主机密钥变化则拒绝。
pub(crate) struct KnownHosts {
    entries: HashMap<String, String>,
    path: Option<PathBuf>,
}

pub(crate) enum HostKeyCheck {
    Known,
    Trusted,
    Mismatch { expected: String, actual: String },
}

/// 主机密钥校验结果，以及首次信任时需要写入 known_hosts 的行。
pub(crate) struct HostKeyVerdict {
    pub(crate) check: HostKeyCheck,
    pub(crate) persist_line: Option<String>,
}

impl KnownHosts {
    pub(crate) fn load(path: Option<PathBuf>) -> Self {
        let mut entries = HashMap::new();
        if let Some(path) = &path {
            match std::fs::read_to_string(path) {
                Ok(text) => {
                    for line in text.lines() {
                        let line = line.trim();
                        if line.is_empty() || line.starts_with('#') {
                            continue;
                        }
                        if let Some((token, key)) = parse_known_host_line(line) {
                            entries.insert(token, key);
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    log::warn!("读取 SSH known_hosts 失败 ({}): {err}", path.display());
                }
            }
        }
        Self { entries, path }
    }

    fn host_token(host: &str, port: u16) -> String {
        if port == 22 {
            host.to_string()
        } else {
            format!("[{host}]:{port}")
        }
    }

    /// 只在内存中完成校验/信任记录，不在锁内做文件 I/O。
    /// 首次信任时通过 `persist_line` 返回待追加的 known_hosts 行，由调用方在锁外持久化。
    fn check_or_trust(
        &mut self,
        host: &str,
        port: u16,
        key: &PublicKey,
    ) -> Result<HostKeyVerdict, String> {
        let raw = key
            .to_openssh()
            .map_err(|err| format!("编码主机公钥失败: {err}"))?;
        let normalized = normalize_key(&raw)?;
        let token = Self::host_token(host, port);
        match self.entries.get(&token) {
            Some(existing) if *existing == normalized => Ok(HostKeyVerdict {
                check: HostKeyCheck::Known,
                persist_line: None,
            }),
            Some(existing) => Ok(HostKeyVerdict {
                check: HostKeyCheck::Mismatch {
                    expected: existing.clone(),
                    actual: normalized,
                },
                persist_line: None,
            }),
            None => {
                self.entries.insert(token.clone(), normalized.clone());
                Ok(HostKeyVerdict {
                    check: HostKeyCheck::Trusted,
                    persist_line: Some(format!("{token} {normalized}\n")),
                })
            }
        }
    }
}

fn parse_known_host_line(line: &str) -> Option<(String, String)> {
    let mut parts = line.split_whitespace();
    let token = parts.next()?;
    let kind = parts.next()?;
    let key = parts.next()?;
    Some((token.to_string(), format!("{kind} {key}")))
}

/// 只保留 `算法 base64` 两段，忽略注释与换行，便于比较。
fn normalize_key(raw: &str) -> Result<String, String> {
    let mut parts = raw.split_whitespace();
    let kind = parts.next().ok_or_else(|| "主机公钥为空".to_string())?;
    let blob = parts
        .next()
        .ok_or_else(|| "主机公钥格式不完整".to_string())?;
    Ok(format!("{kind} {blob}"))
}

fn append_line(path: &Path, line: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)?;
    // 只读取最后一个字节判断是否需要补换行，避免每次读整个文件。
    let needs_newline = if file.metadata()?.len() > 0 {
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0u8; 1];
        file.read_exact(&mut last)?;
        last[0] != b'\n'
    } else {
        false
    };
    if needs_newline {
        file.write_all(b"\n")?;
    }
    file.write_all(line.as_bytes())
}

struct ClientHandler {
    host: String,
    port: u16,
    known_hosts: Arc<Mutex<KnownHosts>>,
    host_key_rejected: Arc<AtomicBool>,
}

impl Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        let fingerprint = server_public_key.fingerprint(HashAlg::default());
        let (verdict, path) = {
            let mut known = self
                .known_hosts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let verdict = known.check_or_trust(&self.host, self.port, server_public_key);
            let path = known.path.clone();
            (verdict, path)
        };
        let verdict = match verdict {
            Ok(verdict) => verdict,
            Err(err) => {
                log::error!("⛔ SSH 主机密钥校验失败 {}:{}: {err}", self.host, self.port);
                self.host_key_rejected.store(true, Ordering::SeqCst);
                return Ok(false);
            }
        };
        if let (Some(line), Some(path)) = (verdict.persist_line, path) {
            let path_for_log = path.clone();
            match tokio::task::spawn_blocking(move || append_line(&path, &line)).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    log::warn!(
                        "写入 SSH known_hosts 失败 ({}): {err}",
                        path_for_log.display()
                    );
                }
                Err(err) => {
                    log::warn!(
                        "写入 SSH known_hosts 任务失败 ({}): {err}",
                        path_for_log.display()
                    );
                }
            }
        }
        match verdict.check {
            HostKeyCheck::Known => Ok(true),
            HostKeyCheck::Trusted => {
                log::info!(
                    "🔑 SSH 首次连接 {}:{}，已自动信任并记录主机指纹 {}",
                    self.host,
                    self.port,
                    fingerprint
                );
                Ok(true)
            }
            HostKeyCheck::Mismatch { expected, actual } => {
                log::error!(
                    "⛔ SSH 主机密钥不匹配 {}:{}（指纹 {}）: 已记录 [{}]，服务器出示 [{}]",
                    self.host,
                    self.port,
                    fingerprint,
                    expected,
                    actual
                );
                self.host_key_rejected.store(true, Ordering::SeqCst);
                Ok(false)
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct SshConnectParams {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) user: String,
    pub(crate) pass: String,
    pub(crate) cols: u16,
    pub(crate) rows: u16,
}

#[derive(Debug)]
pub(crate) enum SshEvent {
    Ready,
    Output(Vec<u8>),
    Exit { code: u32, detail: String },
    Error { code: u8, detail: String },
}

enum SshCommand {
    Data(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
}

pub(crate) struct SshSessionHandle {
    cmd_tx: mpsc::Sender<SshCommand>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl SshSessionHandle {
    pub(crate) async fn send_input(&self, data: Vec<u8>) -> bool {
        self.cmd_tx.send(SshCommand::Data(data)).await.is_ok()
    }

    pub(crate) async fn resize(&self, cols: u16, rows: u16) -> bool {
        self.cmd_tx
            .send(SshCommand::Resize { cols, rows })
            .await
            .is_ok()
    }

    pub(crate) async fn stop(mut self) {
        let _ = self.cmd_tx.try_send(SshCommand::Close);
        if let Some(mut task) = self.task.take() {
            if tokio::time::timeout(STOP_TIMEOUT, &mut task).await.is_err() {
                task.abort();
            }
        }
    }
}

struct SshFailure {
    code: u8,
    detail: String,
}

impl SshFailure {
    fn new(code: u8, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

pub(crate) fn start_session(
    params: SshConnectParams,
    known_hosts: Arc<Mutex<KnownHosts>>,
    event_tx: mpsc::Sender<SshEvent>,
) -> SshSessionHandle {
    let (cmd_tx, cmd_rx) = mpsc::channel(SSH_INPUT_QUEUE);
    let task = tokio::spawn(async move {
        let result = run_session(params, known_hosts, cmd_rx, event_tx.clone()).await;
        if let Err(err) = result {
            let _ = event_tx
                .send(SshEvent::Error {
                    code: err.code,
                    detail: err.detail,
                })
                .await;
        }
    });
    SshSessionHandle {
        cmd_tx,
        task: Some(task),
    }
}

async fn authenticate(
    handle: &mut Handle<ClientHandler>,
    params: &SshConnectParams,
) -> Result<(), String> {
    let result = handle
        .authenticate_password(&params.user, &params.pass)
        .await
        .map_err(|err| format!("SSH 认证请求失败: {err}"))?;
    match result {
        AuthResult::Success => return Ok(()),
        AuthResult::Failure {
            remaining_methods, ..
        } => {
            // 服务器未提供 keyboard-interactive 时直接失败，避免多计一次失败登录。
            if !remaining_methods.contains(&MethodKind::KeyboardInteractive) {
                return Err("SSH 认证失败：用户名或密码错误".to_string());
            }
        }
    }

    // 部分服务器（PAM / 2FA）只开放 keyboard-interactive，用密码回应所有提示再试一次
    let mut response = handle
        .authenticate_keyboard_interactive_start(&params.user, None)
        .await
        .map_err(|err| format!("SSH keyboard-interactive 认证请求失败: {err}"))?;
    loop {
        match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(()),
            KeyboardInteractiveAuthResponse::Failure { .. } => {
                return Err("SSH 认证失败：用户名或密码错误".to_string());
            }
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers = prompts
                    .iter()
                    .map(|_| params.pass.clone())
                    .collect::<Vec<_>>();
                response = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(|err| format!("SSH keyboard-interactive 认证响应失败: {err}"))?;
            }
        }
    }
}

async fn run_session(
    params: SshConnectParams,
    known_hosts: Arc<Mutex<KnownHosts>>,
    mut cmd_rx: mpsc::Receiver<SshCommand>,
    event_tx: mpsc::Sender<SshEvent>,
) -> Result<(), SshFailure> {
    let host_key_rejected = Arc::new(AtomicBool::new(false));
    let handler = ClientHandler {
        host: params.host.clone(),
        port: params.port,
        known_hosts,
        host_key_rejected: host_key_rejected.clone(),
    };

    let config = Arc::new(Config {
        inactivity_timeout: Some(SSH_INACTIVITY_TIMEOUT),
        keepalive_interval: Some(SSH_KEEPALIVE_INTERVAL),
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    });

    let connect_result = tokio::time::timeout(
        CONNECT_TIMEOUT,
        client::connect(config, (params.host.as_str(), params.port), handler),
    )
    .await;
    let mut handle = match connect_result {
        Ok(Ok(handle)) => handle,
        Ok(Err(err)) => {
            if host_key_rejected.load(Ordering::SeqCst) {
                return Err(SshFailure::new(
                    STATUS_SSH_HOST_KEY_FAILED,
                    "SSH 主机密钥与已记录指纹不匹配，已拒绝连接",
                ));
            }
            return Err(SshFailure::new(
                STATUS_SSH_CONNECT_FAILED,
                format!("SSH 连接失败 {}:{}: {err}", params.host, params.port),
            ));
        }
        Err(_) => {
            return Err(SshFailure::new(
                STATUS_SSH_CONNECT_FAILED,
                format!("SSH 连接超时 {}:{}", params.host, params.port),
            ));
        }
    };

    authenticate(&mut handle, &params)
        .await
        .map_err(|detail| SshFailure::new(STATUS_SSH_AUTH_FAILED, detail))?;

    let mut channel = handle.channel_open_session().await.map_err(|err| {
        SshFailure::new(
            STATUS_SSH_START_FAILED,
            format!("打开 SSH 会话通道失败: {err}"),
        )
    })?;

    let cols = u32::from(params.cols.max(1));
    let rows = u32::from(params.rows.max(1));
    channel
        .request_pty(true, "xterm-256color", cols, rows, 0, 0, &[])
        .await
        .map_err(|err| {
            SshFailure::new(
                STATUS_SSH_START_FAILED,
                format!("请求 SSH 伪终端失败: {err}"),
            )
        })?;
    channel.request_shell(true).await.map_err(|err| {
        SshFailure::new(
            STATUS_SSH_START_FAILED,
            format!("启动 SSH shell 失败: {err}"),
        )
    })?;

    if event_tx.send(SshEvent::Ready).await.is_err() {
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        return Ok(());
    }

    let mut exit_code: Option<u32> = None;
    let mut exit_detail = String::new();
    let mut user_closed = false;

    enum Step {
        Msg(Option<ChannelMsg>),
        Cmd(Option<SshCommand>),
    }

    loop {
        let step = tokio::select! {
            msg = channel.wait() => Step::Msg(msg),
            cmd = cmd_rx.recv() => Step::Cmd(cmd),
        };
        match step {
            Step::Msg(Some(ChannelMsg::Data { data }))
            | Step::Msg(Some(ChannelMsg::ExtendedData { data, .. })) => {
                if event_tx
                    .send(SshEvent::Output(data.to_vec()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Step::Msg(Some(ChannelMsg::ExitStatus { exit_status })) => {
                exit_code = Some(exit_status);
            }
            Step::Msg(Some(ChannelMsg::ExitSignal {
                signal_name,
                core_dumped,
                error_message,
                ..
            })) => {
                exit_code = Some(255);
                exit_detail = format!(
                    "远端被信号 {signal_name:?} 终止 (core_dumped={core_dumped}) {error_message}"
                );
            }
            Step::Msg(Some(ChannelMsg::Eof))
            | Step::Msg(Some(ChannelMsg::Close))
            | Step::Msg(None) => break,
            Step::Msg(Some(_)) => {}
            Step::Cmd(Some(SshCommand::Data(bytes))) => {
                if let Err(err) = channel.data(&bytes[..]).await {
                    log::warn!("SSH 发送输入失败: {err}");
                    break;
                }
            }
            Step::Cmd(Some(SshCommand::Resize { cols, rows })) => {
                if let Err(err) = channel
                    .window_change(u32::from(cols), u32::from(rows), 0, 0)
                    .await
                {
                    log::warn!("SSH 调整窗口失败: {err}");
                }
            }
            Step::Cmd(Some(SshCommand::Close)) => {
                user_closed = true;
                let _ = channel.eof().await;
                break;
            }
            Step::Cmd(None) => {
                user_closed = true;
                break;
            }
        }
    }

    if !user_closed {
        let event = match exit_code {
            Some(code) => SshEvent::Exit {
                code,
                detail: if exit_detail.is_empty() {
                    "SSH 会话已结束".to_string()
                } else {
                    exit_detail
                },
            },
            None => SshEvent::Error {
                code: STATUS_SSH_TERMINATED,
                detail: "SSH 连接已断开".to_string(),
            },
        };
        let _ = event_tx.send(event).await;
    }
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey};

    const TEST_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    fn test_key() -> PublicKey {
        PublicKey::from_openssh(TEST_KEY).unwrap()
    }

    #[test]
    fn known_hosts_token_matches_openssh_convention() {
        assert_eq!(KnownHosts::host_token("example.com", 22), "example.com");
        assert_eq!(
            KnownHosts::host_token("example.com", 2222),
            "[example.com]:2222"
        );
        assert_eq!(KnownHosts::host_token("10.0.0.1", 22), "10.0.0.1");
    }

    #[test]
    fn known_hosts_trusts_new_host_then_detects_mismatch() {
        let mut known = KnownHosts::load(None);
        let key = test_key();
        let first = known.check_or_trust("host-a", 22, &key).unwrap();
        assert!(matches!(first.check, HostKeyCheck::Trusted));
        assert!(first.persist_line.is_some());
        let second = known.check_or_trust("host-a", 22, &key).unwrap();
        assert!(matches!(second.check, HostKeyCheck::Known));
        assert!(second.persist_line.is_none());
        // 不同端口是不同条目，互不影响
        assert!(matches!(
            known.check_or_trust("host-a", 2222, &key).unwrap().check,
            HostKeyCheck::Trusted
        ));

        known.entries.insert(
            "host-b".to_string(),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                .to_string(),
        );
        match known.check_or_trust("host-b", 22, &key).unwrap().check {
            HostKeyCheck::Mismatch { expected, actual } => {
                assert!(expected.starts_with("ssh-ed25519 "));
                assert!(actual.starts_with("ssh-ed25519 "));
                assert_ne!(expected, actual);
            }
            _ => panic!("expected mismatch"),
        }
    }

    #[test]
    fn known_hosts_persists_trusted_key_to_file() {
        let unique = format!(
            "rdp-web-gateway-known-hosts-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        let key = test_key();

        {
            let mut known = KnownHosts::load(Some(path.clone()));
            let verdict = known.check_or_trust("192.168.1.5", 22, &key).unwrap();
            assert!(matches!(verdict.check, HostKeyCheck::Trusted));
            append_line(&path, verdict.persist_line.as_deref().unwrap()).unwrap();
        }

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.starts_with("192.168.1.5 ssh-ed25519 "));

        let mut reloaded = KnownHosts::load(Some(path.clone()));
        assert!(matches!(
            reloaded
                .check_or_trust("192.168.1.5", 22, &key)
                .unwrap()
                .check,
            HostKeyCheck::Known
        ));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn append_line_handles_missing_trailing_newline() {
        let unique = format!(
            "rdp-web-gateway-known-hosts-append-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::write(&path, "first-line-no-newline").unwrap();
        append_line(&path, "second-line\n").unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content, "first-line-no-newline\nsecond-line\n");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn normalize_key_ignores_comments_and_whitespace() {
        let normalized = normalize_key("ssh-ed25519 AAAA test@host\n").unwrap();
        assert_eq!(normalized, "ssh-ed25519 AAAA");
        assert!(normalize_key("only-one-field").is_err());
        assert!(normalize_key("").is_err());
    }

    /// 测试用极简 SSH 服务端：密码认证 + PTY + shell 回显。
    #[derive(Clone)]
    struct TestSshServer {
        user: &'static str,
        pass: &'static str,
        last_size: Arc<Mutex<(u32, u32)>>,
    }

    impl russh::server::Server for TestSshServer {
        type Handler = Self;

        fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
            self.clone()
        }
    }

    impl russh::server::Handler for TestSshServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<russh::server::Auth, Self::Error> {
            if user == self.user && password == self.pass {
                Ok(russh::server::Auth::Accept)
            } else {
                Ok(russh::server::Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<russh::server::Msg>,
            _session: &mut russh::server::Session,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        async fn pty_request(
            &mut self,
            channel: russh::ChannelId,
            _term: &str,
            col_width: u32,
            row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(russh::Pty, u32)],
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            *self.last_size.lock().unwrap() = (col_width, row_height);
            session.channel_success(channel)?;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: russh::ChannelId,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            let (cols, rows) = *self.last_size.lock().unwrap();
            let banner = format!("welcome {cols}x{rows}\r\n");
            session.data(channel, russh::CryptoVec::from_slice(banner.as_bytes()))?;
            Ok(())
        }

        async fn window_change_request(
            &mut self,
            _channel: russh::ChannelId,
            col_width: u32,
            row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            *self.last_size.lock().unwrap() = (col_width, row_height);
            Ok(())
        }

        async fn data(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            let text = String::from_utf8_lossy(data);
            if text.contains("size") {
                let (cols, rows) = *self.last_size.lock().unwrap();
                let reply = format!("size {cols}x{rows}\r\n");
                session.data(channel, russh::CryptoVec::from_slice(reply.as_bytes()))?;
            } else if text.contains("exit") {
                session.exit_status_request(channel, 7)?;
                session.eof(channel)?;
                session.close(channel)?;
            } else {
                session.data(channel, russh::CryptoVec::from_slice(data))?;
            }
            Ok(())
        }
    }

    /// 启动临时 SSH 服务端，返回监听端口；连接在后台任务中处理。
    async fn spawn_test_server(
        user: &'static str,
        pass: &'static str,
        host_key: Option<PrivateKey>,
    ) -> (u16, Arc<Mutex<(u32, u32)>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let last_size = Arc::new(Mutex::new((0u32, 0u32)));

        let host_key = host_key.unwrap_or_else(|| {
            PrivateKey::random(
                &mut russh::keys::ssh_key::rand_core::OsRng,
                Algorithm::Ed25519,
            )
            .unwrap()
        });
        let config = Arc::new(russh::server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: None,
            ..Default::default()
        });

        let server = TestSshServer {
            user,
            pass,
            last_size: last_size.clone(),
        };
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let config = config.clone();
                let server = server.clone();
                tokio::spawn(async move {
                    let _ = russh::server::run_stream(config, socket, server).await;
                });
            }
        });
        (port, last_size)
    }

    async fn next_event(rx: &mut mpsc::Receiver<SshEvent>) -> SshEvent {
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("等待 SSH 会话事件超时")
            .expect("SSH 会话事件通道已关闭")
    }

    /// 读取事件直到输出中出现指定文本，返回累积的输出。
    async fn read_until(rx: &mut mpsc::Receiver<SshEvent>, needle: &str) -> String {
        let mut output = String::new();
        loop {
            match next_event(rx).await {
                SshEvent::Output(bytes) => {
                    output.push_str(&String::from_utf8_lossy(&bytes));
                    if output.contains(needle) {
                        return output;
                    }
                }
                SshEvent::Ready => {}
                other => panic!("等待输出 {needle:?} 时收到意外事件: {other:?}"),
            }
        }
    }

    fn params(port: u16, user: &str, pass: &str) -> SshConnectParams {
        SshConnectParams {
            host: "127.0.0.1".to_string(),
            port,
            user: user.to_string(),
            pass: pass.to_string(),
            cols: 100,
            rows: 30,
        }
    }

    #[tokio::test]
    async fn session_runs_shell_echo_resize_and_exit() {
        let (port, last_size) = spawn_test_server("tester", "secret", None).await;
        let known_hosts = Arc::new(Mutex::new(KnownHosts::load(None)));
        let (event_tx, mut event_rx) = mpsc::channel(32);
        let session = start_session(
            params(port, "tester", "secret"),
            known_hosts.clone(),
            event_tx,
        );

        match next_event(&mut event_rx).await {
            SshEvent::Ready => {}
            other => panic!("期望 Ready，实际 {other:?}"),
        }
        let banner = read_until(&mut event_rx, "welcome").await;
        assert!(banner.contains("welcome 100x30"), "banner = {banner:?}");
        assert_eq!(*last_size.lock().unwrap(), (100, 30));

        assert!(session.send_input(b"ping\n".to_vec()).await);
        let echoed = read_until(&mut event_rx, "ping").await;
        assert!(echoed.contains("ping"));

        assert!(session.resize(120, 40).await);
        assert!(session.send_input(b"size\n".to_vec()).await);
        let size = read_until(&mut event_rx, "size 120x40").await;
        assert!(size.contains("size 120x40"));

        assert!(session.send_input(b"exit\n".to_vec()).await);
        match next_event(&mut event_rx).await {
            SshEvent::Exit { code, .. } => assert_eq!(code, 7),
            other => panic!("期望 Exit，实际 {other:?}"),
        }
        session.stop().await;

        // 首次连接的主机密钥已被记录
        let known = known_hosts.lock().unwrap();
        assert!(known.entries.contains_key(&format!("[127.0.0.1]:{port}")));
    }

    #[tokio::test]
    async fn session_reports_auth_failure() {
        let (port, _) = spawn_test_server("tester", "secret", None).await;
        let known_hosts = Arc::new(Mutex::new(KnownHosts::load(None)));
        let (event_tx, mut event_rx) = mpsc::channel(32);
        let session = start_session(params(port, "tester", "wrong"), known_hosts, event_tx);

        match next_event(&mut event_rx).await {
            SshEvent::Error { code, detail } => {
                assert_eq!(code, STATUS_SSH_AUTH_FAILED);
                assert!(detail.contains("认证失败"), "detail = {detail}");
            }
            other => panic!("期望认证失败错误，实际 {other:?}"),
        }
        session.stop().await;
    }

    #[tokio::test]
    async fn session_rejects_changed_host_key() {
        let (port, _) = spawn_test_server("tester", "secret", None).await;
        let known_hosts = Arc::new(Mutex::new(KnownHosts::load(None)));
        {
            let mut known = known_hosts.lock().unwrap();
            // 预置一份不同的主机公钥，模拟中间人/主机重装后的密钥变化
            known.entries.insert(
                format!("[127.0.0.1]:{port}"),
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    .to_string(),
            );
        }
        let (event_tx, mut event_rx) = mpsc::channel(32);
        let session = start_session(params(port, "tester", "secret"), known_hosts, event_tx);

        match next_event(&mut event_rx).await {
            SshEvent::Error { code, detail } => {
                assert_eq!(code, STATUS_SSH_HOST_KEY_FAILED);
                assert!(detail.contains("主机密钥"), "detail = {detail}");
            }
            other => panic!("期望主机密钥错误，实际 {other:?}"),
        }
        session.stop().await;
    }

    #[tokio::test]
    async fn session_reports_connection_failure() {
        // 先占用一个端口再释放，确保该端口无人监听
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let known_hosts = Arc::new(Mutex::new(KnownHosts::load(None)));
        let (event_tx, mut event_rx) = mpsc::channel(32);
        let session = start_session(params(port, "tester", "secret"), known_hosts, event_tx);

        match next_event(&mut event_rx).await {
            SshEvent::Error { code, detail } => {
                assert_eq!(code, STATUS_SSH_CONNECT_FAILED);
                assert!(detail.contains("SSH 连接失败"), "detail = {detail}");
            }
            other => panic!("期望连接失败错误，实际 {other:?}"),
        }
        session.stop().await;
    }
}
