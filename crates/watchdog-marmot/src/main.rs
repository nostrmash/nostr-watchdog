//! Local Marmot helper.
//!
//! The watchdog process connects to the Unix socket. This binary owns the MDK
//! runtime. It is not part of the Cloudflare deployment.

use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use watchdog_marmot::Session;

fn main() {
    tighten_umask();
    let preview: Vec<String> = std::env::args().skip(1).collect();
    let identity_only = preview
        .iter()
        .any(|arg| arg == "--write-identity" || arg == "--normalize-pubkey");
    if !identity_only {
        let allow_loopback = preview.iter().any(|arg| arg == "--allow-loopback");
        if let Err(error) = watchdog_marmot::install_egress(allow_loopback) {
            eprintln!("watchdog-marmot egress failed: {error}");
            std::process::exit(1);
        }
    }
    // MDK futures are deep. Upstream integration tests use an 8 MiB worker stack.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
        .expect("runtime");
    runtime.block_on(run());
}

async fn run() {
    let mut root = None;
    let mut socket = None;
    let mut relays = Vec::new();
    let mut allow_loopback = false;
    let mut write_identity = None;
    let mut normalize_pubkey = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => root = args.next().map(PathBuf::from),
            "--socket" => socket = args.next().map(PathBuf::from),
            "--relay" => {
                if let Some(relay) = args.next() {
                    relays.push(relay);
                }
            }
            "--allow-loopback" => allow_loopback = true,
            "--write-identity" => write_identity = args.next().map(PathBuf::from),
            "--normalize-pubkey" => normalize_pubkey = args.next(),
            _ => {}
        }
    }
    if let Some(value) = normalize_pubkey {
        match normalize_public_key(&value) {
            Ok(hex_key) => println!("{hex_key}"),
            Err(error) => {
                eprintln!("watchdog-marmot public key: {error}");
                std::process::exit(2);
            }
        }
        return;
    }
    if let Some(path) = write_identity {
        if let Err(error) = write_identity_file(&path) {
            eprintln!("watchdog-marmot identity failed: {error}");
            std::process::exit(1);
        }
        return;
    }
    let Some(root) = root else {
        eprintln!("watchdog-marmot requires --root");
        std::process::exit(2);
    };
    let socket = socket.unwrap_or_else(|| root.join("watchdog.sock"));
    let session = match watchdog_marmot::open(&root, &relays, allow_loopback) {
        Ok(session) => session,
        Err(error) => {
            eprintln!("watchdog-marmot open failed: {error}");
            std::process::exit(1);
        }
    };
    // The process lock is already held. A socket left by a dead helper is stale.
    if socket.exists() {
        let _ = std::fs::remove_file(&socket);
    }
    let listener = match UnixListener::bind(&socket) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("watchdog-marmot socket failed: {error}");
            std::process::exit(1);
        }
    };
    let health_path = root.join("health.sock");
    if health_path.exists() {
        let _ = std::fs::remove_file(&health_path);
    }
    let health = match UnixListener::bind(&health_path) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("watchdog-marmot health socket failed: {error}");
            std::process::exit(1);
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::set_permissions(&health_path, std::fs::Permissions::from_mode(0o600));
    }
    let health_permits = Arc::new(tokio::sync::Semaphore::new(4));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = health.accept().await else {
                break;
            };
            let Ok(permit) = health_permits.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            tokio::spawn(async move {
                let _permit = permit;
                let (_, mut write) = stream.into_split();
                let response = json!({"ok": true, "pong": true});
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    write_json(&mut write, response),
                )
                .await;
            });
        }
    });
    let mut terminate =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("sigterm");
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = terminate.recv() => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { break };
                if let Err(error) = handle(&session, stream).await {
                    eprintln!("watchdog-marmot request failed: {error}");
                }
            }
        }
    }
    let _ = session.shutdown().await;
}

async fn handle(session: &Session, mut stream: UnixStream) -> Result<(), String> {
    let line = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        read_bounded_line(&mut stream, 65_536),
    )
    .await
    {
        Ok(Ok(line)) => line,
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err("request_timeout".to_string()),
    };
    let (_, mut write) = stream.into_split();
    let request: Value = match serde_json::from_str(&line) {
        Ok(value) => value,
        Err(_) => {
            return write_json(&mut write, json!({"ok": false, "error": "request_invalid"})).await;
        }
    };
    let response = dispatch(session, request).await;
    match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        write_json(&mut write, response),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err("response_timeout".to_string()),
    }
}

async fn dispatch(session: &Session, request: Value) -> Value {
    let op = request.get("op").and_then(Value::as_str).unwrap_or("");
    let conversation = match request.get("conversation").cloned().map(serde_json::from_value).transpose() {
        Ok(config) => config.unwrap_or_else(watchdog_core::marmot_conversation::ConversationConfig::default),
        Err(_) => return json!({"ok": false, "error": "invalid_marmot_conversation_mode"}),
    };
    if let Err(error) = conversation.validate() {
        return json!({"ok": false, "error": error});
    }
    let result = match op {
        "ping" => Ok(json!({"pong": true})),
        "import" => {
            let nsec = request
                .get("nsec")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let relays = strings(request.get("relays"));
            if nsec.is_empty() {
                Err("sender_missing".to_string())
            } else {
                session
                    .import_sender(nsec, &relays)
                    .await
                    .map(|account| json!({"account": account}))
            }
        }
        "create_group" => {
            let account = text(&request, "account");
            let members = strings(request.get("members"));
            session
                .create_conversation(&account, &members, &conversation)
                .await
                .map(|group| json!({"group": group}))
        }
        "reonboard" => {
            let account = text(&request, "account");
            let members = strings(request.get("members"));
            session
                .reonboard(&account, &members)
                .await
                .map(|group| json!({"group": group}))
        }
        "members" => {
            let account = text(&request, "account");
            let group = text(&request, "group");
            session
                .member_ids(&account, &group)
                .await
                .map(|members| json!({"members": members}))
        }
        "send" | "deliver" => {
            let alert = text(&request, "alert");
            let account = text(&request, "account");
            let group = text(&request, "group");
            let body = text(&request, "text");
            let allow = strings(request.get("allow"));
            let project = text(&request, "project");
            if op == "deliver" {
                session.deliver(&alert, &project, &account, &group, &body, &allow).await
            } else {
                session.send_in_project(&alert, &project, &account, &group, &body, &allow).await
            }
        }
        "onboard" => {
            let operation_id = text(&request, "operation_id");
            let nsec = text(&request, "nsec");
            let recipient = text(&request, "recipient");
            let relays = strings(request.get("relays"));
            let replace = request
                .get("replace")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if nsec.is_empty() {
                Err("sender_missing".to_string())
            } else {
                session
                    .onboard_conversation(&operation_id, nsec, &relays, &recipient, replace, &conversation)
                    .await
            }
        }
        "onboard_status" => {
            let operation_id = text(&request, "operation_id");
            session.onboard_status(&operation_id)
        }
        "identity" => {
            let account = text(&request, "account");
            let recipient = text(&request, "recipient");
            let group = text(&request, "group");
            session.identity(&account, &recipient, &group).await
        }
        "readiness" => {
            let account = text(&request, "account");
            let recipient = text(&request, "recipient");
            let group = text(&request, "group");
            session.readiness(&account, &recipient, &group).await
        }
        "conversation_readiness" => session.conversation_readiness(
            &text(&request, "account"), &text(&request, "recipient"), &text(&request, "group"), &conversation,
        ).await,
        "migrate" => session.migrate(
            &text(&request, "action"), &text(&request, "project"), &text(&request, "operation_id"),
            &text(&request, "account"), &text(&request, "recipient"), &text(&request, "group"), &conversation,
        ).await,
        "sync" => session.sync().await.map(|_| json!({"synced": true})),
        _ => Err("op_invalid".to_string()),
    };
    match result {
        Ok(mut value) => {
            if let Some(object) = value.as_object_mut() {
                object.insert("ok".to_string(), Value::Bool(true));
            }
            value
        }
        Err(error) => json!({"ok": false, "error": error}),
    }
}

fn text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

async fn read_bounded_line(stream: &mut UnixStream, max: usize) -> Result<String, String> {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = stream
            .read(&mut byte)
            .await
            .map_err(|error| error.to_string())?;
        if read == 0 || byte[0] == b'\n' {
            break;
        }
        if bytes.len() >= max {
            return Err("request_too_large".to_string());
        }
        bytes.push(byte[0]);
    }
    if bytes.is_empty() {
        return Err("request_invalid".to_string());
    }
    String::from_utf8(bytes).map_err(|_| "request_invalid".to_string())
}

fn tighten_umask() {
    #[cfg(unix)]
    unsafe {
        // macOS mode_t is 16 bits. Linux mode_t is 32 bits. The value is
        // zero-extended in the register either way.
        #[cfg(target_os = "linux")]
        type Mode = u32;
        #[cfg(not(target_os = "linux"))]
        type Mode = u16;
        extern "C" {
            fn umask(mask: Mode) -> Mode;
        }
        umask(0o077);
    }
}

fn normalize_public_key(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.starts_with("nsec") {
        return Err("secret_refused".to_string());
    }
    if trimmed.len() == 64 && trimmed.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Ok(trimmed.to_ascii_lowercase());
    }
    nostr::prelude::PublicKey::parse(trimmed)
        .map(|key| key.to_hex())
        .map_err(|_| "pubkey_invalid".to_string())
}

fn write_identity_file(path: &std::path::Path) -> Result<(), String> {
    use nostr::prelude::{Keys, ToBech32};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let keys = Keys::generate();
    let secret = keys
        .secret_key()
        .to_bech32()
        .map_err(|_| "identity_failed".to_string())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| format!("identity_path: {error}"))?;
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| format!("identity_path: {error}"))?;
    file.write_all(secret.as_bytes())
        .map_err(|error| format!("identity_path: {error}"))?;
    file.write_all(b"\n")
        .map_err(|error| format!("identity_path: {error}"))?;
    file.sync_all()
        .map_err(|error| format!("identity_path: {error}"))?;
    println!("{}", keys.public_key().to_hex());
    Ok(())
}

async fn write_json(
    write: &mut tokio::net::unix::OwnedWriteHalf,
    value: Value,
) -> Result<(), String> {
    let mut bytes = serde_json::to_vec(&value).map_err(|_| "response_encode".to_string())?;
    bytes.push(b'\n');
    write
        .write_all(&bytes)
        .await
        .map_err(|error| error.to_string())
}
