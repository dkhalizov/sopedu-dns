//! Writable UI contract exercised against the real binary and DNS listener.
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RecordType},
};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct Running {
    child: Child,
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}
fn start(path: &Path, ui: SocketAddr) -> Running {
    let child = Command::new(env!("CARGO_BIN_EXE_sopedu-dns"))
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let server = Running { child };
    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(ui).is_err() {
        assert!(Instant::now() < deadline, "server did not start");
        thread::sleep(Duration::from_millis(20));
    }
    server
}

struct Response {
    status: u16,
    head: String,
    body: String,
}
fn request(addr: SocketAddr, method: &str, path: &str, body: &str, cookie: &str, origin: bool) -> Response {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let origin = if origin { format!("Origin: http://{addr}\r\n") } else { String::new() };
    let message = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nCookie: {cookie}\r\n{origin}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    stream.write_all(message.as_bytes()).unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).unwrap_or_else(|e| panic!("{method} {path}: {e}"));
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    Response { status: head.split_whitespace().nth(1).unwrap().parse().unwrap(), head: head.into(), body: body.into() }
}
fn hidden(html: &str, name: &str) -> String {
    html.split_once(&format!("name=\"{name}\" value=\"")).unwrap().1.split('"').next().unwrap().to_string()
}
fn encode(text: &str) -> String {
    text.bytes().map(|b| format!("%{b:02X}")).collect()
}
fn form(csrf: &str, revision: &str, action: &str, rules: &str) -> String {
    format!("csrf={csrf}&revision={revision}&action={action}&rules={}", encode(rules))
}
fn login(ui: SocketAddr, password: &str) -> (String, String, String) {
    let response = request(ui, "POST", "/login", &format!("password={}", encode(password)), "", true);
    assert_eq!(response.status, 303, "{}", response.body);
    assert!(response.head.contains("HttpOnly; SameSite=Strict; Path=/; Max-Age=3600"));
    let cookie = response
        .head
        .lines()
        .find_map(|line| line.strip_prefix("set-cookie: "))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let page = request(ui, "GET", "/rules", "", &cookie, false);
    assert_eq!(page.status, 200);
    (cookie, hidden(&page.body, "csrf"), hidden(&page.body, "revision"))
}
fn dns(addr: SocketAddr, name: &str) -> ResponseCode {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut q = Message::new(57, MessageType::Query, OpCode::Query);
    q.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    socket.send_to(&q.to_vec().unwrap(), addr).unwrap();
    let mut data = [0; 4096];
    let size = socket.recv(&mut data).unwrap();
    Message::from_vec(&data[..size]).unwrap().metadata.response_code
}

#[test]
fn password_hash_helper_reads_stdin_and_handles_line_endings() {
    use argon2::{Argon2, PasswordHash, PasswordVerifier};
    for ending in ["", "\n", "\r\n"] {
        let mut helper = Command::new(env!("CARGO_BIN_EXE_sopedu-dns"))
            .arg("--hash-ui-password")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let password = format!("test {:032x}", rand::random::<u128>());
        write!(helper.stdin.take().unwrap(), "{password}{ending}").unwrap();
        let output = helper.wait_with_output().unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        let hash = PasswordHash::new(text.trim()).unwrap();
        Argon2::default().verify_password(password.as_bytes(), &hash).unwrap();
        assert!(!text.contains(&password));
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn editable_rules_auth_csrf_conflicts_persistence_restore_and_dns() {
    let dir =
        Temp(std::env::temp_dir().join(format!("sopedu-editable-{}-{}", std::process::id(), rand::random::<u64>())));
    fs::create_dir_all(&dir.0).unwrap();
    let password = format!("test {:032x}", rand::random::<u128>());
    let secret = dir.0.join("password.hash");
    fs::write(&secret, sopedu_dns::ui_control::hash_password(&password).unwrap()).unwrap();
    let dns_addr = addr();
    let ui = addr();
    let path = dir.0.join("config.toml");
    let config = format!("listen = \"{dns_addr}\"\nui_listen = \"{ui}\"\nui_editable = true\nui_password_hash_file = \"{}\"\nstate_dir = \"{}\"\nupstreams = []\nblocklists = []\nuser_rules = [\"||base.example.com^\"]\n", secret.display(), dir.0.join("state").display());
    fs::write(&path, &config).unwrap();
    let server = start(&path, ui);
    assert_eq!(request(ui, "GET", "/rules", "", "", false).status, 303);
    assert_eq!(request(ui, "GET", "/api/log", "", "", false).status, 401);
    assert_eq!(request(ui, "GET", "/healthz", "", "", false).status, 200);
    assert_eq!(request(ui, "POST", "/rules", "action=save&rules=", "", true).status, 401);
    assert_eq!(request(ui, "POST", "/login", "password=anything", "", false).status, 403);
    let (cookie, csrf, revision) = login(ui, &password);
    assert_eq!(dns(dns_addr, "base.example.com"), ResponseCode::NXDomain);
    assert_eq!(request(ui, "POST", "/rules", &form("forged", &revision, "save", ""), &cookie, true).status, 403);
    assert!(!dir.0.join("state/state.toml").exists());
    let invalid = request(ui, "POST", "/rules", &form(&csrf, &revision, "save", "||bad"), &cookie, true);
    assert_eq!(invalid.status, 422);
    assert!(invalid.body.contains("||bad"));
    assert!(!dir.0.join("state/state.toml").exists());
    let preview =
        request(ui, "POST", "/rules", &form(&csrf, &revision, "validate", "||saved.example.com^"), &cookie, true);
    assert_eq!(preview.status, 200);
    assert!(!dir.0.join("state/state.toml").exists());
    let saved = request(ui, "POST", "/rules", &form(&csrf, &revision, "save", "||saved.example.com^"), &cookie, true);
    assert_eq!(saved.status, 200, "{}", saved.body);
    assert!(saved.body.contains("Rules saved and applied"));
    assert_eq!(dns(dns_addr, "saved.example.com"), ResponseCode::NXDomain);
    assert_eq!(dns(dns_addr, "base.example.com"), ResponseCode::ServFail);
    assert_eq!(fs::read_to_string(&path).unwrap(), config, "base config is never edited");
    let conflict =
        request(ui, "POST", "/rules", &form(&csrf, &revision, "save", "||rejected.example.com^"), &cookie, true);
    assert_eq!(conflict.status, 409);
    assert_eq!(hidden(&conflict.body, "revision"), revision, "stale form stays stale");
    assert_eq!(dns(dns_addr, "saved.example.com"), ResponseCode::NXDomain);

    // Unrelated external config changes preserve the overlay, invalidate old
    // forms, and leave the warm runtime operational during reload.
    let saved_revision = hidden(&saved.body, "revision");
    fs::write(&path, format!("{config}\nlog_queries = true\n")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let page = request(ui, "GET", "/rules", "", &cookie, false);
        if hidden(&page.body, "revision") != saved_revision {
            break;
        }
        assert!(Instant::now() < deadline, "config reload did not apply");
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(request(ui, "POST", "/rules", &form(&csrf, &saved_revision, "restore", ""), &cookie, true).status, 409);
    assert_eq!(dns(dns_addr, "saved.example.com"), ResponseCode::NXDomain);
    drop(server);

    let server = start(&path, ui);
    assert_eq!(request(ui, "GET", "/api/log", "", &cookie, false).status, 401, "restart revokes sessions");
    assert_eq!(dns(dns_addr, "saved.example.com"), ResponseCode::NXDomain, "saved rules survive restart");
    let (cookie, csrf, revision) = login(ui, &password);
    let cleared = request(ui, "POST", "/rules", &form(&csrf, &revision, "save", ""), &cookie, true);
    assert_eq!(cleared.status, 200);
    assert_eq!(dns(dns_addr, "saved.example.com"), ResponseCode::ServFail);
    let restored =
        request(ui, "POST", "/rules", &form(&csrf, &hidden(&cleared.body, "revision"), "restore", ""), &cookie, true);
    assert_eq!(restored.status, 200);
    assert_eq!(dns(dns_addr, "base.example.com"), ResponseCode::NXDomain);
    let dashboard = request(ui, "GET", "/", "", &cookie, false);
    assert!(dashboard.body.contains("Disable blocking"));
    let revision = hidden(&dashboard.body, "revision");
    let toggle = format!("csrf={csrf}&revision={revision}&action=disable");
    assert_eq!(request(ui, "POST", "/settings", &toggle, "", true).status, 401);
    assert_eq!(request(ui, "POST", "/settings", "action=disable", &cookie, true).status, 403);
    assert_eq!(request(ui, "POST", "/settings", &toggle, &cookie, true).status, 303);
    assert_eq!(request(ui, "POST", "/settings", &toggle, &cookie, true).status, 409);
    assert_eq!(dns(dns_addr, "base.example.com"), ResponseCode::ServFail);
    drop(server);
    let server = start(&path, ui);
    assert_eq!(dns(dns_addr, "base.example.com"), ResponseCode::ServFail);
    let (cookie, csrf, _) = login(ui, &password);
    let update = |action: &str| {
        let page = request(ui, "GET", "/clients", "", &cookie, false);
        let revision = hidden(&page.body, "revision");
        request(ui, "POST", "/settings", &format!("csrf={csrf}&revision={revision}&action={action}"), &cookie, true)
    };
    assert_eq!(update("client&ip=bad&name=x&filter=off").status, 422);
    let client = update("client&ip=127.0.0.1&name=TV%3C1%3E&filter=off");
    assert_eq!(client.status, 303, "{}", client.body);
    assert_eq!(update("enable").status, 303);
    assert_eq!(dns(dns_addr, "base.example.com"), ResponseCode::ServFail);
    let clients = request(ui, "GET", "/clients", "", &cookie, false);
    assert!(clients.body.contains("TV&lt;1&gt;"));
    assert_eq!(update("reset&ip=127.0.0.1").status, 303);
    assert_eq!(dns(dns_addr, "base.example.com"), ResponseCode::NXDomain);
    let logout = request(ui, "POST", "/logout", &format!("csrf={csrf}"), &cookie, true);
    assert_eq!(logout.status, 303);
    assert_eq!(request(ui, "GET", "/api/log", "", &cookie, false).status, 401);
    drop(server);
    let _server = start(&path, ui);
    assert_eq!(dns(dns_addr, "base.example.com"), ResponseCode::NXDomain, "restore survives restart");
}
