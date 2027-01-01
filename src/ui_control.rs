//! Optional control-plane state. Nothing here is called by a DNS request.
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use argon2::{password_hash::SaltString, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier};
use serde::{Deserialize, Serialize};

use crate::{config::Config, http::Reply, ui};

pub const MAX_STATE_BYTES: u64 = 64 * 1024;
const SESSION_TTL: Duration = Duration::from_secs(3600);
const LOGIN_INTERVAL: Duration = Duration::from_secs(5);
const MAX_SESSIONS: usize = 8;
const COOKIE: &str = "sopedu_session";

pub fn hash_password(password: &str) -> Result<String, String> {
    if !(12..=1024).contains(&password.len()) {
        return Err("UI password must contain 12..=1024 bytes".into());
    }
    let salt = SaltString::encode_b64(&rand::random::<[u8; 16]>()).map_err(|_| "cannot create salt")?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| "cannot hash password".into())
}

fn bounded_read(path: &Path, max: u64) -> Result<String, String> {
    let file = File::open(path).map_err(|_| "cannot read UI state or secret file".to_string())?;
    let mut text = String::new();
    file.take(max + 1).read_to_string(&mut text).map_err(|_| "invalid UI state or secret file".to_string())?;
    if text.len() as u64 > max {
        return Err("UI state or secret file exceeds size limit".into());
    }
    Ok(text)
}

/// Secret file values/errors never reach logs or rendered config diagnostics.
pub fn read_password_hash(path: &Path) -> Result<String, String> {
    let text = bounded_read(path, 1024)?;
    let text = text.trim();
    let parsed = PasswordHash::new(text).map_err(|_| "invalid ui_password_hash_file".to_string())?;
    let params = Params::try_from(&parsed).map_err(|_| "invalid Argon2 parameters".to_string())?;
    if parsed.algorithm.as_str() != "argon2id"
        || parsed.version != Some(19)
        || parsed.salt.is_none()
        || parsed.hash.is_none()
        || !(19456..=65536).contains(&params.m_cost())
        || !(2..=4).contains(&params.t_cost())
        || !(1..=4).contains(&params.p_cost())
    {
        return Err("ui_password_hash_file needs Argon2id v19, m=19456..65536, t=2..4, p=1..4".into());
    }
    Ok(text.to_string())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub name: String,
    pub bypass: bool,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Overlay {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_rules: Option<Vec<String>>,
    pub blocking_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub clients: BTreeMap<IpAddr, Client>,
}

pub fn state_path(cfg: &Config) -> PathBuf {
    cfg.state_dir.join("state.toml")
}

pub fn read_overlay(cfg: &Config) -> Result<Overlay, String> {
    let path = state_path(cfg);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Overlay { version: 1, ..Overlay::default() }),
        Ok(meta) if !meta.file_type().is_file() => return Err("UI state must be a regular file".into()),
        Err(_) => return Err("cannot inspect UI state".into()),
        _ => {}
    }
    let text = bounded_read(&path, MAX_STATE_BYTES)?;
    let overlay: Overlay = toml::from_str(&text).map_err(|_| "invalid UI state.toml".to_string())?;
    if overlay.version != 1 {
        return Err("unsupported UI state version".into());
    }
    if let Some(rules) = &overlay.user_rules {
        let checked = ui::validate_rules(&rules.join("\n"));
        // Each persisted element is exactly one rule, not a comment or a
        // newline-separated fragment that Config's parser would skip.
        if checked.cut
            || checked.error_count != 0
            || rules.iter().any(|r| r.contains(['\n', '\r']) || !matches!(crate::rules::parse_rule(r), Ok(Some(_))))
        {
            return Err("invalid user rules in UI state".into());
        }
    }
    Ok(overlay)
}

impl Overlay {
    pub fn apply(&self, cfg: &mut Config) -> Result<(), String> {
        if let Some(rules) = &self.user_rules {
            cfg.user_rules.clone_from(rules);
        }
        if let Some(enabled) = self.blocking_enabled {
            cfg.blocking_enabled = enabled;
        }
        cfg.no_filter_clients.retain(|ip| !self.clients.contains_key(ip));
        cfg.client_names.retain(|key, _| !key.trim().parse::<IpAddr>().is_ok_and(|ip| self.clients.contains_key(&ip)));
        for (ip, client) in &self.clients {
            if client.name.len() > 128 || client.name.chars().any(char::is_control) {
                return Err("Client names must be at most 128 bytes without control characters.".into());
            }
            if !client.name.is_empty() {
                cfg.client_names.insert(ip.to_string(), client.name.clone());
            }
            if client.bypass {
                cfg.no_filter_clients.push(*ip);
            }
        }
        Ok(())
    }
}

pub fn apply_overlay(cfg: &mut Config) -> Result<(), String> {
    if cfg.ui_editable {
        read_overlay(cfg)?.apply(cfg)?;
        cfg.validate()?;
    }
    Ok(())
}

/// Atomically replace all overrides together, preserving independent edits.
pub fn persist(cfg: &Config, overlay: &Overlay) -> Result<(), String> {
    let text = toml::to_string(overlay).map_err(|_| "cannot encode UI state")?;
    if text.len() as u64 > MAX_STATE_BYTES {
        return Err("UI state exceeds size limit".into());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&cfg.state_dir).map_err(|_| "cannot create UI state directory")?;
    let temp = cfg.state_dir.join(format!(".state-{}.tmp", token()));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, state_path(cfg))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
        return Err("cannot persist UI state; active rules unchanged".into());
    }
    // Rename committed: publish even if directory fsync is unsupported. Do
    // not report failure after disk changed and leave the runtime behind.
    if File::open(&cfg.state_dir).and_then(|dir| dir.sync_all()).is_err() {
        crate::log::log("warn", "ui_state_directory_sync_failed", &[]);
    }
    Ok(())
}

fn token() -> String {
    // rand::random uses the securely seeded thread RNG; 256 bits per token.
    rand::random::<[u8; 32]>().iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Session {
    id: String,
    csrf: String,
    expires: Instant,
}

struct Sessions {
    sessions: Vec<Session>,
    next_login: Instant,
}

pub struct Auth {
    hash: String,
    state: Mutex<Sessions>,
    /// A separate gate: never hold the session lock during Argon2 work.
    verifier: Mutex<()>,
}

impl Auth {
    pub fn new(cfg: &Config) -> Result<Self, String> {
        Ok(Self {
            hash: read_password_hash(&cfg.ui_password_hash_file)?,
            state: Mutex::new(Sessions { sessions: Vec::new(), next_login: Instant::now() }),
            verifier: Mutex::new(()),
        })
    }

    pub fn csrf(&self, cookie: Option<&str>) -> Option<String> {
        let id = cookie?.split(';').filter_map(|c| c.trim().split_once('=')).find(|(k, _)| *k == COOKIE)?.1;
        let mut state = self.state.lock().unwrap();
        state.sessions.retain(|s| s.expires > Instant::now());
        state.sessions.iter().find(|s| s.id == id).map(|s| s.csrf.clone())
    }

    pub fn login(&self, password: &str) -> Reply {
        let Ok(_verify) = self.verifier.try_lock() else {
            return Reply::new(429, ui::HTML, login_page("Login busy; retry in five seconds."));
        };
        {
            let mut state = self.state.lock().unwrap();
            let now = Instant::now();
            if now < state.next_login {
                return Reply::new(429, ui::HTML, login_page("Too many attempts; retry in five seconds."));
            }
            state.next_login = now + LOGIN_INTERVAL;
        }
        if password.len() > 1024
            || Argon2::default().verify_password(password.as_bytes(), &PasswordHash::new(&self.hash).unwrap()).is_err()
        {
            return Reply::new(401, ui::HTML, login_page("Incorrect password."));
        }
        let mut state = self.state.lock().unwrap();
        state.sessions.retain(|s| s.expires > Instant::now());
        if state.sessions.len() == MAX_SESSIONS {
            state.sessions.remove(0);
        }
        let id = token();
        state.sessions.push(Session { id: id.clone(), csrf: token(), expires: Instant::now() + SESSION_TTL });
        let mut reply = redirect("/");
        // Writable mode is loopback-only: supports local HTTP / port-forward.
        reply.cookie = Some(format!("{COOKIE}={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600"));
        reply
    }

    pub fn logout(&self, csrf: &str) -> Reply {
        self.state.lock().unwrap().sessions.retain(|s| s.csrf != csrf);
        let mut reply = redirect("/login");
        reply.cookie = Some(format!("{COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"));
        reply
    }
}

pub fn redirect(path: &'static str) -> Reply {
    let mut reply = Reply::new(303, ui::HTML, "");
    reply.location = Some(path);
    reply
}

pub fn login_page(message: &str) -> String {
    ui::shell("rules", &format!(
        "<section class=\"card\"><h2>Administrator login</h2><p>{}</p>\
         <p class=\"muted\">Manage blocking, clients and rules. Sessions expire after one hour.</p>\
         <form method=\"post\" action=\"/login\"><label>Password \
         <input type=\"password\" name=\"password\" required maxlength=\"1024\" autocomplete=\"current-password\"></label> \
         <button type=\"submit\">Log in</button></form></section>", ui::esc(message)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("sopedu-ui-{}", token()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn password() -> &'static str {
        static PASSWORD: OnceLock<String> = OnceLock::new();
        PASSWORD.get_or_init(token)
    }

    fn config(dir: &Temp) -> Config {
        static HASH: OnceLock<String> = OnceLock::new();
        let secret = dir.0.join("secret");
        fs::write(&secret, HASH.get_or_init(|| hash_password(password()).unwrap())).unwrap();
        Config { ui_editable: true, state_dir: dir.0.join("state"), ui_password_hash_file: secret, ..Config::default() }
    }

    fn persist(cfg: &Config, user_rules: Option<Vec<String>>) -> Result<(), String> {
        super::persist(cfg, &Overlay { version: 1, user_rules, ..Overlay::default() })
    }

    #[test]
    fn overlay_is_opt_in_bounded_and_distinguishes_empty_from_restore() {
        let dir = Temp::new();
        let mut cfg = config(&dir);
        cfg.user_rules = vec!["||base.test^".into()];
        persist(&cfg, Some(vec![])).unwrap();
        apply_overlay(&mut cfg).unwrap();
        assert!(cfg.user_rules.is_empty());
        persist(&cfg, None).unwrap();
        cfg.user_rules = vec!["||base.test^".into()];
        apply_overlay(&mut cfg).unwrap();
        assert_eq!(cfg.user_rules, ["||base.test^"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(state_path(&cfg)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        for text in [
            "version = 2",
            "version = 1\nunknown = true",
            "version = 1\nuser_rules = [\"||bad\"]",
            "version = 1\nuser_rules = [\"||first.test^\\n||second.test^\"]",
        ] {
            fs::write(state_path(&cfg), text).unwrap();
            assert!(apply_overlay(&mut cfg).is_err());
        }
        fs::write(state_path(&cfg), " ".repeat(MAX_STATE_BYTES as usize + 1)).unwrap();
        assert!(apply_overlay(&mut cfg).is_err());
        cfg.ui_editable = false;
        assert!(apply_overlay(&mut cfg).is_ok(), "read-only mode ignores overlay");
    }

    #[test]
    fn failed_persistence_preserves_the_previous_overlay() {
        let dir = Temp::new();
        let cfg = config(&dir);
        persist(&cfg, Some(vec!["||saved.test^".into()])).unwrap();
        let before = fs::read(state_path(&cfg)).unwrap();
        assert!(persist(&cfg, Some(vec!["x".repeat(MAX_STATE_BYTES as usize)])).is_err());
        assert_eq!(fs::read(state_path(&cfg)).unwrap(), before);
        let mut blocked = cfg.clone();
        blocked.state_dir = dir.0.join("file");
        fs::write(&blocked.state_dir, "not a directory").unwrap();
        assert!(persist(&blocked, None).is_err());
        assert_eq!(fs::read(state_path(&cfg)).unwrap(), before);
    }

    #[test]
    fn auth_limits_work_and_expires_and_revokes_sessions() {
        let dir = Temp::new();
        let cfg = config(&dir);
        let auth = Auth::new(&cfg).unwrap();
        assert_eq!(auth.login(&token()).status, 401);
        assert_eq!(auth.login(password()).status, 429);
        auth.state.lock().unwrap().next_login = Instant::now();
        let reply = auth.login(password());
        assert_eq!(reply.status, 303);
        let cookie = reply.cookie.unwrap();
        assert!(cookie.contains("HttpOnly; SameSite=Strict; Path=/; Max-Age=3600"));
        let csrf = auth.csrf(Some(&cookie)).unwrap();
        assert_eq!(csrf.len(), 64);
        assert!(auth.csrf(Some("sopedu_session=forged")).is_none());
        assert_eq!(auth.logout(&csrf).status, 303);
        assert!(auth.csrf(Some(&cookie)).is_none());
        let mut state = auth.state.lock().unwrap();
        state.sessions.push(Session {
            id: "old".into(),
            csrf: "expired".into(),
            expires: Instant::now() - SESSION_TTL,
        });
        drop(state);
        assert!(auth.csrf(Some("sopedu_session=old")).is_none());
        let _held = auth.verifier.lock().unwrap();
        assert_eq!(auth.login(password()).status, 429);
    }

    #[test]
    fn writable_config_requires_loopback_and_a_bounded_argon2id_hash() {
        let dir = Temp::new();
        let mut cfg = config(&dir);
        cfg.validate().unwrap();
        cfg.ui_listen = "0.0.0.0:9999".parse().unwrap();
        assert!(cfg.validate().unwrap_err().contains("loopback"));
        cfg.ui_listen = "127.0.0.1:9999".parse().unwrap();
        let hash = fs::read_to_string(&cfg.ui_password_hash_file).unwrap();
        fs::write(&cfg.ui_password_hash_file, hash.replace("m=19456", "m=1000000")).unwrap();
        assert!(cfg.validate().is_err());
        fs::write(&cfg.ui_password_hash_file, "do-not-echo-this-secret").unwrap();
        assert!(!cfg.validate().unwrap_err().contains("do-not-echo"));
        cfg.ui_enabled = false;
        assert!(cfg.validate().is_err());
    }
}
