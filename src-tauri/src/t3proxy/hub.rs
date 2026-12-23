//! InstaADE's own: the proxies of the sandboxes T3 Code paired through, one per sandbox on a
//! fixed localhost port, and the pairing itself.
//!
//! Upstream, the proxy uses a DPoP session of its own (`dpop`): a P-256 key per sandbox, a
//! pairing credential from `t3 auth pairing create` run through the instabox exec API, and the
//! one-hour token T3 trades it for. Key and token are kept together in the keychain
//! (`t3-proxy-token-<id>`). A T3 without DPoP (older than 0.1.11) gets the earlier bearer session
//! (`t3 auth session issue`) only with `INSTAADE_T3_PROXY=any`.

use super::dpop::{self, Credential, DpopKey};
use super::runtime::{self, Control, ControlError, Record, Runtime, Tuning};
use crate::ade::t3;
use crate::api::{self, Client, ExecRequest, Machine};
use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// The first port a proxy may take. Each sandbox keeps the one it got: T3 Code saves it.
pub const BASE_PORT: u16 = 37800;
const PORT_RANGE: u16 = 1000;
/// The file in the hub's folder that lists every port given to a sandbox, so none is given
/// twice. Its name is from when it held only the ports of deleted sandboxes.
const GIVEN_PORTS: &str = "retired-ports.json";
/// In a sandbox's folder before its proxy has a record: its switch guide is not due.
const SWITCH_GUIDE_DONE: &str = "switch-guide-done";

/// `Hub::paired_directly` for the hub in `dir` that is not running: the proxy is off.
pub fn paired_directly_in(dir: &std::path::Path, id: &str) {
    if !valid_id(id) {
        return;
    }
    let dir = dir.join(id);
    clear_switch_guide_marker(&dir);
    let path = runtime::record_path(&dir);
    let Some(mut r) = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Record>(&b).ok())
    else {
        return;
    };
    if r.switch_guide_done {
        r.switch_guide_done = false;
        let saved = serde_json::to_vec_pretty(&r)
            .map_err(anyhow::Error::from)
            .and_then(|b| super::store::write_private(&path, &b));
        if let Err(e) = saved {
            log_warn!("{id}: bringing the switch guide back: {e:#}");
        }
    }
}

fn clear_switch_guide_marker(dir: &std::path::Path) {
    match std::fs::remove_file(dir.join(SWITCH_GUIDE_DONE)) {
        Ok(()) => {
            // Left by a failed first pairing only: nothing else is in it.
            let _ = std::fs::remove_dir(dir);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => log_warn!("{}: clearing the switch guide marker: {e}", dir.display()),
    }
}

/// Issues a bearer session for the proxy on a T3 without DPoP, printed alone on stdout. The base
/// directory is the `t3-instabox` service's (see `t3::PAIR_SCRIPT`).
pub const ISSUE_TOKEN_SCRIPT: &str = r#"t3 auth session issue --base-dir "$HOME/.t3-instabox/$(cat /etc/machine-id)" --token-only --ttl 3650d --label instaade-proxy"#;
const ISSUE_TIMEOUT_SECS: u32 = 60;

/// The instabox client of the account that owns `id`, if signed in.
pub type ClientSource = Arc<dyn Fn(&str) -> Option<Client> + Send + Sync>;

/// The proxy's instabox side: reads of the sandbox and `sandbox::ensure_running`.
pub struct Instabox {
    client: ClientSource,
}

impl Instabox {
    pub fn new(client: ClientSource) -> Self {
        Instabox { client }
    }
}

#[async_trait]
impl Control for Instabox {
    async fn machine(&self, id: &str) -> Result<Machine, ControlError> {
        let client = (self.client)(id).ok_or_else(|| ControlError::Other("signed out".into()))?;
        client.machine(id).await.map_err(|e| {
            if e.status == 404 {
                ControlError::Gone
            } else if e.is_network() {
                ControlError::Other(crate::errors::NO_CONNECTION.into())
            } else {
                ControlError::Other(e.message)
            }
        })
    }

    async fn wake(&self, id: &str) -> Result<(), String> {
        let client = (self.client)(id).ok_or("You are not signed in")?;
        crate::sandbox::ensure_running(&client, id)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    async fn pairing_credential(&self, id: &str) -> Result<String> {
        let client = (self.client)(id).context("You are not signed in")?;
        let r = client
            .exec(
                id,
                &ExecRequest {
                    cmd: dpop::PAIRING_SCRIPT.to_string(),
                    timeout_seconds: Some(ISSUE_TIMEOUT_SECS),
                    ..Default::default()
                },
            )
            .await
            .map_err(api_failure)?;
        if r.exit_code != 0 || r.timed_out {
            bail!(
                "t3 auth pairing create failed: {}",
                crate::sandbox::connect::tail_lines(&r.stderr)
            );
        }
        dpop::parse_pairing_credential(&r.stdout).context("T3 printed no pairing credential")
    }
}

/// Where the proxy's upstream credentials (`dpop::Credential`, key and token) live between
/// runs, one per sandbox.
pub trait TokenStore: Send + Sync {
    fn load(&self, id: &str) -> Result<Option<String>, String>;
    fn save(&self, id: &str, token: &str) -> Result<(), String>;
    fn remove(&self, id: &str) -> Result<(), String>;
}

/// The OS keychain, next to the app's other secrets: one entry per sandbox, account
/// `t3-proxy-token-<id>`. One entry for all of them would pass Windows Credential Manager's
/// limit of 2560 UTF-16 characters with the second sandbox. Earlier versions kept that one
/// entry, account `t3-proxy-tokens`, a JSON map from sandbox id to token: a token still in it
/// is read from there and moves out when saved again or removed.
pub struct KeyringTokenStore;

const LEGACY_ACCOUNT: &str = "t3-proxy-tokens";
/// Serializes read-change-write of the legacy entry.
static KEYCHAIN_LOCK: Mutex<()> = Mutex::new(());

fn token_account(id: &str) -> String {
    format!("t3-proxy-token-{id}")
}

impl KeyringTokenStore {
    fn entry(account: &str) -> Result<keyring::Entry, String> {
        keyring::Entry::new(crate::keychain_service(), account).map_err(|e| e.to_string())
    }

    fn legacy() -> Result<HashMap<String, String>, String> {
        match Self::entry(LEGACY_ACCOUNT)?.get_password() {
            Ok(json) => Ok(serde_json::from_str(&json).unwrap_or_default()),
            Err(keyring::Error::NoEntry) => Ok(HashMap::new()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Takes `id` out of the legacy entry, deleting the entry once it is empty.
    fn drop_legacy(id: &str) -> Result<(), String> {
        let mut all = Self::legacy()?;
        if all.remove(id).is_none() {
            return Ok(());
        }
        if all.is_empty() {
            return match Self::entry(LEGACY_ACCOUNT)?.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(e) => Err(e.to_string()),
            };
        }
        let json = serde_json::to_string(&all).map_err(|e| e.to_string())?;
        Self::entry(LEGACY_ACCOUNT)?
            .set_password(&json)
            .map_err(|e| e.to_string())
    }
}

impl TokenStore for KeyringTokenStore {
    fn load(&self, id: &str) -> Result<Option<String>, String> {
        let _g = KEYCHAIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        match Self::entry(&token_account(id))?.get_password() {
            Ok(t) => Ok(Some(t)),
            Err(keyring::Error::NoEntry) => Ok(Self::legacy()?.remove(id)),
            Err(e) => Err(e.to_string()),
        }
    }

    fn save(&self, id: &str, token: &str) -> Result<(), String> {
        let _g = KEYCHAIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        Self::entry(&token_account(id))?
            .set_password(token)
            .map_err(|e| e.to_string())?;
        Self::drop_legacy(id)
    }

    fn remove(&self, id: &str) -> Result<(), String> {
        let _g = KEYCHAIN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        match Self::entry(&token_account(id))?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => {}
            Err(e) => return Err(e.to_string()),
        }
        Self::drop_legacy(id)
    }
}

/// In-memory store, for tests.
#[derive(Default)]
pub struct MemoryTokenStore(Mutex<HashMap<String, String>>);

impl TokenStore for MemoryTokenStore {
    fn load(&self, id: &str) -> Result<Option<String>, String> {
        Ok(self.0.lock().unwrap().get(id).cloned())
    }
    fn save(&self, id: &str, token: &str) -> Result<(), String> {
        self.0.lock().unwrap().insert(id.into(), token.into());
        Ok(())
    }
    fn remove(&self, id: &str) -> Result<(), String> {
        self.0.lock().unwrap().remove(id);
        Ok(())
    }
}

/// The token `ISSUE_TOKEN_SCRIPT` printed: its last line, when it looks like one.
pub fn parse_token(stdout: &str) -> Option<String> {
    let line = stdout.lines().map(str::trim).rfind(|l| !l.is_empty())?;
    let ok = line.len() >= 16
        && line.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~' | '+' | '/' | '=')
        });
    ok.then(|| line.to_string())
}

/// An API failure of the pairing: its message, or the error itself when it got no answer, so
/// the app shows its plain text for that (`errors::is_network`).
fn api_failure(e: api::Error) -> anyhow::Error {
    if e.is_network() {
        e.into()
    } else {
        anyhow!(e.message)
    }
}

/// The saved port `port` of a sandbox, bound for its proxy.
async fn bind(port: u16) -> Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", port))
        .await
        .with_context(|| format!("port {port} is taken"))
}

/// A sandbox id fit to name a folder.
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

struct Running {
    runtime: Arc<Runtime>,
    server: JoinHandle<()>,
}

pub struct Hub {
    dir: PathBuf,
    control: Arc<dyn Control>,
    tokens: Arc<dyn TokenStore>,
    tuning: Tuning,
    /// `INSTAADE_T3_PROXY=any`: a T3 without DPoP gets a bearer session.
    allow_bearer: bool,
    http: reqwest::Client,
    running: tokio::sync::Mutex<HashMap<String, Running>>,
    /// Held from the check for a running proxy to its start, so a sandbox gets one proxy.
    starting: tokio::sync::Mutex<()>,
    /// Held while `keep_ports` rewrites the list, so two writers keep both ports.
    keeping: Mutex<()>,
    /// Test only: a pause after that check, so two pairings meet there.
    #[cfg(test)]
    pub(super) pause_after_check: std::sync::Mutex<Option<Duration>>,
}

impl Hub {
    pub fn new(
        dir: PathBuf,
        control: Arc<dyn Control>,
        tokens: Arc<dyn TokenStore>,
        tuning: Tuning,
        allow_bearer: bool,
    ) -> Arc<Hub> {
        Arc::new(Hub {
            dir,
            control,
            tokens,
            tuning,
            allow_bearer,
            http: reqwest::Client::new(),
            running: tokio::sync::Mutex::new(HashMap::new()),
            starting: tokio::sync::Mutex::new(()),
            keeping: Mutex::new(()),
            #[cfg(test)]
            pause_after_check: std::sync::Mutex::new(None),
        })
    }

    fn records(&self) -> Vec<Record> {
        std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| std::fs::read(runtime::record_path(&e.path())).ok())
            .filter_map(|b| serde_json::from_slice::<Record>(&b).ok())
            .filter(|r| valid_id(&r.id))
            .collect()
    }

    /// Starts the proxies of the sandboxes paired through it before, so T3 Code finds them
    /// after InstaADE restarts. One whose token or port is gone, or whose bearer session this
    /// start does not allow, is skipped and logged.
    pub async fn start_saved(self: &Arc<Self>) {
        let records = self.records();
        // Records saved before the list held every given port.
        if let Err(e) = self.keep_ports(records.iter().map(|r| r.port)) {
            log_warn!("keeping the saved proxies' ports: {e:#}");
        }
        for record in records {
            let id = record.id.clone();
            let credential = match self.tokens.load(&id) {
                Ok(Some(t)) => Credential::parse(&t),
                Ok(None) => {
                    log_warn!(
                        "{id}: no upstream token in the keychain; Open in T3 Code pairs it again"
                    );
                    continue;
                }
                Err(e) => {
                    log_warn!("{id}: reading the keychain: {e}");
                    continue;
                }
            };
            // A bearer session is for INSTAADE_T3_PROXY=any only, here as at pairing. It stays
            // in the keychain for a later start with `any`: removing it would not end the
            // session on the sandbox, and Open in T3 Code replaces it with a DPoP session once
            // T3 there has them.
            if !credential.is_dpop() && !self.allow_bearer {
                log_warn!(
                    "{id}: saved with a bearer session, which needs INSTAADE_T3_PROXY=any; not started"
                );
                continue;
            }
            let _starting = self.starting.lock().await;
            if self.runtime(&id).await.is_some() {
                continue;
            }
            let listener = match bind(record.port).await {
                Ok(l) => l,
                Err(e) => {
                    log_warn!("{id}: {e:#}");
                    continue;
                }
            };
            if let Err(e) = self.start(record, credential, listener).await {
                log_warn!("{id}: {e:#}");
            }
        }
    }

    /// The runtime of sandbox `id`, if its proxy runs.
    pub async fn runtime(&self, id: &str) -> Option<Arc<Runtime>> {
        self.running.lock().await.get(id).map(|r| r.runtime.clone())
    }

    /// Serves `record` on `listener`, bound to its port, and follows its sandbox.
    async fn start(
        self: &Arc<Self>,
        record: Record,
        credential: Credential,
        listener: TcpListener,
    ) -> Result<Arc<Runtime>> {
        let id = record.id.clone();
        let rt = Arc::new(Runtime::new(
            self.dir.join(&id),
            record,
            credential,
            self.tokens.clone(),
            self.control.clone(),
            self.tuning,
        ));
        // Saved: the port is the sandbox's from here on.
        rt.update_record(|_| {});
        let server = {
            let rt = rt.clone();
            tokio::spawn(async move {
                if let Err(e) = super::serve(listener, rt.clone()).await {
                    log_warn!("{}: the proxy stopped: {e:#}", rt.id());
                }
            })
        };
        {
            let (hub, rt) = (self.clone(), rt.clone());
            tokio::spawn(async move {
                rt.clone().run().await;
                // Deleted: nothing is left to serve.
                hub.forget(&rt.id()).await;
            });
        }
        log_info!("{id}: serving on 127.0.0.1:{}", rt.record().port);
        self.running.lock().await.insert(
            id,
            Running {
                runtime: rt.clone(),
                server,
            },
        );
        Ok(rt)
    }

    /// Stops the proxy of a deleted sandbox and removes what it kept: its record, cache, chats,
    /// images and upstream token.
    /// Its port stays on the list of given ports, never given to another sandbox: T3 Code keeps
    /// the deleted sandbox's environment under that address and refuses a new sandbox's pairing
    /// there.
    async fn forget(&self, id: &str) {
        let port = match self.running.lock().await.remove(id) {
            Some(r) => {
                r.server.abort();
                Some(r.runtime.record().port)
            }
            None => std::fs::read(runtime::record_path(&self.dir.join(id)))
                .ok()
                .and_then(|b| serde_json::from_slice::<Record>(&b).ok())
                .map(|r| r.port),
        };
        let kept = match port.map(|p| self.keep_ports([p])) {
            Some(Err(e)) => {
                log_warn!("{id}: keeping its port: {e:#}; its record stays to hold the port");
                false
            }
            _ => true,
        };
        if kept {
            let _ = std::fs::remove_dir_all(self.dir.join(id));
        }
        if let Err(e) = self.tokens.remove(id) {
            log_warn!("{id}: removing its token: {e}");
        }
        log_info!("{id}: the sandbox is gone; its proxy stopped");
    }

    /// A free port for a new sandbox, the first in the range no record has and none was given
    /// before. It stays bound, so no other proxy takes it before this one serves on it.
    async fn free_port(&self) -> Result<TcpListener> {
        let mut taken: Vec<u16> = self.records().iter().map(|r| r.port).collect();
        taken.extend(self.given_ports()?);
        for port in BASE_PORT..BASE_PORT + PORT_RANGE {
            if taken.contains(&port) {
                continue;
            }
            if let Ok(l) = TcpListener::bind(("127.0.0.1", port)).await {
                return Ok(l);
            }
        }
        bail!("no free port from {BASE_PORT}")
    }

    fn given_path(&self) -> PathBuf {
        self.dir.join(GIVEN_PORTS)
    }

    /// Every port given to a sandbox. A file that cannot be read is an error, not an empty
    /// list, so no port in it is given out again.
    pub(super) fn given_ports(&self) -> Result<Vec<u16>> {
        let path = self.given_path();
        match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).with_context(|| format!("{}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(anyhow::Error::from(e).context(format!("{}", path.display()))),
        }
    }

    /// Adds the ports to the given ports. It writes a new file and renames it over the old
    /// one, so a failed write leaves the old list whole.
    fn keep_ports(&self, new: impl IntoIterator<Item = u16>) -> Result<()> {
        let _keeping = self.keeping.lock().unwrap_or_else(PoisonError::into_inner);
        let mut ports = self.given_ports()?;
        let before = ports.len();
        for port in new {
            if !ports.contains(&port) {
                ports.push(port);
            }
        }
        if ports.len() == before {
            return Ok(());
        }
        let path = self.given_path();
        let partial = path.with_extension("json.partial");
        std::fs::write(&partial, serde_json::to_vec(&ports)?)
            .with_context(|| format!("{}", partial.display()))?;
        std::fs::rename(&partial, &path).with_context(|| format!("{}", path.display()))?;
        Ok(())
    }

    async fn environment_id(&self, upstream: &str) -> Result<String> {
        let v: Value = self
            .http
            .get(format!("{upstream}/.well-known/t3/environment"))
            .timeout(Duration::from_secs(10))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        v["environmentId"]
            .as_str()
            .map(str::to_owned)
            .context("T3 on the sandbox sent no environment id")
    }

    async fn issue_token(&self, client: &Client, id: &str) -> Result<Credential> {
        let r = client
            .exec(
                id,
                &ExecRequest {
                    cmd: ISSUE_TOKEN_SCRIPT.to_string(),
                    timeout_seconds: Some(ISSUE_TIMEOUT_SECS),
                    ..Default::default()
                },
            )
            .await
            .map_err(api_failure)?;
        if r.exit_code != 0 || r.timed_out {
            bail!(
                "T3 did not issue a session for the proxy: {}",
                crate::sandbox::connect::tail_lines(&r.stderr)
            );
        }
        let token = parse_token(&r.stdout).context("T3 printed no session token")?;
        let credential = Credential::Bearer { token };
        self.tokens
            .save(id, &credential.to_stored())
            .map_err(|e| anyhow!(e))?;
        Ok(credential)
    }

    /// A new DPoP session on T3 at `upstream`: a new key, a pairing credential issued on the
    /// sandbox, traded for a token bound to the key.
    async fn pair_dpop(&self, id: &str, upstream: &str) -> Result<Credential> {
        let key = DpopKey::generate()?;
        let pairing = self.control.pairing_credential(id).await?;
        let (token, expires_at) = dpop::exchange(
            &self.http,
            upstream,
            &key,
            &pairing,
            dpop::BOOTSTRAP_TOKEN_TYPE,
        )
        .await?;
        let credential = Credential::Dpop {
            key: key.pkcs8().to_owned(),
            token,
            expires_at,
        };
        self.tokens
            .save(id, &credential.to_stored())
            .map_err(|e| anyhow!(e))?;
        log_info!("{id}: paired with a DPoP session");
        Ok(credential)
    }

    /// The proxy's credential for T3 at `upstream`: the saved one when it fits, else a new one.
    /// DPoP whenever T3 takes it; a bearer session only for a T3 without DPoP, and only with
    /// `allow_bearer`.
    async fn credential_for(
        &self,
        client: &Client,
        id: &str,
        upstream: &str,
    ) -> Result<Credential> {
        let saved = self
            .tokens
            .load(id)
            .map_err(|e| anyhow!(e))?
            .map(|s| Credential::parse(&s));
        if dpop::supports_dpop(&self.http, upstream).await? {
            return match saved {
                Some(c) if c.is_dpop() => Ok(c),
                _ => self.pair_dpop(id, upstream).await,
            };
        }
        if !self.allow_bearer {
            bail!(
                "T3 on this sandbox has no DPoP sessions (T3 older than 0.1.11). Use Open in T3 Code, which updates it to this T3 Code's version while its agent is idle, or start InstaADE with INSTAADE_T3_PROXY=any to use a bearer session."
            );
        }
        match saved {
            Some(c @ Credential::Bearer { .. }) => Ok(c),
            _ => self.issue_token(client, id).await,
        }
    }

    /// Pairs T3 Code with the proxy of running sandbox `id`: publishes its T3 port, makes sure
    /// the proxy has a T3 session there, starts the proxy on its port, and returns the
    /// `t3code://pair` link to `http://localhost:<port>`. The sandbox must be running.
    pub async fn pair_link(
        self: &Arc<Self>,
        client: &Client,
        id: &str,
        name: &str,
    ) -> Result<String> {
        if !valid_id(id) {
            bail!("unexpected sandbox id");
        }
        let upstream = client
            .publish_port(id, t3::PORT)
            .await
            .map_err(api_failure)?
            .url
            .trim_end_matches('/')
            .to_owned();
        let environment_id = self.environment_id(&upstream).await?;
        let credential = self.credential_for(client, id, &upstream).await?;
        // Two pairings at once (Pair again twice, say) share one proxy.
        let starting = self.starting.lock().await;
        let existing = self.runtime(id).await;
        #[cfg(test)]
        let pause = *self.pause_after_check.lock().unwrap();
        #[cfg(test)]
        if let Some(d) = pause {
            tokio::time::sleep(d).await;
        }
        let rt = match existing {
            Some(rt) => {
                rt.update_record(|r| {
                    r.name = name.to_string();
                    r.upstream_url = upstream.clone();
                    r.environment_id = environment_id.clone();
                });
                rt.set_credential(credential.clone()).await;
                rt
            }
            None => {
                let saved = std::fs::read(runtime::record_path(&self.dir.join(id)))
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Record>(&b).ok());
                let listener = match saved.as_ref().map(|r| r.port) {
                    Some(p) => bind(p).await?,
                    None => self.free_port().await?,
                };
                let port = listener.local_addr()?.port();
                // The record holds it too; the list keeps it should the record ever go.
                if let Err(e) = self.keep_ports([port]) {
                    log_warn!("{id}: keeping port {port}: {e:#}");
                }
                let saved = saved.unwrap_or_default();
                let record = Record {
                    id: id.to_string(),
                    name: name.to_string(),
                    port,
                    environment_id,
                    upstream_url: upstream.clone(),
                    client_tokens: saved.client_tokens,
                    switch_guide_done: saved.switch_guide_done
                        || self.dir.join(id).join(SWITCH_GUIDE_DONE).exists(),
                };
                self.start(record, credential.clone(), listener).await?
            }
        };
        drop(starting);
        // Open is its owner: the sandbox is held again, released or not, and resumed or started
        // whatever paused it.
        rt.user_action();
        if let Err(e) = rt.ensure_awake_for_open().await {
            log_warn!("{id}: {e:#}");
        }
        // T3 refuses a session whose data was reset: one new session, then give up.
        if rt.prime().await.is_err() {
            let fresh = match credential {
                Credential::Dpop { .. } => self.pair_dpop(id, &upstream).await?,
                Credential::Bearer { .. } => self.issue_token(client, id).await?,
            };
            rt.set_credential(fresh).await;
            rt.prime().await?;
        }
        let code = rt.auth.new_pairing_code();
        Ok(t3::pairing_link(
            &format!("http://localhost:{}", rt.record().port),
            &code,
        ))
    }

    /// The guide that moves T3 Code's saved environment of sandbox `id` to the proxy, when it
    /// is due: the proxy runs, T3 Code never paired with it (it holds no token of the proxy),
    /// and the user did not finish the guide or turn it off. Whether T3 Code saved the sandbox
    /// with its published port is the caller's to judge.
    pub async fn switch_guide(&self, id: &str) -> Option<SwitchGuide> {
        let r = self.runtime(id).await?.record();
        (r.client_tokens.is_empty() && !r.switch_guide_done).then(|| SwitchGuide {
            old_address: r.upstream_url.clone(),
            new_address: format!("http://localhost:{}", r.port),
        })
    }

    /// T3 Code paired with the proxy of sandbox `id`: the proxy holds a token T3 Code got from
    /// it, running or saved. A saved one counts too (before `start_saved` reached it, or when
    /// it could not start): T3 Code knows the sandbox only by the proxy's address.
    pub async fn paired(&self, id: &str) -> bool {
        if let Some(rt) = self.runtime(id).await {
            return !rt.record().client_tokens.is_empty();
        }
        valid_id(id)
            && std::fs::read(runtime::record_path(&self.dir.join(id)))
                .ok()
                .and_then(|b| serde_json::from_slice::<Record>(&b).ok())
                .is_some_and(|r| !r.client_tokens.is_empty())
    }

    /// The user finished the guide of sandbox `id`, or turned it off: it is not due again.
    pub async fn finish_switch_guide(&self, id: &str) {
        if let Some(rt) = self.runtime(id).await {
            rt.update_record(|r| r.switch_guide_done = true);
        } else if valid_id(id) {
            // No proxy yet (its first pairing failed): the record it gets later takes this.
            let dir = self.dir.join(id);
            if let Err(e) = std::fs::create_dir_all(&dir)
                .and_then(|()| std::fs::write(dir.join(SWITCH_GUIDE_DONE), b""))
            {
                log_warn!("{id}: keeping the switch guide off: {e}");
            }
        }
    }

    /// T3 Code paired with sandbox `id` at its published address: when the proxy pairs it
    /// later, the guide to switch from there is due again.
    pub async fn paired_directly(&self, id: &str) {
        if let Some(rt) = self.runtime(id).await {
            rt.update_record(|r| r.switch_guide_done = false);
        }
        // Also the marker a failed first pairing left: a later restart reads it again.
        paired_directly_in(&self.dir, id);
    }

    /// A new pairing URL of sandbox `id`'s proxy, the one T3 Code's Add route takes:
    /// `http://localhost:<port>/pair#token=<code>`. Its code replaces the one before and works
    /// once, for 15 minutes.
    pub async fn pairing_url(&self, id: &str) -> Option<String> {
        let rt = self.runtime(id).await?;
        let code = rt.auth.new_pairing_code();
        Some(t3::pairing_url(
            &format!("http://localhost:{}", rt.record().port),
            &code,
        ))
    }
}

/// Where T3 Code reaches a sandbox before and after it moves to the proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchGuide {
    /// The published port T3 Code saved the sandbox with.
    pub old_address: String,
    /// The proxy, `http://localhost:<port>`.
    pub new_address: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_is_the_last_line_when_it_looks_like_one() {
        assert_eq!(
            parse_token("t3_abcdefghijklmnop.QRST-uv_w\n").as_deref(),
            Some("t3_abcdefghijklmnop.QRST-uv_w")
        );
        assert_eq!(
            parse_token("warning: x\nabcdefghijklmnopq\n\n").as_deref(),
            Some("abcdefghijklmnopq")
        );
        assert_eq!(parse_token(""), None);
        assert_eq!(parse_token("short"), None);
        assert_eq!(parse_token("has a space in it ok"), None);
        assert_eq!(parse_token("abcdefghijklmnop;rm -rf /"), None);
    }

    #[test]
    fn the_issue_script_uses_the_service_base_dir() {
        assert!(
            ISSUE_TOKEN_SCRIPT
                .contains(r#"--base-dir "$HOME/.t3-instabox/$(cat /etc/machine-id)""#)
        );
        assert!(
            t3::PAIR_SCRIPT.contains(r#"--base-dir "$HOME/.t3-instabox/$(cat /etc/machine-id)""#)
        );
        assert!(ISSUE_TOKEN_SCRIPT.contains("--token-only"));
    }

    #[test]
    fn ids_name_folders_only_when_plain() {
        assert!(valid_id("m_abc-123"));
        for bad in ["", "..", "a/b", "a b", &"x".repeat(65)] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn a_pairing_api_failure_with_no_answer_stays_one() {
        let err = |status: u16, code: &str| api::Error {
            status,
            code: code.into(),
            message: "error sending request".into(),
            retryable: true,
            retry_after: None,
        };
        let e = api_failure(err(0, "network")).context("pairing");
        assert_eq!(
            crate::errors::ErrorView::from_anyhow(&e),
            crate::errors::ErrorView::no_connection()
        );
        let e = api_failure(err(502, "http_502"));
        assert!(!crate::errors::is_network(&e));
        assert_eq!(e.to_string(), "error sending request", "only the message");
    }

    /// The app's control on an API that drops every request without an answer.
    async fn control_with_no_answer() -> Instabox {
        use tokio::io::AsyncReadExt;
        struct Key;
        #[async_trait]
        impl crate::api::Credentials for Key {
            async fn bearer(&self) -> api::Result<String> {
                Ok("ibk_test".into())
            }
            async fn refreshed(&self) -> api::Result<String> {
                Ok("ibk_test".into())
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = url::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            while let Ok((mut dropped, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = dropped.read(&mut [0u8; 4096]).await;
                });
            }
        });
        let client = Client::new(base, Arc::new(Key));
        Instabox::new(Arc::new(move |_| Some(client.clone())))
    }

    #[tokio::test]
    async fn the_controls_api_failures_with_no_answer_stay_recognizable() {
        let control = control_with_no_answer().await;
        // The DPoP pairing's `t3 auth pairing create`, through exec.
        let e = control.pairing_credential("m_test").await.unwrap_err();
        assert!(crate::errors::is_network(&e), "{e:#}");
        // What T3 Code is told when the sandbox cannot be read or woken.
        match control.machine("m_test").await {
            Err(ControlError::Other(m)) => assert_eq!(m, crate::errors::NO_CONNECTION),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            control.wake("m_test").await,
            Err(crate::errors::NO_CONNECTION.to_string())
        );
    }

    #[tokio::test]
    async fn a_free_port_stays_bound_until_its_proxy_serves_on_it() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::new(
            dir.path().to_path_buf(),
            Arc::new(control_with_no_answer().await),
            Arc::new(MemoryTokenStore::default()),
            Tuning::default(),
            false,
        );
        let first = hub.free_port().await.unwrap();
        let port = first.local_addr().unwrap().port();
        assert!(port >= BASE_PORT);
        // Another pairing before the first proxy serves gets another port.
        let second = hub.free_port().await.unwrap();
        assert_ne!(second.local_addr().unwrap().port(), port);
        assert!(bind(port).await.is_err(), "still held for its proxy");
    }

    #[tokio::test]
    async fn a_deleted_sandboxs_port_is_never_given_to_a_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::new(
            dir.path().to_path_buf(),
            Arc::new(control_with_no_answer().await),
            Arc::new(MemoryTokenStore::default()),
            Tuning::default(),
            false,
        );
        let first = hub.free_port().await.unwrap();
        let port = first.local_addr().unwrap().port();
        drop(first);
        let d = dir.path().join("m_gone");
        std::fs::create_dir_all(&d).unwrap();
        let r = Record {
            id: "m_gone".into(),
            port,
            ..Record::default()
        };
        std::fs::write(runtime::record_path(&d), serde_json::to_vec(&r).unwrap()).unwrap();
        hub.forget("m_gone").await;
        hub.forget("m_gone").await;
        assert!(!d.exists());
        assert_eq!(hub.given_ports().unwrap(), [port], "listed once");
        let next = hub.free_port().await.unwrap();
        assert_ne!(next.local_addr().unwrap().port(), port);
    }

    #[tokio::test]
    async fn a_saved_port_is_never_given_again_once_its_record_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::new(
            dir.path().to_path_buf(),
            Arc::new(control_with_no_answer().await),
            Arc::new(MemoryTokenStore::default()),
            Tuning::default(),
            false,
        );
        // Saved by a version whose list held only deleted sandboxes' ports.
        let d = dir.path().join("m_old");
        std::fs::create_dir_all(&d).unwrap();
        let r = Record {
            id: "m_old".into(),
            port: BASE_PORT,
            ..Record::default()
        };
        std::fs::write(runtime::record_path(&d), serde_json::to_vec(&r).unwrap()).unwrap();
        // No token: it does not start, but its port is listed.
        hub.start_saved().await;
        assert_eq!(hub.given_ports().unwrap(), [BASE_PORT]);
        hub.start_saved().await;
        assert_eq!(hub.given_ports().unwrap(), [BASE_PORT], "listed once");
        // Lost without a delete: the port still is not given to a new sandbox.
        std::fs::remove_dir_all(&d).unwrap();
        let next = hub.free_port().await.unwrap();
        assert_ne!(next.local_addr().unwrap().port(), BASE_PORT);
    }

    #[test]
    fn a_direct_pairing_brings_back_the_switch_guide_of_a_saved_record() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("m1");
        std::fs::create_dir_all(&d).unwrap();
        let r = Record {
            id: "m1".into(),
            port: BASE_PORT + 1,
            switch_guide_done: true,
            ..Record::default()
        };
        std::fs::write(runtime::record_path(&d), serde_json::to_vec(&r).unwrap()).unwrap();
        paired_directly_in(dir.path(), "m1");
        let saved: Record =
            serde_json::from_slice(&std::fs::read(runtime::record_path(&d)).unwrap()).unwrap();
        assert!(!saved.switch_guide_done);
        assert_eq!(saved.port, BASE_PORT + 1, "the rest stays");
    }

    #[tokio::test]
    async fn sandboxes_deleted_together_each_keep_their_port() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Arc::new(Hub::new(
            dir.path().to_path_buf(),
            Arc::new(control_with_no_answer().await),
            Arc::new(MemoryTokenStore::default()),
            Tuning::default(),
            false,
        ));
        let threads: Vec<_> = (0..16u16)
            .map(|n| {
                let hub = hub.clone();
                std::thread::spawn(move || hub.keep_ports([BASE_PORT + n]).unwrap())
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let mut ports = hub.given_ports().unwrap();
        ports.sort_unstable();
        assert_eq!(ports, (0..16).map(|n| BASE_PORT + n).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn an_unreadable_port_list_gives_out_no_port_and_keeps_the_deleted_record() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::new(
            dir.path().to_path_buf(),
            Arc::new(control_with_no_answer().await),
            Arc::new(MemoryTokenStore::default()),
            Tuning::default(),
            false,
        );
        std::fs::write(dir.path().join(GIVEN_PORTS), b"[37800, 378").unwrap();
        assert!(
            hub.free_port().await.is_err(),
            "a cut-off list is not an empty one"
        );
        let d = dir.path().join("m_gone");
        std::fs::create_dir_all(&d).unwrap();
        let r = Record {
            id: "m_gone".into(),
            port: BASE_PORT + 1,
            ..Record::default()
        };
        std::fs::write(runtime::record_path(&d), serde_json::to_vec(&r).unwrap()).unwrap();
        hub.forget("m_gone").await;
        assert!(
            runtime::record_path(&d).exists(),
            "the record holds the port"
        );
        assert_eq!(
            std::fs::read(dir.path().join(GIVEN_PORTS)).unwrap(),
            b"[37800, 378",
            "the list is not overwritten"
        );
    }

    #[tokio::test]
    async fn a_saved_proxy_counts_as_paired_before_it_starts() {
        let dir = tempfile::tempdir().unwrap();
        let save = |id: &str, tokens: &[&str]| {
            let d = dir.path().join(id);
            std::fs::create_dir_all(&d).unwrap();
            let r = Record {
                id: id.into(),
                port: BASE_PORT,
                client_tokens: tokens.iter().map(|t| t.to_string()).collect(),
                ..Record::default()
            };
            std::fs::write(runtime::record_path(&d), serde_json::to_vec(&r).unwrap()).unwrap();
        };
        save("m_paired", &["sha"]);
        save("m_never", &[]);
        let hub = Hub::new(
            dir.path().to_path_buf(),
            Arc::new(control_with_no_answer().await),
            Arc::new(MemoryTokenStore::default()),
            Tuning::default(),
            false,
        );
        // Nothing started: the saved records alone say it.
        assert!(hub.paired("m_paired").await);
        assert!(!hub.paired("m_never").await);
        assert!(!hub.paired("m_none").await);
        assert!(!hub.paired("../m_paired").await);
    }

    #[test]
    fn memory_tokens_round_trip() {
        let s = MemoryTokenStore::default();
        assert_eq!(s.load("a").unwrap(), None);
        s.save("a", "t").unwrap();
        assert_eq!(s.load("a").unwrap().as_deref(), Some("t"));
        s.remove("a").unwrap();
        assert_eq!(s.load("a").unwrap(), None);
    }
}
