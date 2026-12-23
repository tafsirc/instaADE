//! The app's state and the logic around it.
//!
//! Plain functions decide what the UI shows (org filtering, plan, sizes, sleep choices,
//! which sandboxes to sync). `Core` holds the state, talks to the API and the other
//! modules, and reports every change through one emit callback. The Tauri glue stays in
//! `lib.rs`, `commands.rs` and `tray.rs`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::watch;
use url::Url;

use crate::ade::{
    self, Ade, HostAdded, HostSeen, HostSession, MachineAdded, MachineLogin, MachineShown, Open,
    Project, ProjectAsk, SessionShown, SshLogin,
};
use crate::agents::{self, Agent};
use crate::api::{Client, Credentials, Machine, MachineSpec, Me, Org, Snapshot, Template, Tokens};
use crate::auth::{
    self, AccountStore, AuthMethod, LoadedAccount, NoopStore, Provider, Session, SlotTokenStore,
    StoredAccountMeta, TokenStore,
};
use crate::clipboard::SecretClipboard;
use crate::connected::ConnectedStore;
use crate::errors::{ErrorKind, ErrorView};
use crate::gate::{Gate, guarded};
use crate::github::{self, CommitsAs};
use crate::mcp::{self, KeyStore, McpClient};
use crate::old_app::OldAppView;
use crate::repos::{self, Folder, RepoName, RepoView};
use crate::sandbox::connect::{Connected, NewSandbox, Source, Step};
use crate::sandbox::sync::{Decision, SyncOutcome};
use crate::sandbox::view::{
    self, SandboxView, SizeChoice, SleepChoice, ViewState, is_linux_template,
};
use crate::sandbox::{self, SandboxError, connect, lifecycle};
use crate::settings::SettingsStore;
use crate::ssh::{self, Kind, SshTokenStore};
use crate::ssh_config;
use crate::t3proxy;
use crate::updater::UpdateView;

const DEFAULT_API: &str = "https://api.instabox.sh";
/// A sandbox with an InstaADE SSH host (Orca, Paseo, Herdr Desktop, Rex) gets a new background
/// token once the stored one has fewer days left than this, so the host keeps working without a
/// click.
const HOST_TOKEN_RENEW_DAYS: i64 = 7;
const VISIBLE_REFRESH: Duration = Duration::from_secs(5);
const HIDDEN_REFRESH: Duration = Duration::from_secs(30);
/// Account data and the desktop ADE versions are read this often.
pub const FULL_REFRESH: Duration = Duration::from_secs(300);
/// A full refresh reads the machines or the account once more this long after the read got no
/// answer. Short under test so tests do not wait.
const REFRESH_RETRY: Duration = if cfg!(test) {
    Duration::from_millis(20)
} else {
    Duration::from_secs(2)
};
/// The longest a quit waits to clear a copied secret.
const QUIT_WAIT: Duration = Duration::from_secs(1);
/// Why Amp orbs refuse a workspace on the Free plan.
const ORBS_NEED_PAID: &str = "Amp orbs need a paid plan: the provider sandbox runs all the time.";
/// The longest the probe install an Open starts may run on the sandbox (`Core::refresh_probe`).
const PROBE_TIMEOUT_SECS: u32 = 60;

/// Called with the whole state after every change.
pub type Emitter = Arc<dyn Fn(&AppState) + Send + Sync>;
/// Opens a URL. With an app (the path of an app bundle), in that app only; without one, in the
/// default handler (browser, or an ADE's app for its links, such as T3 Code for `t3code://`).
pub type Opener = Arc<dyn Fn(&str, Option<&Path>) -> Result<(), String> + Send + Sync>;
/// Opens a login in the user's terminal: the ssh client to run and its arguments
/// (`ssh::open_in_terminal`).
pub type TerminalOpener = Arc<dyn Fn(&Path, &[String]) -> Result<(), String> + Send + Sync>;
/// Finds an ADE's desktop app on this computer (`Ade::locate`).
pub type Locator = Arc<dyn Fn(Ade) -> Option<PathBuf> + Send + Sync>;
/// Checks that the app at a path is the ADE's own (`Ade::verify`).
pub type Verifier = Arc<dyn Fn(Ade, &Path) -> bool + Send + Sync>;
/// Says whether a link ADE's app runs on this computer now (`ade::Link::running`).
pub type AppRunning = Arc<dyn Fn(Ade) -> bool + Send + Sync>;
/// Asks an ADE's app at a path about the host with an alias (`ade::SshHost::watch`).
pub type HostSeer = Arc<dyn Fn(Ade, &Path, &str) -> HostSeen + Send + Sync>;
/// Has an SSH host ADE's app at a path show the sandbox's session, on the host at an address,
/// by the sandbox's name, kept clear of the token in its SSH login (`ade::SshHost::session`).
pub type SessionShower = Arc<dyn Fn(Ade, &Path, &str, &str, &str) -> SessionShown + Send + Sync>;
/// Has an ADE's app at a path add the sandbox as a host over an SSH login (`ade::Host::add`).
pub type HostAdder = Arc<dyn Fn(Ade, &Path, &SshLogin<'_>, &dyn Fn()) -> HostAdded + Send + Sync>;
/// Has an ADE's app at a path find or make the sandbox's session on the host with an id, by
/// the sandbox's name (`ade::Host::session`).
pub type HostSessions = Arc<dyn Fn(Ade, &Path, &str, &str) -> HostSession + Send + Sync>;
/// Has an ADE's app at a path find or add a GitHub repo as a project on the host with an id,
/// and kill its CLI once the flag is set (`ade::Projects::run`).
pub type HostProjects =
    Arc<dyn Fn(Ade, &Path, &str, &RepoName, ProjectAsk, &AtomicBool) -> Project + Send + Sync>;
/// Says whether an ADE's app at a path can bring a repo to a host now, or why not
/// (`ade::Projects::ready`).
pub type HostReady = Arc<dyn Fn(Ade, &Path) -> Result<(), &'static str> + Send + Sync>;
/// Has a terminal ADE's own app at a path add the sandbox's SSH host as one of its machines
/// (`ade::TerminalApp::add`).
pub type MachineAdder = Arc<dyn Fn(Ade, &Path, &MachineLogin<'_>) -> MachineAdded + Send + Sync>;
/// Has a terminal ADE's own app at a path show the machine with a name, in its space with a
/// title (`ade::TerminalApp::show`).
pub type MachineShower = Arc<dyn Fn(Ade, &Path, &str, &str, &str) -> MachineShown + Send + Sync>;

/// How often a watch asks the ADE's app about a next step's host. The call stays on this
/// computer and takes about 0.2 seconds.
const WATCH_EVERY: Duration = Duration::from_secs(3);
/// A watch ends after this long of the popover showing. A new step, after Open in Orca or a
/// Reconnect, gets a new one.
const WATCH_FOR: Duration = Duration::from_secs(600);
/// How long a watch asks again an app that does not answer yet (it starts, or the user quit
/// it) before it ends.
const WATCH_GRACE: Duration = Duration::from_secs(60);
/// How long an Open waits for a link ADE's app to start after macOS reported an error while
/// starting it with the link (`Core::open_link_in_app`). macOS may first ask the user whether
/// to open an app downloaded from the internet.
const LAUNCH_WAIT: Duration = Duration::from_secs(20);
/// How often it looks whether the app started. The check stays on this computer.
const LAUNCH_EVERY: Duration = Duration::from_millis(250);

/// Asks the ADE's own app, for an ADE that can be asked (Orca).
fn host_seen(ade: Ade, app: &Path, alias: &str) -> HostSeen {
    match ade.open() {
        Open::SshHost(ade::SshHost {
            watch: Some(seen), ..
        }) => seen(app, alias),
        _ => HostSeen::CannotSay,
    }
}

/// Has the ADE's own app show the sandbox's session, for an SSH host ADE whose CLI can (Rex).
fn ssh_host_session(ade: Ade, app: &Path, address: &str, name: &str, secret: &str) -> SessionShown {
    match ade.open() {
        Open::SshHost(ade::SshHost {
            session: Some(show),
            ..
        }) => show(app, address, name, secret),
        _ => SessionShown::NotTried("its app shows no session"),
    }
}

/// Has the ADE's own app add the sandbox as a host, for a host ADE whose CLI can (Paradev).
fn add_host(ade: Ade, app: &Path, login: &SshLogin<'_>, started: &dyn Fn()) -> HostAdded {
    match ade.open() {
        Open::Host(ade::Host { add: Some(add), .. }) => add(app, login, started),
        _ => HostAdded::NotTried("its app cannot add a host"),
    }
}

/// Has the ADE's own app open the sandbox's session, for a host ADE with sessions (Paradev).
fn host_session(ade: Ade, app: &Path, host_id: &str, name: &str) -> HostSession {
    match ade.open() {
        Open::Host(ade::Host {
            session: Some(session),
            ..
        }) => session(app, host_id, name),
        _ => HostSession::NotTried("its app has no sessions"),
    }
}

/// Has the ADE's own app find or add a repo on the host, for a host ADE with projects (Paradev).
fn host_project(
    ade: Ade,
    app: &Path,
    host_id: &str,
    repo: &RepoName,
    ask: ProjectAsk,
    stop: &AtomicBool,
) -> Project {
    match ade.open() {
        Open::Host(ade::Host {
            projects: Some(projects),
            ..
        }) => (projects.run)(app, host_id, repo, ask, stop),
        _ => Project::NotTried("its app has no projects"),
    }
}

/// Whether the ADE's own app can bring a repo to a host now, for a host ADE with projects
/// (Paradev).
fn host_projects_ready(ade: Ade, app: &Path) -> Result<(), &'static str> {
    match ade.open() {
        Open::Host(ade::Host {
            projects: Some(projects),
            ..
        }) => (projects.ready)(app),
        _ => Err("its app has no projects"),
    }
}

/// Where a terminal ADE's own app is (Herdr Desktop), checked or not. None: not installed.
fn terminal_app_here(ade: Ade) -> Option<PathBuf> {
    ade.terminal_app().and_then(|a| (a.locate)())
}

/// True when the terminal ADE's own app at `app` passes its check.
fn terminal_app_real(ade: Ade, app: &Path) -> bool {
    ade.terminal_app().is_some_and(|a| (a.verify)(app))
}

/// Has the terminal ADE's own app add the sandbox as a machine (Herdr Desktop).
fn add_machine(ade: Ade, app: &Path, login: &MachineLogin<'_>) -> MachineAdded {
    match ade.terminal_app() {
        Some(a) => (a.add)(app, login),
        None => MachineAdded::Failed(format!("{} has no app of its own", ade.name())),
    }
}

/// Has the terminal ADE's own app show the machine (Herdr Desktop).
fn show_machine(ade: Ade, app: &Path, machine: &str, title: &str, secret: &str) -> MachineShown {
    match ade.terminal_app() {
        Some(a) => (a.show)(app, machine, title, secret),
        None => MachineShown::Failed(format!("{} has no app of its own", ade.name())),
    }
}

/// The version of `ade`'s app at `app`, read off the async runtime. None when it cannot be read.
async fn local_version(ade: Ade, app: &Path) -> Option<String> {
    let app = app.to_path_buf();
    tokio::task::spawn_blocking(move || ade.local_version(&app).ok())
        .await
        .ok()
        .flatten()
}

/// Test only: called with the name of a step a flow reached.
#[cfg(test)]
type Hook = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgView {
    pub id: String,
    pub name: String,
    pub tier: String,
    pub personal: bool,
    pub sizes: Vec<SizeChoice>,
    pub sleep_choices: Vec<SleepChoice>,
    pub snapshots: Vec<SnapshotView>,
    pub orbs_allowed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountView {
    pub id: String,
    pub login: Option<String>,
    pub auth_method: AuthMethod,
    pub expired: bool,
    pub orgs: Vec<OrgView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotView {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpStatus {
    /// `None`: the `claude` CLI is not installed.
    pub claude_code: Option<bool>,
    pub codex: Option<bool>,
}

/// Where a create or connect is. `kind` is `create` (a new sandbox) or `connect` (one that
/// exists). `step` is one of `connecting`, `creating`, `waking`, `installing`, `pairing`,
/// `done`. `machine_id` is set once the sandbox exists, so the UI's Retry can call
/// `connect_sandbox` with it and `ade`. `ade` is the ADE being set up; None for a create
/// without one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgressView {
    pub kind: String,
    pub step: String,
    pub machine_id: Option<String>,
    pub ade: Option<Ade>,
    pub error: Option<ErrorView>,
}

/// An ADE whose desktop app runs on this computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdeView {
    pub id: Ade,
    pub name: &'static str,
    pub short_name: &'static str,
    /// The desktop app's version; None when it is not found on this computer.
    pub version: Option<String>,
    pub download_url: &'static str,
    /// The ADE's own app that Open uses in place of the terminal (Herdr Desktop), when a copy
    /// with its identifier is on this computer, whether or not it passes its check. None when
    /// it is not, and for every ADE without one.
    pub app: Option<AppView>,
}

impl AdeView {
    fn new(ade: Ade, version: Option<String>) -> AdeView {
        AdeView {
            id: ade,
            name: ade.name(),
            short_name: ade.short_name(),
            version,
            download_url: ade.download_url(),
            app: None,
        }
    }
}

/// A terminal ADE's own app on this computer (`AdeView::app`), as InstaADE last found it. Being
/// here and passing the check are kept apart: Open uses only an app that passes, and one that
/// fails makes Open fail with the reason, so the UI must still offer the terminal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppView {
    /// Such as "Herdr Desktop".
    pub name: &'static str,
    /// The version its bundle names; None when it does not read.
    pub version: Option<String>,
    /// It passes its check (identifier and signature), so Open uses it.
    pub verified: bool,
}

/// A sandbox T3 Code saved with its published port, which it should reach through the T3 proxy
/// instead: T3 Code adds the proxy as a route of the environment it saved, then removes the old
/// route. The pairing URL to paste is never here: `copy_t3_switch_url` copies a new one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct T3SwitchView {
    pub id: String,
    pub name: String,
    /// The route T3 Code saved: the sandbox's published T3 port.
    pub old_address: String,
    /// The route T3 Code adds: the proxy, `http://localhost:<port>`.
    pub new_address: String,
}

/// What the user does next in an ADE's app for one sandbox, when opening the app does not
/// finish the job: connect the host in Orca, add it in Paseo, set it up in Paradev. It stays on
/// the sandbox until the user clicks Done, the step is done (Paradev's host runs), its app does
/// not start, the sandbox goes or the account changes. Facts only: the UI words the steps
/// (`src/NextSteps.tsx`). It holds no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NextStepView {
    pub sandbox_id: String,
    pub ade: Ade,
    /// The alias of the sandbox's SSH host (Orca, Paseo, Herdr Desktop, Rex). None for Paradev.
    pub alias: Option<String>,
    /// What the user adds the host by in the app (`ssh://<alias>` in Paseo and Rex). It holds no
    /// token.
    pub address: Option<String>,
    /// What the ADE's app last said about the host while InstaADE follows the step
    /// (`watch_host`): `NotListed`, `Listed`, `Connected` or `Ready`, never `CannotSay` or `NotRunning`,
    /// which the UI does not know. None: the step is not followed, since the app cannot be
    /// asked, does not answer, or the watch ended.
    pub seen: Option<HostSeen>,
    /// Which step of a host ADE (Paradev) once its host runs, or Herdr's in Herdr Desktop. None:
    /// the ADE's first step, such as setting the host up.
    pub kind: Option<StepKind>,
    /// `StepKind::AddRepo`: the repo the user chose in InstaADE and how its clone goes
    /// (`Core::open_repo`). None: none chosen yet, or the user cancelled.
    pub repo: Option<RepoStepView>,
    /// The ADE the popover's switcher picked when the step came (`Core::set_picked`). None: No
    /// ADE. The step shows only while the switcher picks its own ADE or this one, so a step
    /// that an Open or Install of another ADE brought shows where the user is.
    pub came_in: Option<Ade>,
}

/// The repo the user chose for a host ADE's repo step, and where its clone on the sandbox is
/// (`NextStepView::repo`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoStepView {
    /// `owner/name` on GitHub.
    pub full_name: String,
    pub status: RepoStatus,
    /// Failed: why, for the step to show.
    pub error: Option<ErrorView>,
}

/// Where the clone of a repo the user chose is (`RepoStepView`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RepoStatus {
    /// The app's CLI finds, clones or imports the repo on the host.
    Cloning,
    /// The repo is a project on the host, and the app opened it. The step stays until Done.
    Ready,
    /// It did not get there: the user chooses again.
    Failed,
}

/// Which step of an ADE (`NextStepView::kind`): a host ADE's once its host runs, or a terminal
/// ADE's in its own app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum StepKind {
    /// The host runs: bring a repo into the app, after the GitHub sign-in on the sandbox, which
    /// also gives git there a name and email. The app's one step once its host runs.
    AddRepo,
    /// Herdr Desktop has no herdr-core yet: install it there, then Open again.
    InstallCore,
    /// The SSH host ADE's app takes no requests from InstaADE (`SessionShown::NotAllowed`,
    /// Rex's Remote Control): the step says how to allow them, so Open shows the sandbox's
    /// session.
    AllowControl,
    /// The SSH host ADE's app shows its form to add a host (`SessionShown::AddHost`): the step
    /// says to paste the copied address there.
    AddHostShown,
}

impl NextStepView {
    fn is(&self, id: &str, ade: Ade) -> bool {
        self.sandbox_id == id && self.ade == ade
    }

    /// Whether the step shows while the switcher picks `picked` (None: No ADE): its own ADE, or
    /// the pick it came in.
    fn shows_in(&self, picked: Option<Ade>) -> bool {
        picked == Some(self.ade) || picked == self.came_in
    }
}

/// What the app knows of GitHub's CLI on a sandbox (`GithubView`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum GithubStatus {
    /// The sandbox has no GitHub CLI.
    Missing,
    SignedOut,
    /// A sign-in started, and gh has not printed its code yet.
    Starting,
    /// The user cancelled a sign-in, and gh on the sandbox has not stopped yet. Sign in waits
    /// for it: one sign-in runs on a sandbox at a time.
    Stopping,
    /// A sign-in waits for the user on GitHub's page.
    Signing,
    SignedIn,
}

/// GitHub on one sandbox the list shows: as the app last checked it (when its details open, or
/// after a connect or create) or while it signs in (`Core::github_sign_in`). The UI offers the
/// sign-in in a block under the row and at the top of the details, and in a row of the
/// details. It never holds the token, which stays on the sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GithubView {
    pub sandbox_id: String,
    pub status: GithubStatus,
    /// SignedIn: the account gh uses, when its config names one.
    pub login: Option<String>,
    /// Signing: the one-time code to enter on GitHub's page, and that page.
    pub code: Option<String>,
    pub url: Option<String>,
    /// Signing: the app put the code on this computer's clipboard.
    pub copied: bool,
    /// SignedIn just now, from the app: the git identity commits use. The block shows it
    /// until Done.
    pub commits_as: Option<CommitsAs>,
    /// The user clicked Later: the block offers the sign-in on this sandbox no more. The
    /// details still do.
    pub later: bool,
}

/// GitHub on a sandbox, in `Data::github`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Github {
    Missing,
    SignedOut,
    Starting,
    Stopping,
    Signing {
        device: github::Device,
        copied: bool,
    },
    SignedIn {
        login: Option<String>,
        /// Signed in just now from the app, until Done.
        just: Option<CommitsAs>,
    },
}

impl From<github::Status> for Github {
    fn from(s: github::Status) -> Github {
        match s {
            github::Status::Missing => Github::Missing,
            github::Status::SignedOut => Github::SignedOut,
            github::Status::SignedIn { login } => Github::SignedIn { login, just: None },
        }
    }
}

impl Github {
    fn view(&self, id: &str, later: bool) -> GithubView {
        let mut v = GithubView {
            sandbox_id: id.to_string(),
            status: GithubStatus::SignedOut,
            login: None,
            code: None,
            url: None,
            copied: false,
            commits_as: None,
            later,
        };
        match self {
            Github::Missing => v.status = GithubStatus::Missing,
            Github::SignedOut => {}
            Github::Starting => v.status = GithubStatus::Starting,
            Github::Stopping => v.status = GithubStatus::Stopping,
            Github::Signing { device, copied } => {
                v.status = GithubStatus::Signing;
                v.code = Some(device.code.clone());
                v.url = Some(device.url.clone());
                v.copied = *copied;
            }
            Github::SignedIn { login, just } => {
                v.status = GithubStatus::SignedIn;
                v.login = login.clone();
                v.commits_as = just.clone();
            }
        }
        v
    }

    /// A sign-in of the app runs.
    fn signing(&self) -> bool {
        matches!(
            self,
            Github::Starting | Github::Stopping | Github::Signing { .. }
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppState {
    pub signed_in: bool,
    /// From launch until the app has read the saved sign-in: `signed_in` is not known yet, so
    /// the UI shows neither the sign-in nor the list. Any account change ends it too.
    pub starting: bool,
    pub login: Option<String>,
    /// The code to match on the sign-in page, while a sign-in waits.
    pub sign_in_code: Option<String>,
    pub accounts: Vec<AccountView>,
    pub selected_account_id: Option<String>,
    pub orgs: Vec<OrgView>,
    pub org_id: Option<String>,
    pub tier: String,
    /// The desktop T3 Code's version, for the UI. The same as T3's entry in `ades`.
    pub t3: Option<String>,
    /// The ADEs that run on this computer, with the versions found here.
    pub ades: Vec<AdeView>,
    pub sandboxes: Vec<SandboxView>,
    pub sizes: Vec<SizeChoice>,
    pub sleep_choices: Vec<SleepChoice>,
    pub snapshots: Vec<SnapshotView>,
    pub mcp: McpStatus,
    pub progress: Option<ProgressView>,
    /// The old app (Instabox.app) left next to this one, offered to move to the Trash.
    pub old_app: Option<OldAppView>,
    /// The guide that moves a sandbox T3 Code saved with its published port to the T3 proxy,
    /// while it shows.
    pub t3_switch: Option<T3SwitchView>,
    /// The next steps that wait for the user, at most one for each sandbox and ADE, in the
    /// order they came. They belong to the account and are not kept when the app quits.
    pub next_steps: Vec<NextStepView>,
    /// GitHub on the sandboxes the list shows, for those the app checked or signs in.
    pub github: Vec<GithubView>,
    /// Amp orbs in the selected workspace (`orbs`).
    pub orbs: crate::orbs::OrbsView,
    pub error: Option<ErrorView>,
    pub start_at_login: bool,
    /// This build's version and its updates (see `updater`). Set once the app starts.
    pub update: Option<UpdateView>,
}

/// What the last refresh read from the API and this computer.
#[derive(Debug, Clone, Default)]
pub struct Data {
    pub me: Option<Me>,
    pub orgs: Vec<Org>,
    pub templates: Vec<Template>,
    pub machines: Vec<Machine>,
    pub snapshots: Vec<Snapshot>,
    /// The ADE version this app last saw on each sandbox.
    pub ade_versions: HashMap<String, String>,
    /// Sandboxes whose ADE is behind the desktop's and could not be updated (busy or failed).
    pub update_pending: HashSet<String>,
    /// Sandboxes whose ADE is newer than the desktop's: the app on this computer is behind.
    pub desktop_behind: HashSet<String>,
    /// Sandboxes the signed-in user paired a pairing ADE (T3) with from this computer. Only
    /// these get commands without a user action. A link ADE (cmux) never adds one.
    pub connected: HashSet<String>,
    /// The user `connected` was loaded for. `None` until the account is known.
    pub connected_user: Option<i64>,
    /// The hash of the probe an Open installed or found on each sandbox, per ADE
    /// (`Ade::probe_on_open`). Kept while the app runs, for the signed-in account.
    pub open_probes: HashMap<(String, Ade), String>,
    /// The sandboxes and ADEs whose next step the user clicked Done on. An Open shows that
    /// step no more; an Install or Reconnect shows it again. Kept while the app runs, for the
    /// signed-in account. An SSH host ADE's Done (Orca, Paseo) is also in the settings
    /// (`save_step_done`), and read back at the account's first full refresh
    /// (`load_steps_done`).
    pub steps_done: HashSet<(String, Ade)>,
    /// The saved Dones were read into `steps_done` for this account. From then on this run's
    /// own are the ones that count, and the settings follow them.
    pub steps_done_loaded: bool,
    /// The next steps that hold the popover open when it loses focus: each came with an
    /// Install, a Reconnect or a create, and the user has not hidden the popover or left the
    /// step's screen since. The ADE's app takes the focus right after, and the step must stay in
    /// sight while the user follows it.
    pub steps_holding: HashSet<(String, Ade)>,
    /// The Opens in an ADE that hold the popover open when it loses focus, by their number
    /// (`Core::open_in_ade`), whether or not a next step waits: the ADE's app takes the focus,
    /// and the popover stays what the user looks at. They hold, on any screen of the popover,
    /// until the user clicks the menu bar icon or presses Escape (`release_popover`). An Open
    /// that fails takes out only its own number, so an Open that worked meanwhile still holds.
    pub open_holds: HashSet<u64>,
    /// The last error an ADE's own action left on the error line, when it is about that ADE
    /// (`about_ade`). A switch of the ADE in the UI clears it while the line still shows it
    /// (`Core::ade_switched`).
    pub ade_error: Option<ErrorView>,
    /// The number of the watch that follows each next step (`Core::watch_host`). A new watch
    /// of the same step gets a new number, and an older one stops at its next look.
    pub step_watches: HashMap<(String, Ade), u64>,
    /// GitHub on each sandbox, as last checked or while it signs in. Kept while the app runs,
    /// for the signed-in account.
    pub github: HashMap<String, Github>,
    /// The sandboxes whose GitHub sign-in the user put off (Later): read from the settings at
    /// each full refresh, plus those of this run.
    pub github_later: HashSet<String>,
    /// The sandboxes whose GitHub block holds the popover open, as a next step that came with a
    /// connect does (`steps_holding`): a sign-in offer that came with a connect or create, or
    /// a sign-in the user started, while it waits.
    pub github_holding: HashSet<String>,
    /// The repo the user chose on each sandbox's repo step (`Core::open_repo`), and how its
    /// clone goes. An Open drops and shows the step again, so it is kept here, until Done or
    /// Later on the step. Kept while the app runs, for the signed-in account.
    pub repos: HashMap<String, RepoStepView>,
    /// The deletes this app runs now, as a count for each sandbox (`Core::delete`).
    pub deleting: HashMap<String, usize>,
    /// The sandboxes this app deleted while it runs, for the signed-in account. A flow of one
    /// that ended meanwhile, such as a setup whose connection the delete cut, shows no error
    /// (`Core::deleted_here`).
    pub deleted: HashSet<String>,
    /// The Amp orbs setup or removal that runs now: its workspace and its step. One runs at a
    /// time, in any workspace; the view shows its step only while that workspace is selected.
    pub orbs_flow: Option<(String, crate::orbs::OrbsStep)>,
}

impl Data {
    /// The sandbox runs `version` now.
    pub fn set_version(&mut self, id: &str, version: &str) {
        self.ade_versions
            .insert(id.to_string(), version.to_string());
        self.update_pending.remove(id);
        self.desktop_behind.remove(id);
    }

    /// The ADEs sandbox `id` has: the ones its mark lists that this build knows. A sandbox
    /// with no mark (a plain one) has none. This decides Open against Install.
    pub fn ades_of(&self, id: &str) -> Vec<Ade> {
        self.machines
            .iter()
            .find(|m| m.id == id)
            .map(|m| view::marked_ades(&m.metadata))
            .unwrap_or_default()
    }

    /// The ADE an action on sandbox `id` uses when none was asked for (see `action_ades`);
    /// the default for a sandbox not listed. None when its mark names only ADEs this build
    /// does not know.
    pub fn ade_of(&self, id: &str) -> Option<Ade> {
        self.machines
            .iter()
            .find(|m| m.id == id)
            .map_or_else(|| vec![Ade::default()], action_ades)
            .first()
            .copied()
    }

    /// The ADE a resume of sandbox `id` keeps in step with this computer (T3), if any (see
    /// `action_ades`).
    pub fn pinned_ade_of(&self, id: &str) -> Option<Ade> {
        self.machines
            .iter()
            .find(|m| m.id == id)
            .map_or_else(|| vec![Ade::default()], action_ades)
            .into_iter()
            .find(|a| a.pins_local_version())
    }

    /// The user whose connected set applies: the one it was loaded for, else the account's.
    pub fn user(&self) -> Option<i64> {
        self.connected_user
            .or_else(|| self.me.as_ref().map(|m| m.user_id))
    }

    /// Takes the connected set read from disk for `user`. A set already loaded for another
    /// user is replaced; ids remembered before the first load are kept.
    pub fn use_connected(&mut self, user: i64, set: HashSet<String>) {
        if self.connected_user == Some(user) {
            return;
        }
        if self.connected_user.is_some() {
            self.connected.clear();
        }
        self.connected.extend(set);
        self.connected_user = Some(user);
    }

    /// Records a sync. `None` is a sync that failed. No retry follows: each one is an exec.
    pub fn record_sync(&mut self, id: &str, desktop: &str, outcome: Option<&SyncOutcome>) {
        let Some(o) = outcome else {
            self.update_pending.insert(id.to_string());
            return;
        };
        match o.decision {
            Decision::Update => self.set_version(id, desktop),
            Decision::UpToDate => {
                let v = o.remote_version.as_deref().unwrap_or(desktop).to_string();
                self.set_version(id, &v);
            }
            Decision::Defer => {
                if let Some(v) = &o.remote_version {
                    self.ade_versions.insert(id.to_string(), v.clone());
                }
                self.desktop_behind.remove(id);
                self.update_pending.insert(id.to_string());
            }
            // The sandbox is ahead: never move it back, and do not offer [Update].
            Decision::Older => {
                if let Some(v) = &o.remote_version {
                    self.ade_versions.insert(id.to_string(), v.clone());
                }
                self.update_pending.remove(id);
                self.desktop_behind.insert(id.to_string());
            }
        }
    }
}

// ---- pure logic -----------------------------------------------------------------------

/// The API base: `INSTABOX_API_URL` when it is a valid URL, else production.
pub fn api_base(env: Option<String>) -> Url {
    env.and_then(|v| Url::parse(v.trim()).ok())
        .unwrap_or_else(|| Url::parse(DEFAULT_API).expect("default API URL is valid"))
}

/// How long to wait between machine refreshes.
pub fn refresh_interval(window_visible: bool) -> Duration {
    if window_visible {
        VISIBLE_REFRESH
    } else {
        HIDDEN_REFRESH
    }
}

/// The orgs to show: `/v1/orgs`, or the one org in `/v1/me` when that list is empty.
pub fn effective_orgs(me: &Me, orgs: &[Org]) -> Vec<Org> {
    if !orgs.is_empty() {
        return orgs.to_vec();
    }
    me.org
        .iter()
        .map(|o| Org {
            id: o.id.clone(),
            name: o.name.clone().unwrap_or_default(),
            tier: o.tier.clone(),
            kind: o.kind.clone(),
            personal: o.kind == "personal",
            allowed_specs: Vec::new(),
        })
        .collect()
}

/// Keeps `current` while it is still an org of the user; else the personal org from `me`.
pub fn resolve_org_id(current: Option<&str>, me: &Me, orgs: &[Org]) -> Option<String> {
    if let Some(c) = current
        && orgs.iter().any(|o| o.id == c)
    {
        return Some(c.to_string());
    }
    me.org
        .as_ref()
        .map(|o| o.id.clone())
        .or_else(|| orgs.first().map(|o| o.id.clone()))
}

/// Sizes the selected org allows: its own list, else the user's.
pub fn sizes_for(orgs: &[Org], org_id: Option<&str>, me: &Me) -> Vec<SizeChoice> {
    let own = orgs
        .iter()
        .find(|o| Some(o.id.as_str()) == org_id)
        .map(|o| o.allowed_specs.as_slice())
        .filter(|s| !s.is_empty());
    view::size_choices(own.unwrap_or(&me.allowed_specs))
}

/// The ADEs an action may use on a machine when none was asked for: the ones its mark lists,
/// in the order they were added, else the default when it has no mark at all. Empty when the
/// mark names only ADEs this build does not know, such as one a newer app connected: such a
/// sandbox never counts as the default, and neither does a sandbox of Amp orbs (`orbs::role`).
/// Only for picking an ADE to act with (connect, pair again, reinstall, resume, sync). What a
/// sandbox has is its mark alone (`Data::ades_of`).
fn action_ades(m: &Machine) -> Vec<Ade> {
    if crate::orbs::role(&m.metadata).is_some() {
        // Amp orbs' sandboxes: Amp runs them, no ADE does.
        Vec::new()
    } else if view::has_mark(&m.metadata) {
        view::marked_ades(&m.metadata)
    } else {
        vec![Ade::default()]
    }
}

fn template_is_linux(templates: &[Template], id: &str) -> bool {
    templates
        .iter()
        .find(|t| t.id == id)
        .is_none_or(is_linux_template)
}

/// Machines of the selected org on a Linux template. An unknown template shows.
pub fn visible_machines<'a>(
    machines: &'a [Machine],
    templates: &[Template],
    org_id: Option<&str>,
) -> Vec<&'a Machine> {
    machines
        .iter()
        .filter(|m| org_id.is_none_or(|o| m.org_id == o))
        .filter(|m| template_is_linux(templates, &m.template.id))
        .collect()
}

fn org_name_for(d: &Data, org_id: &str) -> String {
    d.orgs
        .iter()
        .find(|o| o.id == org_id)
        .map(|o| &o.name)
        .filter(|n| !n.is_empty())
        .cloned()
        .or_else(|| {
            d.me.as_ref()
                .and_then(|m| m.org.as_ref())
                .filter(|o| o.id == org_id)
                .and_then(|o| o.name.as_ref())
                .filter(|n| !n.is_empty())
                .cloned()
        })
        .unwrap_or_else(|| org_id.to_string())
}

fn build_org_views(
    me: &Me,
    orgs: &[Org],
    snapshots: &[Snapshot],
    templates: &[Template],
) -> Vec<OrgView> {
    orgs.iter()
        .map(|o| {
            let sizes = sizes_for(orgs, Some(&o.id), me);
            let sleep_choices = view::sleep_choices(me, o.tier == "free");
            let orbs_allowed = o.tier != "free" && sleep_choices.iter().any(|c| c.seconds == 0);
            let snapshots = snapshot_views(snapshots, templates, Some(&o.id));
            OrgView {
                id: o.id.clone(),
                name: o.name.clone(),
                tier: o.tier.clone(),
                personal: o.personal,
                sizes,
                sleep_choices,
                snapshots,
                orbs_allowed,
            }
        })
        .collect()
}

/// The sandbox rows. `T3 Code connected` needs a connected, running sandbox and a
/// running desktop app.
pub fn sandbox_views(d: &Data, org_id: Option<&str>, now: DateTime<Utc>) -> Vec<SandboxView> {
    sandbox_views_for("acc-1", d, org_id, now)
}

pub fn sandbox_views_for(
    account_id: &str,
    d: &Data,
    org_id: Option<&str>,
    now: DateTime<Utc>,
) -> Vec<SandboxView> {
    let account_login = d.me.as_ref().map(|m| m.login.clone());
    visible_machines(&d.machines, &d.templates, org_id)
        .into_iter()
        .map(|m| {
            let mut v = view::view(m, now);
            v.t3_version = d.ade_versions.get(&m.id).cloned();
            v.update_pending = d.update_pending.contains(&m.id);
            v.desktop_behind = d.desktop_behind.contains(&m.id);
            v.connected = d.connected.contains(&m.id);
            v.account_id = account_id.to_string();
            v.account_login = account_login.clone();
            v.org_name = org_name_for(d, &m.org_id);
            v
        })
        .collect()
}

/// Ready snapshots of a Linux template in the selected org. Unknown template or org shows.
pub fn snapshot_views(
    snapshots: &[Snapshot],
    templates: &[Template],
    org_id: Option<&str>,
) -> Vec<SnapshotView> {
    snapshots
        .iter()
        .filter(|s| s.status == "ready")
        .filter(|s| template_is_linux(templates, &s.template.id))
        .filter(|s| match (&s.org_id, org_id) {
            (Some(own), Some(sel)) => own == sel,
            _ => true,
        })
        .map(|s| SnapshotView {
            id: s.id.clone(),
            name: s.name.clone(),
        })
        .collect()
}

/// True when a desktop ADE version moved from one known version to another.
/// The first read is not a change.
pub fn version_changed(prev: Option<&str>, new: Option<&str>) -> bool {
    matches!((prev, new), (Some(p), Some(n)) if p != n)
}

/// The sandboxes to sync after a change of `ade`'s desktop version: running, connected from
/// this computer and of that ADE (among others or alone, see `action_ades`), in any of the
/// user's orgs. A sandbox someone else connected is left alone.
pub fn sync_targets(d: &Data, ade: Ade) -> Vec<String> {
    d.machines
        .iter()
        .filter(|m| view::view_state(&m.state) == ViewState::Running)
        .filter(|m| d.connected.contains(&m.id))
        .filter(|m| template_is_linux(&d.templates, &m.template.id))
        .filter(|m| action_ades(m).contains(&ade))
        .map(|m| m.id.clone())
        .collect()
}

/// The MCP status shown in settings.
pub fn mcp_status(
    claude_installed: bool,
    claude_configured: bool,
    codex_configured: bool,
) -> McpStatus {
    McpStatus {
        claude_code: claude_installed.then_some(claude_configured),
        codex: Some(codex_configured),
    }
}

/// The progress after `step`. The kind and, once known, the machine id stay.
pub fn progress_after(prev: &ProgressView, step: &Step) -> ProgressView {
    let machine_id = prev.machine_id.clone();
    let (name, machine_id) = match step {
        Step::Creating => ("creating", machine_id),
        Step::Created(id) => ("creating", Some(id.clone())),
        Step::Waking => ("waking", machine_id),
        Step::Installing(_) => ("installing", machine_id),
        Step::Pairing => ("pairing", machine_id),
        Step::Done => ("done", machine_id),
    };
    ProgressView {
        kind: prev.kind.clone(),
        step: name.to_string(),
        machine_id,
        ade: prev.ade,
        error: None,
    }
}

/// A failed progress ends once its sandbox is gone (deleted here or elsewhere), so its Retry
/// can never point at a sandbox that no longer exists. A running one is left to its flow.
pub fn prune_progress(p: Option<ProgressView>, machines: &[Machine]) -> Option<ProgressView> {
    let listed = |id: &str| {
        machines
            .iter()
            .any(|m| m.id == id && !matches!(m.state.as_str(), "deleting" | "deleted"))
    };
    p.filter(|p| match (&p.error, &p.machine_id) {
        (Some(_), Some(id)) => listed(id),
        _ => true,
    })
}

/// A next step ends once its sandbox is gone (deleted elsewhere). Only the steps of the
/// sandboxes in `before`, the ones that showed before `machines` was read, count: a step that
/// came since may be of a sandbox made after the read.
pub fn prune_next_steps(
    steps: &mut Vec<NextStepView>,
    before: &HashSet<String>,
    machines: &[Machine],
) {
    let listed = |id: &str| {
        machines
            .iter()
            .any(|m| m.id == id && !matches!(m.state.as_str(), "deleting" | "deleted"))
    };
    steps.retain(|s| !before.contains(&s.sandbox_id) || listed(&s.sandbox_id));
}

/// A failed connect. With a machine id the progress stays, with the error, so Retry can
/// connect that sandbox. Without one there is nothing to retry and the progress ends.
pub fn fail_progress(prev: Option<&ProgressView>, error: &ErrorView) -> Option<ProgressView> {
    prev.filter(|p| p.machine_id.is_some())
        .map(|p| ProgressView {
            error: Some(error.clone()),
            ..p.clone()
        })
}

/// URLs the UI may ask the app to open in the default handler: https, and the links of every
/// pairing ADE's app. A link ADE's link (cmux) holds an SSH token, so only `open_link` opens
/// one, and only in the app it found. A host ADE's links (Paradev) open only in its checked
/// app too (`open_host`).
pub fn allowed_url(url: &str) -> bool {
    Url::parse(url).is_ok_and(|u| {
        u.scheme() == "https"
            || ade::ALL
                .iter()
                .any(|a| matches!(a.open(), Open::Pair(_)) && a.url_scheme() == u.scheme())
    })
}

pub fn parse_provider(s: &str) -> Option<Provider> {
    match s {
        "github" => Some(Provider::GitHub),
        "google" => Some(Provider::Google),
        _ => None,
    }
}

pub fn parse_mcp_client(s: &str) -> Option<McpClient> {
    match s {
        "claudeCode" => Some(McpClient::ClaudeCode),
        "codex" => Some(McpClient::Codex),
        _ => None,
    }
}

impl AppState {
    /// Fills the account and sandbox fields from `d`. Keeps the selected org while it is valid.
    pub fn apply(&mut self, d: &Data, now: DateTime<Utc>) {
        let Some(me) = &d.me else { return };
        let orgs = effective_orgs(me, &d.orgs);
        let org_id = resolve_org_id(self.org_id.as_deref(), me, &orgs);
        let tier = orgs
            .iter()
            .find(|o| Some(&o.id) == org_id.as_ref())
            .map(|o| o.tier.clone())
            .unwrap_or_default();
        let org_views = build_org_views(me, &orgs, &d.snapshots, &d.templates);
        self.login = Some(me.login.clone());
        self.accounts = vec![AccountView {
            id: "acc-1".to_string(),
            login: Some(me.login.clone()),
            auth_method: AuthMethod::Oauth,
            expired: false,
            orgs: org_views.clone(),
        }];
        self.selected_account_id = Some("acc-1".to_string());
        self.orgs = org_views;
        self.sizes = sizes_for(&orgs, org_id.as_deref(), me);
        self.sleep_choices = view::sleep_choices(me, tier == "free");
        self.orbs.allowed = tier != "free" && self.sleep_choices.iter().any(|c| c.seconds == 0);
        if self.org_id != org_id {
            // They were the other workspace's: its refresh reads this one's.
            self.orbs.provider_id = None;
            self.orbs.status = None;
        }
        self.orbs.step = d
            .orbs_flow
            .as_ref()
            .filter(|(o, _)| Some(o) == org_id.as_ref())
            .map(|(_, step)| *step);
        self.sandboxes = sandbox_views_for("acc-1", d, org_id.as_deref(), now);
        self.snapshots = snapshot_views(&d.snapshots, &d.templates, org_id.as_deref());
        self.tier = tier;
        self.org_id = org_id;
    }

    /// The version of `ade`'s desktop app found on this computer.
    pub fn desktop(&self, ade: Ade) -> Option<&str> {
        self.ades
            .iter()
            .find(|a| a.id == ade)
            .and_then(|a| a.version.as_deref())
    }

    /// Records the version of `ade`'s desktop app found on this computer; None: not found.
    pub fn set_desktop(&mut self, ade: Ade, version: Option<String>) {
        if ade == Ade::T3 {
            self.t3 = version.clone();
        }
        match self.ades.iter_mut().find(|a| a.id == ade) {
            Some(a) => a.version = version,
            None => self.ades.push(AdeView::new(ade, version)),
        }
    }

    /// Records `ade`'s own app as found on this computer (Herdr Desktop), checked or not; None:
    /// not found. Only for an ADE listed already.
    pub fn set_app(&mut self, ade: Ade, app: Option<AppView>) {
        if let Some(a) = self.ades.iter_mut().find(|a| a.id == ade) {
            a.app = app;
        }
    }

    /// The state after sign-out: what belongs to the account is gone. The launch is over
    /// (`starting`), since the account is known.
    pub fn signed_out(&self) -> AppState {
        AppState {
            t3: self.t3.clone(),
            ades: self.ades.clone(),
            old_app: self.old_app.clone(),
            start_at_login: self.start_at_login,
            update: self.update.clone(),
            ..AppState::default()
        }
    }
}

// ---- Core -----------------------------------------------------------------------------

struct AccountSlot {
    id: String,
    store_key: Option<String>,
    persisted: bool,
    auth_method: AuthMethod,
    expired: bool,
    cached_user_id: Option<i64>,
    cached_login: Option<String>,
    session: Option<Arc<Session>>,
    client: Option<Client>,
    data: Data,
    /// Generation counter for this slot's active session.
    account: u64,
}

struct SwappableStore(std::sync::Mutex<Arc<dyn TokenStore>>);

impl SwappableStore {
    fn new() -> Self {
        Self(std::sync::Mutex::new(Arc::new(NoopStore)))
    }

    fn set(&self, store: Arc<dyn TokenStore>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = store;
    }
}

impl TokenStore for SwappableStore {
    fn load(&self) -> std::result::Result<Option<Tokens>, String> {
        let store = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        store.load()
    }

    fn save(&self, tokens: &Tokens) -> std::result::Result<(), String> {
        let store = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        store.save(tokens)
    }

    fn clear(&self) -> std::result::Result<(), String> {
        let store = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        store.clear()
    }
}

struct Inner {
    state: AppState,
    slots: Vec<AccountSlot>,
    /// Legacy scratch data when no account slot is installed yet.
    draft: Data,
    /// Monotonic counter bumped whenever an account slot is added, replaced, removed, or expired.
    account: u64,
    next_slot_seq: u64,
    /// Generation + cancel handle for the active interactive sign-in.
    sign_in_seq: u64,
    sign_in_cancel: Option<watch::Sender<bool>>,
    /// When `state.selected_account_id` is `Some`, distinguishes viewing all workspaces of that
    /// account (`true`) from resolving the personal/selected workspace (`false`).
    scope_account_all: bool,
    /// Resolved `(slot_id, org_id)` for workspace-scoped controls (Orbs, etc.).
    target_org: Option<(String, String)>,
    /// Which slot owns `state.progress`.
    progress_slot: Option<String>,
    /// The error a failed full refresh put in `state.error`. The next successful full refresh
    /// clears `state.error` while it still holds exactly this. A user action's result (`settle`)
    /// takes the error line over and forgets it.
    refresh_error: Option<ErrorView>,
    /// Which next steps the popover's screen shows (`Core::set_screen`). Only those hold it.
    steps_shown: StepsShown,
    /// The ADE the popover's switcher picks (`Core::set_picked`). None: No ADE. Of the steps
    /// the screen shows, only those of this ADE, or that came in it, show and hold the popover.
    picked: Option<Ade>,
}

/// Which next steps the popover's screen shows: every one (the list), those of one sandbox
/// (its details), or none (Settings, a new sandbox).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum StepsShown {
    #[default]
    All,
    Of(String),
    None,
}

impl StepsShown {
    fn show(&self, id: &str) -> bool {
        match self {
            StepsShown::All => true,
            StepsShown::Of(shown) => shown == id,
            StepsShown::None => false,
        }
    }
}

/// Scoped read view for a flow running under a specific `account` generation.
struct AccountRead<'a> {
    inner: &'a Inner,
    slot: Option<usize>,
}

impl<'a> AccountRead<'a> {
    fn data(&self) -> &'a Data {
        self.slot
            .map_or(&self.inner.draft, |idx| &self.inner.slots[idx].data)
    }

    fn client(&self) -> Option<&'a Client> {
        self.slot
            .and_then(|idx| self.inner.slots[idx].client.as_ref())
    }

    fn state(&self) -> &'a AppState {
        &self.inner.state
    }

    fn sync_version(&self, ade: Ade) -> Option<String> {
        self.inner.sync_version(ade)
    }
}

/// Scoped mutable view for a flow running under a specific `account` generation.
struct AccountScope<'a> {
    inner: &'a mut Inner,
    slot: Option<usize>,
}

impl<'a> AccountScope<'a> {
    fn data(&self) -> &Data {
        self.slot
            .map_or(&self.inner.draft, |idx| &self.inner.slots[idx].data)
    }

    fn data_mut(&mut self) -> &mut Data {
        match self.slot {
            Some(idx) => &mut self.inner.slots[idx].data,
            None => &mut self.inner.draft,
        }
    }

    fn slot_id(&self) -> Option<&str> {
        self.slot.map(|idx| self.inner.slots[idx].id.as_str())
    }

    fn state(&self) -> &AppState {
        &self.inner.state
    }

    fn state_mut(&mut self) -> &mut AppState {
        &mut self.inner.state
    }

    fn rebuild(&mut self) {
        self.inner.rebuild();
    }

    fn clear_progress(&mut self) {
        self.inner.clear_progress();
    }

    fn settle<T>(&mut self, r: &Res<T>) {
        self.inner.settle(r);
    }

    fn github_views(&mut self) {
        self.inner.github_views();
    }

    fn offers_github(&self, id: &str) -> bool {
        self.inner.offers_github(id)
    }

    fn in_view(&self, id: &str) -> bool {
        self.inner.in_view(id)
    }

    fn shows_step(&self, id: &str, ade: Ade) -> bool {
        self.inner.shows_step(id, ade)
    }

    fn orbs_step(&mut self, org: &str, step: Option<crate::orbs::OrbsStep>) {
        self.data_mut().orbs_flow = step.map(|s| (org.to_string(), s));
        if self.selects(org) {
            self.inner.state.orbs.step = step;
        }
    }

    fn selects(&self, org: &str) -> bool {
        match self.slot {
            Some(idx) => self
                .inner
                .target_org
                .as_ref()
                .is_some_and(|(sid, oid)| sid == &self.inner.slots[idx].id && oid == org),
            None => self.inner.selects(org),
        }
    }
}

impl Inner {
    #[cfg(test)]
    fn data(&self) -> &Data {
        self.slots.first().map_or(&self.draft, |s| &s.data)
    }

    #[cfg(test)]
    fn data_mut(&mut self) -> &mut Data {
        if let Some(s) = self.slots.first_mut() {
            &mut s.data
        } else {
            &mut self.draft
        }
    }

    #[cfg(test)]
    fn session(&self) -> Option<Arc<Session>> {
        self.slots.first().and_then(|s| s.session.clone())
    }

    #[cfg(test)]
    fn clear_test_clients(&mut self) {
        for s in &mut self.slots {
            s.client = None;
        }
    }

    fn slot_index_for_account(&self, account: u64) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| !s.expired && s.account == account)
    }

    fn accepts(&self, account: u64) -> bool {
        self.slot_index_for_account(account).is_some()
            || (self.slots.is_empty() && self.account == account)
    }

    fn slot_index_by_id(&self, id: &str) -> Option<usize> {
        self.slots.iter().position(|s| s.id == id)
    }

    fn active_slot_index_for_sandbox(&self, id: &str) -> std::result::Result<usize, ErrorView> {
        if let Some(idx) = self.slots.iter().position(|s| {
            !s.expired && s.client.is_some() && s.data.machines.iter().any(|m| m.id == id)
        }) {
            return Ok(idx);
        }
        if let Some(idx) = self.slots.iter().position(|s| {
            !s.expired
                && s.client.is_some()
                && (s.data.connected.contains(id)
                    || s.data.repos.contains_key(id)
                    || s.data.github.contains_key(id)
                    || s.data.open_probes.keys().any(|(m, _)| m == id)
                    || s.data.steps_done.iter().any(|(m, _)| m == id)
                    || s.data.steps_holding.iter().any(|(m, _)| m == id))
        }) {
            return Ok(idx);
        }
        if self
            .slots
            .iter()
            .any(|s| s.expired && s.data.machines.iter().any(|m| m.id == id))
        {
            return Err(ErrorView::other(
                "This sandbox's account session has expired. Sign in again.",
            ));
        }
        if let Some((ref sid, _)) = self.target_org
            && let Some(idx) = self
                .slots
                .iter()
                .position(|s| !s.expired && s.client.is_some() && &s.id == sid)
        {
            return Ok(idx);
        }
        self.slots
            .iter()
            .position(|s| !s.expired && s.client.is_some())
            .ok_or_else(not_signed_in)
    }

    fn all_machine_ids(&self) -> HashSet<String> {
        self.slots
            .iter()
            .flat_map(|s| s.data.machines.iter().map(|m| m.id.clone()))
            .collect()
    }

    /// Whether `org` is the selected workspace.
    fn selects(&self, org: &str) -> bool {
        self.target_org.as_ref().is_some_and(|(_, o)| o == org)
            || (self.slots.is_empty() && self.state.org_id.as_deref() == Some(org))
    }

    /// Sets, or with `None` ends, the step of the Amp orbs flow in workspace `org`. The view
    /// shows it while `org` is selected (`AppState::apply` / `rebuild`).
    #[cfg(test)]
    fn orbs_step(&mut self, org: &str, step: Option<crate::orbs::OrbsStep>) {
        self.data_mut().orbs_flow = step.map(|s| (org.to_string(), s));
        if self.selects(org) {
            self.state.orbs.step = step;
        }
    }

    fn rebuild(&mut self) {
        if self.slots.is_empty() {
            if self.draft.me.is_some() {
                self.state.apply(&self.draft, Utc::now());
            } else {
                self.state.accounts.clear();
                self.state.selected_account_id = None;
                self.target_org = None;
            }
            let holding = std::mem::take(&mut self.draft.steps_holding);
            self.draft.steps_holding = holding
                .into_iter()
                .filter(|(id, _)| self.in_view(id))
                .collect();
            let holding = std::mem::take(&mut self.draft.github_holding);
            self.draft.github_holding = holding.into_iter().filter(|id| self.in_view(id)).collect();
            self.github_views();
            return;
        }

        let now = Utc::now();
        self.state.signed_in = true;

        let mut account_views = Vec::with_capacity(self.slots.len());
        let mut active_indices = Vec::new();
        for (idx, slot) in self.slots.iter().enumerate() {
            if !slot.expired && slot.client.is_some() {
                active_indices.push(idx);
            }
            let login = slot
                .data
                .me
                .as_ref()
                .map(|m| m.login.clone())
                .or_else(|| slot.cached_login.clone());
            let orgs = if let Some(me) = &slot.data.me {
                let eff = effective_orgs(me, &slot.data.orgs);
                build_org_views(me, &eff, &slot.data.snapshots, &slot.data.templates)
            } else {
                Vec::new()
            };
            account_views.push(AccountView {
                id: slot.id.clone(),
                login,
                auth_method: slot.auth_method,
                expired: slot.expired,
                orgs,
            });
        }
        self.state.accounts = account_views;

        // Keep selected_account_id only if it identifies a currently active slot.
        let sel_idx = self.state.selected_account_id.as_ref().and_then(|aid| {
            active_indices
                .iter()
                .copied()
                .find(|&idx| &self.slots[idx].id == aid)
        });
        if sel_idx.is_none() {
            self.state.selected_account_id = None;
            self.state.org_id = None;
            self.scope_account_all = false;
        }

        // Resolve `org_id` when a single account is selected, else clear it for "All Accounts".
        if let Some(idx) = sel_idx {
            let slot = &self.slots[idx];
            if let Some(me) = &slot.data.me {
                let eff = effective_orgs(me, &slot.data.orgs);
                if let Some(cur_org) = self.state.org_id.as_deref() {
                    if eff.iter().any(|o| o.id == cur_org) {
                        self.scope_account_all = false;
                    } else {
                        self.state.org_id = resolve_org_id(None, me, &eff);
                        self.scope_account_all = false;
                    }
                } else if !self.scope_account_all {
                    self.state.org_id = resolve_org_id(None, me, &eff);
                }
            } else if self.scope_account_all {
                self.state.org_id = None;
            }
        }

        // Resolve target (slot_id, org_id) for workspace-scoped controls (Orbs, Create defaults).
        let prev_target = self.target_org.clone();
        let resolved_target = if let Some(idx) = sel_idx {
            let slot = &self.slots[idx];
            self.state
                .org_id
                .clone()
                .or_else(|| {
                    slot.data.me.as_ref().and_then(|me| {
                        let eff = effective_orgs(me, &slot.data.orgs);
                        resolve_org_id(None, me, &eff)
                    })
                })
                .map(|oid| (slot.id.clone(), oid))
        } else {
            active_indices.iter().find_map(|&idx| {
                let slot = &self.slots[idx];
                slot.data.me.as_ref().and_then(|me| {
                    let eff = effective_orgs(me, &slot.data.orgs);
                    resolve_org_id(None, me, &eff).map(|oid| (slot.id.clone(), oid))
                })
            })
        };
        if prev_target != resolved_target {
            self.state.orbs.provider_id = None;
            self.state.orbs.status = None;
        }
        self.target_org = resolved_target.clone();

        // Populate top-level single-workspace fields from `focus_slot` + `focus_org`.
        let focus_idx = resolved_target
            .as_ref()
            .and_then(|(sid, _)| {
                active_indices
                    .iter()
                    .copied()
                    .find(|&i| &self.slots[i].id == sid)
            })
            .or_else(|| active_indices.first().copied());
        if let Some(idx) = focus_idx {
            let slot = &self.slots[idx];
            let view_orgs = &self.state.accounts[idx].orgs;
            if let Some(me) = &slot.data.me {
                let eff = effective_orgs(me, &slot.data.orgs);
                let target_oid = resolved_target
                    .as_ref()
                    .filter(|(sid, _)| sid == &slot.id)
                    .map(|(_, oid)| oid.as_str())
                    .or_else(|| eff.first().map(|o| o.id.as_str()));
                let tier = target_oid
                    .and_then(|oid| eff.iter().find(|o| o.id == oid).map(|o| o.tier.clone()))
                    .unwrap_or_default();
                self.state.login = Some(me.login.clone());
                self.state.orgs = view_orgs.clone();
                self.state.sizes = sizes_for(&eff, target_oid, me);
                self.state.sleep_choices = view::sleep_choices(me, tier == "free");
                self.state.orbs.allowed =
                    tier != "free" && self.state.sleep_choices.iter().any(|c| c.seconds == 0);
                self.state.orbs.step = slot
                    .data
                    .orbs_flow
                    .as_ref()
                    .filter(|(o, _)| Some(o.as_str()) == target_oid)
                    .map(|(_, step)| *step);
                self.state.snapshots =
                    snapshot_views(&slot.data.snapshots, &slot.data.templates, target_oid);
                self.state.tier = tier;
            } else {
                self.state.login = slot.cached_login.clone();
                self.state.orgs.clear();
                self.state.sizes.clear();
                self.state.sleep_choices.clear();
                self.state.snapshots.clear();
                self.state.tier.clear();
                self.state.orbs.allowed = false;
                self.state.orbs.step = None;
            }
        } else {
            self.state.login = None;
            self.state.orgs.clear();
            self.state.sizes.clear();
            self.state.sleep_choices.clear();
            self.state.snapshots.clear();
            self.state.tier.clear();
            self.state.orbs = Default::default();
        }

        // Aggregate visible sandboxes across active matching slots, deduplicated by machine id.
        let mut sandboxes = Vec::new();
        let mut seen = HashSet::new();
        for &idx in &active_indices {
            let slot = &self.slots[idx];
            if let Some(ref sel_acct) = self.state.selected_account_id
                && &slot.id != sel_acct
            {
                continue;
            }
            let filter_org = if self.state.selected_account_id.is_some() {
                self.state.org_id.as_deref()
            } else {
                None
            };
            for sv in sandbox_views_for(&slot.id, &slot.data, filter_org, now) {
                if seen.insert(sv.id.clone()) {
                    sandboxes.push(sv);
                }
            }
        }
        self.state.sandboxes = sandboxes;

        // Release steps & GitHub holds for sandboxes that left the current view.
        let all_listed = self.all_machine_ids();
        let in_view_ids: HashSet<String> =
            self.state.sandboxes.iter().map(|s| s.id.clone()).collect();
        let keeps_hold = |id: &str| in_view_ids.contains(id) || !all_listed.contains(id);
        for slot in &mut self.slots {
            slot.data.steps_holding.retain(|(id, _)| keeps_hold(id));
            slot.data.github_holding.retain(|id| keeps_hold(id));
        }
        self.github_views();
    }

    /// Whether the popover shows the next step in `ade` on sandbox `id`: the step is there, the
    /// screen shows the sandbox's steps, and the switcher picks its ADE or the one it came in.
    fn shows_step(&self, id: &str, ade: Ade) -> bool {
        self.steps_shown.show(id)
            && self
                .state
                .next_steps
                .iter()
                .any(|s| s.is(id, ade) && s.shows_in(self.picked))
    }

    /// A step the popover no longer shows holds it no more, also once it shows again.
    fn release_hidden_steps(&mut self) {
        let mut hidden: HashSet<(String, Ade)> = HashSet::new();
        for s in &self.state.next_steps {
            if !(self.steps_shown.show(&s.sandbox_id) && s.shows_in(self.picked)) {
                hidden.insert((s.sandbox_id.clone(), s.ade));
            }
        }
        for slot in &mut self.slots {
            slot.data.steps_holding.retain(|k| {
                !hidden.contains(k)
                    && self.state.next_steps.iter().any(|s| {
                        s.is(&k.0, k.1)
                            && self.steps_shown.show(&s.sandbox_id)
                            && s.shows_in(self.picked)
                    })
            });
        }
        self.draft.steps_holding.retain(|(id, ade)| {
            self.steps_shown.show(id)
                && self
                    .state
                    .next_steps
                    .iter()
                    .any(|s| s.is(id, *ade) && s.shows_in(self.picked))
        });
    }

    /// `state.github` from what the app knows, for the sandboxes the list shows.
    fn github_views(&mut self) {
        if self.slots.is_empty() {
            let d = &self.draft;
            self.state.github = self
                .state
                .sandboxes
                .iter()
                .filter_map(|s| {
                    let later = d.github_later.contains(&s.id);
                    d.github.get(&s.id).map(|g| g.view(&s.id, later))
                })
                .collect();
            return;
        }
        self.state.github = self
            .state
            .sandboxes
            .iter()
            .filter_map(|sv| {
                let slot = self
                    .slots
                    .iter()
                    .find(|s| s.id == sv.account_id)
                    .or_else(|| self.slots.first())?;
                let later = slot.data.github_later.contains(&sv.id);
                slot.data.github.get(&sv.id).map(|g| g.view(&sv.id, later))
            })
            .collect();
    }

    /// Whether the block offers the GitHub sign-in on sandbox `id` now: the sandbox runs and
    /// is listed, gh there is known to be signed out, and the user did not click Later.
    fn offers_github(&self, id: &str) -> bool {
        self.state
            .github
            .iter()
            .any(|g| g.sandbox_id == id && g.status == GithubStatus::SignedOut && !g.later)
            && self
                .state
                .sandboxes
                .iter()
                .any(|s| s.id == id && s.state == ViewState::Running)
    }

    /// Whether a GitHub sign-in of the app runs on sandbox `id`, which the list shows: from the
    /// click until it succeeds, fails, times out or is cancelled.
    fn signs_in_github(&self, id: &str) -> bool {
        let signing = if self.slots.is_empty() {
            self.draft.github.get(id).is_some_and(Github::signing)
        } else {
            self.slots
                .iter()
                .any(|s| !s.expired && s.data.github.get(id).is_some_and(Github::signing))
        };
        signing && self.state.sandboxes.iter().any(|s| s.id == id)
    }

    /// Whether sandbox `id` can show in the list: the list has it, or none of the accounts' lists
    /// know it yet (a sandbox made just now, which the refresh that ends its create lists).
    fn in_view(&self, id: &str) -> bool {
        if self.state.sandboxes.iter().any(|m| m.id == id) {
            return true;
        }
        if self.slots.is_empty() {
            !self.draft.machines.iter().any(|m| m.id == id)
        } else {
            !self
                .slots
                .iter()
                .any(|s| s.data.machines.iter().any(|m| m.id == id))
        }
    }

    /// Records the desktop version of `ade` just read. For an ADE that pins the desktop
    /// version, a move from one known version to another gives the sandboxes to bring along.
    fn set_desktop_version(&mut self, ade: Ade, version: Option<String>) -> Vec<SyncJob> {
        let changed = version_changed(self.state.desktop(ade), version.as_deref());
        let mut jobs = Vec::new();
        if changed
            && ade.pins_local_version()
            && let Some(v) = &version
        {
            if self.slots.is_empty() {
                let ids = sync_targets(&self.draft, ade);
                if !ids.is_empty() {
                    jobs.push(SyncJob {
                        ade,
                        version: v.clone(),
                        ids,
                        account: self.account,
                    });
                }
            } else {
                for slot in &self.slots {
                    if slot.expired || slot.client.is_none() {
                        continue;
                    }
                    let ids = sync_targets(&slot.data, ade);
                    if !ids.is_empty() {
                        jobs.push(SyncJob {
                            ade,
                            version: v.clone(),
                            ids,
                            account: slot.account,
                        });
                    }
                }
            }
        }
        self.state.set_desktop(ade, version);
        jobs
    }

    /// `set_desktop_version` for each ADE read.
    fn set_desktop_versions(&mut self, found: Vec<(Ade, Option<String>)>) -> Vec<SyncJob> {
        found
            .into_iter()
            .flat_map(|(ade, v)| self.set_desktop_version(ade, v))
            .collect()
    }

    /// The desktop version to bring sandbox `ade` in step with: known, and only for an ADE
    /// that pins it.
    fn sync_version(&self, ade: Ade) -> Option<String> {
        ade.pins_local_version()
            .then(|| self.state.desktop(ade).map(str::to_string))
            .flatten()
    }

    /// Ends the progress, and the copy of its error in `state.error`.
    fn clear_progress(&mut self) {
        self.progress_slot = None;
        if let Some(p) = self.state.progress.take()
            && p.error.is_some()
            && p.error == self.state.error
        {
            self.state.error = None;
        }
    }

    /// A user action's result on the error line (`Core::settle`): a failure shows, a success
    /// clears it. Either way the line is the action's now, so no refresh clears it.
    fn settle<T>(&mut self, r: &Res<T>) {
        match r {
            Ok(_) => self.state.error = None,
            Err(e) => self.state.error = Some(e.clone()),
        }
        self.refresh_error = None;
        self.session_flags();
    }

    /// The end of a full refresh: with `failure`, shows it, unless the error line holds
    /// another error, such as a user action's, which stays. Without, clears the error the last
    /// failed full refresh showed, if the line still holds it.
    fn end_full_refresh(&mut self, failure: Option<ErrorView>) {
        let ours = self.state.error.is_some() && self.state.error == self.refresh_error;
        match failure {
            Some(e) if ours || self.state.error.is_none() => {
                self.state.error = Some(e.clone());
                self.refresh_error = Some(e);
            }
            Some(_) => {}
            None => {
                if ours {
                    self.state.error = None;
                }
                self.refresh_error = None;
            }
        }
    }

    /// Shows a new sign-in code. The error of an earlier attempt, such as an expired code,
    /// no longer applies.
    fn show_sign_in_code(&mut self, code: String) {
        self.state.sign_in_code = Some(code);
        self.state.error = None;
    }

    /// Shows a failed save of any current session's rotated tokens. A session the server
    /// ended is an account change, which `Core::end_session` makes.
    fn session_flags(&mut self) {
        if let Some(e) = self
            .slots
            .iter()
            .filter_map(|s| s.session.as_ref()?.store_error())
            .next()
        {
            self.state.error = Some(ErrorView::other(format!(
                "Could not save your sign-in to the keychain: {e}"
            )));
        }
    }
}

/// A desktop version change: the version of `ade` to bring these sandboxes to.
pub struct SyncJob {
    pub ade: Ade,
    pub version: String,
    pub ids: Vec<String>,
    /// The account count when the job was made; a job for an older account is dropped.
    account: u64,
}

pub struct CreateArgs {
    pub name: String,
    pub snapshot_id: Option<String>,
    pub vcpus: u32,
    pub mem_mib: u32,
    pub auto_suspend_after_seconds: Option<i64>,
    /// The ADE to set up; None: a plain sandbox, with no ADE.
    pub ade: Option<Ade>,
    pub account_id: Option<String>,
    pub org_id: Option<String>,
}

/// What an account change puts in place of the current account.
enum Next {
    /// No account: a sign-out, or a session the server ended.
    Nobody,
    /// The session the last run saved. It never replaces another session.
    Saved(Session),
    /// Test only: the session of a device sign-in; its tokens are saved as part of the change.
    #[cfg(test)]
    SignedIn(Session),
}

/// An account change that happened.
struct Changed {
    /// The account count after the change.
    account: u64,
    /// Test only: the new session is in place.
    #[cfg(test)]
    signed_in: bool,
    /// The first store failure; the error line shows it too.
    error: Option<String>,
}

pub struct Core {
    base: Url,
    keys: Arc<dyn KeyStore>,
    ssh: Arc<dyn SshTokenStore>,
    connected: Arc<dyn ConnectedStore>,
    /// Optional multi-account persistence store (set at startup and in multi-account tests).
    account_store: OnceLock<Arc<dyn AccountStore>>,
    open: Opener,
    /// Opens a login in the user's terminal, for Open in Terminal and a terminal ADE (Herdr, Amp);
    /// a test puts its own in place.
    terminal: TerminalOpener,
    /// `Ade::locate` and `Ade::verify`; a test puts its own in place.
    locate: Locator,
    verify: Verifier,
    /// Whether a link ADE's app runs (`ade::Link::running`), and how long an Open waits for it
    /// to start after macOS reported an error (`open_link_in_app`); a test puts its own in place.
    running: AppRunning,
    launch_wait: Duration,
    /// Asks an ADE's app about a host, and how often, how long and how patiently a watch
    /// asks (`watch_host`); a test puts its own in place.
    seer: HostSeer,
    watch_every: Duration,
    watch_for: Duration,
    watch_grace: Duration,
    /// Has a host ADE's app add the sandbox as a host (`open_host`); a test puts its own in
    /// place.
    adder: HostAdder,
    /// Opens the sandbox's session in a host ADE's app (`open_session`); a test puts its own in
    /// place.
    sessions: HostSessions,
    /// Shows the sandbox's session in an SSH host ADE's app after an Open (`show_session`); a
    /// test puts its own in place.
    shower: SessionShower,
    /// The sandboxes and ADEs whose session `show_session` asks the app for now, so a second
    /// Open meanwhile asks nothing and never makes a second session.
    showing: Mutex<HashSet<(String, Ade)>>,
    /// Finds or adds a repo as a project in a host ADE's app (`open_repo`); a test puts its own
    /// in place.
    projects: HostProjects,
    /// Whether a host ADE's app can bring a repo now, before its repo step shows
    /// (`open_running_host`); a test puts its own in place.
    projects_ready: HostReady,
    /// A terminal ADE's own app (Herdr Desktop): `TerminalApp::locate` and `verify`, and its
    /// CLIs that add the sandbox as a machine and show it (`open_terminal_app`); a test puts
    /// its own in place.
    app_locate: Locator,
    app_verify: Verifier,
    machines: MachineAdder,
    spaces: MachineShower,
    /// Numbers the watches, so each is told apart from those before it.
    watches: std::sync::atomic::AtomicU64,
    /// Numbers the Opens in an ADE, so each holds the popover as its own (`open_in_ade`).
    opens: std::sync::atomic::AtomicU64,
    /// Moves on each time a delete of this app ends, so a flow that waits for one looks again
    /// (`deleted_here`).
    deletes_ended: watch::Sender<u64>,
    /// The clipboard for secrets, which clears them a minute later; a test puts its own in
    /// place.
    clipboard: Arc<SecretClipboard>,
    emit: Emitter,
    home: PathBuf,
    inner: Mutex<Inner>,
    /// The account lock (see `gate` for the lock order). Every account change holds it from
    /// start to end; every gated side effect holds it while it checks the account and acts.
    side_effects: Mutex<()>,
    /// Test only: called at named steps of a flow, so a test can change the account there.
    #[cfg(test)]
    hook: Mutex<Option<Hook>>,
    /// A pass of `renew_ssh_hosts` is running.
    renewing: std::sync::atomic::AtomicBool,
    /// The log said, this run, that the server made an ordinary token in place of a background
    /// one (`note_ordinary`). It says so once.
    ordinary_logged: std::sync::atomic::AtomicBool,
    /// The sandboxes and ADEs whose probe an Open installs now (`refresh_probe`).
    probing: Mutex<HashSet<(String, Ade)>>,
    /// The sandboxes where an Open marked Claude Code's first-run setup done this run, or marks
    /// it now (`finish_claude_onboarding`).
    onboarded: Mutex<HashSet<String>>,
    /// The T3 local proxy, with the gate `INSTAADE_T3_PROXY` gave at startup. Set at startup
    /// unless that turns it off.
    t3_proxy: OnceLock<(Arc<t3proxy::Hub>, t3proxy::Gate)>,
    /// The T3 proxy's folder, set at startup also when `INSTAADE_T3_PROXY` turns it off: a
    /// direct pairing then clears what a failed proxy pairing left there.
    t3_proxy_dir: OnceLock<PathBuf>,
    /// Shows the popover when it is hidden, without taking the focus. Set once, at startup;
    /// a test that does not set it shows nothing.
    show_popover: OnceLock<Arc<dyn Fn() + Send + Sync>>,
    /// Whether the popover shows now, so a watch asks only while someone can see its ticks.
    /// Set once, at startup; without it, it never shows, as in a test that does not set it.
    popover_shown: OnceLock<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// The app's saved settings, which keep Later on the GitHub sign-in and Done on an SSH host
    /// ADE's next step. Set once, at startup (`set_settings`). A test that does not set them
    /// keeps Later and Done in memory, and its connects and creates check no GitHub, so the
    /// commands they run stay as they are.
    settings: OnceLock<Arc<dyn SettingsStore>>,
    /// Taken by each save of a next step's Done (`save_step_done`), so saves run one at a time.
    steps_saving: tokio::sync::Mutex<()>,
    /// The GitHub sign-ins that run, by sandbox, with their account and the sender that
    /// cancels them (`github_cancel`).
    github_flows: Mutex<HashMap<String, (u64, watch::Sender<bool>)>>,
    /// The repo flows that run, by sandbox (`open_repo`), with their number and the flag that
    /// kills their CLI (`cancel_repo`).
    repo_flows: Mutex<HashMap<String, (u64, Arc<AtomicBool>)>>,
    /// Numbers the repo flows, so each is told apart from those before it.
    repo_flow_count: std::sync::atomic::AtomicU64,
    /// Test only: the probe installs and Claude Code marks Opens started, so a test can wait
    /// for them.
    #[cfg(test)]
    probe_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Test only: every line `log` wrote.
    #[cfg(test)]
    logs: Mutex<Vec<String>>,
}

/// A flow's gate: open only while the account it began under is current.
struct FlowGate {
    core: Arc<Core>,
    account: u64,
}

impl Gate for FlowGate {
    fn run(&self, f: &mut dyn FnMut()) -> bool {
        let _account_lock = self
            .core
            .side_effects
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !self.core.lock().accepts(self.account) {
            return false;
        }
        f();
        true
    }
}

async fn detect(ade: Ade) -> Option<String> {
    tokio::task::spawn_blocking(move || ade.detect())
        .await
        .ok()
        .flatten()
}

/// The desktop version of each ADE that runs on this computer; None: not found.
async fn detect_local() -> Vec<(Ade, Option<String>)> {
    detect_each(ade::local(), Ade::detect).await
}

/// Runs `detect` for every ADE at once, off the async runtime: each may block for seconds,
/// so the wait is the slowest one, not their sum. The results keep the order of `ades`.
async fn detect_each(
    ades: Vec<Ade>,
    detect: fn(Ade) -> Option<String>,
) -> Vec<(Ade, Option<String>)> {
    let running: Vec<_> = ades
        .into_iter()
        .map(|ade| (ade, tokio::task::spawn_blocking(move || detect(ade))))
        .collect();
    let mut found = Vec::with_capacity(running.len());
    for (ade, task) in running {
        found.push((ade, task.await.ok().flatten()));
    }
    found
}

fn account_changed() -> ErrorView {
    ErrorView::other("The account changed. Nothing was done.")
}

fn unknown_ade() -> ErrorView {
    ErrorView::other(
        "A newer version of InstaADE connected this sandbox to another ADE. Update InstaADE to use it.",
    )
}

/// What came of a host ADE's app adding the sandbox as a host (`Core::add_host`).
enum AddedHost {
    /// The app did not try: the user sets the host up in the app.
    NotTried,
    /// The host runs and the sandbox is marked.
    Runs(connect::RunningHost),
    /// The app tried and the host does not run: the error, shown next to the user's set-up.
    Failed(ErrorView),
}

/// What a host ADE's CLI said of the sandbox's session (`Core::run_session`), and the app
/// checked again after it.
struct SessionRun {
    session: HostSession,
    /// Some(true) only for the same bundle at a version read before and after the CLI and found
    /// equal. None: the same bundle, but a version could not be read, so it is not known to be
    /// the app whose CLI ran.
    same: Option<bool>,
    /// The app that passed its check after the CLI.
    app: PathBuf,
}

/// Whether an error of an ADE's action is about that ADE: its app, its setup, its CLI, or an
/// agent of it at work. Not one about the account, the plan, the sandbox's power (a wake that
/// timed out) or the API and the connection, which an action of any ADE can get.
fn about_ade(e: &ErrorView) -> bool {
    matches!(
        e.kind,
        ErrorKind::Other | ErrorKind::Setup | ErrorKind::AdeBusy
    )
}

/// Why a link ADE's link did not open (`Core::open_link_in_app`): the opener's error with the
/// link as "the link" and the SSH token as "***", in at most 200 characters. The opener
/// plugin's error names the whole command, link and token included.
fn link_failure(e: &str, link: &str, token: &str) -> String {
    let mut why = e.replace(link, "the link");
    if !token.is_empty() {
        why = why.replace(token, "***");
    }
    let why = why.trim().trim_end_matches('.');
    if why.chars().count() <= 200 {
        return why.to_string();
    }
    let mut out: String = why.chars().take(199).collect();
    out.push('…');
    out
}

/// The ADE's app fails its check (`Core::checked_app`), or InstaADE cannot tell it is the app
/// it checked before.
fn not_verified(ade: Ade) -> ErrorView {
    ErrorView::other(format!(
        "Could not verify the {} app. Install it again from its official download.",
        ade.name()
    ))
}

/// A host ADE's CLI could not list or make the sandbox's session (`HostSession::Failed`).
fn session_failed(ade: Ade, why: &str) -> ErrorView {
    ErrorView::other(format!(
        "{}'s CLI could not open the sandbox's session: {why}.",
        ade.name()
    ))
}

/// The name of a terminal ADE's own app, such as "Herdr Desktop".
fn app_name(ade: Ade) -> &'static str {
    ade.terminal_app().map_or(ade.name(), |a| a.name)
}

/// Where the user opens a terminal ADE in the terminal when its own app fails.
fn terminal_way(ade: Ade) -> String {
    format!(
        "To use the terminal, click Terminal next to {} in the sandbox's details",
        ade.name()
    )
}

/// A terminal ADE's own app (Herdr Desktop) fails its check, or is gone since it passed.
fn app_not_verified(ade: Ade) -> ErrorView {
    ErrorView::other(format!(
        "Could not verify the {} app. Install it again from its official download. {}.",
        app_name(ade),
        terminal_way(ade)
    ))
}

/// A terminal ADE's own app (Herdr Desktop) was here when the Open began and is gone now. The
/// next Open uses the terminal, so the error points to Open, not to the Terminal button, which
/// shows no more.
fn app_gone(ade: Ade) -> ErrorView {
    ErrorView::other(format!(
        "{} is no longer on this computer. Click Open in {} again to use the terminal.",
        app_name(ade),
        ade.name()
    ))
}

/// A terminal ADE's own app, where it is and what the UI shows of it (`Core::terminal_app`).
struct FoundApp {
    path: PathBuf,
    view: AppView,
}

/// A terminal ADE's own app (Herdr Desktop) could not `what`, for the reason `why`.
fn app_failed(ade: Ade, what: &str, why: &str) -> ErrorView {
    let why = why.trim_end_matches('.');
    ErrorView::other(format!(
        "{} could not {what}: {why}. {}.",
        app_name(ade),
        terminal_way(ade)
    ))
}

/// Only a terminal ADE opens in the terminal (`open_ade_in_terminal`).
fn terminal_only(ade: Ade) -> ErrorView {
    ErrorView::other(format!("{} does not open in a terminal", ade.name()))
}

/// A host ADE (Paradev) opens through `open_host`, never by a link.
fn host_not_link(ade: Ade) -> ErrorView {
    ErrorView::other(format!("{} runs sandboxes as hosts", ade.name()))
}

fn terminal_not_link(ade: Ade) -> ErrorView {
    ErrorView::other(format!("{} opens in a terminal", ade.name()))
}

fn not_signed_in() -> ErrorView {
    ErrorView {
        kind: crate::errors::ErrorKind::SignedOut,
        message: "You are not signed in".to_string(),
        minutes: None,
        code: None,
    }
}

type Res<T> = Result<T, ErrorView>;

/// The ids of every sandbox in an account's whole machine list.
struct Listed {
    account: u64,
    ids: HashSet<String>,
}

/// SSH hosts whose sandbox is not in the whole machine list of `account` (`ids`), and that
/// list (`listed`).
struct Gone {
    account: u64,
    ids: Vec<String>,
    listed: HashSet<String>,
}

impl Core {
    pub fn new(
        base: Url,
        keys: Arc<dyn KeyStore>,
        ssh: Arc<dyn SshTokenStore>,
        connected: Arc<dyn ConnectedStore>,
        open: Opener,
        emit: Emitter,
        home: PathBuf,
    ) -> Core {
        // The connected set is per user: it loads once the account is known (refresh). The
        // state is starting until `start` has read the saved sign-in.
        let mut state = AppState {
            starting: true,
            ..AppState::default()
        };
        for ade in ade::local() {
            state.set_desktop(ade, None);
        }
        Core {
            base,
            keys,
            ssh,
            connected,
            account_store: OnceLock::new(),
            open,
            terminal: Arc::new(|ssh: &Path, args: &[String]| ssh::open_in_terminal(ssh, args)),
            locate: Arc::new(Ade::locate),
            verify: Arc::new(|ade: Ade, app: &Path| ade.verify(app)),
            running: Arc::new(|ade: Ade| match ade.open() {
                Open::Link(l) => (l.running)(),
                _ => false,
            }),
            launch_wait: LAUNCH_WAIT,
            seer: Arc::new(host_seen),
            watch_every: WATCH_EVERY,
            watch_for: WATCH_FOR,
            watch_grace: WATCH_GRACE,
            adder: Arc::new(add_host),
            sessions: Arc::new(host_session),
            shower: Arc::new(ssh_host_session),
            showing: Mutex::new(HashSet::new()),
            projects: Arc::new(host_project),
            projects_ready: Arc::new(host_projects_ready),
            app_locate: Arc::new(terminal_app_here),
            app_verify: Arc::new(terminal_app_real),
            machines: Arc::new(add_machine),
            spaces: Arc::new(show_machine),
            watches: std::sync::atomic::AtomicU64::new(0),
            opens: std::sync::atomic::AtomicU64::new(0),
            deletes_ended: watch::channel(0).0,
            clipboard: Arc::new(SecretClipboard::system()),
            emit,
            home,
            side_effects: Mutex::new(()),
            #[cfg(test)]
            hook: Mutex::new(None),
            renewing: std::sync::atomic::AtomicBool::new(false),
            ordinary_logged: std::sync::atomic::AtomicBool::new(false),
            probing: Mutex::new(HashSet::new()),
            onboarded: Mutex::new(HashSet::new()),
            t3_proxy: OnceLock::new(),
            t3_proxy_dir: OnceLock::new(),
            show_popover: OnceLock::new(),
            popover_shown: OnceLock::new(),
            settings: OnceLock::new(),
            steps_saving: tokio::sync::Mutex::new(()),
            github_flows: Mutex::new(HashMap::new()),
            repo_flows: Mutex::new(HashMap::new()),
            repo_flow_count: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            probe_tasks: Mutex::new(Vec::new()),
            #[cfg(test)]
            logs: Mutex::new(Vec::new()),
            inner: Mutex::new(Inner {
                state,
                slots: Vec::new(),
                draft: Data::default(),
                account: 0,
                next_slot_seq: 0,
                sign_in_seq: 0,
                sign_in_cancel: None,
                scope_account_all: false,
                target_org: None,
                progress_slot: None,
                refresh_error: None,
                steps_shown: StepsShown::default(),
                picked: None,
            }),
        }
    }

    /// Configures multi-account token persistence. Called once at startup and in multi-account
    /// tests so legacy unit tests never touch the OS keyring.
    pub fn set_account_store(&self, store: Arc<dyn AccountStore>) {
        let _ = self.account_store.set(store);
    }

    /// Test only: finds the ADEs' apps with `locate` and checks them with `verify` instead of
    /// on this computer.
    #[cfg(test)]
    fn with_apps(mut self, locate: Locator, verify: Verifier) -> Core {
        self.locate = locate;
        self.verify = verify;
        // A test computer runs no ADE's app, and none starts.
        self.running = Arc::new(|_| false);
        self.launch_wait = Duration::from_millis(100);
        // A test's app cannot be asked about a host, and has no CLI to add one.
        self.seer = Arc::new(|_, _, _| HostSeen::CannotSay);
        self.adder = Arc::new(|_, _, _, _| HostAdded::NotTried("a test app has no CLI"));
        self.sessions = Arc::new(|_, _, _, _| HostSession::NotTried("a test app has no CLI"));
        self.shower = Arc::new(|_, _, _, _, _| SessionShown::NotTried("a test app has no CLI"));
        self.projects = Arc::new(|_, _, _, _, _, _| Project::NotTried("a test app has no CLI"));
        self.projects_ready = Arc::new(|_, _| Err("a test app has no CLI"));
        // A test computer has no Herdr Desktop, so Herdr opens in the terminal.
        self.app_locate = Arc::new(|_| None);
        self.app_verify = Arc::new(|_, _| false);
        self.machines = Arc::new(|_, _, _| MachineAdded::Failed("a test app has no CLI".into()));
        self.spaces =
            Arc::new(|_, _, _, _, _| MachineShown::Failed("a test app has no CLI".into()));
        self
    }

    /// Test only: finds a terminal ADE's own app with `locate`, checks it with `verify`, and
    /// adds and shows the machine with `machines` and `spaces` instead of its CLIs.
    #[cfg(test)]
    fn with_terminal_app(
        mut self,
        locate: Locator,
        verify: Verifier,
        machines: MachineAdder,
        spaces: MachineShower,
    ) -> Core {
        self.app_locate = locate;
        self.app_verify = verify;
        self.machines = machines;
        self.spaces = spaces;
        self
    }

    /// Test only: finds and adds repos with `projects` instead of the ADE's app.
    #[cfg(test)]
    fn with_projects(mut self, projects: HostProjects) -> Core {
        self.projects = projects;
        self
    }

    /// Test only: opens sessions with `sessions` instead of the ADE's app.
    #[cfg(test)]
    fn with_sessions(mut self, sessions: HostSessions) -> Core {
        self.sessions = sessions;
        self
    }

    /// Test only: shows the sandbox's session in an SSH host ADE's app with `shower`, instead
    /// of its CLI.
    #[cfg(test)]
    fn with_shower(mut self, shower: SessionShower) -> Core {
        self.shower = shower;
        self
    }

    /// Test only: asks `ready` whether the ADE's app can bring a repo, instead of its CLI.
    #[cfg(test)]
    fn with_projects_ready(mut self, ready: HostReady) -> Core {
        self.projects_ready = ready;
        self
    }

    /// Test only: adds hosts with `adder` instead of the ADE's app.
    #[cfg(test)]
    fn with_adder(mut self, adder: HostAdder) -> Core {
        self.adder = adder;
        self
    }

    /// Test only: asks `seer` about a host instead of the ADE's app, every `every`, for
    /// `total`, and asks again an app that does not answer yet for `grace`.
    #[cfg(test)]
    fn with_watch(
        mut self,
        seer: HostSeer,
        every: Duration,
        total: Duration,
        grace: Duration,
    ) -> Core {
        self.seer = seer;
        self.watch_every = every;
        self.watch_for = total;
        self.watch_grace = grace;
        self
    }

    /// Test only: opens URLs with `open`, and asks `running` whether a link ADE's app runs,
    /// waiting `wait` for it to start after an error, instead of this computer.
    #[cfg(test)]
    fn with_opener(mut self, open: Opener, running: AppRunning, wait: Duration) -> Core {
        self.open = open;
        self.running = running;
        self.launch_wait = wait;
        self
    }

    /// Test only: opens logins with `terminal` instead of in a terminal.
    #[cfg(test)]
    fn with_terminal(mut self, terminal: TerminalOpener) -> Core {
        self.terminal = terminal;
        self
    }

    /// Test only: copies secrets to `clipboard` instead of this computer's clipboard.
    #[cfg(test)]
    fn with_clipboard(mut self, clipboard: SecretClipboard) -> Core {
        self.clipboard = Arc::new(clipboard);
        self
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the state, then emits it. The lock is not held while emitting. For changes
    /// that belong to no account flow: desktop facts, settings, a user action on the screen.
    fn update<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        let (r, state) = {
            let mut g = self.lock();
            let r = f(&mut g);
            (r, g.state.clone())
        };
        (self.emit)(&state);
        r
    }

    /// Changes the state for a flow that began under `account`: `f` runs only while that
    /// account is active (or no slots exist yet and `inner.account == account`).
    fn update_in<R>(&self, account: u64, f: impl FnOnce(&mut AccountScope<'_>) -> R) -> Option<R> {
        let (r, state) = {
            let mut g = self.lock();
            if !g.accepts(account) {
                return None;
            }
            let slot = g.slot_index_for_account(account);
            let mut scope = AccountScope {
                inner: &mut g,
                slot,
            };
            let r = f(&mut scope);
            (r, g.state.clone())
        };
        (self.emit)(&state);
        Some(r)
    }

    /// Reads the state for a flow that began under `account`; None when it ended or changed.
    fn read_in<R>(&self, account: u64, f: impl FnOnce(&AccountRead<'_>) -> R) -> Option<R> {
        let g = self.lock();
        if !g.accepts(account) {
            return None;
        }
        let slot = g.slot_index_for_account(account);
        let reader = AccountRead { inner: &g, slot };
        Some(f(&reader))
    }

    pub fn state(&self) -> AppState {
        self.lock().state.clone()
    }

    /// The current global account count.
    fn account(&self) -> u64 {
        self.lock().account
    }

    fn has_account(&self, account: u64) -> bool {
        self.lock().accepts(account)
    }

    /// Resolves the active slot's account generation for operations targeting sandbox `id`.
    fn account_for_sandbox(&self, id: &str) -> u64 {
        let g = self.lock();
        if let Ok(idx) = g.active_slot_index_for_sandbox(id) {
            return g.slots[idx].account;
        }
        g.account
    }

    /// Resolves the account generation for dismissing/acting on a next step `(id, ade)`.
    fn account_for_step(&self, id: &str, ade: Ade) -> u64 {
        let g = self.lock();
        if let Some(s) = g
            .slots
            .iter()
            .find(|s| !s.expired && s.data.machines.iter().any(|m| m.id == id))
        {
            return s.account;
        }
        if let Some(s) = g.slots.iter().find(|s| {
            !s.expired
                && (s.data.steps_done.contains(&(id.to_string(), ade))
                    || s.data.repos.contains_key(id))
        }) {
            return s.account;
        }
        if let Ok(idx) = g.active_slot_index_for_sandbox(id) {
            return g.slots[idx].account;
        }
        g.account
    }

    /// Resolves the account generation for `create_sandbox`.
    fn account_for_create(&self, account_id: Option<&str>, org_id: Option<&str>) -> u64 {
        let g = self.lock();
        if let Some(aid) = account_id
            && let Some(s) = g.slots.iter().find(|s| !s.expired && s.id == aid)
        {
            return s.account;
        }
        if let Some(oid) = org_id
            && let Some(s) = g.slots.iter().find(|s| {
                !s.expired
                    && s.client.is_some()
                    && (s.data.orgs.iter().any(|o| o.id == oid)
                        || s.data
                            .me
                            .as_ref()
                            .and_then(|m| m.org.as_ref())
                            .is_some_and(|o| o.id == oid))
            })
        {
            return s.account;
        }
        if let Some((ref sid, _)) = g.target_org
            && let Some(s) = g.slots.iter().find(|s| !s.expired && &s.id == sid)
        {
            return s.account;
        }
        g.slots
            .iter()
            .find(|s| !s.expired && s.client.is_some())
            .map_or(g.account, |s| s.account)
    }

    /// Captures the client, slot account count, and read closure for the default/target active slot.
    fn signed_in_with<R>(&self, f: impl FnOnce(&AccountRead<'_>) -> R) -> Res<(Client, u64, R)> {
        let g = self.lock();
        let idx = g
            .target_org
            .as_ref()
            .and_then(|(sid, _)| {
                g.slots
                    .iter()
                    .position(|s| !s.expired && s.client.is_some() && &s.id == sid)
            })
            .or_else(|| {
                g.slots
                    .iter()
                    .position(|s| !s.expired && s.client.is_some())
            })
            .ok_or_else(not_signed_in)?;
        let slot = &g.slots[idx];
        let client = slot.client.clone().ok_or_else(not_signed_in)?;
        let account = slot.account;
        let reader = AccountRead {
            inner: &g,
            slot: Some(idx),
        };
        Ok((client, account, f(&reader)))
    }

    /// Captures the client, slot account count, and read closure for the slot owning sandbox `id`.
    fn signed_in_for_sandbox_with<R>(
        &self,
        id: &str,
        f: impl FnOnce(&AccountRead<'_>) -> R,
    ) -> Res<(Client, u64, R)> {
        let g = self.lock();
        let idx = g.active_slot_index_for_sandbox(id)?;
        let slot = &g.slots[idx];
        let client = slot.client.clone().ok_or_else(not_signed_in)?;
        let account = slot.account;
        let reader = AccountRead {
            inner: &g,
            slot: Some(idx),
        };
        Ok((client, account, f(&reader)))
    }

    fn signed_in_for_sandbox(&self, id: &str) -> Res<(Client, u64)> {
        self.signed_in_for_sandbox_with(id, |_| ())
            .map(|(c, a, ())| (c, a))
    }

    fn signed_in(&self) -> Res<(Client, u64)> {
        self.signed_in_with(|_| ()).map(|(c, a, ())| (c, a))
    }

    fn client(&self) -> Res<Client> {
        self.signed_in().map(|(c, _)| c)
    }

    fn client_for_account(&self, account: u64) -> Option<Client> {
        self.read_in(account, |r| r.client().cloned()).flatten()
    }

    /// The instabox client for sandbox `id` (the T3 local proxy routes through the account
    /// owning `id`).
    pub fn client_for_sandbox(&self, id: &str) -> Option<Client> {
        let g = self.lock();
        let idx = g.active_slot_index_for_sandbox(id).ok()?;
        g.slots[idx].client.clone()
    }

    /// The instabox client of the default/target active slot, if any.
    pub fn current_client(&self) -> Option<Client> {
        self.client().ok()
    }

    /// Turns the T3 local proxy on, with `gate` (`INSTAADE_T3_PROXY`): Open in T3 Code, Pair
    /// again and Install pair T3 Code with it from here on.
    pub fn set_t3_proxy(&self, hub: Arc<t3proxy::Hub>, gate: t3proxy::Gate) {
        let _ = self.t3_proxy.set((hub, gate));
    }

    /// The T3 proxy when it pairs `ade` on sandbox `id` with T3 Code at `desktop`: only T3, only
    /// for a T3 Code version the proxy was tried with unless `INSTAADE_T3_PROXY=any`. A sandbox
    /// T3 Code already reaches through the proxy keeps it whatever the version, such as after
    /// T3 Code updated itself: T3 Code refuses a pairing for an environment it saved under
    /// another address.
    async fn t3_proxy_for(
        &self,
        ade: Ade,
        id: &str,
        desktop: Option<&str>,
    ) -> Option<Arc<t3proxy::Hub>> {
        if ade != Ade::T3 {
            return None;
        }
        let (hub, gate) = self.t3_proxy.get()?;
        if gate.takes(desktop) {
            return Some(hub.clone());
        }
        if hub.paired(id).await {
            self.log(format!(
                "t3 proxy: {id}: T3 Code reaches it through the proxy, which it keeps for T3 Code {}",
                desktop.unwrap_or("(unknown)")
            ));
            return Some(hub.clone());
        }
        self.log(format!(
            "t3 proxy: T3 Code {} is not a version the proxy was tried with; pairing directly",
            desktop.unwrap_or("(unknown)")
        ));
        None
    }

    pub fn set_t3_proxy_dir(&self, dir: PathBuf) {
        let _ = self.t3_proxy_dir.set(dir);
    }

    /// T3 Code pairs with sandbox `id` at its published address, not through the proxy.
    async fn t3_paired_directly(&self, ade: Ade, id: &str) {
        if ade != Ade::T3 {
            return;
        }
        if let Some((hub, _)) = self.t3_proxy.get() {
            hub.paired_directly(id).await;
        } else if let Some(dir) = self.t3_proxy_dir.get() {
            t3proxy::hub::paired_directly_in(dir, id);
        }
    }

    /// Pairs T3 Code with the proxy of running sandbox `id`.
    async fn proxy_pair_link(
        &self,
        hub: &Arc<t3proxy::Hub>,
        client: &Client,
        id: &str,
        account: u64,
    ) -> Res<String> {
        let name = self
            .read_in(account, |i| {
                i.state()
                    .sandboxes
                    .iter()
                    .find(|s| s.id == id)
                    .map(|s| s.name.clone())
            })
            .flatten()
            .unwrap_or_else(|| id.to_string());
        hub.pair_link(client, id, &name).await.map_err(|e| {
            if crate::errors::is_network(&e) {
                ErrorView::no_connection()
            } else {
                ErrorView::other(format!("The T3 proxy could not pair: {e:#}"))
            }
        })
    }

    fn gate(self: &Arc<Self>, account: u64) -> FlowGate {
        FlowGate {
            core: self.clone(),
            account,
        }
    }

    /// Opens `url` in the default handler, only while the flow's account is current.
    fn open_for(self: &Arc<Self>, account: u64, url: &str) -> Res<()> {
        self.open_with(account, url, None)
    }

    /// Opens `url` in the app at `app` (else the default handler), only while the flow's
    /// account is current.
    fn open_with(self: &Arc<Self>, account: u64, url: &str, app: Option<&Path>) -> Res<()> {
        guarded(&self.gate(account), || {
            (self.open)(url, app).map_err(ErrorView::other)
        })
        .unwrap_or_else(|| Err(account_changed()))
    }

    /// A step of a flow after it last read the account and before it writes. Tests change
    /// the account here; in the app it does nothing.
    fn step(&self, _name: &str) {
        #[cfg(test)]
        {
            let hook = self
                .hook
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(h) = hook {
                h(_name);
            }
        }
    }

    // ---- account changes ----

    /// The one way the account changes. Under the account lock, and only when the account
    /// count is still `since` (when given): ends the current session first, so a refresh of
    /// it can neither save nor clear tokens from then on (a sign-out also clears its tokens);
    /// saves a signed-in session's tokens; clears the MCP key and the SSH tokens unless the
    /// session saved by the last run comes in; then puts the new session, client and an empty
    /// account state in place and moves the count on, in one step. Emits and starts the
    /// logout of the ended session once the locks are released.
    ///
    /// When it ends with no account (a sign-out, a session the server ended), the SSH hosts of
    /// the account that ends go too (`ssh_config::remove_account`). The hosts of other
    /// accounts stay, also at a sign-in that replaces this one: the file is shared with the
    /// other accounts of this computer, in InstaADE and InstaADE Preview.
    fn transition(&self, since: Option<u64>, next: Next) -> Option<Changed> {
        let account_lock = self
            .side_effects
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (old_sessions, old_removals, clear_store) = {
            let mut i = self.lock();
            if since.is_some_and(|s| !i.accepts(s) && s != i.account) {
                return None;
            }
            if matches!(next, Next::Saved(_)) && !i.slots.is_empty() {
                return None;
            }
            if matches!(next, Next::Nobody)
                && let Some(tx) = i.sign_in_cancel.take()
            {
                i.sign_in_seq += 1;
                let _ = tx.send(true);
            }
            let sessions: Vec<_> = i.slots.iter().filter_map(|s| s.session.clone()).collect();
            let removals: Vec<_> = i
                .slots
                .iter()
                .filter_map(|s| {
                    let user = s.data.user().or(s.cached_user_id)?;
                    let ids: Vec<String> = s.data.machines.iter().map(|m| m.id.clone()).collect();
                    Some((user, ids))
                })
                .collect();
            (sessions, removals, matches!(next, Next::Nobody))
        };
        let tokens: Vec<String> = old_sessions
            .iter()
            .filter_map(|s| s.current_access_token())
            .collect();
        let saved = matches!(next, Next::Saved(_));
        let mut errors: Vec<String> = Vec::new();
        for s in &old_sessions {
            match next {
                Next::Nobody => errors.extend(s.sign_out().err().map(|e| e.to_string())),
                _ => s.retire(),
            }
        }
        let session = match next {
            Next::Nobody => None,
            Next::Saved(s) => Some(s),
            #[cfg(test)]
            Next::SignedIn(s) => match s.save() {
                Ok(()) => Some(s),
                Err(e) => {
                    errors.push(e.to_string());
                    for o in &old_sessions {
                        errors.extend(o.sign_out().err().map(|e| e.to_string()));
                    }
                    None
                }
            },
        };
        if clear_store && let Some(store) = self.account_store.get() {
            errors.extend(store.clear_all().err());
        }
        if !saved {
            errors.extend(self.keys.clear().err());
            errors.extend(self.ssh.clear_all().err());
        }
        if !saved && session.is_none() {
            for (user, ids) in old_removals {
                let removed = ssh_config::remove_account(&self.home, user, &ids);
                errors.extend(removed.err().map(|e| format!("{e:#}")));
            }
        }
        let error = errors.into_iter().next();
        let signed_in = session.is_some();
        let (account, state) = {
            let mut i = self.lock();
            i.account += 1;
            let acct_gen = i.account;
            i.slots.clear();
            i.draft = Data::default();
            i.progress_slot = None;
            i.target_org = None;
            i.scope_account_all = false;
            i.state = i.state.signed_out();
            if let Some(s) = session {
                let auth_method = s.auth_method();
                let s = Arc::new(s);
                let client = Client::new(self.base.clone(), s.clone() as Arc<dyn Credentials>);
                i.slots.push(AccountSlot {
                    id: "acc-1".to_string(),
                    store_key: None,
                    persisted: false,
                    auth_method,
                    expired: false,
                    cached_user_id: None,
                    cached_login: None,
                    session: Some(s),
                    client: Some(client),
                    data: Data::default(),
                    account: acct_gen,
                });
                i.state.selected_account_id = Some("acc-1".to_string());
                i.state.signed_in = true;
                i.rebuild();
            } else {
                i.state.signed_in = signed_in;
            }
            i.state.error = error.clone().map(ErrorView::other);
            i.refresh_error = None;
            (acct_gen, i.state.clone())
        };
        drop(account_lock);
        (self.emit)(&state);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            for token in tokens {
                let base = self.base.clone();
                rt.spawn(async move { auth::logout_with(&base, &token).await });
            }
        }
        Some(Changed {
            account,
            #[cfg(test)]
            signed_in,
            error,
        })
    }

    /// Puts the session the last run saved in place, unless the account changed since
    /// `since` (a device sign-in finished while the keychain was read).
    pub fn install_session(self: &Arc<Self>, session: Session, since: u64) -> bool {
        let ended = session.ended();
        let Some(c) = self.transition(Some(since), Next::Saved(session)) else {
            return false;
        };
        self.watch_session(ended, c.account);
        true
    }

    /// Test only: puts a device sign-in's session in place and saves its tokens, unless the account
    /// changed since the sign-in began under `since`. Returns the new account count.
    #[cfg(test)]
    fn install_signed_in(self: &Arc<Self>, session: Session, since: u64) -> Res<u64> {
        let ended = session.ended();
        let c = self
            .transition(Some(since), Next::SignedIn(session))
            .ok_or_else(account_changed)?;
        if !c.signed_in {
            return Err(ErrorView::other(c.error.unwrap_or_default()));
        }
        self.watch_session(ended, c.account);
        Ok(c.account)
    }

    /// Installs all persisted accounts loaded on startup. Defaults selection to All Accounts.
    fn install_loaded_accounts(self: &Arc<Self>, loaded: Vec<LoadedAccount>, since: u64) -> bool {
        let account_lock = self
            .side_effects
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (installed, state, watches) = {
            let mut i = self.lock();
            if i.account != since || !i.slots.is_empty() {
                return false;
            }
            if loaded.is_empty() {
                i.state.starting = false;
                i.rebuild();
                (false, i.state.clone(), Vec::new())
            } else {
                let mut watches = Vec::new();
                for entry in loaded {
                    i.account += 1;
                    let acct_gen = i.account;
                    let auth_method = entry.meta.auth_method;
                    let session = Arc::new(entry.session);
                    if let Some(ended) = session.ended() {
                        watches.push((ended, acct_gen));
                    }
                    let client =
                        Client::new(self.base.clone(), session.clone() as Arc<dyn Credentials>);
                    let store_key = entry.persisted.then(|| entry.meta.key.clone());
                    i.slots.push(AccountSlot {
                        id: entry.meta.key,
                        store_key,
                        persisted: entry.persisted,
                        auth_method,
                        expired: false,
                        cached_user_id: entry.meta.user_id,
                        cached_login: entry.meta.login,
                        session: Some(session),
                        client: Some(client),
                        data: Data::default(),
                        account: acct_gen,
                    });
                }
                i.state.starting = false;
                i.state.selected_account_id = None;
                i.state.org_id = None;
                i.scope_account_all = false;
                i.rebuild();
                (true, i.state.clone(), watches)
            }
        };
        drop(account_lock);
        (self.emit)(&state);
        for (ended, acct_gen) in watches {
            self.watch_session(Some(ended), acct_gen);
        }
        installed
    }

    /// Waits, in the background, for the session installed as `account` to end, then ends
    /// or marks expired that slot.
    fn watch_session(self: &Arc<Self>, ended: Option<watch::Receiver<bool>>, account: u64) {
        let (Some(mut ended), Ok(rt)) = (ended, tokio::runtime::Handle::try_current()) else {
            return;
        };
        let core = Arc::downgrade(self);
        rt.spawn(async move {
            // An error means the session is gone without an end: nothing to do.
            let over = ended.wait_for(|e| *e).await.is_ok();
            if over && let Some(core) = core.upgrade() {
                core.end_session(account);
            }
        });
    }

    /// When the session installed as `account` is still in place and ended on the server
    /// (a refresh got 401): if it is the sole account, ends cleanly to sign-in; if other
    /// accounts remain signed in, marks only this slot expired.
    fn end_session(&self, account: u64) {
        self.step("session ended");
        let (ended, total_slots) = {
            let g = self.lock();
            let Some(idx) = g.slot_index_for_account(account) else {
                return;
            };
            let is_dead = g.slots[idx]
                .session
                .as_ref()
                .is_some_and(|s| s.is_signed_out());
            (is_dead, g.slots.len())
        };
        if !ended {
            return;
        }
        if total_slots <= 1 {
            self.transition(Some(account), Next::Nobody);
        } else {
            self.expire_slot(account);
        }
    }

    fn expire_slot(&self, account: u64) {
        let account_lock = self
            .side_effects
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let state = {
            let mut i = self.lock();
            let Some(idx) = i.slot_index_for_account(account) else {
                return;
            };
            if i.slots.len() <= 1 {
                drop(i);
                drop(account_lock);
                self.transition(Some(account), Next::Nobody);
                return;
            }
            let slot_id = i.slots[idx].id.clone();
            let is_api_key = i.slots[idx].auth_method == AuthMethod::ApiKey;
            let store_key = i.slots[idx].store_key.clone();
            i.account += 1;
            let next_gen = i.account;
            let slot = &mut i.slots[idx];
            slot.expired = true;
            slot.client = None;
            slot.session = None;
            slot.account = next_gen;
            slot.data.machines.clear();
            let removed_ids: HashSet<String> = slot
                .data
                .open_probes
                .keys()
                .map(|(m, _)| m.clone())
                .chain(slot.data.repos.keys().cloned())
                .collect();
            if is_api_key && let (Some(store), Some(key)) = (self.account_store.get(), &store_key) {
                let _ = store.remove(key);
                i.slots[idx].store_key = None;
            }
            let remaining_ids: HashSet<String> = i
                .slots
                .iter()
                .filter(|s| !s.expired)
                .flat_map(|s| s.data.machines.iter().map(|m| m.id.clone()))
                .collect();
            i.state.next_steps.retain(|s| {
                !removed_ids.contains(&s.sandbox_id) || remaining_ids.contains(&s.sandbox_id)
            });
            if i.progress_slot.as_deref() == Some(&slot_id) {
                i.clear_progress();
            }
            i.rebuild();
            i.state.clone()
        };
        drop(account_lock);
        (self.emit)(&state);
    }

    /// The app is quitting: clears a copied secret whose clearing is still pending, such as
    /// Paradev's SSH address, when the clipboard still holds exactly it. Waits at most
    /// `QUIT_WAIT`, and a failure never stops the quit.
    pub fn on_quit(&self) {
        self.clipboard.clear_pending_within(QUIT_WAIT);
    }

    pub fn set_start_at_login(&self, on: bool) {
        self.update(|i| i.state.start_at_login = on);
    }

    pub fn set_update(&self, update: Option<UpdateView>) {
        self.update(|i| i.state.update = update);
    }

    /// The old copies of the app to offer, or None once they are gone or dismissed.
    pub fn set_old_app(&self, old: Option<OldAppView>) {
        self.update(|i| i.state.old_app = old);
    }

    pub fn open_url(&self, url: &str) -> Res<()> {
        let r = if allowed_url(url) {
            (self.open)(url, None).map_err(ErrorView::other)
        } else {
            Err(ErrorView::other("This link cannot be opened"))
        };
        self.settle(r)
    }

    /// Runs the result of a user action on the current screen through the error rules: a
    /// failure shows in `state.error`, the next success clears it. Not for a result that
    /// comes after an await: that is `settle_in`. It never waits for the account lock, so the
    /// synchronous commands on the main thread never block on it.
    pub fn settle<T>(&self, r: Res<T>) -> Res<T> {
        self.update(|i| i.settle(&r));
        r
    }

    /// `settle` for a flow that began under `account`: when the account changed since, the
    /// result or error belongs to nobody on screen and is only returned. The check is part
    /// of the state change.
    fn settle_in<T>(&self, account: u64, r: Res<T>) -> Res<T> {
        self.step("settle");
        self.update_in(account, |i| i.settle(&r));
        r
    }

    // ---- launch and refresh ----

    pub async fn start(self: &Arc<Self>) {
        let base = self.base.clone();
        let env_key = std::env::var("INSTABOX_API_KEY").ok();
        let store = self
            .account_store
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::new(crate::auth::KeyringAccountStore));
        self.start_with_accounts(
            move || auth::load_accounts_from(&base, env_key, store),
            Ade::detect,
        )
        .await;
    }

    /// Single-account `start` helper used by existing unit tests.
    #[cfg(test)]
    async fn start_with(
        self: &Arc<Self>,
        load: impl FnOnce() -> Option<Session> + Send + 'static,
        detect: fn(Ade) -> Option<String>,
    ) {
        let since = self.account();
        let apps = async {
            let (found, apps) = tokio::join!(detect_each(ade::local(), detect), self.detect_apps());
            self.update(|i| {
                for (ade, v) in found {
                    i.state.set_desktop(ade, v);
                }
                for (ade, v) in apps {
                    i.state.set_app(ade, v);
                }
            });
        };
        let installed = async {
            match tokio::task::spawn_blocking(load).await.ok().flatten() {
                Some(s) => self.install_session(s, since),
                None => {
                    self.update(|i| i.state.starting = false);
                    false
                }
            }
        };
        let ((), installed) = tokio::join!(apps, installed);
        if installed {
            self.refresh_and_sync(true).await;
            self.refresh_mcp().await;
        }
    }

    async fn start_with_accounts(
        self: &Arc<Self>,
        load: impl FnOnce() -> Vec<LoadedAccount> + Send + 'static,
        detect: fn(Ade) -> Option<String>,
    ) {
        let since = self.account();
        let apps = async {
            let (found, apps) = tokio::join!(detect_each(ade::local(), detect), self.detect_apps());
            self.update(|i| {
                for (ade, v) in found {
                    i.state.set_desktop(ade, v);
                }
                for (ade, v) in apps {
                    i.state.set_app(ade, v);
                }
            });
        };
        let installed = async {
            let loaded = tokio::task::spawn_blocking(load)
                .await
                .ok()
                .unwrap_or_default();
            self.install_loaded_accounts(loaded, since)
        };
        let ((), installed) = tokio::join!(apps, installed);
        if installed {
            self.refresh_and_sync(true).await;
            self.refresh_mcp().await;
        }
    }

    /// Reads machines, and with `full` also the account, templates, snapshots and the
    /// desktop ADE versions. Lists only; nothing here runs a command on a sandbox.
    pub async fn refresh(self: &Arc<Self>, full: bool) -> Vec<SyncJob> {
        self.refresh_listed_many(full).await.0
    }

    async fn refresh_listed_many(self: &Arc<Self>, full: bool) -> (Vec<SyncJob>, Vec<Listed>) {
        struct SlotTarget {
            slot_id: String,
            account: u64,
            client: Client,
            full: bool,
            auth_method: AuthMethod,
            store_key: Option<String>,
            persisted: bool,
            steps_before: HashSet<String>,
            existing_user: Option<i64>,
        }
        let targets: Vec<SlotTarget> = {
            let g = self.lock();
            g.slots
                .iter()
                .enumerate()
                .filter_map(|(idx, slot)| {
                    if slot.expired {
                        return None;
                    }
                    let client = slot.client.clone()?;
                    let other_machines: HashSet<&str> = g
                        .slots
                        .iter()
                        .enumerate()
                        .filter(|(j, _)| *j != idx)
                        .flat_map(|(_, other)| other.data.machines.iter().map(|m| m.id.as_str()))
                        .collect();
                    let steps_before = g
                        .state
                        .next_steps
                        .iter()
                        .filter(|s| !other_machines.contains(s.sandbox_id.as_str()))
                        .map(|s| s.sandbox_id.clone())
                        .collect();
                    Some(SlotTarget {
                        slot_id: slot.id.clone(),
                        account: slot.account,
                        client,
                        full: full || slot.data.me.is_none(),
                        auth_method: slot.auth_method,
                        store_key: slot.store_key.clone(),
                        persisted: slot.persisted,
                        steps_before,
                        existing_user: slot
                            .data
                            .me
                            .as_ref()
                            .map(|m| m.user_id)
                            .or(slot.cached_user_id),
                    })
                })
                .collect()
        };
        if targets.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let any_full = targets.iter().any(|t| t.full);

        let fetch_all = futures_util::future::join_all(targets.into_iter().map(|t| {
            let core = self.clone();
            async move {
                let machines = if t.full {
                    core.read_again_on_no_answer("machines", || t.client.machines())
                        .await
                } else {
                    t.client.machines().await
                };
                let account_reads = if t.full {
                    let (me, orgs, templates, snapshots) = tokio::join!(
                        core.read_again_on_no_answer("me", || t.client.me()),
                        t.client.orgs(),
                        t.client.templates(),
                        t.client.snapshots()
                    );
                    Some((me, orgs, templates, snapshots))
                } else {
                    None
                };
                let user = match &account_reads {
                    Some((Ok(me), ..)) => Some(me.user_id),
                    _ => core
                        .read_in(t.account, |r| r.data().me.as_ref().map(|m| m.user_id))
                        .flatten()
                        .or(t.existing_user),
                };
                let connected = core.load_connected(user, t.account).await;
                (t, machines, account_reads, connected)
            }
        }));
        let local_fut = async {
            if any_full {
                Some(tokio::join!(detect_local(), self.detect_apps()))
            } else {
                None
            }
        };
        let (slot_results, local_apps) = tokio::join!(fetch_all, local_fut);

        let is_unauth = |err: &crate::api::Error, method: AuthMethod| {
            err.status == 401
                || err.code == "unauthenticated"
                || (method == AuthMethod::ApiKey && err.code == "api_key_no_refresh")
        };

        let mut meta_updates: Vec<StoredAccountMeta> = Vec::new();
        let mut to_expire: Vec<u64> = Vec::new();

        let (jobs, listed, state) = {
            let mut g = self.lock();
            let mut failure: Option<ErrorView> = None;
            let mut had_success_full = false;
            let mut listed_out = Vec::new();

            if let Some((_, apps)) = &local_apps {
                for (ade, v) in apps {
                    g.state.set_app(*ade, v.clone());
                }
            }

            for (t, machines, account_reads, connected) in slot_results {
                let Some(idx) = g.slot_index_for_account(t.account) else {
                    continue;
                };
                let machines_unauth = machines
                    .as_ref()
                    .err()
                    .is_some_and(|e| is_unauth(e, t.auth_method));
                let me_unauth = account_reads
                    .as_ref()
                    .and_then(|(me, ..)| me.as_ref().err())
                    .is_some_and(|e| is_unauth(e, t.auth_method));
                if (t.auth_method == AuthMethod::ApiKey && (machines_unauth || me_unauth))
                    || (machines_unauth && me_unauth)
                {
                    to_expire.push(t.account);
                    continue;
                }

                let mut slot_failed = false;
                if let Some((user, set, problem)) = connected {
                    g.slots[idx].data.use_connected(user, set);
                    if let Some(e) = problem {
                        g.state.error = Some(ErrorView::other(e));
                    }
                }
                match machines {
                    Ok(m) => {
                        if g.progress_slot.is_none()
                            || g.progress_slot.as_deref() == Some(t.slot_id.as_str())
                        {
                            let other_machines: HashSet<String> = g
                                .slots
                                .iter()
                                .enumerate()
                                .filter(|(j, s)| *j != idx && !s.expired)
                                .flat_map(|(_, s)| s.data.machines.iter().map(|m| m.id.clone()))
                                .collect();
                            let belongs_other = g
                                .state
                                .progress
                                .as_ref()
                                .and_then(|p| p.machine_id.as_ref())
                                .is_some_and(|pid| other_machines.contains(pid));
                            if !belongs_other {
                                g.state.progress = prune_progress(g.state.progress.take(), &m);
                                if g.state.progress.is_none() {
                                    g.progress_slot = None;
                                }
                            }
                        }
                        let mut other_m = HashSet::new();
                        for (j, s) in g.slots.iter().enumerate() {
                            if j != idx && !s.expired {
                                other_m.extend(s.data.machines.iter().map(|m| m.id.clone()));
                            }
                        }
                        let before_for_slot: HashSet<String> = t
                            .steps_before
                            .into_iter()
                            .filter(|id| !other_m.contains(id))
                            .collect();
                        prune_next_steps(&mut g.state.next_steps, &before_for_slot, &m);
                        listed_out.push(Listed {
                            account: t.account,
                            ids: m.iter().map(|m| m.id.clone()).collect(),
                        });
                        g.slots[idx].data.machines = m;
                    }
                    Err(e) => {
                        slot_failed = true;
                        failure = Some(e.into());
                    }
                }
                if let Some((me, orgs, templates, snapshots)) = account_reads {
                    match me {
                        Ok(v) => {
                            let new_uid = Some(v.user_id);
                            let new_login = Some(v.login.clone());
                            if (g.slots[idx].cached_user_id != new_uid
                                || g.slots[idx].cached_login != new_login)
                                && let Some(key) = &t.store_key
                                && t.persisted
                            {
                                meta_updates.push(StoredAccountMeta {
                                    key: key.clone(),
                                    auth_method: t.auth_method,
                                    user_id: new_uid,
                                    login: new_login.clone(),
                                });
                            }
                            g.slots[idx].cached_user_id = new_uid;
                            g.slots[idx].cached_login = new_login;
                            g.slots[idx].data.me = Some(v);
                        }
                        Err(e) => {
                            slot_failed = true;
                            failure = Some(e.into());
                        }
                    }
                    if let Ok(v) = orgs {
                        g.slots[idx].data.orgs = v;
                    }
                    if let Ok(v) = templates {
                        g.slots[idx].data.templates = v;
                    }
                    if let Ok(v) = snapshots {
                        g.slots[idx].data.snapshots = v;
                    }
                }
                if t.full && !slot_failed {
                    had_success_full = true;
                }
            }

            g.rebuild();
            if any_full {
                let effective_failure = if had_success_full { None } else { failure };
                g.end_full_refresh(effective_failure);
            }
            let jobs = if let Some((desktop, _)) = local_apps {
                g.set_desktop_versions(desktop)
            } else {
                Vec::new()
            };
            g.session_flags();
            (jobs, listed_out, g.state.clone())
        };

        (self.emit)(&state);

        if let Some(store) = self.account_store.get() {
            for meta in meta_updates {
                let _ = store.update_meta(&meta);
            }
        }
        for expired_account in to_expire {
            self.expire_slot(expired_account);
        }

        (jobs, listed)
    }

    /// A full refresh's `read` of `what`, once more after `REFRESH_RETRY` when it got no answer
    /// (`api::Error::is_network`), so one lost request shows nothing. An answer from the
    /// server, with any status, is final. reqwest's text goes to the log.
    async fn read_again_on_no_answer<T, F, Fut>(&self, what: &str, read: F) -> crate::api::Result<T>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = crate::api::Result<T>>,
    {
        match read().await {
            Err(e) if e.is_network() => {
                self.log(format!("refresh: no answer for {what}, reading again: {e}"));
                tokio::time::sleep(REFRESH_RETRY).await;
                let again = read().await;
                if let Err(e) = &again {
                    self.log(format!("refresh: {what} failed again: {e}"));
                }
                again
            }
            r => r,
        }
    }

    /// The connected set of `user` from disk, when it is not the one in use.
    /// A list that cannot be read comes back empty, with the reason.
    async fn load_connected(
        self: &Arc<Self>,
        user: Option<i64>,
        account: u64,
    ) -> Option<(i64, HashSet<String>, Option<String>)> {
        let user = user?;
        if self.read_in(account, |r| r.data().connected_user == Some(user)) != Some(false) {
            return None;
        }
        let store = self.connected.clone();
        let core = self.clone();
        let r = tokio::task::spawn_blocking(move || store.load_checked(user, &core.gate(account)))
            .await
            .ok()?;
        Some(match r {
            Ok(set) => (user, set, None),
            Err(e) => (user, HashSet::new(), Some(e)),
        })
    }

    /// Looks for the ADEs' desktop apps on this computer now (the "Check again" button),
    /// instead of waiting for the next full refresh.
    pub async fn refresh_ades(self: &Arc<Self>) -> Res<()> {
        let (found, apps) = tokio::join!(detect_local(), self.detect_apps());
        let jobs = self.update(|i| {
            for (ade, v) in apps {
                i.state.set_app(ade, v);
            }
            i.set_desktop_versions(found)
        });
        self.spawn_sync(jobs);
        Ok(())
    }

    /// Each terminal ADE's own app on this computer (Herdr Desktop), found and checked off the
    /// async runtime. None: not found. An app that fails its check is still listed, unverified.
    async fn detect_apps(&self) -> Vec<(Ade, Option<AppView>)> {
        let mut found = Vec::new();
        for ade in ade::local() {
            if ade.terminal_app().is_some() {
                let app = self.terminal_app(ade).await.map(|f| f.view);
                found.push((ade, app));
            }
        }
        found
    }

    /// `refresh`, then syncs the sandboxes after a desktop version change in the background. A
    /// full one (at startup, at sign-in and every few minutes) also renews the tokens of the
    /// SSH hosts in the background.
    pub async fn refresh_and_sync(self: &Arc<Self>, full: bool) {
        let gone = self.refresh_and_find_gone_many(full).await;
        if full {
            let core = self.clone();
            tokio::spawn(async move { core.renew_ssh_hosts_for_all(gone).await });
        }
    }

    /// `refresh` and its syncs across every active account. A full refresh finds SSH hosts whose
    /// sandbox each account's whole machine list no longer has, and reads Later / Done settings.
    async fn refresh_and_find_gone_many(self: &Arc<Self>, full: bool) -> Vec<Gone> {
        let before = if full { self.host_ids().await } else { None };
        let (jobs, listed) = self.refresh_listed_many(full).await;
        self.spawn_sync(jobs);
        if full {
            for l in &listed {
                self.load_github_later(l).await;
                self.load_steps_done(l).await;
            }
        }
        let Some(before) = before else {
            return Vec::new();
        };
        listed
            .into_iter()
            .map(|l| Gone {
                account: l.account,
                ids: before
                    .iter()
                    .filter(|id| !l.ids.contains(*id))
                    .cloned()
                    .collect(),
                listed: l.ids,
            })
            .collect()
    }

    #[cfg(test)]
    async fn refresh_and_find_gone(self: &Arc<Self>, full: bool) -> Option<Gone> {
        self.refresh_and_find_gone_many(full)
            .await
            .into_iter()
            .next()
    }

    /// The sandbox ids of the SSH hosts InstaADE wrote, of every account; None when the file
    /// cannot be read.
    async fn host_ids(&self) -> Option<Vec<String>> {
        let home = self.home.clone();
        match tokio::task::spawn_blocking(move || ssh_config::hosts(&home)).await {
            Ok(Ok(hosts)) => Some(hosts.into_iter().map(|h| h.id).collect()),
            Ok(Err(e)) => {
                self.log(format!("SSH hosts: could not read them: {e:#}"));
                None
            }
            Err(_) => None,
        }
    }

    /// Writes a line to the app's log (stderr). Tests read the lines back.
    fn log(&self, line: String) {
        eprintln!("{line}");
        #[cfg(test)]
        self.logs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(line);
    }

    /// `ade`'s SSH token of sandbox `id` (`Ade::ssh_token`), from `ssh::token`: the stored one
    /// while it has more than a day left, else a new 30-day one.
    async fn ade_token(
        self: &Arc<Self>,
        ade: Ade,
        client: &Client,
        id: &str,
        account: u64,
    ) -> Res<crate::api::SshToken> {
        let kind = ade.ssh_token().unwrap_or(Kind::Ordinary);
        let t = ssh::token(
            client,
            &self.token_store(account),
            id,
            kind,
            &self.gate(account),
        )
        .await
        .map_err(ErrorView::from)?;
        self.note_ordinary(kind, &t);
        Ok(t)
    }

    /// The app's token store for a flow of `account`: a new background token it saves also
    /// becomes the `User` of the sandbox's SSH host, only when that host names the account's
    /// user (`ssh_config::SyncedStore`). The hosts file is shared with other accounts, and a
    /// host of another account must keep its own token.
    fn token_store(&self, account: u64) -> ssh_config::SyncedStore<&dyn SshTokenStore> {
        let owner = self.read_in(account, |i| i.data().user()).flatten();
        ssh_config::SyncedStore::new(&*self.ssh, self.home.clone(), owner)
    }

    /// Logs, once per run, that the server made an ordinary token where `kind` asked for a
    /// background one, as an instabox without background tokens does. The token is used all
    /// the same.
    fn note_ordinary(&self, kind: Kind, t: &crate::api::SshToken) {
        use std::sync::atomic::Ordering::SeqCst;
        if ssh::ordinary_in_place_of_background(kind, t) && !self.ordinary_logged.swap(true, SeqCst)
        {
            self.log(
                "SSH tokens: the server made an ordinary token where a background one was asked \
                 for, so the connections of cmux, Orca and Paseo count as activity"
                    .to_string(),
            );
        }
    }

    #[cfg(test)]
    async fn renew_ssh_hosts(self: &Arc<Self>, gone: Option<Gone>) -> Vec<String> {
        self.renew_ssh_hosts_for_all(gone.into_iter().collect())
            .await
    }

    async fn renew_ssh_hosts_for_all(self: &Arc<Self>, gone_list: Vec<Gone>) -> Vec<String> {
        use std::sync::atomic::Ordering::SeqCst;
        let mut logged = Vec::new();
        let mut log = |line: String| {
            self.log(line.clone());
            logged.push(line);
        };
        if self.renewing.swap(true, SeqCst) {
            return logged;
        }
        struct Done<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                self.0.store(false, SeqCst);
            }
        }
        let _done = Done(&self.renewing);
        let targets: Vec<(Client, u64, i64)> = {
            let g = self.lock();
            g.slots
                .iter()
                .filter_map(|s| {
                    if s.expired {
                        return None;
                    }
                    let client = s.client.clone()?;
                    let user = s.data.user()?;
                    Some((client, s.account, user))
                })
                .collect()
        };
        if targets.is_empty() {
            return logged;
        }
        let home = self.home.clone();
        let hosts = match tokio::task::spawn_blocking(move || ssh_config::hosts(&home)).await {
            Ok(Ok(hosts)) => hosts,
            Ok(Err(e)) => {
                log(format!(
                    "SSH hosts: could not read them to renew their tokens: {e:#}"
                ));
                return logged;
            }
            Err(_) => return logged,
        };
        let mut handled_legacy: HashSet<String> = HashSet::new();
        for (client, account, user) in targets {
            let gate = self.gate(account);
            let margin = chrono::Duration::days(HOST_TOKEN_RENEW_DAYS);
            let (gone, listed): (HashSet<String>, HashSet<String>) = gone_list
                .iter()
                .find(|g| g.account == account)
                .map(|g| (g.ids.iter().cloned().collect(), g.listed.clone()))
                .unwrap_or_default();
            for host in &hosts {
                if !self.has_account(account) {
                    break;
                }
                let id = host.id.clone();
                match host.account {
                    Some(a) if a == user => {}
                    Some(_) => continue,
                    None if !handled_legacy.contains(&id) && listed.contains(&id) => {
                        self.step("claim");
                        let home = self.home.clone();
                        match guarded(&gate, || ssh_config::claim_host(&home, &id, user)) {
                            Some(Ok(_)) => {
                                handled_legacy.insert(id.clone());
                            }
                            Some(Err(e)) => {
                                log(format!(
                                    "SSH host of sandbox {id}: could not name its account: {e:#}"
                                ));
                                continue;
                            }
                            None => break,
                        }
                    }
                    None => continue,
                }
                self.step("renew");
                if gone.contains(&id) {
                    let home = self.home.clone();
                    if let Some(Err(e)) = guarded(&gate, || ssh_config::remove_host(&home, &id)) {
                        log(format!(
                            "SSH host of sandbox {id}: could not remove it: {e:#}"
                        ));
                    }
                    continue;
                }
                let kind = Kind::Background;
                let store = ssh_config::SyncedStore::new(&*self.ssh, self.home.clone(), Some(user));
                match ssh::token_and_save(&client, &store, &id, kind, &gate, margin).await {
                    Ok((t, Err(e))) => {
                        self.note_ordinary(kind, &t);
                        log(format!("SSH host of sandbox {id}: {e}"));
                    }
                    Ok((t, Ok(()))) => {
                        self.note_ordinary(kind, &t);
                        let home = self.home.clone();
                        if let Some(Err(e)) =
                            guarded(&gate, || ssh_config::update_login(&home, &id, &t, user))
                        {
                            log(format!(
                                "SSH host of sandbox {id}: could not update it: {e:#}"
                            ));
                        }
                    }
                    Err(e) if matches!(e.status, 404 | 410) => match client.machine(&id).await {
                        Err(e) if matches!(e.status, 404 | 410) => {
                            let home = self.home.clone();
                            if let Some(Err(e)) =
                                guarded(&gate, || ssh_config::remove_host(&home, &id))
                            {
                                log(format!(
                                    "SSH host of sandbox {id}: could not remove it: {e:#}"
                                ));
                            }
                        }
                        _ => log(format!(
                            "SSH host of sandbox {id}: could not renew its token: {}",
                            e.message
                        )),
                    },
                    Err(e) => log(format!(
                        "SSH host of sandbox {id}: could not renew its token: {}",
                        e.message
                    )),
                }
            }
        }
        logged
    }

    fn spawn_sync(self: &Arc<Self>, jobs: Vec<SyncJob>) {
        for job in jobs.into_iter().filter(|j| !j.ids.is_empty()) {
            let core = self.clone();
            tokio::spawn(async move { core.sync_all(job).await });
        }
    }

    /// One sync per running connected sandbox. This exec follows a version change; it is
    /// not a timer. A sandbox that cannot be updated shows `updatePending`; nothing retries.
    async fn sync_all(&self, job: SyncJob) {
        let Some(client) = self.read_in(job.account, |i| i.client().cloned()).flatten() else {
            return;
        };
        for id in &job.ids {
            let r = sandbox::sync::sync(&client, job.ade, id, &job.version).await;
            self.record_sync(id, &job.version, r.as_ref().ok(), job.account);
        }
    }

    fn record_sync(&self, id: &str, desktop: &str, outcome: Option<&SyncOutcome>, account: u64) {
        self.update_in(account, |i| {
            i.data_mut().record_sync(id, desktop, outcome);
            i.rebuild();
        });
    }

    fn record_version(&self, id: &str, version: &str, account: u64) {
        self.update_in(account, |i| {
            i.data_mut().set_version(id, version);
            i.rebuild();
        });
    }

    pub async fn refresh_mcp(&self) {
        let home = self.home.clone();
        let status = tokio::task::spawn_blocking(move || {
            let installed = mcp::claude_installed();
            mcp_status(
                installed,
                installed && mcp::configured(&home, McpClient::ClaudeCode),
                mcp::configured(&home, McpClient::Codex),
            )
        })
        .await
        .unwrap_or_default();
        self.update(|i| i.state.mcp = status);
    }

    /// Refreshes machines on a timer until the process ends.
    pub async fn run_loop(self: Arc<Self>, window_visible: impl Fn() -> bool) {
        let mut last = Instant::now();
        let mut last_full = Instant::now();
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if last.elapsed() < refresh_interval(window_visible())
                || !self
                    .lock()
                    .slots
                    .iter()
                    .any(|s| !s.expired && s.client.is_some())
            {
                continue;
            }
            last = Instant::now();
            let full = last_full.elapsed() >= FULL_REFRESH;
            if full {
                last_full = Instant::now();
            }
            self.refresh_and_sync(full).await;
        }
    }

    // ---- account ----

    /// A device sign-in. Adds the account alongside existing signed-in accounts (or updates the
    /// matching `user_id` slot in place). Cancellable via `cancel_sign_in` without disturbing
    /// already signed-in accounts.
    pub async fn sign_in(self: &Arc<Self>, provider: Provider) -> Res<()> {
        let (seq, mut cancel_rx) = {
            let mut i = self.lock();
            if let Some(prev) = i.sign_in_cancel.take() {
                let _ = prev.send(true);
            }
            i.sign_in_seq += 1;
            let seq = i.sign_in_seq;
            let (tx, rx) = watch::channel(false);
            i.sign_in_cancel = Some(tx);
            i.state.sign_in_code = None;
            i.state.error = None;
            (seq, rx)
        };
        let res = self.sign_in_multi(provider, seq, &mut cancel_rx).await;
        {
            let mut i = self.lock();
            if i.sign_in_seq == seq {
                i.sign_in_cancel = None;
            }
        }
        match res {
            Ok(true) => {
                self.refresh_and_sync(true).await;
                self.refresh_mcp().await;
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(e) => {
                let state = {
                    let mut i = self.lock();
                    if i.sign_in_seq == seq {
                        i.state.sign_in_code = None;
                        i.settle::<()>(&Err(e.clone()));
                        Some(i.state.clone())
                    } else {
                        None
                    }
                };
                if let Some(state) = state {
                    (self.emit)(&state);
                }
                Err(e)
            }
        }
    }

    async fn sign_in_multi(
        self: &Arc<Self>,
        provider: Provider,
        seq: u64,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Res<bool> {
        let start = tokio::select! {
            _ = cancel_rx.wait_for(|v| *v) => return Ok(false),
            r = auth::start(&self.base, provider) => r.map_err(|e| ErrorView::from_auth(&e))?,
        };
        let code = start.user_code.clone();
        let state = {
            let mut i = self.lock();
            if i.sign_in_seq != seq || *cancel_rx.borrow() {
                return Ok(false);
            }
            i.show_sign_in_code(code);
            i.state.clone()
        };
        (self.emit)(&state);
        if !self.open_for_sign_in(seq, start.browser_url())? {
            return Ok(false);
        }
        let swappable = Arc::new(SwappableStore::new());
        let session = tokio::select! {
            _ = cancel_rx.wait_for(|v| *v) => return Ok(false),
            r = auth::poll_with(&self.base, &start, swappable.clone(), tokio::time::sleep) => {
                r.map_err(|e| ErrorView::from_auth(&e))?
            }
        };
        let session = Arc::new(session);
        let probe_client = Client::new(self.base.clone(), session.clone() as Arc<dyn Credentials>);
        let me = tokio::select! {
            _ = cancel_rx.wait_for(|v| *v) => {
                session.retire();
                return Ok(false);
            }
            r = self.read_again_on_no_answer("me", || probe_client.me()) => {
                match r {
                    Ok(me) => me,
                    Err(e) => {
                        session.retire();
                        return Err(ErrorView::from(e));
                    }
                }
            }
        };
        if *cancel_rx.borrow() || self.lock().sign_in_seq != seq {
            session.retire();
            return Ok(false);
        }
        Ok(self
            .add_or_replace_account(session, me, Some(swappable), Some(seq))
            .await?
            .is_some())
    }

    fn open_for_sign_in(&self, seq: u64, url: &str) -> Res<bool> {
        let _lock = self
            .side_effects
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.lock().sign_in_seq != seq {
            return Ok(false);
        }
        (self.open)(url, None).map_err(ErrorView::other)?;
        Ok(true)
    }

    /// Cancels an active device OAuth sign-in flow without disturbing already signed-in accounts.
    pub fn cancel_sign_in(&self) {
        self.update(|i| {
            i.sign_in_seq += 1;
            if let Some(tx) = i.sign_in_cancel.take() {
                let _ = tx.send(true);
            }
            i.state.sign_in_code = None;
            i.state.error = None;
        });
    }

    /// Signs in with an API key, validates it against `/v1/me`, and adds or replaces the
    /// matching account slot (deduplicated by `user_id`).
    pub async fn sign_in_api_key(self: &Arc<Self>, key: &str) -> Res<()> {
        let trimmed = key.trim().to_string();
        if trimmed.is_empty() {
            return self.settle(Err(ErrorView::other("Enter an API key")));
        }
        let seq = {
            let mut i = self.lock();
            if let Some(tx) = i.sign_in_cancel.take() {
                let _ = tx.send(true);
            }
            i.sign_in_seq += 1;
            i.state.sign_in_code = None;
            i.state.error = None;
            i.sign_in_seq
        };
        let session = Arc::new(Session::from_api_key(trimmed));
        let client = Client::new(self.base.clone(), session.clone() as Arc<dyn Credentials>);
        let me = match self.read_again_on_no_answer("me", || client.me()).await {
            Ok(me) => me,
            Err(e) => {
                let view = if e.status == 401
                    || e.code == "unauthenticated"
                    || e.code == "api_key_no_refresh"
                {
                    ErrorView::other("Invalid API key. Check the key and try again.")
                } else {
                    ErrorView::from(e)
                };
                return self.settle(Err(view));
            }
        };
        if let Err(e) = self
            .add_or_replace_account(session, me, None, Some(seq))
            .await
        {
            return self.settle(Err(e));
        }
        self.refresh_and_sync(true).await;
        self.refresh_mcp().await;
        Ok(())
    }

    async fn add_or_replace_account(
        self: &Arc<Self>,
        session: Arc<Session>,
        me: Me,
        swappable: Option<Arc<SwappableStore>>,
        seq: Option<u64>,
    ) -> Res<Option<u64>> {
        let auth_method = session.auth_method();
        let secret = session.to_stored_secret().await;
        let ended = session.ended();

        let account_lock = self
            .side_effects
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        if let Some(expected_seq) = seq
            && self.lock().sign_in_seq != expected_seq
        {
            session.retire();
            return Ok(None);
        }

        let (target_slot_id, store_key, existing_idx) = {
            let mut i = self.lock();
            if let Some(idx) = i.slots.iter().position(|s| {
                s.data.user() == Some(me.user_id) || s.cached_user_id == Some(me.user_id)
            }) {
                let sid = i.slots[idx].id.clone();
                let skey = i.slots[idx]
                    .store_key
                    .clone()
                    .unwrap_or_else(|| sid.clone());
                (sid, skey, Some(idx))
            } else {
                let sid = loop {
                    i.next_slot_seq += 1;
                    let cand = format!("acc-{}", i.next_slot_seq);
                    if !i
                        .slots
                        .iter()
                        .any(|s| s.id == cand || s.store_key.as_deref() == Some(&cand))
                    {
                        break cand;
                    }
                };
                (sid.clone(), sid, None)
            }
        };

        let persisted = if let Some(store) = self.account_store.get() {
            if let Some(sec) = &secret {
                let meta = StoredAccountMeta {
                    key: store_key.clone(),
                    auth_method,
                    user_id: Some(me.user_id),
                    login: Some(me.login.clone()),
                };
                store.save_account(&meta, sec).map_err(ErrorView::other)?;
                if let Some(ref sw) = swappable {
                    sw.set(Arc::new(SlotTokenStore::new(
                        store.clone(),
                        store_key.clone(),
                    )));
                }
                true
            } else {
                false
            }
        } else {
            false
        };

        let mut old_session: Option<Arc<Session>> = None;
        let (acct_gen, state) = {
            let mut i = self.lock();
            i.account += 1;
            let acct_gen = i.account;
            let client = Client::new(self.base.clone(), session.clone() as Arc<dyn Credentials>);

            if let Some(idx) =
                existing_idx.filter(|&idx| i.slots.get(idx).is_some_and(|s| s.id == target_slot_id))
            {
                let slot = &mut i.slots[idx];
                old_session = slot.session.take();
                slot.store_key = persisted.then_some(store_key);
                slot.persisted = persisted;
                slot.auth_method = auth_method;
                slot.expired = false;
                slot.cached_user_id = Some(me.user_id);
                slot.cached_login = Some(me.login.clone());
                slot.session = Some(session);
                slot.client = Some(client);
                slot.data.me = Some(me);
                slot.account = acct_gen;
            } else {
                let uid = me.user_id;
                let login = me.login.clone();
                let data = Data {
                    me: Some(me),
                    ..Default::default()
                };
                i.slots.push(AccountSlot {
                    id: target_slot_id,
                    store_key: persisted.then_some(store_key),
                    persisted,
                    auth_method,
                    expired: false,
                    cached_user_id: Some(uid),
                    cached_login: Some(login),
                    session: Some(session),
                    client: Some(client),
                    data,
                    account: acct_gen,
                });
            }

            i.state.starting = false;
            i.state.sign_in_code = None;
            i.state.error = None;
            i.state.selected_account_id = None;
            i.state.org_id = None;
            i.scope_account_all = false;
            i.rebuild();
            (acct_gen, i.state.clone())
        };

        if let Some(old) = old_session {
            old.retire();
        }
        drop(account_lock);
        (self.emit)(&state);
        self.watch_session(ended, acct_gen);
        Ok(Some(acct_gen))
    }

    /// Signs out of one account (`id`). When it is the last remaining account, delegates to full
    /// sign-out (`sign_out`); otherwise removes only its credentials and exclusive SSH hosts/tokens.
    pub async fn sign_out_account(&self, id: &str) -> Res<()> {
        let account_lock = self
            .side_effects
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (removed, remaining_machine_ids, single) = {
            let mut i = self.lock();
            let Some(idx) = i.slot_index_by_id(id) else {
                return self.settle(Err(ErrorView::other("Unknown account")));
            };
            if i.slots.len() <= 1 {
                (None, HashSet::new(), true)
            } else {
                let removed = i.slots.remove(idx);
                let remaining_machine_ids: HashSet<String> = i
                    .slots
                    .iter()
                    .flat_map(|s| s.data.machines.iter().map(|m| m.id.clone()))
                    .collect();
                (Some(removed), remaining_machine_ids, false)
            }
        };
        if single {
            drop(account_lock);
            return self.sign_out().await;
        }
        let removed = removed.expect("checked slots len > 1");
        let access_token = removed
            .session
            .as_ref()
            .and_then(|s| s.current_access_token());
        let removed_ids: HashSet<String> = removed
            .data
            .machines
            .iter()
            .map(|m| m.id.clone())
            .chain(removed.data.open_probes.keys().map(|(m, _)| m.clone()))
            .chain(removed.data.repos.keys().cloned())
            .collect();
        let exclusive_ids: Vec<String> = removed_ids
            .iter()
            .filter(|mid| !remaining_machine_ids.contains(*mid))
            .cloned()
            .collect();

        let mut errors: Vec<String> = Vec::new();
        if let Some(sess) = &removed.session
            && let Err(e) = sess.sign_out()
        {
            errors.push(e.to_string());
        }
        if let Some(store) = self.account_store.get()
            && let Some(key) = &removed.store_key
            && let Err(e) = store.remove(key)
        {
            errors.push(e);
        }
        if !exclusive_ids.is_empty()
            && let Err(e) = self.ssh.remove_tokens(&exclusive_ids)
        {
            errors.push(e);
        }
        if let Some(user) = removed.data.user().or(removed.cached_user_id)
            && let Err(e) = ssh_config::remove_account(&self.home, user, &exclusive_ids)
        {
            errors.push(format!("{e:#}"));
        }

        let err = errors.into_iter().next().map(ErrorView::other);
        let state = {
            let mut i = self.lock();
            i.account += 1;
            i.state.next_steps.retain(|s| {
                !removed_ids.contains(&s.sandbox_id)
                    || remaining_machine_ids.contains(&s.sandbox_id)
            });
            if i.progress_slot.as_deref() == Some(id) {
                i.clear_progress();
            }
            i.rebuild();
            i.state.error = err.clone();
            i.state.clone()
        };
        drop(account_lock);
        (self.emit)(&state);

        if let Some(token) = access_token
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            let base = self.base.clone();
            rt.spawn(async move { auth::logout_with(&base, &token).await });
        }

        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// An account boundary: forgets all sign-in tokens, the MCP key and every SSH token,
    /// and clears the account state, the user's connected set included (it stays on disk
    /// for that user). Then it ends every session on the server in the background, with the
    /// token it had, and never refreshes for that.
    pub async fn sign_out(&self) -> Res<()> {
        match self.transition(None, Next::Nobody) {
            Some(Changed { error: Some(e), .. }) => Err(ErrorView::other(e)),
            _ => Ok(()),
        }
    }

    /// Switches the active scope shown in the sandbox list (`None, None` = All Accounts;
    /// `Some(aid), None` = all workspaces of account `aid`; `Some(aid), Some(oid)` = specific
    /// account + workspace).
    pub fn select_scope(&self, account_id: Option<&str>, org_id: Option<&str>) -> Res<()> {
        let r = self.update(|i| match (account_id, org_id) {
            (None, None) => {
                i.state.selected_account_id = None;
                i.state.org_id = None;
                i.scope_account_all = false;
                i.rebuild();
                Ok(())
            }
            (None, Some(_)) => Err(ErrorView::other("Select an account for that workspace")),
            (Some(aid), None) => {
                let Some(slot) = i.slots.iter().find(|s| s.id == aid) else {
                    return Err(ErrorView::other("Unknown account"));
                };
                if slot.expired {
                    return Err(ErrorView::other(
                        "This account session has expired. Sign in again.",
                    ));
                }
                i.state.selected_account_id = Some(aid.to_string());
                i.state.org_id = None;
                i.scope_account_all = true;
                i.rebuild();
                Ok(())
            }
            (Some(aid), Some(oid)) => {
                let Some(slot) = i.slots.iter().find(|s| s.id == aid) else {
                    return Err(ErrorView::other("Unknown account"));
                };
                if slot.expired {
                    return Err(ErrorView::other(
                        "This account session has expired. Sign in again.",
                    ));
                }
                let has_org = slot.data.me.as_ref().map_or_else(
                    || slot.data.orgs.iter().any(|o| o.id == oid),
                    |me| {
                        effective_orgs(me, &slot.data.orgs)
                            .iter()
                            .any(|o| o.id == oid)
                    },
                );
                if !has_org {
                    return Err(ErrorView::other("Unknown organization"));
                }
                i.state.selected_account_id = Some(aid.to_string());
                i.state.org_id = Some(oid.to_string());
                i.scope_account_all = false;
                i.rebuild();
                Ok(())
            }
        });
        self.settle(r)
    }

    pub fn switch_org(&self, org_id: &str) -> Res<()> {
        let r = self.update(|i| {
            if i.slots.is_empty() {
                if i.draft.orgs.iter().any(|o| o.id == org_id) {
                    i.state.org_id = Some(org_id.to_string());
                    i.rebuild();
                    return Ok(());
                }
                return Err(ErrorView::other("Unknown organization"));
            }
            let slot_has = |s: &AccountSlot| {
                !s.expired
                    && s.data.me.as_ref().map_or_else(
                        || s.data.orgs.iter().any(|o| o.id == org_id),
                        |me| {
                            effective_orgs(me, &s.data.orgs)
                                .iter()
                                .any(|o| o.id == org_id)
                        },
                    )
            };
            let selected = i.state.selected_account_id.as_deref();
            let slot_id = selected
                .and_then(|aid| i.slots.iter().find(|s| s.id == aid && slot_has(s)))
                .or_else(|| i.slots.iter().find(|s| slot_has(s)))
                .map(|s| s.id.clone());
            if let Some(sid) = slot_id {
                i.state.selected_account_id = Some(sid);
                i.state.org_id = Some(org_id.to_string());
                i.scope_account_all = false;
                i.rebuild();
                Ok(())
            } else {
                Err(ErrorView::other("Unknown organization"))
            }
        });
        self.settle(r)
    }

    // ---- sandbox actions ----

    async fn desktop_version(&self, ade: Ade) -> Res<String> {
        if let Some(v) = self.lock().state.desktop(ade) {
            return Ok(v.to_string());
        }
        match detect(ade).await {
            Some(v) => {
                self.update(|i| i.state.set_desktop(ade, Some(v.clone())));
                Ok(v)
            }
            None => Err(ErrorView::other(ade.missing())),
        }
    }

    /// The ADE for an action on sandbox `id`: the one asked for, else the sandbox's own. An
    /// error when the sandbox is marked with an ADE this build does not know.
    pub fn ade_for(&self, id: &str, asked: Option<Ade>) -> Res<Ade> {
        if let Some(a) = asked {
            return Ok(a);
        }
        let g = self.lock();
        if g.slots.is_empty() {
            return g.draft.ade_of(id).ok_or_else(unknown_ade);
        }
        if let Ok(idx) = g.active_slot_index_for_sandbox(id)
            && let Some(a) = g.slots[idx].data.ade_of(id)
        {
            return Ok(a);
        }
        g.slots
            .iter()
            .find_map(|s| s.data.ade_of(id))
            .ok_or_else(unknown_ade)
    }

    /// Creates a sandbox, and with an ADE sets it up and opens it, as Install does
    /// (`finish_connect`). With an ADE its error, when it is about the ADE (such as T3's proxy
    /// pairing), goes when the user switches the ADE (`ade_switched`).
    fn resolve_create_target(
        &self,
        account_id: Option<&str>,
        org_id: Option<&str>,
    ) -> Res<(Client, u64, Option<String>)> {
        let g = self.lock();
        if let Some(aid) = account_id {
            let Some(idx) = g.slot_index_by_id(aid) else {
                return Err(ErrorView::other("Unknown account"));
            };
            let slot = &g.slots[idx];
            if slot.expired {
                return Err(ErrorView::other(
                    "This account session has expired. Sign in again.",
                ));
            }
            let client = slot.client.clone().ok_or_else(not_signed_in)?;
            let resolved_org = if let Some(oid) = org_id {
                let has = slot.data.me.as_ref().map_or_else(
                    || slot.data.orgs.iter().any(|o| o.id == oid),
                    |me| {
                        effective_orgs(me, &slot.data.orgs)
                            .iter()
                            .any(|o| o.id == oid)
                    },
                );
                if !has {
                    return Err(ErrorView::other("Unknown organization"));
                }
                Some(oid.to_string())
            } else if let Some((sid, oid)) = &g.target_org
                && sid == aid
            {
                Some(oid.clone())
            } else {
                slot.data
                    .me
                    .as_ref()
                    .and_then(|me| resolve_org_id(None, me, &effective_orgs(me, &slot.data.orgs)))
            };
            return Ok((client, slot.account, resolved_org));
        }

        if let Some(oid) = org_id {
            let slot_has = |s: &AccountSlot| {
                !s.expired
                    && s.client.is_some()
                    && s.data.me.as_ref().map_or_else(
                        || s.data.orgs.iter().any(|o| o.id == oid),
                        |me| effective_orgs(me, &s.data.orgs).iter().any(|o| o.id == oid),
                    )
            };
            let idx = g
                .target_org
                .as_ref()
                .and_then(|(sid, _)| g.slots.iter().position(|s| s.id == *sid && slot_has(s)))
                .or_else(|| g.slots.iter().position(slot_has))
                .or_else(|| {
                    g.slots
                        .iter()
                        .position(|s| !s.expired && s.client.is_some())
                })
                .ok_or_else(not_signed_in)?;
            let slot = &g.slots[idx];
            let client = slot.client.clone().ok_or_else(not_signed_in)?;
            return Ok((client, slot.account, Some(oid.to_string())));
        }

        drop(g);
        self.signed_in_with(|i| {
            i.state()
                .org_id
                .clone()
                .or_else(|| i.inner.target_org.as_ref().map(|(_, o)| o.clone()))
        })
    }

    pub async fn create_sandbox(self: &Arc<Self>, a: CreateArgs) -> Res<()> {
        let account = self.account_for_create(a.account_id.as_deref(), a.org_id.as_deref());
        let ade = a.ade;
        let r = self.create_sandbox_now(a).await;
        if ade.is_some() {
            self.note_ade_error(account, &r);
        }
        r
    }

    async fn create_sandbox_now(self: &Arc<Self>, a: CreateArgs) -> Res<()> {
        let (client, account, org_id) =
            match self.resolve_create_target(a.account_id.as_deref(), a.org_id.as_deref()) {
                Ok(v) => v,
                Err(e) => return self.settle(Err(e)),
            };
        let version = match a.ade {
            Some(ade) => match self.desktop_version(ade).await {
                Ok(v) => Some(v),
                Err(e) => return self.settle_in(account, Err(e)),
            },
            None => None,
        };
        if let Some(ade) = a.ade
            && let Err(e) = self.check_app_first(ade).await
        {
            return self.settle_in(account, Err(e));
        }
        let in_app = match a.ade {
            Some(ade) => match self.terminal_app_first(ade).await {
                Ok(v) => v,
                Err(e) => return self.settle_in(account, Err(e)),
            },
            None => false,
        };
        let req = NewSandbox {
            name: a.name,
            source: a.snapshot_id.map_or(Source::Standard, Source::Snapshot),
            spec: MachineSpec {
                vcpus: a.vcpus,
                mem_mib: a.mem_mib,
            },
            auto_suspend_after_seconds: a.auto_suspend_after_seconds,
            org_id,
        };
        self.begin_progress("create", "creating", None, a.ade, account);
        // The new sandbox's id, once the create is accepted: the user may delete it while the
        // flow runs.
        let made = OnceLock::new();
        let to_progress = self.progress_cb(account);
        let progress = |step: Step| {
            if let Step::Created(id) = &step {
                let _ = made.set(id.clone());
            }
            to_progress(step);
        };
        let (Some(ade), Some(version)) = (a.ade, version) else {
            let r = connect::create(&client, &req, &progress).await;
            let id = made.get().map(String::as_str);
            let out = self.finish_create(r, id, account).await;
            return self.unless_deleted(account, id, out);
        };
        let r = connect::create_and_connect(&client, ade, &req, &version, &progress).await;
        let id = made.get().map(String::as_str);
        let out = self
            .finish_connect(ade, id, r, &version, account, in_app)
            .await;
        self.unless_deleted(account, id, out)
    }

    /// Connects an existing sandbox: wakes it and sets the ADE up. A pairing ADE (T3) is
    /// installed (never an older version) and paired, then its app opens with the pairing
    /// link; a link ADE (cmux) gets its prep command, then its link opens; an SSH host ADE
    /// (Orca, Paseo) gets its setup (Orca's probe, Paseo's daemon), then its host written and
    /// its app started.
    /// A host ADE (Paradev) is checked: once its host runs, the sandbox is marked and opens in
    /// it; else the app's CLI, or the user in the app, sets the host up (`open_host`). A
    /// terminal ADE (Herdr, Amp) is installed, then opens in a terminal (`open_terminal`).
    /// Its error, when it is about the ADE, goes when the user switches the ADE
    /// (`ade_switched`).
    pub async fn connect_sandbox(self: &Arc<Self>, id: &str, ade: Option<Ade>) -> Res<()> {
        let account = self.account_for_sandbox(id);
        let r = self.connect_sandbox_now(id, ade).await;
        let r = self.unless_deleted(account, Some(id), r);
        self.note_ade_error(account, &r);
        r
    }

    async fn connect_sandbox_now(self: &Arc<Self>, id: &str, ade: Option<Ade>) -> Res<()> {
        let (client, account) = match self.signed_in_for_sandbox(id) {
            Ok(v) => v,
            Err(e) => return self.settle(Err(e)),
        };
        let ade = match self.ade_for(id, ade) {
            Ok(a) => a,
            Err(e) => return self.settle_in(account, Err(e)),
        };
        let version = match self.desktop_version(ade).await {
            Ok(v) => v,
            Err(e) => return self.settle_in(account, Err(e)),
        };
        if let Err(e) = self.check_app_first(ade).await {
            return self.settle_in(account, Err(e));
        }
        let in_app = match self.terminal_app_first(ade).await {
            Ok(v) => v,
            Err(e) => return self.settle_in(account, Err(e)),
        };
        self.begin_progress(
            "connect",
            "connecting",
            Some(id.to_string()),
            Some(ade),
            account,
        );
        let r =
            connect::connect_existing(&client, ade, id, &version, self.progress_cb(account)).await;
        self.finish_connect(ade, Some(id), r, &version, account, in_app)
            .await
    }

    /// Open in the ADE's app (`open_in_ade_now`), from the popover or the tray menu. The ADE's
    /// app takes the focus, so the Open holds the popover (`Data::open_holds`), whether or
    /// not a next step waits, until the user clicks the menu bar icon or presses Escape. The
    /// hold only keeps the popover: it never shows it or takes the focus. An Open that fails
    /// opens nothing and holds nothing. Opens can run side by side (the popover and the tray
    /// menu), so each holds under its own number, and a failed one ends only its own hold.
    /// Its error, when it is about the ADE, goes when the user switches the ADE
    /// (`ade_switched`).
    pub async fn open_in_ade(self: &Arc<Self>, id: &str, asked: Option<Ade>) -> Res<()> {
        let account = self.account_for_sandbox(id);
        let number = self.hold_for_open(account);
        let r = self.open_in_ade_now(id, asked).await;
        if r.is_err() {
            self.release_open(account, number);
        }
        let r = self.unless_deleted(account, Some(id), r);
        self.note_ade_error(account, &r);
        r
    }

    /// Whether this app deleted sandbox `id` (`Core::delete`), asked by a flow of it that just
    /// failed: its error then comes from the delete, such as a setup whose connection the
    /// delete cut, and shows nowhere. While a delete of it runs, waits for the delete to end,
    /// so a delete that fails leaves the error to show. A sandbox deleted elsewhere, such as on
    /// another computer, does not count: nothing here says its error came from a delete.
    /// False when the account changed.
    async fn deleted_here(&self, account: u64, id: &str) -> bool {
        let mut ended = self.deletes_ended.subscribe();
        loop {
            let Some((deleted, deleting)) = self.read_in(account, |i| {
                (
                    i.data().deleted.contains(id),
                    i.data().deleting.contains_key(id),
                )
            }) else {
                return false;
            };
            if deleted || !deleting {
                return deleted;
            }
            if ended.changed().await.is_err() {
                return false;
            }
        }
    }

    /// The result a command of sandbox `id` gives the UI, which shows its error: Ok in place
    /// of an error once this app deleted the sandbox. The flow showed none (`deleted_here`).
    fn unless_deleted(&self, account: u64, id: Option<&str>, r: Res<()>) -> Res<()> {
        let deleted = |id: &str| self.read_in(account, |i| i.data().deleted.contains(id));
        match (r, id) {
            (Err(_), Some(id)) if deleted(id) == Some(true) => Ok(()),
            (r, _) => r,
        }
    }

    /// After an action of one ADE (a new sandbox, Install, Reconnect, Open, Terminal, Pair
    /// again, Reinstall, the session) of `account`: keeps its error when it is about the ADE
    /// (`about_ade`), so that a switch of the ADE clears it (`ade_switched`).
    fn note_ade_error<T>(&self, account: u64, r: &Res<T>) {
        if let Err(e) = r
            && about_ade(e)
        {
            self.update_in(account, |i| i.data_mut().ade_error = Some(e.clone()));
        }
    }

    /// The user switched the ADE the sandboxes open in: the error line and a failed setup's
    /// line are about the ADE they left, so they go.
    pub fn ade_switched(&self) {
        self.update(|i| {
            let mut clear_err = |e: Option<ErrorView>| {
                if let Some(e) = e
                    && i.state.error.as_ref() == Some(&e)
                {
                    i.state.error = None;
                }
            };
            clear_err(i.draft.ade_error.take());
            for slot in &mut i.slots {
                clear_err(slot.data.ade_error.take());
            }
            let ade_failed = i
                .state
                .progress
                .as_ref()
                .is_some_and(|p| p.ade.is_some() && p.error.as_ref().is_some_and(about_ade));
            if ade_failed {
                i.clear_progress();
            }
        });
    }

    /// Holds the popover for an Open of `account` that is about to start, under a new number
    /// (`Data::open_holds`), and returns that number.
    fn hold_for_open(&self, account: u64) -> u64 {
        let number = self.opens.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.update_in(account, |i| {
            i.data_mut().open_holds.insert(number);
        });
        number
    }

    /// Ends the hold of the Open `number` of `account` only: it failed and opened nothing.
    fn release_open(&self, account: u64, number: u64) {
        self.update_in(account, |i| {
            i.data_mut().open_holds.remove(&number);
        });
    }

    /// Open in the ADE's app.
    async fn open_in_ade_now(self: &Arc<Self>, id: &str, asked: Option<Ade>) -> Res<()> {
        let snapshot = self.signed_in_for_sandbox_with(id, |i| {
            // None: the sandbox is marked only with ADEs this build does not know.
            let ade = asked.or_else(|| i.data().ade_of(id));
            let connected = i
                .state()
                .sandboxes
                .iter()
                .any(|s| s.id == id && s.connected);
            let ready = ade.is_some_and(|a| {
                i.data().ades_of(id).contains(&a)
                    && match a.open() {
                        Open::Pair(_) => connected,
                        Open::Link(_) => true,
                        Open::SshHost(_) => true,
                        Open::Host(_) => true,
                        Open::Terminal(_) => true,
                    }
            });
            (ready, ade, ade.and_then(|a| i.sync_version(a)))
        });
        let (client, account, ade, version) = match snapshot {
            Ok((client, account, (true, Some(ade), version))) => (client, account, ade, version),
            // `open_in_ade` notes its error and turns it into Ok when the sandbox was deleted.
            _ => return self.connect_sandbox_now(id, asked).await,
        };
        let r = async {
            if let Open::Terminal(_) = ade.open() {
                return self.open_terminal(ade, id, account).await;
            }
            if let Open::Host(_) = ade.open() {
                // The app is checked before the sandbox wakes, and again right before it gets
                // the link (`open_host`): the wake can take minutes.
                self.check_app_first(ade).await?;
                sandbox::ensure_running(&client, id)
                    .await
                    .map_err(ErrorView::from)?;
                let host = connect::host_link(&client, ade, id)
                    .await
                    .map_err(ErrorView::from)?;
                return self.open_host(ade, id, Some(host), account, false).await;
            }
            let Open::Pair(_) = ade.open() else {
                return self.open_link(ade, id, account, false).await;
            };
            sandbox::ensure_running(&client, id)
                .await
                .map_err(ErrorView::from)?;
            if let Some(v) = &version {
                let (out, pairing) = sandbox::sync::sync_before_pairing(&client, ade, id, v).await;
                self.record_sync(id, v, out.as_ref().ok(), account);
                // A sandbox whose old setup would refuse this pairing is not paired: T3 Code
                // would only show "credential invalid".
                pairing.map_err(ErrorView::from)?;
            }
            let link = match self.t3_proxy_for(ade, id, version.as_deref()).await {
                // T3 Code pairs with the sandbox's local proxy.
                Some(hub) => {
                    let link = self.proxy_pair_link(&hub, &client, id, account).await?;
                    if self.offer_t3_switch(&hub, id, account).await {
                        return Ok(());
                    }
                    link
                }
                // The port URL stays the same, so the app updates the environment it saved.
                None => {
                    let link = connect::pair_link(&client, ade, id)
                        .await
                        .map_err(ErrorView::from)?;
                    self.t3_paired_directly(ade, id).await;
                    link
                }
            };
            self.open_for(account, &link)
        };
        let out = self.act_on(account, id, r).await;
        if out.is_ok() {
            self.refresh_probe(ade, id, account);
            self.finish_claude_onboarding(ade, id, account);
        }
        out
    }

    /// After an Open of sandbox `id` in `ade` that ran nothing there, installs or updates the
    /// ADE's probe in the background (`Ade::probe_on_open`). Once per sandbox and probe hash
    /// while the app runs: it skips a sandbox whose record (`Data::open_probes`) has this hash,
    /// one whose setup is in progress (the setup installs the probe), and one it already works
    /// on. Open never waits for it. A failure is only logged and records nothing, so the next
    /// Open tries again.
    fn refresh_probe(self: &Arc<Self>, ade: Ade, id: &str, account: u64) {
        let Some(probe) = ade.probe_on_open() else {
            return;
        };
        let hash = probe.hash();
        let key = (id.to_string(), ade);
        let client = self
            .read_in(account, |i| {
                let current = i.data().open_probes.get(&key) == Some(&hash);
                let setting_up = i
                    .state()
                    .progress
                    .as_ref()
                    .is_some_and(|p| p.machine_id.as_deref() == Some(id) && p.error.is_none());
                (!current && !setting_up)
                    .then(|| i.client().cloned())
                    .flatten()
            })
            .flatten();
        let Some(client) = client else {
            return;
        };
        let mut probing = self.probing.lock().unwrap_or_else(PoisonError::into_inner);
        if !probing.insert(key.clone()) {
            return;
        }
        drop(probing);
        let core = self.clone();
        let task = tokio::spawn(async move {
            let req = crate::api::ExecRequest {
                cmd: probe.script(),
                timeout_seconds: Some(PROBE_TIMEOUT_SECS),
                ..Default::default()
            };
            let failed = match client.exec(&key.0, &req).await {
                Ok(r) if r.exit_code == 0 && !r.timed_out => {
                    core.update_in(account, |i| {
                        i.data_mut().open_probes.insert(key.clone(), hash);
                    });
                    None
                }
                Ok(r) if r.timed_out => Some(format!("timed out after {PROBE_TIMEOUT_SECS} s")),
                Ok(r) => Some(format!(
                    "exit {}: {}",
                    r.exit_code,
                    r.stderr.trim().chars().take(200).collect::<String>()
                )),
                Err(e) => Some(e.to_string()),
            };
            if let Some(why) = failed {
                core.log(format!(
                    "{}: could not install its idle probe on sandbox {}: {why}",
                    key.1.name(),
                    key.0
                ));
            }
            core.probing
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&key);
        });
        #[cfg(test)]
        self.probe_tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(task);
        #[cfg(not(test))]
        drop(task);
    }

    /// After an Open or a Connect of sandbox `id` in an ADE whose agents run in a terminal
    /// (`Ade::agents_in_terminal`), marks Claude Code's first-run setup done there in the
    /// background when Claude Code is signed in (`agents::finish_onboarding_if_signed_in`). So a
    /// sandbox signed in by an older release, or with `claude auth login`, also stops asking
    /// for a login at the first `claude` in a terminal. Once per sandbox while the app runs: one
    /// where Claude Code is not signed in, or where it failed, is tried again at the next Open.
    /// Open never waits for it, and a failure is only logged. It runs also while `claude` runs
    /// there: the merge holds the lock Claude Code saves the file under, and Claude Code reads
    /// the file again under it, so neither loses the other's change. Waiting for no `claude` to
    /// run would put it off for good on a sandbox whose agents always run.
    fn finish_claude_onboarding(self: &Arc<Self>, ade: Ade, id: &str, account: u64) {
        if !ade.agents_in_terminal() {
            return;
        }
        let Some(client) = self.read_in(account, |i| i.client().cloned()).flatten() else {
            return;
        };
        let mut onboarded = self
            .onboarded
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !onboarded.insert(id.to_string()) {
            return;
        }
        drop(onboarded);
        let core = self.clone();
        let id = id.to_string();
        let task = tokio::spawn(async move {
            let done = agents::finish_onboarding_if_signed_in(&client, &id)
                .await
                .unwrap_or_else(|e| {
                    core.log(format!(
                        "Claude Code: could not mark its first-run setup done on sandbox {id}: {e:#}"
                    ));
                    false
                });
            if !done {
                core.onboarded
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&id);
            }
        });
        #[cfg(test)]
        self.probe_tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(task);
        #[cfg(not(test))]
        drop(task);
    }

    /// Test only: waits for every probe install and Claude Code mark an Open started.
    #[cfg(test)]
    async fn probes_settled(&self) {
        let tasks: Vec<_> = self
            .probe_tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect();
        for t in tasks {
            t.await.unwrap();
        }
    }

    /// Opens a link ADE's link to sandbox `id`. The link holds an SSH token, so it opens only
    /// in the ADE's own app found on this computer, never in whatever handles its scheme. It
    /// checks the app, wakes the sandbox (the SSH gateway refuses a paused one, and the link
    /// does not wake it), and checks the app again (identifier and signature) right before the
    /// token is made or loaded, since the wake can take minutes: with no app, or one that fails
    /// the check, no token is made and nothing opens. A wake that fails is the error, and
    /// nothing opens. The token is the sandbox's background one (`ade_token`): the app stays
    /// connected on its own, and its connections must not keep the sandbox awake. An error that
    /// macOS reports while it starts the app with the link counts as opened when the app then
    /// runs (`open_link_in_app`).
    ///
    /// An SSH host ADE (Orca, Paseo) goes the same way. It checks the app, wakes the sandbox,
    /// checks the app again, makes or loads the background token, writes it into the sandbox's
    /// host in the user's SSH config, copies the host's address for an app that adds hosts by
    /// it (Paseo), starts the app that passed the last check and puts what the user does next
    /// there on the sandbox (`show_next_step`). A host an older release wrote with the ordinary
    /// token keeps its alias and gets the background token as its `User`.
    ///
    /// `connect`: the open ends an Install, a Reconnect or a create. Those show the next step
    /// again after the user clicked Done on it; an Open of a sandbox that has the ADE does not.
    async fn open_link(
        self: &Arc<Self>,
        ade: Ade,
        id: &str,
        account: u64,
        connect: bool,
    ) -> Res<()> {
        let open = ade.open();
        if let Open::Pair(_) = open {
            return Err(ErrorView::other(format!("{} opens by pairing", ade.name())));
        }
        if let Open::Host(_) = open {
            return Err(host_not_link(ade));
        }
        if let Open::Terminal(_) = open {
            return Err(terminal_not_link(ade));
        }
        // Before the sandbox is touched: with no app, or one that fails the check, nothing wakes.
        self.checked_app(ade).await?;
        let (client, title) = self
            .read_in(account, |i| {
                let title = i
                    .data()
                    .machines
                    .iter()
                    .find(|m| m.id == id)
                    .map_or_else(|| id.to_string(), |m| m.name.clone());
                i.client().cloned().map(|c| (c, title))
            })
            .flatten()
            .ok_or_else(account_changed)?;
        // The app connects next, and the SSH gateway refuses a paused sandbox: an SSH link does
        // not wake it (cmux showed "Session open refused by peer"). Its name makes the link's
        // title and the host's alias, and a sandbox made just now is not in the list yet.
        let m = sandbox::ensure_running(&client, id)
            .await
            .map_err(ErrorView::from)?;
        let title = if m.name.is_empty() { title } else { m.name };
        // A wake can take minutes: the app is found and checked again right before the token,
        // and the app that passes this check is the one opened.
        let app = self.checked_app(ade).await?;
        let t = self.ade_token(ade, &client, id, account).await?;
        match open {
            Open::Link(l) => {
                let link = (l.link)(&SshLogin {
                    host: &t.host,
                    port: t.port,
                    user: &t.token,
                    title: &title,
                });
                self.open_link_in_app(ade, account, &link, &app, &t.token)
                    .await
            }
            Open::SshHost(h) => {
                // Written only while the account is current, so a sign-out leaves no token. The
                // host names the account, so other accounts' passes leave it alone.
                let user = self.read_in(account, |i| i.data().user()).flatten();
                let alias = guarded(&self.gate(account), || {
                    ssh_config::write_host(&self.home, id, &title, &t, user)
                })
                .ok_or_else(account_changed)?
                .map_err(|e| {
                    ErrorView::other(format!(
                        "Could not add the sandbox to your SSH config: {e:#}"
                    ))
                })?;
                let address = h.address.map(|a| a(&alias));
                if let Some(address) = &address {
                    self.copy_address(ade, address.clone()).await;
                }
                let done = self
                    .read_in(account, |i| {
                        i.data().steps_done.contains(&(id.to_string(), ade))
                    })
                    .ok_or_else(account_changed)?;
                // The step shows before the app takes the focus, so a step that holds the
                // popover holds it from then on.
                let step = NextStepView {
                    sandbox_id: id.to_string(),
                    ade,
                    alias: Some(alias),
                    address,
                    seen: None,
                    kind: None,
                    repo: None,
                    came_in: None,
                };
                let shown = connect || !done;
                if shown {
                    self.show_next_step(account, step.clone(), connect)?;
                }
                let opened = self.open_with(account, &app.to_string_lossy(), None);
                if opened.is_err() && shown {
                    // The app did not start: the step names nothing the user can do.
                    self.drop_next_step(account, id, ade);
                }
                // Asked only now, so Open never waits for the app's answer.
                if opened.is_ok() && shown {
                    self.watch_host(account, id, ade);
                }
                if opened.is_ok() && h.session.is_some() {
                    self.show_session(account, step, app.clone(), title, t.token.clone());
                }
                opened
            }
            Open::Pair(_) => Err(ErrorView::other(format!("{} opens by pairing", ade.name()))),
            Open::Host(_) => Err(host_not_link(ade)),
            Open::Terminal(_) => Err(terminal_not_link(ade)),
        }
    }

    /// Opens a link ADE's link, which holds the SSH token `token`, in its app at `app`.
    ///
    /// macOS's `open` returns once macOS took the link. It never waits for the app to start, or
    /// for the app's own confirm dialog (cmux asks "Open SSH Workspace in cmux?"). So an error
    /// from it is a failure macOS reported itself. One came at the first Open in cmux on a Mac,
    /// where cmux still started with the link and connected. A failed `open` counts as opened, as
    /// a success does, only when the app did not run right before it and runs within
    /// `launch_wait` after it: macOS started the app for this link, and an app macOS starts for
    /// a link gets the link. When the app already ran, or does not start, nothing shows that
    /// the link reached it, so the error stays. Neither the error nor the log holds the link or
    /// the token.
    async fn open_link_in_app(
        self: &Arc<Self>,
        ade: Ade,
        account: u64,
        link: &str,
        app: &Path,
        token: &str,
    ) -> Res<()> {
        // A check that did not finish counts as running, so an error then always shows.
        let ran = self.app_running(ade).await.unwrap_or(true);
        let why = match guarded(&self.gate(account), || (self.open)(link, Some(app))) {
            None => return Err(account_changed()),
            Some(Ok(())) => return Ok(()),
            Some(Err(e)) => link_failure(&e, link, token),
        };
        if !ran && self.app_started(ade).await {
            self.log(format!(
                "{}: macOS reported an error, but started the app with the link: {why}",
                ade.name()
            ));
            return Ok(());
        }
        Err(ErrorView::other(format!(
            "{} did not open the sandbox: {why}",
            ade.name()
        )))
    }

    /// Whether `ade`'s app runs now (`ade::Link::running`), checked off the async runtime.
    /// None when the check did not finish.
    async fn app_running(&self, ade: Ade) -> Option<bool> {
        let running = self.running.clone();
        tokio::task::spawn_blocking(move || running(ade)).await.ok()
    }

    /// Whether `ade`'s app runs now or starts within `launch_wait`.
    async fn app_started(&self, ade: Ade) -> bool {
        let deadline = tokio::time::Instant::now() + self.launch_wait;
        loop {
            if self.app_running(ade).await == Some(true) {
                return true;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return false;
            }
            tokio::time::sleep(LAUNCH_EVERY.min(deadline - now)).await;
        }
    }

    /// Copies the address the user adds an SSH host by in `ade`'s app (Paseo's `ssh://<alias>`).
    /// It holds no token, so it stays on the clipboard. The next step names it and copies it
    /// too, so a copy that fails (no clipboard here yet, as on Linux) is only logged.
    async fn copy_address(self: &Arc<Self>, ade: Ade, address: String) {
        // The clipboard command blocks for a moment, so off the async runtime.
        let core = self.clone();
        let copied = tokio::task::spawn_blocking(move || core.clipboard.copy_plain(&address))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);
        if let Err(e) = copied {
            self.log(format!(
                "{}: the host address was not copied: {e}",
                ade.name()
            ));
        }
    }

    /// The ADE's app on this computer, found and checked now (cmux, Orca, Paradev, Paseo: its
    /// identifier and signature), never the version found earlier. An error when there is no app or it fails
    /// the check.
    async fn checked_app(&self, ade: Ade) -> Res<PathBuf> {
        let (locate, verify) = (self.locate.clone(), self.verify.clone());
        let checked = tokio::task::spawn_blocking(move || {
            locate(ade).map(|app| {
                let ok = verify(ade, &app);
                (app, ok)
            })
        })
        .await
        .ok()
        .flatten();
        match checked {
            Some((app, true)) => Ok(app),
            Some((_, false)) => Err(not_verified(ade)),
            None => Err(ErrorView::other(ade.missing())),
        }
    }

    /// For an ADE whose app reaches the sandbox over SSH (cmux, Orca, Paradev, Paseo), the app is
    /// checked before the sandbox is touched: with no app, or one that fails the check, nothing
    /// wakes, is created or is marked. `open_link` and `open_host` check it again right before
    /// the token. For a terminal ADE (Herdr, Amp), the OpenSSH client is looked for the same way.
    async fn check_app_first(&self, ade: Ade) -> Res<()> {
        if matches!(ade.open(), Open::Pair(_)) {
            return Ok(());
        }
        self.checked_app(ade).await.map(drop)
    }

    /// For a terminal ADE with its own app (Herdr Desktop), decides where a flow that may open
    /// it ends (Open, Install, Reconnect, a new sandbox), before the flow touches the sandbox,
    /// and records what it found, as the UI shows it. Ok(true): the app is here and passes its
    /// check, so the flow ends in it (`open_terminal_app`, which checks it again before the
    /// token and after its CLI). Ok(false): it is not here, so the flow ends in the terminal,
    /// also when the app turns up meanwhile. Err: it is here and fails its check, so nothing
    /// wakes, is created, set up or marked. Ok(false) for every other ADE.
    async fn terminal_app_first(&self, ade: Ade) -> Res<bool> {
        if ade.terminal_app().is_none() {
            return Ok(false);
        }
        match self.seen_terminal_app(ade).await {
            None => Ok(false),
            Some(f) if f.view.verified => Ok(true),
            Some(_) => Err(app_not_verified(ade)),
        }
    }

    /// Opens a host ADE (Paradev) for running sandbox `id`, only in the ADE's own app, checked
    /// again right before. With the sandbox's `host` (its host runs), it opens the sandbox in
    /// the app (`open_running_host`). Without one, the app's CLI adds the host when it can
    /// (`add_host`), with the sandbox's ordinary SSH token (`ade_token`), and the sandbox then
    /// opens the same way. Else the user sets the host up in the app: the SSH address, with
    /// that token, goes on the clipboard, the app opens its host setup, and what to do there
    /// goes on the sandbox as its next step. Once the host runs, that step is done. When the
    /// CLI tried and the host does not run, the user gets the same set-up and the error says
    /// why. With no app, or one that fails the check, no token is made, nothing is copied and
    /// nothing opens.
    ///
    /// `connect`: the open ends an Install, a Reconnect or a create. Its next step holds the
    /// popover, and shows again after the user clicked Done on it. A plain Open does neither.
    async fn open_host(
        self: &Arc<Self>,
        ade: Ade,
        id: &str,
        host: Option<connect::RunningHost>,
        account: u64,
        connect: bool,
    ) -> Res<()> {
        let Open::Host(h) = ade.open() else {
            return Err(ErrorView::other(format!(
                "{} does not run sandboxes as hosts",
                ade.name()
            )));
        };
        if host.is_some() {
            // The host runs: the set-up the step asked for is done, whether or not the app
            // passes its check or opens now.
            self.drop_next_step(account, id, ade);
        }
        let app = self.checked_app(ade).await?;
        if let Some(host) = host {
            return self
                .open_running_host(ade, id, &app, &host, account, connect)
                .await;
        }
        let client = self
            .read_in(account, |i| i.client().cloned())
            .flatten()
            .ok_or_else(account_changed)?;
        let t = self.ade_token(ade, &client, id, account).await?;
        let added = self.add_host(ade, &client, id, &app, &t, account).await?;
        // The CLI ran, for seconds even when it did not try (its checks) and for minutes when it
        // added the host: the app is found and checked again before the address is copied or
        // any link opens. The address and the links do not come from the CLI, so they go to the
        // app that passes now.
        let app = self.checked_app(ade).await?;
        let failed = match added {
            AddedHost::NotTried => None,
            AddedHost::Runs(host) => {
                self.drop_next_step(account, id, ade);
                return self
                    .open_running_host(ade, id, &app, &host, account, true)
                    .await;
            }
            AddedHost::Failed(e) => Some(e),
        };
        let address = (h.ssh_address)(&SshLogin {
            host: &t.host,
            port: t.port,
            user: &t.token,
            title: "",
        });
        // pbcopy blocks for a moment, so off the async runtime. The address is cleared a minute
        // later, unless the user copied something else since.
        let core = self.clone();
        tokio::task::spawn_blocking(move || {
            guarded(&core.gate(account), || core.clipboard.copy(&address))
        })
        .await
        .map_err(|e| ErrorView::other(e.to_string()))?
        .ok_or_else(account_changed)?
        .map_err(ErrorView::other)?;
        // Only a connect gets here, so the step holds the popover. It shows before the app
        // takes the focus.
        let step = NextStepView {
            sandbox_id: id.to_string(),
            ade,
            alias: None,
            address: None,
            seen: None,
            kind: None,
            repo: None,
            came_in: None,
        };
        self.show_next_step(account, step, true)?;
        let opened = self.open_with(account, h.setup_link, Some(&app));
        if opened.is_err() {
            self.drop_next_step(account, id, ade);
        }
        opened?;
        failed.map_or(Ok(()), Err)
    }

    /// Opens running sandbox `id` in the host ADE's app at `app`, which was just checked: its
    /// new-workspace page with the host picked (`host.link`). It never opens the sandbox's
    /// session: the user brings a repo first, or opens the session from the repo step
    /// (`open_session`). A new host has no project, and that page asks for one, so:
    /// - When the step shows (`connect`, or no Done on it while the app runs) and the app's CLI
    ///   can bring a repo now (`ade::Projects::ready`), the page opens with the repo step
    ///   (`StepKind::AddRepo`): the GitHub sign-in, the repo picker and the session.
    /// - When the CLI cannot (none, one without projects, or one not signed in), the page opens
    ///   with nothing more, as before the repo step, and the reason goes to the log.
    /// - After Done, the page opens with nothing more, and the CLI is not asked.
    ///
    /// The CLI's check takes seconds, so the app is found and checked again after it
    /// (`checked_app`). The page is no link of the CLI's, so it opens in the app that passes
    /// then. With no app, or one that fails the check, nothing opens and no step shows.
    /// `connect`: as for `open_host`.
    async fn open_running_host(
        self: &Arc<Self>,
        ade: Ade,
        id: &str,
        app: &Path,
        host: &connect::RunningHost,
        account: u64,
        connect: bool,
    ) -> Res<()> {
        let done = self
            .read_in(account, |i| {
                i.data().steps_done.contains(&(id.to_string(), ade))
            })
            .ok_or_else(account_changed)?;
        if !connect && done {
            return self.open_with(account, &host.link, Some(app));
        }
        let ready = self.projects_ready.clone();
        let cli_app = app.to_path_buf();
        // The sign-in check may renew the CLI's login over the network: off the async runtime.
        let ready = tokio::task::spawn_blocking(move || ready(ade, &cli_app))
            .await
            .unwrap_or(Err("the CLI check stopped"));
        let app = self.checked_app(ade).await?;
        if let Err(why) = ready {
            self.log(format!(
                "{}: {why}, so its new-workspace page opens",
                ade.name()
            ));
            return self.open_with(account, &host.link, Some(&app));
        }
        let step = NextStepView {
            sandbox_id: id.to_string(),
            ade,
            alias: None,
            address: None,
            seen: None,
            kind: Some(StepKind::AddRepo),
            repo: None,
            came_in: None,
        };
        self.show_next_step(account, step, connect)?;
        self.check_github_for_step(id, account, connect);
        let opened = self.open_with(account, &host.link, Some(&app));
        if opened.is_err() {
            self.drop_next_step(account, id, ade);
        }
        opened
    }

    /// Has the host ADE's CLI in the app at `app`, which was just checked, find or make the
    /// sandbox's own session on running `host` (`ade::Host::session`). The CLI can run for a
    /// minute or more, so the app is found and checked again after it (`checked_app`): with no
    /// app, or one that fails the check, an error. The session's link comes from the CLI of
    /// `app`, so it may open only in that same bundle, at a version read before and after the
    /// CLI and found equal (`SessionRun::same`, else `session_link_refused`).
    async fn run_session(
        self: &Arc<Self>,
        ade: Ade,
        id: &str,
        app: &Path,
        host: &connect::RunningHost,
        account: u64,
    ) -> Res<SessionRun> {
        let name = self.sandbox_name(account, id).await?;
        let version = local_version(ade, app).await;
        let sessions = self.sessions.clone();
        let (cli_app, host_id) = (app.to_path_buf(), host.host_id.clone());
        // The CLI reaches the host through the app's relay: seconds, off the async runtime.
        let session = tokio::task::spawn_blocking(move || sessions(ade, &cli_app, &host_id, &name))
            .await
            .unwrap_or_else(|_| HostSession::Failed("The CLI run stopped".into()));
        let checked = self.checked_app(ade).await?;
        let after = local_version(ade, &checked).await;
        let same = if checked != app {
            Some(false)
        } else {
            match (version, after) {
                (Some(before), Some(now)) => Some(before == now),
                _ => None,
            }
        };
        Ok(SessionRun {
            session,
            same,
            app: checked,
        })
    }

    /// The error of a session link that does not open (`SessionRun::same` is not Some(true)).
    /// When another bundle or version is the app now, the error asks the user to open the
    /// session again from the repo step, which stays: the session is on the host by then, so
    /// that finds it at once, with the new app's CLI. When a version cannot be read, it is the
    /// error of an app that fails its check.
    fn session_link_refused(
        &self,
        ade: Ade,
        id: &str,
        same: Option<bool>,
        created: bool,
    ) -> ErrorView {
        let why = if same.is_none() {
            "its version could not be read"
        } else {
            "the app changed while its CLI ran"
        };
        self.log(format!(
            "{}: the session link of sandbox {id} does not open: {why} (made now: {created})",
            ade.name()
        ));
        match same {
            None => not_verified(ade),
            Some(_) => ErrorView::other(format!(
                "{} changed while InstaADE opened the sandbox's session. Click No repo? Open a session again.",
                ade.name()
            )),
        }
    }

    /// No repo? Open a session, on a host ADE's repo step (Paradev): opens the sandbox's own
    /// session on the host, found or made now, for a user who prompts without a repo. It is
    /// the only way to the session: Open shows the repo step instead. The step stays. It holds
    /// the popover as an Open does (`open_in_ade`), and one that fails holds nothing.
    pub async fn open_session(self: &Arc<Self>, id: &str) -> Res<()> {
        let account = self.account_for_sandbox(id);
        let number = self.hold_for_open(account);
        let r = self.open_session_now(id).await;
        if r.is_err() {
            self.release_open(account, number);
        }
        let r = self.unless_deleted(account, Some(id), r);
        self.note_ade_error(account, &r);
        r
    }

    /// `open_session`, on a sandbox marked with Paradev. The app is checked before the sandbox
    /// wakes, and again after the host check and after the CLI, as for Open (`run_session`).
    /// Only the session's link opens: when the session cannot be made, the error says why and
    /// nothing opens. Without git's name and email there, the error names only what the repo
    /// step offers then: its GitHub sign-in, which sets them, or git's own settings when GitHub
    /// is signed in there or the sandbox has no GitHub CLI, so the step offers no sign-in.
    async fn open_session_now(self: &Arc<Self>, id: &str) -> Res<()> {
        let ade = Ade::Paradev;
        let (client, account, marked) =
            self.signed_in_for_sandbox_with(id, |i| i.data().ades_of(id).contains(&ade))?;
        if !marked {
            return Err(ErrorView::other(format!(
                "{} is not set up on this sandbox, so no session opened.",
                ade.name()
            )));
        }
        let r = async {
            self.check_app_first(ade).await?;
            sandbox::ensure_running(&client, id)
                .await
                .map_err(ErrorView::from)?;
            let host = connect::host_link(&client, ade, id)
                .await
                .map_err(ErrorView::from)?;
            let app = self.checked_app(ade).await?;
            let SessionRun { session, same, app } =
                self.run_session(ade, id, &app, &host, account).await?;
            match session {
                HostSession::Ready { created, .. } if same != Some(true) => {
                    Err(self.session_link_refused(ade, id, same, created))
                }
                HostSession::Ready { link, created } => {
                    if created {
                        self.log(format!("{}: made the session of sandbox {id}", ade.name()));
                    }
                    self.open_with(account, &link, Some(&app))
                }
                HostSession::NoGitIdentity => {
                    let name = self.sandbox_name(account, id).await?;
                    let github = self
                        .read_in(account, |i| i.data().github.get(id).cloned())
                        .ok_or_else(account_changed)?;
                    // Only what the repo step shows now: it offers Sign in to GitHub unless gh
                    // is signed in or missing there.
                    let set = "Set git's user.name and user.email there, then try again.";
                    let fix = match github {
                        Some(Github::SignedIn { .. }) => set.to_string(),
                        Some(Github::Missing) => {
                            format!("{name} has no GitHub CLI to set them. {set}")
                        }
                        _ => "Click Sign in to GitHub first. It sets them.".to_string(),
                    };
                    Err(ErrorView::other(format!(
                        "{} needs git's name and email on {name} for a session. {fix}",
                        ade.name()
                    )))
                }
                HostSession::NotTried(why) => Err(ErrorView::other(format!(
                    "Could not open a session in {}: {why}.",
                    ade.name()
                ))),
                HostSession::Failed(why) => Err(session_failed(ade, &why)),
            }
        };
        let out = self.act_on(account, id, r).await;
        if out.is_ok() {
            self.finish_claude_onboarding(ade, id, account);
        }
        out
    }

    /// After a plain Open showed a host ADE's repo step, whose first step signs GitHub in:
    /// checks GitHub on sandbox `id` in the background, so the step shows what is true. Not
    /// when the app knows GitHub is signed in there. A connect checks it anyway, at its end
    /// (`check_github_after_flow`).
    fn check_github_for_step(self: &Arc<Self>, id: &str, account: u64, connect: bool) {
        let signed_in = self
            .read_in(account, |i| {
                matches!(i.data().github.get(id), Some(Github::SignedIn { .. }))
            })
            .unwrap_or(true);
        if !connect && !signed_in {
            self.check_github_in_background(id, account, false);
        }
    }

    /// The name of sandbox `id`: from the list, else from the API, since a sandbox made just
    /// now is not in the list yet. Empty when neither says.
    async fn sandbox_name(&self, account: u64, id: &str) -> Res<String> {
        let (listed, client) = self
            .read_in(account, |i| {
                let name = i
                    .data()
                    .machines
                    .iter()
                    .find(|m| m.id == id)
                    .map(|m| m.name.clone());
                (name, i.client().cloned())
            })
            .ok_or_else(account_changed)?;
        Ok(match (listed, client) {
            (Some(name), _) => name,
            (None, Some(client)) => client.machine(id).await.map(|m| m.name).unwrap_or_default(),
            (None, None) => String::new(),
        })
    }

    /// Has the host ADE's app add running sandbox `id` as a host over the SSH login `t`
    /// (`ade::Host::add`), named as the sandbox, off the async runtime: it can take minutes.
    /// The progress moves to installing once the app reaches the sandbox. Whatever the app's
    /// CLI says, the sandbox says whether the host runs (`connect::mark_added_host`): only
    /// then is it marked.
    async fn add_host(
        self: &Arc<Self>,
        ade: Ade,
        client: &Client,
        id: &str,
        app: &Path,
        t: &crate::api::SshToken,
        account: u64,
    ) -> Res<AddedHost> {
        let name = self.sandbox_name(account, id).await?;
        let core = self.clone();
        let adder = self.adder.clone();
        let (app, t) = (app.to_path_buf(), t.clone());
        let added = tokio::task::spawn_blocking(move || {
            let login = SshLogin {
                host: &t.host,
                port: t.port,
                user: &t.token,
                title: &name,
            };
            let started = || (core.progress_cb(account))(Step::Installing(String::new()));
            adder(ade, &app, &login, &started)
        })
        .await
        .unwrap_or_else(|_| HostAdded::Failed("The CLI run stopped".into()));
        let why = match added {
            HostAdded::NotTried(why) => {
                self.log(format!(
                    "{}: {why}, so the user sets the host up in the app",
                    ade.name()
                ));
                return Ok(AddedHost::NotTried);
            }
            HostAdded::Added => None,
            HostAdded::Failed(why) => {
                self.log(format!(
                    "{}: its CLI could not add sandbox {id} as a host: {why}",
                    ade.name()
                ));
                Some(why)
            }
        };
        let not_added = |why: &str| {
            ErrorView::other(format!(
                "{name}'s CLI could not add the sandbox as a host: {why}. Set it up in {name} instead.",
                name = ade.name()
            ))
        };
        Ok(match connect::mark_added_host(client, ade, id).await {
            Ok(Some(host)) => AddedHost::Runs(host),
            Ok(None) => AddedHost::Failed(not_added(
                why.as_deref()
                    .unwrap_or("The host does not run on the sandbox"),
            )),
            Err(e) => AddedHost::Failed(match why {
                Some(why) => not_added(&why),
                None => ErrorView::from(e),
            }),
        })
    }

    /// Open in a terminal ADE (Herdr) on sandbox `id`: in its own app when that is on this
    /// computer (`open_terminal_app`), else in the user's terminal (`open_terminal_login`). An
    /// app with the ADE's identifier that fails its check opens nothing and wakes nothing, and
    /// the error says so (`terminal_app_first`): Open never falls back to the terminal by
    /// itself, which stays one click away (`open_ade_in_terminal`).
    async fn open_terminal(self: &Arc<Self>, ade: Ade, id: &str, account: u64) -> Res<()> {
        if self.terminal_app_first(ade).await? {
            self.open_terminal_app(ade, id, account, false).await
        } else {
            self.open_terminal_login(ade, id, account).await
        }
    }

    /// The terminal ADE's own app on this computer, whether it passes its check, and its
    /// version, found and read now, off the async runtime. None: not installed.
    async fn terminal_app(&self, ade: Ade) -> Option<FoundApp> {
        let (locate, verify) = (self.app_locate.clone(), self.app_verify.clone());
        tokio::task::spawn_blocking(move || {
            let app = ade.terminal_app()?;
            locate(ade).map(|path| {
                let view = AppView {
                    name: app.name,
                    version: (app.version)(&path).ok(),
                    verified: verify(ade, &path),
                };
                FoundApp { path, view }
            })
        })
        .await
        .ok()
        .flatten()
    }

    /// `terminal_app`, also put in the state, so the UI shows what this Open found: an app found
    /// since the last look, or one that fails its check now, still gets its Terminal button,
    /// which the error names.
    async fn seen_terminal_app(&self, ade: Ade) -> Option<FoundApp> {
        let found = self.terminal_app(ade).await;
        let view = found.as_ref().map(|f| f.view.clone());
        self.update(|i| i.state.set_app(ade, view));
        found
    }

    /// The terminal ADE's own app, found and checked now. An error when it is gone or fails
    /// its check: the Open started in the app, so it does not turn to the terminal.
    async fn checked_terminal_app(&self, ade: Ade) -> Res<PathBuf> {
        match self.seen_terminal_app(ade).await {
            Some(f) if f.view.verified => Ok(f.path),
            Some(_) => Err(app_not_verified(ade)),
            None => Err(app_gone(ade)),
        }
    }

    /// Opens running or sleeping sandbox `id` in the terminal ADE's own app, which just passed
    /// its check (Herdr Desktop):
    /// 1. The sandbox wakes: the app's SSH connection does not wake it.
    /// 2. The app is checked again, since the wake can take minutes. The sandbox's background
    ///    token goes into its SSH host in the user's SSH config (`ssh_config::write_host`), as
    ///    for Orca and Paseo: the app stays connected by itself, so its connection must not keep
    ///    the sandbox awake.
    /// 3. The app's CLI (herdr-core) adds that host as one of its machines, by its alias, off
    ///    the async runtime. The token goes on no command line.
    /// 4. The app is checked again, since the CLI can run for minutes, and only the app that
    ///    passes is started, by its path. It then shows the machine's space, found or made.
    ///
    /// Without herdr-core, the app starts and offers to install it, and the sandbox gets a next
    /// step that says to Open again afterwards. A CLI that fails opens nothing, and the error
    /// says why. `connect`: as for `open_link`.
    async fn open_terminal_app(
        self: &Arc<Self>,
        ade: Ade,
        id: &str,
        account: u64,
        connect: bool,
    ) -> Res<()> {
        let name = app_name(ade);
        let (client, listed) = self
            .read_in(account, |i| {
                let listed = i
                    .data()
                    .machines
                    .iter()
                    .find(|m| m.id == id)
                    .map_or_else(|| id.to_string(), |m| m.name.clone());
                i.client().cloned().map(|c| (c, listed))
            })
            .flatten()
            .ok_or_else(account_changed)?;
        let m = sandbox::ensure_running(&client, id)
            .await
            .map_err(ErrorView::from)?;
        let title = if m.name.is_empty() { listed } else { m.name };
        let app = self.checked_terminal_app(ade).await?;
        let kind = Kind::Background;
        let t = ssh::token(
            &client,
            &self.token_store(account),
            id,
            kind,
            &self.gate(account),
        )
        .await
        .map_err(ErrorView::from)?;
        self.note_ordinary(kind, &t);
        // Written only while the account is current, so a sign-out leaves no token. The host
        // names the account, so other accounts' passes leave it alone.
        let user = self.read_in(account, |i| i.data().user()).flatten();
        let alias = guarded(&self.gate(account), || {
            ssh_config::write_host(&self.home, id, &title, &t, user)
        })
        .ok_or_else(account_changed)?
        .map_err(|e| {
            ErrorView::other(format!(
                "Could not add the sandbox to your SSH config: {e:#}"
            ))
        })?;
        let machines = self.machines.clone();
        let (at, host, machine_name, token) =
            (app.clone(), alias.clone(), title.clone(), t.token.clone());
        let added = tokio::task::spawn_blocking(move || {
            let login = MachineLogin {
                alias: &host,
                name: &machine_name,
                secret: &token,
            };
            machines(ade, &at, &login)
        })
        .await
        .unwrap_or_else(|_| MachineAdded::Failed("The CLI run stopped".into()));
        // The CLI ran, for minutes when it copied herdr-core to the sandbox: the app is found
        // and checked again before it starts.
        let app = self.checked_terminal_app(ade).await?;
        let machine = match added {
            MachineAdded::Ready(machine) => machine,
            MachineAdded::NoCore => {
                self.log(format!(
                    "{name}: herdr-core is not on this computer, so {name} offers to install it"
                ));
                let done = self
                    .read_in(account, |i| {
                        i.data().steps_done.contains(&(id.to_string(), ade))
                    })
                    .ok_or_else(account_changed)?;
                let shown = connect || !done;
                if shown {
                    let step = NextStepView {
                        sandbox_id: id.to_string(),
                        ade,
                        alias: Some(alias),
                        address: None,
                        seen: None,
                        kind: Some(StepKind::InstallCore),
                        repo: None,
                        came_in: None,
                    };
                    self.show_next_step(account, step, connect)?;
                }
                let opened = self.open_with(account, &app.to_string_lossy(), None);
                if opened.is_err() && shown {
                    self.drop_next_step(account, id, ade);
                }
                return opened;
            }
            MachineAdded::Failed(why) => {
                self.log(format!("{name}: could not add sandbox {id}: {why}"));
                return Err(app_failed(ade, "add the sandbox", &why));
            }
        };
        // herdr-core has the sandbox: the step that asked to install it is done.
        self.drop_next_step(account, id, ade);
        self.open_with(account, &app.to_string_lossy(), None)?;
        let spaces = self.spaces.clone();
        let (at, shown_as, token) = (app.clone(), machine.clone(), t.token.clone());
        let shown =
            tokio::task::spawn_blocking(move || spaces(ade, &at, &shown_as, &title, &token))
                .await
                .unwrap_or_else(|_| MachineShown::Failed("The CLI run stopped".into()));
        match shown {
            MachineShown::Shown { made } => {
                if made {
                    self.log(format!("{name}: made the space of sandbox {id}"));
                }
                Ok(())
            }
            MachineShown::Failed(why) => {
                self.log(format!("{name}: could not show sandbox {id}: {why}"));
                Err(app_failed(ade, "show the sandbox", &why))
            }
        }
    }

    /// Open Herdr in Terminal, from the sandbox's details: a terminal ADE (Herdr) opens in the
    /// user's terminal (`open_terminal_login`) even when its own app is on this computer, for
    /// a user who prefers the terminal or whose app failed. Only for a sandbox that has the
    /// ADE. Like any Open, it holds the popover, and one that fails holds nothing
    /// (`open_in_ade`).
    pub async fn open_ade_in_terminal(self: &Arc<Self>, id: &str, asked: Option<Ade>) -> Res<()> {
        let account = self.account_for_sandbox(id);
        let number = self.hold_for_open(account);
        let r = self.open_ade_in_terminal_now(id, asked).await;
        if r.is_err() {
            self.release_open(account, number);
        }
        let r = self.unless_deleted(account, Some(id), r);
        self.note_ade_error(account, &r);
        r
    }

    async fn open_ade_in_terminal_now(self: &Arc<Self>, id: &str, asked: Option<Ade>) -> Res<()> {
        let snapshot = self.signed_in_for_sandbox_with(id, |i| {
            let ade = asked.or_else(|| i.data().ade_of(id));
            (ade, ade.is_some_and(|a| i.data().ades_of(id).contains(&a)))
        });
        let (account, ade, has) = match snapshot {
            Ok((_, account, (ade, has))) => (account, ade, has),
            Err(e) => return self.settle(Err(e)),
        };
        let ade = match ade {
            Some(a) if matches!(a.open(), Open::Terminal(_)) => a,
            Some(a) => {
                return self.settle_in(account, Err(terminal_only(a)));
            }
            None => return self.settle_in(account, Err(unknown_ade())),
        };
        if !has {
            return self.settle_in(
                account,
                Err(ErrorView::other(format!(
                    "{} is not on this sandbox yet. Install it first.",
                    ade.name()
                ))),
            );
        }
        let out = self
            .act_on(account, id, self.open_terminal_login(ade, id, account))
            .await;
        if out.is_ok() {
            self.finish_claude_onboarding(ade, id, account);
        }
        out
    }

    /// Opens a terminal ADE (Herdr, Amp) on sandbox `id` in the user's terminal, with an SSH
    /// session that runs the ADE on the sandbox. The OpenSSH client is looked for first, then
    /// the sandbox wakes, since the SSH gateway refuses a paused one. The client is looked for
    /// again right before the token, since the wake can take minutes, and the one found then is
    /// the one that runs: its exact path goes to the terminal, never a bare `ssh` the terminal
    /// would look up. The token is the sandbox's ordinary one (`ade_token`), as for Open in
    /// Terminal, and goes to that client only, on its command line, never through the SSH host
    /// Orca and Paseo use. A host or token that is not plain opens nothing
    /// (`ssh::terminal_args`).
    async fn open_terminal_login(self: &Arc<Self>, ade: Ade, id: &str, account: u64) -> Res<()> {
        let Open::Terminal(t) = ade.open() else {
            return Err(ErrorView::other(format!(
                "{} does not open in a terminal",
                ade.name()
            )));
        };
        self.check_app_first(ade).await?;
        let client = self
            .read_in(account, |i| i.client().cloned())
            .flatten()
            .ok_or_else(account_changed)?;
        sandbox::ensure_running(&client, id)
            .await
            .map_err(ErrorView::from)?;
        let ssh_client = self.checked_app(ade).await?;
        let tok = self.ade_token(ade, &client, id, account).await?;
        let args = ssh::terminal_args(&tok, t.command).map_err(ErrorView::other)?;
        guarded(&self.gate(account), || (self.terminal)(&ssh_client, &args))
            .ok_or_else(account_changed)?
            .map_err(ErrorView::other)
    }

    /// Makes a new pairing link for a connected sandbox and opens it. Like Open, it makes none
    /// when the sandbox's old setup would refuse the pairing and could not be brought up to date.
    pub async fn pair_again(self: &Arc<Self>, id: &str, ade: Option<Ade>) -> Res<()> {
        let account = self.account_for_sandbox(id);
        let r = self.pair_again_now(id, ade).await;
        let r = self.unless_deleted(account, Some(id), r);
        self.note_ade_error(account, &r);
        r
    }

    async fn pair_again_now(self: &Arc<Self>, id: &str, ade: Option<Ade>) -> Res<()> {
        let (client, account) = self.signed_in_for_sandbox(id)?;
        let linked = std::sync::atomic::AtomicBool::new(false);
        let r = async {
            let ade = self.ade_for(id, ade)?;
            // Like Open: a sandbox whose old setup would refuse this pairing is synced first,
            // and gets no link when that could not bring its setup up to date.
            let desktop = self.read_in(account, |i| i.sync_version(ade)).flatten();
            let link = if let Some(hub) = self.t3_proxy_for(ade, id, desktop.as_deref()).await {
                // T3 Code pairs with the sandbox's local proxy. The proxy pairs with
                // T3 there with DPoP, which needs the current setup just as T3 Code would: the
                // same sync first, the same errors.
                connect::ready_for_pairing_again(&client, ade, id, desktop.as_deref(), |v, out| {
                    self.record_sync(id, v, out, account)
                })
                .await
                .map_err(ErrorView::from)?;
                let link = self.proxy_pair_link(&hub, &client, id, account).await?;
                if self.offer_t3_switch(&hub, id, account).await {
                    return Ok(());
                }
                link
            } else {
                let link = connect::pair_again(&client, ade, id, desktop.as_deref(), |v, out| {
                    self.record_sync(id, v, out, account)
                })
                .await
                .map_err(ErrorView::from)?;
                self.t3_paired_directly(ade, id).await;
                link
            };
            linked.store(true, std::sync::atomic::Ordering::SeqCst);
            self.open_for(account, &link)
        };
        let out = self.act_on(account, id, r).await;
        if linked.load(std::sync::atomic::Ordering::SeqCst) {
            // After `act`, which clears the error: a failed save stays visible.
            self.remember(id, account).await;
        }
        out
    }

    /// Shows the T3 switch guide instead of opening the proxy's pairing link, when T3 Code most
    /// likely saved sandbox `id` with its published port: InstaADE paired it from this computer
    /// before (`connected`), yet T3 Code never paired with its proxy (`Hub::switch_guide`). That
    /// pairing was then a direct one, and T3 Code refuses a pairing link for an environment it
    /// saved under another address. True when the guide shows.
    async fn offer_t3_switch(&self, hub: &t3proxy::Hub, id: &str, account: u64) -> bool {
        let Some(guide) = hub.switch_guide(id).await else {
            return false;
        };
        self.update_in(account, |i| {
            if !i.data().connected.contains(id) {
                return false;
            }
            let name = i
                .state()
                .sandboxes
                .iter()
                .find(|s| s.id == id)
                .map_or_else(|| id.to_string(), |s| s.name.clone());
            i.state_mut().t3_switch = Some(T3SwitchView {
                id: id.to_string(),
                name,
                old_address: guide.old_address,
                new_address: guide.new_address,
            });
            true
        }) == Some(true)
    }

    /// Copies a new pairing URL of sandbox `id`'s T3 proxy, which T3 Code's Add route takes.
    /// Like Paradev's address, it is cleared from the clipboard a minute later.
    pub async fn copy_t3_switch_url(self: &Arc<Self>, id: &str) -> Res<()> {
        let (_, account) = self.signed_in_for_sandbox(id)?;
        let hub = self
            .t3_proxy
            .get()
            .map(|(hub, _)| hub.clone())
            .ok_or_else(|| ErrorView::other("The T3 proxy is off."))?;
        let url = hub.pairing_url(id).await.ok_or_else(|| {
            ErrorView::other(
                "The T3 proxy of this sandbox is not running. Use Open in T3 Code again.",
            )
        })?;
        let core = self.clone();
        tokio::task::spawn_blocking(move || {
            guarded(&core.gate(account), || core.clipboard.copy(&url))
        })
        .await
        .map_err(|e| ErrorView::other(e.to_string()))?
        .ok_or_else(account_changed)?
        .map_err(ErrorView::other)
    }

    /// Closes the T3 switch guide of sandbox `id`. `done`: the user finished it or turned it
    /// off, so it is not offered again for this sandbox.
    pub async fn close_t3_switch(&self, id: &str, done: bool) {
        if done && let Some((hub, _)) = self.t3_proxy.get() {
            hub.finish_switch_guide(id).await;
        }
        self.update(|i| {
            if i.state.t3_switch.as_ref().is_some_and(|g| g.id == id) {
                i.state.t3_switch = None;
            }
        });
    }

    // ---- next steps ----

    /// Puts `step` on its sandbox, in place of the one it had there in the same ADE, for a flow
    /// that began under `account`. It stays until the user clicks Done (`dismiss_next_step`),
    /// the sandbox goes or the account changes. An error when the account changed: nothing
    /// shows then.
    ///
    /// `connect`: the step comes with an Install, a Reconnect or a create, which the user
    /// started and may have left for another window while it ran. The step then holds the
    /// popover (`holds_popover`), and a hidden popover shows, without taking the focus, so the
    /// step is in sight without a hunt for the icon and the user's typing stays where it is. A
    /// plain Open's step neither shows nor holds it: the Open itself holds the popover
    /// (`open_in_ade`).
    fn show_next_step(&self, account: u64, step: NextStepView, connect: bool) -> Res<()> {
        let hold = self
            .update_in(account, |i| {
                let key = (step.sandbox_id.clone(), step.ade);
                i.data_mut().steps_done.remove(&key);
                let old = i.state().next_steps.iter().find(|s| s.is(&key.0, key.1));
                let seen = old.and_then(|s| s.seen);
                let repo = i
                    .data()
                    .repos
                    .get(&key.0)
                    .filter(|r| {
                        step.kind == Some(StepKind::AddRepo) && r.status != RepoStatus::Failed
                    })
                    .cloned();
                let came_in = i.inner.picked;
                i.state_mut().next_steps.retain(|s| !s.is(&key.0, key.1));
                i.state_mut().next_steps.push(NextStepView {
                    seen,
                    repo,
                    came_in,
                    ..step
                });
                let hold = connect && i.shows_step(&key.0, key.1) && i.in_view(&key.0);
                if hold {
                    i.data_mut().steps_holding.insert(key);
                } else {
                    i.data_mut().steps_holding.remove(&key);
                }
                hold
            })
            .ok_or_else(account_changed)?;
        if let Some(show) = self.show_popover.get().filter(|_| hold) {
            show();
        }
        Ok(())
    }

    /// Takes the next step in `ade` off sandbox `id`, for a flow that began under `account`:
    /// the step is done (Paradev's host runs), or its app did not start.
    fn drop_next_step(&self, account: u64, id: &str, ade: Ade) {
        self.update_in(account, |i| {
            i.state_mut().next_steps.retain(|s| !s.is(id, ade));
            i.data_mut().steps_holding.remove(&(id.to_string(), ade));
        });
    }

    /// Done on the next step in `ade` on sandbox `id`.
    pub fn dismiss_next_step(&self, id: &str, ade: Ade) -> bool {
        self.update(|i| {
            let Some(kind) = i
                .state
                .next_steps
                .iter()
                .find(|s| s.is(id, ade))
                .map(|s| s.kind)
            else {
                return false;
            };
            let key = (id.to_string(), ade);
            i.state.next_steps.retain(|s| !s.is(id, ade));
            let update_data = |d: &mut Data, insert_done: bool| {
                d.steps_holding.remove(&key);
                if insert_done {
                    d.steps_done.insert(key.clone());
                }
                d.repos.remove(id);
                if kind == Some(StepKind::AddRepo)
                    && let Some(Github::SignedIn { just, .. }) = d.github.get_mut(id)
                {
                    *just = None;
                }
            };
            if i.slots.is_empty() {
                update_data(&mut i.draft, true);
            } else {
                let target_idx = i.active_slot_index_for_sandbox(id).ok();
                for (idx, slot) in i.slots.iter_mut().enumerate() {
                    let is_owner = target_idx == Some(idx)
                        || slot.data.machines.iter().any(|m| m.id == id)
                        || slot.data.repos.contains_key(id)
                        || slot.data.steps_holding.contains(&key);
                    update_data(&mut slot.data, is_owner);
                }
            }
            i.github_views();
            true
        })
    }

    /// Done on the next step in `ade` on sandbox `id` (`dismiss_next_step`).
    pub async fn done_next_step(self: &Arc<Self>, id: &str, ade: Ade) -> Res<()> {
        let account = self.account_for_step(id, ade);
        if !self.dismiss_next_step(id, ade) {
            return Ok(());
        }
        match self.save_step_done(account, id, ade).await {
            Ok(()) => Ok(()),
            // Done holds for this run all the same.
            Err(e) => self.settle_in(account, Err(e)),
        }
    }

    /// Brings the saved Done of the next step in `ade` on sandbox `id` in line with this run's
    /// (`steps_done`), for an SSH host ADE (Orca, Paseo): kept after Done, forgotten once an
    /// Install, a Reconnect or a create showed the step again (`show_next_step`). Each save
    /// reads this run's Done when its turn comes, one save at a time (`steps_saving`), so the
    /// settings end as the last change left it, also when the user clicks Done on a step while
    /// a Reconnect's save waits. Nothing without the settings or a known user, and nothing for
    /// another ADE.
    async fn save_step_done(self: &Arc<Self>, account: u64, id: &str, ade: Ade) -> Res<()> {
        let Some(store) = self.settings.get().cloned() else {
            return Ok(());
        };
        if !matches!(ade.open(), Open::SshHost(_)) {
            return Ok(());
        }
        let _turn = self.steps_saving.lock().await;
        let key = (id.to_string(), ade);
        let Some((Some(user), done)) = self.read_in(account, |i| {
            (i.data().user(), i.data().steps_done.contains(&key))
        }) else {
            return Ok(());
        };
        let (core, sid) = (self.clone(), id.to_string());
        let r = tokio::task::spawn_blocking(move || {
            let gate = core.gate(account);
            if done {
                store.add_step_done(user, &sid, ade, &gate)
            } else {
                store.remove_step_done(user, &sid, ade, &gate)
            }
        })
        .await;
        let err = match r {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(e)) => e,
            Err(e) => e.to_string(),
        };
        Err(ErrorView::other(format!(
            "Could not save Done on the next step: {err}"
        )))
    }

    /// Reads which next steps the user clicked Done on (`done_next_step`), and drops those of
    /// sandboxes that `listed`, the account's whole machine list, no longer has. Only the
    /// account's first full refresh brings them into `steps_done`: from then on this run's
    /// Dones count, so a later refresh never brings back a Done that an Install or Reconnect
    /// took off before its save. Only in the app (`set_settings`). Settings that cannot be read
    /// keep what this run knows, and go to the log.
    async fn load_steps_done(self: &Arc<Self>, listed: &Listed) {
        let Some(store) = self.settings.get().cloned() else {
            return;
        };
        let account = listed.account;
        let Some(Some(user)) = self.read_in(account, |i| i.data().user()) else {
            return;
        };
        let (core, ids) = (self.clone(), listed.ids.clone());
        let r = tokio::task::spawn_blocking(move || {
            store.prune_steps_done(user, &ids, &core.gate(account))
        })
        .await;
        let saved = match r {
            Ok(Ok(saved)) => saved,
            Ok(Err(e)) => return self.log(format!("Next steps done: {e}")),
            Err(e) => return self.log(format!("Next steps done: {e}")),
        };
        self.update_in(account, |i| {
            i.data_mut()
                .steps_done
                .retain(|(id, _)| listed.ids.contains(id));
            if !i.data().steps_done_loaded {
                i.data_mut().steps_done.extend(saved);
                i.data_mut().steps_done_loaded = true;
            }
        });
    }

    /// Follows the user through the next step in `ade` on sandbox `id`, for an ADE whose app
    /// can say what it knows of the host (Orca): the step's `seen` is the app's last answer.
    /// The watch checks the app again first (`checked_app`) and asks only the app that passes,
    /// every `watch_every`, which costs the sandbox nothing. It ends, and the step is followed
    /// no more (`seen` None):
    /// - when the check fails, or the app cannot be asked (`HostSeen::CannotSay`), at once or
    ///   later, so a step never looks followed when it is not;
    /// - when the app does not answer yet (`HostSeen::NotRunning`: it starts, or the user quit
    ///   it) for `watch_grace`;
    /// - after `watch_for` while the popover shows.
    ///
    /// Once the app has a project ready on the host (`HostSeen::Ready`), every step is done, and
    /// the watch ends with that answer. It ends too when the step goes, the account changes or
    /// a newer watch of the step starts,
    /// such as for a new step from a Reconnect, which then has a whole `watch_for` again.
    fn watch_host(self: &Arc<Self>, account: u64, id: &str, ade: Ade) {
        if !matches!(ade.open(), Open::SshHost(h) if h.watch.is_some()) {
            return;
        }
        let key = (id.to_string(), ade);
        let number = self
            .watches
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let started = self.update_in(account, |i| {
            i.data_mut().step_watches.insert(key.clone(), number);
        });
        if started.is_none() {
            return;
        }
        let core = self.clone();
        tokio::spawn(async move {
            let app = core.checked_app(ade).await.ok();
            // How long the watch asked while the popover showed: only that time counts.
            let mut shown_for = Duration::ZERO;
            // Since when the app has not answered.
            let mut silent: Option<Instant> = None;
            while let Some(alias) = core.watched_alias(account, &key, number) {
                let Some(app) = app.as_ref() else {
                    core.set_seen(account, &key, number, None);
                    break;
                };
                // Nobody sees the ticks while the popover is hidden: Orca is asked again once
                // it shows, and an app that did not answer before gets its grace again. This
                // comes before the time is up, so hiding the popover never ends the watch.
                if !core.popover_shown.get().is_some_and(|shown| shown()) {
                    silent = None;
                    tokio::time::sleep(core.watch_every).await;
                    continue;
                }
                if shown_for >= core.watch_for {
                    core.set_seen(account, &key, number, None);
                    break;
                }
                shown_for += core.watch_every;
                match core.ask_host(ade, app, &alias).await {
                    HostSeen::CannotSay => {
                        core.set_seen(account, &key, number, None);
                        break;
                    }
                    HostSeen::NotRunning => {
                        if silent.get_or_insert_with(Instant::now).elapsed() >= core.watch_grace {
                            core.set_seen(account, &key, number, None);
                            break;
                        }
                    }
                    answer => {
                        silent = None;
                        core.set_seen(account, &key, number, Some(answer));
                        if answer == HostSeen::Ready {
                            break;
                        }
                    }
                }
                tokio::time::sleep(core.watch_every).await;
            }
            core.update_in(account, |i| {
                if i.data().step_watches.get(&key) == Some(&number) {
                    i.data_mut().step_watches.remove(&key);
                }
            });
        });
    }

    /// Has an SSH host ADE's app show the sandbox's own session once an Open started it
    /// (`ade::SshHost::session`, Rex), on the host at the address of the Open's step `step`, by
    /// the sandbox's name `name`, with `secret`, the token in the host, kept out of the log.
    /// Open never waits for it, and one runs at a time for a sandbox and ADE. What the app did
    /// shows in the sandbox's step:
    /// - it shows the session: the app has the host, so a step that shows is done, as after
    ///   Done;
    /// - it takes no requests (`SessionShown::NotAllowed`): a step that shows says how to allow
    ///   them (`StepKind::AllowControl`);
    /// - it does not list the host (`SessionShown::AddHost`): it shows its form to add one, and
    ///   the step shows, also after a Done, and says to paste the copied address there
    ///   (`StepKind::AddHostShown`). A step that held the popover, as one of an Install or a
    ///   Reconnect does, still holds it.
    ///
    /// Anything else goes to the log only.
    fn show_session(
        self: &Arc<Self>,
        account: u64,
        step: NextStepView,
        app: PathBuf,
        name: String,
        secret: String,
    ) {
        let Some(address) = step.address.clone() else {
            return;
        };
        let (id, ade) = (step.sandbox_id.clone(), step.ade);
        let key = (id.clone(), ade);
        let mut showing = self.showing.lock().unwrap_or_else(PoisonError::into_inner);
        if !showing.insert(key.clone()) {
            return;
        }
        drop(showing);
        let core = self.clone();
        tokio::spawn(async move {
            let shower = core.shower.clone();
            let shown =
                tokio::task::spawn_blocking(move || shower(ade, &app, &address, &name, &secret))
                    .await
                    .unwrap_or_else(|_| SessionShown::Failed("The CLI run stopped".into()));
            let what = ade.name();
            match shown {
                SessionShown::Shown { created } => {
                    let made = if created { ", made just now" } else { "" };
                    core.log(format!("{what}: showed the session of sandbox {id}{made}"));
                    let done = core.update_in(account, |i| {
                        let had = i.state().next_steps.iter().any(|s| s.is(&id, ade));
                        if had {
                            i.state_mut().next_steps.retain(|s| !s.is(&id, ade));
                            i.data_mut().steps_holding.remove(&key);
                            i.data_mut().steps_done.insert(key.clone());
                        }
                        had
                    });
                    if done == Some(true)
                        && let Err(e) = core.save_step_done(account, &id, ade).await
                    {
                        core.log(e.message);
                    }
                }
                SessionShown::NotAllowed => {
                    core.log(format!(
                        "{what}: takes no requests, so it did not show the session of sandbox {id}"
                    ));
                    core.update_in(account, |i| {
                        let step = i.state_mut().next_steps.iter_mut().find(|s| s.is(&id, ade));
                        if let Some(s) = step {
                            s.kind = Some(StepKind::AllowControl);
                        }
                    });
                }
                SessionShown::AddHost => {
                    core.log(format!(
                        "{what}: does not list sandbox {id}, so it shows Add Host"
                    ));
                    let step = NextStepView {
                        kind: Some(StepKind::AddHostShown),
                        ..step
                    };
                    // Not for a sandbox deleted meanwhile. A step that holds the popover, as
                    // one of an Install or a Reconnect does, keeps the hold: Rex's form takes
                    // the focus now. A plain Open's step gets none, as the Open holds it.
                    let now = core.read_in(account, |i| {
                        let listed = i.data().machines.iter().any(|m| m.id == id)
                            && !i.data().deleted.contains(&id);
                        (listed, i.data().steps_holding.contains(&key))
                    });
                    // Any saved Done goes, as the step shows again.
                    if let Some((true, held)) = now
                        && core.show_next_step(account, step, held).is_ok()
                        && let Err(e) = core.save_step_done(account, &id, ade).await
                    {
                        core.log(e.message);
                    }
                }
                SessionShown::NotTried(why) => core.log(format!(
                    "{what}: did not ask for the session of sandbox {id}: {why}"
                )),
                SessionShown::Failed(why) => core.log(format!(
                    "{what}: could not show the session of sandbox {id}: {why}"
                )),
            }
            core.showing
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&key);
        });
    }

    /// The host alias of the next step `key` while the watch `number` still follows it.
    fn watched_alias(&self, account: u64, key: &(String, Ade), number: u64) -> Option<String> {
        self.read_in(account, |i| {
            let current = i.data().step_watches.get(key) == Some(&number);
            let step = i.state().next_steps.iter().find(|s| s.is(&key.0, key.1));
            step.filter(|_| current).and_then(|s| s.alias.clone())
        })
        .flatten()
    }

    /// What the ADE's app at `app` says about the host `alias` now, read off the async runtime.
    async fn ask_host(&self, ade: Ade, app: &Path, alias: &str) -> HostSeen {
        let (seer, app, alias) = (self.seer.clone(), app.to_path_buf(), alias.to_string());
        tokio::task::spawn_blocking(move || seer(ade, &app, &alias))
            .await
            .unwrap_or(HostSeen::CannotSay)
    }

    /// Sets what the watch `number` learned on its next step `key`. The state goes out only
    /// when it changed, not at every look.
    fn set_seen(&self, account: u64, key: &(String, Ade), number: u64, seen: Option<HostSeen>) {
        let changed = {
            let mut i = self.lock();
            let slot_watch = i
                .slot_index_for_account(account)
                .map_or(&i.draft, |idx| &i.slots[idx].data)
                .step_watches
                .get(key)
                .copied();
            let current = i.accepts(account) && slot_watch == Some(number);
            let step = i.state.next_steps.iter_mut().find(|s| s.is(&key.0, key.1));
            match step.filter(|s| current && s.seen != seen) {
                Some(s) => {
                    s.seen = seen;
                    Some(i.state.clone())
                }
                None => None,
            }
        };
        if let Some(state) = changed {
            (self.emit)(&state);
        }
    }

    /// Sets how the app shows a hidden popover without the focus. Once, at startup.
    pub fn set_show_popover(&self, show: Arc<dyn Fn() + Send + Sync>) {
        let _ = self.show_popover.set(show);
    }

    /// Sets how the app reads whether the popover shows now. Once, at startup.
    pub fn set_popover_shown(&self, shown: Arc<dyn Fn() -> bool + Send + Sync>) {
        let _ = self.popover_shown.set(shown);
    }

    /// Whether the popover stays when it loses focus: an Open holds it, a step that holds it
    /// still shows on a sandbox of the list, or a GitHub sign-in offer or sign-in that holds it
    /// still shows.
    pub fn holds_popover(&self) -> bool {
        let i = self.lock();
        let shows = |(id, ade): &(String, Ade)| {
            i.state.next_steps.iter().any(|s| s.is(id, *ade))
                && i.state.sandboxes.iter().any(|m| &m.id == id)
        };
        let held_in = |d: &Data| {
            !d.open_holds.is_empty()
                || d.steps_holding.iter().any(shows)
                || d.github_holding
                    .iter()
                    .any(|id| i.offers_github(id) || i.signs_in_github(id))
        };
        held_in(&i.draft) || i.slots.iter().any(|s| !s.expired && held_in(&s.data))
    }

    /// The user hid the popover, or clicked the menu bar icon: from now on it hides again when
    /// it loses focus. The steps and GitHub offers stay on their sandboxes.
    pub fn release_popover(&self) {
        let mut i = self.lock();
        i.draft.steps_holding.clear();
        i.draft.github_holding.clear();
        i.draft.open_holds.clear();
        for slot in &mut i.slots {
            slot.data.steps_holding.clear();
            slot.data.github_holding.clear();
            slot.data.open_holds.clear();
        }
    }

    /// The popover's screen changed and shows `shown` of the next steps and GitHub offers: one
    /// it does not show holds the popover no more, and one that comes later holds it only if
    /// it shows.
    pub fn set_screen(&self, shown: StepsShown) {
        let mut i = self.lock();
        i.draft.github_holding.retain(|id| shown.show(id));
        for slot in &mut i.slots {
            slot.data.github_holding.retain(|id| shown.show(id));
        }
        i.steps_shown = shown;
        i.release_hidden_steps();
    }

    /// The popover's switcher picks `ade` (None: No ADE). A step shows only in its own ADE and
    /// in the pick it came in, so a step another pick hides holds the popover no more, also
    /// once its ADE is picked again. It stays on its sandbox, and its watch goes on. GitHub's
    /// offers belong to no ADE, so a pick leaves their holds.
    pub fn set_picked(&self, ade: Option<Ade>) {
        let mut i = self.lock();
        i.picked = ade;
        i.release_hidden_steps();
    }

    /// Whether the next step in `ade` on sandbox `id` is there and shows in the switcher's pick,
    /// on whatever screen.
    pub fn step_in_pick(&self, id: &str, ade: Ade) -> bool {
        let i = self.lock();
        i.state
            .next_steps
            .iter()
            .any(|s| s.is(id, ade) && s.shows_in(i.picked))
    }

    /// Adds the sandbox to the set the user connected from this computer, on disk and in
    /// the state. Without a known user it stays in memory until the account loads.
    /// Nothing changes, in memory or on disk, once the account changed since `account`.
    async fn remember(self: &Arc<Self>, id: &str, account: u64) {
        let user = self.update_in(account, |i| {
            i.data_mut().connected.insert(id.to_string());
            i.rebuild();
            i.data().user()
        });
        let Some(Some(user)) = user else { return };
        let (store, core, id) = (self.connected.clone(), self.clone(), id.to_string());
        let r =
            tokio::task::spawn_blocking(move || store.add(user, &id, &core.gate(account))).await;
        self.report_store(r, account);
    }

    /// Removes the sandbox from the set the user connected from this computer.
    /// Nothing changes, in memory or on disk, once the account changed since `account`.
    async fn forget(self: &Arc<Self>, id: &str, account: u64) {
        let user = self.update_in(account, |i| {
            i.data_mut().connected.remove(id);
            i.rebuild();
            i.data().user()
        });
        let Some(Some(user)) = user else { return };
        let (store, core, id) = (self.connected.clone(), self.clone(), id.to_string());
        let r =
            tokio::task::spawn_blocking(move || store.remove(user, &id, &core.gate(account))).await;
        self.report_store(r, account);
    }

    /// Shows a failed connected-list change, only to the account it was made for.
    fn report_store(&self, r: Result<Result<(), String>, tokio::task::JoinError>, account: u64) {
        let err = match r {
            Ok(Ok(())) => return,
            Ok(Err(e)) => e,
            Err(e) => e.to_string(),
        };
        self.update_in(account, |i| {
            i.state_mut().error = Some(ErrorView::other(format!(
                "Could not save the sandboxes connected from this computer: {err}"
            )));
        });
    }

    fn begin_progress(
        &self,
        kind: &str,
        step: &str,
        machine_id: Option<String>,
        ade: Option<Ade>,
        account: u64,
    ) {
        self.update_in(account, |i| {
            i.inner.progress_slot = i.slot_id().map(str::to_string);
            i.state_mut().error = None;
            i.state_mut().progress = Some(ProgressView {
                kind: kind.to_string(),
                step: step.to_string(),
                machine_id,
                ade,
                error: None,
            });
        });
    }

    /// Moves the progress on. A progress that was dismissed or pruned stays gone.
    fn progress_cb(&self, account: u64) -> impl Fn(Step) + '_ {
        move |step| {
            self.update_in(account, |i| {
                if let Some(p) = &i.state().progress {
                    let next = progress_after(p, &step);
                    i.state_mut().progress = Some(next);
                }
            });
        }
    }

    /// The × on a failed progress.
    pub fn dismiss_progress(&self) {
        self.update(Inner::clear_progress);
    }

    /// Shows the result of a create with no ADE.
    async fn finish_create(
        self: &Arc<Self>,
        r: Result<String, SandboxError>,
        id: Option<&str>,
        account: u64,
    ) -> Res<()> {
        if !self.has_account(account) {
            return Ok(());
        }
        let made = r.as_ref().ok().cloned();
        let r = r.map(drop).map_err(ErrorView::from);
        if let (Err(_), Some(id)) = (&r, id)
            && self.deleted_here(account, id).await
        {
            return r;
        }
        self.update_in(account, |i| i.clear_progress());
        let out = self.settle_in(account, r);
        if self.has_account(account) {
            self.refresh_and_sync(false).await;
            if let Some(id) = made {
                self.check_github_after_flow(&id, account);
            }
        }
        out
    }

    /// Shows the result of a create or connect that began under `account`, and opens the ADE.
    async fn finish_connect(
        self: &Arc<Self>,
        ade: Ade,
        id: Option<&str>,
        r: Result<Connected, SandboxError>,
        version: &str,
        account: u64,
        in_app: bool,
    ) -> Res<()> {
        if !self.has_account(account) {
            return Ok(());
        }
        self.step("finish");
        let made = r.as_ref().ok().map(|c| c.machine_id.clone());
        let out = match r {
            Ok(c) => {
                let adds = c.link.is_none() && matches!(ade.open(), Open::Host(_));
                self.update_in(account, |i| {
                    if !adds {
                        i.state_mut().progress = None;
                        i.inner.progress_slot = None;
                    }
                    if let Some(v) = &c.version {
                        i.data_mut().set_version(&c.machine_id, v);
                        if c.update_pending {
                            i.data_mut().update_pending.insert(c.machine_id.clone());
                        } else if v != version {
                            i.data_mut().desktop_behind.insert(c.machine_id.clone());
                        }
                    }
                    i.rebuild();
                });
                let opened = match &c.link {
                    _ if matches!(ade.open(), Open::Host(_)) => {
                        let host = c
                            .link
                            .clone()
                            .zip(c.host_id.clone())
                            .map(|(link, host_id)| connect::RunningHost { link, host_id });
                        self.open_host(ade, &c.machine_id, host, account, true)
                            .await
                    }
                    _ if matches!(ade.open(), Open::Terminal(_)) && in_app => {
                        self.open_terminal_app(ade, &c.machine_id, account, true)
                            .await
                    }
                    _ if matches!(ade.open(), Open::Terminal(_)) => {
                        self.open_terminal_login(ade, &c.machine_id, account).await
                    }
                    Some(link) => {
                        match self.t3_proxy_for(ade, &c.machine_id, Some(version)).await {
                            Some(hub) => match self.client_for_account(account) {
                                Some(client) => {
                                    let paired_before = self
                                        .read_in(account, |i| {
                                            i.data().connected.contains(&c.machine_id)
                                        })
                                        .unwrap_or(true);
                                    let link = self
                                        .proxy_pair_link(&hub, &client, &c.machine_id, account)
                                        .await;
                                    if !paired_before {
                                        hub.finish_switch_guide(&c.machine_id).await;
                                    }
                                    link.and_then(|l| self.open_for(account, &l))
                                }
                                None => Err(not_signed_in()),
                            },
                            None => {
                                self.t3_paired_directly(ade, &c.machine_id).await;
                                self.open_for(account, link)
                            }
                        }
                    }
                    None => self.open_link(ade, &c.machine_id, account, true).await,
                };
                if opened.is_err() && self.deleted_here(account, &c.machine_id).await {
                    return opened;
                }
                if adds {
                    self.update_in(account, |i| {
                        i.state_mut().progress = None;
                        i.inner.progress_slot = None;
                    });
                }
                let out = self.settle_in(account, opened);
                if out.is_ok() {
                    self.finish_claude_onboarding(ade, &c.machine_id, account);
                }
                if matches!(ade.open(), Open::Pair(_)) {
                    self.remember(&c.machine_id, account).await;
                }
                if let Err(e) = self.save_step_done(account, &c.machine_id, ade).await {
                    self.log(e.message.clone());
                    if out.is_ok() {
                        self.update_in(account, |i| i.state_mut().error = Some(e));
                    }
                }
                out
            }
            Err(e) => {
                let view = ErrorView::from(e);
                if let Some(id) = id
                    && self.deleted_here(account, id).await
                {
                    return Err(view);
                }
                self.update_in(account, |i| {
                    let next = fail_progress(i.state().progress.as_ref(), &view);
                    i.state_mut().progress = next;
                });
                self.settle_in(account, Err(view))
            }
        };
        if self.has_account(account) {
            self.refresh_and_sync(false).await;
            if let Some(id) = made {
                self.check_github_after_flow(&id, account);
            }
        }
        out
    }

    /// Runs a sandbox action of `account`, then refreshes machines.
    async fn act<T>(
        self: &Arc<Self>,
        account: u64,
        f: impl std::future::Future<Output = Res<T>>,
    ) -> Res<T> {
        let r = f.await;
        let out = self.settle_in(account, r);
        if self.has_account(account) {
            self.refresh_and_sync(false).await;
        }
        out
    }

    /// `act` for a flow of sandbox `id` in an ADE, such as an Open. When this app deleted the
    /// sandbox meanwhile, the flow's error shows nowhere and is only returned
    /// (`deleted_here`): the delete refreshed the list.
    async fn act_on(
        self: &Arc<Self>,
        account: u64,
        id: &str,
        f: impl std::future::Future<Output = Res<()>>,
    ) -> Res<()> {
        let r = f.await;
        if r.is_err() && self.deleted_here(account, id).await {
            return r;
        }
        self.act(account, std::future::ready(r)).await
    }

    pub async fn pause(self: &Arc<Self>, id: &str) -> Res<()> {
        let (client, account) = self.signed_in_for_sandbox(id)?;
        self.act(account, async {
            lifecycle::pause(&client, id).await.map_err(ErrorView::from)
        })
        .await
    }

    /// Wakes the sandbox. A connected one also gets its ADE brought in step with the desktop:
    /// the one that keeps in step (T3), whatever other ADEs it has.
    pub async fn resume(self: &Arc<Self>, id: &str) -> Res<()> {
        // Only a sandbox connected from this computer, to an ADE this build knows, gets its
        // ADE synced after a resume.
        let (client, account, sync) = self.signed_in_for_sandbox_with(id, |i| {
            let ade = i
                .data()
                .pinned_ade_of(id)
                .filter(|_| i.data().connected.contains(id))?;
            i.sync_version(ade).map(|v| (ade, v))
        })?;
        let r = async {
            match &sync {
                Some((ade, v)) => {
                    let o = lifecycle::resume(&client, *ade, id, v)
                        .await
                        .map_err(ErrorView::from)?;
                    if let Some(o) = o {
                        self.record_sync(id, v, Some(&o), account);
                    }
                    Ok(())
                }
                None => sandbox::ensure_running(&client, id)
                    .await
                    .map(|_| ())
                    .map_err(ErrorView::from),
            }
        };
        self.act(account, r).await
    }

    /// Deletes the sandbox. A flow of it whose error comes meanwhile, such as an ADE's setup
    /// whose connection the delete cuts, waits for the delete to end, and shows its error only
    /// when the sandbox is still there (`deleted_here`).
    pub async fn delete(self: &Arc<Self>, id: &str) -> Res<()> {
        let (client, account) = self.signed_in_for_sandbox(id)?;
        self.update_in(account, |i| {
            *i.data_mut().deleting.entry(id.to_string()).or_default() += 1;
        });
        let r = self
            .act(account, async {
                lifecycle::delete(&client, id)
                    .await
                    .map_err(ErrorView::from)
            })
            .await;
        self.update_in(account, |i| {
            if let Some(n) = i.data_mut().deleting.get_mut(id) {
                *n -= 1;
                if *n == 0 {
                    i.data_mut().deleting.remove(id);
                }
            }
            if r.is_ok() {
                i.data_mut().deleted.insert(id.to_string());
            }
        });
        // The flows that wait for it look again.
        self.deletes_ended.send_modify(|n| *n = n.wrapping_add(1));
        if r.is_ok() {
            self.update_in(account, |i| {
                let d = i.data_mut();
                d.ade_versions.remove(id);
                d.update_pending.remove(id);
                d.desktop_behind.remove(id);
                d.open_probes.retain(|(m, _), _| m != id);
                d.steps_done.retain(|(m, _)| m != id);
                d.steps_holding.retain(|(m, _)| m != id);
                d.github.remove(id);
                d.github_holding.remove(id);
                i.state_mut().next_steps.retain(|s| s.sandbox_id != id);
                let of_this = i.state().progress.as_ref().map(|p| p.machine_id.as_deref());
                if of_this == Some(Some(id)) {
                    i.clear_progress();
                }
                i.rebuild();
            });
            self.forget(id, account).await;
            // Its SSH host (Orca, Paseo) goes too.
            let (home, gone) = (self.home.clone(), id.to_string());
            match tokio::task::spawn_blocking(move || ssh_config::remove_host(&home, &gone)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => self.log(format!(
                    "SSH host of sandbox {id}: could not remove it: {e:#}"
                )),
                Err(e) => self.log(format!(
                    "SSH host of sandbox {id}: could not remove it: {e}"
                )),
            }
        }
        r
    }

    pub async fn resize(self: &Arc<Self>, id: &str, vcpus: u32, mem_mib: u32) -> Res<()> {
        let (client, account) = self.signed_in_for_sandbox(id)?;
        self.act(account, async {
            lifecycle::resize(&client, id, vcpus, mem_mib)
                .await
                .map_err(ErrorView::from)
        })
        .await
    }

    pub async fn set_auto_sleep(self: &Arc<Self>, id: &str, seconds: i64) -> Res<()> {
        let (client, account) = self.signed_in_for_sandbox(id)?;
        self.act(account, async {
            lifecycle::set_auto_sleep(&client, id, seconds)
                .await
                .map_err(ErrorView::from)
        })
        .await
    }

    // ---- Amp orbs ----

    /// The selected workspace as Amp orbs see it now: the client, the account, the workspace,
    /// whether its plan has always-on sandboxes, and the sizes it allows.
    #[allow(clippy::type_complexity)]
    fn orbs_selection(
        &self,
    ) -> Res<(
        Client,
        u64,
        Option<String>,
        bool,
        Vec<crate::api::MachineSpec>,
    )> {
        let (client, account, (org, allowed, sizes)) = self.signed_in_with(|i| {
            let sizes = i
                .state()
                .sizes
                .iter()
                .map(|s| crate::api::MachineSpec {
                    vcpus: s.vcpus,
                    mem_mib: s.mem_mib,
                })
                .collect::<Vec<_>>();
            let org = i
                .state()
                .org_id
                .clone()
                .or_else(|| i.inner.target_org.as_ref().map(|(_, o)| o.clone()));
            (org, i.state().orbs.allowed, sizes)
        })?;
        Ok((client, account, org, allowed, sizes))
    }

    /// What an Amp orbs flow starts from: the client, the account, the selected workspace and
    /// the sizes it allows. Fails on a plan without always-on sandboxes.
    fn orbs_context(&self) -> Res<(Client, u64, String, Vec<crate::api::MachineSpec>)> {
        let (client, account, org, allowed, sizes) = self.orbs_selection()?;
        if !allowed {
            return Err(ErrorView::other(ORBS_NEED_PAID));
        }
        let org = org.ok_or_else(|| ErrorView::other("Pick a workspace first"))?;
        Ok((client, account, org, sizes))
    }

    /// The provider sandbox of workspace `org`, as the last refresh read it.
    fn orbs_provider(&self, account: u64, org: &str) -> Option<Machine> {
        self.read_in(account, |i| {
            crate::orbs::find_provider(&i.data().machines, org)
                .ok()
                .flatten()
                .cloned()
        })
        .flatten()
    }

    /// Sets Amp orbs up in the selected workspace, or repairs them (`orbs::set_up`), then opens
    /// the sign-in terminal on the provider when it is not connected to Amp yet.
    pub async fn orbs_set_up(self: &Arc<Self>) -> Res<()> {
        let (client, account, org, sizes) = match self.orbs_context() {
            Ok(c) => c,
            Err(e) => return self.settle(Err(e)),
        };
        let first = if self.orbs_provider(account, &org).is_some() {
            crate::orbs::OrbsStep::Installing
        } else {
            crate::orbs::OrbsStep::Creating
        };
        let busy = self.update_in(account, |i| {
            let busy = i.data().orbs_flow.is_some();
            if !busy {
                i.orbs_step(&org, Some(first));
            }
            busy
        });
        if busy != Some(false) {
            return Err(ErrorView::other("Amp orbs are being set up already"));
        }
        let r = self.orbs_install(&client, account, &org, &sizes).await;
        let r = match r {
            Ok((id, connected)) if !connected => {
                self.open_terminal_command(&id, crate::orbs::CONNECT_COMMAND, account)
                    .await
            }
            other => other.map(drop),
        };
        self.act(account, std::future::ready(r)).await
    }

    /// Runs `orbs::set_up` with its steps in the state, and keeps the status it ends with.
    /// Returns the provider's id and whether it is connected to Amp.
    async fn orbs_install(
        self: &Arc<Self>,
        client: &Client,
        account: u64,
        org: &str,
        sizes: &[crate::api::MachineSpec],
    ) -> Res<(String, bool)> {
        let progress = |s| {
            self.update_in(account, |i| i.orbs_step(org, Some(s)));
        };
        let r = crate::orbs::set_up(client, org, self.base.as_str(), sizes, progress).await;
        self.update_in(account, |i| {
            i.orbs_step(org, None);
            // After a switch to another workspace, its view keeps out of this one's.
            if let (Ok(done), true) = (&r, i.selects(org)) {
                i.state_mut().orbs.provider_id = Some(done.provider_id.clone());
                i.state_mut().orbs.status = done.status.clone();
            }
        });
        let done = r.map_err(ErrorView::from)?;
        let connected = done
            .status
            .as_ref()
            .is_some_and(|s| s.signed_in && s.token_saved);
        Ok((done.provider_id, connected))
    }

    /// Reads the provider's status into the state. A provider that is not running has none.
    /// A key that expires within a month is renewed (`orbs::renew_due`).
    pub async fn orbs_refresh(self: &Arc<Self>) -> Res<()> {
        let (client, account, org, allowed, sizes) = self.orbs_selection()?;
        let Some(org) = org else { return Ok(()) };
        let Some(provider) = self.orbs_provider(account, &org) else {
            self.update_in(account, |i| {
                i.state_mut().orbs.provider_id = None;
                i.state_mut().orbs.status = None;
            });
            return Ok(());
        };
        let status = if provider.state == "running" {
            crate::orbs::status(&client, &provider.id)
                .await
                .map_err(ErrorView::from)?
        } else {
            None
        };
        let renew = status
            .as_ref()
            .is_some_and(|s| crate::orbs::renew_due(s, Utc::now()));
        self.update_in(account, |i| {
            if i.selects(&org) {
                i.state_mut().orbs.provider_id = Some(provider.id.clone());
                i.state_mut().orbs.status = status;
            }
        });
        if renew {
            if !allowed {
                return Err(ErrorView::other(ORBS_NEED_PAID));
            }
            let free = self.update_in(account, |i| {
                let free = i.data().orbs_flow.is_none();
                if free {
                    i.orbs_step(&org, Some(crate::orbs::OrbsStep::Installing));
                }
                free
            });
            if free == Some(true) {
                self.orbs_install(&client, account, &org, &sizes).await?;
            }
        }
        Ok(())
    }

    /// Opens the sign-in terminal on the provider: it signs in to Amp and adds the provider.
    pub async fn orbs_sign_in(self: &Arc<Self>) -> Res<()> {
        let (_, account, org) = self.signed_in_with(|i| {
            i.state()
                .org_id
                .clone()
                .or_else(|| i.inner.target_org.as_ref().map(|(_, o)| o.clone()))
        })?;
        let provider = org.and_then(|o| self.orbs_provider(account, &o));
        let r = match provider {
            Some(p) => {
                self.open_terminal_command(&p.id, crate::orbs::CONNECT_COMMAND, account)
                    .await
            }
            None => Err(ErrorView::other("Set up Amp orbs first")),
        };
        self.act(account, std::future::ready(r)).await
    }

    /// Imports Amp's orb image again now, on the provider.
    pub async fn orbs_rebuild_image(self: &Arc<Self>) -> Res<()> {
        let (client, account, org) = self.signed_in_with(|i| {
            i.state()
                .org_id
                .clone()
                .or_else(|| i.inner.target_org.as_ref().map(|(_, o)| o.clone()))
        })?;
        let provider = org.and_then(|o| self.orbs_provider(account, &o));
        let r = match provider {
            Some(p) => crate::orbs::rebuild_image(&client, &p.id)
                .await
                .map_err(ErrorView::from),
            None => Err(ErrorView::other("Set up Amp orbs first")),
        };
        let r = self.settle_in(account, r);
        if r.is_ok() {
            let _ = self.orbs_refresh().await;
        }
        r
    }

    /// Removes Amp orbs from the selected workspace (`orbs::remove`).
    pub async fn orbs_remove(self: &Arc<Self>) -> Res<()> {
        let (client, account, org) = self.signed_in_with(|i| {
            i.state()
                .org_id
                .clone()
                .or_else(|| i.inner.target_org.as_ref().map(|(_, o)| o.clone()))
        })?;
        let Some(org) = org else {
            return self.settle(Err(ErrorView::other("Pick a workspace first")));
        };
        let Some(provider) = self.orbs_provider(account, &org) else {
            return self.settle(Err(ErrorView::other("Amp orbs are not set up here")));
        };
        let busy = self.update_in(account, |i| {
            let busy = i.data().orbs_flow.is_some();
            if !busy {
                i.orbs_step(&org, Some(crate::orbs::OrbsStep::Removing));
            }
            busy
        });
        if busy != Some(false) {
            return Err(ErrorView::other(
                "Amp orbs are busy. Try again in a moment.",
            ));
        }
        let r = crate::orbs::remove(&client, &org, &provider)
            .await
            .map_err(ErrorView::from);
        self.update_in(account, |i| {
            i.orbs_step(&org, None);
            if r.is_ok() && i.selects(&org) {
                i.state_mut().orbs.provider_id = None;
                i.state_mut().orbs.status = None;
            }
        });
        self.act(account, std::future::ready(r)).await
    }

    /// Opens a terminal on sandbox `id` that runs `remote`, a plain command there, with the
    /// sandbox's ordinary SSH token, as a terminal ADE opens (`open_terminal_login`). The
    /// sandbox wakes first.
    async fn open_terminal_command(
        self: &Arc<Self>,
        id: &str,
        remote: &'static str,
        account: u64,
    ) -> Res<()> {
        // Amp is a terminal ADE: its check finds the OpenSSH client.
        let ade = Ade::Amp;
        self.check_app_first(ade).await?;
        let client = self
            .read_in(account, |i| i.client().cloned())
            .flatten()
            .ok_or_else(account_changed)?;
        sandbox::ensure_running(&client, id)
            .await
            .map_err(ErrorView::from)?;
        let ssh_client = self.checked_app(ade).await?;
        let tok = self.ade_token(ade, &client, id, account).await?;
        let args = ssh::terminal_args(&tok, remote).map_err(ErrorView::other)?;
        guarded(&self.gate(account), || (self.terminal)(&ssh_client, &args))
            .ok_or_else(account_changed)?
            .map_err(ErrorView::other)
    }

    /// Sets the ADE up again on the sandbox at the desktop version.
    pub async fn reinstall(self: &Arc<Self>, id: &str, ade: Option<Ade>) -> Res<()> {
        let account = self.account_for_sandbox(id);
        let r = self.reinstall_now(id, ade).await;
        let r = self.unless_deleted(account, Some(id), r);
        self.note_ade_error(account, &r);
        r
    }

    async fn reinstall_now(self: &Arc<Self>, id: &str, ade: Option<Ade>) -> Res<()> {
        let (client, account) = self.signed_in_for_sandbox(id)?;
        let r = async {
            let ade = self.ade_for(id, ade)?;
            let v = self.desktop_version(ade).await?;
            lifecycle::reinstall(&client, ade, id, &v)
                .await
                .map_err(ErrorView::from)?;
            self.record_version(id, &v, account);
            Ok(())
        };
        self.act_on(account, id, r).await
    }

    pub async fn agent_sign_in(self: &Arc<Self>, id: &str, agent: Agent) -> Res<()> {
        let (client, account) = self.signed_in_for_sandbox(id)?;
        let open = self.open.clone();
        let gate = self.gate(account);
        let r = async {
            agents::sign_in(
                &client,
                &*self.ssh,
                id,
                agent,
                move |u| open(u, None).map_err(anyhow::Error::msg),
                &gate,
            )
            .await
            .map_err(|e| ErrorView::from_anyhow(&e))
        };
        self.act(account, r).await
    }

    /// Whether `agent` is signed in on the sandbox. One status exec, and only when the
    /// sandbox is running: a sleeping sandbox answers false without being woken.
    pub async fn agent_status(&self, id: &str, agent: Agent) -> Res<bool> {
        let (client, _) = self.signed_in_for_sandbox(id)?;
        let machine = client.machine(id).await.map_err(ErrorView::from)?;
        if machine.state != "running" {
            return Ok(false);
        }
        Ok(agents::signed_in(&client, id, agent).await)
    }

    // ---- GitHub ----

    /// Sets the app's saved settings, which keep Later on the GitHub sign-in and Done on an SSH
    /// host ADE's next step, and turns on the GitHub check after a connect or create. Once, at
    /// startup.
    pub fn set_settings(&self, settings: Arc<dyn SettingsStore>) {
        let _ = self.settings.set(settings);
    }

    /// Checks GitHub on sandbox `id` once, when it runs: when its details open.
    pub async fn github_status(self: &Arc<Self>, id: &str) -> Res<()> {
        let (client, account) = self.signed_in_for_sandbox(id)?;
        self.check_github(&client, id, account, false).await;
        Ok(())
    }

    /// After a connect or create of sandbox `id`: checks GitHub there in the background, once.
    /// Only in the app (`set_settings`).
    fn check_github_after_flow(self: &Arc<Self>, id: &str, account: u64) {
        self.check_github_in_background(id, account, true);
    }

    /// `check_github` in the background, once. Only in the app (`set_settings`).
    fn check_github_in_background(self: &Arc<Self>, id: &str, account: u64, hold: bool) {
        if self.settings.get().is_none() {
            return;
        }
        let Some(client) = self.client_for_account(account) else {
            return;
        };
        let (core, id) = (self.clone(), id.to_string());
        tokio::spawn(async move { core.check_github(&client, &id, account, hold).await });
    }

    /// `github_status` for a flow of `account`.
    async fn check_github(self: &Arc<Self>, client: &Client, id: &str, account: u64, hold: bool) {
        match client.machine(id).await {
            Ok(m) if m.state == "running" => {}
            Ok(_) => return,
            Err(e) => {
                self.log(format!("GitHub on sandbox {id}: could not read it: {e}"));
                return;
            }
        }
        let status = match github::status(client, id).await {
            Ok(s) => s,
            Err(e) => {
                self.log(format!("GitHub on sandbox {id}: could not check: {e:#}"));
                return;
            }
        };
        let show = self.update_in(account, |i| {
            if i.data().github.get(id).is_some_and(Github::signing) {
                return false;
            }
            let next = match (status, i.data_mut().github.remove(id)) {
                // The block of a sign-in just now stays until Done.
                (github::Status::SignedIn { login }, Some(Github::SignedIn { just, .. })) => {
                    Github::SignedIn { login, just }
                }
                (s, _) => Github::from(s),
            };
            i.data_mut().github.insert(id.to_string(), next);
            i.github_views();
            if !i.offers_github(id) {
                i.data_mut().github_holding.remove(id);
                return false;
            }
            let hold = hold && i.inner.steps_shown.show(id) && i.in_view(id);
            if hold {
                i.data_mut().github_holding.insert(id.to_string());
            }
            hold
        });
        if let Some(show) = self.show_popover.get().filter(|_| show == Some(true)) {
            show();
        }
    }

    /// What the app knows of GitHub on sandbox `id`, while a sign-in of `account` runs. False
    /// when the account changed.
    fn set_github(&self, account: u64, id: &str, g: Github) -> bool {
        self.update_in(account, |i| {
            i.data_mut().github.insert(id.to_string(), g);
            i.github_views();
        })
        .is_some()
    }

    /// Signs GitHub's CLI in on sandbox `id` (`github::sign_in`).
    pub async fn github_sign_in(self: &Arc<Self>, id: &str) -> Res<()> {
        let (client, account) = self.signed_in_for_sandbox(id)?;
        let (tx, rx) = watch::channel(false);
        {
            let mut flows = self.flows();
            if flows.get(id).is_some_and(|(a, _)| *a == account) {
                return Ok(());
            }
            flows.insert(id.to_string(), (account, tx));
        }
        self.update_in(account, |i| {
            i.data_mut().github.insert(id.to_string(), Github::Starting);
            if i.inner.steps_shown.show(id) && i.in_view(id) {
                i.data_mut().github_holding.insert(id.to_string());
            } else {
                i.data_mut().github_holding.remove(id);
            }
            i.github_views();
        });
        let gate = self.gate(account);
        let (core, sid) = (self.clone(), id.to_string());
        let show =
            move |d: github::Device| async move { core.show_github_code(account, &sid, d).await };
        let r = github::sign_in(&client, id, show, rx, &gate).await;
        if let Err(e) = &r {
            self.log(format!("GitHub on sandbox {id}: sign-in failed: {e:#}"));
        }
        {
            let mut flows = self.flows();
            if flows.get(id).is_some_and(|(a, _)| *a == account) {
                flows.remove(id);
            }
        }
        let next = match &r {
            Ok(Some(a)) => Github::SignedIn {
                login: Some(a.login.clone()),
                just: Some(a.commits_as.clone()),
            },
            _ => Github::SignedOut,
        };
        self.update_in(account, |i| {
            i.data_mut().github.insert(id.to_string(), next);
            i.data_mut().github_holding.remove(id);
            i.github_views();
        });
        let out = self.settle_in(account, r.map(drop).map_err(|e| ErrorView::from_anyhow(&e)));
        if out.is_err() && self.has_account(account) {
            self.check_github(&client, id, account, false).await;
        }
        out
    }

    fn flows(&self) -> MutexGuard<'_, HashMap<String, (u64, watch::Sender<bool>)>> {
        self.github_flows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Hands gh's one-time code to the user: copies it to this computer's clipboard, where it
    /// stays (it signs nothing in by itself), shows it on the sandbox, then opens GitHub's page.
    async fn show_github_code(
        self: &Arc<Self>,
        account: u64,
        id: &str,
        device: github::Device,
    ) -> anyhow::Result<()> {
        let (core, code) = (self.clone(), device.code.clone());
        let copied = tokio::task::spawn_blocking(move || {
            guarded(&core.gate(account), || core.clipboard.copy_plain(&code))
        })
        .await?
        .ok_or_else(|| anyhow::anyhow!(account_changed().message))?;
        if let Err(e) = &copied {
            self.log(format!(
                "GitHub on sandbox {id}: the code was not copied: {e}"
            ));
        }
        let url = device.url.clone();
        let copied = copied.is_ok();
        if !self.set_github(account, id, Github::Signing { device, copied }) {
            anyhow::bail!(account_changed().message);
        }
        self.open_for(account, &url)
            .map_err(|e| anyhow::anyhow!(e.message))
    }

    /// Cancel on the GitHub sign-in of sandbox `id`.
    pub fn github_cancel(&self, id: &str) {
        let running = match self.flows().get(id) {
            Some((_, tx)) => tx.send(true).is_ok(),
            None => false,
        };
        let next = if running {
            Github::Stopping
        } else {
            Github::SignedOut
        };
        self.update(|i| {
            let mut changed = false;
            if i.draft.github.get(id).is_some_and(Github::signing) {
                i.draft.github.insert(id.to_string(), next.clone());
                changed = true;
            }
            for slot in &mut i.slots {
                if !slot.expired && slot.data.github.get(id).is_some_and(Github::signing) {
                    slot.data.github.insert(id.to_string(), next.clone());
                    changed = true;
                }
            }
            if changed {
                i.github_views();
            }
        });
    }

    /// Open page again: GitHub's page of the sign-in that waits on sandbox `id`.
    pub fn github_open_page(self: &Arc<Self>, id: &str) -> Res<()> {
        let (_, account, url) =
            self.signed_in_for_sandbox_with(id, |i| match i.data().github.get(id) {
                Some(Github::Signing { device, .. }) => Some(device.url.clone()),
                _ => None,
            })?;
        let url = url.ok_or_else(|| ErrorView::other("No GitHub sign-in waits on this sandbox"))?;
        self.open_for(account, &url)
    }

    /// Done on the block that says GitHub signed in on sandbox `id`: the block goes.
    pub fn github_done(&self, id: &str) {
        self.update(|i| {
            let mut changed = false;
            if let Some(Github::SignedIn { just, .. }) = i.draft.github.get_mut(id) {
                *just = None;
                changed = true;
            }
            for slot in &mut i.slots {
                if !slot.expired
                    && let Some(Github::SignedIn { just, .. }) = slot.data.github.get_mut(id)
                {
                    *just = None;
                    changed = true;
                }
            }
            if changed {
                i.github_views();
            }
        });
    }

    /// Later on the GitHub sign-in offer of sandbox `id`.
    pub async fn github_later(self: &Arc<Self>, id: &str) -> Res<()> {
        let (_, account) = self.signed_in_for_sandbox(id)?;
        let user = self
            .update_in(account, |i| {
                i.data_mut().github_later.insert(id.to_string());
                i.data_mut().github_holding.remove(id);
                i.github_views();
                i.data().user()
            })
            .flatten();
        let (Some(store), Some(user)) = (self.settings.get().cloned(), user) else {
            return Ok(());
        };
        let (core, sid) = (self.clone(), id.to_string());
        let r = tokio::task::spawn_blocking(move || {
            store.add_github_later(user, &sid, &core.gate(account))
        })
        .await;
        let err = match r {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(e)) => e,
            Err(e) => e.to_string(),
        };
        self.settle_in(
            account,
            Err(ErrorView::other(format!("Could not save Later: {err}"))),
        )
    }

    /// Reads which GitHub sign-ins the user put off.
    async fn load_github_later(self: &Arc<Self>, listed: &Listed) {
        let Some(store) = self.settings.get().cloned() else {
            return;
        };
        let account = listed.account;
        let Some(Some(user)) = self.read_in(account, |i| i.data().user()) else {
            return;
        };
        let (core, ids) = (self.clone(), listed.ids.clone());
        let r = tokio::task::spawn_blocking(move || {
            store.prune_github_later(user, &ids, &core.gate(account))
        })
        .await;
        let saved = match r {
            Ok(Ok(saved)) => saved,
            Ok(Err(e)) => return self.log(format!("GitHub Later: {e}")),
            Err(e) => return self.log(format!("GitHub Later: {e}")),
        };
        self.update_in(account, |i| {
            i.data_mut()
                .github_later
                .retain(|id| listed.ids.contains(id));
            i.data_mut().github_later.extend(saved);
            i.github_views();
        });
    }

    // ---- a GitHub repo for a host ADE (Paradev's repo step) ----

    /// The user's GitHub repos, for the repo picker of sandbox `id`.
    pub async fn github_repos(self: &Arc<Self>, id: &str) -> Res<Vec<RepoView>> {
        let (client, account) = self.signed_in_for_sandbox(id)?;
        let name = self.sandbox_name(account, id).await?;
        let name = if name.is_empty() {
            id.to_string()
        } else {
            name
        };
        sandbox::ensure_running(&client, id)
            .await
            .map_err(ErrorView::from)?;
        let listed = repos::list(&client, id).await.map_err(|e| {
            ErrorView::other(format!("Could not list your repos on GitHub: {e:#}."))
        })?;
        let known = match &listed {
            repos::Listed::Missing => Github::Missing,
            repos::Listed::SignedOut => Github::SignedOut,
            repos::Listed::Repos { login, .. } => Github::SignedIn {
                login: login.clone(),
                just: None,
            },
        };
        self.update_in(account, |i| {
            if i.data().github.get(id).is_some_and(Github::signing) {
                return;
            }
            let next = match (known, i.data_mut().github.remove(id)) {
                (Github::SignedIn { login, .. }, Some(Github::SignedIn { just, .. })) => {
                    Github::SignedIn { login, just }
                }
                (g, _) => g,
            };
            i.data_mut().github.insert(id.to_string(), next);
            i.github_views();
        });
        match listed {
            repos::Listed::Missing => Err(ErrorView::other(format!(
                "GitHub CLI is not installed on {name}. Paste the URL of a public repo instead."
            ))),
            repos::Listed::SignedOut => Err(ErrorView::other(format!(
                "GitHub is not signed in on {name}. Go back and click Sign in to GitHub."
            ))),
            repos::Listed::Repos { repos, .. } => Ok(repos),
        }
    }

    fn repo_flows(&self) -> MutexGuard<'_, HashMap<String, (u64, Arc<AtomicBool>)>> {
        self.repo_flows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Brings GitHub repo `repo` to sandbox `id` as a project of its host ADE (Paradev).
    pub async fn open_repo(self: &Arc<Self>, id: &str, repo: &str) -> Res<()> {
        let ade = Ade::Paradev;
        let Some(repo) = RepoName::parse(repo) else {
            return Err(ErrorView::other(
                "InstaADE clones only a GitHub repo: owner/repo or https://github.com/owner/repo.",
            ));
        };
        let (client, account, has_step) = self.signed_in_for_sandbox_with(id, |i| {
            i.state()
                .next_steps
                .iter()
                .any(|s| s.is(id, ade) && s.kind == Some(StepKind::AddRepo))
        })?;
        if !has_step {
            return Err(ErrorView::other(format!(
                "{}'s repo step is no longer on this sandbox, so nothing was cloned.",
                ade.name()
            )));
        }
        let stop = Arc::new(AtomicBool::new(false));
        let number = self.repo_flow_count.fetch_add(1, Ordering::SeqCst);
        {
            let mut flows = self.repo_flows();
            if flows
                .get(id)
                .is_some_and(|(_, s)| !s.load(Ordering::SeqCst))
            {
                return Ok(());
            }
            flows.insert(id.to_string(), (number, stop.clone()));
        }
        let cloning = RepoStepView {
            full_name: repo.full_name(),
            status: RepoStatus::Cloning,
            error: None,
        };
        self.set_repo(account, id, ade, cloning);
        let hold = self.hold_for_open(account);
        let r = self
            .bring_repo(ade, id, &client, account, &repo, &stop)
            .await;
        if r.is_err() {
            self.release_open(account, hold);
        }
        {
            let mut flows = self.repo_flows();
            if flows.get(id).is_some_and(|(n, _)| *n == number) {
                flows.remove(id);
            }
        }
        if stop.load(Ordering::SeqCst) {
            self.log(format!(
                "{}: the clone of {repo} on sandbox {id} was cancelled",
                ade.name()
            ));
            return Ok(());
        }
        let (status, error) = match &r {
            Ok(()) => (RepoStatus::Ready, None),
            Err(e) => {
                self.log(format!(
                    "{}: could not bring {repo} to sandbox {id}: {}",
                    ade.name(),
                    e.message
                ));
                (RepoStatus::Failed, Some(e.clone()))
            }
        };
        let shown = self.set_repo(
            account,
            id,
            ade,
            RepoStepView {
                full_name: repo.full_name(),
                status,
                error,
            },
        );
        if shown { Ok(()) } else { r }
    }

    /// Puts `repo` on the repo step of sandbox `id` in `ade`, for a flow of `account`.
    fn set_repo(&self, account: u64, id: &str, ade: Ade, repo: RepoStepView) -> bool {
        self.update_in(account, |i| {
            i.data_mut().repos.insert(id.to_string(), repo.clone());
            let step = i
                .state_mut()
                .next_steps
                .iter_mut()
                .find(|s| s.is(id, ade) && s.kind == Some(StepKind::AddRepo));
            step.map(|s| s.repo = Some(repo)).is_some()
        })
        .unwrap_or(false)
    }

    /// The steps of `open_repo`:
    /// 1. The app is found and checked before the sandbox is touched, then the sandbox wakes,
    ///    and one exec reads its host id (`connect::host_link`).
    /// 2. The app's CLI looks for the host's project of the repo (`ProjectAsk::Find`). When
    ///    there is one, nothing clones.
    /// 3. Else one exec looks at the repo's folder on the sandbox (`repos::folder`). Nothing
    ///    there: the CLI clones the repo there. The repo's own clone: the CLI makes it a
    ///    project. Anything else: an error that names the folder, and nothing clones.
    /// 4. The CLI ran for seconds or minutes, so the app is found and checked again. The link
    ///    is made from the project id the CLI gave, so, as for the session link
    ///    (`open_running_host`), it opens only in the same bundle at a version read before and
    ///    after the CLI and found equal, and only for an id in the form the CLI gives
    ///    (`ade::Projects::link`). Nothing opens once the user cancelled.
    async fn bring_repo(
        self: &Arc<Self>,
        ade: Ade,
        id: &str,
        client: &Client,
        account: u64,
        repo: &RepoName,
        stop: &Arc<AtomicBool>,
    ) -> Res<()> {
        let Open::Host(ade::Host {
            projects: Some(projects),
            ..
        }) = ade.open()
        else {
            return Err(ErrorView::other(format!("{} has no projects", ade.name())));
        };
        let app = self.checked_app(ade).await?;
        let name = self.sandbox_name(account, id).await?;
        let name = if name.is_empty() {
            id.to_string()
        } else {
            name
        };
        sandbox::ensure_running(client, id)
            .await
            .map_err(ErrorView::from)?;
        let host = connect::host_link(client, ade, id)
            .await
            .map_err(ErrorView::from)?;
        let version = local_version(ade, &app).await;
        // The CLI reaches the host through the app's relay, and a clone can take minutes: off
        // the async runtime.
        let cli = |ask: ProjectAsk| {
            let run = self.projects.clone();
            let (app, host_id) = (app.clone(), host.host_id.clone());
            let (repo, stop) = (repo.clone(), stop.clone());
            async move {
                tokio::task::spawn_blocking(move || run(ade, &app, &host_id, &repo, ask, &stop))
                    .await
                    .unwrap_or_else(|_| Project::Failed("The CLI run stopped".into()))
            }
        };
        let failed = |p: Project| match p {
            Project::NotTried(why) => {
                ErrorView::other(format!("Could not add {repo} in {}: {why}.", ade.name()))
            }
            Project::Failed(why) => {
                ErrorView::other(format!("{}'s CLI could not add {repo}: {why}.", ade.name()))
            }
            _ => ErrorView::other(format!("{}'s CLI made no project of {repo}.", ade.name())),
        };
        let project = match cli(ProjectAsk::Find).await {
            Project::Ready(project) => project,
            Project::Missing if !stop.load(Ordering::SeqCst) => {
                let folder = repos::folder(client, id, repo).await.map_err(|e| {
                    ErrorView::other(format!(
                        "Could not look at {} on {name}: {e:#}.",
                        repo.folder()
                    ))
                })?;
                let ask = match folder {
                    Folder::Absent => ProjectAsk::Clone,
                    Folder::Same => ProjectAsk::Import,
                    Folder::Other => {
                        return Err(ErrorView::other(format!(
                            "{} on {name} is not a clone of {repo}, so InstaADE cloned nothing. Move or rename it, then choose the repo again.",
                            repo.folder()
                        )));
                    }
                };
                if stop.load(Ordering::SeqCst) {
                    return Err(ErrorView::other("Cancelled"));
                }
                match cli(ask).await {
                    Project::Ready(project) => project,
                    other => return Err(failed(other)),
                }
            }
            other => return Err(failed(other)),
        };
        let checked = self.checked_app(ade).await?;
        let after = local_version(ade, &checked).await;
        let same = if checked != app {
            Some(false)
        } else {
            match (version, after) {
                (Some(before), Some(now)) => Some(before == now),
                _ => None,
            }
        };
        match same {
            Some(true) => {}
            None => return Err(not_verified(ade)),
            Some(false) => {
                return Err(ErrorView::other(format!(
                    "{n} changed while InstaADE added {repo}. Click Choose a repo and pick it again to open it in {n}.",
                    n = ade.name()
                )));
            }
        }
        if stop.load(Ordering::SeqCst) {
            return Err(ErrorView::other("Cancelled"));
        }
        let link = (projects.link)(&host.host_id, &project).ok_or_else(|| {
            ErrorView::other(format!(
                "{}'s CLI gave a project id InstaADE does not know.",
                ade.name()
            ))
        })?;
        self.open_with(account, &link, Some(&checked))
    }

    /// Cancel on the clone of a repo on sandbox `id`: kills the app's CLI, and the step offers
    /// the choice again at once. The host may still finish a clone the CLI started.
    pub fn cancel_repo(&self, id: &str) {
        if let Some((_, stop)) = self.repo_flows().get(id) {
            stop.store(true, Ordering::SeqCst);
        }
        let cloning = |r: &RepoStepView| r.status == RepoStatus::Cloning;
        self.update(|i| {
            if i.draft.repos.get(id).is_some_and(cloning) {
                i.draft.repos.remove(id);
            }
            for slot in &mut i.slots {
                if !slot.expired && slot.data.repos.get(id).is_some_and(cloning) {
                    slot.data.repos.remove(id);
                }
            }
            for s in i
                .state
                .next_steps
                .iter_mut()
                .filter(|s| s.sandbox_id == id && s.repo.as_ref().is_some_and(cloning))
            {
                s.repo = None;
            }
        });
    }

    /// The SSH login command to show and copy, with the sandbox's ordinary token.
    pub async fn ssh_command(self: &Arc<Self>, id: &str) -> Res<String> {
        let r = match self.signed_in_for_sandbox(id) {
            Ok((client, account)) => self.login_command(&client, id, account).await,
            Err(e) => Err(e),
        };
        if r.is_err() {
            self.update(Inner::session_flags);
        }
        r
    }

    async fn login_command(
        self: &Arc<Self>,
        client: &Client,
        id: &str,
        account: u64,
    ) -> Res<String> {
        let t = ssh::token(client, &*self.ssh, id, Kind::Ordinary, &self.gate(account))
            .await
            .map_err(ErrorView::from)?;
        Ok(ssh::display_command(&t))
    }

    /// Opens the sandbox's SSH login in a terminal, with its ordinary token.
    pub async fn open_ssh(self: &Arc<Self>, id: &str) -> Res<()> {
        let (client, account) = match self.signed_in_for_sandbox(id) {
            Ok(v) => v,
            Err(e) => return self.settle(Err(e)),
        };
        let r = async {
            let gate = self.gate(account);
            let t = ssh::token(&client, &*self.ssh, id, Kind::Ordinary, &gate)
                .await
                .map_err(ErrorView::from)?;
            let args = ssh::login_args(&t).map_err(ErrorView::other)?;
            guarded(&self.gate(account), || {
                (self.terminal)(Path::new("ssh"), &args)
            })
            .ok_or_else(account_changed)?
            .map_err(ErrorView::other)
        };
        self.settle_in(account, r.await)
    }

    pub async fn add_mcp(self: &Arc<Self>, which: McpClient) -> Res<()> {
        let (client, account, is_api_key) = {
            let g = self.lock();
            let selected_id = g.state.selected_account_id.as_deref();
            let idx = selected_id
                .and_then(|aid| {
                    g.slots.iter().position(|s| {
                        !s.expired
                            && s.client.is_some()
                            && s.auth_method == AuthMethod::Oauth
                            && s.id == aid
                    })
                })
                .or_else(|| {
                    g.slots.iter().position(|s| {
                        !s.expired && s.client.is_some() && s.auth_method == AuthMethod::Oauth
                    })
                })
                .or_else(|| {
                    selected_id.and_then(|aid| {
                        g.slots
                            .iter()
                            .position(|s| !s.expired && s.client.is_some() && s.id == aid)
                    })
                })
                .or_else(|| {
                    g.slots
                        .iter()
                        .position(|s| !s.expired && s.client.is_some())
                })
                .ok_or_else(not_signed_in)?;
            let slot = &g.slots[idx];
            let client = slot.client.clone().ok_or_else(not_signed_in)?;
            let api_key_session = slot.session.as_ref().is_some_and(|s| s.is_api_key());
            (client, slot.account, api_key_session)
        };
        let r = mcp::add_with_session(
            &client,
            &mcp::mcp_url(&self.base),
            &self.home,
            which,
            self.keys.clone(),
            is_api_key,
            Arc::new(self.gate(account)),
        )
        .await
        .map_err(|e| ErrorView::from_anyhow(&e));
        let out = self.settle_in(account, r);
        self.refresh_mcp().await;
        out
    }
}

// ---- tests ----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{TemplateRef, Tokens};
    use crate::auth::{MemoryStore, TokenStore};
    use crate::connected::{FileConnectedStore, MemoryConnectedStore};
    use crate::mcp::MemoryKeyStore;
    use crate::ssh::MemorySshStore;
    use crate::updater::UpdateStep;
    use chrono::TimeZone;
    use std::collections::BTreeMap;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 19, 12, 0, 0).unwrap()
    }

    fn spec(v: u32, m: u32) -> MachineSpec {
        MachineSpec {
            vcpus: v,
            mem_mib: m,
        }
    }

    fn me() -> Me {
        Me {
            user_id: 7,
            login: "alex".into(),
            allowed_specs: vec![spec(2, 4096), spec(4, 8192)],
            org: Some(crate::api::OrgRef {
                id: "org-me".into(),
                name: Some("alex".into()),
                tier: "free".into(),
                kind: "personal".into(),
                always_on_allowed: Some(false),
            }),
            fixed_auto_suspend_seconds: None,
            idle_choices_seconds: vec![300, 900, 1800],
            always_on_allowed: false,
        }
    }

    fn org(id: &str, tier: &str, specs: Vec<MachineSpec>) -> Org {
        Org {
            id: id.into(),
            name: id.into(),
            tier: tier.into(),
            kind: if id == "org-me" { "personal" } else { "team" }.into(),
            personal: id == "org-me",
            allowed_specs: specs,
        }
    }

    fn template(id: &str, os: Option<&str>, pool: Option<&str>) -> Template {
        Template {
            id: id.into(),
            os: os.map(str::to_string),
            pool: pool.map(str::to_string),
            hidden: false,
            creatable: true,
            latest: true,
        }
    }

    fn machine(id: &str, org: &str, tpl: &str, state: &str, connected: bool) -> Machine {
        let mut metadata = BTreeMap::new();
        if connected {
            metadata.insert("instabox-bridge".to_string(), "t3".to_string());
        }
        Machine {
            id: id.into(),
            name: format!("name-{id}"),
            state: state.into(),
            desired_state: None,
            revision: None,
            template: TemplateRef { id: tpl.into() },
            spec: spec(4, 8192),
            auto_suspend_after_seconds: Some(900),
            max_run_minutes: -1,
            run_started_at: None,
            cooldown_until: None,
            auto_suspended_at: None,
            metadata,
            org_id: org.into(),
            free: false,
            operation_id: None,
        }
    }

    fn data() -> Data {
        Data {
            me: Some(me()),
            orgs: vec![
                org("org-me", "free", vec![]),
                org("org-team", "pro", vec![spec(8, 16384)]),
            ],
            templates: vec![
                template("agent-browser", None, None),
                template("mac", Some("macos"), None),
                template("gpu", None, Some("gpu")),
            ],
            machines: vec![
                machine("a", "org-me", "agent-browser", "running", true),
                machine("b", "org-team", "agent-browser", "running", true),
                machine("c", "org-me", "mac", "running", false),
                machine("d", "org-me", "gpu", "suspended", false),
                machine("e", "org-me", "agent-browser", "suspended", true),
                machine("f", "org-me", "agent-browser", "running", false),
                machine("g", "org-me", "custom-unknown", "running", false),
            ],
            snapshots: vec![
                snap("s1", "ready", "agent-browser", None),
                snap("s2", "creating", "agent-browser", None),
                snap("s3", "ready", "mac", None),
                snap("s4", "ready", "agent-browser", Some("org-team")),
            ],
            ade_versions: HashMap::from([("a".to_string(), "0.1.10".to_string())]),
            update_pending: HashSet::from(["e".to_string()]),
            desktop_behind: HashSet::from(["g".to_string()]),
            connected: HashSet::from(["a".to_string(), "b".to_string(), "e".to_string()]),
            connected_user: Some(7),
            open_probes: HashMap::new(),
            steps_done: HashSet::new(),
            steps_done_loaded: false,
            steps_holding: HashSet::new(),
            open_holds: HashSet::new(),
            ade_error: None,
            step_watches: HashMap::new(),
            github: HashMap::new(),
            github_later: HashSet::new(),
            github_holding: HashSet::new(),
            repos: HashMap::new(),
            deleting: HashMap::new(),
            deleted: HashSet::new(),
            orbs_flow: None,
        }
    }

    fn snap(id: &str, status: &str, tpl: &str, org: Option<&str>) -> Snapshot {
        Snapshot {
            id: id.into(),
            name: format!("snap-{id}"),
            template: TemplateRef { id: tpl.into() },
            status: status.into(),
            org_id: org.map(str::to_string),
        }
    }

    fn ids(v: &[SandboxView]) -> Vec<&str> {
        v.iter().map(|s| s.id.as_str()).collect()
    }

    /// The state the shared fixture `src/fixtures/state.json` holds.
    fn fixture_state() -> AppState {
        let mut d = data();
        d.machines[0].free = true;
        d.machines[0].run_started_at = Some(now() - chrono::Duration::minutes(20));
        d.machines[0].max_run_minutes = 120;
        // e has T3 and cmux.
        d.machines[4]
            .metadata
            .insert("instabox-ades".into(), "t3,cmux".into());
        let mut s = AppState::default();
        s.apply(&d, now());
        s.signed_in = true;
        s.sign_in_code = None;
        s.set_desktop(Ade::T3, Some("0.1.10".into()));
        s.set_desktop(Ade::Cmux, Some("0.64.25".into()));
        s.set_desktop(Ade::Orca, Some("1.4.269".into()));
        s.mcp = McpStatus {
            claude_code: Some(true),
            codex: Some(false),
        };
        s.old_app = Some(OldAppView {
            paths: vec!["/Applications/Instabox.app".into()],
        });
        s.t3_switch = Some(T3SwitchView {
            id: "e".into(),
            name: "name-e".into(),
            old_address: "https://3774-e.instabox.sh".into(),
            new_address: "http://localhost:37800".into(),
        });
        // a waits for its host in Paseo, whose step came while Paseo was picked, f for its host
        // set-up in Paradev, whose step came in No ADE.
        s.next_steps = vec![
            NextStepView {
                sandbox_id: "a".into(),
                ade: Ade::Paseo,
                alias: Some("instabox-name-a".into()),
                address: Some("ssh://instabox-name-a".into()),
                seen: None,
                kind: None,
                repo: None,
                came_in: Some(Ade::Paseo),
            },
            NextStepView {
                sandbox_id: "f".into(),
                ade: Ade::Paradev,
                alias: None,
                address: None,
                seen: None,
                kind: None,
                repo: None,
                came_in: None,
            },
        ];
        // GitHub on b and d, which this workspace's list does not show, so the UI tests that
        // read the fixture see no GitHub block.
        s.github = vec![
            GithubView {
                sandbox_id: "b".into(),
                status: GithubStatus::SignedIn,
                login: Some("octocat".into()),
                code: None,
                url: None,
                copied: false,
                commits_as: Some(CommitsAs {
                    name: "The Octocat".into(),
                    email: "583231+octocat@users.noreply.github.com".into(),
                }),
                later: false,
            },
            GithubView {
                sandbox_id: "d".into(),
                status: GithubStatus::Signing,
                login: None,
                code: Some("ABCD-1234".into()),
                url: Some(github::DEVICE_URL.into()),
                copied: true,
                commits_as: None,
                later: true,
            },
        ];
        s.progress = Some(ProgressView {
            kind: "create".into(),
            step: "installing".into(),
            machine_id: Some("a".into()),
            ade: Some(Ade::T3),
            error: None,
        });
        s.error = Some(ErrorView::from(SandboxError::Cooldown { minutes: 12 }));
        s.start_at_login = true;
        s.update = Some(UpdateView {
            current: "0.1.7".into(),
            enabled: true,
            step: UpdateStep::Downloading,
            version: Some("0.2.0".into()),
            percent: Some(42),
            error: None,
        });
        s
    }

    #[test]
    fn state_json_matches_the_shared_fixture() {
        let got = serde_json::to_value(fixture_state()).unwrap();
        let want: serde_json::Value =
            serde_json::from_str(include_str!("../../src/fixtures/state.json")).unwrap();
        assert_eq!(got, want);
    }

    #[test]
    fn state_keys_are_camel_case() {
        let got = serde_json::to_value(fixture_state()).unwrap();
        let keys: std::collections::BTreeSet<&str> = got
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let want: std::collections::BTreeSet<&str> = [
            "signedIn",
            "starting",
            "accounts",
            "selectedAccountId",
            "login",
            "signInCode",
            "orgs",
            "orgId",
            "tier",
            "t3",
            "ades",
            "sandboxes",
            "sizes",
            "sleepChoices",
            "snapshots",
            "mcp",
            "progress",
            "oldApp",
            "t3Switch",
            "nextSteps",
            "github",
            "orbs",
            "error",
            "startAtLogin",
            "update",
        ]
        .into_iter()
        .collect();
        assert_eq!(keys, want);
    }

    #[test]
    fn selected_org_filters_machines_and_hides_non_linux() {
        let d = data();
        let mut s = AppState::default();
        s.apply(&d, now());
        // org-me (the personal default): a, e, f and the unknown-template g.
        // Hidden: b (other org), c (macOS), d (pool template).
        assert_eq!(s.org_id.as_deref(), Some("org-me"));
        assert_eq!(ids(&s.sandboxes), ["a", "e", "f", "g"]);
        s.org_id = Some("org-team".into());
        s.apply(&d, now());
        assert_eq!(ids(&s.sandboxes), ["b"]);
    }

    #[test]
    fn templates_that_name_linux_still_show_their_machines() {
        // Since Nov 26, 2026 the API names every template's os, and Linux templates say "linux".
        let mut d = data();
        for t in &mut d.templates {
            if t.os.is_none() && t.pool.is_none() {
                t.os = Some("linux".into());
            }
        }
        let mut s = AppState::default();
        s.apply(&d, now());
        assert_eq!(ids(&s.sandboxes), ["a", "e", "f", "g"]);
    }

    #[test]
    fn plan_sizes_and_sleep_follow_the_selected_org() {
        let d = data();
        let mut s = AppState::default();
        s.apply(&d, now());
        // free personal org: the user's specs, one fixed sleep choice.
        assert_eq!(s.tier, "free");
        assert_eq!(s.sizes.len(), 2);
        assert_eq!(s.sleep_choices.len(), 1);
        assert_eq!(s.sleep_choices[0].seconds, 1800);
        s.org_id = Some("org-team".into());
        s.apply(&d, now());
        assert_eq!(s.tier, "pro");
        assert_eq!(s.sizes.len(), 1);
        assert_eq!(s.sizes[0].label, "8 vCPU / 16 GB");
        assert_eq!(
            s.sleep_choices
                .iter()
                .map(|c| c.seconds)
                .collect::<Vec<_>>(),
            [300, 900, 1800]
        );
    }

    #[test]
    fn unknown_selected_org_falls_back_to_the_personal_org() {
        let mut s = AppState {
            org_id: Some("gone".into()),
            ..AppState::default()
        };
        s.apply(&data(), now());
        assert_eq!(s.org_id.as_deref(), Some("org-me"));
    }

    #[test]
    fn orgs_come_from_me_when_the_list_is_empty() {
        let mut d = data();
        d.orgs.clear();
        let mut s = AppState::default();
        s.apply(&d, now());
        assert_eq!(s.orgs.len(), 1);
        assert_eq!(s.orgs[0].id, "org-me");
        assert!(s.orgs[0].personal);
    }

    #[test]
    fn sandbox_views_carry_the_t3_version_seen() {
        let d = data();
        let get = |d: &Data, id: &str| {
            sandbox_views(d, Some("org-me"), now())
                .into_iter()
                .find(|v| v.id == id)
                .unwrap()
        };
        assert_eq!(get(&d, "a").t3_version.as_deref(), Some("0.1.10"));
        assert_eq!(get(&d, "f").t3_version, None);
    }

    #[test]
    fn snapshots_are_ready_linux_and_in_the_selected_org() {
        let d = data();
        let got = |org: &str| {
            snapshot_views(&d.snapshots, &d.templates, Some(org))
                .into_iter()
                .map(|s| s.id)
                .collect::<Vec<_>>()
        };
        // s2 not ready, s3 macOS; s4 belongs to the team org; s1 has no org and shows.
        assert_eq!(got("org-me"), ["s1"]);
        assert_eq!(got("org-team"), ["s1", "s4"]);
    }

    #[test]
    fn desktop_version_change_selects_running_connected_sandboxes_of_every_org() {
        let mut d = data();
        d.machines
            .push(machine("h", "org-me", "agent-browser", "stopped", true));
        // a (org-me) and b (org-team) are running and connected. e: suspended. f/g: running
        // but not connected. h: stopped. c, d: not Linux.
        assert_eq!(sync_targets(&d, Ade::T3), ["a", "b"]);
        assert!(version_changed(Some("0.1.9"), Some("0.1.10")));
        assert!(!version_changed(Some("0.1.10"), Some("0.1.10")));
        assert!(!version_changed(None, Some("0.1.10")), "first read");
        assert!(!version_changed(Some("0.1.10"), None), "T3 not readable");
    }

    fn outcome(decision: Decision, remote: Option<&str>) -> SyncOutcome {
        SyncOutcome {
            decision,
            remote_version: remote.map(str::to_string),
        }
    }

    fn view_of(d: &Data, id: &str) -> SandboxView {
        sandbox_views(d, Some("org-me"), now())
            .into_iter()
            .find(|v| v.id == id)
            .unwrap()
    }

    #[test]
    fn sync_outcomes_set_the_version_and_update_pending() {
        let mut d = data();
        d.update_pending.clear();
        // Defer: the sandbox keeps its own version and is pending.
        d.record_sync(
            "a",
            "0.1.11",
            Some(&outcome(Decision::Defer, Some("0.1.10"))),
        );
        let v = view_of(&d, "a");
        assert!(v.update_pending);
        assert_eq!(v.t3_version.as_deref(), Some("0.1.10"));
        // Older: ahead of the desktop, also pending.
        d.record_sync(
            "a",
            "0.1.11",
            Some(&outcome(Decision::Older, Some("0.1.12"))),
        );
        assert!(
            !view_of(&d, "a").update_pending,
            "ahead is not an update to offer"
        );
        assert!(view_of(&d, "a").desktop_behind);
        assert_eq!(view_of(&d, "a").t3_version.as_deref(), Some("0.1.12"));
        // A failed sync is pending and keeps the known version.
        d.record_sync("e", "0.1.11", None);
        assert!(view_of(&d, "e").update_pending);
        // Update: now at the desktop version, no longer pending.
        d.record_sync(
            "a",
            "0.1.11",
            Some(&outcome(Decision::Update, Some("0.1.10"))),
        );
        let v = view_of(&d, "a");
        assert!(!v.update_pending);
        assert_eq!(v.t3_version.as_deref(), Some("0.1.11"));
        // UpToDate: the sandbox's own version.
        d.record_sync(
            "e",
            "0.1.11",
            Some(&outcome(Decision::UpToDate, Some("0.1.11"))),
        );
        assert!(!view_of(&d, "e").update_pending);
    }

    #[test]
    fn a_marked_sandbox_not_connected_from_here_is_left_alone() {
        let mut d = data();
        // A teammate connected "t": it has the server mark but is not in the local set.
        d.machines
            .push(machine("t", "org-me", "agent-browser", "running", true));
        let t = view_of(&d, "t");
        assert!(!t.connected);
        assert!(!sync_targets(&d, Ade::T3).contains(&"t".to_string()));
        // Once this computer connects it, it is a sync target.
        d.connected.insert("t".into());
        assert!(view_of(&d, "t").connected);
        assert!(sync_targets(&d, Ade::T3).contains(&"t".to_string()));
    }

    #[test]
    fn a_sandbox_of_an_unknown_ade_is_not_synced_as_the_default() {
        let mut d = data();
        // A newer app connected "n" from here to an ADE this build does not know.
        let mut n = machine("n", "org-me", "agent-browser", "running", true);
        n.metadata
            .insert("instabox-bridge".into(), "future-ade".into());
        d.machines.push(n);
        d.connected.insert("n".into());
        assert!(!sync_targets(&d, Ade::T3).contains(&"n".to_string()));
        assert_eq!(d.ade_of("n"), None);
    }

    // A closed local port: a test that reaches the network fails here, never at the real API.
    fn core_with(store: Arc<dyn ConnectedStore>) -> Arc<Core> {
        core_on(Url::parse("http://127.0.0.1:9/").unwrap(), store)
    }

    fn core_on(base: Url, store: Arc<dyn ConnectedStore>) -> Arc<Core> {
        Arc::new(Core::new(
            base,
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            store,
            Arc::new(|_, _| Ok(())),
            Arc::new(|_| {}),
            PathBuf::from("/nonexistent"),
        ))
    }

    fn connected_result(id: &str, version: &str) -> Connected {
        Connected {
            machine_id: id.into(),
            link: Some("t3code://pair?pairingUrl=x".into()),
            version: Some(version.into()),
            update_pending: false,
            host_id: None,
        }
    }

    #[tokio::test]
    async fn connecting_a_busy_sandbox_with_an_older_t3_offers_the_update() {
        let core = core_with(Arc::new(MemoryConnectedStore::default()));
        core.update(|i| {
            i.data_mut().machines = vec![machine("t", "org-me", "agent-browser", "running", true)];
            i.data_mut().me = Some(me());
            i.data_mut().orgs = data().orgs;
            i.rebuild();
        });
        let c = Connected {
            update_pending: true,
            host_id: None,
            ..connected_result("t", "0.1.9")
        };
        core.finish_connect(Ade::T3, None, Ok(c), "0.1.11", core.account(), false)
            .await
            .unwrap();
        let v = &core.state().sandboxes[0];
        assert!(v.connected && v.update_pending && !v.desktop_behind);
        assert_eq!(v.t3_version.as_deref(), Some("0.1.9"));
    }

    #[tokio::test]
    async fn connect_adds_to_the_local_set_and_delete_removes_it() {
        let store = Arc::new(MemoryConnectedStore::default());
        let core = core_with(store.clone());
        core.update(|i| {
            i.data_mut().machines = vec![machine("t", "org-me", "agent-browser", "running", true)];
            i.data_mut().templates = data().templates;
            i.data_mut().me = Some(me());
            i.data_mut().orgs = data().orgs;
            i.rebuild();
        });
        assert!(!core.state().sandboxes[0].connected);
        core.finish_connect(
            Ade::T3,
            None,
            Ok(connected_result("t", "0.1.11")),
            "0.1.11",
            core.account(),
            false,
        )
        .await
        .unwrap();
        assert!(store.load(7).contains("t"), "saved for the signed-in user");
        let s = core.state();
        assert!(s.sandboxes[0].connected);
        assert_eq!(s.sandboxes[0].t3_version.as_deref(), Some("0.1.11"));
        assert!(!s.sandboxes[0].desktop_behind);
        core.forget("t", core.account()).await;
        assert!(store.load(7).is_empty(), "removed");
        assert!(!core.state().sandboxes[0].connected);
    }

    #[tokio::test]
    async fn connecting_a_sandbox_with_a_newer_t3_marks_the_desktop_behind() {
        let core = core_with(Arc::new(MemoryConnectedStore::default()));
        core.update(|i| {
            i.data_mut().machines = vec![machine("t", "org-me", "agent-browser", "running", true)];
            i.data_mut().me = Some(me());
            i.data_mut().orgs = data().orgs;
            i.rebuild();
        });
        core.finish_connect(
            Ade::T3,
            None,
            Ok(connected_result("t", "0.1.12")),
            "0.1.11",
            core.account(),
            false,
        )
        .await
        .unwrap();
        let v = &core.state().sandboxes[0];
        assert!(v.desktop_behind && !v.update_pending);
        assert_eq!(v.t3_version.as_deref(), Some("0.1.12"));
    }

    /// A mock API that lists no machines, and an API key session on it.
    async fn listing_server() -> (wiremock::MockServer, Url) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/machines"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"machines": [], "nextCursor": null})),
            )
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).unwrap();
        (server, base)
    }

    fn sign_in_as(core: &Arc<Core>, base: &Url, user_id: i64) {
        let session = Session::load_from(
            base,
            Some("ibk_test".into()),
            Arc::new(MemoryStore::default()),
        )
        .unwrap();
        core.install_signed_in(session, core.account()).unwrap();
        core.update(|i| {
            let m = Me { user_id, ..me() };
            if let Some(s) = i.slots.first_mut() {
                s.cached_user_id = Some(user_id);
                s.cached_login = Some(m.login.clone());
                s.data.me = Some(m);
            } else {
                i.draft.me = Some(m);
            }
        });
    }

    /// A new core on `base` whose states go to `emitted`, as the popover gets them.
    fn launching_core(base: &Url, emitted: &Arc<Mutex<Vec<AppState>>>) -> Arc<Core> {
        let sink = emitted.clone();
        Arc::new(Core::new(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            Arc::new(MemoryConnectedStore::default()),
            Arc::new(|_, _| Ok(())),
            Arc::new(move |s: &AppState| sink.lock().unwrap().push(s.clone())),
            PathBuf::from("/nonexistent"),
        ))
    }

    /// Finds T3 Code here at 0.1.10 after `SECS` seconds, and no other app.
    fn slow_detect<const SECS: u64>(ade: Ade) -> Option<String> {
        std::thread::sleep(Duration::from_secs(SECS));
        (ade == Ade::T3).then(|| "0.1.10".to_string())
    }

    /// A launch, such as the restart after an update, with a saved session that reads slowly,
    /// as the keychain can: until the session is in place the state is starting, never signed
    /// out, so the popover never shows the sign-in to a signed-in user.
    #[tokio::test]
    async fn a_launch_with_a_saved_session_is_starting_until_it_is_in_place() {
        let (_server, base) = listing_server().await;
        let emitted = Arc::default();
        let core = launching_core(&base, &emitted);
        let s = core.state();
        assert!(s.starting && !s.signed_in, "get_state at launch");
        let b = base.clone();
        core.start_with(
            move || {
                std::thread::sleep(Duration::from_millis(200));
                Session::load_from(
                    &b,
                    Some("ibk_test".into()),
                    Arc::new(MemoryStore::default()),
                )
            },
            |_| None,
        )
        .await;
        let states = emitted.lock().unwrap().clone();
        assert!(!states.is_empty());
        assert!(
            states.iter().all(|s| s.starting || s.signed_in),
            "a state with the sign-in: {states:?}"
        );
        let s = core.state();
        assert!(s.signed_in && !s.starting);
    }

    /// The machine list, which also notes whether the last state had the apps found here.
    struct ListedAfterApps {
        emitted: Arc<Mutex<Vec<AppState>>>,
        apps_known: Arc<Mutex<Vec<bool>>>,
    }

    impl wiremock::Respond for ListedAfterApps {
        fn respond(&self, _: &wiremock::Request) -> wiremock::ResponseTemplate {
            let known = self
                .emitted
                .lock()
                .unwrap()
                .last()
                .is_some_and(|s| s.desktop(Ade::T3).is_some());
            self.apps_known.lock().unwrap().push(known);
            wiremock::ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"machines": [], "nextCursor": null}))
        }
    }

    /// A launch with a saved session whose apps take 2 s to be found: the signed-in view shows
    /// as soon as the session is read, before the apps are found. The first refresh asks for
    /// the machines only once they are, as before.
    #[tokio::test]
    async fn a_launch_shows_the_signed_in_view_before_the_apps_are_found() {
        use wiremock::matchers::{method, path};
        let emitted: Arc<Mutex<Vec<AppState>>> = Arc::default();
        let apps_known = Arc::new(Mutex::new(Vec::new()));
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("GET"))
            .and(path("/v1/machines"))
            .respond_with(ListedAfterApps {
                emitted: emitted.clone(),
                apps_known: apps_known.clone(),
            })
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).unwrap();
        let core = launching_core(&base, &emitted);
        let b = base.clone();
        let began = Instant::now();
        let shown = {
            let core = core.clone();
            let emitted = emitted.clone();
            tokio::spawn(async move {
                // The signed-in view, as the popover gets it.
                loop {
                    if emitted.lock().unwrap().iter().any(|s| s.signed_in) {
                        return (began.elapsed(), core.state().desktop(Ade::T3).is_some());
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
        };
        core.start_with(
            move || {
                Session::load_from(
                    &b,
                    Some("ibk_test".into()),
                    Arc::new(MemoryStore::default()),
                )
            },
            slow_detect::<2>,
        )
        .await;
        let (after, apps_then) = shown.await.unwrap();
        assert!(after < Duration::from_secs(1), "signed in after {after:?}");
        assert!(!apps_then, "the apps were found before the signed-in view");
        let states = emitted.lock().unwrap().clone();
        let first = states.iter().find(|s| s.signed_in).unwrap();
        assert!(!first.starting && first.desktop(Ade::T3).is_none());
        let asked = apps_known.lock().unwrap().clone();
        assert!(!asked.is_empty(), "the first refresh listed the machines");
        assert!(
            asked.iter().all(|k| *k),
            "the machines were listed before the apps were found"
        );
    }

    /// A launch with no saved session, or whose keychain does not read, shows the sign-in in
    /// its first state, before the apps on this computer are found, and never stays starting.
    #[tokio::test]
    async fn a_launch_without_a_saved_session_shows_the_sign_in_at_once() {
        struct Unreadable;
        impl TokenStore for Unreadable {
            fn load(&self) -> std::result::Result<Option<Tokens>, String> {
                Err("access denied".into())
            }
            fn save(&self, _: &Tokens) -> std::result::Result<(), String> {
                Err("access denied".into())
            }
            fn clear(&self) -> std::result::Result<(), String> {
                Ok(())
            }
        }
        let (_server, base) = listing_server().await;
        let stores: [Arc<dyn TokenStore>; 2] =
            [Arc::new(MemoryStore::default()), Arc::new(Unreadable)];
        for store in stores {
            let emitted = Arc::default();
            let core = launching_core(&base, &emitted);
            let b = base.clone();
            core.start_with(
                move || Session::load_from(&b, None, store),
                slow_detect::<1>,
            )
            .await;
            let first = emitted.lock().unwrap()[0].clone();
            assert!(!first.starting && !first.signed_in, "{first:?}");
            assert!(
                first.desktop(Ade::T3).is_none(),
                "the sign-in waited for the apps"
            );
            let s = core.state();
            assert!(!s.starting && !s.signed_in);
            assert_eq!(
                s.desktop(Ade::T3),
                Some("0.1.10"),
                "the apps were still found"
            );
        }
    }

    #[tokio::test]
    async fn the_connected_set_is_per_user_and_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connected.json");
        let (_server, base) = listing_server().await;
        let first = core_with(Arc::new(FileConnectedStore::new(path.clone())));
        first.update(|i| i.data_mut().me = Some(me()));
        first.remember("m1", first.account()).await;

        // A restart: nothing is loaded until the account is known.
        let again = Arc::new(Core::new(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            Arc::new(FileConnectedStore::new(path)),
            Arc::new(|_, _| Ok(())),
            Arc::new(|_| {}),
            PathBuf::from("/nonexistent"),
        ));
        assert!(again.lock().data().connected.is_empty());
        sign_in_as(&again, &base, 7);
        again.refresh(false).await;
        assert!(again.lock().data().connected.contains("m1"), "user 7's set");

        again.sign_out().await.unwrap();
        assert!(
            again.lock().data().connected.is_empty(),
            "gone with the account"
        );

        sign_in_as(&again, &base, 8);
        again.refresh(false).await;
        assert!(
            again.lock().data().connected.is_empty(),
            "another user does not get user 7's sandboxes"
        );
        sign_in_as(&again, &base, 7);
        again.refresh(false).await;
        assert!(again.lock().data().connected.contains("m1"), "kept on disk");
    }

    /// `listing_server`, which also answers `/v1/me`: a full refresh on it succeeds.
    async fn account_server() -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, _) = listing_server().await;
        Mock::given(method("GET"))
            .and(path("/v1/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "userId": 7, "login": "alex",
                "org": {"id": "org-me", "tier": "free", "kind": "personal"}
            })))
            .mount(&server)
            .await;
        server
    }

    /// A local front for a mock API that drops the next connections it gets, after reading
    /// the request and without an answer, as a lost network does, and passes the rest through.
    struct Flaky {
        base: Url,
        drops: Arc<Mutex<usize>>,
    }

    impl Flaky {
        async fn start(server: &wiremock::MockServer) -> Flaky {
            use tokio::io::AsyncReadExt;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
            let target = *server.address();
            let drops = Arc::new(Mutex::new(0usize));
            let left = drops.clone();
            tokio::spawn(async move {
                while let Ok((mut inbound, _)) = listener.accept().await {
                    let dropped = {
                        let mut n = left.lock().unwrap();
                        let some_left = *n > 0;
                        if some_left {
                            *n -= 1;
                        }
                        some_left
                    };
                    tokio::spawn(async move {
                        if dropped {
                            let _ = inbound.read(&mut [0u8; 4096]).await;
                            return;
                        }
                        if let Ok(mut outbound) = tokio::net::TcpStream::connect(target).await {
                            let _ =
                                tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                        }
                    });
                }
            });
            Flaky { base, drops }
        }

        /// Drops the next `n` new connections; `usize::MAX`: every one until set again. A
        /// connection the client keeps from before still works.
        fn drop_next(&self, n: usize) {
            *self.drops.lock().unwrap() = n;
        }
    }

    /// A core signed in on `flaky`, whose account is known.
    fn core_behind(flaky: &Flaky) -> Arc<Core> {
        let core = core_on(
            flaky.base.clone(),
            Arc::new(MemoryConnectedStore::default()),
        );
        sign_in_as(&core, &flaky.base, 7);
        core
    }

    #[tokio::test]
    async fn a_read_with_no_answer_runs_once_more_and_an_answer_never_does() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let core = core_with(Arc::new(MemoryConnectedStore::default()));
        let err = |status: u16, code: &str| crate::api::Error {
            status,
            code: code.into(),
            message: "m".into(),
            retryable: true,
            retry_after: None,
        };
        let calls = &AtomicUsize::new(0);

        let once_lost = core
            .read_again_on_no_answer("me", move || async move {
                match calls.fetch_add(1, SeqCst) {
                    0 => Err(err(0, "network")),
                    _ => Ok(1),
                }
            })
            .await;
        assert_eq!((once_lost, calls.swap(0, SeqCst)), (Ok(1), 2));

        let always_lost = core
            .read_again_on_no_answer("me", move || async move {
                calls.fetch_add(1, SeqCst);
                Err::<(), _>(err(0, "network"))
            })
            .await;
        assert!(always_lost.unwrap_err().is_network());
        assert_eq!(calls.swap(0, SeqCst), 2, "once more only");

        for answer in [err(503, "http_503"), err(401, "unauthenticated")] {
            let status = answer.status;
            let r = core
                .read_again_on_no_answer("me", move || {
                    let answer = answer.clone();
                    async move {
                        calls.fetch_add(1, SeqCst);
                        Err::<(), _>(answer)
                    }
                })
                .await;
            assert_eq!(r.unwrap_err().status, status);
            assert_eq!(calls.swap(0, SeqCst), 1, "an answer is final");
        }
    }

    #[tokio::test]
    async fn a_request_lost_once_in_a_full_refresh_is_read_again_and_shows_nothing() {
        let server = account_server().await;
        let flaky = Flaky::start(&server).await;
        let core = core_behind(&flaky);
        flaky.drop_next(1);
        core.refresh(true).await;
        assert_eq!(core.state().error, None);
        let reads = requests(&server).await;
        assert_eq!(
            reads.iter().filter(|r| *r == "GET /v1/machines").count(),
            1,
            "the lost read never reached the API, the second did: {reads:?}"
        );
        assert!(reads.contains(&"GET /v1/me".to_string()), "{reads:?}");
    }

    #[tokio::test]
    async fn a_full_refresh_with_no_answer_shows_plain_text_and_logs_reqwests() {
        // A closed local port: no request gets an answer.
        let core = core_with(Arc::new(MemoryConnectedStore::default()));
        sign_in_as(&core, &Url::parse("http://127.0.0.1:9/").unwrap(), 7);
        core.refresh(false).await;
        assert_eq!(core.state().error, None, "a poll stays silent");
        assert!(core.logs.lock().unwrap().is_empty(), "and logs nothing");

        core.refresh(true).await;
        let e = core.state().error.expect("error shown");
        assert_eq!(e, ErrorView::no_connection());
        assert_eq!(e.message, "Can't reach instabox. Check your connection.");
        let logs = core.logs.lock().unwrap().clone();
        for start in [
            "refresh: no answer for machines, reading again: network (0): ",
            "refresh: machines failed again: network (0): ",
            "refresh: no answer for me, reading again: network (0): ",
            "refresh: me failed again: network (0): ",
        ] {
            assert!(
                logs.iter().any(|l| l.starts_with(start)),
                "{start} {logs:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_next_full_refresh_that_works_clears_the_error_a_refresh_showed() {
        let server = account_server().await;
        let flaky = Flaky::start(&server).await;
        let core = core_behind(&flaky);
        flaky.drop_next(usize::MAX);
        core.refresh(true).await;
        assert_eq!(core.state().error, Some(ErrorView::no_connection()));

        flaky.drop_next(0);
        core.refresh(false).await;
        assert_eq!(
            core.state().error,
            Some(ErrorView::no_connection()),
            "a poll reads no account, so it leaves it"
        );
        core.refresh(true).await;
        assert_eq!(core.state().error, None);
    }

    #[tokio::test]
    async fn a_refresh_neither_replaces_nor_clears_an_actions_error() {
        let server = account_server().await;
        let flaky = Flaky::start(&server).await;
        let core = core_behind(&flaky);
        let boom = ErrorView::other("boom");
        flaky.drop_next(usize::MAX);
        let _ = core.settle::<()>(Err(boom.clone()));
        core.refresh(true).await;
        assert_eq!(core.state().error, Some(boom.clone()), "not replaced");

        // A refresh's error, then an action that fails the same way: the line is the action's.
        let _ = core.settle(Ok(()));
        core.refresh(true).await;
        assert_eq!(core.state().error, Some(ErrorView::no_connection()));
        let _ = core.settle::<()>(Err(ErrorView::no_connection()));

        flaky.drop_next(0);
        core.refresh(true).await;
        assert_eq!(
            core.state().error,
            Some(ErrorView::no_connection()),
            "the action's error stays"
        );
        let _ = core.settle::<()>(Err(boom.clone()));
        core.refresh(true).await;
        assert_eq!(core.state().error, Some(boom), "not cleared");
    }

    #[tokio::test]
    async fn an_answer_with_an_http_error_is_not_read_again() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let server = account_server().await;
        Mock::given(method("GET"))
            .and(path("/v1/machines"))
            .respond_with(ResponseTemplate::new(503).set_body_json(serde_json::json!({
                "error": {"code": "unavailable", "message": "Try again soon.", "retryable": true}
            })))
            // Ahead of the listing's answer.
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).unwrap();
        let core = core_on(base.clone(), Arc::new(MemoryConnectedStore::default()));
        sign_in_as(&core, &base, 7);
        core.refresh(true).await;
        let e = core.state().error.expect("error shown");
        assert_eq!(
            (e.message.as_str(), e.code.as_deref()),
            ("Try again soon.", Some("unavailable"))
        );
        server.verify().await;
        assert!(core.logs.lock().unwrap().is_empty(), "{:?}", core.logs);
    }

    #[test]
    fn progress_keeps_the_machine_id_and_failure_keeps_it_for_retry() {
        let start = ProgressView {
            kind: "create".into(),
            step: "creating".into(),
            machine_id: None,
            ade: Some(Ade::Cmux),
            error: None,
        };
        let p1 = progress_after(&start, &Step::Creating);
        assert_eq!(p1.machine_id, None);
        let p2 = progress_after(&p1, &Step::Created("m1".into()));
        let p3 = progress_after(&p2, &Step::Installing("0.1.10".into()));
        assert_eq!(p3.step, "installing");
        assert_eq!(p3.kind, "create");
        assert_eq!(p3.machine_id.as_deref(), Some("m1"));
        assert_eq!(p3.ade, Some(Ade::Cmux), "the ADE stays for Retry");
        let err = ErrorView::from(SandboxError::Setup {
            ade: Ade::T3,
            stderr_tail: "boom".into(),
        });
        let failed = fail_progress(Some(&p3), &err).unwrap();
        assert_eq!(failed.machine_id.as_deref(), Some("m1"));
        assert_eq!(failed.error, Some(err.clone()));
        assert_eq!(fail_progress(Some(&p1), &err), None, "nothing to retry yet");
    }

    fn failed_progress(id: &str) -> ProgressView {
        ProgressView {
            kind: "connect".into(),
            step: "installing".into(),
            machine_id: Some(id.into()),
            ade: Some(Ade::T3),
            error: Some(ErrorView::from(SandboxError::Setup {
                ade: Ade::T3,
                stderr_tail: "tar: bad".into(),
            })),
        }
    }

    #[test]
    fn a_failed_progress_ends_when_its_sandbox_is_gone() {
        let listed = vec![machine("m1", "org-me", "agent-browser", "running", false)];
        let kept = prune_progress(Some(failed_progress("m1")), &listed);
        assert_eq!(kept, Some(failed_progress("m1")), "still listed");
        assert_eq!(
            prune_progress(Some(failed_progress("m2")), &listed),
            None,
            "not listed"
        );
        let deleted = vec![machine("m1", "org-me", "agent-browser", "deleted", false)];
        assert_eq!(prune_progress(Some(failed_progress("m1")), &deleted), None);
        // A running create may not be listed yet: its flow ends it.
        let mut running = failed_progress("m2");
        running.error = None;
        assert_eq!(
            prune_progress(Some(running.clone()), &listed),
            Some(running)
        );
    }

    #[tokio::test]
    async fn deleting_the_sandbox_of_a_failed_progress_ends_it() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let m1 = serde_json::json!({
            "id": "m1", "name": "n", "state": "running",
            "template": {"id": "agent-browser"}, "spec": {"vcpus": 2, "memMiB": 4096},
            "metadata": {}, "orgId": "org-me"
        });
        Mock::given(method("DELETE"))
            .and(path("/v1/machines/m1"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "id": "op1", "machineId": "m1", "type": "delete", "state": "succeeded",
                "machine": m1
            })))
            .mount(&server)
            .await;
        // A list that still shows the sandbox: the delete itself ends the progress.
        Mock::given(method("GET"))
            .and(path("/v1/machines"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"machines": [m1], "nextCursor": null})),
            )
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).unwrap();
        let core = Arc::new(Core::new(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            Arc::new(MemoryConnectedStore::default()),
            Arc::new(|_, _| Ok(())),
            Arc::new(|_| {}),
            PathBuf::from("/nonexistent"),
        ));
        let session = Session::load_from(
            &base,
            Some("ibk_test".into()),
            Arc::new(MemoryStore::default()),
        )
        .unwrap();
        assert!(core.install_session(session, core.account()));
        core.update(|i| {
            i.data_mut().me = Some(me());
            i.state.progress = Some(failed_progress("m1"));
        });
        core.delete("m1").await.unwrap();
        assert_eq!(core.state().progress, None);
    }

    #[test]
    fn dismiss_ends_the_progress_and_its_copy_of_the_error_only() {
        let core = core_with(Arc::new(MemoryConnectedStore::default()));
        let p = failed_progress("m1");
        core.update(|i| {
            i.state.error = p.error.clone();
            i.state.progress = Some(p.clone());
        });
        core.dismiss_progress();
        assert_eq!(core.state().progress, None);
        assert_eq!(core.state().error, None);
        core.update(|i| {
            i.state.error = Some(ErrorView::other("Unknown organization"));
            i.state.progress = Some(p.clone());
        });
        core.dismiss_progress();
        assert_eq!(core.state().progress, None);
        assert_eq!(
            core.state().error,
            Some(ErrorView::other("Unknown organization")),
            "another error stays"
        );
    }

    #[test]
    fn a_new_desktop_version_brings_the_connected_sandboxes() {
        let core = core_with(Arc::new(MemoryConnectedStore::default()));
        let mut i = core.lock();
        *i.data_mut() = data();
        assert!(
            i.set_desktop_version(Ade::T3, Some("0.1.10".into()))
                .is_empty(),
            "first read"
        );
        let jobs = i.set_desktop_version(Ade::T3, Some("0.1.11".into()));
        let job = &jobs[0];
        assert_eq!(job.version, "0.1.11");
        assert_eq!(job.ids, ["a", "b"]);
        assert!(i.set_desktop_version(Ade::T3, None).is_empty());
        assert_eq!(i.state.t3, None);
    }

    #[test]
    fn ades_hold_the_desktop_versions_and_t3_mirrors_its_own() {
        let core = core_with(Arc::new(MemoryConnectedStore::default()));
        let s = core.state();
        // Listed from the start; nothing is found before the first look. cmux, Paradev and Rex are
        // macOS only.
        if cfg!(target_os = "macos") {
            assert_eq!(
                s.ades,
                vec![
                    AdeView::new(Ade::T3, None),
                    AdeView::new(Ade::Cmux, None),
                    AdeView::new(Ade::Orca, None),
                    AdeView::new(Ade::Paradev, None),
                    AdeView::new(Ade::Paseo, None),
                    AdeView::new(Ade::Herdr, None),
                    AdeView::new(Ade::Amp, None),
                    AdeView::new(Ade::Rex, None)
                ]
            );
        }
        if cfg!(windows) {
            assert_eq!(
                s.ades,
                vec![
                    AdeView::new(Ade::T3, None),
                    AdeView::new(Ade::Orca, None),
                    AdeView::new(Ade::Paseo, None),
                    AdeView::new(Ade::Herdr, None),
                    AdeView::new(Ade::Amp, None)
                ]
            );
        }
        if cfg!(target_os = "linux") {
            assert_eq!(
                s.ades,
                vec![
                    AdeView::new(Ade::T3, None),
                    AdeView::new(Ade::Herdr, None),
                    AdeView::new(Ade::Amp, None)
                ]
            );
        }
        assert_eq!((s.t3.as_deref(), s.desktop(Ade::T3)), (None, None));

        let mut s = AppState::default();
        s.set_desktop(Ade::T3, Some("0.1.10".into()));
        assert_eq!(s.t3.as_deref(), Some("0.1.10"));
        assert_eq!(s.desktop(Ade::T3), Some("0.1.10"));
        let j = serde_json::to_value(&s).unwrap();
        assert_eq!(
            j["ades"],
            serde_json::json!([{
                "id": "t3", "name": "T3 Code", "shortName": "T3", "version": "0.1.10",
                "downloadUrl": "https://github.com/pingdotgg/t3code/releases/latest",
                "app": null
            }])
        );
        s.set_desktop(Ade::T3, None);
        assert_eq!(s.ades.len(), 1, "one entry per ADE");
        assert_eq!((s.t3.as_deref(), s.desktop(Ade::T3)), (None, None));
        s.set_desktop(Ade::T3, Some("0.1.11".into()));
        s.old_app = Some(OldAppView {
            paths: vec!["/Applications/Instabox.app".into()],
        });
        let out = s.signed_out();
        assert_eq!(out.ades, s.ades, "desktop facts stay");
        assert_eq!(out.t3.as_deref(), Some("0.1.11"));
        assert_eq!(out.old_app, s.old_app, "the old app on this computer stays");
    }

    #[test]
    fn a_sandbox_ade_comes_from_its_mark() {
        let mut d = data();
        // a carries the mark v0.1.x wrote; f has none; "x" is not listed.
        assert_eq!(d.ade_of("a"), Some(Ade::T3));
        assert_eq!(d.ade_of("f"), Some(Ade::default()));
        assert_eq!(d.ade_of("x"), Some(Ade::default()));
        d.machines[0]
            .metadata
            .insert("instabox-bridge".into(), "other".into());
        assert_eq!(
            d.ade_of("a"),
            None,
            "an ADE this build does not know is not the default"
        );
        let views = sandbox_views(&data(), Some("org-me"), now());
        let ades: Vec<Vec<Ade>> = views.iter().map(|v| v.ades.clone()).collect();
        assert_eq!(ids(&views), ["a", "e", "f", "g"]);
        assert_eq!(ades, [vec![Ade::T3], vec![Ade::T3], vec![], vec![]]);
    }

    #[test]
    fn a_sandbox_of_amp_orbs_never_defaults_to_an_ade() {
        let mut d = data();
        // f has no mark, so it would default to T3; as an orb it has no ADE at all.
        let f = d.machines.iter_mut().find(|m| m.id == "f").unwrap();
        f.metadata
            .insert(crate::orbs::ROLE_KEY.into(), crate::orbs::ROLE_ORB.into());
        assert_eq!(d.ade_of("f"), None);
        assert_eq!(d.pinned_ade_of("f"), None);
        assert!(d.ades_of("f").is_empty());
        let views = sandbox_views(&d, Some("org-me"), now());
        let f = views.iter().find(|v| v.id == "f").unwrap();
        assert_eq!(f.role, Some(crate::orbs::Role::Orb));
        assert!(!f.connected);
    }

    #[test]
    fn a_sandbox_with_several_ades_keeps_t3_in_step() {
        let mut d = data();
        // a: cmux first, then T3. b (running, connected, other org): cmux only.
        for (i, ades) in [(0, vec![Ade::Cmux, Ade::T3]), (1, vec![Ade::Cmux])] {
            let md = &mut d.machines[i].metadata;
            md.clear();
            for a in ades {
                view::mark(md, a);
            }
        }
        assert_eq!(d.machines[0].metadata["instabox-bridge"], "t3");
        assert_eq!(d.ades_of("a"), [Ade::Cmux, Ade::T3]);
        assert_eq!(d.ade_of("a"), Some(Ade::Cmux), "the first one");
        assert_eq!(d.ade_of("b"), Some(Ade::Cmux), "a cmux mark routes to cmux");
        assert_eq!(d.pinned_ade_of("a"), Some(Ade::T3));
        assert_eq!(d.pinned_ade_of("b"), None);
        assert_eq!(
            sync_targets(&d, Ade::T3),
            ["a"],
            "b has no T3 to bring along"
        );
        assert_eq!(sync_targets(&d, Ade::Cmux), ["a", "b"]);
        // No mark: the sandbox has no ADE, and an action with none asked uses the default.
        assert_eq!(d.ades_of("f"), []);
        assert_eq!(d.ade_of("f"), Some(Ade::T3));
        assert_eq!(d.pinned_ade_of("f"), Some(Ade::T3));
        // A mark keeps the ADEs this build knows and skips the rest.
        let md = &mut d.machines[0].metadata;
        md.insert("instabox-bridge".into(), "t3".into());
        md.insert("instabox-ades".into(), "future-ade,t3".into());
        assert_eq!(d.ade_of("a"), Some(Ade::T3));
        assert_eq!(d.pinned_ade_of("a"), Some(Ade::T3));
        let md = &mut d.machines[0].metadata;
        md.insert("instabox-bridge".into(), "future-ade".into());
        md.insert("instabox-ades".into(), "future-ade".into());
        assert_eq!((d.ade_of("a"), d.pinned_ade_of("a")), (None, None));
        // Only the list, with no instabox-bridge, is a mark too.
        d.machines[0].metadata.remove("instabox-bridge");
        assert_eq!(d.ade_of("a"), None);
        assert!(!sync_targets(&d, Ade::T3).contains(&"a".to_string()));
    }

    #[tokio::test]
    async fn the_ades_on_this_computer_are_looked_for_at_once_in_their_order() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        static STARTED: AtomicUsize = AtomicUsize::new(0);
        // Each look waits until both have started. One after the other, the first would give
        // up after 5 s and find nothing.
        fn meet(ade: Ade) -> Option<String> {
            STARTED.fetch_add(1, SeqCst);
            let deadline = Instant::now() + Duration::from_secs(5);
            while STARTED.load(SeqCst) < 2 {
                if Instant::now() > deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Some(format!("{}-1.0", ade.id()))
        }
        let found = detect_each(vec![Ade::Cmux, Ade::T3], meet).await;
        assert_eq!(
            found,
            vec![
                (Ade::Cmux, Some("cmux-1.0".to_string())),
                (Ade::T3, Some("t3-1.0".to_string()))
            ]
        );
        // An ADE that is not found leaves the others alone.
        fn only_t3(ade: Ade) -> Option<String> {
            (ade == Ade::T3).then(|| "0.1.10".into())
        }
        assert_eq!(
            detect_each(vec![Ade::T3, Ade::Cmux], only_t3).await,
            vec![(Ade::T3, Some("0.1.10".into())), (Ade::Cmux, None)]
        );
    }

    #[test]
    fn the_sync_version_is_the_known_desktop_version() {
        let core = core_with(Arc::new(MemoryConnectedStore::default()));
        let mut i = core.lock();
        assert_eq!(i.sync_version(Ade::T3), None, "not found yet");
        i.state.set_desktop(Ade::T3, Some("0.1.10".into()));
        assert!(Ade::T3.pins_local_version());
        assert_eq!(i.sync_version(Ade::T3).as_deref(), Some("0.1.10"));
    }

    #[test]
    fn pairing_links_may_be_opened_by_the_ui_and_token_links_never() {
        for a in ade::ALL {
            match a.open() {
                Open::Pair(p) => {
                    assert!(allowed_url(&(p.link)("https://x.test", "c")), "{a:?}");
                }
                Open::Link(l) => {
                    let login = SshLogin {
                        host: "ssh.example.test",
                        port: 2222,
                        user: "ibssh_x",
                        title: "box",
                    };
                    // It holds an SSH token: only `open_link` opens it, in the app it found.
                    assert!(!allowed_url(&(l.link)(&login)), "{a:?}");
                }
                // No link at all: the token goes into the SSH config, never into a URL.
                Open::SshHost(_) => assert!(!allowed_url("://x"), "{a:?}"),
                Open::Host(h) => {
                    // Only `open_host` opens them, in the app it checked.
                    assert!(!allowed_url(h.setup_link), "{a:?}");
                    assert!(!allowed_url(&(h.link)("0123456789abcdef0123456789abcdef")));
                }
                // No link at all: the token goes on the ssh command line in a terminal.
                Open::Terminal(_) => assert!(!allowed_url("://x"), "{a:?}"),
            }
        }
        assert!(!allowed_url("t3codex://x"));
        assert!(!allowed_url("cmux-nightly://ssh?host=x"));
    }

    #[tokio::test]
    async fn the_ssh_command_leaves_the_error_line_alone() {
        let ssh = Arc::new(MemorySshStore::default());
        ssh.save("m1", Kind::Ordinary, &ssh_token()).unwrap();
        let base = api_base(None);
        let core = Arc::new(Core::new(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            ssh,
            Arc::new(MemoryConnectedStore::default()),
            Arc::new(|_, _| Ok(())),
            Arc::new(|_| {}),
            PathBuf::from("/nonexistent"),
        ));
        let boom = Some(ErrorView::other("boom"));
        core.update(|i| i.state.error = boom.clone());
        assert!(core.ssh_command("m1").await.is_err(), "signed out");
        assert_eq!(core.state().error, boom, "a failure shows in the row");
        // An API key session; the stored token is reused, so no request is made.
        let session = Session::load_from(
            &base,
            Some("ibk_test".into()),
            Arc::new(MemoryStore::default()),
        )
        .unwrap();
        assert!(core.install_session(session, core.account()));
        core.update(|i| i.state.error = boom.clone());
        assert_eq!(
            core.ssh_command("m1").await.unwrap(),
            "ssh ibssh_x@ssh.example.test"
        );
        assert_eq!(core.state().error, boom, "success does not clear it");
    }

    #[test]
    fn small_decisions() {
        assert_eq!(refresh_interval(true), Duration::from_secs(5));
        assert_eq!(refresh_interval(false), Duration::from_secs(30));
        assert_eq!(api_base(None).as_str(), "https://api.instabox.sh/");
        assert_eq!(
            api_base(Some("http://localhost:8080".into())).as_str(),
            "http://localhost:8080/"
        );
        assert_eq!(
            api_base(Some("nope".into())).as_str(),
            "https://api.instabox.sh/"
        );
        assert!(allowed_url("https://github.com/x"));
        assert!(allowed_url("t3code://pair?pairingUrl=x"));
        assert!(!allowed_url("file:///etc/passwd"));
        assert!(!allowed_url("javascript:alert(1)"));
        assert_eq!(parse_provider("github"), Some(Provider::GitHub));
        assert_eq!(parse_provider("x"), None);
        assert_eq!(parse_mcp_client("claudeCode"), Some(McpClient::ClaudeCode));
        assert_eq!(parse_mcp_client("codex"), Some(McpClient::Codex));
        assert_eq!(mcp_status(false, false, true).claude_code, None);
        assert_eq!(mcp_status(true, false, true).claude_code, Some(false));
    }

    // ---- Core ----

    fn tokens() -> Tokens {
        // The real clock: the session must not refresh before the logout call.
        Tokens {
            access_token: "iba_a".into(),
            access_expires_at: Utc::now() + chrono::Duration::hours(1),
            refresh_token: "ibr_a".into(),
            refresh_expires_at: Utc::now() + chrono::Duration::days(30),
        }
    }

    fn ssh_token() -> crate::api::SshToken {
        crate::api::SshToken {
            host: "ssh.example.test".into(),
            port: 22,
            token: "ibssh_x".into(),
            command: "ssh ibssh_x@ssh.example.test".into(),
            expires_at: Some(Utc::now() + chrono::Duration::days(20)),
            host_key_fingerprint: None,
            background: false,
        }
    }

    /// Signs out a token session against a mock API whose logout answers `status`.
    async fn sign_out_with_logout(status: u16) {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/logout"))
            .and(header("authorization", "Bearer iba_a"))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).unwrap();
        let store = Arc::new(MemoryStore::with(tokens()));
        let keys = Arc::new(MemoryKeyStore::default());
        keys.save("ibk_secret").unwrap();
        let ssh = Arc::new(MemorySshStore::default());
        ssh.save("a", Kind::Ordinary, &ssh_token()).unwrap();
        ssh.save("a", Kind::Background, &ssh_token()).unwrap();
        ssh.save("e", Kind::Ordinary, &ssh_token()).unwrap();
        let connected = Arc::new(MemoryConnectedStore::default());
        connected.add(7, "a", &crate::gate::Open).unwrap();
        let emitted = Arc::new(Mutex::new(Vec::<AppState>::new()));
        let sink = emitted.clone();
        let core = Arc::new(Core::new(
            base.clone(),
            keys.clone(),
            ssh.clone(),
            connected.clone(),
            Arc::new(|_, _| Ok(())),
            Arc::new(move |s| sink.lock().unwrap().push(s.clone())),
            PathBuf::from("/nonexistent"),
        ));
        let session = Session::load_from(&base, None, store.clone()).expect("session");
        assert!(core.install_session(session, core.account()));
        core.update(|i| {
            *i.data_mut() = data();
            i.data_mut().connected_user = Some(7);
            i.rebuild();
            i.state.set_desktop(Ade::T3, Some("0.1.10".into()));
            i.state.start_at_login = true;
        });
        assert!(core.state().signed_in);
        assert!(!core.state().sandboxes.is_empty());

        core.sign_out().await.unwrap();

        assert_eq!(store.load().unwrap(), None, "tokens cleared");
        assert_eq!(keys.load().unwrap(), None, "MCP key cleared");
        for kind in [Kind::Ordinary, Kind::Background] {
            assert_eq!(ssh.load("a", kind).unwrap(), None, "SSH tokens cleared");
            assert_eq!(ssh.load("e", kind).unwrap(), None);
        }
        let s = core.state();
        assert!(!s.signed_in);
        assert!(s.sandboxes.is_empty() && s.orgs.is_empty() && s.login.is_none());
        assert!(core.lock().data().connected.is_empty(), "no connected set");
        assert!(connected.load(7).contains("a"), "kept on disk for user 7");
        assert_eq!(s.t3.as_deref(), Some("0.1.10"), "desktop facts stay");
        assert_eq!(s.desktop(Ade::T3), Some("0.1.10"));
        assert!(s.start_at_login);
        assert!(
            !emitted.lock().unwrap().last().unwrap().signed_in,
            "state emitted"
        );
        assert!(core.client().is_err(), "no client after sign-out");
        for _ in 0..50 {
            if !server
                .received_requests()
                .await
                .unwrap_or_default()
                .is_empty()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Dropping the server checks the one logout call.
    }

    #[tokio::test]
    async fn sign_out_ends_the_server_session_and_clears_every_secret() {
        sign_out_with_logout(204).await;
    }

    #[tokio::test]
    async fn sign_out_goes_on_when_the_logout_call_fails() {
        sign_out_with_logout(500).await;
    }

    type WithSession = (
        Arc<Core>,
        Arc<MemoryStore>,
        Arc<MemoryKeyStore>,
        Arc<MemorySshStore>,
        Arc<tokio::sync::Notify>,
    );

    /// A core signed in with `tok` against `server`, its token, key and SSH stores, and a
    /// signal that fires when the state shows the sign-in screen.
    fn core_with_session(server_uri: &str, tok: Tokens) -> WithSession {
        let base = Url::parse(server_uri).unwrap();
        let store = Arc::new(MemoryStore::with(tok));
        let keys = Arc::new(MemoryKeyStore::default());
        keys.save("ibk_secret").unwrap();
        let ssh = Arc::new(MemorySshStore::default());
        ssh.save("a", Kind::Ordinary, &ssh_token()).unwrap();
        ssh.save("a", Kind::Background, &ssh_token()).unwrap();
        let signed_out = Arc::new(tokio::sync::Notify::new());
        let signal = signed_out.clone();
        let core = Arc::new(Core::new(
            base.clone(),
            keys.clone(),
            ssh.clone(),
            Arc::new(MemoryConnectedStore::default()),
            Arc::new(|_, _| Ok(())),
            Arc::new(move |s: &AppState| {
                if !s.signed_in {
                    signal.notify_one();
                }
            }),
            PathBuf::from("/nonexistent"),
        ));
        let session = Session::load_from(&base, None, store.clone()).expect("session");
        assert!(core.install_session(session, core.account()));
        (core, store, keys, ssh, signed_out)
    }

    /// A home that is not a full path, such as the empty one of a user without a home (or a
    /// Unix path on Windows), has no hosts file. A sign-out of a known account removes nothing
    /// there and still succeeds, and so do account switches and a renewal pass.
    #[tokio::test]
    async fn sign_outs_and_account_switches_without_a_home_succeed_and_write_nothing() {
        let (_server, base) = listing_server().await;
        for home in ["", "nowhere"] {
            let (core, _) = recording_core(
                base.clone(),
                Arc::new(MemoryKeyStore::default()),
                Arc::new(MemorySshStore::default()),
                PathBuf::from(home),
            );
            let core = Arc::new(core);
            sign_in_as(&core, &base, 7);
            assert_eq!(core.lock().data().user(), Some(7));
            assert_eq!(core.sign_out().await, Ok(()), "{home:?}");
            assert!(!core.state().signed_in);
            // Another account signs in, and a third one on top of it.
            sign_in_as(&core, &base, 8);
            sign_in_as(&core, &base, 9);
            assert_eq!(core.state().error, None, "{home:?}");
            assert_eq!(core.renew_ssh_hosts(None).await, Vec::<String>::new());
            assert_eq!(core.sign_out().await, Ok(()), "{home:?}");
            assert!(!Path::new(home).join(".ssh").exists());
        }
    }

    #[tokio::test]
    async fn sign_out_clears_secrets_without_waiting_for_the_server() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/logout"))
            .respond_with(ResponseTemplate::new(204).set_delay(Duration::from_secs(10)))
            .mount(&server)
            .await;
        let (core, store, keys, ssh, _) = core_with_session(&server.uri(), tokens());
        let started = std::time::Instant::now();
        core.sign_out().await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "sign_out waited for the server"
        );
        assert_eq!(store.load().unwrap(), None, "tokens cleared");
        assert_eq!(keys.load().unwrap(), None, "MCP key cleared");
        for kind in [Kind::Ordinary, Kind::Background] {
            assert_eq!(ssh.load("a", kind).unwrap(), None, "SSH tokens cleared");
        }
    }

    #[tokio::test]
    async fn sign_out_never_refreshes_and_logs_out_with_the_captured_token() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/refresh"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/logout"))
            .and(header("authorization", "Bearer iba_a"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        // The access token is about to expire: bearer() would refresh it.
        let mut tok = tokens();
        tok.access_expires_at = Utc::now() + chrono::Duration::seconds(5);
        let (core, store, _keys, _ssh, _) = core_with_session(&server.uri(), tok);
        core.sign_out().await.unwrap();
        assert_eq!(store.load().unwrap(), None);
        for _ in 0..50 {
            let n = server.received_requests().await.unwrap_or_default().len();
            if n > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Dropping the server checks: one logout with the old token, no refresh.
    }

    #[tokio::test]
    async fn sign_out_without_a_session_still_clears_the_mcp_key() {
        let keys = Arc::new(MemoryKeyStore::default());
        keys.save("ibk_secret").unwrap();
        let core = Core::new(
            api_base(None),
            keys.clone(),
            Arc::new(MemorySshStore::default()),
            Arc::new(MemoryConnectedStore::default()),
            Arc::new(|_, _| Ok(())),
            Arc::new(|_| {}),
            PathBuf::from("/nonexistent"),
        );
        core.sign_out().await.unwrap();
        assert_eq!(keys.load().unwrap(), None);
    }

    #[test]
    fn failures_of_small_commands_set_state_error() {
        let core = Core::new(
            api_base(None),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            Arc::new(MemoryConnectedStore::default()),
            Arc::new(|_, _| Ok(())),
            Arc::new(|_| {}),
            PathBuf::from("/nonexistent"),
        );
        assert!(core.switch_org("nope").is_err());
        assert_eq!(core.state().error.unwrap().message, "Unknown organization");
        assert!(core.open_url("file:///etc/passwd").is_err());
        assert_eq!(
            core.state().error.unwrap().message,
            "This link cannot be opened"
        );
        core.open_url("https://github.com/x").unwrap();
        assert_eq!(core.state().error, None, "next success clears it");
    }

    #[test]
    fn the_old_app_is_offered_until_cleared() {
        let emitted = Arc::new(Mutex::new(Vec::<AppState>::new()));
        let sink = emitted.clone();
        let core = Core::new(
            api_base(None),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            Arc::new(MemoryConnectedStore::default()),
            Arc::new(|_, _| Ok(())),
            Arc::new(move |s| sink.lock().unwrap().push(s.clone())),
            PathBuf::from("/nonexistent"),
        );
        assert_eq!(core.state().old_app, None);
        let old = OldAppView {
            paths: vec!["/Applications/Instabox.app".into()],
        };
        core.set_old_app(Some(old.clone()));
        assert_eq!(core.state().old_app, Some(old.clone()));
        assert_eq!(emitted.lock().unwrap().last().unwrap().old_app, Some(old));
        // Moved to the Trash, or Not now.
        core.set_old_app(None);
        assert_eq!(core.state().old_app, None);
        assert_eq!(emitted.lock().unwrap().last().unwrap().old_app, None);
    }

    #[test]
    fn settle_sets_and_clears_the_error() {
        let core = Core::new(
            api_base(None),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            Arc::new(MemoryConnectedStore::default()),
            Arc::new(|_, _| Ok(())),
            Arc::new(|_| {}),
            PathBuf::from("/nonexistent"),
        );
        assert!(core.settle::<()>(Err(ErrorView::other("boom"))).is_err());
        assert_eq!(core.state().error, Some(ErrorView::other("boom")));
        core.settle(Ok(())).unwrap();
        assert_eq!(core.state().error, None);
    }

    #[test]
    fn a_new_sign_in_code_clears_the_expired_one() {
        let core = core_on(
            Url::parse("http://127.0.0.1:9").unwrap(),
            Arc::new(MemoryConnectedStore::default()),
        );
        let expired = ErrorView::from_auth(&auth::Error::Expired);
        assert!(core.settle::<()>(Err(expired.clone())).is_err());
        assert_eq!(core.state().error, Some(expired));
        core.update(|i| i.show_sign_in_code("WXYZ-1234".into()));
        let s = core.state();
        assert_eq!(s.sign_in_code.as_deref(), Some("WXYZ-1234"));
        assert_eq!(s.error, None);
    }

    #[tokio::test]
    async fn sign_out_during_a_refresh_keeps_the_store_empty_and_logs_out() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let rotated = Tokens {
            access_token: "iba_new".into(),
            access_expires_at: Utc::now() + chrono::Duration::hours(1),
            refresh_token: "ibr_new".into(),
            refresh_expires_at: Utc::now() + chrono::Duration::days(30),
        };
        Mock::given(method("POST"))
            .and(path("/v1/auth/refresh"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::to_value(&rotated).unwrap())
                    .set_delay(Duration::from_millis(800)),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/logout"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let mut tok = tokens();
        tok.access_expires_at = Utc::now() + chrono::Duration::seconds(5);
        let (core, store, _keys, _ssh, _) = core_with_session(&server.uri(), tok);
        // An API call already in flight (a poll), holding the old session: it refreshes.
        let s = core.lock().session().clone().unwrap();
        let call = tokio::spawn(async move { s.bearer().await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        core.sign_out().await.unwrap();
        assert_eq!(store.load().unwrap(), None, "cleared right after sign_out");
        let got = call.await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let reqs = server.received_requests().await.unwrap_or_default();
        let logouts = reqs
            .iter()
            .filter(|r| r.url.path() == "/v1/auth/logout")
            .count();
        assert!(
            got.is_err(),
            "the late refresh reports a signed-out session"
        );
        assert_eq!(logouts, 1, "the logout was sent with the token it had");
        assert_eq!(
            store.load().unwrap(),
            None,
            "rotated tokens saved back after sign_out"
        );
    }

    struct FailingConnected;
    impl ConnectedStore for FailingConnected {
        fn load(&self, _: i64) -> std::collections::HashSet<String> {
            Default::default()
        }
        fn add(&self, _: i64, _: &str, _: &dyn Gate) -> Result<(), String> {
            Err("disk full".into())
        }
        fn remove(&self, _: i64, _: &str, _: &dyn Gate) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_failed_connected_list_save_stays_visible_after_connect() {
        let core = core_with(Arc::new(FailingConnected));
        core.update(|i| {
            i.data_mut().machines = vec![machine("t", "org-me", "agent-browser", "running", true)];
            i.data_mut().me = Some(me());
            i.data_mut().orgs = data().orgs;
            i.rebuild();
        });
        core.finish_connect(
            Ade::T3,
            None,
            Ok(connected_result("t", "0.1.11")),
            "0.1.11",
            core.account(),
            false,
        )
        .await
        .unwrap();
        let e = core.state().error.expect("error shown");
        assert!(e.message.contains("disk full"), "{e:?}");
    }

    fn machine_json() -> serde_json::Value {
        serde_json::json!({
            "id": "m1", "name": "n", "state": "running", "revision": 1,
            "template": {"id": "agent-browser", "version": 1, "digest": "d"},
            "spec": {"vcpus": 2, "memMiB": 4096, "persistentDiskGiB": 10},
            "runtime": {"ready": true}, "autoSuspendAfterSeconds": 1800,
            "maxRunMinutes": -1, "runStartedAt": null, "cooldownUntil": null,
            "metadata": {}, "orgId": "o1", "free": false, "operationId": null
        })
    }

    /// A mock API for one running sandbox `m1` that can pair; `delay` slows the pairing.
    async fn pairing_server(delay: Duration) -> (wiremock::MockServer, Url) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/machines/m1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(machine_json()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/machines"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"machines": [], "nextCursor": null})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/exec"))
            .and(body_string_contains("t3 pair"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!(
                        {"stdout": "Token: abc123\n", "stderr": "", "exitCode": 0}
                    ))
                    .set_delay(delay),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/ports"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!(
                {"id": "p1", "port": 3774, "url": "https://m1.example.test", "access": "public"}
            )))
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).unwrap();
        (server, base)
    }

    #[tokio::test]
    async fn a_failed_connected_list_save_stays_visible_after_pair_again() {
        let (_server, base) = pairing_server(Duration::ZERO).await;
        let core = core_on(base.clone(), Arc::new(FailingConnected));
        sign_in_as(&core, &base, 7);
        core.pair_again("m1", None).await.unwrap();
        let e = core.state().error.expect("error shown");
        assert!(e.message.contains("disk full"), "{e:?}");
    }

    #[tokio::test]
    async fn pair_again_in_flight_during_sign_out_remembers_nothing() {
        let (_server, base) = pairing_server(Duration::from_millis(600)).await;
        let store = Arc::new(MemoryConnectedStore::default());
        let core = core_on(base.clone(), store.clone());
        sign_in_as(&core, &base, 7);
        let c = core.clone();
        let call = tokio::spawn(async move { c.pair_again("m1", None).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        core.sign_out().await.unwrap();
        let _ = call.await.unwrap();
        // Another account signs in meanwhile.
        sign_in_as(&core, &base, 8);
        assert!(store.load(7).is_empty() && store.load(8).is_empty());
        assert!(core.lock().data().connected.is_empty());
    }

    #[tokio::test]
    async fn a_connect_result_after_sign_out_is_dropped() {
        let store = Arc::new(MemoryConnectedStore::default());
        let core = core_with(store.clone());
        core.update(|i| i.data_mut().me = Some(me()));
        let started = core.account();
        core.sign_out().await.unwrap();
        // The same user signs in again: still a new account count.
        let base = Url::parse("http://127.0.0.1:9").unwrap();
        sign_in_as(&core, &base, 7);
        let before = core.state();
        core.finish_connect(
            Ade::T3,
            None,
            Ok(connected_result("t", "0.1.11")),
            "0.1.11",
            started,
            false,
        )
        .await
        .unwrap();
        assert!(store.load(7).is_empty(), "nothing remembered");
        assert!(core.lock().data().connected.is_empty());
        assert_eq!(core.state().error, before.error);
    }

    #[tokio::test]
    async fn a_refresh_started_for_one_account_does_not_fill_the_next() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/machines"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({
                        "machines": [machine_json()], "nextCursor": null
                    }))
                    .set_delay(Duration::from_millis(600)),
            )
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).unwrap();
        let core = core_on(base.clone(), Arc::new(MemoryConnectedStore::default()));
        sign_in_as(&core, &base, 7);
        let c = core.clone();
        let call = tokio::spawn(async move { c.refresh(false).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        core.sign_out().await.unwrap();
        sign_in_as(&core, &base, 8);
        call.await.unwrap();
        assert!(
            core.lock().data().machines.is_empty(),
            "A's machines dropped"
        );
        assert_ne!(core.lock().data().connected_user, Some(7));
    }

    #[tokio::test]
    async fn an_unreadable_connected_list_is_reported_once_and_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connected.json");
        std::fs::write(&path, "{not json").unwrap();
        let (_server, base) = listing_server().await;
        let core = core_on(
            base.clone(),
            Arc::new(FileConnectedStore::new(path.clone())),
        );
        sign_in_as(&core, &base, 7);
        core.refresh(false).await;
        let e = core.state().error.expect("error shown");
        assert!(
            e.message
                .contains("Could not read the list of connected sandboxes"),
            "{e:?}"
        );
        assert!(core.lock().data().connected.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), b"{not json");
    }

    #[tokio::test]
    async fn a_pair_again_that_fails_after_sign_out_leaves_no_error_for_the_next_account() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/machines/m1"))
            .respond_with(
                ResponseTemplate::new(500)
                    .set_body_json(serde_json::json!({"error": {
                        "code": "boom", "message": "failed", "retryable": false}}))
                    .set_delay(Duration::from_millis(500)),
            )
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).unwrap();
        let core = core_on(base.clone(), Arc::new(MemoryConnectedStore::default()));
        sign_in_as(&core, &base, 7);
        let c = core.clone();
        let call = tokio::spawn(async move { c.pair_again("m1", None).await });
        tokio::time::sleep(Duration::from_millis(150)).await;
        core.sign_out().await.unwrap();
        sign_in_as(&core, &base, 8);
        assert!(call.await.unwrap().is_err(), "the caller still sees it");
        assert_eq!(core.state().error, None, "the new account shows no error");
    }

    #[tokio::test]
    async fn a_delete_finishing_after_an_account_switch_leaves_the_new_list_alone() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/v1/machines/m1"))
            .respond_with(
                ResponseTemplate::new(202)
                    .set_body_json(serde_json::json!({
                        "id": "op1", "machineId": "m1", "type": "delete",
                        "state": "succeeded", "error": null, "machine": null
                    }))
                    .set_delay(Duration::from_millis(500)),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/machines"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"machines": [], "nextCursor": null})),
            )
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).unwrap();
        let store = Arc::new(MemoryConnectedStore::default());
        store.add(8, "m1", &crate::gate::Open).unwrap();
        let core = core_on(base.clone(), store.clone());
        sign_in_as(&core, &base, 7);
        let c = core.clone();
        let call = tokio::spawn(async move { c.delete("m1").await });
        tokio::time::sleep(Duration::from_millis(150)).await;
        core.sign_out().await.unwrap();
        sign_in_as(&core, &base, 8);
        core.update(|i| {
            i.data_mut().connected_user = Some(8);
            i.data_mut().connected.insert("m1".into());
        });
        let _ = call.await.unwrap();
        assert!(store.load(8).contains("m1"), "user 8's list is untouched");
        assert!(core.lock().data().connected.contains("m1"));
    }

    #[tokio::test]
    async fn progress_from_a_flow_of_an_old_account_is_dropped() {
        let base = Url::parse("http://127.0.0.1:9").unwrap();
        let core = core_on(base.clone(), Arc::new(MemoryConnectedStore::default()));
        sign_in_as(&core, &base, 7);
        let old = core.account();
        let stale = core.progress_cb(old);
        core.sign_out().await.unwrap();
        sign_in_as(&core, &base, 8);
        // The old flow starts and moves its progress after the switch: nothing shows.
        core.begin_progress("create", "creating", None, Some(Ade::T3), old);
        stale(Step::Pairing);
        assert_eq!(core.state().progress, None);
        // The new account's own progress is not moved by the old flow's callback.
        core.begin_progress(
            "connect",
            "connecting",
            Some("m2".into()),
            Some(Ade::T3),
            core.account(),
        );
        let before = core.state().progress;
        stale(Step::Pairing);
        assert_eq!(core.state().progress, before);
    }

    /// What a recording opener writes down: the URL, and the app it had to open it in.
    fn opened_as(url: &str, app: Option<&Path>) -> String {
        match app {
            Some(a) => format!("{url} in {}", a.display()),
            None => url.to_string(),
        }
    }

    /// A core on `base` with a recording opener and the given stores and home, not yet shared.
    /// The opener also writes down each login opened in a terminal, as
    /// `terminal: <ssh client> <arguments>`, so no test opens a real one.
    fn recording_core(
        base: Url,
        keys: Arc<MemoryKeyStore>,
        ssh: Arc<dyn SshTokenStore>,
        home: PathBuf,
    ) -> (Core, Arc<Mutex<Vec<String>>>) {
        let opened = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = opened.clone();
        let terminal = opened.clone();
        let core = Core::new(
            base,
            keys,
            ssh,
            Arc::new(MemoryConnectedStore::default()),
            Arc::new(move |u: &str, app: Option<&Path>| {
                sink.lock().unwrap().push(opened_as(u, app));
                Ok(())
            }),
            Arc::new(|_| {}),
            home,
        )
        .with_terminal(Arc::new(move |ssh: &Path, args: &[String]| {
            let line = format!("terminal: {} {}", ssh.display(), args.join(" "));
            terminal.lock().unwrap().push(line);
            Ok(())
        }));
        (core, opened)
    }

    /// A core on `base` with a recording opener and the given stores and home.
    fn core_full(
        base: Url,
        keys: Arc<MemoryKeyStore>,
        ssh: Arc<MemorySshStore>,
        home: PathBuf,
    ) -> (Arc<Core>, Arc<Mutex<Vec<String>>>) {
        let (core, opened) = recording_core(base, keys, ssh, home);
        (Arc::new(core), opened)
    }

    #[tokio::test]
    async fn pair_again_after_an_account_switch_opens_nothing() {
        let (_server, base) = pairing_server(Duration::from_millis(600)).await;
        let (core, opened) = core_full(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        sign_in_as(&core, &base, 7);
        let c = core.clone();
        let call = tokio::spawn(async move { c.pair_again("m1", None).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        core.sign_out().await.unwrap();
        sign_in_as(&core, &base, 8);
        let _ = call.await.unwrap();
        assert!(opened.lock().unwrap().is_empty(), "no pairing link opened");
    }

    /// The reply to a new SSH token `token` of `m1`, a background one when `background`.
    fn minted(token: &str, background: bool) -> serde_json::Value {
        let mut t = serde_json::json!({
            "id": "k1", "name": "Instabox", "host": "ssh.example.test", "port": 2222,
            "token": token, "command": format!("ssh -p 2222 {token}@ssh.example.test"),
            "expiresAt": Utc::now() + chrono::Duration::days(30)
        });
        if background {
            t["background"] = true.into();
            t["backgroundActive"] = true.into();
        }
        t
    }

    /// A mock API with one running sandbox `m1` named "dev 1" with `metadata`. It mints SSH
    /// tokens (`ibssh_new`, a background one when asked, as a server with background tokens
    /// does), answers every exec with success, takes a metadata patch and creates sandboxes.
    async fn cmux_server(metadata: serde_json::Value) -> (wiremock::MockServer, Url) {
        use wiremock::matchers::{body_partial_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let m1 = serde_json::json!({
            "id": "m1", "name": "dev 1", "state": "running",
            "template": {"id": "agent-browser"}, "spec": {"vcpus": 2, "memMiB": 4096},
            "metadata": metadata, "orgId": "org-me"
        });
        // Ahead of the ordinary token below, behind a test's own answers (priority 1).
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/ssh-tokens"))
            .and(body_partial_json(serde_json::json!({"background": true})))
            .respond_with(ResponseTemplate::new(200).set_body_json(minted("ibssh_new", true)))
            .with_priority(3)
            .mount(&server)
            .await;
        let answers = [
            (
                "GET",
                "/v1/machines",
                serde_json::json!({"machines": [m1], "nextCursor": null}),
            ),
            ("GET", "/v1/machines/m1", m1.clone()),
            ("PATCH", "/v1/machines/m1", m1.clone()),
            (
                "POST",
                "/v1/machines/m1/ssh-tokens",
                minted("ibssh_new", false),
            ),
            (
                "POST",
                "/v1/machines/m1/exec",
                serde_json::json!({"stdout": "", "stderr": "", "exitCode": 0}),
            ),
            (
                "GET",
                "/v1/me",
                serde_json::json!({"userId": 7, "login": "alex",
                    "org": {"id": "org-me", "tier": "pro", "kind": "personal"}}),
            ),
            (
                "POST",
                "/v1/machines",
                serde_json::json!({"id": "op1", "machineId": "m1", "type": "create",
                    "state": "queued", "machine": null}),
            ),
            (
                "GET",
                "/v1/operations/op1",
                serde_json::json!({"id": "op1", "machineId": "m1", "type": "create",
                    "state": "succeeded", "machine": m1}),
            ),
        ];
        for (verb, p, body) in answers {
            Mock::given(method(verb))
                .and(path(p))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
        }
        let base = Url::parse(&server.uri()).unwrap();
        (server, base)
    }

    /// True for the exec that marks Claude Code's first-run setup done, which an Open or a
    /// Connect in cmux, Orca, Paradev or Herdr sends in the background
    /// (`Core::finish_claude_onboarding`).
    fn is_onboarding(r: &wiremock::Request) -> bool {
        r.url.path().ends_with("/exec")
            && serde_json::from_slice::<serde_json::Value>(&r.body).is_ok_and(|b| {
                b["cmd"].as_str() == Some(agents::onboarding_if_signed_in_command().as_str())
            })
    }

    /// The requests `server` got, without the Claude Code mark (`is_onboarding`): a test of
    /// another flow then does not depend on when that arrives. The mark's own tests look for it.
    async fn received(server: &wiremock::MockServer) -> Vec<wiremock::Request> {
        server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| !is_onboarding(r))
            .collect()
    }

    async fn requests(server: &wiremock::MockServer) -> Vec<String> {
        received(server)
            .await
            .iter()
            .map(|r| format!("{} {}", r.method, r.url.path()))
            .collect()
    }

    const CMUX_LINK: &str = "cmux://ssh?host=ssh.example.test&user=ibssh_new&port=2222&title=dev%201&host-key-policy=accept-new";

    /// The cmux.app the test computer has.
    #[derive(Clone, Copy, PartialEq)]
    enum CmuxHere {
        /// cmux's identifier and a signature that passes.
        Real,
        /// A bundle named cmux.app with another identifier.
        OtherId,
        /// cmux's identifier, but the signature check fails.
        BadSignature,
        Missing,
    }

    /// A signed-in core with a recording opener and a cmux.app as `here` says. The app is a
    /// real bundle on disk, checked by the production identifier check; only codesign is
    /// replaced by `here`.
    struct CmuxCore {
        core: Arc<Core>,
        opened: Arc<Mutex<Vec<String>>>,
        app: PathBuf,
        _dir: tempfile::TempDir,
    }

    fn cmux_core(base: &Url, ssh: Arc<MemorySshStore>, here: CmuxHere) -> CmuxCore {
        cmux_core_with(base, ssh, here, |core| core)
    }

    /// `cmux_core`, with `adjust` applied to the core before it signs in.
    fn cmux_core_with(
        base: &Url,
        ssh: Arc<MemorySshStore>,
        here: CmuxHere,
        adjust: impl FnOnce(Core) -> Core,
    ) -> CmuxCore {
        let dir = tempfile::tempdir().unwrap();
        let id = if here == CmuxHere::OtherId {
            "com.example.cmux"
        } else {
            ade::cmux::BUNDLE_ID
        };
        let app = ade::cmux::test_bundle(dir.path(), id, "0.64.25", false);
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            ssh,
            PathBuf::from("/nonexistent"),
        );
        let found = app.clone();
        let core = Arc::new(adjust(core.with_apps(
            Arc::new(move |ade| {
                (here != CmuxHere::Missing && ade == Ade::Cmux).then(|| found.clone())
            }),
            Arc::new(move |ade, path| {
                ade == Ade::Cmux && ade::cmux::verify_with(path, |_| here != CmuxHere::BadSignature)
            }),
        )));
        sign_in_as(&core, base, 7);
        CmuxCore {
            core,
            opened,
            app,
            _dir: dir,
        }
    }

    /// The cmux link as the opener got it: always with the cmux app named.
    fn cmux_opened(app: &Path) -> String {
        format!("{CMUX_LINK} in {}", app.display())
    }

    #[tokio::test]
    async fn open_in_cmux_opens_its_link_in_the_cmux_app_only() {
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "t3", "instabox-ades": "t3,cmux"}))
                .await;
        let ssh = Arc::new(MemorySshStore::default());
        let CmuxCore {
            core,
            opened,
            app,
            _dir,
        } = cmux_core(&base, ssh.clone(), CmuxHere::Real);
        core.refresh(false).await;
        core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        // Never the default handler of cmux:// links: the link holds the SSH token.
        assert_eq!(*opened.lock().unwrap(), [cmux_opened(&app)]);
        let r = requests(&server).await;
        assert!(!r.iter().any(|x| x.ends_with("/exec")), "{r:?}");
        assert!(!r.iter().any(|x| x.starts_with("PATCH")), "{r:?}");
        assert_eq!(
            r.iter().filter(|x| x.ends_with("/ssh-tokens")).count(),
            1,
            "{r:?}"
        );
        // The token is kept as the background one, so the next open reuses it.
        let kept = ssh.load("m1", Kind::Background).unwrap().unwrap();
        assert_eq!((kept.token.as_str(), kept.background), ("ibssh_new", true));
        assert_eq!(ssh.load("m1", Kind::Ordinary).unwrap(), None);
        core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        assert_eq!(
            *opened.lock().unwrap(),
            [cmux_opened(&app), cmux_opened(&app)]
        );
        let r = requests(&server).await;
        assert_eq!(r.iter().filter(|x| x.ends_with("/ssh-tokens")).count(), 1);
    }

    /// The error of the opener plugin when macOS's `open -a <app> -- <link>` exited with 1, as
    /// a QA run saw it at its first Open in cmux. It names the whole command, token included.
    fn launcher_failed(link: &str, app: Option<&Path>) -> String {
        format!(
            "Launcher \"/usr/bin/open\" \"-a\" \"{}\" \"--\" \"{link}\" failed with ExitStatus(unix_wait_status(256))",
            app.map(|a| a.display().to_string()).unwrap_or_default()
        )
    }

    /// An opener for cmux's link that writes each link down as `recording_core`'s does, fails as
    /// `open` did at the calls `fails` says (counted from 0), and sets `running` when `starts`
    /// says the call started cmux.
    fn cmux_opener(
        opened: Arc<Mutex<Vec<String>>>,
        running: Arc<AtomicBool>,
        fails: fn(usize) -> bool,
        starts: fn(usize) -> bool,
    ) -> Opener {
        Arc::new(move |u: &str, app: Option<&Path>| {
            let mut opened = opened.lock().unwrap();
            let call = opened.len();
            opened.push(opened_as(u, app));
            if starts(call) {
                running.store(true, Ordering::SeqCst);
            }
            if fails(call) {
                Err(launcher_failed(u, app))
            } else {
                Ok(())
            }
        })
    }

    /// `running` as the core's check whether cmux runs.
    fn cmux_running(running: &Arc<AtomicBool>) -> AppRunning {
        let running = running.clone();
        Arc::new(move |ade| ade == Ade::Cmux && running.load(Ordering::SeqCst))
    }

    /// The first Open in cmux on a Mac: cmux does not run, macOS's `open` exits with 1, and yet
    /// macOS starts cmux with the link, which connects. The next Open, with cmux running, has
    /// no error. Both count as opened: no error, and each holds the popover.
    #[tokio::test]
    async fn a_first_open_that_starts_cmux_counts_as_opened_despite_an_error_from_open() {
        let (_server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "t3", "instabox-ades": "t3,cmux"}))
                .await;
        let running = Arc::new(AtomicBool::new(false));
        let opened = Arc::new(Mutex::new(Vec::new()));
        let opener = cmux_opener(opened.clone(), running.clone(), |n| n == 0, |_| true);
        let check = cmux_running(&running);
        let CmuxCore {
            core, app, _dir, ..
        } = cmux_core_with(
            &base,
            Arc::new(MemorySshStore::default()),
            CmuxHere::Real,
            |c| c.with_opener(opener, check, Duration::from_secs(5)),
        );
        core.refresh(false).await;
        core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        assert_eq!(core.state().error, None);
        assert_eq!(
            core.lock().data().open_holds.len(),
            1,
            "held as a success is"
        );
        let logs = core.logs.lock().unwrap().clone();
        let line = logs
            .iter()
            .find(|l| l.starts_with("cmux: macOS reported an error"))
            .unwrap_or_else(|| panic!("{logs:?}"));
        assert!(line.contains("unix_wait_status(256)"), "{line}");
        assert!(line.contains("\"the link\""), "{line}");
        assert!(
            !logs
                .iter()
                .any(|l| l.contains("ibssh_new") || l.contains("cmux://")),
            "{logs:?}"
        );
        core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        assert_eq!(core.state().error, None);
        assert_eq!(core.lock().data().open_holds.len(), 2);
        assert_eq!(
            *opened.lock().unwrap(),
            [cmux_opened(&app), cmux_opened(&app)]
        );
    }

    /// cmux already runs, so an error from `open` means the link may not have reached it: the
    /// error shows at once, without the link or its token, and the failed Open ends only its
    /// own hold.
    #[tokio::test]
    async fn an_error_from_open_while_cmux_runs_shows_without_the_token() {
        let (_server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "t3", "instabox-ades": "t3,cmux"}))
                .await;
        let running = Arc::new(AtomicBool::new(true));
        let opened = Arc::new(Mutex::new(Vec::new()));
        let opener = cmux_opener(opened.clone(), running.clone(), |n| n == 1, |_| true);
        let check = cmux_running(&running);
        let CmuxCore { core, _dir, .. } = cmux_core_with(
            &base,
            Arc::new(MemorySshStore::default()),
            CmuxHere::Real,
            |c| c.with_opener(opener, check, Duration::from_secs(30)),
        );
        core.refresh(false).await;
        core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        assert_eq!(core.lock().data().open_holds.len(), 1);
        let start = Instant::now();
        let e = core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap_err();
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "no wait for a start"
        );
        assert!(
            e.message
                .starts_with("cmux did not open the sandbox: Launcher"),
            "{}",
            e.message
        );
        assert!(e.message.contains("unix_wait_status(256)"), "{}", e.message);
        assert!(!e.message.contains("ibssh_new"), "{}", e.message);
        assert!(!e.message.contains("cmux://"), "{}", e.message);
        assert_eq!(core.state().error, Some(e));
        assert_eq!(
            core.lock().data().open_holds.len(),
            1,
            "the first Open's hold"
        );
        assert_eq!(opened.lock().unwrap().len(), 2);
    }

    /// cmux does not run, `open` fails, and cmux does not start within the wait (macOS did not
    /// start it, or the user declined to open it): the error shows, and the Open holds nothing.
    #[tokio::test]
    async fn an_error_from_open_shows_when_cmux_does_not_start() {
        let (_server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "t3", "instabox-ades": "t3,cmux"}))
                .await;
        let running = Arc::new(AtomicBool::new(false));
        let opened = Arc::new(Mutex::new(Vec::new()));
        let opener = cmux_opener(opened.clone(), running.clone(), |_| true, |_| false);
        let check = cmux_running(&running);
        let wait = Duration::from_millis(300);
        let CmuxCore { core, _dir, .. } = cmux_core_with(
            &base,
            Arc::new(MemorySshStore::default()),
            CmuxHere::Real,
            |c| c.with_opener(opener, check, wait),
        );
        core.refresh(false).await;
        let start = Instant::now();
        let e = core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap_err();
        assert!(start.elapsed() >= wait, "it waited for cmux to start");
        assert!(
            e.message.starts_with("cmux did not open the sandbox: "),
            "{}",
            e.message
        );
        assert!(!e.message.contains("ibssh_new"), "{}", e.message);
        assert_eq!(core.state().error, Some(e));
        assert!(core.lock().data().open_holds.is_empty());
        assert_eq!(opened.lock().unwrap().len(), 1, "opened once, never again");
    }

    #[test]
    fn a_link_failure_names_neither_the_link_nor_the_token() {
        let why = link_failure(
            &format!("could not open {CMUX_LINK} for ibssh_new."),
            CMUX_LINK,
            "ibssh_new",
        );
        assert_eq!(why, "could not open the link for ***");
        // At most 200 characters, the ellipsis included; exactly 200 stay whole.
        let long = link_failure(&"x".repeat(300), CMUX_LINK, "ibssh_new");
        assert_eq!(long.chars().count(), 200);
        assert!(long.ends_with('…'));
        assert_eq!(
            link_failure(&"x".repeat(200), CMUX_LINK, "ibssh_new"),
            "x".repeat(200)
        );
    }

    /// Mounts a sandbox m1 in `state` for the next read of it, before the ones `cmux_server`
    /// answers (running).
    async fn m1_once_in(server: &wiremock::MockServer, md: &serde_json::Value, state: &str) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("GET"))
            .and(path("/v1/machines/m1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "m1", "name": "dev 1", "state": state,
                "template": {"id": "agent-browser"}, "spec": {"vcpus": 2, "memMiB": 4096},
                "metadata": md, "orgId": "org-me"
            })))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn open_in_cmux_wakes_a_paused_or_stopped_sandbox_before_it_opens_the_link() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        for (state, action) in [("suspended", "resume"), ("stopped", "start")] {
            let md = serde_json::json!({"instabox-bridge": "cmux", "instabox-ades": "cmux"});
            let (server, base) = cmux_server(md.clone()).await;
            // The SSH gateway refuses a paused sandbox, and cmux's link does not wake it.
            m1_once_in(&server, &md, state).await;
            Mock::given(method("POST"))
                .and(path(format!("/v1/machines/m1/{action}")))
                .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                    "id": "op1", "machineId": "m1", "type": action, "state": "queued",
                    "machine": null
                })))
                .mount(&server)
                .await;
            let CmuxCore {
                core,
                opened,
                app,
                _dir,
            } = cmux_core(&base, Arc::new(MemorySshStore::default()), CmuxHere::Real);
            core.refresh(false).await;
            assert_eq!(core.open_in_ade("m1", Some(Ade::Cmux)).await, Ok(()));
            assert_eq!(*opened.lock().unwrap(), [cmux_opened(&app)], "{state}");
            assert_eq!(core.state().error, None);
            let r = requests(&server).await;
            let at = |p: &str| {
                r.iter()
                    .position(|x| x == p)
                    .unwrap_or_else(|| panic!("{p}: {r:?}"))
            };
            assert!(
                at(&format!("POST /v1/machines/m1/{action}"))
                    < at("POST /v1/machines/m1/ssh-tokens"),
                "{r:?}"
            );
            assert!(!r.iter().any(|x| x.ends_with("/exec")), "{r:?}");
        }
    }

    #[tokio::test]
    async fn a_cmux_sandbox_that_does_not_wake_shows_the_error_and_opens_nothing() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let md = serde_json::json!({"instabox-bridge": "cmux", "instabox-ades": "cmux"});
        let (server, base) = cmux_server(md.clone()).await;
        m1_once_in(&server, &md, "suspended").await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/resume"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": {"code": "forbidden", "message": "This sandbox cannot be resumed.",
                    "retryable": false}
            })))
            .mount(&server)
            .await;
        let CmuxCore {
            core,
            opened,
            app: _,
            _dir,
        } = cmux_core(&base, Arc::new(MemorySshStore::default()), CmuxHere::Real);
        core.refresh(false).await;
        let e = core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap_err();
        assert_eq!(e.message, "This sandbox cannot be resumed.");
        assert_eq!(core.state().error, Some(e), "the app shows it");
        assert!(opened.lock().unwrap().is_empty(), "nothing opened");
        let r = requests(&server).await;
        assert!(!r.iter().any(|x| x.ends_with("/ssh-tokens")), "{r:?}");
    }

    #[tokio::test]
    async fn a_cmux_link_never_opens_without_the_cmux_app() {
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "cmux", "instabox-ades": "cmux"}))
                .await;
        let CmuxCore {
            core,
            opened,
            app: _,
            _dir,
        } = cmux_core(
            &base,
            Arc::new(MemorySshStore::default()),
            CmuxHere::Missing,
        );
        core.refresh(false).await;
        let e = core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap_err();
        assert_eq!(e.message, "cmux is not installed. Install it first.");
        assert_eq!(core.state().error, Some(e));
        assert!(opened.lock().unwrap().is_empty(), "nothing opened");
        let r = requests(&server).await;
        assert!(
            !r.iter().any(|x| x.ends_with("/ssh-tokens")),
            "no token: {r:?}"
        );
        // And the UI cannot open one in the default handler either.
        assert!(core.open_url(CMUX_LINK).is_err());
        assert!(opened.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_cmux_link_never_goes_to_a_lookalike_or_an_unverified_app() {
        for here in [CmuxHere::OtherId, CmuxHere::BadSignature] {
            let (server, base) = cmux_server(
                serde_json::json!({"instabox-bridge": "cmux", "instabox-ades": "cmux"}),
            )
            .await;
            let ssh = Arc::new(MemorySshStore::default());
            // Even a stored token is not loaded for an app that fails the check.
            ssh.save("m1", Kind::Background, &ssh_token()).unwrap();
            let CmuxCore {
                core,
                opened,
                app: _,
                _dir,
            } = cmux_core(&base, ssh, here);
            core.refresh(false).await;
            let e = core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap_err();
            assert_eq!(
                e.message,
                "Could not verify the cmux app. Install it again from its official download."
            );
            assert!(opened.lock().unwrap().is_empty(), "nothing opened");
            let r = requests(&server).await;
            assert!(
                !r.iter().any(|x| x.ends_with("/ssh-tokens")),
                "no token: {r:?}"
            );
        }
    }

    #[tokio::test]
    async fn open_in_cmux_of_a_sandbox_without_it_runs_the_prep_marks_then_opens() {
        let (server, base) = cmux_server(serde_json::json!({"instabox-bridge": "t3"})).await;
        let CmuxCore {
            core,
            opened,
            app,
            _dir,
        } = cmux_core(&base, Arc::new(MemorySshStore::default()), CmuxHere::Real);
        core.update(|i| i.state.set_desktop(Ade::Cmux, Some("0.64.25".into())));
        core.refresh(false).await;
        core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        assert_eq!(*opened.lock().unwrap(), [cmux_opened(&app)]);
        let reqs = received(&server).await;
        let execs: Vec<String> = reqs
            .iter()
            .filter(|r| r.url.path().ends_with("/exec"))
            .map(|r| String::from_utf8_lossy(&r.body).to_string())
            .collect();
        assert_eq!(execs.len(), 1, "only the prep");
        assert!(execs[0].contains("chmod go-w ~/.local ~/.local/state"));
        let patch = reqs.iter().find(|r| r.method.as_str() == "PATCH").unwrap();
        let body: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
        assert_eq!(body["metadata"]["instabox-bridge"], "t3");
        assert_eq!(body["metadata"]["instabox-ades"], "t3,cmux");
        let s = core.state();
        assert_eq!(s.progress, None);
        assert_eq!(s.error, None);
        // cmux pairs nothing, so the sandbox does not join the set of T3 pairings from here.
        assert!(!core.lock().data().connected.contains("m1"));
    }

    #[tokio::test]
    async fn adding_cmux_here_to_a_t3_sandbox_from_elsewhere_still_needs_t3_pairing() {
        // Another computer set T3 up and marked the sandbox. This one adds cmux.
        let (server, base) = cmux_server(serde_json::json!({"instabox-bridge": "t3"})).await;
        let CmuxCore {
            core,
            opened,
            app: _,
            _dir,
        } = cmux_core(&base, Arc::new(MemorySshStore::default()), CmuxHere::Real);
        core.update(|i| {
            i.state.set_desktop(Ade::Cmux, Some("0.64.25".into()));
            i.state.set_desktop(Ade::T3, Some("0.1.11".into()));
        });
        core.refresh(false).await;
        core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        assert!(!core.lock().data().connected.contains("m1"));
        assert!(!core.state().sandboxes[0].connected);

        // Open in T3 Code must pair first, not open T3 Code as if this computer had paired.
        let _ = core.open_in_ade("m1", Some(Ade::T3)).await;
        assert!(
            !opened
                .lock()
                .unwrap()
                .iter()
                .any(|o| o.starts_with("t3code://")),
            "{:?}",
            opened.lock().unwrap()
        );
        let reqs = server.received_requests().await.unwrap();
        assert!(
            reqs.iter().any(|r| r.url.path().ends_with("/exec")
                && String::from_utf8_lossy(&r.body).contains("t3 pair")),
            "the pairing ran"
        );
    }

    #[tokio::test]
    async fn connecting_cmux_needs_the_app_on_this_computer() {
        let (_server, base) = cmux_server(serde_json::json!({})).await;
        let (core, opened) = core_full(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        sign_in_as(&core, &base, 7);
        // Found as missing (Windows never looks): connecting asks for the app first.
        core.update(|i| i.state.set_desktop(Ade::Cmux, None));
        let detect_finds_nothing = !cfg!(target_os = "macos") || Ade::Cmux.locate().is_none();
        if detect_finds_nothing {
            let e = core
                .connect_sandbox("m1", Some(Ade::Cmux))
                .await
                .unwrap_err();
            assert_eq!(e.message, "cmux is not installed. Install it first.");
            assert!(opened.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn a_plain_create_sets_no_ade_up_and_opens_nothing() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let (core, opened) = core_full(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        sign_in_as(&core, &base, 7);
        core.create_sandbox(CreateArgs {
            name: "dev 1".into(),
            snapshot_id: None,
            vcpus: 2,
            mem_mib: 4096,
            auto_suspend_after_seconds: Some(1800),
            ade: None,
            account_id: None,
            org_id: None,
        })
        .await
        .unwrap();
        let r = requests(&server).await;
        assert!(r.contains(&"POST /v1/machines".to_string()), "{r:?}");
        assert!(
            !r.iter().any(|x| x.ends_with("/exec")
                || x.starts_with("PATCH")
                || x.ends_with("/ssh-tokens")),
            "{r:?}"
        );
        assert!(opened.lock().unwrap().is_empty());
        let s = core.state();
        assert_eq!((s.progress, s.error), (None, None));
        assert!(core.lock().data().connected.is_empty(), "not connected");
        // After the refresh the create ran, it is a sandbox with no ADE, not a T3 one.
        let v = &core.state().sandboxes[0];
        assert_eq!((v.id.as_str(), v.ades.clone()), ("m1", vec![]));
    }

    #[tokio::test]
    async fn a_plain_sandbox_has_no_ade_and_a_v0_1_one_has_t3_after_a_refresh() {
        // The API sends an empty object for a sandbox with no metadata.
        for (metadata, has) in [
            (serde_json::json!({}), vec![]),
            (serde_json::json!({"instabox-bridge": "t3"}), vec![Ade::T3]),
        ] {
            let (_server, base) = cmux_server(metadata.clone()).await;
            let (core, _) = core_full(
                base.clone(),
                Arc::new(MemoryKeyStore::default()),
                Arc::new(MemorySshStore::default()),
                PathBuf::from("/nonexistent"),
            );
            sign_in_as(&core, &base, 7);
            core.refresh(false).await;
            let j = serde_json::to_value(&core.state().sandboxes[0]).unwrap();
            assert_eq!(j["ades"], serde_json::json!(has), "{metadata}");
            assert_eq!(core.lock().data().ades_of("m1"), has);
            // An action with no ADE asked still picks T3 for either.
            assert_eq!(core.lock().data().ade_of("m1"), Some(Ade::T3));
        }
    }

    #[tokio::test]
    async fn open_in_t3_of_a_sandbox_with_no_mark_sets_t3_up_first() {
        // Even when it is in the connected set, a sandbox without the T3 mark has no T3.
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let (core, opened) = core_full(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        sign_in_as(&core, &base, 7);
        core.update(|i| {
            i.state.set_desktop(Ade::T3, Some("0.1.11".into()));
            i.data_mut().connected.insert("m1".into());
        });
        core.refresh(false).await;
        let _ = core.open_in_ade("m1", Some(Ade::T3)).await;
        assert!(
            !opened
                .lock()
                .unwrap()
                .iter()
                .any(|o| o.starts_with("t3code://")),
            "{:?}",
            opened.lock().unwrap()
        );
        let reqs = server.received_requests().await.unwrap();
        let execs: Vec<String> = reqs
            .iter()
            .filter(|r| r.url.path().ends_with("/exec"))
            .map(|r| String::from_utf8_lossy(&r.body).to_string())
            .collect();
        assert!(execs.iter().any(|e| e.contains("v=0.1.11")), "T3 setup ran");
    }

    #[tokio::test]
    async fn open_in_t3_of_a_connected_sandbox_pairs_again_on_every_open() {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        // T3 is set up from here, at the desktop's version. T3 Code may have lost the sandbox
        // since, so each Open pairs again instead of only bringing T3 Code to the front.
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "t3", "instabox-ades": "t3"})).await;
        let version = format!("t3 v0.1.11\n{}\n", crate::ade::t3::setup_line());
        for (cmd, stdout) in [
            ("t3 --version", version.as_str()),
            ("t3 pair", "Token: abc123\n"),
        ] {
            Mock::given(method("POST"))
                .and(path("/v1/machines/m1/exec"))
                .and(body_string_contains(cmd))
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"stdout": stdout, "stderr": "", "exitCode": 0}),
                ))
                .with_priority(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/ports"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(
                {"id": "p1", "port": 3774, "url": "https://3774-m1.example.test", "access": "public"}
            )))
            .mount(&server)
            .await;
        let (core, opened) = core_full(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        sign_in_as(&core, &base, 7);
        core.update(|i| {
            i.state.set_desktop(Ade::T3, Some("0.1.11".into()));
            i.data_mut().connected.insert("m1".into());
        });
        core.refresh(false).await;
        assert!(core.state().sandboxes[0].connected);

        // Open in the popover, then Open in the tray, which names no ADE.
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        crate::tray::run_action(&core, "open", "m1", || {}).await;
        let link =
            "t3code://pair?pairingUrl=https%3A%2F%2F3774-m1.example.test%2Fpair%23token%3Dabc123";
        assert_eq!(*opened.lock().unwrap(), [link, link]);
        assert_eq!(core.state().error, None);
        let reqs = server.received_requests().await.unwrap();
        let execs: Vec<String> = reqs
            .iter()
            .filter(|r| r.url.path().ends_with("/exec"))
            .map(|r| String::from_utf8_lossy(&r.body).to_string())
            .collect();
        let pairs = execs.iter().filter(|e| e.contains("t3 pair")).count();
        assert_eq!(pairs, 2, "a new code on each open");
        assert!(!execs.iter().any(|e| e.contains("v=0.1.11")), "no setup");
        assert!(
            !execs
                .iter()
                .any(|e| e.contains(r#""cmd":"set -eu\nprobe="#)),
            "no refresh of a current setup"
        );
        assert!(
            !reqs.iter().any(|r| r.method.as_str() == "PATCH"),
            "no mark change"
        );
    }

    /// Open in T3 of a sandbox connected from here, with T3 Code `desktop` on this computer,
    /// whose version script prints `found` (no current setup line) and whose setup refresh
    /// exits `code` with `stderr`. The core, what Open returned and opened, and the exec bodies.
    async fn open_after_refresh(
        desktop: &str,
        found: &str,
        code: i32,
        stderr: &str,
    ) -> (
        Arc<Core>,
        Res<()>,
        Vec<String>,
        Vec<String>,
        wiremock::MockServer,
    ) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "t3", "instabox-ades": "t3"})).await;
        // The refresh first: its comments name `t3 pair` too.
        for (priority, cmd, stdout, code, stderr) in [
            (1, "t3 --version", found, 0, ""),
            (1, r#""cmd":"set -eu\nprobe="#, "", code, stderr),
            (2, "t3 pair", "Token: abc123\n", 0, ""),
        ] {
            Mock::given(method("POST"))
                .and(path("/v1/machines/m1/exec"))
                .and(body_string_contains(cmd))
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"stdout": stdout, "stderr": stderr, "exitCode": code}),
                ))
                .with_priority(priority)
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/ports"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(
                {"id": "p1", "port": 3774, "url": "https://3774-m1.example.test", "access": "public"}
            )))
            .mount(&server)
            .await;
        let (core, opened) = core_full(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        sign_in_as(&core, &base, 7);
        core.update(|i| {
            i.state.set_desktop(Ade::T3, Some(desktop.into()));
            i.data_mut().connected.insert("m1".into());
        });
        core.refresh(false).await;
        let r = core.open_in_ade("m1", Some(Ade::T3)).await;
        let execs = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path().ends_with("/exec"))
            .map(|r| String::from_utf8_lossy(&r.body).to_string())
            .collect();
        let opened = opened.lock().unwrap().clone();
        (core, r, opened, execs, server)
    }

    fn paired(execs: &[String]) -> bool {
        execs.iter().any(|e| e.contains(r#""cmd":"t3 pair"#))
    }

    const BUSY: &str = "T3 is busy on this sandbox. Try again when the agent is idle.";

    #[tokio::test]
    async fn open_does_not_pair_a_busy_t3_at_the_desktop_version_whose_old_setup_refuses_dpop() {
        let (core, r, opened, execs, _server) =
            open_after_refresh("0.1.12", "t3 v0.1.12\n", 3, "T3 is busy, update deferred").await;
        let e = r.unwrap_err();
        assert_eq!(
            (e.kind, e.message.as_str()),
            (crate::errors::ErrorKind::AdeBusy, BUSY)
        );
        assert!(opened.is_empty() && !paired(&execs), "{opened:?}");
        // The sync is still recorded: Update is offered.
        assert!(core.state().sandboxes[0].update_pending);
        assert_eq!(core.state().error.map(|e| e.message).as_deref(), Some(BUSY));
    }

    #[tokio::test]
    async fn open_from_the_tray_does_not_pair_a_busy_newer_t3_whose_old_setup_refuses_dpop() {
        let (core, r, opened, execs, _server) = open_after_refresh(
            "0.1.12",
            "t3 v0.1.13-nightly.20261125.5258\n",
            3,
            "T3 is busy, update deferred",
        )
        .await;
        assert_eq!(r.unwrap_err().kind, crate::errors::ErrorKind::AdeBusy);
        assert!(opened.is_empty() && !paired(&execs));
        // The tray's Open, which names no ADE, shows the same error in the popover.
        crate::tray::run_action(&core, "open", "m1", || panic!("no next step")).await;
        assert_eq!(core.state().error.map(|e| e.message).as_deref(), Some(BUSY));
        assert!(
            !core.state().sandboxes[0].update_pending,
            "ahead: no Update"
        );
    }

    #[tokio::test]
    async fn open_does_not_pair_after_a_failed_refresh_of_an_old_setup_with_dpop() {
        let (_core, r, opened, execs, _server) =
            open_after_refresh("0.1.12", "t3 v0.1.12\n", 1, "T3 server did not start").await;
        let e = r.unwrap_err();
        assert_eq!(e.kind, crate::errors::ErrorKind::Setup);
        assert!(e.message.contains("T3 server did not start"), "{e:?}");
        assert!(opened.is_empty() && !paired(&execs));
    }

    #[tokio::test]
    async fn pair_again_follows_the_same_rule_as_open() {
        let pairs = |s: &[wiremock::Request]| {
            s.iter()
                .filter(|r| String::from_utf8_lossy(&r.body).contains(r#""cmd":"t3 pair"#))
                .count()
        };
        // Both sides use DPoP and the old setup cannot be refreshed: no link, the busy error.
        let (core, _, _, _, server) =
            open_after_refresh("0.1.12", "t3 v0.1.12\n", 3, "T3 is busy, update deferred").await;
        let e = core.pair_again("m1", None).await.unwrap_err();
        assert_eq!(
            (e.kind, e.message.as_str()),
            (crate::errors::ErrorKind::AdeBusy, BUSY)
        );
        assert_eq!(core.state().error.map(|e| e.message).as_deref(), Some(BUSY));
        assert_eq!(pairs(&server.received_requests().await.unwrap()), 0);
        // T3 Code 0.1.10 pairs with a bearer token: Pair again pairs as before.
        let (core, _, _, _, server) =
            open_after_refresh("0.1.10", "t3 v0.1.10\n", 3, "T3 is busy, update deferred").await;
        assert_eq!(core.pair_again("m1", None).await, Ok(()));
        assert_eq!(pairs(&server.received_requests().await.unwrap()), 2);
    }

    /// Pair again through the T3 proxy (on by default, T3 Code 0.1.13) on a sandbox
    /// with T3 0.1.13 and an older setup, whose refresh exits `code` with `stderr`. The proxy's
    /// own pairing fails here (the sandbox's descriptor answers 404): what matters is whether
    /// the refresh came first. The core's result and the API requests, in order.
    async fn pair_again_through_the_proxy(
        code: i32,
        stderr: &str,
    ) -> (Arc<Core>, Res<()>, Vec<wiremock::Request>) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "t3", "instabox-ades": "t3"})).await;
        for (cmd, stdout, code, stderr) in [
            ("t3 --version", "t3 v0.1.13\n", 0, ""),
            (r#""cmd":"set -eu\nprobe="#, "", code, stderr),
        ] {
            Mock::given(method("POST"))
                .and(path("/v1/machines/m1/exec"))
                .and(body_string_contains(cmd))
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"stdout": stdout, "stderr": stderr, "exitCode": code}),
                ))
                .with_priority(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/ports"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(
                {"id": "p1", "port": 3774, "url": server.uri(), "access": "public"}
            )))
            .mount(&server)
            .await;
        let (core, _opened) = core_full(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        sign_in_as(&core, &base, 7);
        core.update(|i| {
            i.state.set_desktop(Ade::T3, Some("0.1.13".into()));
            i.data_mut().connected.insert("m1".into());
        });
        core.refresh(false).await;
        let dir = tempfile::tempdir().unwrap();
        let hub = t3proxy::Hub::new(
            dir.path().to_path_buf(),
            Arc::new(t3proxy::hub::Instabox::new(Arc::new(|_| None::<Client>))),
            Arc::new(t3proxy::hub::MemoryTokenStore::default()),
            t3proxy::runtime::Tuning::default(),
            false,
        );
        core.set_t3_proxy(hub, t3proxy::Gate::parse(None));
        let r = core.pair_again("m1", None).await;
        (core, r, server.received_requests().await.unwrap())
    }

    #[tokio::test]
    async fn pair_again_through_the_t3_proxy_brings_an_old_setup_up_to_date_first() {
        let refresh = |r: &wiremock::Request| {
            String::from_utf8_lossy(&r.body).contains(r#""cmd":"set -eu\nprobe="#)
        };
        let publish = |r: &wiremock::Request| r.url.path().ends_with("/ports");
        // T3 busy: the established busy error, and the proxy is not asked to pair.
        let (core, r, requests) =
            pair_again_through_the_proxy(3, "T3 is busy, update deferred").await;
        let e = r.unwrap_err();
        assert_eq!(
            (e.kind, e.message.as_str()),
            (crate::errors::ErrorKind::AdeBusy, BUSY)
        );
        assert_eq!(core.state().error.map(|e| e.message).as_deref(), Some(BUSY));
        assert!(requests.iter().any(refresh), "the refresh ran");
        assert!(!requests.iter().any(publish), "no pairing");
        // T3 idle: the setup is refreshed, then the proxy pairs.
        let (_core, r, requests) = pair_again_through_the_proxy(0, "").await;
        let refreshed = requests.iter().position(refresh).expect("the refresh ran");
        let published = requests.iter().position(publish).expect("the proxy paired");
        assert!(refreshed < published, "refreshed before the pairing");
        assert!(
            r.unwrap_err()
                .message
                .starts_with("The T3 proxy could not pair"),
            "the proxy's own pairing, against a fake descriptor"
        );
    }

    /// A signed-in core with T3 Code 0.1.13 and sandbox m1 marked with T3 at its current
    /// setup, `connected` from this computer or not, and a recording clipboard. With `proxy`,
    /// the T3 proxy is on (the default) with its state in `proxy`'s folder, and the
    /// mock server also answers as T3 on the sandbox, so the proxy pairs. The core, what it
    /// opened, what it copied and the server.
    async fn t3_switch_core(
        connected: bool,
        proxy: Option<&Path>,
    ) -> (
        Arc<Core>,
        Arc<Mutex<Vec<String>>>,
        Arc<Mutex<Vec<String>>>,
        wiremock::MockServer,
    ) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "t3", "instabox-ades": "t3"})).await;
        let version = format!("t3 v0.1.13\n{}\n", crate::ade::t3::setup_line());
        for (cmd, stdout) in [
            ("t3 --version", version.as_str()),
            ("t3 auth pairing create", r#"{"credential":"pc-1"}"#),
            ("t3 pair", "Token: abc123\n"),
        ] {
            Mock::given(method("POST"))
                .and(path("/v1/machines/m1/exec"))
                .and(body_string_contains(cmd))
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"stdout": stdout, "stderr": "", "exitCode": 0}),
                ))
                .with_priority(1)
                .mount(&server)
                .await;
        }
        // T3 on the sandbox, at the published port: the same server.
        let answers = [
            (
                "POST",
                "/v1/machines/m1/ports",
                serde_json::json!({"id": "p1", "port": 3774, "url": server.uri(), "access": "public"}),
            ),
            (
                "GET",
                "/.well-known/t3/environment",
                serde_json::json!({"environmentId": "env-1", "label": "dev 1"}),
            ),
            (
                "GET",
                "/api/auth/session",
                serde_json::json!({"authenticated": true,
                    "auth": {"sessionMethods": ["dpop-access-token"]}}),
            ),
            (
                "POST",
                "/oauth/token",
                serde_json::json!({"access_token": "up-1", "token_type": "DPoP", "expires_in": 3600}),
            ),
        ];
        for (m, p, body) in answers {
            Mock::given(method(m))
                .and(path(p))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
        }
        let copied = Arc::new(Mutex::new(Vec::new()));
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        let core = Arc::new(core.with_clipboard(SecretClipboard::new(
            Arc::new(RecordingClipboard(copied.clone())),
            Arc::new(|_| Box::pin(std::future::pending())),
        )));
        sign_in_as(&core, &base, 7);
        core.update(|i| {
            i.state.set_desktop(Ade::T3, Some("0.1.13".into()));
            if connected {
                i.data_mut().connected.insert("m1".into());
            }
        });
        core.refresh(false).await;
        if let Some(dir) = proxy {
            let source: t3proxy::hub::ClientSource = {
                let core = Arc::downgrade(&core);
                Arc::new(move |id: &str| core.upgrade().and_then(|c| c.client_for_sandbox(id)))
            };
            let hub = t3proxy::Hub::new(
                dir.to_path_buf(),
                Arc::new(t3proxy::hub::Instabox::new(source)),
                Arc::new(t3proxy::hub::MemoryTokenStore::default()),
                t3proxy::runtime::Tuning::default(),
                false,
            );
            core.set_t3_proxy(hub, t3proxy::Gate::parse(None));
        }
        (core, opened, copied, server)
    }

    #[tokio::test]
    async fn a_dpop_pairing_through_the_t3_proxy_whose_exec_gets_no_answer_shows_plain_text() {
        let (core, opened, _, server) = t3_switch_core(false, None).await;
        // T3 on the sandbox answers and takes DPoP. Only the proxy's own exec of
        // `t3 auth pairing create` is dropped without an answer.
        let lost = Flaky::start(&server).await;
        lost.drop_next(usize::MAX);
        let session = Session::load_from(
            &lost.base,
            Some("ibk_test".into()),
            Arc::new(MemoryStore::default()),
        )
        .unwrap();
        let client = Client::new(lost.base.clone(), Arc::new(session));
        let dir = tempfile::tempdir().unwrap();
        let hub = t3proxy::Hub::new(
            dir.path().to_path_buf(),
            Arc::new(t3proxy::hub::Instabox::new(Arc::new(move |_| {
                Some(client.clone())
            }))),
            Arc::new(t3proxy::hub::MemoryTokenStore::default()),
            t3proxy::runtime::Tuning::default(),
            false,
        );
        core.set_t3_proxy(hub, t3proxy::Gate::Tested);

        let e = core.pair_again("m1", None).await.unwrap_err();
        assert_eq!(e, ErrorView::no_connection());
        assert_eq!(core.state().error, Some(e));
        assert!(take(&opened).is_empty(), "nothing opens");
        let asked = requests(&server).await;
        assert!(
            asked.contains(&"GET /api/auth/session".to_string()),
            "the DPoP check ran first: {asked:?}"
        );
    }

    /// What the keychain answers once the user clicks Deny on its prompt.
    const KEYCHAIN_DENIED: &str = "Platform secure storage failure: User canceled the operation.";

    /// The T3 proxy's keychain entry, when the user denies InstaADE access to it.
    struct DeniedTokenStore;

    impl t3proxy::hub::TokenStore for DeniedTokenStore {
        fn load(&self, _: &str) -> Result<Option<String>, String> {
            Err(KEYCHAIN_DENIED.into())
        }
        fn save(&self, _: &str, _: &str) -> Result<(), String> {
            Err(KEYCHAIN_DENIED.into())
        }
        fn remove(&self, _: &str) -> Result<(), String> {
            Err(KEYCHAIN_DENIED.into())
        }
    }

    /// The user denies the keychain when the T3 proxy pairs, then picks another ADE: the error
    /// is T3's own (its proxy's pairing), so it goes. A new sandbox in T3 mode, Install, Open
    /// and Pair again all pair through the proxy.
    #[tokio::test]
    async fn switching_the_ade_clears_a_t3_proxy_pairing_the_keychain_refused() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (core, opened, _, server) = t3_switch_core(false, None).await;
        // The create's free-plan check reads the org the refresh picked.
        Mock::given(method("GET"))
            .and(path("/v1/orgs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!(
                {"orgs": [{"id": "org-me", "name": "alex", "tier": "pro"}]}
            )))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let hub = t3proxy::Hub::new(
            dir.path().to_path_buf(),
            Arc::new(t3proxy::hub::Instabox::new(Arc::new(|_| None::<Client>))),
            Arc::new(DeniedTokenStore),
            t3proxy::runtime::Tuning::default(),
            false,
        );
        core.set_t3_proxy(hub, t3proxy::Gate::parse(None));
        let refused = format!("The T3 proxy could not pair: {KEYCHAIN_DENIED}");
        let error = || core.state().error.map(|e| e.message);

        let e = core
            .create_sandbox(CreateArgs {
                name: "dev 1".into(),
                snapshot_id: None,
                vcpus: 2,
                mem_mib: 4096,
                auto_suspend_after_seconds: Some(1800),
                ade: Some(Ade::T3),
                account_id: None,
                org_id: None,
            })
            .await
            .unwrap_err();
        assert_eq!(e.message, refused);
        assert_eq!(error().as_deref(), Some(refused.as_str()));
        assert_eq!(core.state().progress, None, "the setup itself worked");
        core.ade_switched();
        assert_eq!(error(), None, "the new sandbox's pairing is T3's");

        for action in ["install", "open", "pair again"] {
            let r = match action {
                "install" => core.connect_sandbox("m1", Some(Ade::T3)).await,
                "open" => core.open_in_ade("m1", Some(Ade::T3)).await,
                _ => core.pair_again("m1", None).await,
            };
            assert_eq!(r.unwrap_err().message, refused, "{action}");
            assert_eq!(error().as_deref(), Some(refused.as_str()), "{action}");
            core.ade_switched();
            assert_eq!(error(), None, "{action}");
        }
        assert!(take(&opened).is_empty(), "nothing opens");
    }

    fn take(list: &Mutex<Vec<String>>) -> Vec<String> {
        std::mem::take(&mut *list.lock().unwrap())
    }

    /// T3 Code's Add route with what the guide copied: the code becomes T3 Code's token.
    async fn add_route(url: &str) {
        let (base, code) = url.split_once("/pair#token=").unwrap();
        let port = base.strip_prefix("http://localhost:").unwrap();
        let res = reqwest::Client::new()
            .post(format!("http://127.0.0.1:{port}/oauth/token"))
            .form(&[
                (
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:token-exchange",
                ),
                ("subject_token", code),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200, "the proxy takes the copied code");
    }

    // One test, so that its proxies take their ports one after the other.
    #[tokio::test]
    async fn the_t3_switch_guide_shows_until_t3_code_uses_the_proxy_or_it_is_done() {
        let proxy_link = |opened: &[String]| {
            opened.len() == 1
                && opened[0].starts_with("t3code://pair?pairingUrl=http%3A%2F%2Flocalhost%3A")
        };
        // A sandbox InstaADE paired before, which T3 Code never reached through the proxy: the
        // guide shows instead of the pairing link, which T3 Code would refuse.
        let dir = tempfile::tempdir().unwrap();
        let (core, opened, copied, server) = t3_switch_core(true, Some(dir.path())).await;
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        assert!(take(&opened).is_empty(), "no pairing link opened");
        let guide = core.state().t3_switch.expect("the guide shows");
        assert_eq!((guide.id.as_str(), guide.name.as_str()), ("m1", "dev 1"));
        assert_eq!(guide.old_address, server.uri());
        assert!(guide.new_address.starts_with("http://localhost:"));
        // Copy: a new pairing URL of the proxy, never in the state.
        core.copy_t3_switch_url("m1").await.unwrap();
        let url = take(&copied).pop().unwrap();
        assert!(url.starts_with(&format!("{}/pair#token=", guide.new_address)));
        assert!(
            !serde_json::to_string(&core.state())
                .unwrap()
                .contains("token=")
        );
        // Closed for now: Pair again shows it again.
        core.close_t3_switch("m1", false).await;
        assert_eq!(core.state().t3_switch, None);
        assert_eq!(core.pair_again("m1", None).await, Ok(()));
        assert!(take(&opened).is_empty());
        assert!(core.state().t3_switch.is_some(), "shown again");
        // T3 Code added the proxy as a route: switched, the guide is not due any more.
        core.copy_t3_switch_url("m1").await.unwrap();
        add_route(&take(&copied).pop().unwrap()).await;
        core.close_t3_switch("m1", false).await;
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        assert!(proxy_link(&take(&opened)), "the proxy's pairing link opens");
        assert_eq!(core.state().t3_switch, None);
        // T3 Code updated itself to a version the proxy was not tried with. It reaches this
        // sandbox through the proxy, so it keeps it: T3 Code would refuse the published port.
        core.update(|i| i.state.set_desktop(Ade::T3, Some("0.1.14".into())));
        assert_eq!(core.pair_again("m1", None).await, Ok(()));
        assert!(proxy_link(&take(&opened)), "still the proxy's pairing link");
        core.update(|i| i.state.set_desktop(Ade::T3, Some("0.1.13".into())));

        // Done (or Don't show again): not offered again for that sandbox, also after a restart.
        let dir = tempfile::tempdir().unwrap();
        let (core, opened, _, _server) = t3_switch_core(true, Some(dir.path())).await;
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        assert!(core.state().t3_switch.is_some());
        core.close_t3_switch("m1", true).await;
        assert_eq!(core.state().t3_switch, None);
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        assert!(proxy_link(&take(&opened)));
        assert_eq!(core.state().t3_switch, None);
        let saved: t3proxy::runtime::Record = serde_json::from_slice(
            &std::fs::read(t3proxy::runtime::record_path(&dir.path().join("m1"))).unwrap(),
        )
        .unwrap();
        assert!(saved.switch_guide_done, "kept for the next start");

        // A sandbox InstaADE never paired from here: T3 Code has not saved it, no guide.
        let dir = tempfile::tempdir().unwrap();
        let (core, opened, _, _server) = t3_switch_core(false, Some(dir.path())).await;
        assert_eq!(core.pair_again("m1", None).await, Ok(()));
        assert!(proxy_link(&take(&opened)));
        assert_eq!(core.state().t3_switch, None);
    }

    #[tokio::test]
    async fn a_sandbox_first_paired_through_the_t3_proxy_never_shows_the_switch_guide() {
        let dir = tempfile::tempdir().unwrap();
        let (core, opened, _, _server) = t3_switch_core(false, Some(dir.path())).await;
        assert_eq!(core.connect_sandbox("m1", Some(Ade::T3)).await, Ok(()));
        assert_eq!(take(&opened).len(), 1);
        // T3 Code has not used the proxy's link yet when the user opens it again.
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        assert_eq!(take(&opened).len(), 1, "the pairing link opens");
        assert_eq!(core.state().t3_switch, None);
    }

    #[tokio::test]
    async fn a_failed_first_pairing_through_the_t3_proxy_shows_no_switch_guide_after() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let dir = tempfile::tempdir().unwrap();
        let (core, opened, _, server) = t3_switch_core(false, Some(dir.path())).await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(401))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        assert!(core.connect_sandbox("m1", Some(Ade::T3)).await.is_err());
        core.ade_switched();
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        assert_eq!(take(&opened).len(), 1, "the pairing link opens");
        assert_eq!(core.state().t3_switch, None);
    }

    #[tokio::test]
    async fn a_direct_pairing_after_a_failed_first_proxy_pairing_brings_the_switch_guide_back() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let dir = tempfile::tempdir().unwrap();
        let (core, opened, _, server) = t3_switch_core(false, Some(dir.path())).await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(401))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        assert!(core.connect_sandbox("m1", Some(Ade::T3)).await.is_err());
        core.ade_switched();
        // T3 Code 0.1.10 saves the sandbox under its published address.
        core.update(|i| i.state.set_desktop(Ade::T3, Some("0.1.10".into())));
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        assert_eq!(take(&opened).len(), 1);
        assert!(!dir.path().join("m1").exists());
        core.update(|i| i.state.set_desktop(Ade::T3, Some("0.1.13".into())));
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        assert!(take(&opened).is_empty(), "the guide shows instead");
        assert_eq!(core.state().t3_switch.map(|g| g.id), Some("m1".into()));
    }

    #[tokio::test]
    async fn a_direct_pairing_after_a_first_proxy_pairing_brings_the_switch_guide_back() {
        for direct in ["open", "pair again", "connect"] {
            let dir = tempfile::tempdir().unwrap();
            let (core, opened, _, _server) = t3_switch_core(false, Some(dir.path())).await;
            assert_eq!(core.connect_sandbox("m1", Some(Ade::T3)).await, Ok(()));
            assert_eq!(take(&opened).len(), 1);
            core.update(|i| i.state.set_desktop(Ade::T3, Some("0.1.10".into())));
            let r = match direct {
                "open" => core.open_in_ade("m1", Some(Ade::T3)).await,
                "pair again" => core.pair_again("m1", Some(Ade::T3)).await,
                _ => core.connect_sandbox("m1", Some(Ade::T3)).await,
            };
            assert_eq!(r, Ok(()), "{direct}");
            assert_eq!(take(&opened).len(), 1, "{direct}");
            core.update(|i| i.state.set_desktop(Ade::T3, Some("0.1.13".into())));
            assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
            assert!(
                take(&opened).is_empty(),
                "{direct}: the guide shows instead"
            );
            assert_eq!(core.state().t3_switch.map(|g| g.id), Some("m1".into()));
        }
    }

    #[tokio::test]
    async fn a_direct_pairing_after_a_proxy_retry_also_clears_the_first_failures_marker() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let dir = tempfile::tempdir().unwrap();
        let (core, opened, _, server) = t3_switch_core(false, Some(dir.path())).await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(ResponseTemplate::new(401))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        assert!(core.connect_sandbox("m1", Some(Ade::T3)).await.is_err());
        core.ade_switched();
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        assert_eq!(take(&opened).len(), 1, "the retry pairs through the proxy");
        core.update(|i| i.state.set_desktop(Ade::T3, Some("0.1.10".into())));
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        assert_eq!(take(&opened).len(), 1);
        assert!(!dir.path().join("m1").join("switch-guide-done").exists());
    }

    #[tokio::test]
    async fn a_direct_pairing_with_the_t3_proxy_off_clears_its_switch_guide_marker() {
        let dir = tempfile::tempdir().unwrap();
        let (core, opened, _, _server) = t3_switch_core(true, None).await;
        core.set_t3_proxy_dir(dir.path().to_path_buf());
        for id in ["m1", "m2"] {
            std::fs::create_dir(dir.path().join(id)).unwrap();
            std::fs::write(dir.path().join(id).join("switch-guide-done"), b"").unwrap();
        }
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        assert_eq!(take(&opened).len(), 1);
        assert!(!dir.path().join("m1").exists());
        assert!(dir.path().join("m2").join("switch-guide-done").exists());
    }

    #[tokio::test]
    async fn the_t3_proxy_is_on_by_default_only_for_the_t3_code_versions_it_was_tried_with() {
        let dir = tempfile::tempdir().unwrap();
        let (core, opened, _, _server) = t3_switch_core(true, Some(dir.path())).await;
        assert!(
            core.t3_proxy_for(Ade::T3, "m1", Some("0.1.13"))
                .await
                .is_some()
        );
        assert!(
            core.t3_proxy_for(Ade::Cmux, "m1", Some("0.1.13"))
                .await
                .is_none()
        );
        // T3 Code 0.1.10: the published port, as before, and no guide.
        core.update(|i| i.state.set_desktop(Ade::T3, Some("0.1.10".into())));
        assert!(
            core.t3_proxy_for(Ade::T3, "m1", Some("0.1.10"))
                .await
                .is_none()
        );
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        let opened = take(&opened);
        assert_eq!(opened.len(), 1);
        assert!(
            opened[0].starts_with("t3code://pair?pairingUrl=http")
                && !opened[0].contains("localhost"),
            "{opened:?}"
        );
        assert_eq!(core.state().t3_switch, None);
    }

    #[tokio::test]
    async fn the_t3_switch_guide_never_shows_with_the_proxy_off() {
        let (core, opened, _, _server) = t3_switch_core(true, None).await;
        assert_eq!(core.open_in_ade("m1", Some(Ade::T3)).await, Ok(()));
        assert_eq!(core.pair_again("m1", None).await, Ok(()));
        let opened = take(&opened);
        assert_eq!(opened.len(), 2);
        assert!(
            opened.iter().all(|l| l.starts_with("t3code://pair?pairingUrl=http")
                && !l.contains("localhost")),
            "{opened:?}"
        );
        assert_eq!(core.state().t3_switch, None);
        assert!(
            core.copy_t3_switch_url("m1")
                .await
                .unwrap_err()
                .message
                .contains("off")
        );
    }

    #[tokio::test]
    async fn open_still_pairs_without_dpop_when_the_refresh_fails() {
        // T3 Code 0.1.10, at the sandbox's version and behind it: a bearer pairing.
        for found in ["t3 v0.1.10\n", "t3 v0.1.12\n"] {
            let (core, r, opened, execs, _server) =
                open_after_refresh("0.1.10", found, 1, "T3 server did not start").await;
            assert_eq!(r, Ok(()), "{found}");
            assert_eq!(opened.len(), 1, "{found}");
            assert!(paired(&execs), "{found}");
            assert_eq!(core.state().error, None, "{found}");
        }
    }

    #[tokio::test]
    async fn open_still_pairs_a_busy_t3_without_dpop() {
        // T3 Code 0.1.10 pairs with a bearer token, which the old setup takes.
        let (core, r, opened, execs, _server) =
            open_after_refresh("0.1.10", "t3 v0.1.10\n", 3, "T3 is busy, update deferred").await;
        assert_eq!(r, Ok(()));
        assert_eq!(
            opened,
            ["t3code://pair?pairingUrl=https%3A%2F%2F3774-m1.example.test%2Fpair%23token%3Dabc123"]
        );
        assert!(paired(&execs));
        assert!(core.state().sandboxes[0].update_pending);
        assert_eq!(core.state().error, None);
    }

    // ---- Paradev ----

    /// The next step sandbox `m1` has once the Paradev host setup opened.
    fn paradev_step() -> NextStepView {
        NextStepView {
            sandbox_id: "m1".to_string(),
            ade: Ade::Paradev,
            alias: None,
            address: None,
            seen: None,
            kind: None,
            repo: None,
            came_in: None,
        }
    }

    /// The link to the host of the sandbox whose machine id `paradev_server` reports.
    const PARADEV_LINK: &str = "superset://new-workspace?host=977b9d5310b351a8e85d4a4b333d5481";

    /// `cmux_server`, whose exec answers Paradev's host check with the host service `state`.
    async fn paradev_server(
        metadata: serde_json::Value,
        state: &str,
    ) -> (wiremock::MockServer, Url) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) = cmux_server(metadata).await;
        let stdout = format!("service={state}\nmachineid=0123456789abcdef0123456789abcdef\n");
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/exec"))
            .and(body_string_contains("superset-host"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"stdout": stdout, "stderr": "", "exitCode": 0}),
                ),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        (server, base)
    }

    /// A signed-in core with a recording opener, a recording clipboard and a Superset.app as
    /// `here` says (as for cmux), found at the last look unless it is missing.
    struct ParadevCore {
        core: Arc<Core>,
        opened: Arc<Mutex<Vec<String>>>,
        copied: Arc<Mutex<Vec<String>>>,
        app: PathBuf,
        _dir: tempfile::TempDir,
    }

    /// A clipboard that records what was copied to it.
    struct RecordingClipboard(Arc<Mutex<Vec<String>>>);

    impl crate::clipboard::Clipboard for RecordingClipboard {
        fn read(&self) -> Option<String> {
            self.0.lock().unwrap().last().cloned()
        }
        fn write(&self, text: &str) -> Result<(), String> {
            self.0.lock().unwrap().push(text.to_string());
            Ok(())
        }
    }

    fn paradev_core(base: &Url, here: CmuxHere) -> ParadevCore {
        paradev_core_with(base, here, None)
    }

    /// `paradev_core`, whose Paradev app adds hosts with `adder` when there is one. Else its
    /// app has no CLI, as `with_apps` gives.
    fn paradev_core_with(base: &Url, here: CmuxHere, adder: Option<HostAdder>) -> ParadevCore {
        paradev_core_full(base, here, adder, None)
    }

    /// `paradev_core_with`, whose Paradev app opens sessions with `sessions` when there is one.
    fn paradev_core_full(
        base: &Url,
        here: CmuxHere,
        adder: Option<HostAdder>,
        sessions: Option<HostSessions>,
    ) -> ParadevCore {
        paradev_core_all(base, here, adder, sessions, None)
    }

    /// `paradev_core_full`, whose Paradev app finds and adds repos with `projects` when there
    /// is one. An app with a stand-in for sessions or projects has a CLI that can bring a repo
    /// (`ready_cli`). Else its CLI cannot, as `with_apps` gives.
    fn paradev_core_all(
        base: &Url,
        here: CmuxHere,
        adder: Option<HostAdder>,
        sessions: Option<HostSessions>,
        projects: Option<HostProjects>,
    ) -> ParadevCore {
        let ready = (sessions.is_some() || projects.is_some()).then(|| ready_cli(Ok(())).0);
        paradev_core_ready(base, here, adder, sessions, projects, ready)
    }

    /// What the stand-in for the CLI's check got: the app of each call.
    type ReadyCalls = Arc<Mutex<Vec<PathBuf>>>;

    /// A stand-in for the check whether Paradev's CLI can bring a repo (`Projects::ready`),
    /// that answers `answer` and records each call.
    fn ready_cli(answer: Result<(), &'static str>) -> (HostReady, ReadyCalls) {
        let calls: ReadyCalls = Arc::new(Mutex::new(Vec::new()));
        let sink = calls.clone();
        let ready: HostReady = Arc::new(move |ade, app| {
            assert_eq!(ade, Ade::Paradev);
            sink.lock().unwrap().push(app.to_path_buf());
            answer
        });
        (ready, calls)
    }

    /// `paradev_core_all`, whose Paradev app's CLI says with `ready` whether it can bring a
    /// repo, when there is one.
    fn paradev_core_ready(
        base: &Url,
        here: CmuxHere,
        adder: Option<HostAdder>,
        sessions: Option<HostSessions>,
        projects: Option<HostProjects>,
        ready: Option<HostReady>,
    ) -> ParadevCore {
        let dir = tempfile::tempdir().unwrap();
        let id = if here == CmuxHere::OtherId {
            "com.superset.desktop.canary"
        } else {
            ade::paradev::BUNDLE_ID
        };
        let app = ade::paradev::test_bundle(dir.path(), id, "2.0.11", false);
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        let copied = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = copied.clone();
        let found = app.clone();
        let mut core = core
            .with_apps(
                Arc::new(move |ade| {
                    (here != CmuxHere::Missing && ade == Ade::Paradev).then(|| found.clone())
                }),
                Arc::new(move |ade, path| {
                    ade == Ade::Paradev
                        && ade::paradev::verify_with(path, |_| here != CmuxHere::BadSignature)
                }),
            )
            // The minute before the clearing never ends here: crate::clipboard tests that.
            .with_clipboard(SecretClipboard::new(
                Arc::new(RecordingClipboard(sink)),
                Arc::new(|_| Box::pin(std::future::pending())),
            ));
        if let Some(adder) = adder {
            core = core.with_adder(adder);
        }
        if let Some(sessions) = sessions {
            core = core.with_sessions(sessions);
        }
        if let Some(projects) = projects {
            core = core.with_projects(projects);
        }
        if let Some(ready) = ready {
            core = core.with_projects_ready(ready);
        }
        let core = Arc::new(core);
        sign_in_as(&core, base, 7);
        if here != CmuxHere::Missing {
            core.update(|i| i.state.set_desktop(Ade::Paradev, Some("2.0.11".into())));
        }
        ParadevCore {
            core,
            opened,
            copied,
            app,
            _dir: dir,
        }
    }

    #[tokio::test]
    async fn installing_paradev_copies_the_ssh_address_and_opens_its_host_setup_in_the_app() {
        let (server, base) = paradev_server(serde_json::json!({}), "inactive").await;
        let ParadevCore {
            core,
            opened,
            copied,
            app,
            _dir,
        } = paradev_core(&base, CmuxHere::Real);
        core.refresh(false).await;
        let r = core.connect_sandbox("m1", Some(Ade::Paradev)).await;
        assert_eq!(r, Ok(()));
        assert_eq!(core.state().next_steps, [paradev_step()]);
        // The token is the SSH user, at the gateway's host and port.
        assert_eq!(
            *copied.lock().unwrap(),
            ["ssh://ibssh_new@ssh.example.test:2222"]
        );
        // Only in the Paradev app it checked, never the default handler of superset:// links.
        assert_eq!(
            *opened.lock().unwrap(),
            [format!("superset://settings/hosts in {}", app.display())]
        );
        let r = requests(&server).await;
        assert_eq!(
            r.iter().filter(|x| x.ends_with("/exec")).count(),
            1,
            "the check: {r:?}"
        );
        assert_eq!(
            r.iter().filter(|x| x.ends_with("/ssh-tokens")).count(),
            1,
            "{r:?}"
        );
        assert!(
            !r.iter().any(|x| x.starts_with("PATCH")),
            "not marked: {r:?}"
        );
        let s = core.state();
        assert_eq!((s.progress, s.error), (None, None));
        assert_eq!(s.sandboxes[0].ades, vec![]);
        // Paradev pairs nothing from here.
        assert!(!core.lock().data().connected.contains("m1"));
    }

    #[tokio::test]
    async fn quitting_clears_the_copied_paradev_address() {
        let (_server, base) = paradev_server(serde_json::json!({}), "inactive").await;
        let ParadevCore {
            core,
            opened: _,
            copied,
            app: _,
            _dir,
        } = paradev_core(&base, CmuxHere::Real);
        core.refresh(false).await;
        core.on_quit();
        assert!(copied.lock().unwrap().is_empty(), "nothing to clear yet");
        let r = core.connect_sandbox("m1", Some(Ade::Paradev)).await;
        assert_eq!(r, Ok(()));
        assert_eq!(core.state().next_steps, [paradev_step()]);
        // The minute is not up: the quit clears it.
        core.on_quit();
        assert_eq!(
            *copied.lock().unwrap(),
            ["ssh://ibssh_new@ssh.example.test:2222", ""]
        );
    }

    #[tokio::test]
    async fn installing_paradev_once_its_host_runs_marks_the_sandbox_and_opens_it() {
        let (server, base) =
            paradev_server(serde_json::json!({"instabox-bridge": "t3"}), "active").await;
        let ParadevCore {
            core,
            opened,
            copied,
            app,
            _dir,
        } = paradev_core(&base, CmuxHere::Real);
        core.refresh(false).await;
        let r = core.connect_sandbox("m1", Some(Ade::Paradev)).await;
        assert_eq!(r, Ok(()));
        assert_eq!(
            *opened.lock().unwrap(),
            [format!("{PARADEV_LINK} in {}", app.display())]
        );
        assert!(copied.lock().unwrap().is_empty(), "nothing to paste");
        let reqs = received(&server).await;
        assert!(!reqs.iter().any(|r| r.url.path().ends_with("/ssh-tokens")));
        let patch = reqs.iter().find(|r| r.method.as_str() == "PATCH").unwrap();
        let body: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
        assert_eq!(body["metadata"]["instabox-bridge"], "t3");
        assert_eq!(body["metadata"]["instabox-ades"], "t3,paradev");
        assert!(!core.lock().data().connected.contains("m1"));
    }

    /// `cmux_server`, whose exec answers Paradev's host check with the host service `first`,
    /// then with `then` from the second check on.
    async fn paradev_server_then(first: &str, then: &str) -> (wiremock::MockServer, Url) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) = cmux_server(serde_json::json!({"instabox-bridge": "t3"})).await;
        for (state, priority, times) in [(first, 1, Some(1)), (then, 2, None)] {
            let stdout = format!("service={state}\nmachineid=0123456789abcdef0123456789abcdef\n");
            let mock = Mock::given(method("POST"))
                .and(path("/v1/machines/m1/exec"))
                .and(body_string_contains("superset-host"))
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"stdout": stdout, "stderr": "", "exitCode": 0}),
                ))
                .with_priority(priority);
            match times {
                Some(n) => mock.up_to_n_times(n).mount(&server).await,
                None => mock.mount(&server).await,
            }
        }
        (server, base)
    }

    /// What the stand-in for Paradev's CLI got: the app, the SSH login and the sandbox's
    /// name, and the progress step shown once it said it reached the sandbox.
    type AddCalls = Arc<Mutex<Vec<(PathBuf, String, Option<String>)>>>;

    /// A stand-in for Paradev's CLI that says `answer`, after it reached the sandbox unless
    /// it did not try. It records each call in the list it returns.
    fn paradev_adder(
        answer: HostAdded,
    ) -> (HostAdder, AddCalls, Arc<OnceLock<std::sync::Weak<Core>>>) {
        let calls: AddCalls = Arc::new(Mutex::new(Vec::new()));
        let core: Arc<OnceLock<std::sync::Weak<Core>>> = Arc::new(OnceLock::new());
        let (sink, of) = (calls.clone(), core.clone());
        let adder: HostAdder = Arc::new(move |ade, app, login, started| {
            assert_eq!(ade, Ade::Paradev);
            if !matches!(answer, HostAdded::NotTried(_)) {
                started();
            }
            let step = of
                .get()
                .and_then(std::sync::Weak::upgrade)
                .and_then(|c| c.state().progress)
                .map(|p| p.step);
            let login = format!(
                "{}@{}:{} {}",
                login.user, login.host, login.port, login.title
            );
            sink.lock().unwrap().push((app.to_path_buf(), login, step));
            answer.clone()
        });
        (adder, calls, core)
    }

    /// What the stand-in for Paradev's sessions got: the app, the host id and the sandbox's
    /// name.
    type SessionCalls = Arc<Mutex<Vec<(PathBuf, String, String)>>>;

    /// A stand-in for Paradev's CLI that answers every session call with `answer`.
    fn paradev_sessions(answer: HostSession) -> (HostSessions, SessionCalls) {
        let calls: SessionCalls = Arc::new(Mutex::new(Vec::new()));
        let sink = calls.clone();
        let sessions: HostSessions = Arc::new(move |ade, app, host_id, name| {
            assert_eq!(ade, Ade::Paradev);
            sink.lock()
                .unwrap()
                .push((app.to_path_buf(), host_id.to_string(), name.to_string()));
            answer.clone()
        });
        (sessions, calls)
    }

    /// The link to the session the stand-in opens.
    const SESSION_LINK: &str = "superset://v2-workspace/7d0c5a2e-1b3f-4c6d-9e8a-2f4b6c8d0e1a";
    const PARADEV_HOST_ID: &str = "977b9d5310b351a8e85d4a4b333d5481";

    /// Paradev's step `kind` on sandbox `m1`.
    fn paradev_step_of(kind: StepKind) -> NextStepView {
        NextStepView {
            kind: Some(kind),
            ..paradev_step()
        }
    }

    fn ready(created: bool) -> HostSession {
        HostSession::Ready {
            link: SESSION_LINK.into(),
            created,
        }
    }

    #[tokio::test]
    async fn installing_paradev_has_its_cli_add_the_host_and_shows_the_repo_step() {
        let (server, base) = paradev_server_then("inactive", "active").await;
        let (adder, calls, of) = paradev_adder(HostAdded::Added);
        let (sessions, asked) = paradev_sessions(ready(true));
        let (ready, checked) = ready_cli(Ok(()));
        let ParadevCore {
            core,
            opened,
            copied,
            app,
            _dir,
        } = paradev_core_ready(
            &base,
            CmuxHere::Real,
            Some(adder),
            Some(sessions),
            None,
            Some(ready),
        );
        of.set(Arc::downgrade(&core)).unwrap();
        core.refresh(false).await;
        let r = core.connect_sandbox("m1", Some(Ade::Paradev)).await;
        assert_eq!(r, Ok(()));
        // The CLI of the checked app got the ordinary token at the gateway, and the sandbox's
        // name. While it worked, the progress said installing.
        assert_eq!(
            *calls.lock().unwrap(),
            [(
                app.clone(),
                "ibssh_new@ssh.example.test:2222 dev 1".to_string(),
                Some("installing".to_string())
            )]
        );
        // The checked app's CLI can bring a repo, so the new host's new-workspace page opens in
        // that app with the step that brings a repo there. No session, nothing to paste.
        assert_eq!(*checked.lock().unwrap(), std::slice::from_ref(&app));
        assert!(asked.lock().unwrap().is_empty(), "no session");
        assert!(copied.lock().unwrap().is_empty());
        let s = core.state();
        assert_eq!(s.next_steps, [paradev_step_of(StepKind::AddRepo)]);
        assert!(core.holds_popover(), "an Install's step holds the popover");
        assert_eq!(
            *opened.lock().unwrap(),
            [format!("{PARADEV_LINK} in {}", app.display())]
        );
        // The host was checked before and after, and only then marked.
        let r = requests(&server).await;
        assert_eq!(
            r.iter().filter(|x| x.ends_with("/exec")).count(),
            2,
            "{r:?}"
        );
        let reqs = server.received_requests().await.unwrap();
        let patch = reqs.iter().find(|r| r.method.as_str() == "PATCH").unwrap();
        let body: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
        assert_eq!(body["metadata"]["instabox-ades"], "t3,paradev");
        assert_eq!((s.progress, s.error), (None, None));
        // An older set-up step of the sandbox goes once the host runs. Without a CLI that can
        // bring a repo, the new-workspace page opens, with no step.
        let (_server, base) = paradev_server_then("inactive", "active").await;
        let (adder, _, _) = paradev_adder(HostAdded::Added);
        let p = paradev_core_with(&base, CmuxHere::Real, Some(adder));
        p.core.refresh(false).await;
        p.core.update(|i| i.state.next_steps.push(paradev_step()));
        assert_eq!(
            p.core.connect_sandbox("m1", Some(Ade::Paradev)).await,
            Ok(())
        );
        assert_eq!(p.core.state().next_steps, []);
        assert_eq!(
            *p.opened.lock().unwrap(),
            [format!("{PARADEV_LINK} in {}", p.app.display())]
        );
    }

    /// An `open_in_paradev` server: the sandbox is marked with Paradev and its host runs.
    async fn paradev_marked() -> (wiremock::MockServer, Url) {
        let md = serde_json::json!({"instabox-bridge": "paradev", "instabox-ades": "paradev"});
        paradev_server(md, "active").await
    }

    /// On a sandbox whose git has a name and email, so the session could be made, Open shows
    /// the repo step first, on the host's new-workspace page, and makes no session. After Done
    /// it opens that page with no step and asks the CLI nothing. Reconnect shows the step again.
    #[tokio::test]
    async fn open_in_paradev_shows_the_repo_step_first_and_opens_no_session() {
        let (server, base) = paradev_marked().await;
        let (sessions, asked) = paradev_sessions(ready(false));
        let (ready, checked) = ready_cli(Ok(()));
        let ParadevCore {
            core,
            opened,
            copied,
            app,
            _dir,
        } = paradev_core_ready(
            &base,
            CmuxHere::Real,
            None,
            Some(sessions),
            None,
            Some(ready),
        );
        core.refresh(false).await;
        assert_eq!(core.open_in_ade("m1", Some(Ade::Paradev)).await, Ok(()));
        assert!(asked.lock().unwrap().is_empty(), "no session");
        assert_eq!(*checked.lock().unwrap(), std::slice::from_ref(&app));
        let s = core.state();
        assert_eq!(s.next_steps, [paradev_step_of(StepKind::AddRepo)]);
        assert_eq!(s.error, None);
        // The Open holds the popover, as every Open does. Its step holds nothing itself.
        assert!(core.holds_popover(), "the Open holds the popover");
        assert!(
            core.lock().data().steps_holding.is_empty(),
            "its step holds nothing"
        );
        assert_eq!(
            *opened.lock().unwrap(),
            [format!("{PARADEV_LINK} in {}", app.display())]
        );
        assert!(copied.lock().unwrap().is_empty());
        let r = requests(&server).await;
        assert!(!r.iter().any(|x| x.ends_with("/ssh-tokens")), "{r:?}");
        // Done: the next Open opens the page without the step, and still no session.
        core.dismiss_next_step("m1", Ade::Paradev);
        assert_eq!(core.open_in_ade("m1", Some(Ade::Paradev)).await, Ok(()));
        assert_eq!(core.state().next_steps, []);
        assert_eq!(
            opened.lock().unwrap()[1],
            format!("{PARADEV_LINK} in {}", app.display())
        );
        assert_eq!(checked.lock().unwrap().len(), 1, "no CLI check after Done");
        assert!(asked.lock().unwrap().is_empty(), "no session");
        assert_eq!(core.connect_sandbox("m1", Some(Ade::Paradev)).await, Ok(()));
        assert_eq!(
            core.state().next_steps,
            [paradev_step_of(StepKind::AddRepo)]
        );
        assert!(asked.lock().unwrap().is_empty(), "no session");
    }

    /// A new sandbox's git has no name or email, so its session could not be made. Open shows
    /// the same repo step, whose GitHub sign-in sets them. A repo needs no session: one picked
    /// on that step clones and opens with no second Open.
    #[tokio::test]
    async fn a_repo_from_the_repo_step_needs_no_session_and_no_second_open() {
        let (_server, base) = repo_server("folder=absent\n").await;
        let (sessions, asked) = paradev_sessions(HostSession::NoGitIdentity);
        let (projects, calls) = paradev_projects(|ask, _| match ask {
            ProjectAsk::Find => Project::Missing,
            _ => Project::Ready(REPO_PROJECT.into()),
        });
        let ParadevCore {
            core,
            opened,
            copied: _,
            app,
            _dir,
        } = paradev_core_all(&base, CmuxHere::Real, None, Some(sessions), Some(projects));
        core.refresh(false).await;
        assert_eq!(core.open_in_ade("m1", Some(Ade::Paradev)).await, Ok(()));
        let s = core.state();
        assert_eq!(s.next_steps, [paradev_step_of(StepKind::AddRepo)]);
        assert_eq!(s.error, None);
        assert_eq!(
            *opened.lock().unwrap(),
            [format!("{PARADEV_LINK} in {}", app.display())]
        );
        assert_eq!(core.open_repo("m1", "octocat/Hello-World").await, Ok(()));
        let asks: Vec<ProjectAsk> = calls.lock().unwrap().iter().map(|c| c.3).collect();
        assert_eq!(asks, [ProjectAsk::Find, ProjectAsk::Clone]);
        assert!(asked.lock().unwrap().is_empty(), "no session");
        assert_eq!(
            *opened.lock().unwrap(),
            [
                format!("{PARADEV_LINK} in {}", app.display()),
                format!("{REPO_LINK} in {}", app.display())
            ]
        );
        assert_eq!(
            core.state().next_steps,
            [repo_step(RepoStatus::Ready, None)]
        );
    }

    /// A stand-in for Paradev's CLI that answers each session call with the next of `answers`,
    /// and counts the calls.
    fn paradev_sessions_in_turn(answers: Vec<HostSession>) -> (HostSessions, Arc<Mutex<usize>>) {
        let answers = Arc::new(Mutex::new(std::collections::VecDeque::from(answers)));
        let count = Arc::new(Mutex::new(0));
        let sink = count.clone();
        let sessions: HostSessions = Arc::new(move |ade, _, _, _| {
            assert_eq!(ade, Ade::Paradev);
            *sink.lock().unwrap() += 1;
            answers
                .lock()
                .unwrap()
                .pop_front()
                .expect("no more session calls")
        });
        (sessions, count)
    }

    /// No repo? Open a session, on the repo step: the only way to the sandbox's session. It
    /// opens it, and the step stays. Without git's name and email nothing opens, and the error
    /// names only what the step offers then: its Sign in to GitHub, which sets them, or git's
    /// own settings when GitHub is signed in, or when the sandbox has no GitHub CLI and the
    /// step offers no sign-in.
    #[tokio::test]
    async fn no_repo_open_a_session_opens_the_session_and_the_repo_step_stays() {
        let (_server, base) = paradev_marked().await;
        let (sessions, asked) = paradev_sessions_in_turn(vec![
            HostSession::NoGitIdentity,
            HostSession::NoGitIdentity,
            HostSession::NoGitIdentity,
            ready(true),
        ]);
        let ParadevCore {
            core,
            opened,
            copied: _,
            app,
            _dir,
        } = paradev_core_full(&base, CmuxHere::Real, None, Some(sessions));
        core.refresh(false).await;
        assert_eq!(core.open_in_ade("m1", Some(Ade::Paradev)).await, Ok(()));
        assert_eq!(*asked.lock().unwrap(), 0, "Open makes no session");
        core.release_popover();
        let step = [paradev_step_of(StepKind::AddRepo)];
        let e = core.open_session("m1").await.unwrap_err();
        assert_eq!(
            e.message,
            "Paradev needs git's name and email on dev 1 for a session. Click Sign in to GitHub first. It sets them."
        );
        assert!(!core.holds_popover(), "a session that fails holds nothing");
        let github = |g: Github| {
            core.update(|i| {
                i.data_mut().github.insert("m1".into(), g);
                i.github_views();
            })
        };
        // No GitHub CLI: the step offers no sign-in, so the error names none.
        github(Github::Missing);
        let e = core.open_session("m1").await.unwrap_err();
        assert_eq!(
            e.message,
            "Paradev needs git's name and email on dev 1 for a session. dev 1 has no GitHub CLI to set them. Set git's user.name and user.email there, then try again."
        );
        github(Github::SignedIn {
            login: Some("octocat".into()),
            just: None,
        });
        let e = core.open_session("m1").await.unwrap_err();
        assert_eq!(
            e.message,
            "Paradev needs git's name and email on dev 1 for a session. Set git's user.name and user.email there, then try again."
        );
        assert_eq!(opened.lock().unwrap().len(), 1, "nothing opened");
        assert_eq!(core.state().next_steps, step);
        assert_eq!(core.open_session("m1").await, Ok(()));
        assert_eq!(*asked.lock().unwrap(), 4);
        assert_eq!(
            *opened.lock().unwrap(),
            [
                format!("{PARADEV_LINK} in {}", app.display()),
                format!("{SESSION_LINK} in {}", app.display())
            ]
        );
        let s = core.state();
        assert_eq!((s.next_steps.as_slice(), s.error), (step.as_slice(), None));
        assert!(core.holds_popover(), "it holds the popover as an Open does");
    }

    /// An error of one ADE's action that is about the ADE goes when the user switches the ADE:
    /// it says nothing about the ADE they switched to. One about the account, the plan, the
    /// sandbox or the connection stays, as does a later action's error on the line.
    #[tokio::test]
    async fn switching_the_ade_clears_the_error_of_an_ade_action_and_keeps_the_others() {
        let (_server, base) = paradev_marked().await;
        let (sessions, _) = paradev_sessions(HostSession::NoGitIdentity);
        let p = paradev_core_full(&base, CmuxHere::Real, None, Some(sessions));
        p.core.refresh(false).await;
        let account = p.core.account();
        let error = || p.core.state().error.map(|e| e.message);
        let e = p.core.open_session("m1").await.unwrap_err();
        assert_eq!(error().as_deref(), Some(e.message.as_str()));
        p.core.ade_switched();
        assert_eq!(error(), None, "the session's error is about Paradev");
        // The line shows another action's error since: it stays.
        let e = p.core.open_session("m1").await.unwrap_err();
        let other = ErrorView::no_connection();
        let _ = p.core.settle_in(account, Err::<(), _>(other.clone()));
        p.core.ade_switched();
        assert_eq!(error(), Some(other.message.clone()));
        // An ADE action's error about the sandbox, the plan or the connection stays.
        for kept in [
            ErrorView::no_connection(),
            ErrorView::from(SandboxError::Cooldown { minutes: 5 }),
            ErrorView::from(SandboxError::Timeout),
            ErrorView::from(SandboxError::FreeLimit),
        ] {
            let r = p.core.settle_in(account, Err::<(), _>(kept.clone()));
            p.core.note_ade_error(account, &r);
            p.core.ade_switched();
            assert_eq!(error(), Some(kept.message.clone()), "{kept:?}");
        }
        // A switch with nothing of an ADE on the line changes nothing.
        let _ = p.core.settle_in(account, Ok(()));
        p.core.ade_switched();
        assert_eq!(error(), None);
        assert!(e.message.starts_with("Paradev needs git's name and email"));
    }

    /// A failed Install or Reconnect, or a create that failed once its sandbox existed, is
    /// about its ADE when its error is: its line goes with a switch, Retry and all. A failure
    /// about the sandbox, the plan or the connection stays.
    #[tokio::test]
    async fn switching_the_ade_ends_a_failed_setup_of_the_ade_it_left() {
        let (_server, base) = paradev_marked().await;
        let p = paradev_core(&base, CmuxHere::Real);
        p.core.refresh(false).await;
        let account = p.core.account();
        let fail = |kind: &str, e: ErrorView| {
            p.core.begin_progress(
                kind,
                "connecting",
                Some("m1".to_string()),
                Some(Ade::Paradev),
                account,
            );
            p.core.update(|i| {
                i.state.progress = fail_progress(i.state.progress.as_ref(), &e);
                i.state.error = Some(e.clone());
            });
        };
        let setup = ErrorView::from(SandboxError::Setup {
            ade: Ade::Paradev,
            stderr_tail: "boom".into(),
        });
        for kind in ["connect", "create"] {
            fail(kind, setup.clone());
            p.core.ade_switched();
            let s = p.core.state();
            assert_eq!((s.progress, s.error), (None, None), "{kind}");
        }
        let kept = [
            ("connect", ErrorView::from(SandboxError::Timeout)),
            (
                "connect",
                ErrorView::from(SandboxError::Cooldown { minutes: 5 }),
            ),
            ("create", ErrorView::no_connection()),
        ];
        for (kind, e) in kept {
            fail(kind, e.clone());
            p.core.ade_switched();
            let s = p.core.state();
            assert_eq!(s.progress.and_then(|p| p.error), Some(e.clone()), "{kind}");
            assert_eq!(s.error, Some(e), "{kind}");
            p.core.dismiss_progress();
        }
    }

    /// No repo? Open a session needs Paradev on the sandbox: else nothing wakes and the CLI is
    /// not asked.
    #[tokio::test]
    async fn no_repo_open_a_session_needs_paradev_on_the_sandbox() {
        let (server, base) =
            paradev_server(serde_json::json!({"instabox-bridge": "t3"}), "active").await;
        let (sessions, asked) = paradev_sessions(ready(false));
        let p = paradev_core_full(&base, CmuxHere::Real, None, Some(sessions));
        p.core.refresh(false).await;
        let e = p.core.open_session("m1").await.unwrap_err();
        assert_eq!(
            e.message,
            "Paradev is not set up on this sandbox, so no session opened."
        );
        assert!(asked.lock().unwrap().is_empty());
        assert!(p.opened.lock().unwrap().is_empty());
        assert!(!requests(&server).await.iter().any(|x| x.ends_with("/exec")));
        assert!(!p.core.holds_popover());
    }

    /// No repo? Open a session keeps Open's checks of the app: after the CLI, the app is found
    /// and checked again, and a link from the CLI of an app that failed, moved or changed its
    /// version never opens.
    #[tokio::test]
    async fn no_repo_open_a_session_checks_the_app_again_after_the_cli() {
        for change in [AppChange::Fails, AppChange::Moves, AppChange::Updates] {
            let (_server, base) = paradev_marked().await;
            let switch = Switch::new();
            let flip = switch.change(change);
            let sessions: HostSessions = Arc::new(move |_, _, _, _| {
                flip();
                ready(true)
            });
            let (core, opened, _) = switch.core(&base, None, Some(sessions));
            core.refresh(false).await;
            let e = core.open_session("m1").await.unwrap_err();
            // The step and its link stay, so the error names the link.
            let want = if change == AppChange::Fails {
                "Could not verify the Paradev app. Install it again from its official download."
            } else {
                "Paradev changed while InstaADE opened the sandbox's session. Click No repo? Open a session again."
            };
            assert_eq!(e.message, want, "{change:?}");
            assert!(opened.lock().unwrap().is_empty(), "{change:?}");
            assert!(!core.holds_popover(), "{change:?}");
        }
    }

    /// The repo step shows the GitHub sign-in in place of the GitHub block, so its Done also
    /// ends the block that says GitHub signed in: that block never shows once the step goes.
    /// Done on another step leaves it.
    #[tokio::test]
    async fn done_on_the_repo_step_ends_the_github_signed_in_block() {
        let (_server, base) = paradev_marked().await;
        let p = paradev_core(&base, CmuxHere::Real);
        p.core.refresh(false).await;
        let signed_in = |p: &ParadevCore| {
            p.core.update(|i| {
                i.data_mut().github.insert(
                    "m1".into(),
                    Github::SignedIn {
                        login: Some("octocat".into()),
                        just: Some(CommitsAs {
                            name: "The Octocat".into(),
                            email: "583231+octocat@users.noreply.github.com".into(),
                        }),
                    },
                );
                i.github_views();
            });
        };
        let commits_as = |p: &ParadevCore| p.core.state().github[0].commits_as.is_some();
        signed_in(&p);
        p.core.update(|i| i.state.next_steps.push(paradev_step()));
        p.core.dismiss_next_step("m1", Ade::Paradev);
        assert!(commits_as(&p), "the host's set-up step leaves it");
        p.core
            .update(|i| i.state.next_steps.push(paradev_step_of(StepKind::AddRepo)));
        p.core.dismiss_next_step("m1", Ade::Paradev);
        assert!(!commits_as(&p), "the repo step ends it");
        assert_eq!(p.core.state().github[0].status, GithubStatus::SignedIn);
        assert_eq!(p.core.state().next_steps, []);
    }

    /// A session the CLI could not make, or did not try, opens nothing, and the error line says
    /// why.
    #[tokio::test]
    async fn a_failed_session_opens_nothing_and_says_why() {
        for (answer, want) in [
            (
                HostSession::Failed("The host refused the session".into()),
                "Paradev's CLI could not open the sandbox's session: The host refused the session.",
            ),
            (
                HostSession::NotTried("Paradev's CLI is not signed in"),
                "Could not open a session in Paradev: Paradev's CLI is not signed in.",
            ),
        ] {
            let (_server, base) = paradev_marked().await;
            let (sessions, _) = paradev_sessions(answer);
            let p = paradev_core_full(&base, CmuxHere::Real, None, Some(sessions));
            p.core.refresh(false).await;
            let e = p.core.open_session("m1").await.unwrap_err();
            assert_eq!(e.message, want);
            let s = p.core.state();
            assert_eq!(s.error.map(|e| e.message).as_deref(), Some(want));
            assert!(p.opened.lock().unwrap().is_empty(), "{want}");
        }
    }

    /// How the Paradev app changes while its CLI runs, or the sandbox answers.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum AppChange {
        /// The bundle fails the check now.
        Fails,
        /// Another bundle is the newest real one now.
        Moves,
        /// The same bundle has another version now.
        Updates,
    }

    /// What a test's opener or clipboard got, in order.
    type Recorded = Arc<Mutex<Vec<String>>>;

    /// A Paradev app that a test changes during a call: two real-looking bundles, the one the
    /// app is found at, and whether it passes its check.
    struct Switch {
        found: Arc<Mutex<PathBuf>>,
        passes: Arc<std::sync::atomic::AtomicBool>,
        first: PathBuf,
        second: PathBuf,
        _dirs: [tempfile::TempDir; 2],
    }

    impl Switch {
        fn new() -> Switch {
            let id = ade::paradev::BUNDLE_ID;
            let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let first =
                ade::paradev::test_bundle_named(a.path(), "Paradev.app", id, "2.0.12", false);
            let second =
                ade::paradev::test_bundle_named(b.path(), "Paradev.app", id, "2.0.13", false);
            Switch {
                found: Arc::new(Mutex::new(first.clone())),
                passes: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                first,
                second,
                _dirs: [a, b],
            }
        }

        /// What makes `change` happen, for a stand-in to call during its call.
        fn change(&self, change: AppChange) -> Arc<dyn Fn() + Send + Sync> {
            let (found, passes) = (self.found.clone(), self.passes.clone());
            let (first, second) = (self.first.clone(), self.second.clone());
            Arc::new(move || match change {
                AppChange::Fails => passes.store(false, std::sync::atomic::Ordering::SeqCst),
                AppChange::Moves => *found.lock().unwrap() = second.clone(),
                AppChange::Updates => {
                    let folder = first.parent().unwrap();
                    let id = ade::paradev::BUNDLE_ID;
                    ade::paradev::test_bundle_named(folder, "Paradev.app", id, "2.0.13", false);
                }
            })
        }

        /// The app found now.
        fn now(&self) -> PathBuf {
            self.found.lock().unwrap().clone()
        }

        /// A signed-in core that finds and checks the app as this says, with a recording
        /// opener and clipboard (what opened, what was copied), and the stand-ins given.
        fn core(
            &self,
            base: &Url,
            adder: Option<HostAdder>,
            sessions: Option<HostSessions>,
        ) -> (Arc<Core>, Recorded, Recorded) {
            self.core_ready(base, adder, sessions, None)
        }

        /// `core`, whose app's CLI says with `ready` whether it can bring a repo, when there
        /// is one.
        fn core_ready(
            &self,
            base: &Url,
            adder: Option<HostAdder>,
            sessions: Option<HostSessions>,
            ready: Option<HostReady>,
        ) -> (Arc<Core>, Recorded, Recorded) {
            let (core, opened) = recording_core(
                base.clone(),
                Arc::new(MemoryKeyStore::default()),
                Arc::new(MemorySshStore::default()),
                PathBuf::from("/nonexistent"),
            );
            let copied = Arc::new(Mutex::new(Vec::<String>::new()));
            let (found, passes) = (self.found.clone(), self.passes.clone());
            let mut core = core
                .with_apps(
                    Arc::new(move |ade| {
                        (ade == Ade::Paradev).then(|| found.lock().unwrap().clone())
                    }),
                    Arc::new(move |ade, path| {
                        ade == Ade::Paradev
                            && passes.load(std::sync::atomic::Ordering::SeqCst)
                            && ade::paradev::verify_with(path, |_| true)
                    }),
                )
                .with_clipboard(SecretClipboard::new(
                    Arc::new(RecordingClipboard(copied.clone())),
                    Arc::new(|_| Box::pin(std::future::pending())),
                ));
            if let Some(adder) = adder {
                core = core.with_adder(adder);
            }
            if let Some(sessions) = sessions {
                core = core.with_sessions(sessions);
            }
            if let Some(ready) = ready {
                core = core.with_projects_ready(ready);
            }
            let core = Arc::new(core);
            sign_in_as(&core, base, 7);
            core.update(|i| i.state.set_desktop(Ade::Paradev, Some("2.0.12".into())));
            (core, opened, copied)
        }
    }

    /// Install's CLI call (`hosts add`, with its checks) runs for seconds when it does not try
    /// and for minutes when it does. After it, whatever it said, the app is checked again
    /// before the address is copied or a link opens. With none that passes, nothing is copied
    /// and nothing opens. Neither the address nor the links come from the CLI, so they go to
    /// the app that passes now.
    #[tokio::test]
    async fn after_installs_cli_call_the_app_is_checked_again_before_anything_goes_to_it() {
        let failed = HostAdded::Failed("Could not connect to the sandbox over SSH".into());
        for answer in [
            HostAdded::NotTried("Paradev's CLI is not signed in"),
            HostAdded::Added,
            failed,
        ] {
            for change in [AppChange::Fails, AppChange::Moves] {
                let case = format!("{answer:?} {change:?}");
                let (_server, base) = match answer {
                    HostAdded::Added => paradev_server_then("inactive", "active").await,
                    _ => paradev_server(serde_json::json!({}), "inactive").await,
                };
                let switch = Switch::new();
                let (flip, says) = (switch.change(change), answer.clone());
                let adder: HostAdder = Arc::new(move |_, _, _, started| {
                    if !matches!(says, HostAdded::NotTried(_)) {
                        started();
                    }
                    flip();
                    says.clone()
                });
                let (core, opened, copied) = switch.core(&base, Some(adder), None);
                core.refresh(false).await;
                let r = core.connect_sandbox("m1", Some(Ade::Paradev)).await;
                let (opened, copied) = (
                    opened.lock().unwrap().clone(),
                    copied.lock().unwrap().clone(),
                );
                let steps = core.state().next_steps;
                if change == AppChange::Fails {
                    assert_eq!(
                        r.unwrap_err().message,
                        "Could not verify the Paradev app. Install it again from its official download.",
                        "{case}"
                    );
                    assert!(copied.is_empty(), "{case}: no token on the clipboard");
                    assert!(opened.is_empty(), "{case}: {opened:?}");
                    assert_eq!(steps, [], "{case}");
                    continue;
                }
                let new = switch.now();
                assert_eq!(new, switch.second, "{case}");
                match answer {
                    HostAdded::Added => {
                        assert_eq!(r, Ok(()), "{case}");
                        assert!(copied.is_empty(), "{case}");
                        assert_eq!(opened, [format!("{PARADEV_LINK} in {}", new.display())]);
                    }
                    _ => {
                        let address = "ssh://ibssh_new@ssh.example.test:2222";
                        assert_eq!(copied, [address], "{case}");
                        assert_eq!(
                            opened,
                            [format!("superset://settings/hosts in {}", new.display())],
                            "{case}"
                        );
                        assert_eq!(steps, [paradev_step()], "{case}");
                        assert_eq!(
                            r.is_ok(),
                            matches!(answer, HostAdded::NotTried(_)),
                            "{case}"
                        );
                    }
                }
            }
        }
    }

    /// Open's host check on the sandbox runs after the app's first check, and the wake before
    /// it can take minutes: the app is checked again before anything opens.
    #[tokio::test]
    async fn after_opens_host_check_the_app_is_checked_again() {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        for change in [AppChange::Fails, AppChange::Moves] {
            let md = serde_json::json!({"instabox-bridge": "paradev", "instabox-ades": "paradev"});
            let (server, base) = cmux_server(md).await;
            let switch = Switch::new();
            let flip = switch.change(change);
            let stdout = "service=active\nmachineid=0123456789abcdef0123456789abcdef\n";
            Mock::given(method("POST"))
                .and(path("/v1/machines/m1/exec"))
                .and(body_string_contains("superset-host"))
                .respond_with(move |_: &wiremock::Request| {
                    flip();
                    ResponseTemplate::new(200).set_body_json(
                        serde_json::json!({"stdout": stdout, "stderr": "", "exitCode": 0}),
                    )
                })
                .with_priority(1)
                .mount(&server)
                .await;
            let (ready, asked) = ready_cli(Ok(()));
            let (core, opened, _) = switch.core_ready(&base, None, None, Some(ready));
            core.refresh(false).await;
            let r = core.open_in_ade("m1", Some(Ade::Paradev)).await;
            let opened = opened.lock().unwrap().clone();
            if change == AppChange::Fails {
                assert_eq!(
                    r.unwrap_err().message,
                    "Could not verify the Paradev app. Install it again from its official download."
                );
                assert!(opened.is_empty(), "{opened:?}");
                assert!(
                    asked.lock().unwrap().is_empty(),
                    "no CLI of an app that fails"
                );
                assert_eq!(core.state().next_steps, []);
            } else {
                // The CLI of the app checked after the host check runs, and the page opens there.
                assert_eq!(r, Ok(()));
                assert_eq!(*asked.lock().unwrap(), std::slice::from_ref(&switch.second));
                assert_eq!(
                    opened,
                    [format!("{PARADEV_LINK} in {}", switch.second.display())]
                );
            }
        }
    }

    /// The CLI's check takes seconds, so the app is found and checked again after it, right
    /// before the page opens. An app that no longer passes opens nothing and shows no step. The
    /// page is no link of the CLI's, so it opens in the app that passes now.
    #[tokio::test]
    async fn after_the_cli_check_the_app_is_checked_again_before_the_page_opens() {
        for change in [AppChange::Fails, AppChange::Moves] {
            let (_server, base) = paradev_marked().await;
            let switch = Switch::new();
            let flip = switch.change(change);
            let first = switch.first.clone();
            let ready: HostReady = Arc::new(move |_, app| {
                assert_eq!(app, first, "the CLI of the app checked before");
                flip();
                Ok(())
            });
            let (core, opened, _) = switch.core_ready(&base, None, None, Some(ready));
            core.refresh(false).await;
            let r = core.open_in_ade("m1", Some(Ade::Paradev)).await;
            let opened = opened.lock().unwrap().clone();
            let steps = core.state().next_steps;
            if change == AppChange::Fails {
                assert_eq!(
                    r.unwrap_err().message,
                    "Could not verify the Paradev app. Install it again from its official download."
                );
                assert!(opened.is_empty(), "{opened:?}");
                assert_eq!(steps, []);
            } else {
                assert_eq!(r, Ok(()));
                assert_eq!(
                    opened,
                    [format!("{PARADEV_LINK} in {}", switch.second.display())]
                );
                assert_eq!(steps, [paradev_step_of(StepKind::AddRepo)]);
            }
        }
    }

    /// The session's link opens only when the app's version was read before and after the
    /// session call and found equal. A version that cannot be read, once or both times, means
    /// InstaADE does not know the app is the one whose CLI ran: nothing opens.
    #[tokio::test]
    async fn a_session_link_needs_the_app_version_read_before_and_after_the_cli() {
        const BAD: &str = "2.0 bad";
        let id = ade::paradev::BUNDLE_ID;
        for (before, after) in [(BAD, BAD), (BAD, "2.0.12"), ("2.0.12", BAD)] {
            let (_server, base) = paradev_marked().await;
            let dir = tempfile::tempdir().unwrap();
            let app = ade::paradev::test_bundle_named(dir.path(), "Paradev.app", id, before, false);
            assert_eq!(
                Ade::Paradev.local_version(&app).is_ok(),
                before != BAD,
                "{before}"
            );
            let (core, opened) = recording_core(
                base.clone(),
                Arc::new(MemoryKeyStore::default()),
                Arc::new(MemorySshStore::default()),
                PathBuf::from("/nonexistent"),
            );
            let found = app.clone();
            let core = core.with_apps(
                Arc::new(move |ade| (ade == Ade::Paradev).then(|| found.clone())),
                Arc::new(|ade, path| {
                    ade == Ade::Paradev && ade::paradev::verify_with(path, |_| true)
                }),
            );
            let folder = dir.path().to_path_buf();
            let sessions: HostSessions = Arc::new(move |_, _, _, _| {
                ade::paradev::test_bundle_named(&folder, "Paradev.app", id, after, false);
                ready(false)
            });
            let core = Arc::new(core.with_sessions(sessions));
            sign_in_as(&core, &base, 7);
            core.refresh(false).await;
            let e = core.open_session("m1").await.unwrap_err();
            assert_eq!(
                e.message,
                "Could not verify the Paradev app. Install it again from its official download.",
                "{before} then {after}"
            );
            assert!(opened.lock().unwrap().is_empty(), "{before} then {after}");
            assert_eq!(core.state().next_steps, [], "{before} then {after}");
        }
    }

    /// When Paradev's CLI cannot bring a repo, such as when it is not signed in, the repo step
    /// would fail at its first click, so it does not show: Open, Install and Reconnect open the
    /// host's new-workspace page with nothing more, as before the repo step, and the reason
    /// goes to the log. No session is made either.
    #[tokio::test]
    async fn without_a_signed_in_cli_open_in_paradev_opens_the_new_workspace_page_as_before() {
        let (_server, base) = paradev_marked().await;
        let (sessions, asked) = paradev_sessions(ready(false));
        let (ready, checked) = ready_cli(Err("Paradev's CLI is not signed in"));
        let ParadevCore {
            core,
            opened,
            copied,
            app,
            _dir,
        } = paradev_core_ready(
            &base,
            CmuxHere::Real,
            None,
            Some(sessions),
            None,
            Some(ready),
        );
        core.refresh(false).await;
        assert_eq!(core.open_in_ade("m1", Some(Ade::Paradev)).await, Ok(()));
        assert_eq!(core.connect_sandbox("m1", Some(Ade::Paradev)).await, Ok(()));
        assert_eq!(checked.lock().unwrap().len(), 2);
        assert!(asked.lock().unwrap().is_empty(), "no session");
        let s = core.state();
        assert_eq!((s.next_steps, s.error), (vec![], None));
        let page = format!("{PARADEV_LINK} in {}", app.display());
        assert_eq!(*opened.lock().unwrap(), [page.clone(), page]);
        assert!(copied.lock().unwrap().is_empty());
        assert!(core.logs.lock().unwrap().iter().any(
            |l| l == "Paradev: Paradev's CLI is not signed in, so its new-workspace page opens"
        ));
    }

    // ---- a GitHub repo for Paradev's repo step ----

    const REPO_PROJECT: &str = "f2755cf1-1654-4a5b-928c-4d55cc93b399";
    /// The link to the stand-in's project, on the host of `paradev_server`'s sandbox.
    const REPO_LINK: &str = "superset://new-workspace?host=977b9d5310b351a8e85d4a4b333d5481&projectId=f2755cf1-1654-4a5b-928c-4d55cc93b399";

    /// What the stand-in for Paradev's projects got: the app, the host id, the repo and the ask.
    type ProjectCalls = Arc<Mutex<Vec<(PathBuf, String, String, ProjectAsk)>>>;

    /// A stand-in for Paradev's CLI that answers each ask with `answer`, and records it.
    fn paradev_projects(
        answer: impl Fn(ProjectAsk, &AtomicBool) -> Project + Send + Sync + 'static,
    ) -> (HostProjects, ProjectCalls) {
        let calls: ProjectCalls = Arc::new(Mutex::new(Vec::new()));
        let sink = calls.clone();
        let projects: HostProjects = Arc::new(move |ade, app, host_id, repo, ask, stop| {
            assert_eq!(ade, Ade::Paradev);
            sink.lock().unwrap().push((
                app.to_path_buf(),
                host_id.to_string(),
                repo.full_name(),
                ask,
            ));
            answer(ask, stop)
        });
        (projects, calls)
    }

    /// `paradev_marked`'s sandbox, whose exec answers the folder check with `folder`, the
    /// lines the check prints.
    async fn repo_server(folder: &str) -> (wiremock::MockServer, Url) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) = paradev_marked().await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/exec"))
            .and(body_string_contains("folder=absent"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"stdout": folder, "stderr": "", "exitCode": 0}),
                ),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        (server, base)
    }

    /// The folder checks sandbox `m1` got.
    async fn folder_checks(server: &wiremock::MockServer) -> usize {
        received(server)
            .await
            .iter()
            .filter(|r| String::from_utf8_lossy(&r.body).contains("folder=absent"))
            .count()
    }

    /// A signed-in core whose sandbox `m1` shows Paradev's repo step, and whose Paradev app
    /// finds and adds repos with `projects`.
    async fn repo_core(base: &Url, projects: HostProjects) -> ParadevCore {
        let p = paradev_core_all(base, CmuxHere::Real, None, None, Some(projects));
        p.core.refresh(false).await;
        p.core
            .update(|i| i.state.next_steps.push(paradev_step_of(StepKind::AddRepo)));
        p
    }

    /// The repo step of `m1` with `octocat/Hello-World` at `status`.
    fn repo_step(status: RepoStatus, error: Option<&str>) -> NextStepView {
        NextStepView {
            repo: Some(RepoStepView {
                full_name: "octocat/Hello-World".into(),
                status,
                error: error.map(ErrorView::other),
            }),
            ..paradev_step_of(StepKind::AddRepo)
        }
    }

    #[tokio::test]
    async fn a_repo_the_host_has_as_a_project_opens_without_a_clone() {
        let (server, base) = repo_server("folder=absent\n").await;
        let (projects, calls) = paradev_projects(|ask, _| match ask {
            ProjectAsk::Find => Project::Ready(REPO_PROJECT.into()),
            _ => panic!("nothing clones"),
        });
        let ParadevCore {
            core,
            opened,
            app,
            _dir,
            ..
        } = repo_core(&base, projects).await;
        // The pasted URL, in its plain form.
        let r = core
            .open_repo("m1", "https://github.com/octocat/Hello-World.git")
            .await;
        assert_eq!(r, Ok(()));
        assert_eq!(
            *calls.lock().unwrap(),
            [(
                app.clone(),
                PARADEV_HOST_ID.to_string(),
                "octocat/Hello-World".to_string(),
                ProjectAsk::Find
            )]
        );
        assert_eq!(folder_checks(&server).await, 0);
        assert_eq!(
            *opened.lock().unwrap(),
            [format!("{REPO_LINK} in {}", app.display())]
        );
        assert_eq!(
            core.state().next_steps,
            [repo_step(RepoStatus::Ready, None)]
        );
    }

    #[tokio::test]
    async fn a_repo_not_on_the_host_clones_into_its_folder_or_is_imported_from_it() {
        let same = "folder=git\norigin=https://github.com/octocat/Hello-World.git\n";
        for (folder, want) in [
            ("folder=absent\n", ProjectAsk::Clone),
            (same, ProjectAsk::Import),
        ] {
            let (server, base) = repo_server(folder).await;
            let (projects, calls) = paradev_projects(|ask, _| match ask {
                ProjectAsk::Find => Project::Missing,
                _ => Project::Ready(REPO_PROJECT.into()),
            });
            let ParadevCore {
                core,
                opened,
                app,
                _dir,
                ..
            } = repo_core(&base, projects).await;
            assert_eq!(core.open_repo("m1", "octocat/Hello-World").await, Ok(()));
            let asks: Vec<ProjectAsk> = calls.lock().unwrap().iter().map(|c| c.3).collect();
            assert_eq!(asks, [ProjectAsk::Find, want], "{folder}");
            assert_eq!(folder_checks(&server).await, 1);
            assert_eq!(
                *opened.lock().unwrap(),
                [format!("{REPO_LINK} in {}", app.display())]
            );
            assert_eq!(
                core.state().next_steps,
                [repo_step(RepoStatus::Ready, None)]
            );
        }
    }

    #[tokio::test]
    async fn a_folder_of_something_else_clones_nothing_and_says_which() {
        for folder in [
            "folder=other\n",
            "folder=git\norigin=https://github.com/octocat/Other.git\n",
        ] {
            let (_server, base) = repo_server(folder).await;
            let (projects, calls) = paradev_projects(|ask, _| match ask {
                ProjectAsk::Find => Project::Missing,
                _ => panic!("nothing clones"),
            });
            let ParadevCore {
                core, opened, _dir, ..
            } = repo_core(&base, projects).await;
            assert_eq!(core.open_repo("m1", "octocat/Hello-World").await, Ok(()));
            assert_eq!(calls.lock().unwrap().len(), 1);
            assert!(opened.lock().unwrap().is_empty());
            assert_eq!(
                core.state().next_steps,
                [repo_step(
                    RepoStatus::Failed,
                    Some(
                        "/data/home/Hello-World on dev 1 is not a clone of octocat/Hello-World, so InstaADE cloned nothing. Move or rename it, then choose the repo again."
                    )
                )],
                "{folder}"
            );
        }
    }

    #[tokio::test]
    async fn a_failed_or_untried_clone_shows_why_on_the_step_and_opens_nothing() {
        for (answer, want) in [
            (
                Project::Failed("It did not finish within 10 minutes".into()),
                "Paradev's CLI could not add octocat/Hello-World: It did not finish within 10 minutes.",
            ),
            (
                Project::NotTried("Paradev's CLI is not signed in"),
                "Could not add octocat/Hello-World in Paradev: Paradev's CLI is not signed in.",
            ),
            // A project id the link would not take.
            (
                Project::Ready("superset://evil".into()),
                "Paradev's CLI gave a project id InstaADE does not know.",
            ),
        ] {
            let (_server, base) = repo_server("folder=absent\n").await;
            let says = answer.clone();
            let (projects, _) = paradev_projects(move |ask, _| match ask {
                ProjectAsk::Find => Project::Missing,
                _ => says.clone(),
            });
            let ParadevCore {
                core, opened, _dir, ..
            } = repo_core(&base, projects).await;
            assert_eq!(core.open_repo("m1", "octocat/Hello-World").await, Ok(()));
            assert!(opened.lock().unwrap().is_empty(), "{answer:?}");
            assert_eq!(
                core.state().next_steps,
                [repo_step(RepoStatus::Failed, Some(want))],
                "{answer:?}"
            );
            // The step shows it: not the app's error line too.
            assert_eq!(core.state().error, None);
        }
        // A list in a form InstaADE does not know clones nothing.
        let (server, base) = repo_server("folder=absent\n").await;
        let (projects, calls) = paradev_projects(|_, _| {
            Project::Failed(
                "Paradev's CLI listed the projects in a form InstaADE does not know".into(),
            )
        });
        let ParadevCore {
            core, opened, _dir, ..
        } = repo_core(&base, projects).await;
        assert_eq!(core.open_repo("m1", "octocat/Hello-World").await, Ok(()));
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert_eq!(folder_checks(&server).await, 0);
        assert!(opened.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cancel_kills_the_clone_and_puts_the_choice_back_at_once() {
        let (_server, base) = repo_server("folder=absent\n").await;
        let (projects, calls) = paradev_projects(|ask, stop| match ask {
            ProjectAsk::Find => Project::Missing,
            _ => {
                // A clone that runs until it is killed.
                while !stop.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Project::Stopped
            }
        });
        let ParadevCore {
            core, opened, _dir, ..
        } = repo_core(&base, projects).await;
        let c = core.clone();
        let flow = tokio::spawn(async move { c.open_repo("m1", "octocat/Hello-World").await });
        let until = Instant::now() + Duration::from_secs(5);
        while calls.lock().unwrap().len() < 2 && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            core.state().next_steps,
            [repo_step(RepoStatus::Cloning, None)]
        );
        // A second pick while it clones does nothing.
        assert_eq!(core.open_repo("m1", "octocat/Other").await, Ok(()));
        assert_eq!(calls.lock().unwrap().len(), 2);
        core.cancel_repo("m1");
        assert_eq!(
            core.state().next_steps,
            [paradev_step_of(StepKind::AddRepo)]
        );
        assert_eq!(flow.await.unwrap(), Ok(()));
        assert!(opened.lock().unwrap().is_empty());
        assert_eq!(
            core.state().next_steps,
            [paradev_step_of(StepKind::AddRepo)]
        );
        // Another pick runs again.
        assert!(core.repo_flows().is_empty());
    }

    /// As for the session link: the project's link comes from the CLI of the app checked
    /// before, so it opens only in that same bundle at the same version, checked again after
    /// the CLI.
    #[tokio::test]
    async fn a_project_link_opens_only_in_the_app_whose_cli_gave_it() {
        use std::sync::atomic::Ordering::SeqCst;
        let id = ade::paradev::BUNDLE_ID;
        for change in [AppChange::Fails, AppChange::Moves, AppChange::Updates] {
            let (_server, base) = repo_server("folder=absent\n").await;
            let dir = tempfile::tempdir().unwrap();
            let other = tempfile::tempdir().unwrap();
            let first =
                ade::paradev::test_bundle_named(dir.path(), "Paradev.app", id, "2.0.12", false);
            let second =
                ade::paradev::test_bundle_named(other.path(), "Paradev.app", id, "2.0.13", false);
            let found = Arc::new(Mutex::new(first.clone()));
            let passes = Arc::new(AtomicBool::new(true));
            let (core, opened) = recording_core(
                base.clone(),
                Arc::new(MemoryKeyStore::default()),
                Arc::new(MemorySshStore::default()),
                PathBuf::from("/nonexistent"),
            );
            let (f, p) = (found.clone(), passes.clone());
            let core = core.with_apps(
                Arc::new(move |ade| (ade == Ade::Paradev).then(|| f.lock().unwrap().clone())),
                Arc::new(move |ade, path| {
                    ade == Ade::Paradev
                        && p.load(SeqCst)
                        && ade::paradev::verify_with(path, |_| true)
                }),
            );
            let (f, p, cli_app, folder) = (
                found.clone(),
                passes.clone(),
                first.clone(),
                dir.path().to_path_buf(),
            );
            let (projects, _) = paradev_projects(move |ask, _| {
                if ask == ProjectAsk::Find {
                    return Project::Missing;
                }
                match change {
                    AppChange::Fails => p.store(false, SeqCst),
                    AppChange::Moves => *f.lock().unwrap() = second.clone(),
                    AppChange::Updates => {
                        ade::paradev::test_bundle_named(
                            &folder,
                            "Paradev.app",
                            id,
                            "2.0.13",
                            false,
                        );
                    }
                }
                Project::Ready(REPO_PROJECT.into())
            });
            let cli: HostProjects = Arc::new(move |ade, app, host, repo, ask, stop| {
                assert_eq!(app, cli_app, "the CLI of the app checked before");
                projects(ade, app, host, repo, ask, stop)
            });
            let core = Arc::new(core.with_projects(cli));
            sign_in_as(&core, &base, 7);
            core.refresh(false).await;
            core.update(|i| i.state.next_steps.push(paradev_step_of(StepKind::AddRepo)));
            assert_eq!(core.open_repo("m1", "octocat/Hello-World").await, Ok(()));
            assert!(opened.lock().unwrap().is_empty(), "{change:?}");
            let want = match change {
                AppChange::Fails => {
                    "Could not verify the Paradev app. Install it again from its official download."
                }
                _ => {
                    "Paradev changed while InstaADE added octocat/Hello-World. Click Choose a repo and pick it again to open it in Paradev."
                }
            };
            assert_eq!(
                core.state().next_steps,
                [repo_step(RepoStatus::Failed, Some(want))],
                "{change:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_repo_needs_the_repo_step_and_a_github_repo() {
        let (server, base) = repo_server("folder=absent\n").await;
        let (projects, calls) = paradev_projects(|_, _| Project::Ready(REPO_PROJECT.into()));
        let ParadevCore {
            core, opened, _dir, ..
        } = repo_core(&base, projects).await;
        for text in [
            "git@github.com:octocat/Hello-World.git",
            "ext::sh -c touch% /tmp/pwned",
            "https://gitlab.com/octocat/Hello-World",
            "octocat/Hello-World/../x",
            "file:///data/home/x",
        ] {
            assert_eq!(
                core.open_repo("m1", text).await.unwrap_err().message,
                "InstaADE clones only a GitHub repo: owner/repo or https://github.com/owner/repo.",
                "{text}"
            );
        }
        // Without the repo step, nothing runs.
        core.dismiss_next_step("m1", Ade::Paradev);
        assert_eq!(
            core.open_repo("m1", "octocat/Hello-World")
                .await
                .unwrap_err()
                .message,
            "Paradev's repo step is no longer on this sandbox, so nothing was cloned."
        );
        assert!(calls.lock().unwrap().is_empty());
        assert!(opened.lock().unwrap().is_empty());
        assert_eq!(folder_checks(&server).await, 0);
    }

    /// The repo the user chose stays on the repo step when an Open in Paradev shows it again,
    /// so a step whose repo is ready stays green until Done.
    #[tokio::test]
    async fn a_ready_repo_stays_on_its_step_through_an_open_until_done() {
        let (_server, base) = repo_server("folder=absent\n").await;
        let (sessions, _) = paradev_sessions(ready(false));
        let (projects, _) = paradev_projects(|_, _| Project::Ready(REPO_PROJECT.into()));
        let p = paradev_core_all(&base, CmuxHere::Real, None, Some(sessions), Some(projects));
        p.core.refresh(false).await;
        assert_eq!(p.core.open_in_ade("m1", Some(Ade::Paradev)).await, Ok(()));
        assert_eq!(
            p.core.state().next_steps,
            [paradev_step_of(StepKind::AddRepo)]
        );
        assert_eq!(p.core.open_repo("m1", "octocat/Hello-World").await, Ok(()));
        assert_eq!(p.core.open_in_ade("m1", Some(Ade::Paradev)).await, Ok(()));
        assert_eq!(
            p.core.state().next_steps,
            [repo_step(RepoStatus::Ready, None)]
        );
        p.core.dismiss_next_step("m1", Ade::Paradev);
        assert_eq!(p.core.state().next_steps, []);
    }

    /// Open in Paradev holds the popover as every Open does, with its repo step, and never
    /// shows it. So does No repo? Open a session. One whose session link does not open, since
    /// the app changed while its CLI ran, holds nothing.
    #[tokio::test]
    async fn open_in_paradev_holds_the_popover_like_any_open() {
        let (_server, base) = paradev_marked().await;
        let folder: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
        let update = Arc::new(AtomicBool::new(false));
        let (f, u) = (folder.clone(), update.clone());
        let sessions: HostSessions = Arc::new(move |_, _, _, _| {
            if u.load(Ordering::SeqCst) {
                let dir = f.lock().unwrap().clone().unwrap();
                ade::paradev::test_bundle(&dir, ade::paradev::BUNDLE_ID, "2.0.12", false);
            }
            ready(false)
        });
        let p = paradev_core_full(&base, CmuxHere::Real, None, Some(sessions));
        *folder.lock().unwrap() = p.app.parent().map(Path::to_path_buf);
        let count = count_shows(&p.core);
        p.core.refresh(false).await;
        assert_eq!(p.core.open_in_ade("m1", Some(Ade::Paradev)).await, Ok(()));
        assert_eq!(
            *p.opened.lock().unwrap(),
            [format!("{PARADEV_LINK} in {}", p.app.display())]
        );
        assert_eq!(
            p.core.state().next_steps,
            [paradev_step_of(StepKind::AddRepo)]
        );
        assert!(p.core.holds_popover(), "Paradev takes the focus");
        assert_eq!(shows(&count), 0);
        p.core.release_popover();
        assert!(!p.core.holds_popover());
        assert_eq!(p.core.open_session("m1").await, Ok(()));
        assert_eq!(
            p.opened.lock().unwrap()[1],
            format!("{SESSION_LINK} in {}", p.app.display())
        );
        assert!(p.core.holds_popover(), "the session takes the focus");
        assert_eq!(shows(&count), 0);
        p.core.release_popover();
        update.store(true, Ordering::SeqCst);
        let e = p.core.open_session("m1").await.unwrap_err();
        assert!(e.message.starts_with("Paradev changed"), "{e:?}");
        assert_eq!(p.opened.lock().unwrap().len(), 2, "nothing more opened");
        assert!(!p.core.holds_popover(), "a failed session holds nothing");
        p.core.probes_settled().await;
    }

    /// The repo flow opens Paradev on the project, so it holds the popover as an Open does,
    /// under its own number, and never shows it. One that fails or is cancelled opens nothing
    /// and ends only its own hold: an Open that worked meanwhile still holds.
    #[tokio::test]
    async fn the_repo_flow_holds_the_popover_like_an_open() {
        let (_server, base) = repo_server("folder=absent\n").await;
        let (projects, _) = paradev_projects(|_, _| Project::Ready(REPO_PROJECT.into()));
        let ParadevCore {
            core, opened, _dir, ..
        } = repo_core(&base, projects).await;
        let count = count_shows(&core);
        assert_eq!(core.open_repo("m1", "octocat/Hello-World").await, Ok(()));
        assert_eq!(opened.lock().unwrap().len(), 1);
        assert!(core.holds_popover(), "Paradev takes the focus");
        assert_eq!(shows(&count), 0);
        core.release_popover();
        assert!(!core.holds_popover());

        // A flow that fails, while an Open holds.
        let (_server, base) = repo_server("folder=other\n").await;
        let (projects, _) = paradev_projects(|ask, _| match ask {
            ProjectAsk::Find => Project::Missing,
            _ => panic!("nothing clones"),
        });
        let ParadevCore { core, _dir, .. } = repo_core(&base, projects).await;
        assert_eq!(core.open_in_ade("m1", Some(Ade::Paradev)).await, Ok(()));
        assert_eq!(core.lock().data().open_holds.len(), 1);
        // The Open dropped and did not show the step again (its CLI has no sessions here).
        core.update(|i| i.state.next_steps.push(paradev_step_of(StepKind::AddRepo)));
        assert_eq!(core.open_repo("m1", "octocat/Hello-World").await, Ok(()));
        assert_eq!(
            core.state().next_steps[0].repo.as_ref().unwrap().status,
            RepoStatus::Failed
        );
        assert_eq!(
            core.lock().data().open_holds.len(),
            1,
            "the Open's hold only"
        );
        core.release_popover();
        assert_eq!(core.open_repo("m1", "octocat/Hello-World").await, Ok(()));
        assert!(!core.holds_popover(), "a failed flow holds nothing");
        core.probes_settled().await;

        // A flow that is cancelled.
        let (_server, base) = repo_server("folder=absent\n").await;
        let (projects, calls) = paradev_projects(|ask, stop| match ask {
            ProjectAsk::Find => Project::Missing,
            _ => {
                while !stop.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Project::Stopped
            }
        });
        let ParadevCore {
            core, opened, _dir, ..
        } = repo_core(&base, projects).await;
        let c = core.clone();
        let flow = tokio::spawn(async move { c.open_repo("m1", "octocat/Hello-World").await });
        let until = Instant::now() + Duration::from_secs(5);
        while calls.lock().unwrap().len() < 2 && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(core.holds_popover(), "it holds while it clones");
        core.cancel_repo("m1");
        assert_eq!(flow.await.unwrap(), Ok(()));
        assert!(opened.lock().unwrap().is_empty());
        assert!(!core.holds_popover(), "a cancelled flow holds nothing");
    }

    /// `paradev_marked`'s sandbox, whose exec answers the repo list with `stdout` and `code`.
    async fn list_server(stdout: &str, code: i32) -> (wiremock::MockServer, Url) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) = paradev_marked().await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/exec"))
            .and(body_string_contains("user/repos"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"stdout": stdout, "stderr": "HTTP 401: Bad credentials", "exitCode": code}),
            ))
            .with_priority(1)
            .mount(&server)
            .await;
        (server, base)
    }

    #[tokio::test]
    async fn the_repo_list_comes_from_gh_on_the_sandbox_and_says_who_is_signed_in() {
        let out = "login=octocat\n[{\"full_name\":\"octocat/Hello-World\",\"private\":true,\"fork\":false,\"updated_at\":\"2026-11-30T22:47:30Z\"}]\n";
        let (_server, base) = list_server(out, 0).await;
        let p = paradev_core(&base, CmuxHere::Real);
        p.core.refresh(false).await;
        let repos = p.core.github_repos("m1").await.unwrap();
        assert_eq!(
            repos,
            [RepoView {
                full_name: "octocat/Hello-World".into(),
                private: true,
                fork: false,
                updated_at: "2026-11-30T22:47:30Z".into(),
            }]
        );
        let g = p.core.state().github;
        assert_eq!(
            (g[0].status, g[0].login.as_deref()),
            (GithubStatus::SignedIn, Some("octocat"))
        );
        for (code, want, status) in [
            (
                github::SIGNED_OUT,
                "GitHub is not signed in on dev 1. Go back and click Sign in to GitHub.",
                GithubStatus::SignedOut,
            ),
            (
                github::NO_GH,
                "GitHub CLI is not installed on dev 1. Paste the URL of a public repo instead.",
                GithubStatus::Missing,
            ),
            (
                1,
                "Could not list your repos on GitHub: HTTP 401: Bad credentials.",
                GithubStatus::SignedIn,
            ),
        ] {
            let (_server, base) = list_server("", code).await;
            let p = paradev_core(&base, CmuxHere::Real);
            p.core.refresh(false).await;
            p.core.update(|i| {
                i.data_mut().github.insert(
                    "m1".into(),
                    Github::SignedIn {
                        login: Some("octocat".into()),
                        just: None,
                    },
                );
                i.github_views();
            });
            let e = p.core.github_repos("m1").await.unwrap_err();
            assert_eq!(e.message, want);
            assert_eq!(p.core.state().github[0].status, status, "{code}");
        }
    }

    /// The GitHub checks that ran on sandbox `m1`.
    async fn gh_checks(server: &wiremock::MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| String::from_utf8_lossy(&r.body).contains("gh auth status"))
            .count()
    }

    /// A plain Open that shows Paradev's repo step, whose first step is the GitHub sign-in,
    /// checks GitHub once, so the step shows whether it is done. Not again once it knows gh is
    /// signed in, and not for an Open without a step.
    #[tokio::test]
    async fn a_paradev_step_on_open_checks_github_until_it_is_known_signed_in() {
        let (server, base) = paradev_marked().await;
        let (sessions, _) = paradev_sessions(ready(false));
        let p = paradev_core_full(&base, CmuxHere::Real, None, Some(sessions));
        p.core
            .set_settings(Arc::new(crate::settings::MemorySettings::default()));
        p.core.refresh(false).await;
        assert_eq!(p.core.open_in_ade("m1", Some(Ade::Paradev)).await, Ok(()));
        // The stand-in sandbox answers the check with exit 0: gh is signed in.
        let until = Instant::now() + Duration::from_secs(5);
        while !p
            .core
            .state()
            .github
            .iter()
            .any(|g| g.sandbox_id == "m1" && g.status == GithubStatus::SignedIn)
        {
            assert!(Instant::now() < until, "no GitHub check");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(gh_checks(&server).await, 1);
        assert_eq!(p.core.open_in_ade("m1", Some(Ade::Paradev)).await, Ok(()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(gh_checks(&server).await, 1, "known signed in");
        // Without a CLI that can bring a repo there is no step, and no check.
        let (server, base) = paradev_marked().await;
        let (ready, _) = ready_cli(Err("Paradev's CLI is not signed in"));
        let p = paradev_core_ready(&base, CmuxHere::Real, None, None, None, Some(ready));
        p.core
            .set_settings(Arc::new(crate::settings::MemorySettings::default()));
        p.core.refresh(false).await;
        assert_eq!(p.core.open_in_ade("m1", Some(Ade::Paradev)).await, Ok(()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(gh_checks(&server).await, 0);
    }

    #[tokio::test]
    async fn a_paradev_cli_that_does_not_try_leaves_the_set_up_to_the_user() {
        let (server, base) = paradev_server(serde_json::json!({}), "inactive").await;
        let (adder, calls, _) =
            paradev_adder(HostAdded::NotTried("Paradev's CLI is not signed in"));
        let ParadevCore {
            core,
            opened,
            copied,
            app,
            _dir,
        } = paradev_core_with(&base, CmuxHere::Real, Some(adder));
        core.refresh(false).await;
        let r = core.connect_sandbox("m1", Some(Ade::Paradev)).await;
        assert_eq!(r, Ok(()), "no error: nothing failed");
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert_eq!(core.state().next_steps, [paradev_step()]);
        assert_eq!(
            *copied.lock().unwrap(),
            ["ssh://ibssh_new@ssh.example.test:2222"]
        );
        assert_eq!(
            *opened.lock().unwrap(),
            [format!("superset://settings/hosts in {}", app.display())]
        );
        let r = requests(&server).await;
        assert_eq!(
            r.iter().filter(|x| x.ends_with("/exec")).count(),
            1,
            "{r:?}"
        );
        assert!(!r.iter().any(|x| x.starts_with("PATCH")), "{r:?}");
        let s = core.state();
        assert_eq!((s.progress, s.error), (None, None));
        assert!(core.logs.lock().unwrap().iter().any(|l| l
            == "Paradev: Paradev's CLI is not signed in, so the user sets the host up in the app"));
    }

    #[tokio::test]
    async fn a_failed_paradev_cli_falls_back_to_the_set_up_and_says_why() {
        for (answer, why) in [
            (
                HostAdded::Failed("Could not connect to the sandbox over SSH".into()),
                "Could not connect to the sandbox over SSH",
            ),
            (HostAdded::Added, "The host does not run on the sandbox"),
        ] {
            let (server, base) = paradev_server(serde_json::json!({}), "inactive").await;
            let (adder, calls, _) = paradev_adder(answer.clone());
            let ParadevCore {
                core,
                opened,
                copied,
                app,
                _dir,
            } = paradev_core_with(&base, CmuxHere::Real, Some(adder));
            core.refresh(false).await;
            let e = core
                .connect_sandbox("m1", Some(Ade::Paradev))
                .await
                .unwrap_err();
            let want = format!(
                "Paradev's CLI could not add the sandbox as a host: {why}. Set it up in Paradev instead."
            );
            assert_eq!(e.message, want, "{answer:?}");
            assert_eq!(calls.lock().unwrap().len(), 1);
            // Today's set-up, with the error on the error line.
            let s = core.state();
            assert_eq!(s.error.map(|e| e.message), Some(want));
            assert_eq!(s.progress, None);
            assert_eq!(s.next_steps, [paradev_step()]);
            assert_eq!(
                *copied.lock().unwrap(),
                ["ssh://ibssh_new@ssh.example.test:2222"]
            );
            assert_eq!(
                *opened.lock().unwrap(),
                [format!("superset://settings/hosts in {}", app.display())]
            );
            let r = requests(&server).await;
            assert_eq!(
                r.iter().filter(|x| x.ends_with("/exec")).count(),
                2,
                "{r:?}"
            );
            assert!(
                !r.iter().any(|x| x.starts_with("PATCH")),
                "not marked: {r:?}"
            );
            assert!(!e.message.contains("ibssh_new"));
            assert!(
                !core
                    .logs
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|l| l.contains("ibssh_new"))
            );
        }
    }

    #[tokio::test]
    async fn a_paradev_cli_that_failed_late_counts_once_the_host_runs() {
        let (_server, base) = paradev_server_then("inactive", "active").await;
        let (adder, _, _) = paradev_adder(HostAdded::Failed(
            "It did not finish within 5 minutes".into(),
        ));
        let ParadevCore {
            core,
            opened,
            copied,
            app,
            _dir,
        } = paradev_core_with(&base, CmuxHere::Real, Some(adder));
        core.refresh(false).await;
        assert_eq!(core.connect_sandbox("m1", Some(Ade::Paradev)).await, Ok(()));
        assert!(copied.lock().unwrap().is_empty());
        assert_eq!(
            *opened.lock().unwrap(),
            [format!("{PARADEV_LINK} in {}", app.display())]
        );
        let s = core.state();
        assert_eq!((s.next_steps, s.error), (vec![], None));
        assert!(
            core.logs
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.ends_with("as a host: It did not finish within 5 minutes"))
        );
    }

    /// A Mac with the old Superset.app 2.0.11 and the new Paradev.app 2.0.12: the version shown
    /// is Paradev.app's, and the links open in it, never in Superset.app or whatever handles
    /// superset:// links. Both bundles are fakes in a temporary folder, and the lookup and the
    /// version shown come from there, not from this computer's Applications.
    #[tokio::test]
    async fn paradev_opens_in_the_newest_of_superset_app_and_paradev_app() {
        let (_server, base) =
            paradev_server(serde_json::json!({"instabox-bridge": "t3"}), "active").await;
        let dir = tempfile::tempdir().unwrap();
        let id = ade::paradev::BUNDLE_ID;
        ade::paradev::test_bundle_named(dir.path(), "Superset.app", id, "2.0.11", false);
        let new = ade::paradev::test_bundle_named(dir.path(), "Paradev.app", id, "2.0.12", false);
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        let dirs = [dir.path().to_path_buf()];
        let real = |p: &Path| ade::paradev::verify_with(p, |_| true);
        assert_eq!(ade::paradev::locate_in(&dirs, real), Some(new.clone()));
        let core = Arc::new(core.with_apps(
            Arc::new(move |ade| {
                (ade == Ade::Paradev)
                    .then(|| ade::paradev::locate_in(&dirs, real))
                    .flatten()
            }),
            Arc::new(move |ade, path| ade == Ade::Paradev && real(path)),
        ));
        sign_in_as(&core, &base, 7);
        // What the app's detection shows: the version of the bundle the lookup found. Set here,
        // so nothing looks at this computer's Applications.
        let found = (core.locate)(Ade::Paradev).unwrap();
        let shown = ade::paradev::version(&found).unwrap();
        core.update(|i| i.state.set_desktop(Ade::Paradev, Some(shown)));
        core.refresh(false).await;
        let r = core.connect_sandbox("m1", Some(Ade::Paradev)).await;
        assert_eq!(r, Ok(()));
        assert_eq!(core.state().desktop(Ade::Paradev), Some("2.0.12"));
        assert_eq!(
            *opened.lock().unwrap(),
            [format!("{PARADEV_LINK} in {}", new.display())]
        );
    }

    #[tokio::test]
    async fn open_in_paradev_wakes_the_sandbox_then_opens_its_host() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let md = serde_json::json!({"instabox-bridge": "paradev", "instabox-ades": "paradev"});
        let (server, base) = paradev_server(md.clone(), "active").await;
        // Asleep: Paradev would not wake it.
        Mock::given(method("GET"))
            .and(path("/v1/machines/m1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "m1", "name": "dev 1", "state": "suspended",
                "template": {"id": "agent-browser"}, "spec": {"vcpus": 2, "memMiB": 4096},
                "metadata": md, "orgId": "org-me"
            })))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/resume"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "id": "op1", "machineId": "m1", "type": "resume", "state": "queued", "machine": null
            })))
            .mount(&server)
            .await;
        let ParadevCore {
            core,
            opened,
            copied,
            app,
            _dir,
        } = paradev_core(&base, CmuxHere::Real);
        core.refresh(false).await;
        let r = core.open_in_ade("m1", Some(Ade::Paradev)).await;
        assert_eq!(r, Ok(()));
        assert_eq!(
            *opened.lock().unwrap(),
            [format!("{PARADEV_LINK} in {}", app.display())]
        );
        assert!(copied.lock().unwrap().is_empty());
        core.probes_settled().await;
        assert_eq!(onboarding_execs(&server).await, 1);
        let r = requests(&server).await;
        let at = |p: &str| {
            r.iter()
                .position(|x| x == p)
                .unwrap_or_else(|| panic!("{p}: {r:?}"))
        };
        assert!(at("POST /v1/machines/m1/resume") < at("POST /v1/machines/m1/exec"));
        assert!(!r.iter().any(|x| x.starts_with("PATCH")), "{r:?}");
        assert!(!r.iter().any(|x| x.ends_with("/ssh-tokens")), "{r:?}");
    }

    #[tokio::test]
    async fn paradev_gets_nothing_without_its_real_app() {
        for here in [CmuxHere::Missing, CmuxHere::OtherId, CmuxHere::BadSignature] {
            for (md, open) in [
                (serde_json::json!({}), false),
                (serde_json::json!({"instabox-bridge": "paradev"}), true),
            ] {
                let (server, base) = paradev_server(md, "inactive").await;
                let ParadevCore {
                    core,
                    opened,
                    copied,
                    app: _,
                    _dir,
                } = paradev_core(&base, here);
                core.refresh(false).await;
                let e = if open {
                    core.open_in_ade("m1", Some(Ade::Paradev)).await
                } else {
                    core.connect_sandbox("m1", Some(Ade::Paradev)).await
                }
                .unwrap_err();
                let want = if here == CmuxHere::Missing {
                    "Paradev is not installed. Install it first."
                } else {
                    "Could not verify the Paradev app. Install it again from its official download."
                };
                assert_eq!(e.message, want, "{open}");
                assert!(opened.lock().unwrap().is_empty(), "nothing opened");
                assert!(copied.lock().unwrap().is_empty(), "nothing copied");
                let r = requests(&server).await;
                assert!(
                    !r.iter().any(|x| x.ends_with("/ssh-tokens")),
                    "no token: {r:?}"
                );
                assert!(!r.iter().any(|x| x.starts_with("PATCH")), "{r:?}");
                // The app is checked before the sandbox is touched: no wake and no check runs.
                assert!(
                    !r.iter()
                        .any(|x| x.ends_with("/exec") || x.ends_with("/resume")),
                    "{open}: {r:?}"
                );
            }
        }
    }

    // ---- Herdr: a terminal that runs it on the sandbox ----

    /// The OpenSSH client the test computer has: where Windows installs it, the place found
    /// when no `ssh.exe` is on the PATH.
    const HERDR_SSH: &str = r"C:\Windows\System32\OpenSSH\ssh.exe";

    /// The terminal Open in Herdr opens: that exact client, in an SSH session that runs
    /// `herdr`, with the token.
    const HERDR_TERMINAL: &str = r"terminal: C:\Windows\System32\OpenSSH\ssh.exe -t -o StrictHostKeyChecking=accept-new -p 2222 ibssh_new@ssh.example.test herdr";

    /// `cmux_server`, whose exec answers Herdr's setup with `answer`.
    async fn herdr_server(
        metadata: serde_json::Value,
        answer: serde_json::Value,
    ) -> (wiremock::MockServer, Url) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) = cmux_server(metadata).await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/exec"))
            .and(body_string_contains("https://herdr.dev/install.sh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer))
            .with_priority(1)
            .mount(&server)
            .await;
        (server, base)
    }

    /// What Herdr's setup prints when it went well.
    fn herdr_installed() -> serde_json::Value {
        serde_json::json!({"stdout": "herdr 0.9.5\n", "stderr": "", "exitCode": 0})
    }

    /// A signed-in core with a recording opener and terminal, on a computer whose OpenSSH
    /// client is found unless `ssh` is false.
    fn herdr_core(base: &Url, ssh: bool) -> (Arc<Core>, Arc<Mutex<Vec<String>>>) {
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        let core = Arc::new(core.with_apps(
            Arc::new(move |ade| (ssh && ade == Ade::Herdr).then(|| PathBuf::from(HERDR_SSH))),
            Arc::new(|ade, path| ade.verify(path)),
        ));
        sign_in_as(&core, base, 7);
        if ssh {
            core.update(|i| {
                i.state
                    .set_desktop(Ade::Herdr, Some("OpenSSH 10.3p1".into()))
            });
        }
        (core, opened)
    }

    #[tokio::test]
    async fn installing_herdr_sets_it_up_marks_the_sandbox_and_opens_a_terminal() {
        let (server, base) = herdr_server(
            serde_json::json!({"instabox-bridge": "t3"}),
            herdr_installed(),
        )
        .await;
        let (core, opened) = herdr_core(&base, true);
        core.refresh(false).await;
        let r = core.connect_sandbox("m1", Some(Ade::Herdr)).await;
        assert_eq!(r, Ok(()));
        assert!(
            core.state().next_steps.is_empty(),
            "the terminal shows Herdr"
        );
        // Only the terminal opens: no link and no app.
        assert_eq!(*opened.lock().unwrap(), [HERDR_TERMINAL]);
        // Claude Code's first-run setup is marked done in the background.
        core.probes_settled().await;
        assert_eq!(onboarding_execs(&server).await, 1);
        let reqs = received(&server).await;
        let execs: Vec<String> = reqs
            .iter()
            .filter(|r| r.url.path().ends_with("/exec"))
            .map(|r| String::from_utf8_lossy(&r.body).to_string())
            .collect();
        assert_eq!(execs.len(), 1, "only the setup: {execs:?}");
        assert!(execs[0].contains("https://herdr.dev/install.sh"));
        let patch = reqs.iter().find(|r| r.method.as_str() == "PATCH").unwrap();
        let body: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
        assert_eq!(body["metadata"]["instabox-bridge"], "t3");
        assert_eq!(body["metadata"]["instabox-ades"], "t3,herdr");
        // The mark comes before the token, which the terminal gets.
        let r = requests(&server).await;
        let at = |p: &str| {
            r.iter()
                .position(|x| x == p)
                .unwrap_or_else(|| panic!("{p}: {r:?}"))
        };
        assert!(at("PATCH /v1/machines/m1") < at("POST /v1/machines/m1/ssh-tokens"));
        let s = core.state();
        assert_eq!((s.progress, s.error), (None, None));
        // Herdr pairs nothing from here.
        assert!(!core.lock().data().connected.contains("m1"));
    }

    #[tokio::test]
    async fn open_in_herdr_wakes_the_sandbox_then_opens_a_terminal_and_installs_nothing() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let md = serde_json::json!({"instabox-bridge": "herdr", "instabox-ades": "herdr"});
        let (server, base) = herdr_server(md.clone(), herdr_installed()).await;
        // Asleep: the SSH gateway refuses a paused sandbox.
        Mock::given(method("GET"))
            .and(path("/v1/machines/m1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "m1", "name": "dev 1", "state": "suspended",
                "template": {"id": "agent-browser"}, "spec": {"vcpus": 2, "memMiB": 4096},
                "metadata": md, "orgId": "org-me"
            })))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/resume"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "id": "op1", "machineId": "m1", "type": "resume", "state": "queued", "machine": null
            })))
            .mount(&server)
            .await;
        let (core, opened) = herdr_core(&base, true);
        core.refresh(false).await;
        let r = core.open_in_ade("m1", Some(Ade::Herdr)).await;
        assert_eq!(r, Ok(()));
        assert_eq!(*opened.lock().unwrap(), [HERDR_TERMINAL]);
        let r = requests(&server).await;
        let at = |p: &str| {
            r.iter()
                .position(|x| x == p)
                .unwrap_or_else(|| panic!("{p}: {r:?}"))
        };
        assert!(at("POST /v1/machines/m1/resume") < at("POST /v1/machines/m1/ssh-tokens"));
        assert!(!r.iter().any(|x| x.ends_with("/exec")), "{r:?}");
        assert!(!r.iter().any(|x| x.starts_with("PATCH")), "{r:?}");
        // The next open reuses the stored token.
        core.open_in_ade("m1", Some(Ade::Herdr)).await.unwrap();
        assert_eq!(*opened.lock().unwrap(), [HERDR_TERMINAL, HERDR_TERMINAL]);
        let r = requests(&server).await;
        assert_eq!(r.iter().filter(|x| x.ends_with("/ssh-tokens")).count(), 1);
    }

    #[tokio::test]
    async fn a_new_sandbox_in_herdr_mode_gets_herdr_and_opens_in_a_terminal() {
        let (server, base) = herdr_server(serde_json::json!({}), herdr_installed()).await;
        let (core, opened) = herdr_core(&base, true);
        core.create_sandbox(CreateArgs {
            name: "dev 1".into(),
            snapshot_id: None,
            vcpus: 2,
            mem_mib: 4096,
            auto_suspend_after_seconds: Some(1800),
            ade: Some(Ade::Herdr),
            account_id: None,
            org_id: None,
        })
        .await
        .unwrap();
        assert!(core.state().next_steps.is_empty());
        assert_eq!(*opened.lock().unwrap(), [HERDR_TERMINAL]);
        let r = requests(&server).await;
        assert_eq!(r.iter().filter(|x| x.ends_with("/exec")).count(), 1);
    }

    #[tokio::test]
    async fn herdr_touches_nothing_without_an_ssh_client() {
        for (md, open) in [
            (serde_json::json!({}), false),
            (serde_json::json!({"instabox-bridge": "herdr"}), true),
        ] {
            let (server, base) = herdr_server(md, herdr_installed()).await;
            let (core, opened) = herdr_core(&base, false);
            core.refresh(false).await;
            let e = if open {
                core.open_in_ade("m1", Some(Ade::Herdr)).await
            } else {
                core.connect_sandbox("m1", Some(Ade::Herdr)).await
            }
            .unwrap_err();
            assert_eq!(e.message, ade::herdr::MISSING, "{open}");
            assert!(opened.lock().unwrap().is_empty(), "nothing opened");
            let r = requests(&server).await;
            assert!(
                !r.iter().any(|x| x.ends_with("/ssh-tokens")
                    || x.ends_with("/exec")
                    || x.ends_with("/resume")
                    || x.starts_with("PATCH")),
                "{open}: {r:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_failed_herdr_setup_opens_no_terminal() {
        let answer = serde_json::json!({"stdout": "", "stderr": "download failed", "exitCode": 1});
        let (server, base) = herdr_server(serde_json::json!({}), answer).await;
        let (core, opened) = herdr_core(&base, true);
        core.refresh(false).await;
        let e = core
            .connect_sandbox("m1", Some(Ade::Herdr))
            .await
            .unwrap_err();
        assert!(e.message.contains("download failed"), "{e:?}");
        assert!(opened.lock().unwrap().is_empty());
        let r = requests(&server).await;
        assert!(
            !r.iter()
                .any(|x| x.ends_with("/ssh-tokens") || x.starts_with("PATCH")),
            "{r:?}"
        );
    }

    // ---- Amp: a terminal that runs it on the sandbox, like Herdr ----

    /// The terminal Open in Amp opens: the same client as Herdr's, in an SSH session that runs
    /// `amp`, with the token.
    const AMP_TERMINAL: &str = r"terminal: C:\Windows\System32\OpenSSH\ssh.exe -t -o StrictHostKeyChecking=accept-new -p 2222 ibssh_new@ssh.example.test amp";

    /// `cmux_server`, whose exec answers Amp's setup with `answer`.
    async fn amp_server(
        metadata: serde_json::Value,
        answer: serde_json::Value,
    ) -> (wiremock::MockServer, Url) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) = cmux_server(metadata).await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/exec"))
            .and(body_string_contains("https://ampcode.com/install.sh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer))
            .with_priority(1)
            .mount(&server)
            .await;
        (server, base)
    }

    /// What Amp's setup prints when it went well.
    fn amp_installed() -> serde_json::Value {
        serde_json::json!({
            "stdout": "0.0.1796054441-g594c87 (released 2026-11-30T16:00:41.000Z, 4h ago)\n",
            "stderr": "", "exitCode": 0
        })
    }

    /// `herdr_core` for Amp: the OpenSSH client is found for Amp unless `ssh` is false.
    fn amp_core(base: &Url, ssh: bool) -> (Arc<Core>, Arc<Mutex<Vec<String>>>) {
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        let core = Arc::new(core.with_apps(
            Arc::new(move |ade| (ssh && ade == Ade::Amp).then(|| PathBuf::from(HERDR_SSH))),
            Arc::new(|ade, path| ade.verify(path)),
        ));
        sign_in_as(&core, base, 7);
        if ssh {
            core.update(|i| i.state.set_desktop(Ade::Amp, Some("OpenSSH 10.3p1".into())));
        }
        (core, opened)
    }

    /// `cmux_server` on a plan with always-on sandboxes, whose exec answers the Amp orbs install
    /// and status with `status`, and which mints a workspace key.
    async fn orbs_server(
        metadata: serde_json::Value,
        tier: &str,
        status: &str,
    ) -> (wiremock::MockServer, Url) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) = cmux_server(metadata).await;
        Mock::given(method("GET"))
            .and(path("/v1/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "userId": 7, "login": "alex", "alwaysOnAllowed": tier != "free",
                "idleChoicesSeconds": [300, 1800],
                "allowedSpecs": [{"vcpus": 2, "memMiB": 4096}, {"vcpus": 4, "memMiB": 8192}],
                "org": {"id": "org-me", "tier": tier, "kind": "personal"}
            })))
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/orgs/org-me/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"keys": []})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/orgs/org-me/keys"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "apiKey": {"id": "wkey_1", "expiresAt": "2027-12-03T00:00:00Z"}, "key": "ibk_orbs"
            })))
            .mount(&server)
            .await;
        for marker in ["set -eu", "amp-orbs status; fi"] {
            Mock::given(method("POST"))
                .and(path("/v1/machines/m1/exec"))
                .and(body_string_contains(marker))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "stdout": format!("{status}\n"), "stderr": "", "exitCode": 0
                })))
                .with_priority(1)
                .mount(&server)
                .await;
        }
        (server, base)
    }

    const ORBS_NOT_SIGNED_IN: &str = r#"{"version":1,"signedIn":false,"tokenSaved":false,"service":"active","image":{"status":"building"},"keyId":"wkey_1","keyExpires":"2027-12-03T00:00:00Z"}"#;

    #[tokio::test]
    async fn setting_up_orbs_installs_and_opens_the_sign_in_terminal() {
        let (server, base) = orbs_server(serde_json::json!({}), "pro", ORBS_NOT_SIGNED_IN).await;
        let (core, opened) = amp_core(&base, true);
        core.update(|i| i.data_mut().me = None);
        core.refresh(false).await;
        assert!(core.state().orbs.allowed);
        assert_eq!(core.orbs_set_up().await, Ok(()));
        let opened = opened.lock().unwrap().clone();
        assert_eq!(opened.len(), 1, "{opened:?}");
        assert!(
            opened[0].ends_with("ibssh_new@ssh.example.test amp-orbs-connect"),
            "{opened:?}"
        );
        let s = core.state();
        assert_eq!(s.orbs.step, None);
        assert_eq!(s.orbs.provider_id.as_deref(), Some("m1"));
        assert_eq!(s.orbs.status.unwrap().image.status, "building");
        assert_eq!(s.error, None);
        let reqs = server.received_requests().await.unwrap();
        let create = reqs
            .iter()
            .find(|r| r.method.as_str() == "POST" && r.url.path() == "/v1/machines")
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&create.body).unwrap();
        assert_eq!(body["templateId"], "minimal");
        assert_eq!(body["autoSuspendAfterSeconds"], 0);
        assert_eq!(
            (body["vcpus"].clone(), body["memMiB"].clone()),
            (2.into(), 4096.into())
        );
        assert_eq!(body["metadata"]["instabox-role"], "amp-orb-provider");
        let install = reqs
            .iter()
            .find(|r| {
                r.url.path().ends_with("/exec")
                    && String::from_utf8_lossy(&r.body).contains("set -eu")
            })
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&install.body).unwrap();
        assert_eq!(body["envs"]["AMP_ORBS_KEY"], "ibk_orbs");
        assert!(body["cmd"].as_str().unwrap().contains(&format!(
            "INSTABOX_API_URL={}",
            base.as_str().trim_end_matches('/')
        )));
    }

    #[tokio::test]
    async fn orbs_refuse_on_free() {
        let (server, base) = orbs_server(serde_json::json!({}), "free", ORBS_NOT_SIGNED_IN).await;
        let (core, opened) = amp_core(&base, true);
        core.update(|i| i.data_mut().me = None);
        core.refresh(false).await;
        assert_eq!(core.state().tier, "free");
        assert!(!core.state().orbs.allowed);
        let e = core.orbs_set_up().await.unwrap_err();
        assert!(e.message.contains("paid plan"), "{e:?}");
        assert_eq!(core.state().error, Some(e));
        assert!(opened.lock().unwrap().is_empty());
        let r = requests(&server).await;
        assert!(
            !r.iter()
                .any(|x| x.contains("/keys") || x == "POST /v1/machines"),
            "{r:?}"
        );
    }

    #[tokio::test]
    async fn refresh_reads_the_orbs_status() {
        let md = serde_json::json!({"instabox-role": "amp-orb-provider"});
        let (_server, base) = orbs_server(md, "pro", ORBS_NOT_SIGNED_IN).await;
        let (core, _) = amp_core(&base, true);
        core.refresh(false).await;
        assert_eq!(
            core.state().sandboxes[0].role,
            Some(crate::orbs::Role::Provider)
        );
        core.orbs_refresh().await.unwrap();
        let s = core.state().orbs;
        assert_eq!(s.provider_id.as_deref(), Some("m1"));
        let status = s.status.unwrap();
        assert_eq!(status.key_id.as_deref(), Some("wkey_1"));
        assert!(!status.connected());
    }

    /// `orbs_server` for a provider whose key renews now, in workspace org-me of a user who
    /// also has the paid workspace org-team. The provider answers its status after `delay`.
    async fn orbs_renew_server(delay: std::time::Duration) -> (wiremock::MockServer, Url) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let md = serde_json::json!({"instabox-role": "amp-orb-provider"});
        let (server, base) = cmux_server(md).await;
        Mock::given(method("GET"))
            .and(path("/v1/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "userId": 7, "login": "alex", "alwaysOnAllowed": true,
                "idleChoicesSeconds": [300, 1800],
                "allowedSpecs": [{"vcpus": 2, "memMiB": 4096}, {"vcpus": 4, "memMiB": 8192}],
                "org": {"id": "org-me", "tier": "pro", "kind": "personal"}
            })))
            .with_priority(1)
            .mount(&server)
            .await;
        for org in ["org-me", "org-team"] {
            Mock::given(method("GET"))
                .and(path(format!("/v1/orgs/{org}/keys")))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({"keys": []})),
                )
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path(format!("/v1/orgs/{org}/keys")))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "apiKey": {"id": "wkey_2", "expiresAt": "2027-12-03T00:00:00Z"}, "key": "ibk_new"
                })))
                .mount(&server)
                .await;
        }
        let soon = (Utc::now() + chrono::Duration::days(5)).to_rfc3339();
        let due = format!(
            r#"{{"version":1,"signedIn":true,"tokenSaved":true,"service":"active","image":{{"status":"ready"}},"keyId":"wkey_1","keyExpires":"{soon}"}}"#
        );
        for (marker, wait) in [
            ("amp-orbs status; fi", delay),
            ("set -eu", std::time::Duration::ZERO),
        ] {
            Mock::given(method("POST"))
                .and(path("/v1/machines/m1/exec"))
                .and(body_string_contains(marker))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({
                            "stdout": format!("{due}\n"), "stderr": "", "exitCode": 0
                        }))
                        .set_delay(wait),
                )
                .with_priority(1)
                .mount(&server)
                .await;
        }
        (server, base)
    }

    /// The user's workspaces: org-me with the provider, and the paid org-team.
    fn two_workspaces(core: &Arc<Core>) {
        core.update(|i| {
            i.data_mut().orgs = ["org-me", "org-team"]
                .iter()
                .map(|id| {
                    serde_json::from_value(serde_json::json!({
                        "id": id, "name": id, "tier": "pro", "personal": *id == "org-me"
                    }))
                    .unwrap()
                })
                .collect();
            i.rebuild();
        });
    }

    #[tokio::test]
    async fn a_due_key_renews_in_its_own_workspace() {
        let (server, base) = orbs_renew_server(std::time::Duration::ZERO).await;
        let (core, _) = amp_core(&base, true);
        core.update(|i| i.data_mut().me = None);
        core.refresh(false).await;
        two_workspaces(&core);
        core.orbs_refresh().await.unwrap();
        let r = requests(&server).await;
        assert!(r.iter().any(|x| x == "POST /v1/orgs/org-me/keys"), "{r:?}");
        assert!(!r.iter().any(|x| x.contains("org-team")), "{r:?}");
    }

    #[tokio::test]
    async fn a_due_key_renews_in_its_workspace_after_a_switch_and_shows_nothing_in_the_other() {
        let (server, base) = orbs_renew_server(std::time::Duration::from_millis(400)).await;
        let (core, _) = amp_core(&base, true);
        core.update(|i| i.data_mut().me = None);
        core.refresh(false).await;
        two_workspaces(&core);
        let refresh = tokio::spawn({
            let core = core.clone();
            async move { core.orbs_refresh().await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        core.switch_org("org-team").unwrap();
        refresh.await.unwrap().unwrap();
        let r = requests(&server).await;
        assert!(
            r.iter().any(|x| x == "POST /v1/orgs/org-me/keys"),
            "org-me's key renews: {r:?}"
        );
        assert!(!r.iter().any(|x| x.contains("org-team")), "{r:?}");
        let installs = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|q| String::from_utf8_lossy(&q.body).contains("set -eu"))
            .count();
        assert_eq!(installs, 1, "the new key is installed on org-me's provider");
        let s = core.state();
        assert_eq!(s.org_id.as_deref(), Some("org-team"));
        assert_eq!(s.orbs.status, None, "org-me's status stays out of org-team");
        assert_eq!(s.orbs.provider_id, None);
        assert_eq!(s.orbs.step, None);
        assert!(
            core.update(|i| i.data_mut().orbs_flow.is_none()),
            "the renewal ended"
        );
    }

    #[tokio::test]
    async fn a_setup_shows_its_steps_only_in_its_workspace() {
        let (_server, base) = orbs_server(serde_json::json!({}), "pro", ORBS_NOT_SIGNED_IN).await;
        let (core, _) = amp_core(&base, true);
        core.update(|i| i.data_mut().me = None);
        core.refresh(false).await;
        two_workspaces(&core);
        core.update(|i| i.orbs_step("org-me", Some(crate::orbs::OrbsStep::Installing)));
        assert_eq!(
            core.state().orbs.step,
            Some(crate::orbs::OrbsStep::Installing)
        );
        core.switch_org("org-team").unwrap();
        assert_eq!(core.state().orbs.step, None);
        let e = core.orbs_set_up().await.unwrap_err();
        assert!(e.message.contains("already"), "one flow at a time: {e:?}");
        core.switch_org("org-me").unwrap();
        assert_eq!(
            core.state().orbs.step,
            Some(crate::orbs::OrbsStep::Installing)
        );
    }

    #[tokio::test]
    async fn installing_amp_sets_it_up_marks_the_sandbox_and_opens_a_terminal() {
        let (server, base) = amp_server(
            serde_json::json!({"instabox-bridge": "t3", "instabox-ades": "t3,herdr"}),
            amp_installed(),
        )
        .await;
        let (core, opened) = amp_core(&base, true);
        core.refresh(false).await;
        let r = core.connect_sandbox("m1", Some(Ade::Amp)).await;
        assert_eq!(r, Ok(()));
        assert!(core.state().next_steps.is_empty(), "the terminal shows Amp");
        assert_eq!(*opened.lock().unwrap(), [AMP_TERMINAL]);
        let reqs = server.received_requests().await.unwrap();
        let execs: Vec<String> = reqs
            .iter()
            .filter(|r| r.url.path().ends_with("/exec"))
            .map(|r| String::from_utf8_lossy(&r.body).to_string())
            .collect();
        assert_eq!(execs.len(), 1, "only the setup: {execs:?}");
        let setup: serde_json::Value = serde_json::from_str(&execs[0]).unwrap();
        assert_eq!(setup["cmd"], ade::amp::SETUP_SCRIPT);
        let patch = reqs.iter().find(|r| r.method.as_str() == "PATCH").unwrap();
        let body: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
        assert_eq!(body["metadata"]["instabox-bridge"], "t3");
        assert_eq!(body["metadata"]["instabox-ades"], "t3,herdr,amp");
        let r = requests(&server).await;
        let at = |p: &str| {
            r.iter()
                .position(|x| x == p)
                .unwrap_or_else(|| panic!("{p}: {r:?}"))
        };
        assert!(at("PATCH /v1/machines/m1") < at("POST /v1/machines/m1/ssh-tokens"));
        let s = core.state();
        assert_eq!((s.progress, s.error), (None, None));
        assert!(!core.lock().data().connected.contains("m1"));
    }

    #[tokio::test]
    async fn open_in_amp_opens_a_terminal_that_runs_amp_and_installs_nothing() {
        let md = serde_json::json!({"instabox-bridge": "amp", "instabox-ades": "amp"});
        let (server, base) = amp_server(md, amp_installed()).await;
        let (core, opened) = amp_core(&base, true);
        core.refresh(false).await;
        core.open_in_ade("m1", Some(Ade::Amp)).await.unwrap();
        // The terminal takes the focus: each Open holds the popover under its own number.
        assert_eq!(core.lock().data().open_holds.len(), 1);
        core.open_in_ade("m1", Some(Ade::Amp)).await.unwrap();
        assert_eq!(core.lock().data().open_holds.len(), 2);
        assert!(core.holds_popover());
        assert_eq!(*opened.lock().unwrap(), [AMP_TERMINAL, AMP_TERMINAL]);
        let r = requests(&server).await;
        assert!(!r.iter().any(|x| x.ends_with("/exec")), "{r:?}");
        assert!(!r.iter().any(|x| x.starts_with("PATCH")), "{r:?}");
        // One ordinary token, made once and then reused.
        assert_eq!(r.iter().filter(|x| x.ends_with("/ssh-tokens")).count(), 1);
    }

    #[tokio::test]
    async fn a_new_sandbox_in_amp_mode_gets_amp_and_opens_in_a_terminal() {
        let (server, base) = amp_server(serde_json::json!({}), amp_installed()).await;
        let (core, opened) = amp_core(&base, true);
        core.create_sandbox(CreateArgs {
            name: "dev 1".into(),
            snapshot_id: None,
            vcpus: 2,
            mem_mib: 4096,
            auto_suspend_after_seconds: Some(1800),
            ade: Some(Ade::Amp),
            account_id: None,
            org_id: None,
        })
        .await
        .unwrap();
        assert!(core.state().next_steps.is_empty());
        assert_eq!(*opened.lock().unwrap(), [AMP_TERMINAL]);
        let r = requests(&server).await;
        assert_eq!(r.iter().filter(|x| x.ends_with("/exec")).count(), 1);
    }

    #[tokio::test]
    async fn amp_touches_nothing_without_an_ssh_client() {
        for (md, open) in [
            (serde_json::json!({}), false),
            (serde_json::json!({"instabox-bridge": "amp"}), true),
        ] {
            let (server, base) = amp_server(md, amp_installed()).await;
            let (core, opened) = amp_core(&base, false);
            core.refresh(false).await;
            let e = if open {
                core.open_in_ade("m1", Some(Ade::Amp)).await
            } else {
                core.connect_sandbox("m1", Some(Ade::Amp)).await
            }
            .unwrap_err();
            assert_eq!(e.message, ade::amp::MISSING, "{open}");
            assert!(opened.lock().unwrap().is_empty(), "nothing opened");
            // A failed Open opened nothing, so it ended its own hold.
            assert!(core.lock().data().open_holds.is_empty(), "{open}");
            let r = requests(&server).await;
            assert!(
                !r.iter().any(|x| x.ends_with("/ssh-tokens")
                    || x.ends_with("/exec")
                    || x.ends_with("/resume")
                    || x.starts_with("PATCH")),
                "{open}: {r:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_failed_amp_setup_shows_its_plain_error_and_opens_no_terminal() {
        let answer = serde_json::json!({
            "stdout": "",
            "stderr": "curl: (28) Operation timed out after 60001 milliseconds\nCould not download Amp's install script.\n",
            "exitCode": 1
        });
        let (server, base) = amp_server(serde_json::json!({}), answer).await;
        let (core, opened) = amp_core(&base, true);
        core.refresh(false).await;
        let e = core
            .connect_sandbox("m1", Some(Ade::Amp))
            .await
            .unwrap_err();
        assert!(
            e.message
                .contains("Could not download Amp's install script."),
            "{e:?}"
        );
        assert!(opened.lock().unwrap().is_empty());
        let r = requests(&server).await;
        assert!(
            !r.iter()
                .any(|x| x.ends_with("/ssh-tokens") || x.starts_with("PATCH")),
            "{r:?}"
        );
    }

    #[tokio::test]
    async fn open_in_terminal_opens_the_login_from_the_token_fields() {
        let (_server, base) = cmux_server(serde_json::json!({})).await;
        let (core, opened) = herdr_core(&base, true);
        core.open_ssh("m1").await.unwrap();
        assert_eq!(
            *opened.lock().unwrap(),
            ["terminal: ssh -p 2222 ibssh_new@ssh.example.test"]
        );
    }

    /// Answers every new SSH token of `m1` with `host` and `token`, ahead of `cmux_server`'s.
    async fn hostile_token(server: &wiremock::MockServer, host: &str, token: &str) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/ssh-tokens"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "k1", "name": "Instabox", "host": host, "port": 2222,
                "token": token, "command": format!("ssh -p 2222 {token}@{host}"),
                "expiresAt": Utc::now() + chrono::Duration::days(30)
            })))
            .with_priority(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn a_hostile_ssh_login_opens_no_terminal_for_herdr_or_open_in_terminal() {
        let hostile = [
            ("ssh.example.test;open -a Calculator", "ibssh_x"),
            ("ssh.example.test", "ibssh_x$(touch /tmp/pwned)"),
            ("ssh.example.test", "ibssh_x`touch /tmp/pwned`"),
            ("ssh.example.test", "ibssh_x'\"y"),
            ("ssh.example.test\ntouch /tmp/pwned", "ibssh_x"),
            ("ssh example test", "ibssh_x"),
            ("ssh.example.test", "-oProxyCommand=calc"),
        ];
        for (host, token) in hostile {
            let md = serde_json::json!({"instabox-bridge": "herdr", "instabox-ades": "herdr"});
            let (server, base) = herdr_server(md, herdr_installed()).await;
            hostile_token(&server, host, token).await;
            let (core, opened) = herdr_core(&base, true);
            core.refresh(false).await;
            let herdr = core.open_in_ade("m1", Some(Ade::Herdr)).await.unwrap_err();
            assert_eq!(herdr.message, ssh::NOT_PLAIN, "{host:?} {token:?}");
            let terminal = core.open_ssh("m1").await.unwrap_err();
            assert_eq!(terminal.message, ssh::NOT_PLAIN, "{host:?} {token:?}");
            assert!(opened.lock().unwrap().is_empty(), "{host:?} {token:?}");
        }
    }

    #[tokio::test]
    async fn the_ssh_client_checked_right_before_the_token_is_the_one_that_runs() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let md = serde_json::json!({"instabox-bridge": "herdr", "instabox-ades": "herdr"});
        let (_server, base) = herdr_server(md, herdr_installed()).await;
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        // The first look (before the wake) finds one client, the next look another.
        let looks = Arc::new(AtomicUsize::new(0));
        let seen = looks.clone();
        let core = Arc::new(core.with_apps(
            Arc::new(move |ade| {
                (ade == Ade::Herdr).then(|| match seen.fetch_add(1, SeqCst) {
                    0 => PathBuf::from(r"C:\Program Files\Git\usr\bin\ssh.exe"),
                    _ => PathBuf::from(HERDR_SSH),
                })
            }),
            Arc::new(|ade, path| ade.verify(path)),
        ));
        sign_in_as(&core, &base, 7);
        core.refresh(false).await;
        core.open_in_ade("m1", Some(Ade::Herdr)).await.unwrap();
        assert_eq!(
            looks.load(SeqCst),
            2,
            "before the wake and before the token"
        );
        assert_eq!(*opened.lock().unwrap(), [HERDR_TERMINAL]);
    }

    /// A signed-in core with a recording opener, the OpenSSH client and a Herdr Desktop app that
    /// adds the machine as `added` says and shows it as `shown` says (both can change during a
    /// test). `checks` answers each check of the app in turn, and its last answer stays.
    struct DesktopCore {
        core: Arc<Core>,
        opened: Arc<Mutex<Vec<String>>>,
        /// Each call of the app's CLIs, as `add <alias> | <name> | <secret> | opened <n>` (n:
        /// what had opened by then) and `show <machine> | <title>`.
        calls: Arc<Mutex<Vec<String>>>,
        added: Arc<Mutex<MachineAdded>>,
        shown: Arc<Mutex<MachineShown>>,
        app: String,
        home: tempfile::TempDir,
        _dir: tempfile::TempDir,
    }

    fn desktop_core(base: &Url, checks: Vec<bool>) -> DesktopCore {
        let dir = tempfile::tempdir().unwrap();
        let app =
            ade::herdr_desktop::test_bundle(dir.path(), ade::herdr_desktop::BUNDLE_ID, "0.1.18");
        let home = tempfile::tempdir().unwrap();
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            home.path().to_path_buf(),
        );
        let calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let added = Arc::new(Mutex::new(MachineAdded::Ready("dev-1".into())));
        let shown = Arc::new(Mutex::new(MachineShown::Shown { made: true }));
        let checks = Arc::new(Mutex::new(std::collections::VecDeque::from(checks)));
        let found = app.clone();
        let (add_log, show_log, seen) = (calls.clone(), calls.clone(), opened.clone());
        let (add_as, show_as) = (added.clone(), shown.clone());
        let core = Arc::new(
            core.with_apps(
                Arc::new(|ade| (ade == Ade::Herdr).then(|| PathBuf::from(HERDR_SSH))),
                Arc::new(|ade, path| ade.verify(path)),
            )
            .with_terminal_app(
                Arc::new(move |ade| (ade == Ade::Herdr).then(|| found.clone())),
                Arc::new(move |ade, path| {
                    let mut c = checks.lock().unwrap();
                    let ok = if c.len() > 1 {
                        c.pop_front().unwrap()
                    } else {
                        c.front().copied().unwrap_or(true)
                    };
                    ade == Ade::Herdr && ade::herdr_desktop::verify_with(path, |_| ok)
                }),
                Arc::new(move |_, _, login: &MachineLogin<'_>| {
                    add_log.lock().unwrap().push(format!(
                        "add {} | {} | {} | opened {}",
                        login.alias,
                        login.name,
                        login.secret,
                        seen.lock().unwrap().len()
                    ));
                    add_as.lock().unwrap().clone()
                }),
                Arc::new(move |_, _, machine: &str, title: &str, _: &str| {
                    show_log
                        .lock()
                        .unwrap()
                        .push(format!("show {machine} | {title}"));
                    show_as.lock().unwrap().clone()
                }),
            ),
        );
        sign_in_as(&core, base, 7);
        core.update(|i| {
            i.state
                .set_desktop(Ade::Herdr, Some("OpenSSH 10.3p1".into()))
        });
        DesktopCore {
            core,
            opened,
            calls,
            added,
            shown,
            app: app.display().to_string(),
            home,
            _dir: dir,
        }
    }

    /// The step Herdr leaves when Herdr Desktop has no herdr-core.
    fn install_core_step() -> NextStepView {
        NextStepView {
            kind: Some(StepKind::InstallCore),
            ..host_step("m1", Ade::Herdr, None)
        }
    }

    fn holds(core: &Core) -> usize {
        core.lock().data().open_holds.len()
    }

    #[tokio::test]
    async fn open_in_herdr_with_herdr_desktop_wakes_the_sandbox_and_shows_it_there() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let md = serde_json::json!({"instabox-bridge": "herdr", "instabox-ades": "herdr"});
        let (server, base) = herdr_server(md.clone(), herdr_installed()).await;
        Mock::given(method("GET"))
            .and(path("/v1/machines/m1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "m1", "name": "dev 1", "state": "suspended",
                "template": {"id": "agent-browser"}, "spec": {"vcpus": 2, "memMiB": 4096},
                "metadata": md, "orgId": "org-me"
            })))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/resume"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "id": "op1", "machineId": "m1", "type": "resume", "state": "queued", "machine": null
            })))
            .mount(&server)
            .await;
        let d = desktop_core(&base, vec![true]);
        d.core.refresh(false).await;
        d.core.open_in_ade("m1", Some(Ade::Herdr)).await.unwrap();
        // herdr-core adds the host by its alias before the app starts, and no terminal opens.
        assert_eq!(*d.opened.lock().unwrap(), std::slice::from_ref(&d.app));
        assert_eq!(
            *d.calls.lock().unwrap(),
            [
                "add instabox-dev-1 | dev 1 | ibssh_new | opened 0",
                "show dev-1 | dev 1"
            ]
        );
        // The sandbox wakes before the token, a background one, which goes into the host.
        let r = requests(&server).await;
        let at = |p: &str| {
            r.iter()
                .position(|x| x == p)
                .unwrap_or_else(|| panic!("{p}: {r:?}"))
        };
        assert!(at("POST /v1/machines/m1/resume") < at("POST /v1/machines/m1/ssh-tokens"));
        let asked = received(&server)
            .await
            .into_iter()
            .find(|r| r.url.path().ends_with("/ssh-tokens"))
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&asked.body).unwrap();
        assert_eq!(body["background"], true);
        let hosts =
            std::fs::read_to_string(d.home.path().join(".ssh").join("instabox").join("config"))
                .unwrap();
        assert!(hosts.contains("Host instabox-dev-1\n"), "{hosts}");
        assert!(hosts.contains("User ibssh_new\n"), "{hosts}");
        // Nothing runs on the sandbox and its mark stays.
        assert!(!r.iter().any(|x| x.ends_with("/exec")), "{r:?}");
        assert!(!r.iter().any(|x| x.starts_with("PATCH")), "{r:?}");
        let s = d.core.state();
        assert_eq!((s.error, s.next_steps), (None, vec![]));
        // Like every Open, it holds the popover.
        assert_eq!(holds(&d.core), 1);
        // Claude Code's first-run setup is marked done in the background, as for the terminal.
        d.core.probes_settled().await;
        assert!(onboarding_execs(&server).await >= 1);
    }

    #[tokio::test]
    async fn herdr_desktop_without_herdr_core_starts_with_a_step_to_install_it() {
        let md = serde_json::json!({"instabox-bridge": "herdr", "instabox-ades": "herdr"});
        let (_server, base) = herdr_server(md, herdr_installed()).await;
        let d = desktop_core(&base, vec![true]);
        *d.added.lock().unwrap() = MachineAdded::NoCore;
        d.core.refresh(false).await;
        d.core.open_in_ade("m1", Some(Ade::Herdr)).await.unwrap();
        // The app starts and offers herdr-core; there is no machine to show yet.
        assert_eq!(*d.opened.lock().unwrap(), std::slice::from_ref(&d.app));
        assert_eq!(d.calls.lock().unwrap().len(), 1, "no show");
        assert_eq!(d.core.state().next_steps, [install_core_step()]);
        assert_eq!(d.core.state().error, None);
        // Done: a plain Open shows it no more. A Reconnect shows it again.
        d.core.dismiss_next_step("m1", Ade::Herdr);
        d.core.open_in_ade("m1", Some(Ade::Herdr)).await.unwrap();
        assert!(d.core.state().next_steps.is_empty());
        d.core
            .connect_sandbox("m1", Some(Ade::Herdr))
            .await
            .unwrap();
        assert_eq!(d.core.state().next_steps, [install_core_step()]);
        // Once herdr-core is there, the next Open adds the machine and the step goes.
        *d.added.lock().unwrap() = MachineAdded::Ready("dev-1".into());
        d.core.open_in_ade("m1", Some(Ade::Herdr)).await.unwrap();
        assert!(d.core.state().next_steps.is_empty());
        assert_eq!(
            d.calls.lock().unwrap().last().unwrap(),
            "show dev-1 | dev 1"
        );
    }

    #[tokio::test]
    async fn a_herdr_desktop_cli_that_fails_says_why_and_never_turns_to_the_terminal() {
        let md = serde_json::json!({"instabox-bridge": "herdr", "instabox-ades": "herdr"});
        let (_server, base) = herdr_server(md, herdr_installed()).await;
        let d = desktop_core(&base, vec![true]);
        *d.added.lock().unwrap() = MachineAdded::Failed(
            "cannot reach instabox-dev-1: ***@ssh.example.test: Permission denied (publickey)."
                .into(),
        );
        d.core.refresh(false).await;
        let e = d
            .core
            .open_in_ade("m1", Some(Ade::Herdr))
            .await
            .unwrap_err();
        let terminal =
            "To use the terminal, click Terminal next to Herdr in the sandbox's details.";
        assert_eq!(
            e.message,
            format!(
                "Herdr Desktop could not add the sandbox: cannot reach instabox-dev-1: \
                 ***@ssh.example.test: Permission denied (publickey). {terminal}"
            )
        );
        assert_eq!(d.core.state().error, Some(e));
        assert!(
            d.opened.lock().unwrap().is_empty(),
            "no app and no terminal"
        );
        assert_eq!(holds(&d.core), 0, "a failed Open holds nothing");
        // The machine is added, and the app does not show it: the app opened, and the error says
        // why.
        *d.added.lock().unwrap() = MachineAdded::Ready("dev-1".into());
        *d.shown.lock().unwrap() =
            MachineShown::Failed("its machine dev-1 is unreachable (tried for 60 seconds)".into());
        let e = d
            .core
            .open_in_ade("m1", Some(Ade::Herdr))
            .await
            .unwrap_err();
        assert_eq!(
            e.message,
            format!(
                "Herdr Desktop could not show the sandbox: its machine dev-1 is unreachable \
                 (tried for 60 seconds). {terminal}"
            )
        );
        assert_eq!(*d.opened.lock().unwrap(), std::slice::from_ref(&d.app));
        assert_eq!(holds(&d.core), 0);
    }

    #[tokio::test]
    async fn a_herdr_desktop_that_fails_its_check_wakes_nothing_and_opens_nothing() {
        let md = serde_json::json!({"instabox-bridge": "herdr", "instabox-ades": "herdr"});
        let (server, base) = herdr_server(md, herdr_installed()).await;
        let d = desktop_core(&base, vec![false]);
        d.core.refresh(false).await;
        let e = d
            .core
            .open_in_ade("m1", Some(Ade::Herdr))
            .await
            .unwrap_err();
        assert_eq!(
            e.message,
            "Could not verify the Herdr Desktop app. Install it again from its official \
             download. To use the terminal, click Terminal next to Herdr in the sandbox's details."
        );
        assert!(d.opened.lock().unwrap().is_empty());
        assert!(d.calls.lock().unwrap().is_empty());
        let r = requests(&server).await;
        assert!(
            !r.iter()
                .any(|x| x.ends_with("/resume") || x.ends_with("/ssh-tokens")),
            "{r:?}"
        );
    }

    #[tokio::test]
    async fn install_reconnect_and_create_with_a_failing_herdr_desktop_touch_no_sandbox() {
        // Install on a sandbox without Herdr, Reconnect on one with it.
        for md in [
            serde_json::json!({}),
            serde_json::json!({"instabox-bridge": "herdr", "instabox-ades": "herdr"}),
        ] {
            let (server, base) = herdr_server(md.clone(), herdr_installed()).await;
            let d = desktop_core(&base, vec![false]);
            d.core.refresh(false).await;
            let before = requests(&server).await;
            let e = d
                .core
                .connect_sandbox("m1", Some(Ade::Herdr))
                .await
                .unwrap_err();
            assert!(
                e.message
                    .starts_with("Could not verify the Herdr Desktop app."),
                "{md}: {e:?}"
            );
            // Nothing woke, ran on the sandbox or changed its mark: no call at all.
            assert_eq!(requests(&server).await, before, "{md}");
            assert!(d.opened.lock().unwrap().is_empty(), "{md}");
            assert!(d.calls.lock().unwrap().is_empty(), "{md}");
            assert_eq!(d.core.state().progress, None, "{md}");
            // The UI knows the app, so the Terminal button the error names is there.
            assert_eq!(app_in_state(&d.core), herdr_desktop(false), "{md}");
        }
        // A new sandbox in Herdr mode: nothing is created.
        let (server, base) = herdr_server(serde_json::json!({}), herdr_installed()).await;
        let d = desktop_core(&base, vec![false]);
        let before = requests(&server).await;
        let e = d
            .core
            .create_sandbox(CreateArgs {
                name: "dev 2".into(),
                snapshot_id: None,
                vcpus: 2,
                mem_mib: 4096,
                auto_suspend_after_seconds: Some(1800),
                ade: Some(Ade::Herdr),
                account_id: None,
                org_id: None,
            })
            .await
            .unwrap_err();
        assert!(
            e.message
                .starts_with("Could not verify the Herdr Desktop app."),
            "{e:?}"
        );
        assert_eq!(requests(&server).await, before);
        assert_eq!(d.core.state().progress, None);
        assert!(d.opened.lock().unwrap().is_empty());
        // The error is about Herdr's app: a switch of the ADE drops it.
        assert_eq!(d.core.state().error, Some(e));
        d.core.ade_switched();
        assert_eq!(d.core.state().error, None);
    }

    #[tokio::test]
    async fn a_herdr_desktop_that_turns_up_during_install_does_not_change_where_it_opens() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let (_server, base) = herdr_server(serde_json::json!({}), herdr_installed()).await;
        let dir = tempfile::tempdir().unwrap();
        let app =
            ade::herdr_desktop::test_bundle(dir.path(), ade::herdr_desktop::BUNDLE_ID, "0.1.18");
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            PathBuf::from("/nonexistent"),
        );
        // Not here when Install starts, here (and passing) from the next look on.
        let looks = Arc::new(AtomicUsize::new(0));
        let core = Arc::new(
            core.with_apps(
                Arc::new(|ade| (ade == Ade::Herdr).then(|| PathBuf::from(HERDR_SSH))),
                Arc::new(|ade, path| ade.verify(path)),
            )
            .with_terminal_app(
                Arc::new(move |_| (looks.fetch_add(1, SeqCst) > 0).then(|| app.clone())),
                Arc::new(|_, _| true),
                Arc::new(|_, _, _| panic!("the Install began without Herdr Desktop")),
                Arc::new(|_, _, _, _, _| panic!("the Install began without Herdr Desktop")),
            ),
        );
        sign_in_as(&core, &base, 7);
        core.update(|i| {
            i.state
                .set_desktop(Ade::Herdr, Some("OpenSSH 10.3p1".into()))
        });
        core.refresh(false).await;
        core.connect_sandbox("m1", Some(Ade::Herdr)).await.unwrap();
        // It ends where it began: in the terminal.
        assert_eq!(*opened.lock().unwrap(), [HERDR_TERMINAL]);
    }

    #[tokio::test]
    async fn a_herdr_desktop_that_changes_while_its_cli_runs_opens_nothing() {
        let md = serde_json::json!({"instabox-bridge": "herdr", "instabox-ades": "herdr"});
        let (_server, base) = herdr_server(md, herdr_installed()).await;
        // It passes before the wake and before the token, and fails after herdr-core ran.
        let d = desktop_core(&base, vec![true, true, false]);
        d.core.refresh(false).await;
        let e = d
            .core
            .open_in_ade("m1", Some(Ade::Herdr))
            .await
            .unwrap_err();
        assert!(
            e.message
                .starts_with("Could not verify the Herdr Desktop app."),
            "{e:?}"
        );
        assert_eq!(
            d.calls.lock().unwrap().len(),
            1,
            "the add ran, the show did not"
        );
        assert!(d.opened.lock().unwrap().is_empty());
        assert_eq!(holds(&d.core), 0);
    }

    #[tokio::test]
    async fn open_herdr_in_terminal_uses_the_terminal_even_with_herdr_desktop() {
        let md = serde_json::json!({"instabox-bridge": "herdr", "instabox-ades": "herdr"});
        let (_server, base) = herdr_server(md, herdr_installed()).await;
        let d = desktop_core(&base, vec![true]);
        d.core.refresh(false).await;
        d.core
            .open_ade_in_terminal("m1", Some(Ade::Herdr))
            .await
            .unwrap();
        assert_eq!(*d.opened.lock().unwrap(), [HERDR_TERMINAL]);
        assert!(
            d.calls.lock().unwrap().is_empty(),
            "Herdr Desktop is not asked"
        );
        assert_eq!(holds(&d.core), 1, "it holds the popover like any Open");
        // Only for a terminal ADE the sandbox has. A failure holds nothing more.
        let e = d
            .core
            .open_ade_in_terminal("m1", Some(Ade::Orca))
            .await
            .unwrap_err();
        assert_eq!(e.message, "Orca does not open in a terminal");
        let (_server, base) = herdr_server(serde_json::json!({}), herdr_installed()).await;
        let other = desktop_core(&base, vec![true]);
        other.core.refresh(false).await;
        let e = other
            .core
            .open_ade_in_terminal("m1", Some(Ade::Herdr))
            .await
            .unwrap_err();
        assert_eq!(
            e.message,
            "Herdr is not on this sandbox yet. Install it first."
        );
        assert!(other.opened.lock().unwrap().is_empty());
        assert_eq!((holds(&d.core), holds(&other.core)), (1, 0));
    }

    /// Herdr Desktop as the UI gets it.
    fn herdr_desktop(verified: bool) -> Option<AppView> {
        Some(AppView {
            name: "Herdr Desktop",
            version: Some("0.1.18".into()),
            verified,
        })
    }

    fn app_in_state(core: &Core) -> Option<AppView> {
        core.state()
            .ades
            .into_iter()
            .find(|a| a.id == Ade::Herdr)
            .and_then(|a| a.app)
    }

    #[tokio::test]
    async fn herdr_desktop_is_listed_when_it_is_here_and_marked_when_it_passes_its_check() {
        let (_server, base) = cmux_server(serde_json::json!({})).await;
        let d = desktop_core(&base, vec![true]);
        // Herdr is the one ADE with an app of its own.
        assert_eq!(
            d.core.detect_apps().await,
            [(Ade::Herdr, herdr_desktop(true))]
        );
        // One that fails its check is still here: Open fails with the reason, and the UI must
        // still offer the terminal that the error names.
        let failing = desktop_core(&base, vec![false]);
        assert_eq!(
            failing.core.detect_apps().await,
            [(Ade::Herdr, herdr_desktop(false))]
        );
        // A computer without it: Herdr opens in the terminal.
        let (core, _) = herdr_core(&base, true);
        assert_eq!(core.detect_apps().await, [(Ade::Herdr, None)]);
        let mut s = AppState::default();
        s.set_desktop(Ade::Herdr, Some("OpenSSH 10.3p1".into()));
        s.set_app(Ade::Herdr, herdr_desktop(false));
        s.set_app(Ade::Orca, herdr_desktop(true));
        let j = serde_json::to_value(&s).unwrap();
        assert_eq!(
            j["ades"][0]["app"],
            serde_json::json!({"name": "Herdr Desktop", "version": "0.1.18", "verified": false})
        );
        assert_eq!(
            j["ades"].as_array().unwrap().len(),
            1,
            "no entry for an unlisted ADE"
        );
    }

    #[tokio::test]
    async fn an_open_shows_the_herdr_desktop_it_found_so_the_terminal_button_is_there() {
        let md = serde_json::json!({"instabox-bridge": "herdr", "instabox-ades": "herdr"});
        let (_server, base) = herdr_server(md, herdr_installed()).await;
        // Installed since the last look, with a signature that fails: the state did not know it.
        let d = desktop_core(&base, vec![false]);
        d.core.refresh(false).await;
        assert_eq!(app_in_state(&d.core), None);
        let e = d
            .core
            .open_in_ade("m1", Some(Ade::Herdr))
            .await
            .unwrap_err();
        assert!(e.message.contains("click Terminal next to Herdr"), "{e:?}");
        // The error names the Terminal button, so the UI gets the app and shows the button.
        assert_eq!(app_in_state(&d.core), herdr_desktop(false));
        // It passes again: the next Open records that.
        let d = desktop_core(&base, vec![true]);
        d.core.refresh(false).await;
        d.core.open_in_ade("m1", Some(Ade::Herdr)).await.unwrap();
        assert_eq!(app_in_state(&d.core), herdr_desktop(true));
    }

    #[tokio::test]
    async fn a_herdr_desktop_gone_while_the_sandbox_wakes_points_to_open_again() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let md = serde_json::json!({"instabox-bridge": "herdr", "instabox-ades": "herdr"});
        let (_server, base) = herdr_server(md, herdr_installed()).await;
        let dir = tempfile::tempdir().unwrap();
        let app =
            ade::herdr_desktop::test_bundle(dir.path(), ade::herdr_desktop::BUNDLE_ID, "0.1.18");
        let home = tempfile::tempdir().unwrap();
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            home.path().to_path_buf(),
        );
        // Here at the first look, gone at the next.
        let looks = Arc::new(AtomicUsize::new(0));
        let core = Arc::new(
            core.with_apps(
                Arc::new(|ade| (ade == Ade::Herdr).then(|| PathBuf::from(HERDR_SSH))),
                Arc::new(|ade, path| ade.verify(path)),
            )
            .with_terminal_app(
                Arc::new(move |_| (looks.fetch_add(1, SeqCst) == 0).then(|| app.clone())),
                Arc::new(|_, _| true),
                Arc::new(|_, _, _| panic!("herdr-core runs only for an app that is here")),
                Arc::new(|_, _, _, _, _| panic!("nothing to show")),
            ),
        );
        sign_in_as(&core, &base, 7);
        core.update(|i| {
            i.state
                .set_desktop(Ade::Herdr, Some("OpenSSH 10.3p1".into()))
        });
        core.refresh(false).await;
        let e = core.open_in_ade("m1", Some(Ade::Herdr)).await.unwrap_err();
        assert_eq!(
            e.message,
            "Herdr Desktop is no longer on this computer. Click Open in Herdr again to use the terminal."
        );
        // The UI drops it too, so its Open uses the terminal and no Terminal button is left.
        assert_eq!(app_in_state(&core), None);
        assert!(opened.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn sign_out_during_mcp_key_creation_saves_no_key_and_writes_no_config() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/keys"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(serde_json::json!({"key": "ibk_new"}))
                    .set_delay(Duration::from_millis(600)),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/machines"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"machines": [], "nextCursor": null})),
            )
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).unwrap();
        let home = tempfile::tempdir().unwrap();
        let keys = Arc::new(MemoryKeyStore::default());
        let (core, _) = core_full(
            base.clone(),
            keys.clone(),
            Arc::new(MemorySshStore::default()),
            home.path().to_path_buf(),
        );
        let oauth_session =
            Session::load_from(&base, None, Arc::new(MemoryStore::with(tokens()))).unwrap();
        core.install_signed_in(oauth_session, core.account())
            .unwrap();
        core.update(|i| {
            let m = me();
            if let Some(s) = i.slots.first_mut() {
                s.cached_user_id = Some(m.user_id);
                s.cached_login = Some(m.login.clone());
                s.data.me = Some(m);
            }
        });
        let c = core.clone();
        let call = tokio::spawn(async move { c.add_mcp(McpClient::Codex).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        core.sign_out().await.unwrap();
        let _ = call.await.unwrap();
        assert_eq!(keys.load().unwrap(), None, "no key saved");
        assert!(
            !home.path().join(".codex").exists(),
            "no client config written"
        );
    }

    #[tokio::test]
    async fn sign_out_during_ssh_token_creation_saves_no_token_and_opens_no_terminal() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/ssh-tokens"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(serde_json::json!(
                        {"id":"i","name":"n","host":"ssh.example.test","port":2222,
                         "token":"ibssh_x","command":"ssh","expiresAt":"2099-01-01T00:00:00Z"}
                    ))
                    .set_delay(Duration::from_millis(600)),
            )
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).unwrap();
        let ssh = Arc::new(MemorySshStore::default());
        let (core, _) = core_full(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            ssh.clone(),
            PathBuf::from("/nonexistent"),
        );
        sign_in_as(&core, &base, 7);
        let c = core.clone();
        // The token step fails before any Terminal launch, so this opens nothing.
        let call = tokio::spawn(async move { c.open_ssh("m1").await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        core.sign_out().await.unwrap();
        assert!(call.await.unwrap().is_err());
        assert_eq!(
            ssh.load("m1", Kind::Ordinary).unwrap(),
            None,
            "no token saved"
        );
    }

    // ---- account boundary: forced interleavings ----

    /// The failed checks of a test with several cases, so one run reports them all.
    #[derive(Default)]
    struct Checks(Vec<String>);

    impl Checks {
        fn check(&mut self, ok: bool, what: impl Into<String>) {
            if !ok {
                self.0.push(what.into());
            }
        }

        fn done(self) {
            assert!(self.0.is_empty(), "failed checks:\n{}", self.0.join("\n"));
        }
    }

    /// Runs `f` once, the first time a flow of `core` reaches the step `name`.
    fn at_step(
        core: &Arc<Core>,
        name: &'static str,
        f: impl Fn(&Arc<Core>) + Send + Sync + 'static,
    ) {
        let weak = Arc::downgrade(core);
        let done = std::sync::atomic::AtomicBool::new(false);
        *core.hook.lock().unwrap() = Some(Arc::new(move |step: &str| {
            if step == name
                && !done.swap(true, std::sync::atomic::Ordering::SeqCst)
                && let Some(c) = weak.upgrade()
            {
                f(&c);
            }
        }));
    }

    #[tokio::test]
    async fn an_account_switch_right_before_settle_leaves_the_new_account_alone() {
        let base = Url::parse("http://127.0.0.1:9").unwrap();
        // A failure of the old account's flow is not shown to the new one.
        let core = core_on(base.clone(), Arc::new(MemoryConnectedStore::default()));
        sign_in_as(&core, &base, 7);
        let old = core.account();
        let b = base.clone();
        at_step(&core, "settle", move |c| sign_in_as(c, &b, 8));
        let mut c = Checks::default();
        c.check(
            core.settle_in::<()>(old, Err(ErrorView::other("boom")))
                .is_err(),
            "the caller gets its error",
        );
        c.check(core.account() != old, "the switch happened in between");
        c.check(
            core.state().error.is_none(),
            format!("the new account shows {:?}", core.state().error),
        );

        // A success of the old account's flow does not clear the new account's error.
        let core = core_on(base.clone(), Arc::new(MemoryConnectedStore::default()));
        sign_in_as(&core, &base, 7);
        let old = core.account();
        let b = base.clone();
        at_step(&core, "settle", move |c| {
            sign_in_as(c, &b, 8);
            c.update(|i| i.state.error = Some(ErrorView::other("the new account's")));
        });
        c.check(core.settle_in(old, Ok(())).is_ok(), "the caller gets Ok");
        c.check(
            core.state().error == Some(ErrorView::other("the new account's")),
            format!("the new account's error became {:?}", core.state().error),
        );
        c.done();
    }

    #[tokio::test]
    async fn an_account_switch_inside_finish_connect_leaves_the_new_account_alone() {
        let base = Url::parse("http://127.0.0.1:9").unwrap();
        let mut c = Checks::default();
        for ok in [true, false] {
            let store = Arc::new(MemoryConnectedStore::default());
            let opened = Arc::new(Mutex::new(Vec::<String>::new()));
            let sink = opened.clone();
            let core = Arc::new(Core::new(
                base.clone(),
                Arc::new(MemoryKeyStore::default()),
                Arc::new(MemorySshStore::default()),
                store.clone(),
                Arc::new(move |u: &str, app: Option<&Path>| {
                    sink.lock().unwrap().push(opened_as(u, app));
                    Ok(())
                }),
                Arc::new(|_| {}),
                PathBuf::from("/nonexistent"),
            ));
            sign_in_as(&core, &base, 7);
            let old = core.account();
            core.begin_progress("connect", "pairing", Some("t".into()), Some(Ade::T3), old);
            let new_progress = ProgressView {
                kind: "create".into(),
                step: "creating".into(),
                machine_id: None,
                ade: Some(Ade::T3),
                error: None,
            };
            let b = base.clone();
            let p = new_progress.clone();
            // The switch lands after finish_connect checked the account, before it writes.
            at_step(&core, "finish", move |c| {
                sign_in_as(c, &b, 8);
                c.update(|i| {
                    i.data_mut().machines =
                        vec![machine("t", "org-me", "agent-browser", "running", true)];
                    i.data_mut().connected_user = Some(8);
                    i.state.progress = Some(p.clone());
                    i.rebuild();
                });
            });
            let r = if ok {
                Ok(connected_result("t", "0.1.11"))
            } else {
                Err(SandboxError::Timeout)
            };
            let _ = core
                .finish_connect(Ade::T3, None, r, "0.1.11", old, false)
                .await;
            c.check(core.account() != old, format!("ok={ok}: no switch"));
            let s = core.state();
            c.check(
                s.progress == Some(new_progress),
                format!(
                    "ok={ok}: the new account's progress became {:?}",
                    s.progress
                ),
            );
            c.check(
                s.error.is_none(),
                format!("ok={ok}: the new account shows {:?}", s.error),
            );
            let d = core.lock().data().clone();
            c.check(
                !d.ade_versions.contains_key("t"),
                format!("ok={ok}: a T3 version was recorded"),
            );
            c.check(
                !d.connected.contains("t"),
                format!("ok={ok}: marked connected"),
            );
            c.check(
                opened.lock().unwrap().is_empty(),
                format!("ok={ok}: a link was opened"),
            );
            c.check(
                store.load(7).is_empty() && store.load(8).is_empty(),
                format!("ok={ok}: saved to the connected list"),
            );
        }
        c.done();
    }

    /// A connected list whose add and remove wait for the test, then write or fail.
    struct HeldConnected {
        started: tokio::sync::Notify,
        go: Mutex<std::sync::mpsc::Receiver<()>>,
        fail: bool,
        written: Mutex<Vec<(i64, String)>>,
    }

    impl HeldConnected {
        fn new(fail: bool) -> (Arc<Self>, std::sync::mpsc::Sender<()>) {
            let (tx, rx) = std::sync::mpsc::channel();
            let store = Arc::new(HeldConnected {
                started: tokio::sync::Notify::new(),
                go: Mutex::new(rx),
                fail,
                written: Mutex::new(Vec::new()),
            });
            (store, tx)
        }

        /// Like a file store: reads (here: waits), then writes through the gate.
        fn op(&self, user: i64, id: &str, gate: &dyn Gate) -> Result<(), String> {
            self.started.notify_one();
            let _ = self.go.lock().unwrap().recv();
            if self.fail {
                return Err("disk full".into());
            }
            guarded(gate, || {
                self.written.lock().unwrap().push((user, id.to_string()))
            });
            Ok(())
        }
    }

    impl ConnectedStore for HeldConnected {
        fn load(&self, _: i64) -> HashSet<String> {
            HashSet::new()
        }
        fn add(&self, user: i64, id: &str, gate: &dyn Gate) -> Result<(), String> {
            self.op(user, id, gate)
        }
        fn remove(&self, user: i64, id: &str, gate: &dyn Gate) -> Result<(), String> {
            self.op(user, id, gate)
        }
    }

    #[tokio::test]
    async fn a_connected_list_change_held_up_across_an_account_switch_does_not_land() {
        let base = Url::parse("http://127.0.0.1:9").unwrap();
        let mut c = Checks::default();
        for (add, fail) in [(true, false), (false, false), (true, true), (false, true)] {
            let (store, go) = HeldConnected::new(fail);
            let core = core_on(base.clone(), store.clone());
            sign_in_as(&core, &base, 7);
            let old = core.account();
            let flow = core.clone();
            let task = tokio::spawn(async move {
                if add {
                    flow.remember("m1", old).await
                } else {
                    flow.forget("m1", old).await
                }
            });
            // The store operation is under way; now another account signs in.
            store.started.notified().await;
            sign_in_as(&core, &base, 8);
            go.send(()).unwrap();
            task.await.unwrap();
            let case = format!("add={add} fail={fail}");
            let written = store.written.lock().unwrap().clone();
            c.check(written.is_empty(), format!("{case}: landed {written:?}"));
            let error = core.state().error;
            c.check(error.is_none(), format!("{case}: banner {error:?}"));
            c.check(
                !core.lock().data().connected.contains("m1"),
                format!("{case}: in the new account's connected set"),
            );
        }
        c.done();
    }

    /// Holds a refresh call until the test lets it answer.
    struct HeldRefresh {
        arrived: Arc<tokio::sync::Notify>,
        go: Mutex<std::sync::mpsc::Receiver<()>>,
        reply: wiremock::ResponseTemplate,
    }

    impl wiremock::Respond for HeldRefresh {
        fn respond(&self, _: &wiremock::Request) -> wiremock::ResponseTemplate {
            self.arrived.notify_one();
            let _ = self.go.lock().unwrap().recv();
            self.reply.clone()
        }
    }

    fn tokens_of(access: &str, secs: i64) -> Tokens {
        Tokens {
            access_token: access.into(),
            access_expires_at: Utc::now() + chrono::Duration::seconds(secs),
            refresh_token: format!("ibr_{access}"),
            refresh_expires_at: Utc::now() + chrono::Duration::days(30),
        }
    }

    #[tokio::test]
    async fn an_old_sessions_refresh_after_another_sign_in_neither_saves_nor_clears() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let mut c = Checks::default();
        for status in [200u16, 401] {
            let server = MockServer::start().await;
            let arrived = Arc::new(tokio::sync::Notify::new());
            let (go, held) = std::sync::mpsc::channel();
            let reply = if status == 200 {
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::to_value(tokens_of("iba_a2", 3600)).unwrap())
            } else {
                ResponseTemplate::new(401)
            };
            Mock::given(method("POST"))
                .and(path("/v1/auth/refresh"))
                .respond_with(HeldRefresh {
                    arrived: arrived.clone(),
                    go: Mutex::new(held),
                    reply,
                })
                .mount(&server)
                .await;
            let base = Url::parse(&server.uri()).unwrap();
            // Account A, from the last run, with an MCP key and an SSH token.
            let store = Arc::new(MemoryStore::with(tokens_of("iba_a", 5)));
            let keys = Arc::new(MemoryKeyStore::default());
            keys.save("ibk_a").unwrap();
            let ssh = Arc::new(MemorySshStore::default());
            ssh.save("m1", Kind::Ordinary, &ssh_token()).unwrap();
            let core = Arc::new(Core::new(
                base.clone(),
                keys.clone(),
                ssh.clone(),
                Arc::new(MemoryConnectedStore::default()),
                Arc::new(|_, _| Ok(())),
                Arc::new(|_| {}),
                PathBuf::from("/nonexistent"),
            ));
            let a = Session::load_from(&base, None, store.clone()).unwrap();
            assert!(core.install_session(a, core.account()));
            // A call of account A refreshes; the server holds the answer.
            let a = core.lock().session().clone().unwrap();
            let call = tokio::spawn(async move { a.bearer().await });
            arrived.notified().await;
            // Meanwhile a device sign-in started under account A finishes for account B
            // (the sign-in screen shows while a call reports a signed-out error).
            let b = device_session(store.clone(), "iba_b").await;
            core.install_signed_in(b, core.account()).unwrap();
            // A's refresh answers only now.
            go.send(()).unwrap();
            let got = call.await.unwrap();
            let saved = store.load().unwrap().map(|t| t.access_token);
            c.check(
                saved.as_deref() == Some("iba_b"),
                format!("{status}: the store holds {saved:?}, not B's tokens"),
            );
            c.check(got.is_err(), format!("{status}: A's call got {got:?}"));
            let current = core.lock().session().clone().unwrap();
            let token = current.current_access_token();
            c.check(
                token.as_deref() == Some("iba_b"),
                format!("{status}: the current session has {token:?}"),
            );
            c.check(
                keys.load().unwrap().is_none(),
                format!("{status}: A's MCP key is still there"),
            );
            c.check(
                ssh.load("m1", Kind::Ordinary).unwrap().is_none(),
                format!("{status}: A's SSH token is still there"),
            );
        }
        c.done();
    }

    /// A device sign-in that finishes with `access`; its session saves into `store`.
    async fn device_session(store: Arc<MemoryStore>, access: &str) -> Session {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/device/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::to_value(tokens_of(access, 3600)).unwrap()),
            )
            .mount(&server)
            .await;
        let start = crate::api::DeviceStart {
            device_code: "ibd".into(),
            user_code: "ABCD".into(),
            verification_uri: "https://x/device".into(),
            verification_uri_complete: None,
            interval: 1,
            expires_in: 900,
        };
        let base = Url::parse(&server.uri()).unwrap();
        auth::poll_with(&base, &start, store, |_| std::future::ready(()))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_session_from_before_another_account_change_is_not_installed() {
        let base = Url::parse("http://127.0.0.1:9").unwrap();
        let store = Arc::new(MemoryStore::default());
        let core = core_on(base.clone(), Arc::new(MemoryConnectedStore::default()));
        let since = core.account();
        let a = device_session(store.clone(), "iba_a").await;
        let b = device_session(store.clone(), "iba_b").await;
        assert_eq!(store.load().unwrap(), None, "a poll saves nothing");
        core.install_signed_in(a, since).unwrap();
        // B's sign-in began before A's finished: it changes nothing.
        assert_eq!(core.install_signed_in(b, since), Err(account_changed()));
        let current = || {
            core.lock()
                .session()
                .clone()
                .unwrap()
                .current_access_token()
        };
        assert_eq!(store.load().unwrap().unwrap().access_token, "iba_a");
        assert_eq!(current().as_deref(), Some("iba_a"));
        // Nor does the session the last run saved, read while A signed in.
        let saved = Arc::new(MemoryStore::with(tokens_of("iba_old", 3600)));
        let old = Session::load_from(&base, None, saved).unwrap();
        assert!(!core.install_session(old, since));
        assert_eq!(current().as_deref(), Some("iba_a"));
        assert_eq!(store.load().unwrap().unwrap().access_token, "iba_a");
    }

    /// Waits for the sign-in screen, then checks that the account ended in full: a new
    /// account count and no tokens, MCP key or SSH token left.
    async fn assert_account_ended(
        core: &Core,
        before: u64,
        stores: (&MemoryStore, &MemoryKeyStore, &MemorySshStore),
        signed_out: &tokio::sync::Notify,
    ) {
        let (store, keys, ssh) = stores;
        let wait = tokio::time::timeout(Duration::from_secs(3), signed_out.notified());
        let mut c = Checks::default();
        c.check(wait.await.is_ok(), "the sign-in screen was never shown");
        c.check(!core.state().signed_in, "still signed in");
        c.check(core.account() != before, "the account count did not move");
        c.check(store.load().unwrap().is_none(), "tokens kept");
        c.check(keys.load().unwrap().is_none(), "its MCP key is still there");
        for kind in [Kind::Ordinary, Kind::Background] {
            c.check(
                ssh.load("a", kind).unwrap().is_none(),
                format!("its {kind:?} SSH token is still there"),
            );
        }
        c.done();
    }

    #[tokio::test]
    async fn a_refresh_401_during_agent_status_ends_the_account_on_its_own() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/machines/m1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(machine_json()))
            .mount(&server)
            .await;
        // The status exec gets 401, and so does the refresh it triggers.
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/exec"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/refresh"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let (core, store, keys, ssh, signed_out) = core_with_session(&server.uri(), tokens());
        let before = core.account();
        // The command turns the failed exec into "not signed in" and settles nothing.
        assert_eq!(core.agent_status("m1", Agent::Codex).await, Ok(false));
        assert_account_ended(&core, before, (&store, &keys, &ssh), &signed_out).await;
    }

    #[tokio::test]
    async fn a_replaced_sessions_late_401_leaves_the_new_session_alone() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let arrived = Arc::new(tokio::sync::Notify::new());
        let (go, held) = std::sync::mpsc::channel();
        Mock::given(method("POST"))
            .and(path("/v1/auth/refresh"))
            .respond_with(HeldRefresh {
                arrived: arrived.clone(),
                go: Mutex::new(held),
                reply: ResponseTemplate::new(401),
            })
            .mount(&server)
            .await;
        let (core, store, keys, ssh, signed_out) =
            core_with_session(&server.uri(), tokens_of("iba_a", 5));
        let watcher_ran = Arc::new(tokio::sync::Notify::new());
        let w = watcher_ran.clone();
        at_step(&core, "session ended", move |_| w.notify_one());
        // A call of account A refreshes; the server holds the answer.
        let a = core.lock().session().clone().unwrap();
        let call = tokio::spawn(async move { a.bearer().await });
        arrived.notified().await;
        // Account B signs in, then gets its own MCP key and SSH token.
        let b = device_session(store.clone(), "iba_b").await;
        let after_b = core.install_signed_in(b, core.account()).unwrap();
        keys.save("ibk_b").unwrap();
        ssh.save("b1", Kind::Ordinary, &ssh_token()).unwrap();
        // A's watcher saw A end with the replacement.
        let ran = tokio::time::timeout(Duration::from_secs(3), watcher_ran.notified()).await;
        assert!(ran.is_ok(), "A's watcher never ran");
        // A's refresh gets its 401 only now.
        go.send(()).unwrap();
        assert!(call.await.unwrap().is_err());
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let shown = tokio::time::timeout(Duration::from_millis(200), signed_out.notified()).await;
        let token = core
            .lock()
            .session()
            .clone()
            .unwrap()
            .current_access_token();
        let saved = store.load().unwrap().map(|t| t.access_token);
        let mut c = Checks::default();
        c.check(shown.is_err(), "the sign-in screen was shown");
        c.check(core.state().signed_in, "B was signed out");
        c.check(core.account() == after_b, "the account count moved");
        c.check(
            token.as_deref() == Some("iba_b"),
            format!("session has {token:?}"),
        );
        c.check(
            saved.as_deref() == Some("iba_b"),
            format!("store holds {saved:?}"),
        );
        c.check(keys.load().unwrap().is_some(), "B's MCP key is gone");
        c.check(
            ssh.load("b1", Kind::Ordinary).unwrap().is_some(),
            "B's SSH token is gone",
        );
        c.done();
    }

    #[tokio::test]
    async fn a_refresh_401_during_a_background_refresh_ends_the_account_on_its_own() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/refresh"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        // The token is about to expire: the machines read refreshes first and gets 401.
        let mut tok = tokens();
        tok.access_expires_at = Utc::now() + chrono::Duration::seconds(5);
        let (core, store, keys, ssh, signed_out) = core_with_session(&server.uri(), tok);
        let before = core.account();
        // What the refresh loop runs; no command is running.
        core.refresh(false).await;
        assert_account_ended(&core, before, (&store, &keys, &ssh), &signed_out).await;
    }

    // ---- Orca: an SSH host the app imports ----

    /// The Orca app the test computer has.
    #[derive(Clone, Copy, PartialEq)]
    enum OrcaHere {
        /// Orca's identifier and a signature that passes.
        Real,
        /// Orca's identifier, but the signature check fails.
        BadSignature,
        Missing,
    }

    /// A signed-in core with a recording opener, its own home and an Orca.app as `here` says.
    /// The app is a real bundle on disk, checked by the production identifier check; only
    /// codesign is replaced by `here`. Its token store keeps the hosts in step, as in the app.
    struct OrcaCore {
        core: Arc<Core>,
        opened: Arc<Mutex<Vec<String>>>,
        app: PathBuf,
        /// The Orca the core finds now, if any.
        located: Arc<Mutex<Option<PathBuf>>>,
        /// What the test's Orca says about a host when asked; it cannot be asked until the
        /// test says otherwise.
        says: Arc<Mutex<HostSeen>>,
        /// Each time Orca was asked: the app asked, the host's alias, and how many times an
        /// app had opened by then.
        asked: Arc<Mutex<Vec<(PathBuf, String, usize)>>>,
        /// Whether the popover shows; it does not until the test says so.
        shown: Arc<std::sync::atomic::AtomicBool>,
        home: tempfile::TempDir,
        _dir: tempfile::TempDir,
    }

    /// How often, how long and how patiently a test's watch asks Orca. The windows the tests
    /// wait in are many asks wide, so a loaded runner does not change what they see.
    const WATCH_TEST_EVERY: Duration = Duration::from_millis(10);
    const WATCH_TEST_FOR: Duration = Duration::from_millis(1500);
    const WATCH_TEST_GRACE: Duration = Duration::from_millis(400);

    fn orca_core(base: &Url, here: OrcaHere) -> OrcaCore {
        let dir = tempfile::tempdir().unwrap();
        let app = ade::orca::test_bundle(dir.path(), ade::orca::BUNDLE_ID, "1.4.269");
        orca_core_with(
            base,
            dir,
            app,
            here != OrcaHere::Missing,
            Arc::new(move |ade, path| {
                ade == Ade::Orca && ade::orca::verify_with(path, |_| here != OrcaHere::BadSignature)
            }),
        )
    }

    /// `orca_core` with the app at `app` (found when `found`) and the check `verify`.
    fn orca_core_with(
        base: &Url,
        dir: tempfile::TempDir,
        app: PathBuf,
        found: bool,
        verify: Verifier,
    ) -> OrcaCore {
        let home = tempfile::tempdir().unwrap();
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            home.path().to_path_buf(),
        );
        let located = Arc::new(Mutex::new(found.then(|| app.clone())));
        let says = Arc::new(Mutex::new(HostSeen::CannotSay));
        let asked = Arc::new(Mutex::new(Vec::new()));
        let shown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (at, said, log, seen_open) =
            (located.clone(), says.clone(), asked.clone(), opened.clone());
        let core = Arc::new(
            core.with_apps(
                Arc::new(move |ade| (ade == Ade::Orca).then(|| at.lock().unwrap().clone())?),
                verify,
            )
            .with_watch(
                Arc::new(move |ade, app: &Path, alias: &str| {
                    assert_eq!(ade, Ade::Orca);
                    let opened = seen_open.lock().unwrap().len();
                    log.lock()
                        .unwrap()
                        .push((app.to_path_buf(), alias.to_string(), opened));
                    *said.lock().unwrap()
                }),
                WATCH_TEST_EVERY,
                WATCH_TEST_FOR,
                WATCH_TEST_GRACE,
            ),
        );
        let shows = shown.clone();
        core.set_popover_shown(Arc::new(move || {
            shows.load(std::sync::atomic::Ordering::SeqCst)
        }));
        sign_in_as(&core, base, 7);
        OrcaCore {
            core,
            opened,
            app,
            located,
            says,
            asked,
            shown,
            home,
            _dir: dir,
        }
    }

    /// The next step of sandbox `id` in `ade` with the SSH host `instabox-dev-1`, added by
    /// `address` in the app when it has one.
    fn host_step(id: &str, ade: Ade, address: Option<&str>) -> NextStepView {
        NextStepView {
            sandbox_id: id.to_string(),
            ade,
            alias: Some("instabox-dev-1".to_string()),
            address: address.map(str::to_string),
            seen: None,
            kind: None,
            repo: None,
            came_in: None,
        }
    }

    /// The next step an Orca connect or open leaves on sandbox `id`.
    fn orca_step(id: &str) -> NextStepView {
        host_step(id, Ade::Orca, None)
    }

    fn hosts_of(home: &Path) -> String {
        std::fs::read_to_string(ssh_config::hosts_path(home)).unwrap_or_default()
    }

    #[tokio::test]
    async fn open_in_orca_writes_the_host_and_starts_the_verified_app() {
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "orca", "instabox-ades": "orca"}))
                .await;
        let o = orca_core(&base, OrcaHere::Real);
        o.core.refresh(false).await;
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        // The app itself starts, with no link: Orca imports the host from the SSH config.
        assert_eq!(*o.opened.lock().unwrap(), [o.app.display().to_string()]);
        let hosts = hosts_of(o.home.path());
        assert!(
            hosts.contains(
                "# instabox-sandbox m1\nHost instabox-dev-1\n  HostName ssh.example.test\n  \
                 Port 2222\n  User ibssh_new\n  StrictHostKeyChecking accept-new\n  \
                 ForwardAgent no\n"
            ),
            "{hosts}"
        );
        let cfg = std::fs::read_to_string(ssh_config::config_path(o.home.path())).unwrap();
        assert_eq!(cfg, format!("{}\n", ssh_config::INCLUDE));
        o.core.probes_settled().await;
        let r = requests(&server).await;
        assert!(!r.iter().any(|x| x.starts_with("PATCH")), "{r:?}");
        assert_eq!(r.iter().filter(|x| x.ends_with("/ssh-tokens")).count(), 1);
        // On the sandbox, Open only brings the probe up to date, in the background, and
        // records its hash.
        let probe = ade::orca::OPEN_PROBE;
        assert_eq!(exec_cmds(&server).await, [probe.script()]);
        let key = ("m1".to_string(), Ade::Orca);
        assert_eq!(
            o.core.lock().data().open_probes.get(&key),
            Some(&probe.hash())
        );
        // Again: the same host, the stored token, the app started once more.
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        assert_eq!(
            o.core.state().next_steps,
            [orca_step("m1")],
            "one step, not two"
        );
        assert_eq!(hosts_of(o.home.path()), hosts);
        assert_eq!(o.opened.lock().unwrap().len(), 2);
        o.core.probes_settled().await;
        let r = requests(&server).await;
        assert_eq!(r.iter().filter(|x| x.ends_with("/ssh-tokens")).count(), 1);
        // The same probe hash on record: nothing runs on the sandbox.
        assert_eq!(exec_cmds(&server).await.len(), 1);
        // Orca pairs nothing, so the sandbox does not join the T3 pairings from here.
        assert!(!o.core.lock().data().connected.contains("m1"));
    }

    #[tokio::test]
    async fn open_in_orca_of_a_sandbox_without_it_installs_the_probe_then_marks_it() {
        let (server, base) = cmux_server(serde_json::json!({"instabox-bridge": "t3"})).await;
        let o = orca_core(&base, OrcaHere::Real);
        o.core
            .update(|i| i.state.set_desktop(Ade::Orca, Some("1.4.269".into())));
        o.core.refresh(false).await;
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        assert_eq!(*o.opened.lock().unwrap(), [o.app.display().to_string()]);
        o.core.probes_settled().await;
        let reqs = received(&server).await;
        // Orca installs its own server: the one command is the setup with its activity probe.
        // This Open went through Install, so no install in the background follows it.
        let execs: Vec<_> = reqs
            .iter()
            .enumerate()
            .filter(|(_, r)| r.url.path().ends_with("/exec"))
            .collect();
        assert_eq!(execs.len(), 1, "one exec");
        let (at, exec) = execs[0];
        let body: serde_json::Value = serde_json::from_slice(&exec.body).unwrap();
        assert_eq!(body["cmd"], ade::orca::setup_script("1.4.269"));
        let mark = reqs
            .iter()
            .position(|r| r.method.as_str() == "PATCH")
            .unwrap();
        assert!(at < mark, "the mark comes after the setup");
        let patch = &reqs[mark];
        let body: serde_json::Value = serde_json::from_slice(&patch.body).unwrap();
        assert_eq!(body["metadata"]["instabox-bridge"], "t3");
        assert_eq!(body["metadata"]["instabox-ades"], "t3,orca");
        assert!(hosts_of(o.home.path()).contains("Host instabox-dev-1\n"));
        let s = o.core.state();
        assert_eq!((s.progress, s.error), (None, None));
        assert!(!o.core.lock().data().connected.contains("m1"));
    }

    #[tokio::test]
    async fn a_new_sandbox_in_orca_mode_gets_its_host_and_its_next_step() {
        let (_server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        o.core
            .update(|i| i.state.set_desktop(Ade::Orca, Some("1.4.269".into())));
        o.core
            .create_sandbox(CreateArgs {
                name: "dev 1".into(),
                snapshot_id: None,
                vcpus: 2,
                mem_mib: 4096,
                auto_suspend_after_seconds: Some(1800),
                ade: Some(Ade::Orca),
                account_id: None,
                org_id: None,
            })
            .await
            .unwrap();
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        assert!(hosts_of(o.home.path()).contains("Host instabox-dev-1\n"));
    }

    #[tokio::test]
    async fn orca_gets_no_host_and_no_token_without_its_verified_app() {
        for (here, message) in [
            (
                OrcaHere::Missing,
                "Orca is not installed. Install it first.",
            ),
            (
                OrcaHere::BadSignature,
                "Could not verify the Orca app. Install it again from its official download.",
            ),
        ] {
            let (server, base) = cmux_server(
                serde_json::json!({"instabox-bridge": "orca", "instabox-ades": "orca"}),
            )
            .await;
            let o = orca_core(&base, here);
            o.core.refresh(false).await;
            let e = o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap_err();
            assert_eq!(e.message, message);
            assert!(o.opened.lock().unwrap().is_empty(), "nothing started");
            let r = requests(&server).await;
            assert!(!r.iter().any(|x| x.ends_with("/ssh-tokens")), "{r:?}");
            assert!(
                !o.home.path().join(".ssh").exists(),
                "no SSH config written"
            );
        }
    }

    #[tokio::test]
    async fn deleting_a_sandbox_removes_its_orca_host_only() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "orca", "instabox-ades": "orca"}))
                .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/machines/m1"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "id": "op9", "machineId": "m1", "type": "delete", "state": "succeeded",
                "machine": null
            })))
            .mount(&server)
            .await;
        let o = orca_core(&base, OrcaHere::Real);
        o.core.refresh(false).await;
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        // Another sandbox's host, and a block of the user's own.
        ssh_config::write_host(o.home.path(), "m2", "web", &ssh_token(), Some(7)).unwrap();
        let path = ssh_config::hosts_path(o.home.path());
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str("\nHost mine\n  User me\n");
        std::fs::write(&path, text).unwrap();
        o.core.delete("m1").await.unwrap();
        let hosts = hosts_of(o.home.path());
        assert!(!hosts.contains("instabox-dev-1"), "{hosts}");
        assert!(hosts.contains("Host instabox-web\n"), "{hosts}");
        assert!(hosts.contains("Host mine\n  User me\n"), "{hosts}");
    }

    #[tokio::test]
    async fn a_new_ordinary_token_leaves_the_orca_host_and_a_new_background_one_rewrites_it() {
        let (_server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "orca", "instabox-ades": "orca"}))
                .await;
        let home = tempfile::tempdir().unwrap();
        // The store the app uses: the keychain, wrapped to keep the hosts in step.
        let store = ssh_config::SyncedStore::new(
            MemorySshStore::default(),
            home.path().to_path_buf(),
            Some(7),
        );
        let soon = chrono::Duration::hours(2);
        let old = token_left("ibssh_old", soon);
        let bg = token_left("ibssh_bg", soon);
        ssh_config::write_host(home.path(), "m1", "dev 1", &bg, Some(7)).unwrap();
        store.save("m1", Kind::Ordinary, &old).unwrap();
        store.save("m1", Kind::Background, &bg).unwrap();
        let o = orca_core(&base, OrcaHere::Real);
        let client = o.core.client().unwrap();
        // The SSH command or an agent sign-in asks for a token, and the stored one runs out soon.
        let open = &crate::gate::Open;
        let t = ssh::token(&client, &store, "m1", Kind::Ordinary, open)
            .await
            .unwrap();
        assert_eq!((t.token.as_str(), t.background), ("ibssh_new", false));
        let hosts = hosts_of(home.path());
        assert!(hosts.contains("  User ibssh_bg\n"), "{hosts}");
        assert!(!hosts.contains("ibssh_new"), "{hosts}");
        // A new background token, as Open in Orca or the renewal makes, goes into the host.
        let t = ssh::token(&client, &store, "m1", Kind::Background, open)
            .await
            .unwrap();
        assert_eq!((t.token.as_str(), t.background), ("ibssh_new", true));
        let hosts = hosts_of(home.path());
        assert!(hosts.contains("Host instabox-dev-1\n"), "{hosts}");
        assert!(hosts.contains("  User ibssh_new\n"), "{hosts}");
        assert!(!hosts.contains("ibssh_bg"), "{hosts}");
    }

    /// Account 8's host of a sandbox it shares with account 7 stays in the shared hosts file
    /// while 7 is signed in. When 7 opens that sandbox in cmux, the new background token is
    /// 7's: it is stored, and cmux gets it, but 8's host keeps 8's token and account byte for
    /// byte. A host of 7's own takes the token, as before.
    #[tokio::test]
    async fn a_background_token_never_goes_into_another_account_s_host() {
        let md = serde_json::json!({"instabox-bridge": "cmux", "instabox-ades": "cmux"});
        for (owner, rewritten) in [(8, false), (7, true)] {
            let (_server, base) = cmux_server(md.clone()).await;
            let apps = tempfile::tempdir().unwrap();
            let cmux = ade::cmux::test_bundle(apps.path(), ade::cmux::BUNDLE_ID, "0.64.25", false);
            let home = tempfile::tempdir().unwrap();
            let ssh = Arc::new(MemorySshStore::default());
            let (core, opened) = recording_core(
                base.clone(),
                Arc::new(MemoryKeyStore::default()),
                ssh.clone(),
                home.path().to_path_buf(),
            );
            let found = cmux.clone();
            let core = Arc::new(core.with_apps(
                Arc::new(move |ade| (ade == Ade::Cmux).then(|| found.clone())),
                Arc::new(|ade, path| ade == Ade::Cmux && ade::cmux::verify_with(path, |_| true)),
            ));
            sign_in_as(&core, &base, 7);
            let theirs = token_left("ibssh_theirs", chrono::Duration::days(20));
            ssh_config::write_host(home.path(), "m1", "dev 1", &theirs, Some(owner)).unwrap();
            let before = hosts_of(home.path());
            core.refresh(false).await;
            core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
            assert_eq!(opened.lock().unwrap().len(), 1, "cmux opened");
            let stored = ssh.load("m1", Kind::Background).unwrap().unwrap();
            assert_eq!(stored.token, "ibssh_new", "{owner}");
            let after = hosts_of(home.path());
            if rewritten {
                // The new login (user and port) is 7's, and the host still names 7.
                assert!(after.contains("  User ibssh_new\n"), "{after}");
                assert!(after.ends_with("  # instabox-account 7\n"), "{after}");
                assert_ne!(after, before);
            } else {
                assert_eq!(after, before, "account {owner}'s host, byte for byte");
            }
        }
    }

    // ---- Orca: renewing the hosts' tokens ----

    /// A background token of `m1` named `token` with `left` until it runs out.
    fn token_left(token: &str, left: chrono::Duration) -> crate::api::SshToken {
        crate::api::SshToken {
            token: token.into(),
            command: format!("ssh {token}@ssh.example.test"),
            expires_at: Some(Utc::now() + left),
            background: true,
            ..ssh_token()
        }
    }

    /// Writes the host of `id` with `t` and keeps `t` as the core's background token.
    fn host_with(o: &OrcaCore, id: &str, t: &crate::api::SshToken) {
        ssh_config::write_host(o.home.path(), id, "dev 1", t, Some(7)).unwrap();
        o.core.ssh.save(id, Kind::Background, t).unwrap();
    }

    fn token_requests(r: &[String]) -> usize {
        r.iter().filter(|x| x.ends_with("/ssh-tokens")).count()
    }

    #[tokio::test]
    async fn a_host_token_with_under_7_days_left_is_renewed_and_its_user_rewritten() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        let old = token_left(
            "ibssh_old",
            chrono::Duration::days(7) - chrono::Duration::hours(1),
        );
        host_with(&o, "m1", &old);
        o.core.renew_ssh_hosts(None).await;
        let hosts = hosts_of(o.home.path());
        assert!(hosts.contains("  User ibssh_new\n"), "{hosts}");
        assert!(!hosts.contains("ibssh_old"), "{hosts}");
        let kept = o.core.ssh.load("m1", Kind::Background).unwrap().unwrap();
        assert_eq!((kept.token.as_str(), kept.background), ("ibssh_new", true));
        assert_eq!(o.core.ssh.load("m1", Kind::Ordinary).unwrap(), None);
        let r = requests(&server).await;
        assert_eq!(token_requests(&r), 1, "{r:?}");
        // A token is an API call only: the sandbox is not read, woken or run on.
        assert_eq!(r, ["POST /v1/machines/m1/ssh-tokens"], "{r:?}");
        assert_eq!(o.core.state().error, None);
        // The new token has 30 days: the next pass leaves it alone.
        o.core.renew_ssh_hosts(None).await;
        assert_eq!(token_requests(&requests(&server).await), 1);
    }

    #[tokio::test]
    async fn a_host_token_with_7_days_or_more_left_is_left_alone() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        let kept = token_left(
            "ibssh_kept",
            chrono::Duration::days(7) + chrono::Duration::hours(1),
        );
        host_with(&o, "m1", &kept);
        let before = hosts_of(o.home.path());
        o.core.renew_ssh_hosts(None).await;
        assert_eq!(hosts_of(o.home.path()), before);
        assert!(requests(&server).await.is_empty());
    }

    #[tokio::test]
    async fn a_host_whose_token_is_missing_gets_a_new_one() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        // The host is there, the keychain lost the token.
        let gone = token_left("ibssh_lost", chrono::Duration::days(20));
        ssh_config::write_host(o.home.path(), "m1", "dev 1", &gone, Some(7)).unwrap();
        o.core.renew_ssh_hosts(None).await;
        assert!(hosts_of(o.home.path()).contains("  User ibssh_new\n"));
        assert_eq!(token_requests(&requests(&server).await), 1);
    }

    #[tokio::test]
    async fn a_sandbox_without_a_host_gets_no_renewal() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        // Tokens about to run out, with no host: the SSH command renews the ordinary one, and
        // Open the background one, when they need it.
        let old = token_left("ibssh_old", chrono::Duration::hours(30));
        for kind in [Kind::Ordinary, Kind::Background] {
            o.core.ssh.save("m1", kind, &old).unwrap();
        }
        o.core.renew_ssh_hosts(None).await;
        assert!(requests(&server).await.is_empty());
        for kind in [Kind::Ordinary, Kind::Background] {
            let stored = o.core.ssh.load("m1", kind).unwrap().unwrap();
            assert_eq!(stored.token, "ibssh_old");
        }
        assert!(!o.home.path().join(".ssh").exists());
    }

    #[tokio::test]
    async fn no_renewal_while_signed_out() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        let old = token_left("ibssh_old", chrono::Duration::days(1));
        host_with(&o, "m1", &old);
        let before = hosts_of(o.home.path());
        // Signed out without the store's sign-out, so the host is still there to tempt it.
        o.core.update(Inner::clear_test_clients);
        o.core.renew_ssh_hosts(None).await;
        assert_eq!(hosts_of(o.home.path()), before);
        assert!(requests(&server).await.is_empty());
    }

    #[tokio::test]
    async fn no_renewal_lands_after_an_account_change() {
        let (_server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        host_with(
            &o,
            "m1",
            &token_left("ibssh_old", chrono::Duration::days(1)),
        );
        let b = base.clone();
        at_step(&o.core, "renew", move |c| sign_in_as(c, &b, 8));
        let before = o.core.account();
        o.core.renew_ssh_hosts(None).await;
        assert_ne!(
            o.core.account(),
            before,
            "the switch happened during the pass"
        );
        // The old account's pass wrote nothing after the change, and the new account leaves the
        // old account's host as it was: it is not the new account's.
        let hosts = hosts_of(o.home.path());
        assert!(!hosts.contains("ibssh_new"), "{hosts}");
        assert!(hosts.contains("Host instabox-dev-1\n"), "{hosts}");
        assert!(hosts.contains("  User ibssh_old\n"), "{hosts}");
        assert_eq!(o.core.ssh.load("m1", Kind::Background).unwrap(), None);
    }

    #[tokio::test]
    async fn a_failed_renewal_shows_no_error_and_runs_again_on_the_next_pass() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) = cmux_server(serde_json::json!({})).await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/ssh-tokens"))
            .respond_with(ResponseTemplate::new(500))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        let o = orca_core(&base, OrcaHere::Real);
        let old = token_left("ibssh_old", chrono::Duration::days(2));
        host_with(&o, "m1", &old);
        let before = hosts_of(o.home.path());
        o.core.renew_ssh_hosts(None).await;
        assert_eq!(
            hosts_of(o.home.path()),
            before,
            "the host keeps the old token"
        );
        assert_eq!(
            o.core.state().error,
            None,
            "a background renewal shows nothing"
        );
        o.core.renew_ssh_hosts(None).await;
        assert!(hosts_of(o.home.path()).contains("  User ibssh_new\n"));
        assert_eq!(token_requests(&requests(&server).await), 2);
    }

    #[tokio::test]
    async fn a_sandbox_the_api_no_longer_has_loses_its_host() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        // m9 is gone: the mock answers 404 for its token and for the sandbox.
        host_with(
            &o,
            "m9",
            &token_left("ibssh_old9", chrono::Duration::days(1)),
        );
        host_with(
            &o,
            "m1",
            &token_left("ibssh_old", chrono::Duration::days(1)),
        );
        o.core.renew_ssh_hosts(None).await;
        let hosts = hosts_of(o.home.path());
        assert!(!hosts.contains("instabox-sandbox m9"), "{hosts}");
        assert!(hosts.contains("# instabox-sandbox m1\n"), "{hosts}");
        assert!(hosts.contains("  User ibssh_new\n"), "{hosts}");
        let r = requests(&server).await;
        assert!(r.contains(&"GET /v1/machines/m9".to_string()), "{r:?}");
        assert_eq!(o.core.state().error, None);
    }

    #[tokio::test]
    async fn a_token_404_alone_keeps_the_host() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) = cmux_server(serde_json::json!({})).await;
        // The token call fails with 404, but the sandbox is still there.
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/ssh-tokens"))
            .respond_with(ResponseTemplate::new(404))
            .with_priority(1)
            .mount(&server)
            .await;
        let o = orca_core(&base, OrcaHere::Real);
        host_with(
            &o,
            "m1",
            &token_left("ibssh_old", chrono::Duration::days(1)),
        );
        let before = hosts_of(o.home.path());
        o.core.renew_ssh_hosts(None).await;
        assert_eq!(hosts_of(o.home.path()), before);
    }

    #[tokio::test]
    async fn one_renewal_pass_at_a_time() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        host_with(
            &o,
            "m1",
            &token_left("ibssh_old", chrono::Duration::days(1)),
        );
        o.core
            .renewing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        o.core.renew_ssh_hosts(None).await;
        assert!(
            requests(&server).await.is_empty(),
            "another pass is running"
        );
        o.core
            .renewing
            .store(false, std::sync::atomic::Ordering::SeqCst);
        o.core.renew_ssh_hosts(None).await;
        assert_eq!(token_requests(&requests(&server).await), 1);
        assert!(
            !o.core.renewing.load(std::sync::atomic::Ordering::SeqCst),
            "a finished pass lets the next one run"
        );
    }

    #[tokio::test]
    async fn a_full_refresh_renews_the_host_tokens_and_a_poll_does_not() {
        let (_server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        host_with(
            &o,
            "m1",
            &token_left("ibssh_old", chrono::Duration::days(1)),
        );
        o.core.refresh_and_sync(false).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(hosts_of(o.home.path()).contains("  User ibssh_old\n"));
        o.core.refresh_and_sync(true).await;
        let deadline = Instant::now() + Duration::from_secs(5);
        while !hosts_of(o.home.path()).contains("  User ibssh_new\n") {
            assert!(Instant::now() < deadline, "{}", hosts_of(o.home.path()));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    // ---- the app is checked before the sandbox is touched ----

    #[tokio::test]
    async fn orca_install_checks_the_app_before_it_wakes_creates_or_marks() {
        for (here, message) in [
            (
                OrcaHere::Missing,
                "Orca is not installed. Install it first.",
            ),
            (
                OrcaHere::BadSignature,
                "Could not verify the Orca app. Install it again from its official download.",
            ),
        ] {
            let (server, base) = cmux_server(serde_json::json!({})).await;
            let o = orca_core(&base, here);
            // A version found earlier, from an app that is gone or replaced since.
            o.core
                .update(|i| i.state.set_desktop(Ade::Orca, Some("1.4.269".into())));
            let e = o
                .core
                .connect_sandbox("m1", Some(Ade::Orca))
                .await
                .unwrap_err();
            assert_eq!(e.message, message);
            let e = o
                .core
                .create_sandbox(CreateArgs {
                    name: "dev 1".into(),
                    snapshot_id: None,
                    vcpus: 2,
                    mem_mib: 4096,
                    auto_suspend_after_seconds: Some(1800),
                    ade: Some(Ade::Orca),
                    account_id: None,
                    org_id: None,
                })
                .await
                .unwrap_err();
            assert_eq!(e.message, message);
            // Open on a sandbox without Orca goes through the same check.
            let e = o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap_err();
            assert_eq!(e.message, message);
            let r = requests(&server).await;
            assert!(
                r.is_empty(),
                "nothing read, woken, created or marked: {r:?}"
            );
            assert_eq!(o.core.state().progress, None);
            assert!(o.opened.lock().unwrap().is_empty());
            assert!(!o.home.path().join(".ssh").exists());
        }
    }

    #[tokio::test]
    async fn cmux_install_checks_the_app_before_it_wakes_or_marks() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let CmuxCore {
            core,
            opened,
            app: _,
            _dir,
        } = cmux_core(
            &base,
            Arc::new(MemorySshStore::default()),
            CmuxHere::BadSignature,
        );
        core.update(|i| i.state.set_desktop(Ade::Cmux, Some("0.64.25".into())));
        let e = core
            .connect_sandbox("m1", Some(Ade::Cmux))
            .await
            .unwrap_err();
        assert_eq!(
            e.message,
            "Could not verify the cmux app. Install it again from its official download."
        );
        let r = requests(&server).await;
        assert!(r.is_empty(), "no prep, no mark: {r:?}");
        assert!(opened.lock().unwrap().is_empty());
    }

    // ---- Paseo: an SSH host the user adds by its address, to a daemon InstaADE runs ----

    /// A signed-in core like `orca_core`, with a Paseo.app as `here` says, Paseo 0.17.4 found
    /// earlier, and a clipboard that records what was copied (or refuses every copy, as there
    /// is no clipboard on Windows yet).
    struct PaseoCore {
        core: Arc<Core>,
        opened: Arc<Mutex<Vec<String>>>,
        copied: Arc<Mutex<Vec<String>>>,
        /// Every error the state showed, on the error line or its progress, in order.
        shown: Arc<Mutex<Vec<ErrorView>>>,
        app: PathBuf,
        home: tempfile::TempDir,
        _dir: tempfile::TempDir,
    }

    /// A clipboard that takes nothing.
    struct NoClipboard;

    impl crate::clipboard::Clipboard for NoClipboard {
        fn read(&self) -> Option<String> {
            None
        }
        fn write(&self, _: &str) -> Result<(), String> {
            Err("Copying to the clipboard is only on macOS for now".to_string())
        }
    }

    fn paseo_core(base: &Url, here: OrcaHere, clipboard: bool) -> PaseoCore {
        let dir = tempfile::tempdir().unwrap();
        let app = ade::paseo::test_bundle(dir.path(), ade::paseo::BUNDLE_ID, "0.17.4");
        let home = tempfile::tempdir().unwrap();
        let (mut core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            home.path().to_path_buf(),
        );
        let shown = Arc::new(Mutex::new(Vec::<ErrorView>::new()));
        core.emit = errors_into(shown.clone());
        let copied = Arc::new(Mutex::new(Vec::<String>::new()));
        let board: Arc<dyn crate::clipboard::Clipboard> = if clipboard {
            Arc::new(RecordingClipboard(copied.clone()))
        } else {
            Arc::new(NoClipboard)
        };
        let found = app.clone();
        let core = Arc::new(
            core.with_apps(
                Arc::new(move |ade| {
                    (here != OrcaHere::Missing && ade == Ade::Paseo).then(|| found.clone())
                }),
                Arc::new(move |ade, path| {
                    ade == Ade::Paseo
                        && ade::paseo::verify_with(path, |_| here != OrcaHere::BadSignature)
                }),
            )
            .with_clipboard(SecretClipboard::new(
                board,
                Arc::new(|_| Box::pin(std::future::pending())),
            )),
        );
        sign_in_as(&core, base, 7);
        core.update(|i| i.state.set_desktop(Ade::Paseo, Some("0.17.4".into())));
        PaseoCore {
            core,
            opened,
            copied,
            shown,
            app,
            home,
            _dir: dir,
        }
    }

    /// The next step a Paseo connect or open leaves on sandbox `id`: Paseo adds the host by
    /// its address.
    fn paseo_step(id: &str) -> NextStepView {
        host_step(id, Ade::Paseo, Some("ssh://instabox-dev-1"))
    }

    /// The commands the sandbox ran.
    async fn exec_cmds(server: &wiremock::MockServer) -> Vec<String> {
        received(server)
            .await
            .iter()
            .filter(|r| r.url.path().ends_with("/exec"))
            .map(|r| {
                let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                body["cmd"].as_str().unwrap().to_string()
            })
            .collect()
    }

    #[tokio::test]
    async fn installing_paseo_sets_up_its_daemon_then_writes_the_host_and_copies_its_address() {
        let (server, base) = cmux_server(serde_json::json!({"instabox-bridge": "t3"})).await;
        let p = paseo_core(&base, OrcaHere::Real, true);
        p.core.refresh(false).await;
        p.core.open_in_ade("m1", Some(Ade::Paseo)).await.unwrap();
        assert_eq!(p.core.state().next_steps, [paseo_step("m1")]);
        // The setup at the desktop's version, then the mark, then the host and the app.
        assert_eq!(
            exec_cmds(&server).await,
            [ade::paseo::setup_script("0.17.4")]
        );
        let r = requests(&server).await;
        let exec = r.iter().position(|x| x.ends_with("/exec")).unwrap();
        let patch = r.iter().position(|x| x.starts_with("PATCH")).unwrap();
        let token = r.iter().position(|x| x.ends_with("/ssh-tokens")).unwrap();
        assert!(exec < patch && patch < token, "{r:?}");
        let reqs = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(
            &reqs
                .iter()
                .find(|r| r.method.as_str() == "PATCH")
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(body["metadata"]["instabox-bridge"], "t3");
        assert_eq!(body["metadata"]["instabox-ades"], "t3,paseo");
        assert!(
            hosts_of(p.home.path()).contains(
                "# instabox-sandbox m1\nHost instabox-dev-1\n  HostName ssh.example.test\n  \
                 Port 2222\n  User ibssh_new\n"
            ),
            "{}",
            hosts_of(p.home.path())
        );
        // The address holds no token: ssh takes the login from the host.
        assert_eq!(*p.copied.lock().unwrap(), ["ssh://instabox-dev-1"]);
        assert_eq!(*p.opened.lock().unwrap(), [p.app.display().to_string()]);
        let s = p.core.state();
        assert_eq!((s.progress, s.error), (None, None));
        // Paseo pairs nothing, so the sandbox does not join the T3 pairings from here.
        assert!(!p.core.lock().data().connected.contains("m1"));
    }

    #[tokio::test]
    async fn open_in_paseo_installs_only_the_probe_and_copies_the_address_again() {
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "paseo", "instabox-ades": "paseo"}))
                .await;
        let p = paseo_core(&base, OrcaHere::Real, true);
        p.core.refresh(false).await;
        for _ in 0..2 {
            p.core.open_in_ade("m1", Some(Ade::Paseo)).await.unwrap();
            assert_eq!(p.core.state().next_steps, [paseo_step("m1")]);
        }
        p.core.probes_settled().await;
        // The daemon runs already: no setup, only the probe, once.
        assert_eq!(exec_cmds(&server).await, [ade::paseo::OPEN_PROBE.script()]);
        let r = requests(&server).await;
        assert!(!r.iter().any(|x| x.starts_with("PATCH")), "{r:?}");
        assert_eq!(r.iter().filter(|x| x.ends_with("/ssh-tokens")).count(), 1);
        assert!(hosts_of(p.home.path()).contains("Host instabox-dev-1\n"));
        assert_eq!(
            *p.copied.lock().unwrap(),
            ["ssh://instabox-dev-1", "ssh://instabox-dev-1"]
        );
        assert_eq!(p.opened.lock().unwrap().len(), 2);
    }

    /// The user added the host in Paseo and clicked Done. Paseo keeps the host and connects to
    /// it by itself, also after the sandbox slept, so after a restart of InstaADE an Open of
    /// the sandbox shows the step no more: the settings keep the Done.
    #[tokio::test]
    async fn done_on_paseos_step_lasts_across_a_restart() {
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "paseo", "instabox-ades": "paseo"}))
                .await;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("settings.json");
        let start = || {
            let p = paseo_core(&base, OrcaHere::Real, true);
            p.core
                .set_settings(Arc::new(crate::settings::FileSettings::new(file.clone())));
            p
        };
        let p = start();
        p.core.refresh(false).await;
        p.core.open_in_ade("m1", Some(Ade::Paseo)).await.unwrap();
        assert_eq!(p.core.state().next_steps, [paseo_step("m1")]);
        p.core.done_next_step("m1", Ade::Paseo).await.unwrap();
        p.core.probes_settled().await;
        let saved = || -> serde_json::Value {
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap()
        };
        assert_eq!(
            saved(),
            serde_json::json!({"stepsDone": {"7": {"paseo": ["m1"]}}})
        );

        // A restart: the full refresh reads the Done back. It also reads the ADEs on this
        // computer, so Paseo's version is set again: Reconnect reads the one set here, never
        // this computer's.
        let again = start();
        again.core.refresh_and_find_gone(true).await;
        again
            .core
            .update(|i| i.state.set_desktop(Ade::Paseo, Some("0.17.4".into())));
        again
            .core
            .open_in_ade("m1", Some(Ade::Paseo))
            .await
            .unwrap();
        assert!(
            again.core.state().next_steps.is_empty(),
            "Paseo has the host"
        );
        assert_eq!(
            *again.opened.lock().unwrap(),
            [again.app.display().to_string()],
            "Paseo still opens"
        );
        // Reconnect still says again what to do in Paseo.
        again
            .core
            .connect_sandbox("m1", Some(Ade::Paseo))
            .await
            .unwrap();
        assert_eq!(again.core.state().next_steps, [paseo_step("m1")]);
        let setups: Vec<String> = exec_cmds(&server)
            .await
            .into_iter()
            .filter(|c| c.contains("npm install -g"))
            .collect();
        assert_eq!(setups, [ade::paseo::setup_script("0.17.4")]);
        again.core.probes_settled().await;

        // Another restart, with no Done on the step Reconnect showed: Open shows it again.
        let third = start();
        third.core.refresh_and_find_gone(true).await;
        third
            .core
            .open_in_ade("m1", Some(Ade::Paseo))
            .await
            .unwrap();
        assert_eq!(third.core.state().next_steps, [paseo_step("m1")]);
        third.core.probes_settled().await;
        // Reconnect took the saved Done off.
        assert_eq!(saved(), serde_json::json!({}));
    }

    /// A save writes this run's Done as it is when the save's turn comes, one save at a time.
    /// So the settings end as the last change left them, also when the user clicks Done on the
    /// step a Reconnect showed while the Reconnect's save still waits. And a full refresh after
    /// the first one never brings back a Done that this run took off before its save.
    #[tokio::test]
    async fn the_saved_done_ends_as_this_runs_last_change() {
        let (_server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "paseo", "instabox-ades": "paseo"}))
                .await;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("settings.json");
        let p = paseo_core(&base, OrcaHere::Real, true);
        p.core
            .set_settings(Arc::new(crate::settings::FileSettings::new(file.clone())));
        // The first full refresh reads the saved Dones in: none yet.
        p.core.refresh_and_find_gone(true).await;
        let account = p.core.account();
        let key = ("m1".to_string(), Ade::Paseo);
        let saved = || -> serde_json::Value {
            std::fs::read_to_string(&file)
                .map_or(serde_json::json!({}), |t| serde_json::from_str(&t).unwrap())
        };
        let done = serde_json::json!({"stepsDone": {"7": {"paseo": ["m1"]}}});
        let set_done = |on: bool| {
            p.core.update(|i| {
                if on {
                    i.data_mut().steps_done.insert(key.clone());
                } else {
                    i.data_mut().steps_done.remove(&key);
                }
            })
        };
        let save = || {
            let core = p.core.clone();
            tokio::spawn(async move { core.save_step_done(account, "m1", Ade::Paseo).await })
        };

        // A Reconnect showed the step, and its save waits. The user clicks Done on the step.
        let turn = p.core.steps_saving.lock().await;
        set_done(false);
        let reconnect = save();
        set_done(true);
        let clicked = save();
        drop(turn);
        reconnect.await.unwrap().unwrap();
        clicked.await.unwrap().unwrap();
        assert_eq!(saved(), done);

        // Another Reconnect shows the step: a full refresh before its save keeps the Done off.
        set_done(false);
        p.core.refresh_and_find_gone(true).await;
        assert!(!p.core.lock().data().steps_done.contains(&key));
        save().await.unwrap().unwrap();
        assert_eq!(saved(), serde_json::json!({}));
    }

    /// The probe hash Open recorded for sandbox m1 in Paseo.
    fn open_probe_of(p: &PaseoCore) -> Option<String> {
        p.core
            .lock()
            .data()
            .open_probes
            .get(&("m1".to_string(), Ade::Paseo))
            .cloned()
    }

    #[tokio::test]
    async fn opening_paseo_installs_its_probe_once_per_sandbox_and_probe_hash() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "paseo", "instabox-ades": "paseo"}))
                .await;
        let p = paseo_core(&base, OrcaHere::Real, true);
        p.core.refresh(false).await;
        let probe = ade::paseo::OPEN_PROBE;
        // The first Open installs it, and records its hash only once that succeeded.
        assert_eq!(open_probe_of(&p), None);
        p.core.open_in_ade("m1", Some(Ade::Paseo)).await.unwrap();
        p.core.probes_settled().await;
        assert_eq!(exec_cmds(&server).await, [probe.script()]);
        assert_eq!(open_probe_of(&p), Some(probe.hash()));
        // The same hash: nothing runs.
        p.core.open_in_ade("m1", Some(Ade::Paseo)).await.unwrap();
        p.core.probes_settled().await;
        assert_eq!(exec_cmds(&server).await.len(), 1);
        // An older probe on record (an earlier build's): this Open installs it again.
        p.core.update(|i| {
            i.data_mut()
                .open_probes
                .insert(("m1".into(), Ade::Paseo), "0000000000000000".into())
        });
        p.core.open_in_ade("m1", Some(Ade::Paseo)).await.unwrap();
        p.core.probes_settled().await;
        assert_eq!(exec_cmds(&server).await, [probe.script(), probe.script()]);
        assert_eq!(open_probe_of(&p), Some(probe.hash()));
        // A deleted sandbox loses its record.
        Mock::given(method("DELETE"))
            .and(path("/v1/machines/m1"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "id": "op9", "machineId": "m1", "type": "delete", "state": "succeeded",
                "machine": null
            })))
            .mount(&server)
            .await;
        p.core.delete("m1").await.unwrap();
        assert_eq!(open_probe_of(&p), None);
    }

    #[tokio::test]
    async fn a_probe_install_that_fails_or_hangs_neither_slows_nor_fails_open_and_records_nothing()
    {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "paseo", "instabox-ades": "paseo"}))
                .await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/exec"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!(
                        {"stdout": "", "stderr": "sudo: a password is required", "exitCode": 1}
                    ))
                    .set_delay(Duration::from_secs(3)),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        let p = paseo_core(&base, OrcaHere::Real, true);
        p.core.refresh(false).await;
        let start = Instant::now();
        p.core.open_in_ade("m1", Some(Ade::Paseo)).await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(2), "Open waited");
        assert_eq!(p.core.state().next_steps, [paseo_step("m1")]);
        assert_eq!(*p.opened.lock().unwrap(), [p.app.display().to_string()]);
        p.core.probes_settled().await;
        let s = p.core.state();
        assert_eq!((s.error, s.progress), (None, None), "the user sees nothing");
        assert_eq!(open_probe_of(&p), None);
        let logs = p.core.logs.lock().unwrap().clone();
        assert!(
            logs.contains(
                &"Paseo: could not install its idle probe on sandbox m1: exit 1: sudo: a \
                  password is required"
                    .to_string()
            ),
            "{logs:?}"
        );
        // Nothing on record: the next Open tries again.
        p.core.open_in_ade("m1", Some(Ade::Paseo)).await.unwrap();
        p.core.probes_settled().await;
        assert_eq!(exec_cmds(&server).await.len(), 2);
    }

    #[tokio::test]
    async fn no_probe_install_runs_beside_a_setup_of_the_same_sandbox_or_another_install() {
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "paseo", "instabox-ades": "paseo"}))
                .await;
        let p = paseo_core(&base, OrcaHere::Real, true);
        p.core.refresh(false).await;
        let account = p.core.account();
        let setup = |id: &str, error: Option<ErrorView>| ProgressView {
            kind: "connect".into(),
            step: "installing".into(),
            machine_id: Some(id.into()),
            ade: Some(Ade::Paseo),
            error,
        };
        // A setup of this sandbox runs: it installs the probe itself.
        p.core
            .update(|i| i.state.progress = Some(setup("m1", None)));
        p.core.refresh_probe(Ade::Paseo, "m1", account);
        p.core.probes_settled().await;
        assert!(exec_cmds(&server).await.is_empty());
        // A failed setup, or one of another sandbox, runs no longer.
        for progress in [setup("m1", Some(ErrorView::other("x"))), setup("m2", None)] {
            p.core.update(|i| {
                i.state.progress = Some(progress);
                i.data_mut().open_probes.clear();
            });
            p.core.refresh_probe(Ade::Paseo, "m1", account);
            p.core.probes_settled().await;
        }
        assert_eq!(exec_cmds(&server).await.len(), 2);
        // One install at a time per sandbox and ADE.
        p.core.update(|i| i.data_mut().open_probes.clear());
        p.core
            .probing
            .lock()
            .unwrap()
            .insert(("m1".into(), Ade::Paseo));
        p.core.refresh_probe(Ade::Paseo, "m1", account);
        p.core.probes_settled().await;
        assert_eq!(exec_cmds(&server).await.len(), 2);
        // An ADE with no probe for Open, or another account's flow, runs nothing.
        p.core.probing.lock().unwrap().clear();
        p.core.refresh_probe(Ade::Cmux, "m1", account);
        p.core.refresh_probe(Ade::Paseo, "m1", account + 1);
        p.core.probes_settled().await;
        assert_eq!(exec_cmds(&server).await.len(), 2);
    }

    /// How many Claude Code marks (`is_onboarding`) `server` got.
    async fn onboarding_execs(server: &wiremock::MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| is_onboarding(r))
            .count()
    }

    /// Answers the Claude Code mark with the exit code and the delay `answer` holds when it
    /// arrives.
    async fn answer_onboarding(server: &wiremock::MockServer, answer: Arc<Mutex<(i32, Duration)>>) {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/exec"))
            .and(body_string_contains("hasCompletedOnboarding"))
            .respond_with(move |_: &wiremock::Request| {
                let (code, delay) = *answer.lock().unwrap();
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!(
                        {"stdout": "", "stderr": "boom", "exitCode": code}
                    ))
                    .set_delay(delay)
            })
            .with_priority(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn opening_cmux_marks_claude_codes_first_run_setup_done_once_per_sandbox() {
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "t3", "instabox-ades": "t3,cmux"}))
                .await;
        let c = cmux_core(&base, Arc::new(MemorySshStore::default()), CmuxHere::Real);
        c.core.refresh(false).await;
        c.core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        c.core.probes_settled().await;
        // One exec in the background, which checks the sign-in on the sandbox itself.
        assert_eq!(onboarding_execs(&server).await, 1);
        // Done: the next Open sends none while the app runs.
        c.core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        c.core.probes_settled().await;
        assert_eq!(onboarding_execs(&server).await, 1);
        assert!(c.core.logs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn only_an_ade_whose_agents_run_in_a_terminal_marks_claude_codes_first_run_setup() {
        // Orca and Paseo both open through an SSH host, but Paseo's daemon runs the agents.
        let (server, base) = cmux_server(
            serde_json::json!({"instabox-bridge": "orca", "instabox-ades": "orca,paseo"}),
        )
        .await;
        let p = paseo_core(&base, OrcaHere::Real, true);
        p.core.refresh(false).await;
        p.core.open_in_ade("m1", Some(Ade::Paseo)).await.unwrap();
        p.core.probes_settled().await;
        assert_eq!(onboarding_execs(&server).await, 0);
        let o = orca_core(&base, OrcaHere::Real);
        o.core.refresh(false).await;
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        o.core.probes_settled().await;
        assert_eq!(onboarding_execs(&server).await, 1);
    }

    #[tokio::test]
    async fn the_claude_code_mark_never_slows_or_fails_open_and_runs_again_until_done() {
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "t3", "instabox-ades": "t3,cmux"}))
                .await;
        let c = cmux_core(&base, Arc::new(MemorySshStore::default()), CmuxHere::Real);
        c.core.refresh(false).await;
        // Claude Code is not signed in there: nothing changes and nothing is logged.
        let answer = Arc::new(Mutex::new((agents::CLAUDE_SIGNED_OUT, Duration::ZERO)));
        answer_onboarding(&server, answer.clone()).await;
        c.core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        c.core.probes_settled().await;
        assert_eq!(onboarding_execs(&server).await, 1);
        assert!(c.core.logs.lock().unwrap().is_empty());
        // It fails, slowly: Open neither waits nor fails, and the log says why.
        *answer.lock().unwrap() = (1, Duration::from_secs(3));
        let start = Instant::now();
        c.core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(2), "Open waited");
        assert_eq!(c.core.state().error, None);
        c.core.probes_settled().await;
        assert_eq!(onboarding_execs(&server).await, 2);
        assert_eq!(
            *c.core.logs.lock().unwrap(),
            ["Claude Code: could not mark its first-run setup done on sandbox m1: exit 1: boom"]
        );
        *answer.lock().unwrap() = (0, Duration::ZERO);
        // Both are tried again at the next Open, which marks it done.
        c.core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        c.core.probes_settled().await;
        c.core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        c.core.probes_settled().await;
        assert_eq!(onboarding_execs(&server).await, 3);
    }

    #[tokio::test]
    async fn a_new_sandbox_in_paseo_mode_gets_the_daemon_the_host_and_its_next_step() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let p = paseo_core(&base, OrcaHere::Real, true);
        p.core
            .create_sandbox(CreateArgs {
                name: "dev 1".into(),
                snapshot_id: None,
                vcpus: 2,
                mem_mib: 4096,
                auto_suspend_after_seconds: Some(1800),
                ade: Some(Ade::Paseo),
                account_id: None,
                org_id: None,
            })
            .await
            .unwrap();
        assert_eq!(p.core.state().next_steps, [paseo_step("m1")]);
        assert_eq!(
            exec_cmds(&server).await,
            [ade::paseo::setup_script("0.17.4")]
        );
        assert!(hosts_of(p.home.path()).contains("Host instabox-dev-1\n"));
        assert_eq!(*p.copied.lock().unwrap(), ["ssh://instabox-dev-1"]);
    }

    #[tokio::test]
    async fn a_copy_that_fails_is_logged_and_paseo_still_opens() {
        let (_server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "paseo", "instabox-ades": "paseo"}))
                .await;
        let p = paseo_core(&base, OrcaHere::Real, false);
        p.core.refresh(false).await;
        p.core.open_in_ade("m1", Some(Ade::Paseo)).await.unwrap();
        // The next step names the address and copies it, so the user can still add it.
        assert_eq!(p.core.state().next_steps, [paseo_step("m1")]);
        assert_eq!(*p.opened.lock().unwrap(), [p.app.display().to_string()]);
        assert_eq!(p.core.state().error, None);
        let logs = p.core.logs.lock().unwrap().clone();
        assert!(
            logs.contains(
                &"Paseo: the host address was not copied: Copying to the clipboard is only on \
                  macOS for now"
                    .to_string()
            ),
            "{logs:?}"
        );
    }

    #[tokio::test]
    async fn paseo_gets_no_setup_host_token_or_copy_without_its_verified_app() {
        for (here, message) in [
            (
                OrcaHere::Missing,
                "Paseo is not installed. Install it first.",
            ),
            (
                OrcaHere::BadSignature,
                "Could not verify the Paseo app. Install it again from its official download.",
            ),
        ] {
            for metadata in [
                serde_json::json!({}),
                serde_json::json!({"instabox-bridge": "paseo", "instabox-ades": "paseo"}),
            ] {
                let (server, base) = cmux_server(metadata).await;
                let p = paseo_core(&base, here, true);
                p.core.refresh(false).await;
                let before = requests(&server).await.len();
                let e = p
                    .core
                    .open_in_ade("m1", Some(Ade::Paseo))
                    .await
                    .unwrap_err();
                assert_eq!(e.message, message);
                let r = requests(&server).await;
                assert!(
                    !r[before..].iter().any(|x| x.ends_with("/exec")
                        || x.ends_with("/ssh-tokens")
                        || x.starts_with("PATCH")),
                    "nothing set up, marked or minted: {r:?}"
                );
                assert!(p.opened.lock().unwrap().is_empty(), "nothing started");
                assert!(p.copied.lock().unwrap().is_empty(), "nothing copied");
                assert!(
                    !p.home.path().join(".ssh").exists(),
                    "no SSH config written"
                );
            }
        }
    }

    // ---- a sandbox deleted here while a flow of it runs ----

    /// What instabox says when the sandbox goes away under an exec, as when a delete cuts it.
    const LOST: &str = "connection to the machine was lost before the command finished";

    /// instabox's answer to an exec whose sandbox went away, after `after`.
    fn lost_exec(after: Duration) -> wiremock::ResponseTemplate {
        wiremock::ResponseTemplate::new(503)
            .set_body_json(serde_json::json!({"error": {
                "code": "host_unavailable", "message": LOST, "retryable": false}}))
            .set_delay(after)
    }

    /// Answers Paseo's setup on m1 with `answer`, ahead of `cmux_server`'s success.
    async fn paseo_setup_answers(
        server: &wiremock::MockServer,
        answer: wiremock::ResponseTemplate,
    ) {
        use wiremock::Mock;
        use wiremock::matchers::{body_string_contains, method, path};
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/exec"))
            .and(body_string_contains("@getpaseo/cli@"))
            .respond_with(answer)
            .with_priority(1)
            .mount(server)
            .await;
    }

    /// The error of a delete of m1 that fails.
    const NOT_DELETED: &str = "Could not delete the sandbox";

    /// A delete of m1 whose operation ends after `after`: the sandbox is gone when
    /// `succeeds`, else the operation fails with `NOT_DELETED`.
    async fn delete_of_m1(server: &wiremock::MockServer, after: Duration, succeeds: bool) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        Mock::given(method("DELETE"))
            .and(path("/v1/machines/m1"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "id": "opd", "machineId": "m1", "type": "delete", "state": "queued"
            })))
            .mount(server)
            .await;
        let end = if succeeds {
            serde_json::json!({"id": "opd", "machineId": "m1", "type": "delete",
                "state": "succeeded", "machine": {
                    "id": "m1", "name": "dev 1", "state": "deleted",
                    "template": {"id": "agent-browser"}, "spec": {"vcpus": 2, "memMiB": 4096},
                    "metadata": {}, "orgId": "org-me"}})
        } else {
            serde_json::json!({"id": "opd", "machineId": "m1", "type": "delete",
                "state": "failed", "error": {"code": "internal", "message": NOT_DELETED}})
        };
        Mock::given(method("GET"))
            .and(path("/v1/operations/opd"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(end)
                    .set_delay(after),
            )
            .mount(server)
            .await;
    }

    /// An emitter that writes down every error the state shows, on the error line or its
    /// progress, in order.
    fn errors_into(shown: Arc<Mutex<Vec<ErrorView>>>) -> Emitter {
        Arc::new(move |s: &AppState| {
            let mut shown = shown.lock().unwrap();
            let progress = s.progress.as_ref().and_then(|p| p.error.as_ref());
            for e in [s.error.as_ref(), progress].into_iter().flatten() {
                if shown.last() != Some(e) {
                    shown.push(e.clone());
                }
            }
        })
    }

    /// Runs `flow` and, `delete_at` after it began, a delete of m1 in InstaADE, as the user
    /// clicks Delete while the flow runs. Returns the flow's result and the delete's.
    async fn flow_then_delete<F>(
        core: &Arc<Core>,
        delete_at: Duration,
        flow: F,
    ) -> (Res<()>, Res<()>)
    where
        F: std::future::Future<Output = Res<()>> + Send + 'static,
    {
        let flow = tokio::spawn(flow);
        tokio::time::sleep(delete_at).await;
        let deleted = core.delete("m1").await;
        (flow.await.unwrap(), deleted)
    }

    #[tokio::test]
    async fn deleting_a_sandbox_while_paseo_sets_it_up_shows_no_error() {
        // The setup's connection drops while the delete still runs, and after it ended.
        for (setup_ends, delete_ends) in [
            (Duration::from_millis(400), Duration::from_millis(1000)),
            (Duration::from_millis(800), Duration::ZERO),
        ] {
            let (server, base) = cmux_server(serde_json::json!({})).await;
            paseo_setup_answers(&server, lost_exec(setup_ends)).await;
            delete_of_m1(&server, delete_ends, true).await;
            let p = paseo_core(&base, OrcaHere::Real, true);
            let c = p.core.clone();
            let (install, deleted) =
                flow_then_delete(&p.core, Duration::from_millis(150), async move {
                    c.connect_sandbox("m1", Some(Ade::Paseo)).await
                })
                .await;
            assert_eq!(deleted, Ok(()));
            // The UI shows the error a command rejects with: the Install has none.
            assert_eq!(
                install,
                Ok(()),
                "setup ends {setup_ends:?}, delete ends {delete_ends:?}"
            );
            assert_eq!(*p.shown.lock().unwrap(), [], "no error showed at any time");
            let s = p.core.state();
            assert_eq!((s.error, s.progress), (None, None));
            assert_eq!(s.next_steps, []);
            assert!(p.opened.lock().unwrap().is_empty(), "Paseo did not start");
            let r = requests(&server).await;
            assert!(!r.iter().any(|x| x.starts_with("PATCH")), "no mark: {r:?}");
            assert!(p.core.lock().data().ade_error.is_none());
        }
    }

    #[tokio::test]
    async fn deleting_a_sandbox_while_cmux_preps_it_shows_no_error() {
        use wiremock::Mock;
        use wiremock::matchers::{method, path};
        // Every ADE's Install goes the same way: cmux's prep is its one exec there.
        let (server, base) = cmux_server(serde_json::json!({})).await;
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/exec"))
            .respond_with(lost_exec(Duration::from_millis(400)))
            .with_priority(1)
            .mount(&server)
            .await;
        delete_of_m1(&server, Duration::from_millis(600), true).await;
        let shown = Arc::new(Mutex::new(Vec::<ErrorView>::new()));
        let errors = shown.clone();
        let c = cmux_core_with(
            &base,
            Arc::new(MemorySshStore::default()),
            CmuxHere::Real,
            move |mut core| {
                core.emit = errors_into(errors);
                core
            },
        );
        c.core
            .update(|i| i.state.set_desktop(Ade::Cmux, Some("0.64.25".into())));
        let core = c.core.clone();
        let (install, deleted) =
            flow_then_delete(&c.core, Duration::from_millis(150), async move {
                core.connect_sandbox("m1", Some(Ade::Cmux)).await
            })
            .await;
        assert_eq!((install, deleted), (Ok(()), Ok(())));
        assert_eq!(*shown.lock().unwrap(), []);
        assert!(c.opened.lock().unwrap().is_empty(), "no link opened");
    }

    #[tokio::test]
    async fn a_new_sandbox_deleted_while_paseo_sets_it_up_shows_no_error() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        paseo_setup_answers(&server, lost_exec(Duration::from_millis(400))).await;
        delete_of_m1(&server, Duration::from_millis(600), true).await;
        let p = paseo_core(&base, OrcaHere::Real, true);
        let c = p.core.clone();
        let (create, deleted) = flow_then_delete(&p.core, Duration::from_millis(200), async move {
            c.create_sandbox(CreateArgs {
                name: "dev 1".into(),
                snapshot_id: None,
                vcpus: 2,
                mem_mib: 4096,
                auto_suspend_after_seconds: Some(1800),
                ade: Some(Ade::Paseo),
                account_id: None,
                org_id: None,
            })
            .await
        })
        .await;
        assert_eq!((create, deleted), (Ok(()), Ok(())));
        assert_eq!(*p.shown.lock().unwrap(), []);
        let s = p.core.state();
        assert_eq!((s.error, s.progress), (None, None));
    }

    #[tokio::test]
    async fn deleting_a_sandbox_while_it_opens_in_paseo_shows_no_error_and_holds_nothing() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "paseo", "instabox-ades": "paseo"}))
                .await;
        // The sandbox is gone by the time its token is asked for.
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/ssh-tokens"))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_json(serde_json::json!({"error": {
                        "code": "machine_not_found", "message": "machine not found"}}))
                    .set_delay(Duration::from_millis(400)),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        delete_of_m1(&server, Duration::ZERO, true).await;
        let p = paseo_core(&base, OrcaHere::Real, true);
        p.core.refresh(false).await;
        let c = p.core.clone();
        let (open, deleted) = flow_then_delete(&p.core, Duration::from_millis(150), async move {
            c.open_in_ade("m1", Some(Ade::Paseo)).await
        })
        .await;
        assert_eq!((open, deleted), (Ok(()), Ok(())));
        assert_eq!(*p.shown.lock().unwrap(), []);
        assert_eq!(p.core.state().error, None);
        // Nothing opened, so the popover is not held, and no probe goes to the gone sandbox.
        assert!(p.core.lock().data().open_holds.is_empty());
        assert!(p.opened.lock().unwrap().is_empty());
        p.core.probes_settled().await;
        assert_eq!(exec_cmds(&server).await, Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_delete_that_fails_leaves_the_setup_error_of_the_sandbox_it_kept() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        paseo_setup_answers(&server, lost_exec(Duration::from_millis(400))).await;
        delete_of_m1(&server, Duration::from_millis(800), false).await;
        let p = paseo_core(&base, OrcaHere::Real, true);
        let c = p.core.clone();
        let (install, deleted) =
            flow_then_delete(&p.core, Duration::from_millis(150), async move {
                c.connect_sandbox("m1", Some(Ade::Paseo)).await
            })
            .await;
        assert_eq!(deleted.unwrap_err().message, NOT_DELETED);
        // The setup's error waited for the delete, which kept the sandbox: it shows, with
        // Retry on its progress.
        assert_eq!(install.unwrap_err().message, LOST);
        let s = p.core.state();
        assert_eq!(s.error.map(|e| e.message).as_deref(), Some(LOST));
        let progress = s.progress.unwrap();
        assert_eq!(progress.machine_id.as_deref(), Some("m1"));
        assert_eq!(progress.error.map(|e| e.message).as_deref(), Some(LOST));
    }

    #[tokio::test]
    async fn a_sandbox_deleted_elsewhere_during_its_setup_shows_the_error() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) = cmux_server(serde_json::json!({})).await;
        paseo_setup_answers(&server, lost_exec(Duration::from_millis(100))).await;
        // Another device deleted it: the list no longer has it.
        Mock::given(method("GET"))
            .and(path("/v1/machines"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"machines": [], "nextCursor": null})),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        let p = paseo_core(&base, OrcaHere::Real, true);
        let e = p
            .core
            .connect_sandbox("m1", Some(Ade::Paseo))
            .await
            .unwrap_err();
        // InstaADE did not delete it, so it cannot tell the lost connection was on purpose.
        assert_eq!(e.message, LOST);
        let s = p.core.state();
        assert_eq!(s.error.map(|e| e.message).as_deref(), Some(LOST));
        // Its progress goes with it: Retry would point at a sandbox that is gone.
        assert_eq!(s.progress, None);
    }

    // ---- a host that cannot take a new token ----

    #[tokio::test]
    async fn a_host_that_cannot_take_the_new_token_is_logged_and_tried_again() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        host_with(
            &o,
            "m1",
            &token_left("ibssh_old", chrono::Duration::days(1)),
        );
        let path = ssh_config::hosts_path(o.home.path());
        let aside = path.with_extension("aside");
        let (p, a) = (path.clone(), aside.clone());
        // Right after the pass read the hosts, the file cannot be read or written.
        at_step(&o.core, "renew", move |_| {
            std::fs::rename(&p, &a).unwrap();
            std::fs::create_dir(&p).unwrap();
        });
        let logged = o.core.renew_ssh_hosts(None).await;
        assert!(
            logged
                .iter()
                .any(|l| l.contains("could not update the SSH host of sandbox m1")),
            "{logged:?}"
        );
        assert_eq!(
            o.core
                .ssh
                .load("m1", Kind::Background)
                .unwrap()
                .unwrap()
                .token,
            "ibssh_old",
            "the stored token stays behind the host"
        );
        assert_eq!(
            o.core.state().error,
            None,
            "a background renewal shows nothing"
        );
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&aside, &path).unwrap();
        assert!(hosts_of(o.home.path()).contains("  User ibssh_old\n"));
        // The next pass makes another token and writes it to the host this time.
        let logged = o.core.renew_ssh_hosts(None).await;
        assert!(logged.is_empty(), "{logged:?}");
        assert!(hosts_of(o.home.path()).contains("  User ibssh_new\n"));
        let kept = o.core.ssh.load("m1", Kind::Background).unwrap().unwrap();
        assert_eq!(kept.token, "ibssh_new");
        assert_eq!(token_requests(&requests(&server).await), 2);
    }

    #[tokio::test]
    async fn a_host_behind_the_stored_token_gets_it_without_a_new_one() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        // The store holds a token with 20 days; the host still has another one.
        o.core
            .ssh
            .save(
                "m1",
                Kind::Background,
                &token_left("ibssh_stored", chrono::Duration::days(20)),
            )
            .unwrap();
        ssh_config::write_host(
            o.home.path(),
            "m1",
            "dev 1",
            &token_left("ibssh_behind", chrono::Duration::days(20)),
            Some(7),
        )
        .unwrap();
        let logged = o.core.renew_ssh_hosts(None).await;
        assert!(logged.is_empty(), "{logged:?}");
        let hosts = hosts_of(o.home.path());
        assert!(hosts.contains("  User ibssh_stored\n"), "{hosts}");
        assert!(requests(&server).await.is_empty(), "no new token");
    }

    // ---- the background token and the ordinary one ----

    /// The body that asks for an ordinary token: the one older releases sent.
    fn ordinary_body() -> serde_json::Value {
        serde_json::json!({"name": "Instabox", "ttlSeconds": 2592000})
    }

    fn background_body() -> serde_json::Value {
        serde_json::json!({"name": "Instabox", "ttlSeconds": 2592000, "background": true})
    }

    /// The bodies of the SSH token requests `server` got, in order.
    async fn token_bodies(server: &wiremock::MockServer) -> Vec<serde_json::Value> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path().ends_with("/ssh-tokens"))
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect()
    }

    /// What an older release left for sandbox m1: its host, with the one token it kept for
    /// everything, which is now the ordinary one.
    fn older_release_host(home: &Path, store: &dyn SshTokenStore) -> crate::api::SshToken {
        let old = crate::api::SshToken {
            background: false,
            ..token_left("ibssh_old", chrono::Duration::days(20))
        };
        ssh_config::write_host(home, "m1", "dev 1", &old, Some(7)).unwrap();
        store.save("m1", Kind::Ordinary, &old).unwrap();
        old
    }

    #[tokio::test]
    async fn apps_that_stay_connected_get_the_background_token_and_logins_the_ordinary_one() {
        use wiremock::matchers::{body_json, method, path};
        use wiremock::{Mock, ResponseTemplate};
        let md = serde_json::json!({"instabox-bridge": "cmux", "instabox-ades": "cmux,orca,herdr"});
        let (server, base) = cmux_server(md).await;
        for (body, token, background) in [
            (background_body(), "ibssh_bg", true),
            (ordinary_body(), "ibssh_plain", false),
        ] {
            Mock::given(method("POST"))
                .and(path("/v1/machines/m1/ssh-tokens"))
                .and(body_json(body))
                .respond_with(ResponseTemplate::new(200).set_body_json(minted(token, background)))
                .with_priority(1)
                .mount(&server)
                .await;
        }
        let apps = tempfile::tempdir().unwrap();
        let cmux = ade::cmux::test_bundle(apps.path(), ade::cmux::BUNDLE_ID, "0.64.25", false);
        let orca = ade::orca::test_bundle(apps.path(), ade::orca::BUNDLE_ID, "1.4.269");
        let home = tempfile::tempdir().unwrap();
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            home.path().to_path_buf(),
        );
        let (c, o) = (cmux.clone(), orca.clone());
        let core = Arc::new(core.with_apps(
            Arc::new(move |ade| match ade {
                Ade::Cmux => Some(c.clone()),
                Ade::Orca => Some(o.clone()),
                Ade::Herdr => Some(PathBuf::from(HERDR_SSH)),
                _ => None,
            }),
            Arc::new(|ade, path| match ade {
                Ade::Cmux => ade::cmux::verify_with(path, |_| true),
                Ade::Orca => ade::orca::verify_with(path, |_| true),
                _ => ade.verify(path),
            }),
        ));
        sign_in_as(&core, &base, 7);
        core.update(|i| {
            i.state
                .set_desktop(Ade::Herdr, Some("OpenSSH 10.3p1".into()))
        });
        core.refresh(false).await;
        for ade in [Ade::Cmux, Ade::Orca, Ade::Herdr] {
            core.open_in_ade("m1", Some(ade)).await.unwrap();
        }
        let command = core.ssh_command("m1").await.unwrap();
        core.open_ssh("m1").await.unwrap();
        core.probes_settled().await;
        assert_eq!(
            *opened.lock().unwrap(),
            [
                format!(
                    "{} in {}",
                    CMUX_LINK.replace("user=ibssh_new", "user=ibssh_bg"),
                    cmux.display()
                ),
                orca.display().to_string(),
                HERDR_TERMINAL.replace("ibssh_new", "ibssh_plain"),
                "terminal: ssh -p 2222 ibssh_plain@ssh.example.test".to_string(),
            ]
        );
        assert_eq!(command, "ssh -p 2222 ibssh_plain@ssh.example.test");
        // Orca's host holds the background token, and the ordinary one never reaches it.
        let hosts = hosts_of(home.path());
        assert!(hosts.contains("Host instabox-dev-1\n"), "{hosts}");
        assert!(hosts.contains("  User ibssh_bg\n"), "{hosts}");
        assert!(!hosts.contains("ibssh_plain"), "{hosts}");
        // One token of each kind, each made once and then reused.
        assert_eq!(
            token_bodies(&server).await,
            [background_body(), ordinary_body()]
        );
        let logs = core.logs.lock().unwrap().clone();
        assert!(
            !logs.iter().any(|l| l.contains("ordinary token where")),
            "{logs:?}"
        );
    }

    #[tokio::test]
    async fn open_in_orca_moves_a_host_an_older_release_wrote_to_the_background_token() {
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "orca", "instabox-ades": "orca"}))
                .await;
        let o = orca_core(&base, OrcaHere::Real);
        let old = older_release_host(o.home.path(), &*o.core.ssh);
        o.core.refresh(false).await;
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        o.core.probes_settled().await;
        // The same alias, so the host Orca imported keeps working: only its login changed.
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        let hosts = hosts_of(o.home.path());
        assert_eq!(hosts.matches("# instabox-sandbox ").count(), 1, "{hosts}");
        assert!(
            hosts.contains(
                "# instabox-sandbox m1\nHost instabox-dev-1\n  HostName ssh.example.test\n  \
                 Port 2222\n  User ibssh_new\n"
            ),
            "{hosts}"
        );
        assert!(!hosts.contains("ibssh_old"), "{hosts}");
        assert_eq!(token_bodies(&server).await, [background_body()]);
        // The SSH command keeps the old token as the ordinary one: no new token, the host
        // stays as it is.
        assert_eq!(o.core.ssh_command("m1").await.unwrap(), old.command);
        assert_eq!(token_bodies(&server).await.len(), 1);
        assert_eq!(hosts_of(o.home.path()), hosts);
    }

    #[tokio::test]
    async fn open_in_paseo_moves_its_host_to_the_background_token_and_keeps_its_address() {
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "paseo", "instabox-ades": "paseo"}))
                .await;
        let p = paseo_core(&base, OrcaHere::Real, true);
        older_release_host(p.home.path(), &*p.core.ssh);
        p.core.refresh(false).await;
        p.core.open_in_ade("m1", Some(Ade::Paseo)).await.unwrap();
        p.core.probes_settled().await;
        // The address the user added in Paseo stays the same: nothing to add again.
        assert_eq!(p.core.state().next_steps, [paseo_step("m1")]);
        assert_eq!(*p.copied.lock().unwrap(), ["ssh://instabox-dev-1"]);
        let hosts = hosts_of(p.home.path());
        assert!(hosts.contains("Host instabox-dev-1\n"), "{hosts}");
        assert!(hosts.contains("  User ibssh_new\n"), "{hosts}");
        assert!(!hosts.contains("ibssh_old"), "{hosts}");
        assert_eq!(token_bodies(&server).await, [background_body()]);
    }

    #[tokio::test]
    async fn the_first_renewal_moves_a_host_an_older_release_wrote_to_the_background_token() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        let old = older_release_host(o.home.path(), &*o.core.ssh);
        // The old token has 20 days left, but it is not a background token.
        let logged = o.core.renew_ssh_hosts(None).await;
        assert!(logged.is_empty(), "{logged:?}");
        let hosts = hosts_of(o.home.path());
        assert!(hosts.contains("Host instabox-dev-1\n"), "{hosts}");
        assert!(hosts.contains("  User ibssh_new\n"), "{hosts}");
        assert_eq!(token_bodies(&server).await, [background_body()]);
        let ordinary = o.core.ssh.load("m1", Kind::Ordinary).unwrap();
        assert_eq!(ordinary, Some(old), "the ordinary token stays");
        // The next pass leaves the new token alone.
        o.core.renew_ssh_hosts(None).await;
        assert_eq!(token_bodies(&server).await.len(), 1);
    }

    #[tokio::test]
    async fn an_ordinary_token_in_place_of_a_background_one_is_used_and_logged_once() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "cmux", "instabox-ades": "cmux"}))
                .await;
        // An older server ignores `background` and makes an ordinary token.
        Mock::given(method("POST"))
            .and(path("/v1/machines/m1/ssh-tokens"))
            .respond_with(ResponseTemplate::new(200).set_body_json(minted("ibssh_new", false)))
            .with_priority(1)
            .mount(&server)
            .await;
        let ssh = Arc::new(MemorySshStore::default());
        let CmuxCore {
            core,
            opened,
            app,
            _dir,
        } = cmux_core(&base, ssh.clone(), CmuxHere::Real);
        core.refresh(false).await;
        core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        // The link has it all the same, and it is kept as the background token.
        assert_eq!(*opened.lock().unwrap(), [cmux_opened(&app)]);
        let kept = ssh.load("m1", Kind::Background).unwrap().unwrap();
        assert_eq!((kept.token.as_str(), kept.background), ("ibssh_new", false));
        // Another one later (the stored one was lost) is not logged again.
        ssh.clear_all().unwrap();
        core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        assert_eq!(
            token_bodies(&server).await,
            [background_body(), background_body()]
        );
        let logs = core.logs.lock().unwrap().clone();
        let said = logs
            .iter()
            .filter(|l| l.contains("ordinary token where a background one was asked for"))
            .count();
        assert_eq!(said, 1, "{logs:?}");
    }

    // ---- next steps ----

    const ORCA_MARK: &str = r#"{"instabox-bridge": "orca", "instabox-ades": "orca"}"#;

    fn orca_mark() -> serde_json::Value {
        serde_json::from_str(ORCA_MARK).unwrap()
    }

    #[tokio::test]
    async fn a_next_step_stays_on_its_sandbox_until_the_user_clicks_done() {
        let (_server, base) = cmux_server(orca_mark()).await;
        let o = orca_core(&base, OrcaHere::Real);
        o.core.refresh(false).await;
        assert!(o.core.state().next_steps.is_empty());
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        // Other commands and refreshes leave it: the sandbox is still listed.
        o.core.resume("m1").await.unwrap();
        o.core.refresh(true).await;
        o.core.refresh_ades().await.unwrap();
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        // Done on another sandbox or ADE takes nothing.
        o.core.dismiss_next_step("m2", Ade::Orca);
        o.core.dismiss_next_step("m1", Ade::Paseo);
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        o.core.dismiss_next_step("m1", Ade::Orca);
        assert!(o.core.state().next_steps.is_empty());
        o.core.probes_settled().await;
    }

    #[tokio::test]
    async fn after_done_open_shows_the_step_no_more_and_reconnect_shows_it_again() {
        let (_server, base) = cmux_server(orca_mark()).await;
        let o = orca_core(&base, OrcaHere::Real);
        o.core
            .update(|i| i.state.set_desktop(Ade::Orca, Some("1.4.269".into())));
        o.core.refresh(false).await;
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        o.core.dismiss_next_step("m1", Ade::Orca);
        // The user connected the host in Orca: Open only opens Orca now.
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        assert!(o.core.state().next_steps.is_empty());
        assert_eq!(o.opened.lock().unwrap().len(), 2, "Orca still opens");
        // Reconnect sets Orca up again, and says again what to do there.
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        // So the next Open shows it too, until Done again.
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        o.core.probes_settled().await;
    }

    #[tokio::test]
    async fn an_app_that_does_not_start_leaves_no_next_step() {
        let (_server, base) = cmux_server(orca_mark()).await;
        let dir = tempfile::tempdir().unwrap();
        let app = ade::orca::test_bundle(dir.path(), ade::orca::BUNDLE_ID, "1.4.269");
        let home = tempfile::tempdir().unwrap();
        let core = Core::new(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            Arc::new(MemoryConnectedStore::default()),
            Arc::new(|_: &str, _: Option<&Path>| Err("no such app".to_string())),
            Arc::new(|_| {}),
            home.path().to_path_buf(),
        )
        .with_apps(
            Arc::new(move |ade| (ade == Ade::Orca).then(|| app.clone())),
            Arc::new(|_, _| true),
        );
        let core = Arc::new(core);
        sign_in_as(&core, &base, 7);
        // Its Reconnect reads Orca's version: the one set here, never this computer's.
        core.update(|i| i.state.set_desktop(Ade::Orca, Some("1.4.269".into())));
        core.refresh(false).await;
        for r in [
            core.open_in_ade("m1", Some(Ade::Orca)).await,
            core.connect_sandbox("m1", Some(Ade::Orca)).await,
        ] {
            assert_eq!(r.unwrap_err().message, "no such app");
            // The step named an app that did not open: it is gone, and nothing holds the
            // popover.
            assert!(core.state().next_steps.is_empty());
            assert!(!core.holds_popover());
        }
    }

    #[tokio::test]
    async fn deleting_the_sandbox_removes_its_next_step() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) = cmux_server(orca_mark()).await;
        Mock::given(method("DELETE"))
            .and(path("/v1/machines/m1"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "id": "op9", "machineId": "m1", "type": "delete", "state": "succeeded",
                "machine": null
            })))
            .mount(&server)
            .await;
        let o = orca_core(&base, OrcaHere::Real);
        // Its Reconnect reads Orca's version: the one set here, never this computer's.
        o.core
            .update(|i| i.state.set_desktop(Ade::Orca, Some("1.4.269".into())));
        o.core.refresh(false).await;
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        o.core.dismiss_next_step("m1", Ade::Orca);
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        o.core.delete("m1").await.unwrap();
        assert!(o.core.state().next_steps.is_empty());
        assert!(o.core.lock().data().steps_done.is_empty());
        o.core.probes_settled().await;
    }

    #[tokio::test]
    async fn sign_out_drops_the_next_steps_and_a_flow_of_the_old_account_shows_none() {
        let (_server, base) = cmux_server(orca_mark()).await;
        let o = orca_core(&base, OrcaHere::Real);
        o.core.refresh(false).await;
        let account = o.core.account();
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        o.core.dismiss_next_step("m1", Ade::Orca);
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        o.core.sign_out().await.unwrap();
        assert!(o.core.state().next_steps.is_empty());
        assert!(o.core.lock().data().steps_done.is_empty());
        // A flow that began before the sign-out writes no step for the next account.
        let count = count_shows(&o.core);
        let late = o.core.show_next_step(account, orca_step("m1"), true);
        assert_eq!(late, Err(account_changed()));
        assert_eq!(shows(&count), 0, "nothing shows for the old account");
        sign_in_as(&o.core, &base, 8);
        assert!(o.core.state().next_steps.is_empty());
        o.core.probes_settled().await;
    }

    // ---- following Orca's steps ----

    /// Waits until `ok` holds for the core's state, for 5 seconds at most.
    async fn state_becomes(core: &Arc<Core>, what: &str, ok: impl Fn(&AppState) -> bool) {
        for _ in 0..500 {
            if ok(&core.state()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{what}: {:?}", core.state().next_steps);
    }

    /// What sandbox m1's step knows of its host.
    fn seen(o: &OrcaCore) -> Option<HostSeen> {
        o.core.state().next_steps.first().and_then(|s| s.seen)
    }

    /// Waits until m1's step knows `want` of its host.
    async fn seen_becomes(o: &OrcaCore, want: Option<HostSeen>) {
        let what = format!("seen {want:?}");
        state_becomes(&o.core, &what, |s| {
            s.next_steps.first().and_then(|s| s.seen) == want
        })
        .await;
    }

    /// An Orca core whose Orca says `says`, with m1 connected to Orca.
    async fn orca_saying(says: HostSeen) -> (OrcaCore, wiremock::MockServer) {
        let (server, base) = cmux_server(serde_json::json!({"instabox-bridge": "t3"})).await;
        let o = orca_core(&base, OrcaHere::Real);
        *o.says.lock().unwrap() = says;
        o.shown.store(true, std::sync::atomic::Ordering::SeqCst);
        o.core
            .update(|i| i.state.set_desktop(Ade::Orca, Some("1.4.282".into())));
        o.core.refresh(false).await;
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        (o, server)
    }

    fn say(o: &OrcaCore, seen: HostSeen) {
        *o.says.lock().unwrap() = seen;
    }

    /// Several asks long, and well inside the grace an app that does not answer gets.
    const A_FEW_ASKS: Duration = Duration::from_millis(100);

    #[tokio::test]
    async fn orca_s_answers_follow_the_step_until_it_reached_the_host() {
        let (o, _server) = orca_saying(HostSeen::NotListed).await;
        seen_becomes(&o, Some(HostSeen::NotListed)).await;
        // Open did not wait for Orca: it was asked after it opened, about the host written.
        let first = o.asked.lock().unwrap()[0].clone();
        assert_eq!(first, (o.app.clone(), "instabox-dev-1".to_string(), 1));
        say(&o, HostSeen::Listed);
        seen_becomes(&o, Some(HostSeen::Listed)).await;
        // An Orca that does not answer for a moment changes nothing.
        say(&o, HostSeen::NotRunning);
        tokio::time::sleep(A_FEW_ASKS).await;
        assert_eq!(seen(&o), Some(HostSeen::Listed));
        // Orca reached the host over SSH: the project is left, so Orca is asked on.
        say(&o, HostSeen::Connected);
        seen_becomes(&o, Some(HostSeen::Connected)).await;
        let asks = o.asked.lock().unwrap().len();
        tokio::time::sleep(A_FEW_ASKS).await;
        assert!(o.asked.lock().unwrap().len() > asks, "asked on");
        // A project is ready on the host: that is the last answer, and Orca is asked no more.
        say(&o, HostSeen::Ready);
        seen_becomes(&o, Some(HostSeen::Ready)).await;
        let asks = o.asked.lock().unwrap().len();
        say(&o, HostSeen::Listed);
        tokio::time::sleep(A_FEW_ASKS).await;
        assert_eq!(seen(&o), Some(HostSeen::Ready));
        assert_eq!(o.asked.lock().unwrap().len(), asks);
        // The step stays until Done.
        assert_eq!(o.core.state().next_steps.len(), 1);
    }

    #[tokio::test]
    async fn an_orca_that_cannot_be_asked_leaves_the_step_plain_and_is_asked_no_more() {
        let (o, _server) = orca_saying(HostSeen::CannotSay).await;
        tokio::time::sleep(A_FEW_ASKS).await;
        assert_eq!(seen(&o), None);
        assert_eq!(o.asked.lock().unwrap().len(), 1);
        say(&o, HostSeen::Connected);
        tokio::time::sleep(A_FEW_ASKS).await;
        assert_eq!(seen(&o), None);
        assert_eq!(o.asked.lock().unwrap().len(), 1);

        // One that starts to fail falls back to the plain step.
        let (o, _server) = orca_saying(HostSeen::Listed).await;
        seen_becomes(&o, Some(HostSeen::Listed)).await;
        say(&o, HostSeen::CannotSay);
        seen_becomes(&o, None).await;
        say(&o, HostSeen::Connected);
        tokio::time::sleep(A_FEW_ASKS).await;
        assert_eq!(seen(&o), None);
    }

    #[tokio::test]
    async fn an_orca_that_still_starts_is_asked_again_for_a_while() {
        // Orca was started by this connect and does not answer yet.
        let (o, _server) = orca_saying(HostSeen::NotRunning).await;
        tokio::time::sleep(A_FEW_ASKS).await;
        assert_eq!(seen(&o), None);
        say(&o, HostSeen::NotListed);
        seen_becomes(&o, Some(HostSeen::NotListed)).await;
        // The user quits Orca: it is asked again for a while, then the step is followed no
        // more.
        say(&o, HostSeen::NotRunning);
        tokio::time::sleep(A_FEW_ASKS).await;
        assert_eq!(seen(&o), Some(HostSeen::NotListed), "not at once");
        seen_becomes(&o, None).await;
        let asks = o.asked.lock().unwrap().len();
        tokio::time::sleep(A_FEW_ASKS).await;
        assert_eq!(o.asked.lock().unwrap().len(), asks);
    }

    #[tokio::test]
    async fn the_watch_ends_after_its_time_and_open_in_orca_starts_a_new_one() {
        let (o, _server) = orca_saying(HostSeen::NotListed).await;
        seen_becomes(&o, Some(HostSeen::NotListed)).await;
        seen_becomes(&o, None).await;
        say(&o, HostSeen::Connected);
        tokio::time::sleep(A_FEW_ASKS).await;
        assert_eq!(seen(&o), None);
        // Open in Orca on the sandbox, which has Orca now, shows the step again and follows it.
        o.core.update(|i| {
            i.data_mut().machines[0]
                .metadata
                .insert("instabox-ades".into(), "orca".into());
            i.rebuild();
        });
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        seen_becomes(&o, Some(HostSeen::Connected)).await;
        o.core.probes_settled().await;
    }

    #[tokio::test]
    async fn a_new_step_gets_a_new_watch_with_its_whole_time() {
        let (o, _server) = orca_saying(HostSeen::NotListed).await;
        seen_becomes(&o, Some(HostSeen::NotListed)).await;
        tokio::time::sleep(WATCH_TEST_FOR * 3 / 5).await;
        // Reconnect: a new step, followed from now on.
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        seen_becomes(&o, Some(HostSeen::NotListed)).await;
        // Past the first watch's time, the new step is still followed.
        tokio::time::sleep(WATCH_TEST_FOR * 3 / 5).await;
        assert_eq!(seen(&o), Some(HostSeen::NotListed));
        seen_becomes(&o, None).await;
    }

    #[tokio::test]
    async fn a_watch_of_the_old_account_writes_nothing_and_the_new_one_follows_its_step() {
        let (o, _server) = orca_saying(HostSeen::NotListed).await;
        seen_becomes(&o, Some(HostSeen::NotListed)).await;
        o.core.sign_out().await.unwrap();
        tokio::time::sleep(A_FEW_ASKS).await;
        assert!(o.core.state().next_steps.is_empty());
        let base = o.core.base.clone();
        sign_in_as(&o.core, &base, 8);
        o.core.refresh(false).await;
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        say(&o, HostSeen::Listed);
        seen_becomes(&o, Some(HostSeen::Listed)).await;
    }

    #[tokio::test]
    async fn the_watch_checks_orca_again_and_asks_only_the_app_that_passes() {
        let (o, _server) = orca_saying(HostSeen::NotListed).await;
        seen_becomes(&o, Some(HostSeen::NotListed)).await;
        // Another real Orca is found now: a Reconnect starts a watch that asks it.
        let other = tempfile::tempdir().unwrap();
        let newer = ade::orca::test_bundle(other.path(), ade::orca::BUNDLE_ID, "1.4.283");
        *o.located.lock().unwrap() = Some(newer.clone());
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        // Only the new watch can write now, and it asks the Orca it found.
        say(&o, HostSeen::Listed);
        seen_becomes(&o, Some(HostSeen::Listed)).await;
        assert!(
            o.asked
                .lock()
                .unwrap()
                .iter()
                .any(|(app, ..)| *app == newer)
        );
        // The Orca found next fails the check: a new watch asks nothing and follows no more.
        let fake = other.path().join("Fake.app");
        std::fs::create_dir_all(&fake).unwrap();
        *o.located.lock().unwrap() = Some(fake);
        o.core.watch_host(o.core.account(), "m1", Ade::Orca);
        seen_becomes(&o, None).await;
        let asks = o.asked.lock().unwrap().len();
        tokio::time::sleep(A_FEW_ASKS).await;
        assert_eq!(o.asked.lock().unwrap().len(), asks);
    }

    #[tokio::test]
    async fn a_step_that_is_done_or_not_shown_is_not_followed() {
        let (o, _server) = orca_saying(HostSeen::NotListed).await;
        seen_becomes(&o, Some(HostSeen::NotListed)).await;
        // Done: a watch that still runs brings nothing back.
        o.core.dismiss_next_step("m1", Ade::Orca);
        say(&o, HostSeen::Connected);
        tokio::time::sleep(A_FEW_ASKS).await;
        assert!(o.core.state().next_steps.is_empty());
        // An Open after Done shows no step, so Orca is not asked.
        let asks = o.asked.lock().unwrap().len();
        o.core.update(|i| {
            i.data_mut().machines[0]
                .metadata
                .insert("instabox-ades".into(), "orca".into());
            i.rebuild();
        });
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        tokio::time::sleep(A_FEW_ASKS).await;
        assert!(o.core.state().next_steps.is_empty());
        assert_eq!(o.asked.lock().unwrap().len(), asks);
        o.core.probes_settled().await;
    }

    #[tokio::test]
    async fn orca_is_not_asked_while_the_popover_is_hidden() {
        let (o, _server) = orca_saying(HostSeen::NotListed).await;
        seen_becomes(&o, Some(HostSeen::NotListed)).await;
        o.shown.store(false, std::sync::atomic::Ordering::SeqCst);
        // An ask that was under way may still land; after that, none.
        tokio::time::sleep(A_FEW_ASKS).await;
        let asks = o.asked.lock().unwrap().len();
        say(&o, HostSeen::Listed);
        tokio::time::sleep(A_FEW_ASKS).await;
        assert_eq!(o.asked.lock().unwrap().len(), asks);
        assert_eq!(seen(&o), Some(HostSeen::NotListed));
        // The popover shows again: the same watch asks again.
        o.shown.store(true, std::sync::atomic::Ordering::SeqCst);
        seen_becomes(&o, Some(HostSeen::Listed)).await;
    }

    #[tokio::test]
    async fn the_watch_counts_its_time_only_while_the_popover_shows() {
        let (o, _server) = orca_saying(HostSeen::NotListed).await;
        seen_becomes(&o, Some(HostSeen::NotListed)).await;
        // Hidden for longer than a whole watch: the step is still followed when it shows.
        o.shown.store(false, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(WATCH_TEST_FOR + Duration::from_millis(300)).await;
        assert_eq!(seen(&o), Some(HostSeen::NotListed));
        say(&o, HostSeen::Listed);
        o.shown.store(true, std::sync::atomic::Ordering::SeqCst);
        seen_becomes(&o, Some(HostSeen::Listed)).await;
    }

    #[tokio::test]
    async fn hiding_the_popover_just_before_the_watch_runs_out_does_not_end_it() {
        let (o, _server) = orca_saying(HostSeen::NotListed).await;
        seen_becomes(&o, Some(HostSeen::NotListed)).await;
        // Hidden just before a whole watch has passed, and for longer than the time left.
        tokio::time::sleep(WATCH_TEST_FOR - Duration::from_millis(20)).await;
        o.shown.store(false, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(WATCH_TEST_FOR).await;
        assert_eq!(seen(&o), Some(HostSeen::NotListed), "still followed");
        // Shown again: the same watch asks again.
        say(&o, HostSeen::Listed);
        o.shown.store(true, std::sync::atomic::Ordering::SeqCst);
        seen_becomes(&o, Some(HostSeen::Listed)).await;
    }

    #[tokio::test]
    async fn the_ticks_stay_when_the_same_step_shows_again() {
        let (o, _server) = orca_saying(HostSeen::Listed).await;
        seen_becomes(&o, Some(HostSeen::Listed)).await;
        // Orca does not answer yet when the step shows again: what it said stays.
        say(&o, HostSeen::NotRunning);
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        assert_eq!(seen(&o), Some(HostSeen::Listed));
        tokio::time::sleep(A_FEW_ASKS).await;
        assert_eq!(seen(&o), Some(HostSeen::Listed));
    }

    #[test]
    fn paseo_cannot_be_asked_so_its_step_is_never_followed() {
        let Open::SshHost(paseo) = Ade::Paseo.open() else {
            panic!("Paseo opens through an SSH host")
        };
        assert!(paseo.watch.is_none());
        assert_eq!(
            host_seen(Ade::Paseo, Path::new("/nowhere"), "instabox-dev-1"),
            HostSeen::CannotSay
        );
    }

    // ---- Rex: an SSH host the user adds by its address, whose app shows the session ----

    /// A signed-in core with a Rex.app here, Rex 1.0.0 found earlier, a clipboard that records,
    /// and `shower` in place of Rex's CLI.
    struct RexCore {
        core: Arc<Core>,
        opened: Arc<Mutex<Vec<String>>>,
        app: PathBuf,
        _home: tempfile::TempDir,
        _dir: tempfile::TempDir,
    }

    fn rex_core(base: &Url, shower: SessionShower) -> RexCore {
        let dir = tempfile::tempdir().unwrap();
        let app = ade::rex::test_bundle(dir.path(), ade::rex::BUNDLE_ID, "1.0.0");
        let home = tempfile::tempdir().unwrap();
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            home.path().to_path_buf(),
        );
        let found = app.clone();
        let board: Arc<dyn crate::clipboard::Clipboard> =
            Arc::new(RecordingClipboard(Arc::new(Mutex::new(Vec::new()))));
        let core = Arc::new(
            core.with_apps(
                Arc::new(move |ade| (ade == Ade::Rex).then(|| found.clone())),
                Arc::new(|ade, path| ade == Ade::Rex && ade::rex::verify_with(path, |_| true)),
            )
            .with_clipboard(SecretClipboard::new(
                board,
                Arc::new(|_| Box::pin(std::future::pending())),
            ))
            .with_shower(shower),
        );
        sign_in_as(&core, base, 7);
        core.update(|i| i.state.set_desktop(Ade::Rex, Some("1.0.0".into())));
        RexCore {
            core,
            opened,
            app,
            _home: home,
            _dir: dir,
        }
    }

    /// The address, name and secret each session was asked for with.
    type SessionsAsked = Arc<Mutex<Vec<(String, String, String)>>>;

    /// A stand-in for Rex's CLI: it records the address, name and secret it was asked for,
    /// waits `wait`, and answers `answer`.
    fn rex_shower(answer: SessionShown, wait: Duration) -> (SessionShower, SessionsAsked) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let sink = asked.clone();
        let shower: SessionShower = Arc::new(move |ade, _, address, name, secret| {
            assert_eq!(ade, Ade::Rex);
            sink.lock()
                .unwrap()
                .push((address.to_string(), name.to_string(), secret.to_string()));
            std::thread::sleep(wait);
            answer.clone()
        });
        (shower, asked)
    }

    fn rex_mark() -> serde_json::Value {
        serde_json::json!({"instabox-bridge": "rex", "instabox-ades": "rex"})
    }

    /// The next step a Rex connect or open leaves on sandbox `id`, of `kind`.
    fn rex_step(id: &str, kind: Option<StepKind>) -> NextStepView {
        NextStepView {
            kind,
            ..host_step(id, Ade::Rex, Some("ssh://instabox-dev-1"))
        }
    }

    /// Waits until `core` asks no app for a session (`Core::showing`).
    async fn sessions_settled(core: &Arc<Core>) {
        for _ in 0..500 {
            if core.showing.lock().unwrap().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("a session is still asked for");
    }

    fn logged(core: &Arc<Core>, line: &str) -> bool {
        core.logs.lock().unwrap().iter().any(|l| l == line)
    }

    #[tokio::test]
    async fn open_in_rex_shows_the_sandbox_session_and_ends_its_step() {
        let (_server, base) = cmux_server(rex_mark()).await;
        let (shower, asked) = rex_shower(
            SessionShown::Shown { created: true },
            Duration::from_millis(100),
        );
        let r = rex_core(&base, shower);
        r.core.refresh(false).await;
        r.core.open_in_ade("m1", Some(Ade::Rex)).await.unwrap();
        // Open does not wait for Rex: the step shows first.
        assert_eq!(r.core.state().next_steps, [rex_step("m1", None)]);
        assert_eq!(*r.opened.lock().unwrap(), [r.app.display().to_string()]);
        sessions_settled(&r.core).await;
        // Rex has the host, so the step is done, as after Done.
        assert!(r.core.state().next_steps.is_empty());
        let key = ("m1".to_string(), Ade::Rex);
        assert!(r.core.lock().data().steps_done.contains(&key));
        // The token in the host it wrote, so the CLI's output is kept clear of it.
        assert_eq!(
            *asked.lock().unwrap(),
            [(
                "ssh://instabox-dev-1".to_string(),
                "dev 1".to_string(),
                "ibssh_new".to_string()
            )]
        );
        assert!(logged(
            &r.core,
            "Rex: showed the session of sandbox m1, made just now"
        ));
        // The next Open shows no step and asks again.
        r.core.open_in_ade("m1", Some(Ade::Rex)).await.unwrap();
        assert!(r.core.state().next_steps.is_empty());
        sessions_settled(&r.core).await;
        assert_eq!(asked.lock().unwrap().len(), 2);
        assert_eq!(r.core.state().error, None);
    }

    #[tokio::test]
    async fn with_remote_control_off_the_rex_step_says_how_to_allow_it() {
        let (_server, base) = cmux_server(rex_mark()).await;
        let (shower, asked) = rex_shower(SessionShown::NotAllowed, Duration::ZERO);
        let r = rex_core(&base, shower);
        r.core.refresh(false).await;
        r.core.open_in_ade("m1", Some(Ade::Rex)).await.unwrap();
        sessions_settled(&r.core).await;
        assert_eq!(
            r.core.state().next_steps,
            [rex_step("m1", Some(StepKind::AllowControl))]
        );
        // After Done, an Open only starts Rex, as before.
        r.core.done_next_step("m1", Ade::Rex).await.unwrap();
        r.core.open_in_ade("m1", Some(Ade::Rex)).await.unwrap();
        sessions_settled(&r.core).await;
        assert!(r.core.state().next_steps.is_empty());
        assert_eq!(r.opened.lock().unwrap().len(), 2);
        assert_eq!(asked.lock().unwrap().len(), 2);
        assert_eq!(r.core.state().error, None);
    }

    #[tokio::test]
    async fn a_host_rex_does_not_list_brings_its_step_back_to_paste_the_address() {
        let (_server, base) = cmux_server(rex_mark()).await;
        let (shower, _) = rex_shower(SessionShown::AddHost, Duration::ZERO);
        let r = rex_core(&base, shower);
        r.core.refresh(false).await;
        // The user clicked Done once, and removed the host in Rex since.
        let key = ("m1".to_string(), Ade::Rex);
        r.core.update(|i| {
            i.data_mut().steps_done.insert(key.clone());
        });
        r.core.open_in_ade("m1", Some(Ade::Rex)).await.unwrap();
        sessions_settled(&r.core).await;
        assert_eq!(
            r.core.state().next_steps,
            [rex_step("m1", Some(StepKind::AddHostShown))]
        );
        assert!(!r.core.lock().data().steps_done.contains(&key));
        // It came with a plain Open, which holds the popover itself.
        assert!(!r.core.lock().data().steps_holding.contains(&key));
    }

    #[tokio::test]
    async fn the_step_of_a_reconnect_keeps_its_hold_when_rex_shows_add_host() {
        let (_server, base) = cmux_server(rex_mark()).await;
        let (shower, asked) = rex_shower(SessionShown::AddHost, Duration::from_millis(200));
        let r = rex_core(&base, shower);
        let count = count_shows(&r.core);
        r.core.refresh(false).await;
        let key = ("m1".to_string(), Ade::Rex);
        r.core.connect_sandbox("m1", Some(Ade::Rex)).await.unwrap();
        assert!(r.core.lock().data().steps_holding.contains(&key));
        sessions_settled(&r.core).await;
        assert_eq!(asked.lock().unwrap().len(), 1);
        assert_eq!(
            r.core.state().next_steps,
            [rex_step("m1", Some(StepKind::AddHostShown))]
        );
        // Rex's form has the focus now: the popover stays on top of it with the step.
        assert!(r.core.lock().data().steps_holding.contains(&key));
        assert!(r.core.holds_popover());
        assert!(shows(&count) >= 1);
        // Escape still ends the hold.
        r.core.release_popover();
        assert!(!r.core.holds_popover());
    }

    #[tokio::test]
    async fn a_second_open_while_rex_is_asked_asks_nothing_and_a_failure_is_only_logged() {
        let (_server, base) = cmux_server(rex_mark()).await;
        let (shower, asked) = rex_shower(
            SessionShown::Failed("Rex did not connect to the sandbox".into()),
            Duration::from_millis(300),
        );
        let r = rex_core(&base, shower);
        r.core.refresh(false).await;
        r.core.open_in_ade("m1", Some(Ade::Rex)).await.unwrap();
        r.core.open_in_ade("m1", Some(Ade::Rex)).await.unwrap();
        sessions_settled(&r.core).await;
        assert_eq!(asked.lock().unwrap().len(), 1, "one session at a time");
        assert_eq!(r.opened.lock().unwrap().len(), 2, "Rex opens each time");
        assert_eq!(r.core.state().next_steps, [rex_step("m1", None)]);
        assert_eq!(r.core.state().error, None);
        assert!(logged(
            &r.core,
            "Rex: could not show the session of sandbox m1: Rex did not connect to the sandbox"
        ));
        r.core.open_in_ade("m1", Some(Ade::Rex)).await.unwrap();
        sessions_settled(&r.core).await;
        assert_eq!(asked.lock().unwrap().len(), 2);
    }

    #[test]
    fn only_an_ssh_host_ade_with_sessions_is_asked_for_one() {
        for ade in [Ade::Paseo, Ade::Orca] {
            assert_eq!(
                ssh_host_session(
                    ade,
                    Path::new("/nowhere"),
                    "ssh://instabox-dev-1",
                    "dev 1",
                    "ibssh_new"
                ),
                SessionShown::NotTried("its app shows no session")
            );
        }
        assert!(matches!(Ade::Rex.open(), Open::SshHost(h) if h.session.is_some()));
    }

    /// Counts how often a next step showed the hidden popover on `core`.
    fn count_shows(core: &Arc<Core>) -> Arc<std::sync::atomic::AtomicUsize> {
        let shows = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = shows.clone();
        core.set_show_popover(Arc::new(move || {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));
        shows
    }

    fn shows(count: &std::sync::atomic::AtomicUsize) -> usize {
        count.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// `orca_core` on a sandbox marked with Orca, signed in and listed, that counts how often a
    /// next step showed the hidden popover.
    async fn orca_core_counting() -> (
        OrcaCore,
        Arc<std::sync::atomic::AtomicUsize>,
        wiremock::MockServer,
    ) {
        let (server, base) = cmux_server(orca_mark()).await;
        let o = orca_core(&base, OrcaHere::Real);
        let count = count_shows(&o.core);
        o.core
            .update(|i| i.state.set_desktop(Ade::Orca, Some("1.4.269".into())));
        o.core.refresh(false).await;
        (o, count, server)
    }

    #[tokio::test]
    async fn a_step_of_a_connect_shows_and_holds_the_popover_until_the_user_hides_it() {
        // Also a create that ends while the user works elsewhere: the step must be in sight.
        let (o, count, _server) = orca_core_counting().await;
        assert!(!o.core.holds_popover());
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        assert!(o.core.holds_popover(), "Orca takes the focus");
        assert_eq!(shows(&count), 1);
        // The user hides the popover: the step stays, and the popover hides on blur again.
        o.core.release_popover();
        assert!(!o.core.holds_popover());
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        // A new connect shows and holds it again, and Done on its step lets it go.
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        assert!(o.core.holds_popover());
        assert_eq!(shows(&count), 2);
        o.core.dismiss_next_step("m1", Ade::Orca);
        assert!(!o.core.holds_popover());
    }

    #[tokio::test]
    async fn a_plain_open_holds_the_popover_but_never_shows_it() {
        // Also after a restart, when the step shows again on the first Open.
        let (o, count, _server) = orca_core_counting().await;
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        assert!(o.core.holds_popover(), "Orca takes the focus");
        // The hold only keeps the popover: it never shows it, so it takes no focus.
        assert_eq!(shows(&count), 0);
        o.core.probes_settled().await;
    }

    /// Every Open holds the popover while its ADE has the focus, whether or not a step waits,
    /// on any screen of the popover, until the menu bar icon or Escape (both end every hold:
    /// `release_popover`). Done on a step does not end it.
    #[tokio::test]
    async fn every_open_holds_the_popover_until_the_icon_or_escape() {
        let (o, count, _server) = orca_core_counting().await;
        // With a step that waits.
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        assert!(o.core.holds_popover());
        // Another screen of the popover is still the popover: it keeps the hold.
        for screen in [
            StepsShown::None,
            StepsShown::Of("m2".into()),
            StepsShown::All,
        ] {
            o.core.set_screen(screen);
            assert!(o.core.holds_popover());
        }
        o.core.dismiss_next_step("m1", Ade::Orca);
        assert!(
            o.core.holds_popover(),
            "Done on the step keeps the Open's hold"
        );
        o.core.release_popover();
        assert!(!o.core.holds_popover());
        // Without a step: Done in this run, so this Open shows none, and holds all the same.
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        assert!(o.core.state().next_steps.is_empty());
        assert!(o.core.holds_popover());
        o.core.release_popover();
        assert!(!o.core.holds_popover());
        // A sign-out ends it too.
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        assert!(o.core.holds_popover());
        o.core.probes_settled().await;
        o.core.sign_out().await.unwrap();
        assert!(!o.core.holds_popover());
        assert_eq!(
            shows(&count),
            0,
            "no Open shows the popover or takes the focus"
        );
    }

    #[tokio::test]
    async fn an_open_in_an_ade_without_steps_holds_the_popover() {
        let (_server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "t3", "instabox-ades": "t3,cmux"}))
                .await;
        // `_dir` holds the cmux.app the test made, for as long as the test runs.
        let CmuxCore {
            core, opened, _dir, ..
        } = cmux_core(&base, Arc::new(MemorySshStore::default()), CmuxHere::Real);
        let count = count_shows(&core);
        core.update(|i| i.state.set_desktop(Ade::Cmux, Some("0.64.25".into())));
        core.refresh(false).await;
        core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        assert_eq!(opened.lock().unwrap().len(), 1, "cmux opened");
        assert!(core.state().next_steps.is_empty());
        assert!(core.holds_popover(), "cmux takes the focus");
        assert_eq!(shows(&count), 0);
        core.release_popover();
        assert!(!core.holds_popover());
    }

    /// When the Open on its way reaches its result, and before it ends, runs another Open of
    /// `m1` in `ade` to its end, and checks that it `works` or fails.
    fn open_meanwhile(core: &Arc<Core>, ade: Ade, works: bool) {
        at_step(core, "settle", move |c| {
            let (c, runtime) = (c.clone(), tokio::runtime::Handle::current());
            let r =
                tokio::task::block_in_place(|| runtime.block_on(c.open_in_ade("m1", Some(ade))));
            assert_eq!(r.is_ok(), works, "{} Open: {r:?}", ade.name());
        });
    }

    /// Opens run side by side, such as one from the popover and one from the tray menu. An
    /// Open that fails ends its own hold only, never the hold of an Open that worked while it
    /// was on its way, in either order.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_open_leaves_the_hold_of_an_open_that_worked_meanwhile() {
        let (_server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "t3", "instabox-ades": "t3,cmux"}))
                .await;
        let CmuxCore {
            core, opened, _dir, ..
        } = cmux_core(&base, Arc::new(MemorySshStore::default()), CmuxHere::Real);
        core.update(|i| {
            i.state.set_desktop(Ade::Cmux, Some("0.64.25".into()));
            // Set, so the Open never looks on the real computer. The test has no Orca app.
            i.state.set_desktop(Ade::Orca, Some("1.0.0".into()));
        });
        core.refresh(false).await;
        // Open A in Orca holds the popover and is on its way. Open B in cmux starts, opens cmux
        // and ends. Then A fails.
        open_meanwhile(&core, Ade::Cmux, true);
        let a = core.open_in_ade("m1", Some(Ade::Orca)).await;
        assert_eq!(
            a.unwrap_err().message,
            "Orca is not installed. Install it first."
        );
        assert_eq!(opened.lock().unwrap().len(), 1, "B opened cmux");
        assert!(core.holds_popover(), "B's hold stays after A failed");
        core.release_popover();
        // The other order: A in cmux is on its way, B in Orca fails, then A works.
        open_meanwhile(&core, Ade::Orca, false);
        core.open_in_ade("m1", Some(Ade::Cmux)).await.unwrap();
        assert_eq!(opened.lock().unwrap().len(), 2, "A opened cmux");
        assert!(core.holds_popover(), "A's hold stays after B failed");
    }

    /// Shows the workspace `id` in the list, as a workspace switch does.
    fn show_workspace(o: &OrcaCore, id: &str) {
        o.core.update(|i| {
            if !i.data_mut().orgs.iter().any(|o| o.id == id) {
                i.data_mut().orgs.push(org(id, "pro", vec![spec(8, 16384)]));
            }
        });
        o.core.switch_org(id).unwrap();
    }

    #[tokio::test]
    async fn a_step_of_a_sandbox_another_workspace_lists_neither_holds_nor_shows_the_popover() {
        // A slow connect of m1, in org-me, ends after the user switched to another workspace.
        let (o, count, _server) = orca_core_counting().await;
        show_workspace(&o, "org-team");
        assert!(o.core.state().sandboxes.is_empty());
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        assert_eq!(
            o.core.state().next_steps,
            [orca_step("m1")],
            "the step is kept"
        );
        assert!(!o.core.holds_popover());
        assert_eq!(shows(&count), 0);
        // Back in the sandbox's workspace: it still holds nothing.
        show_workspace(&o, "org-me");
        assert!(!o.core.holds_popover());
    }

    #[tokio::test]
    async fn a_hold_ends_for_good_once_its_sandbox_leaves_the_list() {
        let (o, count, _server) = orca_core_counting().await;
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        assert!(o.core.holds_popover());
        assert_eq!(shows(&count), 1);
        show_workspace(&o, "org-team");
        assert!(!o.core.holds_popover());
        show_workspace(&o, "org-me");
        assert!(
            !o.core.holds_popover(),
            "switching back does not hold it again"
        );
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
    }

    #[tokio::test]
    async fn a_new_sandbox_step_shows_the_popover_before_the_list_has_the_sandbox() {
        let (_server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        let count = count_shows(&o.core);
        o.core
            .update(|i| i.state.set_desktop(Ade::Orca, Some("1.4.269".into())));
        o.core
            .create_sandbox(CreateArgs {
                name: "dev 1".into(),
                snapshot_id: None,
                vcpus: 2,
                mem_mib: 4096,
                auto_suspend_after_seconds: Some(1800),
                ade: Some(Ade::Orca),
                account_id: None,
                org_id: None,
            })
            .await
            .unwrap();
        assert_eq!(shows(&count), 1);
        assert!(o.core.holds_popover(), "listed once the create ends");
    }

    #[tokio::test]
    async fn a_plain_open_after_an_install_holds_the_popover_by_itself() {
        let (o, _count, _server) = orca_core_counting().await;
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        assert!(o.core.holds_popover());
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        // The step's hold went, and the Open's holds: also on a screen without the step.
        assert!(o.core.lock().data().steps_holding.is_empty());
        o.core.set_screen(StepsShown::None);
        assert!(o.core.holds_popover(), "the Open keeps the popover open");
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        o.core.probes_settled().await;
    }

    #[tokio::test]
    async fn a_step_that_comes_after_the_user_left_its_screen_neither_holds_nor_shows_the_popover()
    {
        // A slow create or Reconnect: the user opens Settings, or another sandbox's details,
        // before its step comes.
        let (o, count, _server) = orca_core_counting().await;
        for elsewhere in [StepsShown::None, StepsShown::Of("m2".into())] {
            o.core.set_screen(elsewhere);
            o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
            assert_eq!(
                o.core.state().next_steps,
                [orca_step("m1")],
                "the step is kept"
            );
            assert!(!o.core.holds_popover());
            assert_eq!(shows(&count), 0);
        }
        // Its own details or the list show it: it holds and shows the popover as before.
        o.core.set_screen(StepsShown::Of("m1".into()));
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        assert!(o.core.holds_popover());
        assert_eq!(shows(&count), 1);
        o.core.release_popover();
        o.core.set_screen(StepsShown::All);
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        assert!(o.core.holds_popover());
        assert_eq!(shows(&count), 2);
    }

    #[tokio::test]
    async fn the_details_of_a_sandbox_keep_only_the_hold_of_its_own_step() {
        let (o, _count, _server) = orca_core_counting().await;
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        // The details of m1 show its step: the hold stays.
        o.core.set_screen(StepsShown::Of("m1".into()));
        assert!(o.core.holds_popover());
        // Another sandbox's details do not.
        o.core.set_screen(StepsShown::Of("m2".into()));
        assert!(!o.core.holds_popover());
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
    }

    #[tokio::test]
    async fn another_pick_hides_a_step_and_ends_its_hold_for_good() {
        let (o, count, _server) = orca_core_counting().await;
        o.core.set_picked(Some(Ade::Orca));
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        let step = NextStepView {
            came_in: Some(Ade::Orca),
            ..orca_step("m1")
        };
        let steps = std::slice::from_ref(&step);
        assert_eq!(o.core.state().next_steps, steps);
        assert!(o.core.holds_popover());
        assert_eq!(shows(&count), 1);
        // cmux, then No ADE: the step hides and holds the popover no more. It stays on its
        // sandbox as it was.
        for other in [Some(Ade::Cmux), None] {
            o.core.set_picked(other);
            assert!(!o.core.step_in_pick("m1", Ade::Orca), "{other:?}");
            assert!(!o.core.holds_popover(), "{other:?}");
            assert_eq!(o.core.state().next_steps, steps, "{other:?}");
        }
        // Orca again: the step shows as it was, and does not hold the popover again.
        o.core.set_picked(Some(Ade::Orca));
        assert!(o.core.step_in_pick("m1", Ade::Orca));
        assert_eq!(o.core.state().next_steps, steps);
        assert!(!o.core.holds_popover());
        assert_eq!(shows(&count), 1);
        // Done takes it off, as before.
        o.core.dismiss_next_step("m1", Ade::Orca);
        assert_eq!(o.core.state().next_steps, []);
    }

    #[tokio::test]
    async fn a_step_that_comes_in_another_pick_shows_and_holds_there() {
        // An Install from a sandbox's details, or an Open from the tray menu, of another ADE
        // than the switcher's pick.
        let (o, count, _server) = orca_core_counting().await;
        o.core.set_picked(Some(Ade::Cmux));
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        let step = NextStepView {
            came_in: Some(Ade::Cmux),
            ..orca_step("m1")
        };
        assert_eq!(o.core.state().next_steps, [step]);
        assert!(o.core.step_in_pick("m1", Ade::Orca));
        assert!(o.core.holds_popover());
        assert_eq!(shows(&count), 1);
        // It shows in Orca and in cmux, and hides in any other pick.
        o.core.set_picked(Some(Ade::Orca));
        assert!(o.core.holds_popover(), "it still shows");
        o.core.set_picked(Some(Ade::T3));
        assert!(!o.core.step_in_pick("m1", Ade::Orca));
        assert!(!o.core.holds_popover());
        o.core.set_picked(Some(Ade::Cmux));
        assert!(o.core.step_in_pick("m1", Ade::Orca));
        // In No ADE, an Open in Orca, such as from the details, brings it there.
        o.core.set_picked(None);
        assert!(!o.core.step_in_pick("m1", Ade::Orca));
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        assert!(o.core.step_in_pick("m1", Ade::Orca));
        o.core.probes_settled().await;
    }

    #[tokio::test]
    async fn only_a_step_on_a_listed_sandbox_holds_the_popover() {
        let (o, _count, _server) = orca_core_counting().await;
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        assert!(o.core.holds_popover());
        // Another workspace shows: its list has no m1, so no step is in sight to hold for.
        o.core.update(|i| i.state.sandboxes.clear());
        assert!(!o.core.holds_popover());
    }

    #[tokio::test]
    async fn sign_out_and_delete_let_the_popover_go() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (o, _count, server) = orca_core_counting().await;
        Mock::given(method("DELETE"))
            .and(path("/v1/machines/m1"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "id": "op9", "machineId": "m1", "type": "delete", "state": "succeeded",
                "machine": null
            })))
            .mount(&server)
            .await;
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        o.core.delete("m1").await.unwrap();
        assert!(!o.core.holds_popover());
        assert!(o.core.lock().data().steps_holding.is_empty());
        o.core.refresh(false).await;
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        assert!(o.core.holds_popover());
        o.core.sign_out().await.unwrap();
        assert!(!o.core.holds_popover());
        assert!(o.core.lock().data().steps_holding.is_empty());
    }

    #[tokio::test]
    async fn the_set_up_in_paradev_holds_the_popover() {
        let (_server, base) = paradev_server(serde_json::json!({}), "inactive").await;
        let p = paradev_core(&base, CmuxHere::Real);
        let count = count_shows(&p.core);
        p.core.refresh(false).await;
        p.core
            .connect_sandbox("m1", Some(Ade::Paradev))
            .await
            .unwrap();
        assert!(p.core.holds_popover(), "Paradev takes the focus");
        assert_eq!(shows(&count), 1);
    }

    #[test]
    fn a_next_step_ends_once_its_sandbox_is_gone() {
        let listed = vec![machine("m1", "org-me", "agent-browser", "running", false)];
        let deleting = vec![machine("m1", "org-me", "agent-browser", "deleting", false)];
        let before = HashSet::from(["m1".to_string()]);
        let mut steps = vec![orca_step("m1")];
        prune_next_steps(&mut steps, &before, &listed);
        assert_eq!(steps, [orca_step("m1")]);
        // A step that came after the list was read may be of a sandbox made since: it stays.
        prune_next_steps(&mut steps, &HashSet::new(), &[]);
        assert_eq!(steps, [orca_step("m1")]);
        prune_next_steps(&mut steps, &before, &deleting);
        assert!(steps.is_empty());
        let mut steps = vec![orca_step("m1"), orca_step("m2")];
        let both = HashSet::from(["m1".to_string(), "m2".to_string()]);
        prune_next_steps(&mut steps, &both, &listed);
        assert_eq!(steps, [orca_step("m1")], "m2 was deleted elsewhere");
    }

    #[tokio::test]
    async fn paradev_keeps_its_step_until_the_host_runs() {
        let (_server, base) = paradev_server(serde_json::json!({}), "inactive").await;
        let p = paradev_core(&base, CmuxHere::Real);
        p.core.refresh(false).await;
        p.core
            .connect_sandbox("m1", Some(Ade::Paradev))
            .await
            .unwrap();
        assert_eq!(p.core.state().next_steps, [paradev_step()]);

        // The host runs now: the sandbox opens and the step is done.
        let (_server, base) =
            paradev_server(serde_json::json!({"instabox-bridge": "t3"}), "active").await;
        let p = paradev_core(&base, CmuxHere::Real);
        p.core.refresh(false).await;
        p.core.update(|i| i.state.next_steps = vec![paradev_step()]);
        p.core
            .connect_sandbox("m1", Some(Ade::Paradev))
            .await
            .unwrap();
        assert!(p.core.state().next_steps.is_empty());
    }

    #[tokio::test]
    async fn the_paradev_step_goes_once_the_host_runs_even_when_paradev_does_not_open() {
        let (_server, base) =
            paradev_server(serde_json::json!({"instabox-bridge": "t3"}), "active").await;
        let dir = tempfile::tempdir().unwrap();
        let app = ade::paradev::test_bundle(dir.path(), ade::paradev::BUNDLE_ID, "2.0.11", false);
        let home = tempfile::tempdir().unwrap();
        let core = Core::new(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            Arc::new(MemoryConnectedStore::default()),
            Arc::new(|_: &str, _: Option<&Path>| Err("no such app".to_string())),
            Arc::new(|_| {}),
            home.path().to_path_buf(),
        )
        .with_apps(
            Arc::new(move |ade| (ade == Ade::Paradev).then(|| app.clone())),
            Arc::new(|_, _| true),
        );
        let core = Arc::new(core);
        sign_in_as(&core, &base, 7);
        // The connect reads Paradev's version: the one set here, never this computer's.
        core.update(|i| i.state.set_desktop(Ade::Paradev, Some("2.0.11".into())));
        core.refresh(false).await;
        core.update(|i| i.state.next_steps = vec![paradev_step()]);
        let r = core.connect_sandbox("m1", Some(Ade::Paradev)).await;
        assert_eq!(r.unwrap_err().message, "no such app");
        assert!(core.state().next_steps.is_empty());
    }

    #[tokio::test]
    async fn the_paradev_step_goes_once_the_host_runs_even_when_paradev_then_fails_its_check() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let (_server, base) =
            paradev_server(serde_json::json!({"instabox-bridge": "t3"}), "active").await;
        let dir = tempfile::tempdir().unwrap();
        let app = ade::paradev::test_bundle(dir.path(), ade::paradev::BUNDLE_ID, "2.0.11", false);
        let home = tempfile::tempdir().unwrap();
        let (core, opened) = recording_core(
            base.clone(),
            Arc::new(MemoryKeyStore::default()),
            Arc::new(MemorySshStore::default()),
            home.path().to_path_buf(),
        );
        // Paradev passes the check before the sandbox is read, then fails the one right before
        // it opens: removed or replaced meanwhile.
        let broken = Arc::new(AtomicBool::new(false));
        let fails = broken.clone();
        let core = Arc::new(core.with_apps(
            Arc::new(move |ade| (ade == Ade::Paradev).then(|| app.clone())),
            Arc::new(move |ade, _| ade == Ade::Paradev && !fails.load(SeqCst)),
        ));
        *core.hook.lock().unwrap() = Some(Arc::new(move |step: &str| {
            if step == "finish" {
                broken.store(true, SeqCst);
            }
        }));
        sign_in_as(&core, &base, 7);
        // The connect reads Paradev's version: the one set here, never this computer's.
        core.update(|i| i.state.set_desktop(Ade::Paradev, Some("2.0.11".into())));
        core.refresh(false).await;
        core.update(|i| i.state.next_steps = vec![paradev_step()]);
        let r = core.connect_sandbox("m1", Some(Ade::Paradev)).await;
        assert_eq!(
            r.unwrap_err().message,
            "Could not verify the Paradev app. Install it again from its official download."
        );
        assert!(
            core.state().next_steps.is_empty(),
            "the host runs: its set-up is done"
        );
        assert!(opened.lock().unwrap().is_empty());
    }

    // ---- the tray's actions ----

    #[tokio::test]
    async fn the_tray_open_in_orca_leaves_its_next_step_and_shows_the_popover() {
        let (_server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "orca", "instabox-ades": "orca"}))
                .await;
        let o = orca_core(&base, OrcaHere::Real);
        o.core.refresh(false).await;
        let shown = Mutex::new(0);
        // Open opens the sandbox's own ADE, Orca here.
        crate::tray::run_action(&o.core, "open", "m1", || *shown.lock().unwrap() += 1).await;
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        assert_eq!(*shown.lock().unwrap(), 1);
        assert_eq!(*o.opened.lock().unwrap(), [o.app.display().to_string()]);
        // Pause and resume show nothing, though the step still waits.
        for verb in ["pause", "resume", "unknown"] {
            crate::tray::run_action(&o.core, verb, "m1", || *shown.lock().unwrap() += 1).await;
        }
        assert_eq!(*shown.lock().unwrap(), 1);
        // After Done, Open opens Orca and shows nothing, also while the sandbox has a step of
        // another ADE: that step is not this Open's.
        o.core.dismiss_next_step("m1", Ade::Orca);
        let paseo = host_step("m1", Ade::Paseo, Some("ssh://instabox-dev-1"));
        o.core.update(|i| i.state.next_steps.push(paseo));
        crate::tray::run_action(&o.core, "open", "m1", || *shown.lock().unwrap() += 1).await;
        assert_eq!(*shown.lock().unwrap(), 1);
        assert_eq!(o.opened.lock().unwrap().len(), 2);
        o.core.probes_settled().await;
    }

    /// An Open from the tray menu holds the popover as one from the popover does, with a step
    /// or without; Pause and Resume hold nothing.
    #[tokio::test]
    async fn a_tray_open_holds_the_popover_like_any_open() {
        let (_server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "orca", "instabox-ades": "orca"}))
                .await;
        let o = orca_core(&base, OrcaHere::Real);
        let count = count_shows(&o.core);
        o.core.refresh(false).await;
        let shown = Mutex::new(0);
        crate::tray::run_action(&o.core, "open", "m1", || *shown.lock().unwrap() += 1).await;
        assert_eq!(*shown.lock().unwrap(), 1, "it leaves a step, which shows");
        assert!(o.core.holds_popover());
        o.core.release_popover();
        for verb in ["pause", "resume"] {
            crate::tray::run_action(&o.core, verb, "m1", || *shown.lock().unwrap() += 1).await;
            assert!(!o.core.holds_popover(), "{verb}");
        }
        // Without a step to show, it holds all the same.
        o.core.dismiss_next_step("m1", Ade::Orca);
        crate::tray::run_action(&o.core, "open", "m1", || *shown.lock().unwrap() += 1).await;
        assert_eq!(*shown.lock().unwrap(), 1);
        assert!(o.core.holds_popover());
        assert_eq!(shows(&count), 0, "the hold itself shows nothing");
        o.core.probes_settled().await;
    }

    #[tokio::test]
    async fn a_failed_tray_open_shows_its_error_and_no_next_step() {
        let (_server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "orca", "instabox-ades": "orca"}))
                .await;
        let o = orca_core(&base, OrcaHere::Missing);
        o.core.refresh(false).await;
        crate::tray::run_action(&o.core, "open", "m1", || panic!("nothing to show")).await;
        assert!(o.core.state().next_steps.is_empty());
        assert_eq!(
            o.core.state().error.map(|e| e.message).as_deref(),
            Some("Orca is not installed. Install it first.")
        );
    }

    // ---- the app checked again after the wake, and the Windows check ----

    /// Answers the read of `m1` that wakes it, and notes that the wake ran.
    struct WakeThen {
        machine: serde_json::Value,
        woke: Arc<std::sync::atomic::AtomicBool>,
    }

    impl wiremock::Respond for WakeThen {
        fn respond(&self, _: &wiremock::Request) -> wiremock::ResponseTemplate {
            self.woke.store(true, std::sync::atomic::Ordering::SeqCst);
            wiremock::ResponseTemplate::new(200).set_body_json(self.machine.clone())
        }
    }

    #[tokio::test]
    async fn an_orca_app_that_turns_invalid_during_the_wake_gets_no_token_host_or_launch() {
        use wiremock::Mock;
        use wiremock::matchers::{method, path};
        let mark = serde_json::json!({"instabox-bridge": "orca", "instabox-ades": "orca"});
        let (server, base) = cmux_server(mark.clone()).await;
        let woke = Arc::new(std::sync::atomic::AtomicBool::new(false));
        Mock::given(method("GET"))
            .and(path("/v1/machines/m1"))
            .respond_with(WakeThen {
                machine: serde_json::json!({
                    "id": "m1", "name": "dev 1", "state": "running",
                    "template": {"id": "agent-browser"}, "spec": {"vcpus": 2, "memMiB": 4096},
                    "metadata": mark, "orgId": "org-me"
                }),
                woke: woke.clone(),
            })
            .with_priority(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let app = ade::orca::test_bundle(dir.path(), ade::orca::BUNDLE_ID, "1.4.269");
        // The app passes until the wake, then it is replaced by one that fails the check.
        let replaced = woke.clone();
        let o = orca_core_with(
            &base,
            dir,
            app,
            true,
            Arc::new(move |ade, path| {
                ade == Ade::Orca
                    && !replaced.load(std::sync::atomic::Ordering::SeqCst)
                    && ade::orca::verify_with(path, |_| true)
            }),
        );
        o.core.refresh(false).await;
        let e = o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap_err();
        assert_eq!(
            e.message,
            "Could not verify the Orca app. Install it again from its official download."
        );
        assert!(
            woke.load(std::sync::atomic::Ordering::SeqCst),
            "the wake ran"
        );
        assert_eq!(o.core.state().error, Some(e));
        let r = requests(&server).await;
        assert!(
            !r.iter().any(|x| x.ends_with("/ssh-tokens")),
            "no token: {r:?}"
        );
        assert!(!o.home.path().join(".ssh").exists(), "no host written");
        assert!(o.opened.lock().unwrap().is_empty(), "nothing started");
    }

    #[tokio::test]
    async fn an_orca_exe_that_fails_the_windows_check_is_refused_at_action_time() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("Orca.exe");
        std::fs::write(&exe, ade::orca::test_exe([1, 4, 269, 0])).unwrap();
        // The Windows check, run here on whatever platform the test runs on.
        let o = orca_core_with(
            &base,
            dir,
            exe.clone(),
            true,
            Arc::new(|ade, path| ade == Ade::Orca && ade::orca::verify_exe(path)),
        );
        // A version found when the file was still good.
        o.core
            .update(|i| i.state.set_desktop(Ade::Orca, Some("1.4.269".into())));
        let good = ade::orca::test_exe([1, 4, 269, 0]);
        for (what, bytes) in [
            ("truncated", good[..0x250].to_vec()),
            (
                "another program",
                ade::orca::test_exe_named([1, 4, 269, 0], "Notepad"),
            ),
        ] {
            std::fs::write(&exe, &bytes).unwrap();
            for result in [
                o.core.connect_sandbox("m1", Some(Ade::Orca)).await,
                o.core.open_in_ade("m1", Some(Ade::Orca)).await,
            ] {
                assert_eq!(
                    result.unwrap_err().message,
                    "Could not verify the Orca app. Install it again from its official download.",
                    "{what}"
                );
            }
        }
        assert!(
            requests(&server).await.is_empty(),
            "nothing woken, marked or made"
        );
        assert!(o.opened.lock().unwrap().is_empty());
        assert!(!o.home.path().join(".ssh").exists());
        // The real file again: read fresh, it passes and that exe starts.
        std::fs::write(&exe, &good).unwrap();
        o.core.connect_sandbox("m1", Some(Ade::Orca)).await.unwrap();
        assert_eq!(o.core.state().next_steps, [orca_step("m1")]);
        assert_eq!(*o.opened.lock().unwrap(), [exe.display().to_string()]);
    }

    // ---- hosts of sandboxes no longer listed ----

    /// A list answer with the sandboxes `ids`, each like m1.
    fn listing(ids: &[&str]) -> serde_json::Value {
        let machines: Vec<serde_json::Value> = ids
            .iter()
            .map(|id| {
                serde_json::json!({
                    "id": id, "name": format!("box {id}"), "state": "running",
                    "template": {"id": "agent-browser"}, "spec": {"vcpus": 2, "memMiB": 4096},
                    "metadata": {}, "orgId": "org-me"
                })
            })
            .collect();
        serde_json::json!({"machines": machines, "nextCursor": null})
    }

    async fn list_answers(server: &wiremock::MockServer, body: wiremock::ResponseTemplate) {
        use wiremock::Mock;
        use wiremock::matchers::{method, path};
        Mock::given(method("GET"))
            .and(path("/v1/machines"))
            .respond_with(body)
            .with_priority(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn a_failed_delete_cleanup_is_logged_and_the_next_full_refresh_removes_the_host() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let (server, base) =
            cmux_server(serde_json::json!({"instabox-bridge": "orca", "instabox-ades": "orca"}))
                .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/machines/m1"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({
                "id": "op9", "machineId": "m1", "type": "delete", "state": "succeeded",
                "machine": null
            })))
            .mount(&server)
            .await;
        let o = orca_core(&base, OrcaHere::Real);
        o.core.refresh(false).await;
        o.core.open_in_ade("m1", Some(Ade::Orca)).await.unwrap();
        // The hosts file cannot be written while the sandbox is deleted.
        let hosts = ssh_config::hosts_path(o.home.path());
        let aside = hosts.with_extension("aside");
        std::fs::rename(&hosts, &aside).unwrap();
        std::fs::create_dir(&hosts).unwrap();
        o.core.delete("m1").await.unwrap();
        assert_eq!(o.core.state().error, None, "the delete itself succeeded");
        let logs = o.core.logs.lock().unwrap().clone();
        assert!(
            logs.iter()
                .any(|l| l.contains("SSH host of sandbox m1: could not remove it")),
            "{logs:?}"
        );
        std::fs::remove_dir(&hosts).unwrap();
        std::fs::rename(&aside, &hosts).unwrap();
        assert!(hosts_of(o.home.path()).contains("# instabox-sandbox m1\n"));
        // The sandbox is gone from the list: the next full refresh removes its host.
        list_answers(
            &server,
            ResponseTemplate::new(200).set_body_json(listing(&[])),
        )
        .await;
        o.core.refresh_and_sync(true).await;
        let deadline = Instant::now() + Duration::from_secs(5);
        while hosts_of(o.home.path()).contains("instabox-sandbox m1") {
            assert!(Instant::now() < deadline, "{}", hosts_of(o.home.path()));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Answers the machine list with `m1` only, and meanwhile writes the host of `m7`: a
    /// sandbox made while the list was read, whose host is newer than the list.
    struct ListWhileCreating {
        home: PathBuf,
    }

    impl wiremock::Respond for ListWhileCreating {
        fn respond(&self, _: &wiremock::Request) -> wiremock::ResponseTemplate {
            let t = token_left("ibssh_m7", chrono::Duration::days(20));
            ssh_config::write_host(&self.home, "m7", "new", &t, Some(7)).unwrap();
            wiremock::ResponseTemplate::new(200).set_body_json(listing(&["m1"]))
        }
    }

    #[tokio::test]
    async fn a_host_of_an_unlisted_sandbox_goes_whatever_its_token_and_a_listed_one_stays() {
        use wiremock::Mock;
        use wiremock::matchers::{method, path};
        let (server, base) = cmux_server(serde_json::json!({})).await;
        let o = orca_core(&base, OrcaHere::Real);
        Mock::given(method("GET"))
            .and(path("/v1/machines"))
            .respond_with(ListWhileCreating {
                home: o.home.path().to_path_buf(),
            })
            .with_priority(1)
            .mount(&server)
            .await;
        // Both tokens have 20 days: no renewal is due.
        host_with(
            &o,
            "m1",
            &token_left("ibssh_m1", chrono::Duration::days(20)),
        );
        host_with(
            &o,
            "m9",
            &token_left("ibssh_m9", chrono::Duration::days(20)),
        );
        // m7's token is kept already; its host comes while the list is read.
        o.core
            .ssh
            .save(
                "m7",
                Kind::Background,
                &token_left("ibssh_m7", chrono::Duration::days(20)),
            )
            .unwrap();
        let gone = o.core.refresh_and_find_gone(true).await;
        o.core.renew_ssh_hosts(gone).await;
        let hosts = hosts_of(o.home.path());
        assert!(hosts.contains("# instabox-sandbox m1\n"), "listed: {hosts}");
        assert!(
            !hosts.contains("instabox-sandbox m9"),
            "not listed: {hosts}"
        );
        assert!(
            hosts.contains("# instabox-sandbox m7\n"),
            "newer than the list: {hosts}"
        );
        assert_eq!(token_requests(&requests(&server).await), 0);
    }

    #[tokio::test]
    async fn a_failed_or_partial_machine_list_removes_no_host() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, ResponseTemplate};
        for partial in [false, true] {
            let (server, base) = cmux_server(serde_json::json!({})).await;
            if partial {
                // The first page comes back, the second fails.
                Mock::given(method("GET"))
                    .and(path("/v1/machines"))
                    .and(query_param("cursor", "c2"))
                    .respond_with(ResponseTemplate::new(500))
                    .with_priority(1)
                    .mount(&server)
                    .await;
                let mut first = listing(&["m2"]);
                first["nextCursor"] = serde_json::json!("c2");
                Mock::given(method("GET"))
                    .and(path("/v1/machines"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(first))
                    .with_priority(2)
                    .mount(&server)
                    .await;
            } else {
                list_answers(&server, ResponseTemplate::new(500)).await;
            }
            let o = orca_core(&base, OrcaHere::Real);
            host_with(
                &o,
                "m9",
                &token_left("ibssh_m9", chrono::Duration::days(20)),
            );
            let gone = o.core.refresh_and_find_gone(true).await;
            assert!(gone.is_none(), "partial: {partial}");
            o.core.renew_ssh_hosts(gone).await;
            assert!(
                hosts_of(o.home.path()).contains("# instabox-sandbox m9\n"),
                "partial: {partial}"
            );
        }
    }

    #[tokio::test]
    async fn a_list_of_another_account_removes_no_host() {
        let (server, base) = cmux_server(serde_json::json!({})).await;
        list_answers(
            &server,
            wiremock::ResponseTemplate::new(200).set_body_json(listing(&[])),
        )
        .await;
        let o = orca_core(&base, OrcaHere::Real);
        host_with(
            &o,
            "m9",
            &token_left("ibssh_m9", chrono::Duration::days(20)),
        );
        let gone = o.core.refresh_and_find_gone(true).await;
        assert_eq!(
            gone.as_ref().map(|g| g.ids.clone()),
            Some(vec!["m9".to_string()])
        );
        // The account changed before the pass: the old account's list says nothing now.
        let gone = gone.map(|g| Gone {
            account: g.account + 100,
            ids: g.ids,
            listed: g.listed,
        });
        o.core.renew_ssh_hosts(gone).await;
        assert!(hosts_of(o.home.path()).contains("# instabox-sandbox m9\n"));
    }

    /// The block of sandbox `id` in the hosts file of `home`, from its marker to its last line.
    fn block_of(home: &Path, id: &str) -> Option<String> {
        hosts_of(home)
            .split("\n\n")
            .find(|b| b.starts_with(&format!("# instabox-sandbox {id}\n")))
            .map(str::to_string)
    }

    /// The hosts file is shared by every account of this computer, in InstaADE and InstaADE
    /// Preview. A pass of account 7 renews and removes only its own hosts. Account 8's host, of a
    /// sandbox 7 does not list and with a token about to run out, stays byte for byte, and its
    /// sandbox is never asked about. An older host (no account) of a sandbox 7 does not list
    /// stays too. One that 7 lists becomes 7's, by one added line.
    #[tokio::test]
    async fn an_account_s_pass_touches_only_its_own_hosts() {
        use wiremock::ResponseTemplate;
        let (server, base) = cmux_server(serde_json::json!({})).await;
        list_answers(
            &server,
            ResponseTemplate::new(200).set_body_json(listing(&["m1", "m4"])),
        )
        .await;
        let o = orca_core(&base, OrcaHere::Real);
        let soon = token_left("ibssh_old", chrono::Duration::days(1));
        let later = token_left("ibssh_m4", chrono::Duration::days(20));
        host_with(&o, "m1", &soon);
        let home = o.home.path();
        ssh_config::write_host(home, "m2", "theirs", &soon, Some(8)).unwrap();
        ssh_config::write_host(home, "m3", "older", &soon, None).unwrap();
        ssh_config::write_host(home, "m4", "mine-older", &later, None).unwrap();
        o.core.ssh.save("m4", Kind::Background, &later).unwrap();
        let (m2, m3, m4) = (
            block_of(home, "m2").unwrap(),
            block_of(home, "m3").unwrap(),
            block_of(home, "m4").unwrap(),
        );
        let gone = o.core.refresh_and_find_gone(true).await;
        assert_eq!(
            gone.as_ref().map(|g| g.ids.clone()),
            Some(vec!["m2".to_string(), "m3".to_string()])
        );
        o.core.renew_ssh_hosts(gone).await;
        let m1 = block_of(home, "m1").unwrap();
        assert!(
            m1.contains("  User ibssh_new\n  StrictHostKeyChecking"),
            "{m1}"
        );
        assert!(m1.ends_with("  # instabox-account 7"), "{m1}");
        assert_eq!(block_of(home, "m2"), Some(m2), "another account's");
        assert_eq!(block_of(home, "m3"), Some(m3), "older, not listed");
        assert_eq!(
            block_of(home, "m4"),
            // m4 is the file's last block, so its text ends with its line end.
            Some(format!("{m4}  # instabox-account 7\n")),
            "older, listed: claimed, nothing else changes"
        );
        let r = requests(&server).await;
        assert_eq!(token_requests(&r), 1, "{r:?}");
        assert!(
            !r.iter().any(|x| x.contains("/m2") || x.contains("/m3")),
            "{r:?}"
        );
    }

    /// A sign-in of another account leaves the hosts file as it is. A sign-out removes the hosts
    /// of the account that signs out: its own, and older ones of its sandboxes. The hosts of
    /// other accounts, and older ones of sandboxes it does not list, stay byte for byte.
    #[tokio::test]
    async fn a_sign_out_removes_its_account_s_hosts_and_a_sign_in_none() {
        use wiremock::ResponseTemplate;
        let (server, base) = cmux_server(serde_json::json!({})).await;
        list_answers(
            &server,
            ResponseTemplate::new(200).set_body_json(listing(&["m1", "m3"])),
        )
        .await;
        let o = orca_core(&base, OrcaHere::Real);
        o.core.refresh(false).await;
        let t = token_left("ibssh_t", chrono::Duration::days(20));
        let home = o.home.path();
        host_with(&o, "m1", &t);
        ssh_config::write_host(home, "m2", "theirs", &t, Some(8)).unwrap();
        ssh_config::write_host(home, "m3", "mine-older", &t, None).unwrap();
        ssh_config::write_host(home, "m4", "older", &t, None).unwrap();
        let (m2, m4) = (block_of(home, "m2").unwrap(), block_of(home, "m4").unwrap());
        assert_eq!(o.core.sign_out().await, Ok(()));
        let left: Vec<String> = ssh_config::hosts(home)
            .unwrap()
            .into_iter()
            .map(|h| h.id)
            .collect();
        assert_eq!(left, ["m2", "m4"]);
        assert_eq!(block_of(home, "m2"), Some(m2.clone()));
        assert_eq!(block_of(home, "m4"), Some(m4));
        // Account 8 signs in on top of another session, here as in InstaADE Preview: nothing
        // in the file changes.
        let before = hosts_of(home);
        sign_in_as(&o.core, &base, 9);
        sign_in_as(&o.core, &base, 8);
        assert_eq!(hosts_of(home), before);
    }

    // ---- GitHub ----

    mod gh {
        use super::*;
        use crate::settings::{FileSettings, MemorySettings};
        use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering::SeqCst};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        const GH_LOG: &str = "! First copy your one-time code: ABCD-1234\nOpen this URL to continue in your web browser: https://github.com/login/device\n";

        /// The mock sandbox m1, which runs (m2 sleeps), and GitHub's CLI there: the status
        /// exits `status` (and names octocat on 0), and a login shows its code, then ends
        /// signed in at once while `ends`. `cmds`: every command m1 ran.
        struct Sandbox {
            server: MockServer,
            base: Url,
            status: Arc<AtomicI32>,
            ends: Arc<AtomicBool>,
            /// gh fails, as when the user denies the sign-in.
            fails: Arc<AtomicBool>,
            cmds: Arc<Mutex<Vec<String>>>,
        }

        async fn sandbox() -> Sandbox {
            let server = MockServer::start().await;
            let m = |id: &str, state: &str| {
                serde_json::json!({
                    "id": id, "name": format!("dev-{id}"), "state": state,
                    "template": {"id": "agent-browser"}, "spec": {"vcpus": 2, "memMiB": 4096},
                    "metadata": {}, "orgId": "org-me"
                })
            };
            let (m1, m2) = (m("m1", "running"), m("m2", "suspended"));
            for (p, body) in [
                (
                    "/v1/machines",
                    serde_json::json!({"machines": [m1, m2], "nextCursor": null}),
                ),
                ("/v1/machines/m1", m1.clone()),
                ("/v1/machines/m2", m2.clone()),
                (
                    "/v1/me",
                    serde_json::json!({"userId": 7, "login": "alex",
                        "org": {"id": "org-me", "tier": "pro", "kind": "personal"}}),
                ),
            ] {
                Mock::given(method("GET"))
                    .and(path(p))
                    .respond_with(ResponseTemplate::new(200).set_body_json(body))
                    .mount(&server)
                    .await;
            }
            let status = Arc::new(AtomicI32::new(21));
            let ends = Arc::new(AtomicBool::new(true));
            let fails = Arc::new(AtomicBool::new(false));
            let cmds = Arc::new(Mutex::new(Vec::new()));
            let (st, en, log) = (status.clone(), ends.clone(), cmds.clone());
            let fa = fails.clone();
            Mock::given(method("POST"))
                .and(path("/v1/machines/m1/exec"))
                .respond_with(move |req: &Request| {
                    let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                    let cmd = body["cmd"].as_str().unwrap().to_string();
                    log.lock().unwrap().push(cmd.clone());
                    let (stdout, code) = if cmd.contains("gh auth status") {
                        let code = st.load(SeqCst);
                        let out = if code == 0 { "octocat\n" } else { "" };
                        (out.to_string(), code)
                    } else if cmd.contains("mktemp -d") {
                        ("/tmp/instaade-gh.AbCdEf1234\n".to_string(), 0)
                    } else if cmd.starts_with("printf") {
                        if fa.load(SeqCst) {
                            let denied = "failed to authenticate via web browser: access_denied";
                            (format!("1\n{GH_LOG}{denied}\n"), 0)
                        } else {
                            let exit = if en.load(SeqCst) { "0" } else { "" };
                            (format!("{exit}\n{GH_LOG}"), 0)
                        }
                    } else if cmd.starts_with("gh auth setup-git") {
                        let who = "octocat\nThe Octocat\n583231+octocat@users.noreply.github.com\n";
                        (who.to_string(), 0)
                    } else {
                        (String::new(), 0)
                    };
                    ResponseTemplate::new(200).set_body_json(serde_json::json!(
                        {"stdout": stdout, "stderr": "", "exitCode": code, "timedOut": false}))
                })
                .mount(&server)
                .await;
            let base = Url::parse(&server.uri()).unwrap();
            Sandbox {
                server,
                base,
                status,
                ends,
                fails,
                cmds,
            }
        }

        /// A signed-in core that lists m1 and m2, records what it opens and copies, and counts
        /// how often it shows the popover. `settings`: as the app sets them, or none as in
        /// most tests.
        struct GhCore {
            core: Arc<Core>,
            opened: Arc<Mutex<Vec<String>>>,
            copied: Arc<Mutex<Vec<String>>>,
            shown: Arc<AtomicUsize>,
        }

        async fn core(base: &Url, settings: Option<Arc<dyn SettingsStore>>) -> GhCore {
            core_as(base, settings, 7).await
        }

        /// `core`, signed in as instabox user `user`.
        async fn core_as(
            base: &Url,
            settings: Option<Arc<dyn SettingsStore>>,
            user: i64,
        ) -> GhCore {
            let (core, opened) = recording_core(
                base.clone(),
                Arc::new(MemoryKeyStore::default()),
                Arc::new(MemorySshStore::default()),
                PathBuf::from("/nonexistent"),
            );
            let copied = Arc::new(Mutex::new(Vec::new()));
            let core = Arc::new(core.with_clipboard(SecretClipboard::new(
                Arc::new(RecordingClipboard(copied.clone())),
                Arc::new(|_| Box::pin(std::future::pending())),
            )));
            if let Some(s) = settings {
                core.set_settings(s);
            }
            let shown = Arc::new(AtomicUsize::new(0));
            let count = shown.clone();
            core.set_show_popover(Arc::new(move || {
                count.fetch_add(1, SeqCst);
            }));
            sign_in_as(&core, base, user);
            core.refresh(false).await;
            GhCore {
                core,
                opened,
                copied,
                shown,
            }
        }

        fn view(core: &Core, id: &str) -> Option<GithubView> {
            core.state().github.into_iter().find(|g| g.sandbox_id == id)
        }

        /// Waits briefly until sandbox `id`'s view passes `ok`.
        async fn view_when(core: &Core, id: &str, ok: impl Fn(&GithubView) -> bool) -> GithubView {
            for _ in 0..250 {
                if let Some(v) = view(core, id).filter(&ok) {
                    return v;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            panic!("no such view of {id}: {:?}", view(core, id));
        }

        #[tokio::test]
        async fn a_check_runs_one_command_on_a_running_sandbox_and_wakes_none() {
            let s = sandbox().await;
            let c = core(&s.base, None).await;
            c.core.github_status("m1").await.unwrap();
            let v = view(&c.core, "m1").unwrap();
            assert_eq!((v.status, v.later), (GithubStatus::SignedOut, false));
            assert_eq!(s.cmds.lock().unwrap().len(), 1);
            s.status.store(20, SeqCst);
            c.core.github_status("m1").await.unwrap();
            assert_eq!(view(&c.core, "m1").unwrap().status, GithubStatus::Missing);
            s.status.store(0, SeqCst);
            c.core.github_status("m1").await.unwrap();
            let v = view(&c.core, "m1").unwrap();
            assert_eq!(v.status, GithubStatus::SignedIn);
            assert_eq!(v.login.as_deref(), Some("octocat"));
            assert_eq!(v.commits_as, None);
            // A sleeping sandbox stays asleep, with no command and nothing known.
            c.core.github_status("m2").await.unwrap();
            assert_eq!(view(&c.core, "m2"), None);
            let reqs = s.server.received_requests().await.unwrap();
            assert!(
                !reqs
                    .iter()
                    .any(|r| r.method.as_str() == "POST" && r.url.path().contains("/m2"))
            );
            assert_eq!(s.cmds.lock().unwrap().len(), 3);
        }

        #[tokio::test]
        async fn a_sign_in_copies_the_code_opens_the_page_and_shows_the_account_until_done() {
            let s = sandbox().await;
            let c = core(&s.base, None).await;
            c.core.github_sign_in("m1").await.unwrap();
            assert_eq!(*c.copied.lock().unwrap(), ["ABCD-1234"]);
            assert_eq!(*c.opened.lock().unwrap(), [github::DEVICE_URL]);
            let v = view(&c.core, "m1").unwrap();
            assert_eq!(v.status, GithubStatus::SignedIn);
            assert_eq!(v.login.as_deref(), Some("octocat"));
            assert_eq!(
                v.commits_as,
                Some(CommitsAs {
                    name: "The Octocat".into(),
                    email: "583231+octocat@users.noreply.github.com".into(),
                })
            );
            assert_eq!(c.core.state().error, None);
            // A check while the block shows keeps it.
            s.status.store(0, SeqCst);
            c.core.github_status("m1").await.unwrap();
            assert!(view(&c.core, "m1").unwrap().commits_as.is_some());
            c.core.github_done("m1");
            let v = view(&c.core, "m1").unwrap();
            assert_eq!((v.status, v.commits_as), (GithubStatus::SignedIn, None));
        }

        #[tokio::test]
        async fn cancel_stops_the_sign_in_and_offers_it_again() {
            let s = sandbox().await;
            s.ends.store(false, SeqCst);
            let c = core(&s.base, None).await;
            let flow = c.core.clone();
            let task = tokio::spawn(async move { flow.github_sign_in("m1").await });
            let v = view_when(&c.core, "m1", |v| v.status == GithubStatus::Signing).await;
            assert_eq!(v.code.as_deref(), Some("ABCD-1234"));
            assert_eq!(v.url.as_deref(), Some(github::DEVICE_URL));
            assert!(v.copied);
            // A check while it signs in changes nothing.
            c.core.github_status("m1").await.unwrap();
            assert_eq!(view(&c.core, "m1").unwrap().status, GithubStatus::Signing);
            // Open page again opens the same page.
            c.core.github_open_page("m1").unwrap();
            assert_eq!(
                *c.opened.lock().unwrap(),
                [github::DEVICE_URL, github::DEVICE_URL]
            );
            c.core.github_cancel("m1");
            // Sign in waits until gh stopped: one sign-in runs on a sandbox at a time.
            assert_eq!(view(&c.core, "m1").unwrap().status, GithubStatus::Stopping);
            c.core.github_sign_in("m1").await.unwrap();
            assert_eq!(task.await.unwrap(), Ok(()));
            assert_eq!(view(&c.core, "m1").unwrap().status, GithubStatus::SignedOut);
            assert_eq!(c.core.state().error, None);
            let cmds = s.cmds.lock().unwrap().clone();
            assert!(
                cmds.last().unwrap().contains("kill -s TERM -- \"-$p\""),
                "{cmds:?}"
            );
            assert_eq!(cmds.iter().filter(|c| c.contains("mktemp -d")).count(), 1);
            assert!(c.core.github_open_page("m1").is_err());
        }

        #[tokio::test]
        async fn later_lasts_across_a_restart_until_its_sandbox_is_gone() {
            let s = sandbox().await;
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("settings.json");
            let saved = || -> serde_json::Value {
                serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap()
            };
            let c = core(&s.base, Some(Arc::new(FileSettings::new(file.clone())))).await;
            c.core.github_status("m1").await.unwrap();
            assert!(!view(&c.core, "m1").unwrap().later);
            c.core.github_later("m1").await.unwrap();
            assert!(view(&c.core, "m1").unwrap().later);
            assert_eq!(saved(), serde_json::json!({"githubLater": {"7": ["m1"]}}));

            // A restart: the full refresh reads it back.
            let again = core(&s.base, Some(Arc::new(FileSettings::new(file.clone())))).await;
            again.core.refresh_and_find_gone(true).await;
            again.core.github_status("m1").await.unwrap();
            assert!(view(&again.core, "m1").unwrap().later);

            // m1 is gone from the account's whole list: its Later goes too.
            let account = again.core.account();
            again
                .core
                .load_github_later(&Listed {
                    account,
                    ids: HashSet::from(["m2".to_string()]),
                })
                .await;
            assert_eq!(saved(), serde_json::json!({}));
            assert!(!again.core.lock().data().github_later.contains("m1"));
        }

        #[tokio::test]
        async fn an_offer_after_a_connect_holds_the_popover_until_later() {
            let s = sandbox().await;
            let c = core(&s.base, None).await;
            let (client, account) = c.core.signed_in().unwrap();
            // A check when the details open holds nothing.
            c.core.check_github(&client, "m1", account, false).await;
            assert!(!c.core.holds_popover());
            // One after a connect holds the popover, and shows it.
            c.core.check_github(&client, "m1", account, true).await;
            assert!(c.core.holds_popover());
            assert_eq!(c.shown.load(SeqCst), 1);
            // It belongs to no ADE: another pick in the switcher keeps it.
            c.core.set_picked(Some(Ade::Cmux));
            assert!(c.core.holds_popover());
            // Hiding the popover lets go.
            c.core.release_popover();
            assert!(!c.core.holds_popover());
            // A screen without the offer, such as Settings, is not held.
            c.core.set_screen(StepsShown::None);
            c.core.check_github(&client, "m1", account, true).await;
            assert!(!c.core.holds_popover());
            c.core.set_screen(StepsShown::Of("m1".into()));
            c.core.check_github(&client, "m1", account, true).await;
            assert!(c.core.holds_popover());
            // Later lets go, and an offer put off holds no more.
            c.core.github_later("m1").await.unwrap();
            assert!(!c.core.holds_popover());
            c.core.check_github(&client, "m1", account, true).await;
            assert!(!c.core.holds_popover());
            assert_eq!(c.shown.load(SeqCst), 2);
        }

        /// A sign-in holds the popover from the click until it ends, so the code and the wait stay
        /// in sight while GitHub's page has the focus. The hold only keeps the popover: it never
        /// shows it, nor takes the focus.
        #[tokio::test]
        async fn a_sign_in_holds_the_popover_while_it_waits_then_lets_go() {
            for end in ["success", "failure", "time-out", "cancel"] {
                let s = sandbox().await;
                s.ends.store(false, SeqCst);
                let c = core(&s.base, None).await;
                assert!(!c.core.holds_popover(), "{end}: nothing holds it yet");
                let flow = c.core.clone();
                let task = tokio::spawn(async move { flow.github_sign_in("m1").await });
                view_when(&c.core, "m1", |v| v.status == GithubStatus::Signing).await;
                assert!(c.core.holds_popover(), "{end}: held while the code shows");
                match end {
                    "success" => s.ends.store(true, SeqCst),
                    "failure" => s.fails.store(true, SeqCst),
                    "cancel" => {
                        c.core.github_cancel("m1");
                        assert!(c.core.holds_popover(), "held until gh stopped");
                    }
                    // The test wait of 500 ms runs out.
                    _ => {}
                }
                let r = task.await.unwrap();
                assert!(!c.core.holds_popover(), "{end}: let go once it ended");
                assert_eq!(c.shown.load(SeqCst), 0, "{end}: never shown or focused");
                match end {
                    "success" => {
                        assert_eq!(r, Ok(()));
                        // The green block stays until Done.
                        assert!(view(&c.core, "m1").unwrap().commits_as.is_some());
                    }
                    "cancel" => assert_eq!(r, Ok(())),
                    "failure" => assert!(r.unwrap_err().message.contains("access_denied")),
                    _ => assert_eq!(r.unwrap_err().message, "GitHub sign-in timed out"),
                }
            }
        }

        /// A sign-in's hold follows the rules of a next step's: hiding the popover lets go for
        /// good, and so does a screen that does not show the sandbox; one started where the
        /// screen does not show its sandbox holds nothing.
        #[tokio::test]
        async fn a_sign_in_s_hold_follows_the_next_step_rules() {
            let s = sandbox().await;
            s.ends.store(false, SeqCst);
            let c = core(&s.base, None).await;
            let sign_in =
                |core: Arc<Core>| tokio::spawn(async move { core.github_sign_in("m1").await });
            let cancel = |core: &Arc<Core>| core.github_cancel("m1");

            // From its details, then Escape or the icon.
            c.core.set_screen(StepsShown::Of("m1".into()));
            let task = sign_in(c.core.clone());
            view_when(&c.core, "m1", |v| v.status == GithubStatus::Signing).await;
            assert!(c.core.holds_popover());
            c.core.release_popover();
            assert!(!c.core.holds_popover());
            cancel(&c.core);
            assert_eq!(task.await.unwrap(), Ok(()));

            // From the list, then Settings.
            c.core.set_screen(StepsShown::All);
            let task = sign_in(c.core.clone());
            view_when(&c.core, "m1", |v| v.status == GithubStatus::Signing).await;
            assert!(c.core.holds_popover());
            c.core.set_screen(StepsShown::None);
            assert!(!c.core.holds_popover());
            c.core.set_screen(StepsShown::All);
            assert!(!c.core.holds_popover(), "a hold that ended stays ended");
            cancel(&c.core);
            assert_eq!(task.await.unwrap(), Ok(()));

            // While another sandbox's details show.
            c.core.set_screen(StepsShown::Of("m2".into()));
            let task = sign_in(c.core.clone());
            view_when(&c.core, "m1", |v| v.status == GithubStatus::Signing).await;
            assert!(!c.core.holds_popover());
            cancel(&c.core);
            assert_eq!(task.await.unwrap(), Ok(()));
            assert_eq!(c.shown.load(SeqCst), 0);
        }

        #[tokio::test]
        async fn a_create_checks_github_only_in_the_app() {
            let s = sandbox().await;
            let plain = core(&s.base, None).await;
            let account = plain.core.account();
            plain
                .core
                .finish_create(Ok("m1".into()), None, account)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(s.cmds.lock().unwrap().is_empty());
            assert_eq!(view(&plain.core, "m1"), None);

            let app = core(&s.base, Some(Arc::new(MemorySettings::default()))).await;
            let account = app.core.account();
            app.core
                .finish_create(Ok("m1".into()), None, account)
                .await
                .unwrap();
            let v = view_when(&app.core, "m1", |_| true).await;
            assert_eq!(v.status, GithubStatus::SignedOut);
            assert!(app.core.holds_popover());
            assert_eq!(app.shown.load(SeqCst), 1);
        }

        #[tokio::test]
        async fn a_sign_in_for_another_account_ends_with_nothing() {
            let s = sandbox().await;
            s.ends.store(false, SeqCst);
            let c = core(&s.base, None).await;
            let flow = c.core.clone();
            let task = tokio::spawn(async move { flow.github_sign_in("m1").await });
            view_when(&c.core, "m1", |v| v.status == GithubStatus::Signing).await;
            c.core.sign_out().await.unwrap();
            assert_eq!(
                task.await.unwrap().unwrap_err().message,
                "The account changed. Nothing was done."
            );
            assert!(c.core.state().github.is_empty());
            assert!(
                s.cmds
                    .lock()
                    .unwrap()
                    .last()
                    .unwrap()
                    .contains("kill -s TERM -- \"-$p\"")
            );
        }

        /// Two instabox users on this computer put off the sign-in on a sandbox of their
        /// shared workspace: the second one's Later does not undo the first one's.
        #[tokio::test]
        async fn two_users_each_keep_their_later_on_a_shared_sandbox() {
            let s = sandbox().await;
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("settings.json");
            let settings =
                || -> Arc<dyn SettingsStore> { Arc::new(FileSettings::new(file.clone())) };
            let first = core_as(&s.base, Some(settings()), 7).await;
            first.core.github_status("m1").await.unwrap();
            first.core.github_later("m1").await.unwrap();
            let second = core_as(&s.base, Some(settings()), 8).await;
            second.core.github_status("m1").await.unwrap();
            assert!(!view(&second.core, "m1").unwrap().later);
            second.core.github_later("m1").await.unwrap();

            // The first user again, after a restart: their Later stands.
            let again = core_as(&s.base, Some(settings()), 7).await;
            let account = again.core.account();
            let listed = HashSet::from(["m1".to_string(), "m2".to_string()]);
            again
                .core
                .load_github_later(&Listed {
                    account,
                    ids: listed,
                })
                .await;
            again.core.github_status("m1").await.unwrap();
            assert!(view(&again.core, "m1").unwrap().later);
        }
    }

    // ---- multi-account ----

    mod multi_account {
        use super::*;
        use crate::auth::{AuthMethod, MemoryAccountStore, StoredAccountMeta, StoredSecret};
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        fn api_machine(id: &str, name: &str, org_id: &str, state: &str) -> serde_json::Value {
            serde_json::json!({
                "id": id,
                "name": name,
                "state": state,
                "template": {"id": "agent-browser"},
                "spec": {"vcpus": 4, "memMiB": 8192},
                "autoSuspendAfterSeconds": 900,
                "metadata": {},
                "orgId": org_id,
                "free": false
            })
        }

        #[allow(clippy::too_many_arguments)]
        async fn mount_user(
            server: &MockServer,
            bearer: &str,
            user_id: i64,
            login: &str,
            me_org: serde_json::Value,
            orgs: serde_json::Value,
            machines: serde_json::Value,
            snapshots: serde_json::Value,
        ) {
            let auth_hdr = format!("Bearer {bearer}");
            Mock::given(method("GET"))
                .and(path("/v1/me"))
                .and(header("authorization", auth_hdr.clone()))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "userId": user_id,
                    "login": login,
                    "allowedSpecs": [{"vcpus": 2, "memMiB": 4096}, {"vcpus": 4, "memMiB": 8192}],
                    "org": me_org,
                    "idleChoicesSeconds": [300, 900, 1800],
                    "alwaysOnAllowed": false
                })))
                .mount(server)
                .await;
            Mock::given(method("GET"))
                .and(path("/v1/orgs"))
                .and(header("authorization", auth_hdr.clone()))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "orgs": orgs
                })))
                .mount(server)
                .await;
            Mock::given(method("GET"))
                .and(path("/v1/machines"))
                .and(header("authorization", auth_hdr.clone()))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "machines": machines,
                    "nextCursor": null
                })))
                .mount(server)
                .await;
            Mock::given(method("GET"))
                .and(path("/v1/snapshots"))
                .and(header("authorization", auth_hdr.clone()))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "snapshots": snapshots
                })))
                .mount(server)
                .await;
            Mock::given(method("GET"))
                .and(path("/v1/templates"))
                .and(header("authorization", auth_hdr))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "templates": [{"id": "agent-browser", "os": "linux", "creatable": true, "latest": true}]
                })))
                .mount(server)
                .await;
        }

        fn multi_core(
            base: Url,
            home: PathBuf,
            store: Arc<MemoryAccountStore>,
            ssh: Arc<MemorySshStore>,
            opened: Option<Arc<Mutex<Vec<String>>>>,
        ) -> Arc<Core> {
            let core = Core::new(
                base,
                Arc::new(MemoryKeyStore::default()),
                ssh,
                Arc::new(MemoryConnectedStore::default()),
                Arc::new(move |url, _| {
                    if let Some(log) = &opened {
                        log.lock().unwrap().push(url.to_string());
                    }
                    Ok(())
                }),
                Arc::new(|_| {}),
                home,
            );
            core.set_account_store(store);
            Arc::new(core)
        }

        #[tokio::test]
        async fn concurrent_oauth_and_api_key_accounts_default_to_all_accounts_and_deduplicate_machines()
         {
            let server = MockServer::start().await;
            mount_user(
                &server,
                "iba_alex",
                7,
                "alex",
                serde_json::json!({"id": "org-a1", "name": "alex", "tier": "free", "kind": "personal"}),
                serde_json::json!([
                    {"id": "org-a1", "name": "alex", "tier": "free", "kind": "personal", "personal": true, "allowedSpecs": []},
                    {"id": "org-a2", "name": "acme", "tier": "pro", "kind": "workspace", "personal": false, "allowedSpecs": [{"vcpus": 8, "memMiB": 16384}]}
                ]),
                serde_json::json!([
                    api_machine("m1", "dev-1", "org-a1", "running"),
                    api_machine("m_shared", "shared-box", "org-a2", "running")
                ]),
                serde_json::json!([
                    {"id": "s_a1", "name": "snap-a1", "template": {"id": "agent-browser"}, "status": "ready", "orgId": "org-a1"},
                    {"id": "s_a2", "name": "snap-a2", "template": {"id": "agent-browser"}, "status": "ready", "orgId": "org-a2"}
                ]),
            )
            .await;
            mount_user(
                &server,
                "ibk_sam",
                8,
                "sam",
                serde_json::json!({"id": "org-b1", "name": "sam", "tier": "pro", "kind": "personal"}),
                serde_json::json!([
                    {"id": "org-b1", "name": "sam", "tier": "pro", "kind": "personal", "personal": true, "allowedSpecs": [{"vcpus": 4, "memMiB": 8192}]}
                ]),
                serde_json::json!([
                    api_machine("m_shared", "shared-box", "org-b1", "running"),
                    api_machine("m2", "sam-box", "org-b1", "suspended")
                ]),
                serde_json::json!([]),
            )
            .await;

            let store = Arc::new(MemoryAccountStore::with_accounts(vec![
                (
                    StoredAccountMeta {
                        key: "acc-alex".into(),
                        auth_method: AuthMethod::Oauth,
                        user_id: Some(7),
                        login: Some("alex".into()),
                    },
                    StoredSecret::Tokens(tokens_of("iba_alex", 3600)),
                ),
                (
                    StoredAccountMeta {
                        key: "acc-sam".into(),
                        auth_method: AuthMethod::ApiKey,
                        user_id: Some(8),
                        login: Some("sam".into()),
                    },
                    StoredSecret::ApiKey("ibk_sam".into()),
                ),
            ]));
            let base = Url::parse(&server.uri()).unwrap();
            let core = multi_core(
                base.clone(),
                PathBuf::from("/nonexistent"),
                store.clone(),
                Arc::new(MemorySshStore::default()),
                None,
            );
            let s_copy = store.clone();
            let b_copy = base.clone();
            core.start_with_accounts(
                move || auth::load_accounts_from(&b_copy, None, s_copy),
                |_| None,
            )
            .await;

            let s = core.state();
            assert!(s.signed_in && !s.starting);
            assert_eq!(s.selected_account_id, None, "defaults to All Accounts");
            assert_eq!(s.org_id, None);
            assert_eq!(s.accounts.len(), 2);
            assert_eq!(s.accounts[0].auth_method, AuthMethod::Oauth);
            assert_eq!(s.accounts[0].orgs.len(), 2);
            assert_eq!(s.accounts[0].orgs[1].sizes[0].label, "8 vCPU / 16 GB");
            assert_eq!(s.accounts[0].orgs[1].snapshots.len(), 1);
            assert_eq!(s.accounts[1].auth_method, AuthMethod::ApiKey);
            // m1, m_shared (deduped), m2.
            let sids: Vec<_> = s.sandboxes.iter().map(|v| v.id.as_str()).collect();
            assert_eq!(sids, ["m1", "m_shared", "m2"]);
            assert_eq!(s.sandboxes[0].account_id, "acc-alex");
            assert_eq!(s.sandboxes[0].account_login.as_deref(), Some("alex"));
            assert_eq!(s.sandboxes[0].org_id, "org-a1");
            assert_eq!(s.sandboxes[0].org_name, "alex");
            assert_eq!(s.sandboxes[2].account_id, "acc-sam");
            assert_eq!(s.sandboxes[2].account_login.as_deref(), Some("sam"));
            assert!(core.client_for_sandbox("m1").is_some());
            assert!(core.client_for_sandbox("m2").is_some());
        }

        #[tokio::test]
        async fn sign_in_api_key_validates_empty_and_unauthorized_and_adds_alongside_existing_accounts()
         {
            let server = MockServer::start().await;
            mount_user(
                &server,
                "ibk_valid_2",
                8,
                "sam",
                serde_json::json!({"id": "org-b1", "name": "sam", "tier": "pro", "kind": "personal"}),
                serde_json::json!([
                    {"id": "org-b1", "name": "sam", "tier": "pro", "kind": "personal", "personal": true, "allowedSpecs": []}
                ]),
                serde_json::json!([api_machine("m2", "sam-box", "org-b1", "running")]),
                serde_json::json!([]),
            )
            .await;
            Mock::given(method("GET"))
                .and(path("/v1/me"))
                .and(header("authorization", "Bearer ibk_bad"))
                .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                    "error": {"code": "unauthenticated", "message": "Invalid token", "retryable": false}
                })))
                .mount(&server)
                .await;

            let store = Arc::new(MemoryAccountStore::with_accounts(vec![(
                StoredAccountMeta {
                    key: "acc-1".into(),
                    auth_method: AuthMethod::Oauth,
                    user_id: Some(7),
                    login: Some("alex".into()),
                },
                StoredSecret::Tokens(tokens_of("iba_alex", 3600)),
            )]));
            let base = Url::parse(&server.uri()).unwrap();
            let core = multi_core(
                base.clone(),
                PathBuf::from("/nonexistent"),
                store.clone(),
                Arc::new(MemorySshStore::default()),
                None,
            );
            let s_copy = store.clone();
            let b_copy = base.clone();
            core.start_with_accounts(
                move || auth::load_accounts_from(&b_copy, None, s_copy),
                |_| None,
            )
            .await;

            let err = core.sign_in_api_key("   ").await.unwrap_err();
            assert_eq!(err.message, "Enter an API key");
            assert_eq!(core.state().error.unwrap().message, "Enter an API key");

            let err = core.sign_in_api_key("ibk_bad").await.unwrap_err();
            assert_eq!(err.message, "Invalid API key. Check the key and try again.");
            assert_eq!(core.state().accounts.len(), 1);

            core.sign_in_api_key("  ibk_valid_2  ").await.unwrap();
            let s = core.state();
            assert_eq!(s.error, None);
            assert_eq!(s.accounts.len(), 2);
            assert_eq!(s.accounts[1].login.as_deref(), Some("sam"));
            assert_eq!(s.accounts[1].auth_method, AuthMethod::ApiKey);
            assert_eq!(s.selected_account_id, None, "resets to All Accounts on add");
            assert_eq!(store.list().unwrap().len(), 2);
        }

        #[tokio::test]
        async fn duplicate_user_id_replaces_existing_slot_and_retires_old_session() {
            let server = MockServer::start().await;
            mount_user(
                &server,
                "ibk_alex_new",
                7,
                "alex",
                serde_json::json!({"id": "org-a1", "name": "alex", "tier": "free", "kind": "personal"}),
                serde_json::json!([]),
                serde_json::json!([]),
                serde_json::json!([]),
            )
            .await;
            let store = Arc::new(MemoryAccountStore::with_accounts(vec![(
                StoredAccountMeta {
                    key: "acc-alex".into(),
                    auth_method: AuthMethod::Oauth,
                    user_id: Some(7),
                    login: Some("alex".into()),
                },
                StoredSecret::Tokens(tokens_of("iba_old", 3600)),
            )]));
            let base = Url::parse(&server.uri()).unwrap();
            let core = multi_core(
                base.clone(),
                PathBuf::from("/nonexistent"),
                store.clone(),
                Arc::new(MemorySshStore::default()),
                None,
            );
            let s_copy = store.clone();
            let b_copy = base.clone();
            core.start_with_accounts(
                move || auth::load_accounts_from(&b_copy, None, s_copy),
                |_| None,
            )
            .await;
            let old_session = core.lock().slots[0].session.clone().unwrap();

            core.sign_in_api_key("ibk_alex_new").await.unwrap();
            let s = core.state();
            assert_eq!(s.accounts.len(), 1, "replaces duplicate userId in place");
            assert_eq!(s.accounts[0].id, "acc-alex");
            assert_eq!(s.accounts[0].auth_method, AuthMethod::ApiKey);
            assert!(old_session.is_signed_out(), "old OAuth session was retired");
            let metas = store.list().unwrap();
            assert_eq!(metas.len(), 1);
            assert_eq!(metas[0].auth_method, AuthMethod::ApiKey);
        }

        #[tokio::test]
        async fn cancel_sign_in_aborts_pending_device_oauth_and_keeps_existing_accounts() {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v1/auth/device"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "deviceCode": "dc-1",
                    "userCode": "WAIT-9999",
                    "verificationUri": "https://auth.example.test/device",
                    "interval": 1,
                    "expiresIn": 600
                })))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/v1/auth/device/token"))
                .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                    "error": {"code": "authorization_pending", "message": "pending", "retryable": true}
                })))
                .mount(&server)
                .await;

            let store = Arc::new(MemoryAccountStore::with_accounts(vec![(
                StoredAccountMeta {
                    key: "acc-alex".into(),
                    auth_method: AuthMethod::ApiKey,
                    user_id: Some(7),
                    login: Some("alex".into()),
                },
                StoredSecret::ApiKey("ibk_alex".into()),
            )]));
            let opened = Arc::new(Mutex::new(Vec::new()));
            let base = Url::parse(&server.uri()).unwrap();
            let core = multi_core(
                base.clone(),
                PathBuf::from("/nonexistent"),
                store.clone(),
                Arc::new(MemorySshStore::default()),
                Some(opened.clone()),
            );
            let s_copy = store.clone();
            let b_copy = base.clone();
            core.start_with_accounts(
                move || auth::load_accounts_from(&b_copy, None, s_copy),
                |_| None,
            )
            .await;

            let flow = core.clone();
            let task = tokio::spawn(async move { flow.sign_in(Provider::GitHub).await });
            for _ in 0..100 {
                if core.state().sign_in_code.as_deref() == Some("WAIT-9999") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(core.state().sign_in_code.as_deref(), Some("WAIT-9999"));
            core.cancel_sign_in();
            assert_eq!(task.await.unwrap(), Ok(()));
            let s = core.state();
            assert_eq!(s.sign_in_code, None);
            assert_eq!(s.error, None);
            assert!(s.signed_in);
            assert_eq!(s.accounts.len(), 1);
            assert_eq!(s.accounts[0].id, "acc-alex");
        }

        #[tokio::test]
        async fn select_scope_and_explicit_create_target_route_to_chosen_account_and_org() {
            let server = MockServer::start().await;
            mount_user(
                &server,
                "ibk_alex",
                7,
                "alex",
                serde_json::json!({"id": "org-a1", "name": "alex", "tier": "free", "kind": "personal"}),
                serde_json::json!([
                    {"id": "org-a1", "name": "alex", "tier": "free", "kind": "personal", "personal": true, "allowedSpecs": []},
                    {"id": "org-a2", "name": "acme", "tier": "pro", "kind": "workspace", "personal": false, "allowedSpecs": [{"vcpus": 8, "memMiB": 16384}]}
                ]),
                serde_json::json!([
                    api_machine("m1", "a1-box", "org-a1", "running"),
                    api_machine("m2", "a2-box", "org-a2", "running")
                ]),
                serde_json::json!([]),
            )
            .await;
            mount_user(
                &server,
                "ibk_sam",
                8,
                "sam",
                serde_json::json!({"id": "org-b1", "name": "sam", "tier": "pro", "kind": "personal"}),
                serde_json::json!([
                    {"id": "org-b1", "name": "sam", "tier": "pro", "kind": "personal", "personal": true, "allowedSpecs": [{"vcpus": 4, "memMiB": 8192}]}
                ]),
                serde_json::json!([api_machine("m3", "sam-box", "org-b1", "running")]),
                serde_json::json!([]),
            )
            .await;
            let created_payload = Arc::new(Mutex::new(None::<(String, serde_json::Value)>));
            let cap = created_payload.clone();
            Mock::given(method("POST"))
                .and(path("/v1/machines"))
                .respond_with(move |req: &Request| {
                    let auth = req
                        .headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                    *cap.lock().unwrap() = Some((auth, body));
                    ResponseTemplate::new(202).set_body_json(serde_json::json!({
                        "id": "op1",
                        "machineId": "m4",
                        "type": "create",
                        "state": "succeeded",
                        "machine": api_machine("m4", "sam-new", "org-b1", "running")
                    }))
                })
                .mount(&server)
                .await;

            let store = Arc::new(MemoryAccountStore::with_accounts(vec![
                (
                    StoredAccountMeta {
                        key: "acc-alex".into(),
                        auth_method: AuthMethod::ApiKey,
                        user_id: Some(7),
                        login: Some("alex".into()),
                    },
                    StoredSecret::ApiKey("ibk_alex".into()),
                ),
                (
                    StoredAccountMeta {
                        key: "acc-sam".into(),
                        auth_method: AuthMethod::ApiKey,
                        user_id: Some(8),
                        login: Some("sam".into()),
                    },
                    StoredSecret::ApiKey("ibk_sam".into()),
                ),
            ]));
            let base = Url::parse(&server.uri()).unwrap();
            let core = multi_core(
                base.clone(),
                PathBuf::from("/nonexistent"),
                store.clone(),
                Arc::new(MemorySshStore::default()),
                None,
            );
            let s_copy = store.clone();
            let b_copy = base.clone();
            core.start_with_accounts(
                move || auth::load_accounts_from(&b_copy, None, s_copy),
                |_| None,
            )
            .await;

            core.select_scope(Some("acc-alex"), Some("org-a2")).unwrap();
            let s = core.state();
            assert_eq!(s.selected_account_id.as_deref(), Some("acc-alex"));
            assert_eq!(s.org_id.as_deref(), Some("org-a2"));
            assert_eq!(s.tier, "pro");
            assert_eq!(
                s.sandboxes
                    .iter()
                    .map(|v| v.id.as_str())
                    .collect::<Vec<_>>(),
                ["m2"]
            );

            core.select_scope(Some("acc-alex"), None).unwrap();
            let s = core.state();
            assert_eq!(s.selected_account_id.as_deref(), Some("acc-alex"));
            assert_eq!(s.org_id, None);
            assert_eq!(
                s.sandboxes
                    .iter()
                    .map(|v| v.id.as_str())
                    .collect::<Vec<_>>(),
                ["m1", "m2"]
            );

            core.select_scope(None, None).unwrap();
            let s = core.state();
            assert_eq!(s.selected_account_id, None);
            assert_eq!(
                s.sandboxes
                    .iter()
                    .map(|v| v.id.as_str())
                    .collect::<Vec<_>>(),
                ["m1", "m2", "m3"]
            );

            assert!(core.select_scope(None, Some("org-a2")).is_err());
            assert!(core.select_scope(Some("missing"), None).is_err());

            // In All Accounts mode, explicit create targets sam (acc-sam / org-b1).
            core.select_scope(None, None).unwrap();
            core.create_sandbox(CreateArgs {
                name: "sam-new".into(),
                snapshot_id: None,
                vcpus: 4,
                mem_mib: 8192,
                auto_suspend_after_seconds: Some(1800),
                ade: None,
                account_id: Some("acc-sam".into()),
                org_id: Some("org-b1".into()),
            })
            .await
            .unwrap();
            let (auth, body) = created_payload.lock().unwrap().clone().unwrap();
            assert_eq!(auth, "Bearer ibk_sam");
            assert_eq!(body["orgId"], "org-b1");
        }

        #[tokio::test]
        async fn sign_out_account_removes_only_exclusive_ssh_and_leaves_other_accounts_intact() {
            let server = MockServer::start().await;
            mount_user(
                &server,
                "iba_alex",
                7,
                "alex",
                serde_json::json!({"id": "org-a1", "name": "alex", "tier": "free", "kind": "personal"}),
                serde_json::json!([]),
                serde_json::json!([
                    api_machine("m1", "only-alex", "org-a1", "running"),
                    api_machine("m_shared", "shared", "org-a1", "running")
                ]),
                serde_json::json!([]),
            )
            .await;
            mount_user(
                &server,
                "ibk_sam",
                8,
                "sam",
                serde_json::json!({"id": "org-b1", "name": "sam", "tier": "pro", "kind": "personal"}),
                serde_json::json!([]),
                serde_json::json!([
                    api_machine("m_shared", "shared", "org-b1", "running"),
                    api_machine("m2", "only-sam", "org-b1", "running")
                ]),
                serde_json::json!([]),
            )
            .await;
            Mock::given(method("POST"))
                .and(path("/v1/auth/logout"))
                .and(header("authorization", "Bearer iba_alex"))
                .respond_with(ResponseTemplate::new(204))
                .expect(1)
                .mount(&server)
                .await;

            let home = tempfile::tempdir().unwrap();
            let ssh = Arc::new(MemorySshStore::default());
            for mid in ["m1", "m_shared", "m2"] {
                ssh.save(mid, Kind::Ordinary, &ssh_token()).unwrap();
                ssh.save(mid, Kind::Background, &ssh_token()).unwrap();
            }
            ssh_config::write_host(home.path(), "m1", "only-alex", &ssh_token(), Some(7)).unwrap();
            ssh_config::write_host(home.path(), "m_shared", "shared", &ssh_token(), Some(8))
                .unwrap();
            ssh_config::write_host(home.path(), "m2", "only-sam", &ssh_token(), Some(8)).unwrap();

            let store = Arc::new(MemoryAccountStore::with_accounts(vec![
                (
                    StoredAccountMeta {
                        key: "acc-alex".into(),
                        auth_method: AuthMethod::Oauth,
                        user_id: Some(7),
                        login: Some("alex".into()),
                    },
                    StoredSecret::Tokens(tokens_of("iba_alex", 3600)),
                ),
                (
                    StoredAccountMeta {
                        key: "acc-sam".into(),
                        auth_method: AuthMethod::ApiKey,
                        user_id: Some(8),
                        login: Some("sam".into()),
                    },
                    StoredSecret::ApiKey("ibk_sam".into()),
                ),
            ]));
            let base = Url::parse(&server.uri()).unwrap();
            let core = multi_core(
                base.clone(),
                home.path().to_path_buf(),
                store.clone(),
                ssh.clone(),
                None,
            );
            let s_copy = store.clone();
            let b_copy = base.clone();
            core.start_with_accounts(
                move || auth::load_accounts_from(&b_copy, None, s_copy),
                |_| None,
            )
            .await;

            core.sign_out_account("acc-alex").await.unwrap();
            assert_eq!(ssh.load("m1", Kind::Ordinary).unwrap(), None);
            assert_eq!(ssh.load("m1", Kind::Background).unwrap(), None);
            assert!(ssh.load("m_shared", Kind::Ordinary).unwrap().is_some());
            assert!(ssh.load("m_shared", Kind::Background).unwrap().is_some());
            assert!(ssh.load("m2", Kind::Ordinary).unwrap().is_some());
            assert!(ssh.load("m2", Kind::Background).unwrap().is_some());
            let hosts = std::fs::read_to_string(ssh_config::hosts_path(home.path())).unwrap();
            assert!(!hosts.contains("instabox-sandbox m1"), "{hosts}");
            assert!(hosts.contains("instabox-sandbox m_shared"), "{hosts}");
            assert!(hosts.contains("instabox-sandbox m2"), "{hosts}");
            let s = core.state();
            assert!(s.signed_in);
            assert_eq!(s.accounts.len(), 1);
            assert_eq!(s.accounts[0].id, "acc-sam");
            assert_eq!(store.list().unwrap().len(), 1);

            // Last account sign-out delegates to full sign_out.
            core.sign_out_account("acc-sam").await.unwrap();
            let s = core.state();
            assert!(!s.signed_in);
            assert!(s.accounts.is_empty());
            assert_eq!(store.list().unwrap(), vec![]);
            assert_eq!(ssh.load("m_shared", Kind::Ordinary).unwrap(), None);
            assert_eq!(ssh.load("m2", Kind::Ordinary).unwrap(), None);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        #[tokio::test]
        async fn refresh_401_expires_only_the_failed_oauth_account_when_other_accounts_exist() {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/v1/auth/refresh"))
                .respond_with(ResponseTemplate::new(401))
                .mount(&server)
                .await;
            mount_user(
                &server,
                "ibk_sam",
                8,
                "sam",
                serde_json::json!({"id": "org-b1", "name": "sam", "tier": "pro", "kind": "personal"}),
                serde_json::json!([]),
                serde_json::json!([api_machine("m2", "sam-box", "org-b1", "running")]),
                serde_json::json!([]),
            )
            .await;

            let store = Arc::new(MemoryAccountStore::with_accounts(vec![
                (
                    StoredAccountMeta {
                        key: "acc-alex".into(),
                        auth_method: AuthMethod::Oauth,
                        user_id: Some(7),
                        login: Some("alex".into()),
                    },
                    // Near-expiry triggers refresh on first request -> 401.
                    StoredSecret::Tokens(tokens_of("iba_expiring", 5)),
                ),
                (
                    StoredAccountMeta {
                        key: "acc-sam".into(),
                        auth_method: AuthMethod::ApiKey,
                        user_id: Some(8),
                        login: Some("sam".into()),
                    },
                    StoredSecret::ApiKey("ibk_sam".into()),
                ),
            ]));
            let base = Url::parse(&server.uri()).unwrap();
            let core = multi_core(
                base.clone(),
                PathBuf::from("/nonexistent"),
                store.clone(),
                Arc::new(MemorySshStore::default()),
                None,
            );
            let s_copy = store.clone();
            let b_copy = base.clone();
            core.start_with_accounts(
                move || auth::load_accounts_from(&b_copy, None, s_copy),
                |_| None,
            )
            .await;

            for _ in 0..100 {
                let s = core.state();
                if s.accounts.first().is_some_and(|a| a.expired) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let s = core.state();
            assert!(s.signed_in, "other account stays signed in");
            assert_eq!(s.accounts.len(), 2);
            assert!(s.accounts[0].expired);
            assert!(!s.accounts[1].expired);
            assert_eq!(
                s.sandboxes
                    .iter()
                    .map(|v| v.id.as_str())
                    .collect::<Vec<_>>(),
                ["m2"]
            );
            assert!(core.select_scope(Some("acc-alex"), None).is_err());
        }

        #[tokio::test]
        async fn legacy_keychain_migration_loads_through_start_with_accounts_and_backfills_meta() {
            let server = MockServer::start().await;
            mount_user(
                &server,
                "iba_legacy",
                7,
                "alex",
                serde_json::json!({"id": "org-a1", "name": "alex", "tier": "free", "kind": "personal"}),
                serde_json::json!([]),
                serde_json::json!([api_machine("m1", "legacy-box", "org-a1", "running")]),
                serde_json::json!([]),
            )
            .await;

            let store = Arc::new(MemoryAccountStore::with_legacy(tokens_of(
                "iba_legacy",
                3600,
            )));
            let base = Url::parse(&server.uri()).unwrap();
            let core = multi_core(
                base.clone(),
                PathBuf::from("/nonexistent"),
                store.clone(),
                Arc::new(MemorySshStore::default()),
                None,
            );
            let s_copy = store.clone();
            let b_copy = base.clone();
            core.start_with_accounts(
                move || auth::load_accounts_from(&b_copy, None, s_copy),
                |_| None,
            )
            .await;

            let s = core.state();
            assert!(s.signed_in);
            assert_eq!(s.accounts.len(), 1);
            assert_eq!(s.accounts[0].login.as_deref(), Some("alex"));
            assert_eq!(s.sandboxes.len(), 1);
            let metas = store.list().unwrap();
            assert_eq!(metas.len(), 1);
            assert_eq!(metas[0].user_id, Some(7));
            assert_eq!(metas[0].login.as_deref(), Some("alex"));
            assert_eq!(metas[0].auth_method, AuthMethod::Oauth);
        }

        #[tokio::test]
        async fn add_mcp_prefers_oauth_account_over_api_key_account() {
            let server = MockServer::start().await;
            mount_user(
                &server,
                "ibk_sam",
                8,
                "sam",
                serde_json::json!({"id": "org-b1", "name": "sam", "tier": "pro", "kind": "personal"}),
                serde_json::json!([]),
                serde_json::json!([]),
                serde_json::json!([]),
            )
            .await;
            mount_user(
                &server,
                "iba_alex",
                7,
                "alex",
                serde_json::json!({"id": "org-a1", "name": "alex", "tier": "free", "kind": "personal"}),
                serde_json::json!([]),
                serde_json::json!([]),
                serde_json::json!([]),
            )
            .await;
            Mock::given(method("POST"))
                .and(path("/v1/keys"))
                .and(header("authorization", "Bearer iba_alex"))
                .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                    "key": "ibk_mcp_created"
                })))
                .expect(1)
                .mount(&server)
                .await;

            let home = tempfile::tempdir().unwrap();
            let store = Arc::new(MemoryAccountStore::with_accounts(vec![
                (
                    StoredAccountMeta {
                        key: "acc-sam".into(),
                        auth_method: AuthMethod::ApiKey,
                        user_id: Some(8),
                        login: Some("sam".into()),
                    },
                    StoredSecret::ApiKey("ibk_sam".into()),
                ),
                (
                    StoredAccountMeta {
                        key: "acc-alex".into(),
                        auth_method: AuthMethod::Oauth,
                        user_id: Some(7),
                        login: Some("alex".into()),
                    },
                    StoredSecret::Tokens(tokens_of("iba_alex", 3600)),
                ),
            ]));
            let base = Url::parse(&server.uri()).unwrap();
            let core = multi_core(
                base.clone(),
                home.path().to_path_buf(),
                store.clone(),
                Arc::new(MemorySshStore::default()),
                None,
            );
            let s_copy = store.clone();
            let b_copy = base.clone();
            core.start_with_accounts(
                move || auth::load_accounts_from(&b_copy, None, s_copy),
                |_| None,
            )
            .await;
            // Even when API key account is selected, add_mcp routes through the OAuth slot.
            core.select_scope(Some("acc-sam"), None).unwrap();
            core.add_mcp(McpClient::Codex).await.unwrap();
            let codex_cfg =
                std::fs::read_to_string(home.path().join(".codex").join("config.toml")).unwrap();
            assert!(codex_cfg.contains("ibk_mcp_created"), "{codex_cfg}");
        }
    }
}
