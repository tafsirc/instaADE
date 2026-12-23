import fixture from "./fixtures/state.json";
import type { Mode } from "./ades";
import { modeKey, tipKey } from "./mode";
import type { AccountView, AdeId, AdeView, AppState, ErrorView, GitHubRepo, GithubView, NextStepView, OrbsView, OrgView, ProgressView, ProviderStatus, SandboxView } from "./types";

const SIGNED_OUT: Omit<GithubView, "sandboxId"> = { status: "signedOut", login: null, code: null, url: null, copied: false, commitsAs: null, later: false };
const SAMPLE_CODE = "4F2A-91BC";
const SAMPLE_ACCOUNT = { login: "octocat", commitsAs: { name: "The Octocat", email: "583231+octocat@users.noreply.github.com" } };

/** `?github=signedOut`, `signing` or `signedIn` shows that GitHub step on dev-workspace, and
 * `missing` a sandbox without the GitHub CLI. */
function seededGithub(): GithubView[] {
  const asked = typeof window !== "undefined" ? new URLSearchParams(window.location.search).get("github") : null;
  const sandboxId = fixture.sandboxes[0].id;
  if (asked === "signedOut") return [{ ...SIGNED_OUT, sandboxId }];
  if (asked === "signing") return [{ ...SIGNED_OUT, sandboxId, status: "signing", code: SAMPLE_CODE, url: "https://github.com/login/device", copied: true }];
  if (asked === "signedIn") return [{ ...SIGNED_OUT, sandboxId, status: "signedIn", ...SAMPLE_ACCOUNT }];
  if (asked === "missing") return [{ ...SIGNED_OUT, sandboxId, status: "missing" }];
  return [];
}

const query = typeof window !== "undefined" ? new URLSearchParams(window.location.search) : null;

/**
 * `?firstRun=` shows a first-run screen, again at each refresh: `picker` (a new user, asked
 * where they code), `empty` (no sandboxes yet, in Orca, with the tip), `empty-no-ade` (the
 * same in No ADE) or `tip` (the sample list with the tip). A new user has T3 Code and Orca on
 * this computer, as in the design.
 */
const FIRST_RUN: Record<string, Mode | null> = { picker: null, empty: "orca", "empty-no-ade": "instabox" };
const firstRun = query?.get("firstRun") ?? null;
const newUser = firstRun !== null && firstRun in FIRST_RUN;
const login = newUser ? "preview-new-user" : "preview";
if (firstRun !== null) {
  try {
    localStorage.removeItem(tipKey(login));
    const pick = FIRST_RUN[firstRun];
    if (pick) localStorage.setItem(modeKey(login), pick);
    else if (newUser) localStorage.removeItem(modeKey(login));
  } catch {
    // Storage is off: the app asks and tips anyway.
  }
}
if (query?.get("step") === "paradev-repo") {
  try {
    localStorage.setItem(modeKey(login), "paradev");
  } catch {
    // Storage is off: pick Paradev in the switcher to see the step.
  }
}

/** `?error=t3-pair` shows, in T3 Code, the error a new sandbox leaves when the user denies the
 * keychain to the T3 proxy. As in the app, a switch of the ADE drops it. */
const T3_PAIR_DENIED: ErrorView = { kind: "other", message: "The T3 proxy could not pair: Platform secure storage failure: User canceled the operation." };
const adeError = query?.get("error") === "t3-pair" ? T3_PAIR_DENIED : null;
if (adeError) {
  try {
    localStorage.setItem(modeKey(login), "t3");
  } catch {
    // Storage is off: pick T3 Code in the switcher.
  }
}

/** Every ADE a Mac can have. The shared fixture has no Paradev, Paseo, Herdr, Amp or Rex. */
const ADES = [
  ...fixture.ades,
  { id: "paradev", name: "Paradev", shortName: "Paradev", version: "2.0.11", downloadUrl: "https://github.com/paradevai/paradev/releases/latest", app: null },
  { id: "paseo", name: "Paseo", shortName: "Paseo", version: "0.17.4", downloadUrl: "https://github.com/getpaseo/paseo/releases/latest", app: null },
  { id: "herdr", name: "Herdr", shortName: "Herdr", version: "OpenSSH 10.3p1", downloadUrl: "https://learn.microsoft.com/windows-server/administration/openssh/openssh_install_firstuse", app: null },
  { id: "amp", name: "Amp", shortName: "Amp", version: "OpenSSH 10.3p1", downloadUrl: "https://learn.microsoft.com/windows-server/administration/openssh/openssh_install_firstuse", app: null },
  { id: "rex", name: "Rex", shortName: "Rex", version: "1.0.0", downloadUrl: "https://superlogical.com/rex", app: null },
] as AdeView[];

/** `?step=paradev-repo` shows Paradev's repo step on dev-workspace, as on a new sandbox: Sign in
 * to GitHub first, whose fake sign-in then moves the step to Choose a repo. With
 * `?github=signing` it shows the code, and with `?github=signedIn` Choose a repo. It picks
 * Paradev, where the step came, so it shows at once. */
function seededSteps(): NextStepView[] {
  if (query?.get("step") !== "paradev-repo") return [];
  return [{ sandboxId: fixture.sandboxes[0].id, ade: "paradev", alias: null, address: null, seen: null, kind: "addRepo", repo: null, cameIn: "paradev" }];
}

/** Sample repos for the repo picker, newest first: more than its list shows at once. */
const hoursAgo = (n: number) => new Date(Date.now() - n * 3_600_000).toISOString();
const SAMPLE_REPOS: GitHubRepo[] = [
  { fullName: "octocat/insforge-templates", private: true, fork: false, updatedAt: hoursAgo(2) },
  { fullName: "octocat/instaADE", private: false, fork: false, updatedAt: hoursAgo(5) },
  { fullName: "octocat/a-repo-with-a-rather-long-name-that-does-not-fit", private: true, fork: false, updatedAt: hoursAgo(20) },
  { fullName: "octocat/Paradev", private: false, fork: true, updatedAt: hoursAgo(30) },
  { fullName: "octocat/Hello-World", private: false, fork: false, updatedAt: hoursAgo(72) },
  { fullName: "octocat/Spoon-Knife", private: false, fork: false, updatedAt: hoursAgo(200) },
  { fullName: "octocat/linguist", private: false, fork: true, updatedAt: hoursAgo(900) },
  { fullName: "octocat/docs", private: true, fork: false, updatedAt: hoursAgo(3000) },
];

/** `?sandboxes=35` fills the sample list up to that many sandboxes, as a big workspace has. */
function filler(listed: number): SandboxView[] {
  const want = Math.min(Number(query?.get("sandboxes")) || 0, 200);
  return Array.from({ length: Math.max(want - listed, 0) }, (_, i) => ({
    ...(fixture.sandboxes[2] as SandboxView),
    id: `preview-more-${i + 1}`,
    name: `project-${String(i + 1).padStart(2, "0")}`,
    state: i % 3 === 0 ? "running" : "paused",
    connected: false,
    ades: [],
    t3Version: null,
  }));
}

// In-memory sample data only. This module never calls the native or cloud APIs.
let state: AppState = {
  ...(structuredClone(fixture) as AppState),
  login,
  progress: null,
  oldApp: null,
  // `?guide=t3-switch` shows the T3 switch guide for dev-workspace.
  t3Switch: query?.get("guide") === "t3-switch"
    ? { ...fixture.t3Switch, id: fixture.sandboxes[0].id, name: "dev-workspace" }
    : null,
  nextSteps: seededSteps(),
  // Filled by the fake GitHub check when a sandbox's details open, or by `?github=`.
  github: seededGithub(),
  error: adeError,
  // Like a dev build: Settings shows the version and says updates are only for released builds.
  update: { current: fixture.update.current, enabled: false, step: "idle", version: null, percent: null, error: null },
  startAtLogin: false,
  ades: newUser ? ADES.map((a) => (a.id === "t3" || a.id === "orca" ? a : { ...a, version: null })) : ADES,
  sandboxes: (newUser ? [] : [
    ...fixture.sandboxes.slice(0, 3).map((s, i) => ({
      ...s,
      name: ["dev-workspace", "website", "experiment"][i],
      // Paradev's repo step comes once its host runs, which marks the sandbox with Paradev.
      ...(i === 0 && seededSteps().length ? { ades: [...s.ades, "paradev"] } : {}),
    })),
    ...[
      { id: "preview-api", name: "api-server", state: "running", connected: true, ades: ["t3", "cmux"] },
      { id: "preview-mobile", name: "mobile-app", state: "paused", connected: false, ades: ["orca", "paradev"] },
      { id: "preview-design", name: "design-system", state: "running", connected: false, ades: ["cmux", "paseo", "herdr"] },
      { id: "preview-staging", name: "staging", state: "paused", connected: true, ades: ["t3", "amp", "rex"] },
    ].map((machine) => ({
      ...fixture.sandboxes[2],
      ...machine,
      t3Version: machine.connected ? fixture.t3 : null,
    })),
  ]) as SandboxView[],
};
if (!newUser) state = { ...state, sandboxes: [...state.sandboxes, ...filler(state.sandboxes.length)] };
const listeners = new Set<(s: AppState) => void>();
/** The ADE the switcher picks, as the app last said (`set_screen`); null: No ADE. */
let picked: AdeId | null = null;

export function onPreviewState(cb: (s: AppState) => void) {
  // Each subscription owns its listener, including overlapping StrictMode mounts.
  const listener = (next: AppState) => cb(next);
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

const emitPreview = () => { for (const cb of listeners) cb(structuredClone(state)); };

// ---- a fake GitHub sign-in: a sample code, then a sample account a few seconds later ----

/** How long the fake sign-in waits for "Authorize", and Cancel of each one that waits. */
const AUTHORIZE_MS = 8000;
const cancels = new Map<string, () => void>();

function setGithub(id: string, patch: Partial<GithubView>) {
  const was = state.github.find((g) => g.sandboxId === id);
  const next: GithubView = { ...SIGNED_OUT, ...was, ...patch, sandboxId: id };
  state = { ...state, github: [...state.github.filter((g) => g.sandboxId !== id), next] };
  emitPreview();
}

async function previewGithubSignIn(id: string) {
  setGithub(id, { status: "starting" });
  await new Promise((r) => setTimeout(r, 600));
  setGithub(id, { status: "signing", code: SAMPLE_CODE, url: "https://github.com/login/device", copied: true });
  const cancelled = await new Promise<boolean>((resolve) => {
    const timer = setTimeout(() => resolve(false), AUTHORIZE_MS);
    cancels.set(id, () => {
      clearTimeout(timer);
      resolve(true);
    });
  });
  cancels.delete(id);
  if (cancelled) return setGithub(id, { status: "signedOut", code: null, url: null });
  setGithub(id, { status: "signedIn", code: null, url: null, ...SAMPLE_ACCOUNT });
}

function setSandbox(id: string, patch: Partial<SandboxView>) {
  allSandboxes = allSandboxes.map((s) => (s.id === id ? { ...s, ...patch } : s));
  state = { ...state, sandboxes: state.sandboxes.map((s) => s.id === id ? { ...s, ...patch } : s) };
}

// The next step of a connect, in place of the one the sandbox had in that ADE. As in the app,
// it came in the ADE the switcher picks now.
function showStep(step: Omit<NextStepView, "cameIn">) {
  const others = state.nextSteps.filter((n) => !(n.sandboxId === step.sandboxId && n.ade === step.ade));
  state = { ...state, nextSteps: [...others, { ...step, cameIn: picked }] };
}

/** Marks the sandbox with the ADE, and puts the ADE's next step on it. */
function connected(id: string, ade: AdeId) {
  const sandbox = state.sandboxes.find((s) => s.id === id)!;
  // Paradev sets the host up itself, so the app hands the setup over and marks nothing yet.
  if (ade === "paradev") {
    showStep({ sandboxId: id, ade, alias: null, address: null, seen: null, kind: null, repo: null });
    return;
  }
  setSandbox(id, { ades: [...new Set<AdeId>([...sandbox.ades, ade])],
    ...(ade === "t3" ? { connected: true, t3Version: state.t3 } : {}) });
  const alias = `instabox-${sandbox.name}`;
  if (ade === "orca") showStep({ sandboxId: id, ade, alias, address: null, seen: null, kind: null, repo: null });
  if (ade === "paseo" || ade === "rex") showStep({ sandboxId: id, ade, alias, address: `ssh://${alias}`, seen: null, kind: null, repo: null });
}

// ---- Amp orbs: `?orbs=setup`, `signin` or `connected` on a paid plan, `free` on the Free plan ----

const ORBS_PROVIDER = "preview-amp-orb-provider";
const ORBS_STATUS: ProviderStatus = {
  version: 1, signedIn: false, tokenSaved: false, service: "activating",
  image: { status: "building", snapshot: null, finishedAt: null, error: null },
  keyId: "wkey_preview", keyExpires: "2027-12-04T00:00:00Z",
};
const ORBS_CONNECTED: ProviderStatus = {
  ...ORBS_STATUS, signedIn: true, tokenSaved: true, service: "active",
  image: { status: "ready", snapshot: "amp-orb-base-1796054441", finishedAt: new Date().toISOString(), error: null },
};

function orbSandbox(id: string, name: string, sandboxState: SandboxView["state"], role: SandboxView["role"], size: string): SandboxView {
  return { ...(fixture.sandboxes[2] as SandboxView), id, name, state: sandboxState, size, role, connected: false, ades: [], t3Version: null,
    autoSleep: { seconds: 0, label: "Never" } };
}

function syncAccounts(s: AppState): AppState {
  const paidOrgs: OrgView[] = s.orgs.map((o) =>
    o.id === s.orgId ? { ...o, tier: s.tier, sizes: s.sizes, sleepChoices: s.sleepChoices, orbsAllowed: s.orbs.allowed } : o,
  );
  const accounts: AccountView[] = s.accounts.length
    ? s.accounts.map((a, idx) => (idx === 0 ? { ...a, login: s.login, orgs: paidOrgs } : a))
    : [];
  return { ...s, orgs: paidOrgs, accounts };
}

function seededOrbs(s: AppState): AppState {
  const asked = query?.get("orbs");
  if (!asked || asked === "free") return syncAccounts(s);
  const paid: AppState = {
    ...s, tier: "pro",
    sleepChoices: [...s.sleepChoices, { seconds: 0, label: "Never" }],
    sizes: [{ vcpus: 2, memMiB: 4096, label: "2 vCPU / 4 GB" }, { vcpus: 4, memMiB: 8192, label: "4 vCPU / 8 GB" }, { vcpus: 8, memMiB: 16384, label: "8 vCPU / 16 GB" }],
    orbs: { allowed: true, step: null, providerId: null, status: null },
  };
  if (asked === "setup") return syncAccounts(paid);
  const provider = orbSandbox(ORBS_PROVIDER, "amp-orb-provider", "running", "ampOrbProvider", "2 vCPU / 4 GB");
  const orbs = asked === "connected"
    ? [
      orbSandbox("preview-orb-1", "amp-3f2a9c00-0000-4000-8000-000000000001", "running", "ampOrb", "4 vCPU / 8 GB"),
      orbSandbox("preview-orb-2", "amp-81d07e00-0000-4000-8000-000000000002", "paused", "ampOrb", "8 vCPU / 16 GB"),
    ]
    : [];
  return syncAccounts({
    ...paid,
    sandboxes: [provider, ...orbs, ...paid.sandboxes],
    orbs: { ...paid.orbs, providerId: ORBS_PROVIDER, status: asked === "connected" ? ORBS_CONNECTED : ORBS_STATUS },
  });
}

function setOrbs(patch: Partial<OrbsView>) {
  state = { ...state, orbs: { ...state.orbs, ...patch } };
  emitPreview();
}

const orbsWait = (ms = 1500) => new Promise((r) => setTimeout(r, ms));

async function previewOrbsSetUp() {
  const had = state.sandboxes.some((s) => s.role === "ampOrbProvider");
  setOrbs({ step: had ? "installing" : "creating" });
  await orbsWait();
  if (!had) {
    state = { ...state, sandboxes: [orbSandbox(ORBS_PROVIDER, "amp-orb-provider", "running", "ampOrbProvider", "2 vCPU / 4 GB"), ...state.sandboxes] };
    setOrbs({ step: "installing" });
    await orbsWait();
  }
  setOrbs({ step: null, providerId: ORBS_PROVIDER, status: state.orbs.status ?? ORBS_STATUS });
}

async function previewOrbsSignIn() {
  await orbsWait(2500);
  setOrbs({ status: { ...(state.orbs.status ?? ORBS_STATUS), signedIn: true, tokenSaved: true, service: "active" } });
  await orbsWait(2500);
  setOrbs({ status: ORBS_CONNECTED });
}

async function previewOrbsRebuild() {
  setOrbs({ status: { ...(state.orbs.status ?? ORBS_CONNECTED), image: { ...ORBS_STATUS.image } } });
  await orbsWait(4000);
  setOrbs({ status: { ...(state.orbs.status ?? ORBS_CONNECTED), image: ORBS_CONNECTED.image } });
}

async function previewOrbsRemove() {
  if (state.sandboxes.some((s) => s.role === "ampOrb")) {
    throw { kind: "other", message: "Orb sandboxes are left. Delete their threads in Amp first, so Amp deletes their sandboxes too." };
  }
  setOrbs({ step: "removing" });
  await orbsWait();
  state = { ...state, sandboxes: state.sandboxes.filter((s) => s.role !== "ampOrbProvider") };
  setOrbs({ step: null, providerId: null, status: null });
}

// After the constants above: the sample state needs them.
state = seededOrbs(state);
let allSandboxes: SandboxView[] = structuredClone(state.sandboxes);
let extraAccounts = 0;

function visibleSandboxes(selectedAccountId: string | null, orgId: string | null): SandboxView[] {
  if (!selectedAccountId) return allSandboxes;
  const byAccount = allSandboxes.filter((s) => s.accountId === selectedAccountId);
  if (!orgId) return byAccount;
  const byOrg = byAccount.filter((s) => s.orgId === orgId);
  return byOrg.length > 0 || state.accounts.length > 1 ? byOrg : byAccount;
}

function applyScope(accountId: string | null, orgId: string | null) {
  if (!accountId) {
    const focus = state.accounts.find((a) => !a.expired);
    const org = focus?.orgs[0];
    state = {
      ...state,
      selectedAccountId: null,
      orgId: null,
      login: focus?.login ?? null,
      orgs: focus?.orgs ?? [],
      tier: org?.tier ?? "",
      sizes: org?.sizes ?? state.sizes,
      sleepChoices: org?.sleepChoices ?? state.sleepChoices,
      snapshots: org?.snapshots ?? state.snapshots,
      orbs: { ...state.orbs, allowed: org?.orbsAllowed ?? false },
      sandboxes: visibleSandboxes(null, null),
    };
    return;
  }
  const acct = state.accounts.find((a) => a.id === accountId && !a.expired);
  if (!acct) throw { kind: "other", message: "Unknown account" };
  const org = orgId ? acct.orgs.find((o) => o.id === orgId) : acct.orgs[0];
  if (orgId && !org) throw { kind: "other", message: "Unknown organization" };
  state = {
    ...state,
    selectedAccountId: acct.id,
    orgId: orgId ? org!.id : null,
    login: acct.login,
    orgs: acct.orgs,
    tier: org?.tier ?? "",
    sizes: org?.sizes ?? state.sizes,
    sleepChoices: org?.sleepChoices ?? state.sleepChoices,
    snapshots: org?.snapshots ?? state.snapshots,
    orbs: { ...state.orbs, allowed: org?.orbsAllowed ?? false },
    sandboxes: visibleSandboxes(acct.id, orgId),
  };
}

// ---- a fake create: as the API lists them, the new sandbox comes last ----

/** How long each step of the fake create takes. */
const CREATE_STEP_MS = 1500;
let made = 0;

async function previewCreate(args: Record<string, unknown>) {
  const ade = (args.ade as AdeId | undefined) ?? null;
  const targetAccountId = (args.accountId as string | undefined) ?? state.selectedAccountId ?? state.accounts[0]?.id ?? "acc-1";
  const targetAccount = state.accounts.find((a) => a.id === targetAccountId) ?? state.accounts[0];
  const targetOrgId = (args.orgId as string | undefined) ?? state.orgId ?? targetAccount?.orgs[0]?.id ?? "org-me";
  const targetOrg = targetAccount?.orgs.find((o) => o.id === targetOrgId) ?? targetAccount?.orgs[0];
  const wait = () => new Promise((r) => setTimeout(r, CREATE_STEP_MS));
  const step = (patch: Partial<ProgressView>) => {
    if (state.progress) state = { ...state, progress: { ...state.progress, ...patch } };
    emitPreview();
  };
  state = { ...state, progress: { kind: "create", step: "creating", machineId: null, ade, error: null } };
  emitPreview();
  await wait();
  const id = `preview-new-${++made}`;
  const size = `${args.vcpus} vCPU / ${Number(args.memMiB) / 1024} GB`;
  const sandbox: SandboxView = {
    ...(fixture.sandboxes[2] as SandboxView),
    id,
    name: String(args.name),
    state: "creating",
    size,
    connected: false,
    ades: [],
    t3Version: null,
    accountId: targetAccount?.id ?? targetAccountId,
    accountLogin: targetAccount?.login ?? state.login ?? null,
    orgId: targetOrg?.id ?? targetOrgId,
    orgName: targetOrg?.name ?? targetOrgId,
  };
  allSandboxes = [...allSandboxes, sandbox];
  state = { ...state, sandboxes: visibleSandboxes(state.selectedAccountId, state.orgId) };
  step({ machineId: id });
  await wait();
  setSandbox(id, { state: "running" });
  if (ade) {
    step({ step: "installing" });
    await wait();
    connected(id, ade);
  }
  state = { ...state, progress: null };
  emitPreview();
}

export async function invokePreview(command: string, args: Record<string, unknown> = {}): Promise<unknown> {
  const patchSandbox = (patch: Partial<SandboxView>) => setSandbox(String(args.id), patch);
  switch (command) {
    case "get_state": return structuredClone(state);
    case "agent_status": return false;
    // GitHub: a running sandbox checked for the first time is signed out.
    case "github_status": {
      const id = String(args.id);
      const running = state.sandboxes.some((s) => s.id === id && s.state === "running");
      if (running && !state.github.some((g) => g.sandboxId === id)) setGithub(id, {});
      return undefined;
    }
    case "github_sign_in": return previewGithubSignIn(String(args.id));
    case "github_cancel": cancels.get(String(args.id))?.(); return undefined;
    // Nothing opens in the preview.
    case "github_open_page": return undefined;
    case "github_done": setGithub(String(args.id), { commitsAs: null }); return undefined;
    case "github_later": setGithub(String(args.id), { later: true }); return undefined;
    // The repo picker: sample repos, then a fake clone that is ready a few seconds later.
    case "github_repos": await new Promise((r) => setTimeout(r, 400)); return SAMPLE_REPOS;
    case "open_repo": {
      const id = String(args.id);
      const setRepo = (repo: NextStepView["repo"]) => {
        state = { ...state, nextSteps: state.nextSteps.map((n) => (n.sandboxId === id && n.kind === "addRepo" ? { ...n, repo } : n)) };
        emitPreview();
      };
      const fullName = String(args.repo);
      setRepo({ fullName, status: "cloning", error: null });
      await new Promise((r) => setTimeout(r, 4000));
      if (state.nextSteps.some((n) => n.sandboxId === id && n.repo?.status === "cloning")) setRepo({ fullName, status: "ready", error: null });
      return undefined;
    }
    case "cancel_repo":
      state = { ...state, nextSteps: state.nextSteps.map((n) => (n.sandboxId === args.id && n.repo?.status === "cloning" ? { ...n, repo: null } : n)) };
      break;
    // No repo? Open a session: like a new sandbox, git has a name and email only once GitHub
    // signed in there. The error names only what the repo step offers, as in the app. Nothing
    // opens in the preview.
    case "open_session": {
      const id = String(args.id);
      const name = state.sandboxes.find((s) => s.id === id)?.name ?? id;
      const status = state.github.find((g) => g.sandboxId === id)?.status;
      if (status === "signedIn") return undefined;
      const fix = status === "missing" ? `${name} has no GitHub CLI to set them. Set git's user.name and user.email there, then try again.` : "Click Sign in to GitHub first. It sets them.";
      throw { kind: "other", message: `Paradev needs git's name and email on ${name} for a session. ${fix}` };
    }
    case "ssh_command": return "ssh preview@example.invalid";
    case "sign_in": {
      if (state.accounts.length === 0) {
        const restored = syncAccounts({ ...fixture, login, orgs: fixture.orgs, sizes: state.sizes, sleepChoices: state.sleepChoices } as AppState).accounts;
        state = { ...state, signedIn: true, accounts: restored, selectedAccountId: restored[0]?.id ?? null, orgId: restored[0]?.orgs[0]?.id ?? null };
      } else {
        const n = ++extraAccounts + 1;
        const id = `acc-${n}`;
        const accLogin = `user-${n}`;
        const orgId = `org-${n}`;
        const newAcct: AccountView = {
          id,
          login: accLogin,
          authMethod: "oauth",
          expired: false,
          orgs: [{ id: orgId, name: accLogin, tier: "free", personal: true, sizes: fixture.sizes, sleepChoices: fixture.sleepChoices, snapshots: [], orbsAllowed: false }],
        };
        state = { ...state, signedIn: true, accounts: [...state.accounts, newAcct], signInCode: null, error: null };
        applyScope(null, null);
      }
      break;
    }
    case "sign_in_api_key": {
      const key = String(args.key ?? "").trim();
      if (!key) throw { kind: "other", message: "Enter an API key" };
      const n = ++extraAccounts + 1;
      const id = `acc-key-${n}`;
      const accLogin = `key-user-${n}`;
      const orgId = `org-key-${n}`;
      const newAcct: AccountView = {
        id,
        login: accLogin,
        authMethod: "apiKey",
        expired: false,
        orgs: [{ id: orgId, name: accLogin, tier: "pro", personal: true, sizes: fixture.sizes, sleepChoices: fixture.sleepChoices, snapshots: [], orbsAllowed: false }],
      };
      state = { ...state, signedIn: true, accounts: [...state.accounts, newAcct], signInCode: null, error: null };
      applyScope(null, null);
      break;
    }
    case "cancel_sign_in":
      state = { ...state, signInCode: null, error: null };
      break;
    case "sign_out_account": {
      const id = String(args.id ?? "");
      const remaining = state.accounts.filter((a) => a.id !== id);
      if (remaining.length === 0) {
        allSandboxes = [];
        state = { ...state, signedIn: false, accounts: [], selectedAccountId: null, orgId: null, login: null, sandboxes: [], nextSteps: [], github: [] };
      } else {
        allSandboxes = allSandboxes.filter((s) => s.accountId !== id);
        state = { ...state, accounts: remaining };
        applyScope(null, null);
      }
      break;
    }
    // The next steps belong to the account, as in the app.
    case "sign_out":
      state = { ...state, signedIn: false, accounts: [], selectedAccountId: null, orgId: null, nextSteps: [], github: [] };
      break;
    case "select_scope":
      applyScope((args.accountId as string | null | undefined) ?? null, (args.orgId as string | null | undefined) ?? null);
      break;
    case "switch_org": {
      const oid = String(args.orgId ?? "");
      const owner = state.accounts.find((a) => !a.expired && a.orgs.some((o) => o.id === oid));
      if (owner) applyScope(owner.id, oid);
      else {
        const org = state.orgs.find((o) => o.id === oid);
        if (org) state = { ...state, orgId: org.id, tier: org.tier };
      }
      break;
    }
    case "pause": patchSandbox({ state: "paused" }); break;
    case "resume": patchSandbox({ state: "running" }); break;
    case "create_sandbox": return previewCreate(args);
    case "connect_sandbox": {
      const sandbox = state.sandboxes.find((s) => s.id === args.id);
      const ade = args.ade;
      if (!sandbox || (ade !== "t3" && ade !== "cmux" && ade !== "orca" && ade !== "paradev" && ade !== "paseo" && ade !== "herdr" && ade !== "amp" && ade !== "rex")) throw { kind: "other", message: "Unknown sandbox or ADE in this preview." };
      connected(sandbox.id, ade);
      break;
    }
    case "reinstall_t3": patchSandbox({ updatePending: false, t3Version: state.t3 }); break;
    case "delete":
      allSandboxes = allSandboxes.filter((s) => s.id !== args.id);
      state = {
        ...state,
        sandboxes: state.sandboxes.filter((s) => s.id !== args.id),
        nextSteps: state.nextSteps.filter((n) => n.sandboxId !== args.id),
        github: state.github.filter((g) => g.sandboxId !== args.id),
      };
      break;
    // The preview has no popover to hide or hold. It keeps the switcher's pick, for the steps.
    case "hide_popover":
      return undefined;
    case "set_screen":
      picked = (args.ade as AdeId | null | undefined) ?? null;
      return undefined;
    case "dismiss_next_step": {
      const repoStep = state.nextSteps.some((n) => n.sandboxId === args.id && n.ade === args.ade && n.kind === "addRepo");
      state = { ...state, nextSteps: state.nextSteps.filter((n) => !(n.sandboxId === args.id && n.ade === args.ade)) };
      // As in the app: the repo step showed the GitHub sign-in, so the account block goes with it.
      if (repoStep) state = { ...state, github: state.github.map((g) => (g.sandboxId === args.id ? { ...g, commitsAs: null } : g)) };
      break;
    }
    case "resize": patchSandbox({ size: `${args.vcpus} vCPU / ${Number(args.memMiB) / 1024} GB` }); break;
    case "set_auto_sleep": {
      const choice = state.sleepChoices.find((c) => c.seconds === args.seconds);
      if (choice) patchSandbox({ autoSleep: choice });
      break;
    }
    case "set_start_at_login": state = { ...state, startAtLogin: Boolean(args.on) }; break;
    case "dismiss_progress": state = { ...state, progress: null }; break;
    // The preview's other errors live only in the screen that showed them, which a switch
    // clears. As in the app, the seeded ADE error goes while the error line still shows it.
    case "ade_switched":
      if (adeError && state.error?.message === adeError.message) state = { ...state, error: null };
      break;
    case "dismiss_old_app": state = { ...state, oldApp: null }; break;
    // Nothing is copied: there is no T3 proxy here.
    case "copy_t3_switch_url": return undefined;
    case "close_t3_switch": state = { ...state, t3Switch: null }; break;
    case "orbs_set_up": return previewOrbsSetUp();
    case "orbs_refresh": return undefined;
    case "orbs_sign_in": void previewOrbsSignIn(); return undefined;
    case "orbs_rebuild_image": void previewOrbsRebuild(); return undefined;
    case "orbs_remove": return previewOrbsRemove();
    default:
      throw { kind: "other", message: "This is a browser preview. Use the InstaADE menu bar app for this action." };
  }
  emitPreview();
  return undefined;
}
