import { useState } from "react";
import type { MouseEvent, ReactNode } from "react";
import { agentSignIn, isBrowserPreview, pause, reinstallT3, resume, selectScope, T3_DOWNLOAD_URL } from "./api";
import type { Agent } from "./api";
import { AdeMissing } from "./AdeCards";
import { AdeBadge, adeName, connectedHere, hasAde, localAde } from "./ades";
import type { Mode } from "./ades";
import { AGENTS, agentKey, BUSY, cap, isAsleep, Line, openExternal, StateDot, stateLabel, thisComputer } from "./common";
import type { AgentCache, OnAgentStatus, Run } from "./common";
import { GitHubStep } from "./GitHubSignIn";
import { ExternalLink, Gear, Plus } from "./icons";
import pauseIcon from "./assets/machine-card/pause.svg";
import dotsIcon from "./assets/machine-card/dots.svg";
import runningIcon from "./assets/machine-card/status.svg";
import AdeLogo from "./AdeLogo";
import { OrbsCard, RoleLine } from "./AmpOrbs";
import playIcon from "./assets/main-view/play.svg";
import unfold from "./assets/main-view/unfold.svg";
import NextSteps from "./NextSteps";
import Progress, { ProgressBar, stepText } from "./Progress";
import SelectMenu from "./SelectMenu";
import type { SelectOption } from "./SelectMenu";
import type { AccountView, AdeId, AppState, SandboxView } from "./types";
import { updateOffered } from "./UpdatesSection";

const DASHBOARD_URL = "https://dashboard.instabox.sh/dashboard/machines";

/** What a create that has no sandbox yet looks like: the name and size the form sent. */
export interface PendingCreate {
  name: string;
  size: string;
}

/** The one line under a row, by priority. Agent lines come only from statuses the details view fetched. */
export type RowLine =
  | { kind: "progress" }
  | { kind: "update" }
  | { kind: "desktopBehind" }
  | { kind: "open"; ade: AdeId }
  | { kind: "install"; ade: AdeId }
  | { kind: "agent"; agent: Agent; label: string }
  | null;

/** Plain Instabox shows no ADE line; an ADE mode shows Open or Install on every row. */
export function rowLine(s: SandboxView, state: AppState, agents: AgentCache, mode: Mode): RowLine {
  if (state.progress && state.progress.machineId === s.id) return { kind: "progress" };
  // Amp runs the sandboxes of Amp orbs: no ADE line, update or agent sign-in.
  if (s.role) return null;
  // Updates belong to the installed ADE, independently of the selected mode.
  if (s.updatePending && !s.desktopBehind) return { kind: "update" };
  if (s.desktopBehind) return { kind: "desktopBehind" };
  if (mode !== "instabox") return { kind: hasAde(s, mode) ? "open" : "install", ade: mode };
  if (s.state === "running") {
    const a = AGENTS.find((x) => agents[agentKey(s.id, x.id)] === false);
    if (a) return { kind: "agent", agent: a.id, label: a.label };
  }
  return null;
}

/** The actions of the list and its rows, which App runs. */
export interface ListActions {
  /** Opens the sandbox in the ADE; one without it gets it first. */
  onOpen: (id: string, ade: AdeId) => void;
  /** Sets the ADE up on the sandbox, then opens it. */
  onConnect: (id: string, ade: AdeId) => void;
  onDetails: (id: string) => void;
  /** Opens the repo picker of Paradev's repo step on the sandbox. */
  onChooseRepo: (id: string) => void;
  onMenu: (id: string, anchor: HTMLElement) => void;
  onAgentStatus: OnAgentStatus;
  /** Opens the Amp orbs page. */
  onOrbs: () => void;
}

interface RowProps extends ListActions {
  s: SandboxView;
  state: AppState;
  run: Run;
  mode: Mode;
  agents: AgentCache;
  menuOpen: boolean;
}

function Row({ s, state, run, mode, agents, menuOpen, onConnect, onDetails, onChooseRepo, onMenu, onAgentStatus, onOrbs }: RowProps) {
  const line = rowLine(s, state, agents, mode);
  const busy = BUSY.includes(s.state);
  const adeNeedsUpdate = s.updatePending || s.desktopBehind;
  const [powerPending, setPowerPending] = useState(false);
  const powerLabel = s.state === "running" ? "Pause" : "Resume";
  const changePower = () => {
    if (powerPending) return;
    setPowerPending(true);
    void run(() => (s.state === "running" ? pause(s.id) : resume(s.id))).finally(() => setPowerPending(false));
  };
  // A click anywhere on the row opens details, except on its buttons and its next step.
  const open = (e: MouseEvent) => {
    if ((e.target as HTMLElement).closest("button, a, select, input, .next-step")) return;
    onDetails(s.id);
  };
  return (
    <li className="row machine-card" data-sandbox={s.id} onClick={open}>
      <div className="row-top">
        <button className="row-open" onClick={() => onDetails(s.id)}>
          {s.state === "running" ? <img className="machine-state-dot" src={runningIcon} alt="" /> : <StateDot state={s.state} />}
          <span className="row-text">
            <span className="row-title">
              <span className="name" title={s.name}>{s.name}</span>
              <span className="state">{stateLabel(s.state)}</span>
              {state.accounts.length > 1 && s.accountLogin && (
                <span className="sandbox-account-badge" title={`Account: ${s.accountLogin}`}>
                  {s.accountLogin}
                </span>
              )}
            </span>
          </span>
        </button>
        <div className="row-controls">
          {!s.role && (s.state === "running" || isAsleep(s)) && (
            <button className="icon-btn" aria-label={`${powerLabel} ${s.name}`} title={powerLabel} disabled={powerPending} onClick={changePower}>
              <img src={s.state === "running" ? pauseIcon : playIcon} alt="" />
            </button>
          )}
          <button
            className="icon-btn row-more"
            aria-label={`More actions for ${s.name}`}
            aria-haspopup="menu"
            aria-expanded={menuOpen}
            onClick={(e) => onMenu(s.id, e.currentTarget)}
          >
            <img src={dotsIcon} alt="" />
          </button>
        </div>
      </div>
      {s.role ? <RoleLine s={s} onOrbs={onOrbs} /> : <div className="machine-ade-row">
        <div className="machine-ade-summary" role="group" aria-label="Connected development environments">
          {s.ades.map((id) => <AdeLogo key={id} ade={id} />)}
          <span className={adeNeedsUpdate ? "machine-ade-status needs-update" : "machine-ade-status"}>
            {adeNeedsUpdate
              ? "needs update"
              : s.ades.some((id) => connectedHere(state, s, id))
                ? "connected"
                : s.ades.length
                  ? `not connected on ${thisComputer()}`
                  : "no ADE connected"}
          </span>
        </div>
        {line?.kind === "update" || line?.kind === "desktopBehind" ? (
          <button className="btn sm" disabled={busy}
            title={s.desktopBehind ? `Update T3 Code on ${thisComputer()}` : "Update T3 Code on this sandbox"}
            onClick={() => s.desktopBehind ? openExternal(localAde(state, "t3")?.downloadUrl ?? T3_DOWNLOAD_URL) : run(() => reinstallT3(s.id))}>
            Update
          </button>
        ) : line?.kind === "install" ? (
          <button className="btn sm" disabled={busy} title={`Connect to ${adeName(state, line.ade)}`} onClick={() => onConnect(s.id, line.ade)}>
            <AdeLogo ade={line.ade} decorative />Connect
          </button>
        ) : null}
      </div>}
      {line?.kind === "progress" && <Progress state={state} run={run} mode={mode} onConnect={onConnect} />}
      <NextSteps state={state} id={s.id} run={run} mode={mode} connect={line?.kind === "install" ? line.ade : undefined} onChooseRepo={onChooseRepo} />
      <GitHubStep state={state} id={s.id} run={run} mode={mode} />
      {line?.kind === "agent" && (
        <Line tone="amber" text={`${line.label} needs a sign-in`}>
          <button
            className="btn sm"
            // No status check from the list: it would run a command on the sandbox.
            onClick={() => run(() => agentSignIn(s.id, line.agent)).then((ok) => ok && onAgentStatus(s.id, line.agent, null))}
          >
            Sign in
          </button>
        </Line>
      )}
    </li>
  );
}

/** A create in flight before its sandbox is in the list. */
function PendingRow({
  state,
  run,
  mode,
  pending,
  onConnect,
}: {
  state: AppState;
  run: Run;
  mode: Mode;
  pending: PendingCreate | null;
  onConnect: (id: string, ade: AdeId) => void;
}) {
  const p = state.progress!;
  const name = p.kind === "create" && pending ? pending.name : "New sandbox";
  const size = p.kind === "create" ? pending?.size : undefined;
  const meta = p.error ? size : [size, stepText(p, state)].filter(Boolean).join(" · ");
  return (
    <li className="row pending">
      <div className="row-top">
        <div className="row-open">
          <StateDot state={p.error ? "error" : "creating"} />
          <div className="row-text">
            <span className="row-title">
              <span className="name">{name}</span>
              <span className="state">{p.error ? "Failed" : p.kind === "create" ? "Creating" : "Connecting"}</span>
            </span>
            {meta && <span className="row-meta">{meta}</span>}
            {!p.error && <ProgressBar p={p} />}
          </div>
        </div>
      </div>
      {p.error && <Progress state={state} run={run} mode={mode} onConnect={onConnect} />}
    </li>
  );
}

/** The list without sandboxes: the steps from a new sandbox to a first prompt, in the mode. */
function FirstSandbox({ state, mode, onNew }: { state: AppState; mode: Mode; onNew: () => void }) {
  const name = mode === "instabox" ? null : adeName(state, mode);
  const steps = [
    "Create a sandbox",
    name ? `Connect it in ${name}` : "Open it in Terminal or over SSH",
    "Sign in Claude Code or Codex",
    "Send your first prompt",
  ];
  return (
    <div className="empty first-sandbox">
      {mode !== "instabox" && <AdeBadge id={mode} size={36} />}
      <div className="empty-copy">
        <h1 className="list-title">Create your first sandbox</h1>
        {name && <p>{`It opens in ${name} as soon as it is ready.`}</p>}
      </div>
      <ol className="dialog-steps first-steps">
        {steps.map((step) => (
          <li key={step} className="soft">
            {step}
          </li>
        ))}
      </ol>
      <button className="btn primary" onClick={onNew}>
        <Plus />
        New sandbox
      </button>
    </div>
  );
}

interface Props extends ListActions {
  /** The main header and the banners, drawn above the sandbox heading. */
  header: ReactNode;
  showHero?: boolean;
  state: AppState;
  run: Run;
  mode: Mode;
  agents: AgentCache;
  pending: PendingCreate | null;
  menuFor: string | null;
  onNew: () => void;
  onSettings: () => void;
  onAddAccount: () => void;
}

const SCOPE_ALL = "__all__";
const SCOPE_ADD = "__add_account__";

export default function SandboxList(props: Props) {
  const { header, showHero = false, state, run, mode, agents, pending, menuFor } = props;
  const { onNew, onSettings, onConnect, onAddAccount } = props;
  const offered = updateOffered(state.update);
  const p = state.progress;
  const showPending = p !== null && !state.sandboxes.some((s) => s.id === p.machineId);
  const empty = state.sandboxes.length === 0 && !showPending;
  const missing = mode !== "instabox" && localAde(state, mode)?.version == null;

  const accounts: AccountView[] = state.accounts.length
    ? state.accounts
    : [{
        id: "acc-1",
        login: state.login,
        authMethod: "oauth",
        expired: false,
        orgs: state.orgs,
      }];
  const selectedAccount = state.selectedAccountId ? accounts.find((a) => a.id === state.selectedAccountId) : undefined;
  const selectedOrg = selectedAccount
    ? selectedAccount.orgs.find((o) => o.id === state.orgId)
    : state.orgs.find((o) => o.id === state.orgId);

  const scopeLabel = state.selectedAccountId === null
    ? "All Accounts"
    : state.orgId === null
      ? (selectedAccount?.login ?? state.login ?? "Account")
      : (selectedOrg?.name ?? selectedAccount?.login ?? state.login ?? "Workspace");

  const scopeTargets = new Map<string, { accountId: string | null; orgId: string | null }>();
  const scopeOptions: SelectOption[] = [{ value: SCOPE_ALL, label: "All Accounts", content: <span className="selection-label">All Accounts</span> }];
  scopeTargets.set(SCOPE_ALL, { accountId: null, orgId: null });

  let scopeValue = SCOPE_ALL;
  for (const acct of accounts) {
    const accVal = `acc:${acct.id}`;
    if (acct.expired) {
      scopeOptions.push({
        value: accVal,
        label: acct.login ?? "Account",
        disabled: true,
        content: (
          <>
            <span className="selection-label">{acct.login ?? "Account"}</span>
            <span className="account-badge expired">Expired</span>
          </>
        ),
      });
      continue;
    }
    if (acct.orgs.length > 1) {
      scopeTargets.set(accVal, { accountId: acct.id, orgId: null });
      scopeOptions.push({
        value: accVal,
        label: acct.login ? `${acct.login} (All)` : "Account (All)",
        content: (
          <>
            <span className="selection-label selection-account-name">{acct.login ?? "Account"}</span>
            <span className="selection-scope-hint">All</span>
          </>
        ),
      });
      if (state.selectedAccountId === acct.id && state.orgId === null) scopeValue = accVal;
      for (const org of acct.orgs) {
        const orgVal = `org:${acct.id}:${org.id}`;
        scopeTargets.set(orgVal, { accountId: acct.id, orgId: org.id });
        scopeOptions.push({
          value: orgVal,
          label: org.name,
          indent: true,
          content: (
            <>
              <span className="plan-badge">{cap(org.tier)}</span>
              <span className="selection-label">{org.name}</span>
            </>
          ),
        });
        if (state.selectedAccountId === acct.id && state.orgId === org.id) scopeValue = orgVal;
      }
    } else {
      const org = acct.orgs[0];
      const val = org ? `org:${acct.id}:${org.id}` : accVal;
      scopeTargets.set(val, { accountId: acct.id, orgId: org?.id ?? null });
      const text =
        accounts.length > 1
          ? acct.login && org && org.name !== acct.login
            ? `${acct.login} · ${org.name}`
            : (acct.login ?? org?.name ?? "Account")
          : (org?.name ?? acct.login ?? "Workspace");
      scopeOptions.push({
        value: val,
        label: text,
        content: (
          <>
            {org && <span className="plan-badge">{cap(org.tier)}</span>}
            <span className="selection-label">{text}</span>
          </>
        ),
      });
      if (state.selectedAccountId === acct.id && (state.orgId === (org?.id ?? null) || state.orgId === null)) {
        scopeValue = val;
      }
    }
  }
  scopeOptions.push({ value: "__sep__", label: "", kind: "separator" });
  scopeOptions.push({
    value: SCOPE_ADD,
    label: "Add account",
    kind: "action",
    content: (
      <>
        <Plus />
        <span className="selection-label">Add account</span>
      </>
    ),
  });
  const heading = !empty && (
    <div className="list-head">
      <div className="list-heading">
        <h1 className="list-title">
          Sandboxes <span className="muted">{state.sandboxes.length}</span>
        </h1>
      </div>
      <button className="btn primary" onClick={onNew}>
        <Plus />
        New sandbox
      </button>
    </div>
  );
  return (
    <>
      {!showHero && (
        <div className="main-list-header">
          {header}
          {heading}
        </div>
      )}
      <div className={`scroll main-scroll${showHero ? "" : " main-scroll-compact"}`} data-empty={empty}>
        {showHero && (
          <>
            {header}
            {heading}
          </>
        )}
        {empty ? (
          // Until the account is known, its sandboxes are too: nothing is said about none.
          state.login !== null && <FirstSandbox state={state} mode={mode} onNew={onNew} />
        ) : (
          <>
          <OrbsCard state={state} mode={mode} onOrbs={props.onOrbs} />
          <ul className="rows">
            {showPending && <PendingRow state={state} run={run} mode={mode} pending={pending} onConnect={onConnect} />}
            {state.sandboxes.map((s) => (
              <Row key={s.id} {...props} s={s} agents={agents} menuOpen={menuFor === s.id} />
            ))}
          </ul>
          </>
        )}
      </div>
      {mode !== "instabox" && missing && (
        <div className="ade-install-notice">
          <AdeMissing state={state} ade={mode} run={run} />
        </div>
      )}
      <div className="foot workspace-footer">
        <SelectMenu
          className="workspace-picker"
          label="Workspace"
          value={scopeValue}
          above
          onChange={(value) => {
            if (value === SCOPE_ADD) {
              onAddAccount();
              return;
            }
            const target = scopeTargets.get(value);
            if (target) void run(() => selectScope(target.accountId, target.orgId));
          }}
          options={scopeOptions}
        >
          <span className="workspace-name">{scopeLabel}</span>
          <img src={unfold} alt="" />
        </SelectMenu>
        <div className="workspace-actions">
          <button
            className="icon-btn hd"
            aria-label="Open InstaBox dashboard"
            title="Open dashboard in browser"
            onClick={() => {
              if (isBrowserPreview) window.open(DASHBOARD_URL, "_blank", "noopener,noreferrer");
              else openExternal(DASHBOARD_URL);
            }}
          >
            <ExternalLink />
          </button>
          <button
            className="icon-btn hd"
            aria-label={offered ? "Settings, update available" : "Settings"}
            title={offered ? "Update available" : undefined}
            onClick={onSettings}
          >
            <Gear />
            {offered && <span className="badge" aria-hidden="true" />}
          </button>
        </div>
      </div>
    </>
  );
}
