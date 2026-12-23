import { useId, useState } from "react";
import type { FormEvent } from "react";
import type { createSandbox } from "./api";
import { adeName, inTerminal, terminalApp } from "./ades";
import type { Mode } from "./ades";
import { cap, thisComputer } from "./common";
import type { Run } from "./common";
import Progress from "./Progress";
import type { AdeId, AppState, SandboxView, SleepChoice } from "./types";

export type CreateArgs = Parameters<typeof createSandbox>[0];

/** The server's default idle time (30 min), else the first choice that sleeps at all. */
export function defaultSleep(choices: SleepChoice[]): number {
  if (choices.some((c) => c.seconds === 1800)) return 1800;
  return choices.find((c) => c.seconds !== 0)?.seconds ?? 1800;
}

/** The name an empty Name field creates, shown in it in grey: dev-1, dev-2 and so on, the first
 * that no sandbox in the list has (upper or lower case). */
export function suggestedName(sandboxes: SandboxView[]): string {
  const taken = new Set(sandboxes.map((s) => s.name.toLowerCase()));
  let n = 1;
  while (taken.has(`dev-${n}`)) n++;
  return `dev-${n}`;
}

const FREE_SIZE = "4 vCPU / 8 GB";

/** What the create sets up, by mode. */
function setupText(state: AppState, mode: Mode): string | null {
  if (mode === "instabox") return null;
  if (mode === "t3") {
    return `Installs T3${state.t3 ? ` ${state.t3}` : ""}, the same version as T3 Code on ${thisComputer()}. Then the sandbox opens in T3 Code.`;
  }
  const name = adeName(state, mode);
  if (mode === "paradev") return `Sets the new sandbox up as a host with ${name}'s CLI, then opens a session on it. Without a signed-in CLI, you set it up in ${name}.`;
  if (mode === "paseo") return `Installs the ${name} daemon on the sandbox and opens ${name}, where you add the sandbox once.`;
  if (mode === "rex") return `Installs the ${name} server on the sandbox and opens ${name}, where you add the sandbox once.`;
  if (inTerminal(mode)) {
    // Herdr opens in Herdr Desktop when it is here.
    const app = terminalApp(state, mode);
    return `Installs ${name} on the sandbox. Then it opens in ${app ? app.name : `a terminal on ${thisComputer()}`}.`;
  }
  return `Sets the sandbox up for ${name}. Then it opens in ${name}.`;
}

interface Props {
  state: AppState;
  run: Run;
  /** The ADE the create sets up; plain Instabox sets none up. */
  mode: Mode;
  onConnect: (id: string, ade: AdeId) => void;
  /** Starts the create; the app returns to the list. */
  onCreate: (args: CreateArgs, sizeLabel: string) => void;
  onBack: () => void;
}

const cols = (n: number) => ({ gridTemplateColumns: `repeat(${n <= 3 ? Math.max(n, 1) : 2}, minmax(0, 1fr))` });

export default function NewSandbox({ state, run, mode, onConnect, onCreate, onBack }: Props) {
  const info = setupText(state, mode);
  const fromId = useId();
  const sizeId = useId();
  const accountElId = useId();
  const workspaceElId = useId();
  const [name, setName] = useState("");
  const [pickedAccountId, setPickedAccountId] = useState(() => state.selectedAccountId ?? "");
  const [pickedOrgId, setPickedOrgId] = useState(() => state.orgId ?? "");
  const [fromSnapshot, setFromSnapshot] = useState(false);
  // What the user picked. Until then (or once it leaves the list) the default applies:
  // the first ready snapshot, the plan's first size, the default auto sleep.
  const [pickedSnapshot, setPickedSnapshot] = useState("");
  const [pickedSize, setPickedSize] = useState("");
  const [pickedSleep, setPickedSleep] = useState<number | null>(null);

  const activeAccounts = state.accounts.filter((a) => !a.expired);
  const account = activeAccounts.find((a) => a.id === pickedAccountId) ?? activeAccounts[0];
  const accountOrgs = account?.orgs ?? state.orgs;
  const org =
    accountOrgs.find((o) => o.id === pickedOrgId) ??
    (account?.id === state.selectedAccountId && state.orgId
      ? accountOrgs.find((o) => o.id === state.orgId)
      : undefined) ??
    accountOrgs[0];

  const focusedScope =
    state.accounts.length === 0 ||
    (state.selectedAccountId === (account?.id ?? null) && state.orgId === (org?.id ?? null));

  const tier = focusedScope ? state.tier : (org?.tier ?? state.tier);
  const sizes = focusedScope ? state.sizes : (org?.sizes ?? state.sizes);
  const sleepChoices = focusedScope ? state.sleepChoices : (org?.sleepChoices ?? state.sleepChoices);
  const snapshots = focusedScope ? state.snapshots : (org?.snapshots ?? state.snapshots);

  const free = tier === "free";
  const snapshotId = snapshots.some((s) => s.id === pickedSnapshot) ? pickedSnapshot : (snapshots[0]?.id ?? "");
  const size = sizes.find((z) => z.label === pickedSize) ?? sizes[0];
  const sleep =
    pickedSleep !== null && sleepChoices.some((c) => c.seconds === pickedSleep) ? pickedSleep : defaultSleep(sleepChoices);
  const working = state.progress !== null && state.progress.step !== "done" && !state.progress.error;
  // A failed create left a sandbox: offer only Retry on it (or Dismiss), not a second one.
  const failedWithSandbox = !!state.progress?.machineId && !!state.progress.error;
  // An empty field creates the name it shows in grey. A field of spaces shows none, so it creates none.
  const suggested = suggestedName(state.sandboxes);
  const newName = name === "" ? suggested : name.trim();
  const canCreate =
    newName !== "" &&
    !working &&
    !failedWithSandbox &&
    (free || size !== undefined) &&
    (!fromSnapshot || snapshotId !== "");

  const explicitTarget =
    activeAccounts.length > 1 ||
    accountOrgs.length > 1 ||
    state.selectedAccountId === null ||
    (account !== undefined && account.id !== state.selectedAccountId) ||
    (org !== undefined && org.id !== state.orgId);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!canCreate) return;
    // The free plan fixes size and sleep, so the app sends the plan's values.
    const args: CreateArgs = {
      name: newName,
      snapshotId: fromSnapshot ? snapshotId : undefined,
      vcpus: free ? 4 : size.vcpus,
      memMiB: free ? 8192 : size.memMiB,
      autoSuspendAfterSeconds: free ? 1800 : sleep,
      ade: mode === "instabox" ? undefined : mode,
    };
    if (explicitTarget) {
      if (account?.id) args.accountId = account.id;
      if (org?.id) args.orgId = org.id;
    }
    onCreate(args, free ? FREE_SIZE : size.label);
  };

  return (
    <form className="view-form" onSubmit={submit}>
      <div className="scroll">
        <div className="stack">
          {activeAccounts.length > 1 && (
            <div className="field">
              <div className="inline-field">
                <label htmlFor={accountElId} className="section-label">
                  Account
                </label>
                <select
                  id={accountElId}
                  className="select"
                  value={account?.id ?? ""}
                  onChange={(e) => {
                    setPickedAccountId(e.target.value);
                    setPickedOrgId("");
                  }}
                >
                  {activeAccounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.login ?? a.id}
                    </option>
                  ))}
                </select>
              </div>
            </div>
          )}

          {(activeAccounts.length > 1 || accountOrgs.length > 1) && (
            <div className="field">
              <div className="inline-field">
                <label htmlFor={workspaceElId} className="section-label">
                  Workspace
                </label>
                <select
                  id={workspaceElId}
                  className="select"
                  value={org?.id ?? ""}
                  onChange={(e) => setPickedOrgId(e.target.value)}
                >
                  {accountOrgs.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.name} ({cap(o.tier)})
                    </option>
                  ))}
                </select>
              </div>
            </div>
          )}

          <div className="field">
            <label htmlFor="sb-name" className="section-label">
              Name
            </label>
            <input id="sb-name" className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder={suggested} autoComplete="off" />
          </div>

          <div className="field">
            <span id={fromId} className="section-label">
              Start from
            </span>
            <div className="seg" role="group" aria-labelledby={fromId} style={cols(2)}>
              <button type="button" aria-pressed={!fromSnapshot} onClick={() => setFromSnapshot(false)}>
                Standard Linux
              </button>
              <button type="button" aria-pressed={fromSnapshot} disabled={snapshots.length === 0} onClick={() => setFromSnapshot(true)}>
                My snapshot
              </button>
            </div>
            {fromSnapshot && (
              <select aria-label="Snapshot" className="select wide" value={snapshotId} onChange={(e) => setPickedSnapshot(e.target.value)}>
                {snapshots.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </select>
            )}
          </div>

          <div className="field">
            <span id={sizeId} className="section-label">
              Size
            </span>
            <div className="seg" role="group" aria-labelledby={sizeId} style={cols(free ? 1 : sizes.length)}>
              {free ? (
                <button type="button" aria-pressed={true} disabled>
                  {FREE_SIZE}
                </button>
              ) : (
                sizes.map((z) => (
                  <button type="button" key={z.label} aria-pressed={z.label === size?.label} onClick={() => setPickedSize(z.label)}>
                    {z.label}
                  </button>
                ))
              )}
            </div>
          </div>

          <div className="field">
            <div className="inline-field">
              <label htmlFor="sb-sleep" className="section-label">
                Auto sleep
              </label>
              <select
                id="sb-sleep"
                className="select"
                disabled={free}
                value={free ? "free" : sleep}
                onChange={(e) => setPickedSleep(Number(e.target.value))}
              >
                {free ? (
                  <option value="free">After 30 min</option>
                ) : (
                  sleepChoices.map((s) => (
                    <option key={s.seconds} value={s.seconds}>
                      {s.label}
                    </option>
                  ))
                )}
              </select>
            </div>
          </div>

          {info && <p className="info">{info}</p>}

          {state.progress && (
            <div className="field">
              <h2 className="section-label">Setting up a sandbox</h2>
              <Progress state={state} run={run} mode={mode} onConnect={onConnect} />
            </div>
          )}
        </div>
      </div>
      <div className="foot actions">
        <button type="button" className="btn md" onClick={onBack}>
          Cancel
        </button>
        <button type="submit" className="btn md primary" disabled={!canCreate}>
          Create sandbox
        </button>
      </div>
    </form>
  );
}
