import { setStartAtLogin, signOut, signOutAccount } from "./api";
import { isConnected, orbsProvider } from "./AmpOrbs";
import { CheckAdesButton } from "./AdeCards";
import { AdeBadge, COMING_SOON, terminalApp } from "./ades";
import { cap, thisComputer } from "./common";
import type { Run } from "./common";
import { Plus } from "./icons";
import type { AccountView, AppState } from "./types";
import UpdatesSection from "./UpdatesSection";

/** One line on Amp orbs in the selected workspace. */
function orbsSummary(state: AppState): string {
  const provider = orbsProvider(state);
  if (!provider) return state.orbs.allowed ? "Not set up" : "Needs a paid plan";
  const status = state.orbs.providerId === provider.id ? state.orbs.status : null;
  return isConnected(status) ? "Connected to Amp" : "Not connected to Amp yet";
}

/** Settings. The organization is picked in the list's footer. */
export default function Settings({
  state,
  run,
  onOrbs,
  onAddAccount,
}: {
  state: AppState;
  run: Run;
  onOrbs: () => void;
  onAddAccount: () => void;
}) {
  const accounts: AccountView[] = state.accounts.length
    ? state.accounts
    : state.login
      ? [{ id: "acc-1", login: state.login, authMethod: "oauth", expired: false, orgs: state.orgs }]
      : [];
  const multiple = accounts.length > 1;

  return (
    <div className="scroll settings-view">
      <div className="stack">
        <section className="section">
          <h2 className="section-label">{multiple ? "Accounts" : "Account"}</h2>
          <div className="group">
            {accounts.map((acct) => {
              const name = acct.login ?? "Signed in";
              const initials = name.trim().charAt(0).toUpperCase() || "?";
              return (
                <div key={acct.id} className="group-row account-profile">
                  <span className="account-avatar" aria-hidden="true">
                    {initials}
                  </span>
                  <div className="account-identity">
                    <span className="account-name" title={name}>
                      {name}
                    </span>
                    <div className="account-badges">
                      <span className="account-badge">{acct.authMethod === "apiKey" ? "API key" : "OAuth"}</span>
                      {acct.expired && <span className="account-badge expired">Expired</span>}
                    </div>
                  </div>
                  <button
                    className="btn account-sign-out"
                    aria-label={multiple ? `Sign out ${name}` : "Sign out"}
                    onClick={() => run(() => (multiple ? signOutAccount(acct.id) : signOut()))}
                  >
                    Sign out
                  </button>
                </div>
              );
            })}
            <div className="group-row account-actions">
              <button type="button" className="btn sm account-add-btn" onClick={onAddAccount}>
                <Plus />
                Add account
              </button>
              {multiple && (
                <button type="button" className="btn sm text red" onClick={() => run(() => signOut())}>
                  Sign out all
                </button>
              )}
            </div>
          </div>
        </section>

        <section className="section">
          <div className="section-head">
            <h2 className="section-label">{cap(thisComputer())}</h2>
            <CheckAdesButton run={run} text />
          </div>
          <div className="group">
            <ul className="ade-list" aria-label={`ADEs on ${thisComputer()}`}>
              {state.ades.map((a) => {
                // Herdr also names Herdr Desktop, which Open uses when it is here.
                const app = terminalApp(state, a.id);
                return (
                  <li key={a.id} className="group-row">
                    <span className="settings-ade-label">
                      <AdeBadge id={a.id} />
                      <span>{a.name}</span>
                    </span>
                    <span className="small muted">
                      {a.version ?? "Not found"}
                      {app && ` · ${[app.name, app.version].filter(Boolean).join(" ")}${app.verified ? "" : ", not verified"}`}
                    </span>
                  </li>
                );
              })}
              {COMING_SOON.map((a) => (
                <li key={a.id} className="group-row">
                  <span className="settings-ade-label">
                    <AdeBadge id={a.id} />
                    <span className="muted">{a.name}</span>
                  </span>
                  <span className="small muted">Coming soon</span>
                </li>
              ))}
            </ul>
            <div className="group-row plain">
              <label htmlFor="login-switch">Start at login</label>
              <button
                id="login-switch"
                role="switch"
                aria-checked={state.startAtLogin}
                className="switch"
                onClick={() => run(() => setStartAtLogin(!state.startAtLogin))}
              >
                <span />
              </button>
            </div>
          </div>
        </section>

        <section className="section">
          <h2 className="section-label">Amp orbs</h2>
          <div className="group">
            <div className="group-row">
              <div className="fact">
                <span>Run Amp threads on instabox</span>
                <span className="small muted">{orbsSummary(state)}</span>
              </div>
              <button className="btn sm" onClick={onOrbs}>
                {orbsProvider(state) ? "Status" : "Set up"}
              </button>
            </div>
          </div>
        </section>

        {state.update && <UpdatesSection update={state.update} />}
      </div>
    </div>
  );
}
