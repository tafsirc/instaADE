import { useId, useRef, useState } from "react";
import type { FormEvent } from "react";
import { cancelSignIn, signIn, signInApiKey } from "./api";
import type { Run } from "./common";
import type { AppState } from "./types";
import { SignedOutUpdate } from "./UpdatesSection";
import symbol from "./assets/sign-in/instabox-symbol.svg";
import github from "./assets/sign-in/github.svg";
import google from "./assets/sign-in/google.svg";

/** Sign-in, reused for adding an extra account (`mode="add"`). An ADE is never asked for here: AdePicker asks once, after sign-in. */
export default function Setup({
  state,
  run,
  mode = "initial",
  onDone,
  onCancel,
}: {
  state: Pick<AppState, "signInCode" | "update">;
  run: Run;
  mode?: "initial" | "add";
  onDone?: () => void;
  onCancel?: () => void;
}) {
  const keyId = useId();
  const [apiKeyOpen, setApiKeyOpen] = useState(false);
  const [apiKey, setApiKey] = useState("");
  const [apiPending, setApiPending] = useState(false);
  const cancelled = useRef(false);

  const startOAuth = (provider: "github" | "google") => {
    cancelled.current = false;
    void run(() => signIn(provider)).then((ok) => {
      if (ok && !cancelled.current) onDone?.();
    });
  };

  const cancelOAuth = () => {
    cancelled.current = true;
    void run(() => cancelSignIn());
  };

  const submitApiKey = (e: FormEvent) => {
    e.preventDefault();
    if (apiPending) return;
    setApiPending(true);
    void run(() => signInApiKey(apiKey)).then((ok) => {
      setApiPending(false);
      if (ok) {
        setApiKey("");
        onDone?.();
      }
    });
  };

  // Sign-in has no bar: its empty space drags the window. Its text and buttons do not.
  return (
    <div className={mode === "add" ? "setup setup-add" : "setup"} data-tauri-drag-region={mode === "initial" ? true : undefined}>
      <div className="brand-block">
        {mode === "add" ? (
          <>
            <h1 className="list-title">Add account</h1>
            <p className="muted">Sign in to another InstaBox account.</p>
          </>
        ) : (
          <>
            <div className="sign-in-logo" role="img" aria-label="InstaADE">
              <img className="sign-in-symbol" src={symbol} alt="" />
              <span className="sign-in-name" aria-hidden="true">InstaADE</span>
            </div>
            <p className="muted">Run any ADE on an InstaBox Sandbox.</p>
          </>
        )}
      </div>
      <div className="sign-in">
        <button className="btn primary sign-in-provider" onClick={() => startOAuth("github")}>
          <span className="sign-in-provider-label">
            <img src={github} alt="" />
            Sign in with GitHub
          </span>
        </button>
        <button className="btn primary sign-in-provider" onClick={() => startOAuth("google")}>
          <span className="sign-in-provider-label">
            <img src={google} alt="" />
            Sign in with Google
          </span>
        </button>
        <button
          type="button"
          className="btn sign-in-api-toggle"
          aria-expanded={apiKeyOpen}
          onClick={() => setApiKeyOpen((v) => !v)}
        >
          Sign in with API key
        </button>
        {apiKeyOpen && (
          <form className="api-key-form" onSubmit={submitApiKey}>
            <label htmlFor={keyId} className="small muted">API key</label>
            <div className="api-key-row">
              <input
                id={keyId}
                type="password"
                className="input"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder="ibk_..."
                autoComplete="off"
              />
              <button type="submit" className="btn primary" disabled={apiPending}>
                Sign in
              </button>
            </div>
          </form>
        )}
        {state.signInCode && (
          <div className="sign-in-code" role="status">
            <p>
              Waiting for sign-in in your browser. Your code is <strong className="code">{state.signInCode}</strong>
            </p>
            <button type="button" className="btn sm" onClick={cancelOAuth}>
              Cancel
            </button>
          </div>
        )}
        {mode === "add" && onCancel && !state.signInCode && (
          <button
            type="button"
            className="btn text muted sign-in-add-cancel"
            onClick={() => {
              cancelled.current = true;
              onCancel();
            }}
          >
            Cancel
          </button>
        )}
      </div>
      {mode === "initial" && <SignedOutUpdate update={state.update} />}
    </div>
  );
}
