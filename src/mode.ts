import { useCallback, useEffect, useState } from "react";
import type { Mode } from "./ades";
import type { AppState } from "./types";

/** Where the mode a user picked is kept on this computer, per instabox login. */
export const modeKey = (login: string) => `instabox.ade.${login}`;

/** Where it is kept that a user saw the tip under the ADE switcher, per instabox login. */
export const tipKey = (login: string) => `instabox.adeTip.${login}`;

const MODES: Mode[] = ["instabox", "t3", "cmux", "orca", "paradev", "paseo", "herdr", "amp", "rex"];

function read(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function write(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Kept for this run only.
  }
}

/** The mode `login` picked on this computer; null when they never picked one. */
export function savedMode(login: string): Mode | null {
  const v = read(modeKey(login));
  return MODES.find((m) => m === v) ?? null;
}

/**
 * The pick of a user who never picked one: T3 Code when a sandbox has T3, since v0.1.x set
 * sandboxes up only for T3. null: they pick, once. T3 Code on this computer alone is no pick.
 */
export function inferredMode(state: AppState): Mode | null {
  return state.sandboxes.some((s) => s.ades.includes("t3")) ? "t3" : null;
}

/** The mode to show: the pick, while this computer lists its ADE, else plain InstaBox. */
export function currentMode(state: AppState, picked: Mode | null): Mode {
  if (picked === null || picked === "instabox") return "instabox";
  return state.ades.some((a) => a.id === picked) ? picked : "instabox";
}

/**
 * The mode of the signed-in user. `ask` is true while they have no pick and none can be
 * inferred: the app then asks where they code. It stays false until the account is known.
 */
export function useMode(state: AppState | null) {
  const login = state?.login ?? null;
  // Picks of this run, so a pick holds even when the storage cannot be written.
  const [picks, setPicks] = useState<Record<string, Mode>>({});
  const fallback =
    state && state.accounts.length > 1
      ? state.accounts
          .map((a) => (a.login ? (picks[a.login] ?? savedMode(a.login)) : null))
          .find((m): m is Mode => m !== null) ?? null
      : null;
  const saved = login === null ? null : (picks[login] ?? savedMode(login) ?? fallback);
  const inferred = state && login !== null && saved === null ? inferredMode(state) : null;
  const choose = useCallback(
    (mode: Mode) => {
      if (login === null) return;
      write(modeKey(login), mode);
      setPicks((p) => ({ ...p, [login]: mode }));
    },
    [login],
  );
  // A v0.1.x user counts as having picked T3 Code. Saved, so it holds once those sandboxes go.
  useEffect(() => {
    if (inferred !== null) choose(inferred);
  }, [inferred, choose]);
  const mode: Mode = state ? currentMode(state, saved ?? inferred) : "instabox";
  return { mode, ask: login !== null && saved === null && inferred === null, choose };
}

/** The one-time tip under the ADE switcher: shown until `login` dismisses it on this computer. */
export function useTip(login: string | null) {
  const [seen, setSeen] = useState<Record<string, true>>({});
  const shown = login !== null && !seen[login] && read(tipKey(login)) === null;
  const dismiss = useCallback(() => {
    if (login === null) return;
    write(tipKey(login), "seen");
    setSeen((s) => ({ ...s, [login]: true }));
  }, [login]);
  return { shown, dismiss };
}
