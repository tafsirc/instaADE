import { invoke as nativeInvoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { AdeId, AppState, ErrorView, GitHubRepo } from "./types";

/** `bun run dev` in a browser: sample data from preview.ts, never the native app. */
export const isBrowserPreview = import.meta.env.DEV && !isTauri();
const preview = () => import("./preview");
const invoke = <T,>(command: string, args?: Record<string, unknown>): Promise<T> =>
  isBrowserPreview
    ? preview().then((p) => p.invokePreview(command, args) as Promise<T>)
    : args === undefined
      ? nativeInvoke<T>(command)
      : nativeInvoke<T>(command, args);

/** Thin wrappers over the Tauri commands. Rejections are ErrorView objects. */
export type Agent = "claude" | "codex";
export type McpClient = "claudeCode" | "codex";

export const getState = () => invoke<AppState>("get_state");
export const onState = (cb: (s: AppState) => void) =>
  isBrowserPreview ? preview().then((p) => p.onPreviewState(cb)) : listen<AppState>("state", (e) => cb(e.payload));

export const signIn = (provider: "github" | "google") => invoke<void>("sign_in", { provider });
export const signInApiKey = (key: string) => invoke<void>("sign_in_api_key", { key });
export const cancelSignIn = () => invoke<void>("cancel_sign_in");
export const signOutAccount = (id: string) => invoke<void>("sign_out_account", { id });
export const signOut = () => invoke<void>("sign_out");
export const selectScope = (accountId: string | null, orgId: string | null) =>
  invoke<void>("select_scope", { accountId, orgId });
export const switchOrg = (orgId: string) => invoke<void>("switch_org", { orgId });
export const createSandbox = (a: {
  name: string;
  snapshotId?: string;
  vcpus: number;
  memMiB: number;
  autoSuspendAfterSeconds?: number;
  /** The ADE to set up; none: a plain sandbox. */
  ade?: AdeId;
  accountId?: string;
  orgId?: string;
}) => invoke<void>("create_sandbox", a);
/** Sets the ADE up on the sandbox, then opens it. What the user does next in the ADE, if anything, goes in state.nextSteps. */
export const connectSandbox = (id: string, ade: AdeId) => invoke<void>("connect_sandbox", { id, ade });
export const dismissProgress = () => invoke<void>("dismiss_progress");
/** The user switched the ADE the sandboxes open in: the back end drops the errors about the
 * ADE they left (an ADE action's error, a failed Install or Reconnect). Others stay. */
export const adeSwitched = () => invoke<void>("ade_switched");
/** Looks for every ADE's desktop app on this computer again. */
export const refreshAdes = () => invoke<void>("refresh_t3");
/** Opens the sandbox in the ADE; a sandbox without it gets it first. */
export const openInAde = (id: string, ade: AdeId) => invoke<void>("open_in_t3", { id, ade });
/** Opens a terminal ADE (Herdr) on the sandbox in a terminal, even when its own app (Herdr
 * Desktop) is on this computer. */
export const openAdeInTerminal = (id: string, ade: AdeId) => invoke<void>("open_ade_in_terminal", { id, ade });
/** Done on the next step in the ADE on the sandbox: it leaves state.nextSteps. */
export const dismissNextStep = (id: string, ade: AdeId) => invoke<void>("dismiss_next_step", { id, ade });
/** Hides the popover, also while a new next step holds it open. The steps stay. */
export const hidePopover = () => invoke<void>("hide_popover");
/** Tells the back end which next steps the screen shows: all (the list), a sandbox's own (its details), or none, each only in the
 * ADE the switcher picks (`ade`; null: No ADE) or the one it came in. Only those hold the popover. */
export const setScreen = (list: boolean, sandbox: string | null, ade: AdeId | null) => invoke<void>("set_screen", { list, sandbox, ade });
export const pairAgain = (id: string) => invoke<void>("pair_again", { id, ade: "t3" });
export const pause = (id: string) => invoke<void>("pause", { id });
export const resume = (id: string) => invoke<void>("resume", { id });
export const deleteSandbox = (id: string) => invoke<void>("delete", { id });
export const resize = (id: string, vcpus: number, memMiB: number) => invoke<void>("resize", { id, vcpus, memMiB });
export const setAutoSleep = (id: string, seconds: number) => invoke<void>("set_auto_sleep", { id, seconds });
export const orbsSetUp = () => invoke<void>("orbs_set_up");
export const orbsRefresh = () => invoke<void>("orbs_refresh");
export const orbsSignIn = () => invoke<void>("orbs_sign_in");
export const orbsRebuildImage = () => invoke<void>("orbs_rebuild_image");
export const orbsRemove = () => invoke<void>("orbs_remove");
/** Sets T3 up again at this computer's version: Reinstall and Update. */
export const reinstallT3 = (id: string) => invoke<void>("reinstall_t3", { id, ade: "t3" });
export const agentSignIn = (id: string, agent: Agent) => invoke<void>("agent_sign_in", { id, agent });
export const agentStatus = (id: string, agent: Agent) => invoke<boolean>("agent_status", { id, agent });
/** Checks GitHub on the sandbox once, when it runs. The result goes in state.github. */
export const githubStatus = (id: string) => invoke<void>("github_status", { id });
/** Signs GitHub's CLI in on the sandbox. Resolves once gh is signed in, or Cancel ended it. */
export const githubSignIn = (id: string) => invoke<void>("github_sign_in", { id });
export const githubCancel = (id: string) => invoke<void>("github_cancel", { id });
/** Opens GitHub's page of the sign-in that waits on the sandbox again. */
export const githubOpenPage = (id: string) => invoke<void>("github_open_page", { id });
/** Done on the block that says GitHub signed in on the sandbox. */
export const githubDone = (id: string) => invoke<void>("github_done", { id });
/** Later: the block offers the sign-in on the sandbox no more, also after a restart. */
export const githubLater = (id: string) => invoke<void>("github_later", { id });
/** The user's GitHub repos on the sandbox, newest first: wakes it and asks gh there once. */
export const githubRepos = (id: string) => invoke<GitHubRepo[]>("github_repos", { id });
/** Clones the repo on the sandbox with Paradev's CLI, or finds it there, and opens it in Paradev.
 * The sandbox's repo step in state.nextSteps shows how it goes. */
export const openRepo = (id: string, repo: string) => invoke<void>("open_repo", { id, repo });
/** Cancel on the clone: kills Paradev's CLI. The host may finish a clone it started. */
export const cancelRepo = (id: string) => invoke<void>("cancel_repo", { id });
/** No repo? Open a session: opens the sandbox's session in Paradev, found or made now, to prompt
 * without a repo. The repo step stays. */
export const openSession = (id: string) => invoke<void>("open_session", { id });
export const sshCommand = (id: string) => invoke<string>("ssh_command", { id });
export const openSsh = (id: string) => invoke<void>("open_ssh", { id });
export const addMcp = (client: McpClient) => invoke<void>("add_mcp", { client });
export const setStartAtLogin = (on: boolean) => invoke<void>("set_start_at_login", { on });
/** Moves the old app (Instabox.app) to the Trash. */
export const trashOldApp = () => invoke<void>("trash_old_app");
/** Stops offering the old app until the next launch. */
export const dismissOldApp = () => invoke<void>("dismiss_old_app");
/** Copies a new pairing URL of the sandbox's T3 proxy for T3 Code's Add route. It is cleared a minute later. */
export const copyT3SwitchUrl = (id: string) => invoke<void>("copy_t3_switch_url", { id });
/** Closes the T3 switch guide. done: finished or turned off, so it does not show again for the sandbox. */
export const closeT3Switch = (id: string, done: boolean) => invoke<void>("close_t3_switch", { id, done });
export const openUrl = (url: string) => invoke<void>("open_url", { url });
/** Reads the update manifest now. Never downloads. The result shows in state.update. */
export const checkForUpdates = () => invoke<void>("check_for_updates");
/** Downloads, installs and restarts the app. A failure shows in state.update. */
export const installUpdate = () => invoke<void>("install_update");

export const T3_DOWNLOAD_URL = "https://github.com/pingdotgg/t3code/releases/latest";

/** Turns whatever a rejected command threw into an ErrorView. */
export function toErrorView(e: unknown): ErrorView {
  if (e && typeof e === "object" && "kind" in e && "message" in e) return e as ErrorView;
  return { kind: "other", message: typeof e === "string" ? e : e instanceof Error ? e.message : "Something went wrong" };
}
