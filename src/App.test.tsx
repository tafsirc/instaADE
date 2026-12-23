import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { T3_DOWNLOAD_URL } from "./api";
import fixture from "./fixtures/state.json";
import { modeKey, tipKey } from "./mode";
import type { AdeId, AdeView, AppState, AppView, GithubView, NextStepView, OrgView, SandboxView, UpdateView } from "./types";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...a: unknown[]) => invoke(...a), isTauri: () => true }));
vi.mock("./hero/HeroCube", () => ({ HeroCube: () => null }));
let emit: (s: AppState) => void = () => {};
vi.mock("@tauri-apps/api/event", () => ({
  listen: (name: string, cb: (e: { payload: unknown }) => void) => {
    if (name === "state") emit = (s) => cb({ payload: s });
    return Promise.resolve(() => {});
  },
}));

import App from "./App";

const orgMe: OrgView = {
  id: "org-me",
  name: "org-me",
  tier: "free",
  personal: true,
  sizes: [
    { vcpus: 2, memMiB: 4096, label: "2 vCPU / 4 GB" },
    { vcpus: 4, memMiB: 8192, label: "4 vCPU / 8 GB" },
  ],
  sleepChoices: [{ seconds: 1800, label: "After 30 min" }],
  snapshots: [{ id: "s1", name: "snap-s1" }],
  orbsAllowed: false,
};

/** Typed literal: tsc checks every nested field against AppState. */
const sample: AppState = {
  signedIn: true,
  starting: false,
  login: "alex",
  signInCode: null,
  accounts: [{ id: "acc-1", login: "alex", authMethod: "oauth", expired: false, orgs: [orgMe] }],
  selectedAccountId: "acc-1",
  orgs: [orgMe],
  orgId: "org-me",
  tier: "free",
  t3: "0.1.10",
  ades: [{ id: "t3", name: "T3 Code", shortName: "T3", version: "0.1.10", downloadUrl: T3_DOWNLOAD_URL, app: null }],
  sandboxes: [],
  sizes: orgMe.sizes,
  sleepChoices: orgMe.sleepChoices,
  snapshots: orgMe.snapshots,
  mcp: { claudeCode: true, codex: false },
  progress: null,
  oldApp: null,
  t3Switch: null,
  nextSteps: [],
  github: [],
  orbs: { allowed: false, step: null, providerId: null, status: null },
  error: null,
  startAtLogin: false,
  update: null,
};

const box: SandboxView = {
  id: "a",
  name: "dev-1",
  state: "running",
  size: "4 vCPU / 8 GB",
  connected: true,
  ades: ["t3"],
  t3Version: "0.1.10",
  free: true,
  autoSleep: { seconds: 1800, label: "After 30 min" },
  runLeftMinutes: 80,
  cooldownMinutes: null,
  updatePending: false,
  desktopBehind: false,
  role: null,
  accountId: "acc-1",
  accountLogin: "alex",
  orgId: "org-me",
  orgName: "org-me",
};

type Answer = (args: Record<string, unknown>) => unknown;

/** The state the last `show` started with. */
let shown: AppState = sample;

function show(over: Partial<AppState>, sandboxes: Partial<SandboxView>[] = [], answers: Record<string, Answer> = {}) {
  const mergedOrgs = over.orgs ?? sample.orgs;
  const mergedAccounts =
    over.accounts ??
    sample.accounts.map((a, i) =>
      i === 0 ? { ...a, login: over.login !== undefined ? over.login : a.login, orgs: mergedOrgs } : a,
    );
  const state: AppState = {
    ...sample,
    ...over,
    orgs: mergedOrgs,
    accounts: mergedAccounts,
    sandboxes: sandboxes.map((s) => ({ ...box, ...s })),
  };
  shown = state;
  invoke.mockImplementation((cmd: string, args: Record<string, unknown>) => {
    if (answers[cmd]) return Promise.resolve().then(() => answers[cmd](args));
    if (cmd === "get_state") return Promise.resolve(state);
    if (cmd === "agent_status") return Promise.resolve(false);
    if (cmd === "ssh_command") return Promise.resolve("ssh dev-1@ssh.instabox.sh");
    return Promise.resolve();
  });
  return { state, ...render(<App />) };
}

const calls = (cmd: string) => invoke.mock.calls.filter((c) => c[0] === cmd);
const rowOf = (name: string) => screen.getByText(name).closest("li") as HTMLElement;
const menuItems = () => within(screen.getByRole("menu")).getAllByRole("menuitem").map((b) => b.textContent);
const openMenu = (name: string) => userEvent.click(screen.getByRole("button", { name: `More actions for ${name}` }));

const t3Ade: AdeView = sample.ades[0];
const cmuxAde: AdeView = {
  id: "cmux",
  name: "cmux",
  shortName: "cmux",
  version: "0.64.25",
  downloadUrl: "https://github.com/manaflow-ai/cmux/releases/latest",
  app: null,
};
const orcaAde: AdeView = {
  id: "orca",
  name: "Orca",
  shortName: "Orca",
  version: "1.4.269",
  downloadUrl: "https://github.com/stablyai/orca/releases/latest",
  app: null,
};
/** A Mac with T3 Code and cmux. */
const mac: Partial<AppState> = { ades: [t3Ade, cmuxAde] };
const paradevAde: AdeView = {
  id: "paradev",
  name: "Paradev",
  shortName: "Paradev",
  version: "2.0.11",
  downloadUrl: "https://example.test/paradev/releases/latest",
  app: null,
};
/** No T3 Code on this computer. */
const noT3: Partial<AppState> = { t3: null, ades: [{ ...t3Ade, version: null }] };
/** The mode alex picked earlier on this computer. */
const picked = (mode: string, login = "alex") => localStorage.setItem(modeKey(login), mode);
const switcher = () => screen.getByRole("button", { name: /^ADE: .*\. Switch ADE$/ });
const popover = () => document.querySelector("main.popover") as HTMLElement;
/** The theme of the background behind the list: the mode, with plain Instabox drawn as T3. */
const theme = () => document.querySelector(".app-background .hero-atmosphere")?.getAttribute("data-theme");

beforeEach(() => {
  invoke.mockReset();
  localStorage.clear();
});
afterEach(cleanup);

test("fixture and sample have the same nested keys", () => {
  const keys = (v: unknown, p = ""): string[] =>
    Array.isArray(v)
      ? v.length
        ? keys(v[0], p + "[]")
        : [p + "[]"]
      : v && typeof v === "object"
        ? Object.entries(v).flatMap(([k, x]) => keys(x, `${p}.${k}`))
        : [p];
  const sampleWithRows: AppState = {
    ...sample,
    sandboxes: [box],
    progress: { kind: "create", step: "x", machineId: null, ade: "t3", error: null },
    oldApp: { paths: [""] },
    t3Switch: { id: "", name: "", oldAddress: "", newAddress: "" },
    nextSteps: [{ sandboxId: "", ade: "paseo", alias: "", address: "", seen: null, kind: null, repo: null, cameIn: null }],
    github: [{ sandboxId: "", status: "signedIn", login: "", code: null, url: null, copied: false, commitsAs: { name: "", email: "" }, later: false }],
    error: { kind: "other", message: "" },
    update: { current: "", enabled: true, step: "idle", version: null, percent: null, error: null },
  };
  // minutes and code are optional on ErrorView.
  const strip = (ks: string[]) => [...new Set(ks.filter((k) => !/\.(minutes|code)$/.test(k)))].sort();
  const want = strip(keys(sampleWithRows));
  const got = strip(keys(fixture));
  expect(got.filter((k) => !want.includes(k))).toEqual([]);
  expect(want.filter((k) => !got.includes(k))).toEqual([]);
});

// ---- list ----

test("a row shows state, connected ADEs and compact power controls", async () => {
  show({}, [{}, { id: "b", name: "web", state: "paused", t3Version: null }, { id: "c", name: "old", updatePending: true, t3Version: "0.1.2" }]);
  const row = await screen.findByText("dev-1").then(() => rowOf("dev-1"));
  expect(within(row).getByText("Running")).toBeTruthy();
  expect(within(row).getByRole("img", { name: "T3 Code" })).toBeTruthy();
  expect(within(rowOf("web")).getByText("Paused")).toBeTruthy();
  expect(within(rowOf("web")).getByRole("img", { name: "T3 Code" })).toBeTruthy();
  expect(within(rowOf("old")).getByText("needs update")).toBeTruthy();
  const labels = within(row)
    .getAllByRole("button")
    .slice(1)
    .map((b) => b.getAttribute("aria-label") ?? b.textContent);
  expect(labels).toEqual(["Pause dev-1", "More actions for dev-1"]);
  expect(screen.getByRole("heading", { name: "Sandboxes 3" })).toBeTruthy();
  expect(screen.getByRole("combobox", { name: "Workspace" }).textContent).toBe("org-me");
});

test("row power controls call the correct APIs without opening details", async () => {
  show({}, [{}, { id: "b", name: "web", state: "paused" }, { id: "c", name: "stopped", state: "stopped" }, { id: "d", name: "busy", state: "waking" }]);
  await userEvent.click(await screen.findByRole("button", { name: "Pause dev-1" }));
  expect(invoke).toHaveBeenCalledWith("pause", { id: "a" });
  await userEvent.click(screen.getByRole("button", { name: "Resume web" }));
  expect(invoke).toHaveBeenCalledWith("resume", { id: "b" });
  await userEvent.click(screen.getByRole("button", { name: "Resume stopped" }));
  expect(invoke).toHaveBeenCalledWith("resume", { id: "c" });
  expect(screen.queryByRole("button", { name: /^(Pause|Resume) busy$/ })).toBeNull();
  expect(screen.queryByRole("button", { name: "Back to sandboxes" })).toBeNull();
});

test("a pending power action cannot be submitted twice and reports errors", async () => {
  let fail!: (reason: unknown) => void;
  show({}, [{}], { pause: () => new Promise((_, reject) => { fail = reject; }) });
  const button = await screen.findByRole("button", { name: "Pause dev-1" });
  await userEvent.click(button);
  expect((button as HTMLButtonElement).disabled).toBe(true);
  await userEvent.click(button);
  expect(calls("pause")).toHaveLength(1);
  await act(async () => fail({ kind: "api", message: "Unable to pause" }));
  expect(await screen.findByText("Unable to pause")).toBeTruthy();
  expect((button as HTMLButtonElement).disabled).toBe(false);
});

test("the workspace footer switches the organization and opens the dashboard and settings", async () => {
  show({ orgs: [...sample.orgs, { ...orgMe, id: "org-team", name: "team", tier: "pro", personal: false }] }, [{}]);
  const workspace = await screen.findByRole("combobox", { name: "Workspace" });
  expect(workspace.textContent).toBe("org-me");
  await userEvent.click(workspace);
  await userEvent.click(screen.getByRole("option", { name: "team" }));
  expect(invoke).toHaveBeenCalledWith("select_scope", { accountId: "acc-1", orgId: "org-team" });
  await userEvent.click(screen.getByRole("button", { name: "Open InstaBox dashboard" }));
  expect(invoke).toHaveBeenCalledWith("open_url", { url: "https://dashboard.instabox.sh/dashboard/machines" });
  await userEvent.click(screen.getByRole("button", { name: "Settings" }));
  expect(screen.getByRole("heading", { name: "Account" })).toBeTruthy();
});

test("one organization keeps the workspace picker enabled and offers All Accounts and Add account", async () => {
  show({}, [{}]);
  const picker = (await screen.findByRole("combobox", { name: "Workspace" })) as HTMLButtonElement;
  expect(picker.disabled).toBe(false);
  await userEvent.click(picker);
  expect(screen.getByRole("option", { name: "All Accounts" })).toBeTruthy();
  expect(screen.getByRole("option", { name: "org-me" })).toBeTruthy();
  await userEvent.click(screen.getByRole("option", { name: "Add account" }));
  expect(screen.getByRole("heading", { name: "Add account" })).toBeTruthy();
});

test("clicking a row opens its details and Back returns to the list", async () => {
  show({}, [{}, { id: "b", name: "web", connected: false, ades: [] }]);
  await userEvent.click(await screen.findByText("dev-1"));
  expect(screen.getByRole("button", { name: "Back to sandboxes" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Open in T3 Code" })).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  // The line under a row is part of the row too, except for its button.
  await userEvent.click(screen.getByText("no ADE connected"));
  expect(screen.getByRole("button", { name: "Install T3 Code" })).toBeTruthy();
  expect(screen.queryByText("dev-1")).toBeNull();
});

test("the T3 switch guide over a sandbox's details leaves one details view after Done", async () => {
  const { state } = show({}, [{}]);
  await userEvent.click(await screen.findByText("dev-1"));
  const guide = { ...state, t3Switch: { id: "a", name: "dev-1", oldAddress: "http://dev-1.instabox.sh", newAddress: "http://localhost:37801" } };
  for (let i = 0; i < 3; i++) act(() => emit(structuredClone(guide)));
  await screen.findByRole("dialog", { name: "Switch dev-1 to the local connection" });
  expect(popover().querySelectorAll(":scope > .scroll")).toHaveLength(1);
  act(() => emit({ ...state }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(popover().querySelectorAll(":scope > .scroll")).toHaveLength(1);
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  expect(popover().querySelectorAll(":scope > .scroll:not(.main-scroll)")).toHaveLength(0);
});

test("details of a sandbox that disappears go back to the list", async () => {
  show({}, [{}]);
  await userEvent.click(await screen.findByText("dev-1"));
  act(() => emit({ ...sample, sandboxes: [] }));
  expect(await screen.findByRole("heading", { name: "Create your first sandbox" })).toBeTruthy();
  expect(screen.getByText("It opens in T3 Code as soon as it is ready.")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Back to sandboxes" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "New sandbox" }));
  expect(screen.getByLabelText("Name")).toBeTruthy();
});

test("a pushed state replaces the screen", async () => {
  show({}, [{}]);
  await screen.findByText("dev-1");
  act(() => emit({ ...sample, sandboxes: [{ ...box, name: "other" }] }));
  expect(await screen.findByText("other")).toBeTruthy();
});

test("the top bar of every screen drags the window, and not while the ADE menu is open", async () => {
  const { state } = show({ signedIn: false }, [{}]);
  await screen.findByRole("button", { name: "Sign in with GitHub" });
  expect(popover().querySelector(".setup")?.getAttribute("data-tauri-drag-region")).toBe("true");
  act(() => emit({ ...state, signedIn: true }));
  await screen.findByText("dev-1");
  const bar = () => popover().querySelector("header")?.getAttribute("data-tauri-drag-region");
  expect(bar()).toBe("deep");
  await userEvent.click(switcher());
  expect(bar()).toBeNull();
  await userEvent.keyboard("{Escape}");
  expect(bar()).toBe("deep");
  await userEvent.click(screen.getByText("dev-1"));
  expect(screen.getByRole("button", { name: "Back to sandboxes" }).closest("header")?.getAttribute("data-tauri-drag-region")).toBe("deep");
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  await userEvent.click(screen.getByRole("button", { name: "Settings" }));
  expect(screen.getByRole("button", { name: "Back to sandboxes" }).closest("header")?.getAttribute("data-tauri-drag-region")).toBe("deep");
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  await userEvent.click(screen.getByRole("button", { name: "New sandbox" }));
  expect(screen.getByRole("button", { name: "Back to sandboxes" }).closest("header")?.getAttribute("data-tauri-drag-region")).toBe("deep");
});

// ---- the … menu ----

test("the menu of a running, connected sandbox", async () => {
  show({ tier: "pro" }, [{ free: false }]);
  await screen.findByText("dev-1");
  await openMenu("dev-1");
  expect(menuItems()).toEqual([
    "Open in T3 Code",
    "Pair again",
    "Pause",
    "Resize4 vCPU / 8 GB",
    "Auto sleepAfter 30 min",
    "Copy SSH command",
    "Open in Terminal",
    "Reinstall T3",
    "Delete sandbox",
  ]);
  expect(screen.getByRole("button", { name: "More actions for dev-1" }).getAttribute("aria-expanded")).toBe("true");
  // The menu takes focus, so the keyboard can walk it.
  expect(document.activeElement?.textContent).toBe("Open in T3 Code");
  await userEvent.keyboard("{ArrowDown}");
  expect(document.activeElement?.textContent).toBe("Pair again");
});

test("the menu of a paused sandbox without T3", async () => {
  picked("t3");
  show({}, [{ state: "paused", connected: false, ades: [], t3Version: null }]);
  await screen.findByText("dev-1");
  await openMenu("dev-1");
  expect(menuItems()).toEqual([
    "Install T3 Code",
    "Resume",
    "Resize4 vCPU / 8 GB",
    "Auto sleepAfter 30 min",
    "Copy SSH command",
    "Open in Terminal",
    "Delete sandbox",
  ]);
  // The free plan fixes size and auto sleep.
  const menu = within(screen.getByRole("menu"));
  expect((menu.getByText("Resize").closest("button") as HTMLButtonElement).disabled).toBe(true);
  expect((menu.getByText("Auto sleep").closest("button") as HTMLButtonElement).disabled).toBe(true);
  await userEvent.click(menu.getByRole("menuitem", { name: "Resume" }));
  expect(invoke).toHaveBeenCalledWith("resume", { id: "a" });
});

test("a busy sandbox cannot be opened from the menu", async () => {
  show({}, [{ state: "waking" }]);
  await screen.findByText("dev-1");
  await openMenu("dev-1");
  expect((screen.getByRole("menuitem", { name: "Open in T3 Code" }) as HTMLButtonElement).disabled).toBe(true);
});

test("the menu closes on Escape, on a click outside and after an action", async () => {
  show({}, [{}]);
  await screen.findByText("dev-1");
  const more = screen.getByRole("button", { name: "More actions for dev-1" });
  await openMenu("dev-1");
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("menu")).toBeNull();
  expect(document.activeElement).toBe(more);

  await openMenu("dev-1");
  await userEvent.click(screen.getByText("Sandboxes"));
  expect(screen.queryByRole("menu")).toBeNull();

  await openMenu("dev-1");
  await openMenu("dev-1");
  expect(screen.queryByRole("menu")).toBeNull();

  await openMenu("dev-1");
  await userEvent.click(screen.getByRole("menuitem", { name: "Pause" }));
  expect(invoke).toHaveBeenCalledWith("pause", { id: "a" });
  expect(screen.queryByRole("menu")).toBeNull();
});

test("Resize and Auto sleep open their choices inside the menu", async () => {
  const sleep = [600, 1800].map((s) => ({ seconds: s, label: `After ${s / 60} min` }));
  show({ tier: "pro", sleepChoices: sleep }, [{ free: false }]);
  await screen.findByText("dev-1");
  await openMenu("dev-1");
  await userEvent.click(screen.getByText("Resize"));
  const current = screen.getByRole("menuitemradio", { name: "4 vCPU / 8 GB" });
  expect(current.getAttribute("aria-checked")).toBe("true");
  expect(screen.getByText("Restarts the sandbox")).toBeTruthy();
  await userEvent.click(screen.getByRole("menuitemradio", { name: "2 vCPU / 4 GB" }));
  expect(invoke).toHaveBeenCalledWith("resize", { id: "a", vcpus: 2, memMiB: 4096 });
  expect(screen.queryByRole("menu")).toBeNull();

  await openMenu("dev-1");
  await userEvent.click(screen.getByText("Auto sleep"));
  expect(screen.getByRole("menuitemradio", { name: "After 30 min" }).getAttribute("aria-checked")).toBe("true");
  await userEvent.click(screen.getByRole("menuitemradio", { name: "After 10 min" }));
  expect(invoke).toHaveBeenCalledWith("set_auto_sleep", { id: "a", seconds: 600 });
});

test("Delete sandbox asks to confirm inside the menu", async () => {
  show({}, [{}]);
  await screen.findByText("dev-1");
  await openMenu("dev-1");
  await userEvent.click(screen.getByRole("menuitem", { name: "Delete sandbox" }));
  expect(calls("delete").length).toBe(0);
  await userEvent.click(screen.getByRole("menuitem", { name: "Confirm delete" }));
  expect(invoke).toHaveBeenCalledWith("delete", { id: "a" });
});

const T3_LEFTOVER = "T3 Code still lists dev-1. In T3 Code, open Settings → Environments and remove it.";

test("deleting a sandbox T3 Code paired with says to remove it in T3 Code", async () => {
  show({}, [{}]);
  await screen.findByText("dev-1");
  await openMenu("dev-1");
  await userEvent.click(screen.getByRole("menuitem", { name: "Delete sandbox" }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Confirm delete" }));
  expect(await screen.findByText(T3_LEFTOVER)).toBeTruthy();
});

test("no T3 Code note after deleting a sandbox it never paired with, or a failed delete", async () => {
  show({}, [{ connected: false }]);
  await screen.findByText("dev-1");
  await openMenu("dev-1");
  await userEvent.click(screen.getByRole("menuitem", { name: "Delete sandbox" }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Confirm delete" }));
  await waitFor(() => expect(calls("delete").length).toBe(1));
  expect(screen.queryByText(T3_LEFTOVER)).toBeNull();
  cleanup();

  show({}, [{}], { delete: () => Promise.reject({ kind: "api", message: "machine_busy" }) });
  await screen.findByText("dev-1");
  await openMenu("dev-1");
  await userEvent.click(screen.getByRole("menuitem", { name: "Delete sandbox" }));
  await userEvent.click(screen.getByRole("menuitem", { name: "Confirm delete" }));
  expect(await screen.findByText("machine_busy")).toBeTruthy();
  expect(screen.queryByText(T3_LEFTOVER)).toBeNull();
});

test("Copy SSH command asks for the command only when chosen and copies it", async () => {
  const user = userEvent.setup();
  show({}, [{}]);
  await screen.findByText("dev-1");
  await user.click(screen.getByRole("button", { name: "More actions for dev-1" }));
  expect(calls("ssh_command").length).toBe(0);
  await user.click(screen.getByRole("menuitem", { name: "Copy SSH command" }));
  expect(await screen.findByText("SSH command copied")).toBeTruthy();
  expect(invoke).toHaveBeenCalledWith("ssh_command", { id: "a" });
  expect(await navigator.clipboard.readText()).toBe("ssh dev-1@ssh.instabox.sh");
});

test("details have every action inline, with no … menu in the header", async () => {
  show({}, [{}]);
  await userEvent.click(await screen.findByText("dev-1"));
  expect(screen.queryByRole("button", { name: "More actions for dev-1" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Open in Terminal" }));
  expect(invoke).toHaveBeenCalledWith("open_ssh", { id: "a" });
});

// ---- the line under a row ----

test("each row shows at most one line, by priority", async () => {
  show({ progress: { kind: "connect", step: "installing", machineId: "a", ade: "t3", error: null } }, [
    { id: "a", name: "p-progress", updatePending: true },
    { id: "b", name: "p-update", updatePending: true, t3Version: "0.1.2" },
    { id: "c", name: "p-behind", desktopBehind: true, updatePending: true },
    { id: "d", name: "p-install", connected: false, ades: [] },
    { id: "e", name: "p-behind-unconnected", connected: false, ades: [], desktopBehind: true },
    { id: "f", name: "p-open" },
  ]);
  await screen.findByText("p-open");
  const progress = within(rowOf("p-progress"));
  expect(progress.getByText("Installing T3 0.1.10")).toBeTruthy();
  expect(progress.getByRole("progressbar")).toBeTruthy();
  expect(progress.queryByRole("button", { name: "Update" })).toBeNull();
  expect(progress.queryByRole("button", { name: "Open in T3 Code" })).toBeNull();

  const update = within(rowOf("p-update"));
  expect(update.getByText("needs update")).toBeTruthy();
  await userEvent.click(update.getByRole("button", { name: "Update" }));
  expect(invoke).toHaveBeenCalledWith("reinstall_t3", { id: "b", ade: "t3" });

  // Desktop updates open the download; they must never reinstall the sandbox.
  const behind = within(rowOf("p-behind"));
  expect(behind.getByText("needs update")).toBeTruthy();
  await userEvent.click(behind.getByRole("button", { name: "Update" }));
  expect(invoke).not.toHaveBeenCalledWith("reinstall_t3", { id: "c", ade: "t3" });
  expect(invoke).toHaveBeenCalledWith("open_url", { url: T3_DOWNLOAD_URL });

  const install = within(rowOf("p-install"));
  expect(install.getByText("no ADE connected")).toBeTruthy();
  await userEvent.click(install.getByRole("button", { name: "Connect" }));
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "d", ade: "t3" });

  expect(within(rowOf("p-behind-unconnected")).queryByText("No T3 Code here yet")).toBeNull();
  const open = within(rowOf("p-open"));
  expect(open.getByText("connected")).toBeTruthy();
  expect(open.queryByRole("button", { name: "Connect" })).toBeNull();
  await userEvent.click(screen.getByText("p-open"));
  await userEvent.click(screen.getByRole("button", { name: "Open in T3 Code" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "f", ade: "t3" });
});

test("the list never asks for agent status; it shows what details found", async () => {
  // Plain Instabox: a row has no ADE line, so the agent line shows.
  picked("instabox");
  show({}, [{}], { agent_status: (a) => a.agent === "claude" });
  await screen.findByText("dev-1");
  await openMenu("dev-1");
  await userEvent.keyboard("{Escape}");
  expect(calls("agent_status").length).toBe(0);
  expect(screen.queryByText(/needs a sign-in/)).toBeNull();

  await userEvent.click(screen.getByText("dev-1"));
  await waitFor(() => expect(calls("agent_status").length).toBe(2));
  expect(await screen.findByText("Signed in")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));

  const row = within(rowOf("dev-1"));
  expect(row.getByText("Codex needs a sign-in")).toBeTruthy();
  await userEvent.click(row.getByRole("button", { name: "Sign in" }));
  expect(invoke).toHaveBeenCalledWith("agent_sign_in", { id: "a", agent: "codex" });
  await waitFor(() => expect(screen.queryByText("Codex needs a sign-in")).toBeNull());
  expect(calls("agent_status").length).toBe(2);
});

test("a create before its sandbox exists is a row at the top with its progress", async () => {
  show({ progress: { kind: "create", step: "creating", machineId: null, ade: "t3", error: null } }, [{}]);
  await screen.findByText("dev-1");
  const first = screen.getAllByRole("listitem")[0];
  expect(within(first).getByText("New sandbox")).toBeTruthy();
  expect(within(first).getByText("Creating")).toBeTruthy();
  expect(within(first).getByText("Creating sandbox")).toBeTruthy();
  expect(within(first).getByRole("progressbar")).toBeTruthy();
});

test("connecting an existing sandbox starts at Waking, not Creating", async () => {
  show({ progress: { kind: "connect", step: "connecting", machineId: "a", ade: "t3", error: null } }, [{}]);
  expect(await screen.findByText("Waking sandbox")).toBeTruthy();
  expect(screen.queryByText("Creating sandbox")).toBeNull();
});

// ---- new sandbox ----

test("free plan: size and auto sleep are disabled and fixed", async () => {
  picked("t3");
  show({ tier: "free" });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  const size = within(screen.getByRole("group", { name: "Size" })).getByRole("button") as HTMLButtonElement;
  const sleep = screen.getByLabelText("Auto sleep") as HTMLSelectElement;
  expect(size.disabled).toBe(true);
  expect(size.textContent).toBe("4 vCPU / 8 GB");
  expect(size.getAttribute("aria-pressed")).toBe("true");
  expect(sleep.disabled).toBe(true);
  expect(sleep.selectedOptions[0].textContent).toContain("30 min");
  expect(screen.getByText("Installs T3 0.1.10, the same version as T3 Code on this Mac. Then the sandbox opens in T3 Code.")).toBeTruthy();
});

const paidSleep = [300, 600, 900, 1200, 1500, 1800].map((s) => ({ seconds: s, label: `After ${s / 60} min` }));

test("paid plan with always on: auto sleep defaults to 30 min, size to the first, Never reads plainly", async () => {
  picked("t3");
  show({ tier: "pro", sleepChoices: [...paidSleep, { seconds: 0, label: "Never" }] });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  const sizes = within(screen.getByRole("group", { name: "Size" }));
  const sleep = screen.getByLabelText("Auto sleep") as HTMLSelectElement;
  expect(sleep.value).toBe("1800");
  expect(sleep.selectedOptions[0].textContent).toBe("After 30 min");
  expect([...sleep.options].map((o) => o.textContent)).toContain("Never");
  expect([...sleep.options].some((o) => /After Never|Off/.test(o.textContent ?? ""))).toBe(false);
  expect(sizes.getByRole("button", { name: "2 vCPU / 4 GB" }).getAttribute("aria-pressed")).toBe("true");
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(invoke).toHaveBeenCalledWith("create_sandbox", {
    name: "dev-2",
    snapshotId: undefined,
    vcpus: 2,
    memMiB: 4096,
    autoSuspendAfterSeconds: 1800,
    ade: "t3",
  });
});

test("a picked size and auto sleep go into the create", async () => {
  picked("t3");
  show({ tier: "pro", sleepChoices: paidSleep });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "4 vCPU / 8 GB" }));
  await userEvent.selectOptions(screen.getByLabelText("Auto sleep"), "600");
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(invoke).toHaveBeenCalledWith("create_sandbox", expect.objectContaining({ vcpus: 4, memMiB: 8192, autoSuspendAfterSeconds: 600 }));
});

test("without 30 min the default is the first choice that sleeps", async () => {
  picked("t3");
  show({ tier: "pro", sleepChoices: [{ seconds: 0, label: "Never" }, ...paidSleep.slice(0, 2)] });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  expect((screen.getByLabelText("Auto sleep") as HTMLSelectElement).value).toBe("300");
});

test("My snapshot never creates a Standard sandbox and picks the first snapshot that arrives", async () => {
  picked("t3");
  show({ tier: "pro" });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "My snapshot" }));
  expect(screen.getByRole("button", { name: "My snapshot" }).getAttribute("aria-pressed")).toBe("true");
  const create = screen.getByRole("button", { name: "Create sandbox" }) as HTMLButtonElement;
  expect(create.disabled).toBe(false);
  act(() => emit({ ...sample, tier: "pro", snapshots: [] }));
  expect(create.disabled).toBe(true);
  act(() => emit({ ...sample, tier: "pro", snapshots: [{ id: "s2", name: "snap-s2" }] }));
  expect((screen.getByLabelText("Snapshot") as HTMLSelectElement).value).toBe("s2");
  expect(create.disabled).toBe(false);
  await userEvent.click(create);
  expect(invoke).toHaveBeenCalledWith("create_sandbox", expect.objectContaining({ snapshotId: "s2" }));
});

test("My snapshot is off without snapshots", async () => {
  picked("t3");
  show({ tier: "pro", snapshots: [] });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  expect((screen.getByRole("button", { name: "My snapshot" }) as HTMLButtonElement).disabled).toBe(true);
});

test("a create returns to the list at once and shows the new row while it runs", async () => {
  let finish: () => void = () => {};
  show({ tier: "pro" }, [{}], { create_sandbox: () => new Promise<void>((r) => (finish = r)) });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(screen.queryByLabelText("Name")).toBeNull();
  act(() =>
    emit({ ...sample, tier: "pro", sandboxes: [box], progress: { kind: "create", step: "creating", machineId: null, ade: "t3", error: null } }),
  );
  const first = within(screen.getAllByRole("listitem")[0]);
  expect(first.getByText("dev-2")).toBeTruthy();
  expect(first.getByText("2 vCPU / 4 GB · Creating sandbox")).toBeTruthy();
  await act(async () => finish());
  // T3 Code asks to confirm in its own window. The popover adds no notice.
  expect(screen.queryByText(/Confirm the/)).toBeNull();
});

/** Calls to scrollIntoView while `f` runs; `this` of each is in `scroll.mock.contexts`. */
async function withScroll(f: (scroll: ReturnType<typeof vi.fn>) => Promise<void>) {
  const original = Element.prototype.scrollIntoView;
  const scroll = vi.fn();
  Element.prototype.scrollIntoView = scroll;
  try {
    await f(scroll);
  } finally {
    Element.prototype.scrollIntoView = original;
  }
}

test("a create's sandbox scrolls into view: its pending row, its own row last in the list, and again when the list shows while it runs", () =>
  withScroll(async (scroll) => {
    show({ tier: "pro" }, [{}], { create_sandbox: () => new Promise<void>(() => {}) });
    await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
    await userEvent.type(screen.getByLabelText("Name"), "dev-2");
    await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
    const creating = { kind: "create" as const, step: "creating", machineId: null, ade: "t3" as const, error: null };
    act(() => emit({ ...sample, tier: "pro", sandboxes: [box], progress: creating }));
    expect(scroll).toHaveBeenCalledTimes(1);
    expect(scroll.mock.contexts[0]).toBe(rowOf("dev-2"));
    expect(rowOf("dev-2").classList.contains("pending")).toBe(true);
    // The API lists the new sandbox last: the row there takes the pending row's place.
    const made = { ...box, id: "n", name: "dev-2", connected: false, ades: [] };
    act(() => emit({ ...sample, tier: "pro", sandboxes: [box, made], progress: { ...creating, machineId: "n" } }));
    expect(scroll).toHaveBeenCalledTimes(2);
    expect(scroll.mock.contexts[1]).toBe(rowOf("dev-2"));
    expect(screen.getAllByRole("listitem").at(-1)).toBe(rowOf("dev-2"));
    expect(within(rowOf("dev-2")).getByText("Creating sandbox")).toBeTruthy();
    // A step of the progress leaves the list where the user scrolled it.
    act(() => emit({ ...sample, tier: "pro", sandboxes: [box, made], progress: { ...creating, step: "installing", machineId: "n" } }));
    expect(scroll).toHaveBeenCalledTimes(2);
    // Back from another sandbox's details while it runs: the row comes into view again.
    await userEvent.click(screen.getByText("dev-1"));
    await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
    expect(scroll).toHaveBeenCalledTimes(3);
    expect(scroll.mock.contexts[2]).toBe(rowOf("dev-2"));
    // Once it is done, the list keeps where the user scrolled it.
    act(() => emit({ ...sample, tier: "pro", sandboxes: [box, made], progress: null }));
    await userEvent.click(screen.getByText("dev-1"));
    await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
    expect(scroll).toHaveBeenCalledTimes(3);
  }));

test("a create with no ADE that ends before its sandbox is listed scrolls to the row once the API lists it", () =>
  withScroll(async (scroll) => {
    picked("instabox");
    show({ tier: "pro" }, [{}], { create_sandbox: () => new Promise<void>(() => {}) });
    await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
    await userEvent.type(screen.getByLabelText("Name"), "dev-2");
    await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
    act(() =>
      emit({ ...sample, tier: "pro", sandboxes: [box], progress: { kind: "create", step: "creating", machineId: "n", ade: null, error: null } }),
    );
    expect(scroll).toHaveBeenCalledTimes(1);
    act(() => emit({ ...sample, tier: "pro", sandboxes: [box], progress: null }));
    expect(scroll).toHaveBeenCalledTimes(1);
    act(() => emit({ ...sample, tier: "pro", sandboxes: [box, { ...box, id: "n", name: "dev-2", ades: [] }], progress: null }));
    expect(scroll).toHaveBeenCalledTimes(2);
    expect(scroll.mock.contexts[1]).toBe(rowOf("dev-2"));
  }));

test("an empty Name creates the name it shows in grey: the first dev-N no sandbox has", async () => {
  show({ tier: "pro" }, [{}, { id: "b", name: "Dev-2" }], { create_sandbox: () => new Promise<void>(() => {}) });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  const field = screen.getByLabelText("Name") as HTMLInputElement;
  const create = screen.getByRole("button", { name: "Create sandbox" }) as HTMLButtonElement;
  expect(field.value).toBe("");
  expect(field.placeholder).toBe("dev-3");
  expect(create.disabled).toBe(false);
  // Spaces hide the grey name, so they create none.
  await userEvent.type(field, "  ");
  expect(create.disabled).toBe(true);
  await userEvent.clear(field);
  await userEvent.click(create);
  expect(invoke).toHaveBeenCalledWith("create_sandbox", expect.objectContaining({ name: "dev-3" }));
  act(() =>
    emit({ ...shown, progress: { kind: "create", step: "creating", machineId: null, ade: "t3", error: null } }),
  );
  expect(rowOf("dev-3").classList.contains("pending")).toBe(true);
});

test("a successful create adds no notice", async () => {
  show({ tier: "pro" }, [{}]);
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(invoke).toHaveBeenCalledWith("create_sandbox", expect.objectContaining({ name: "dev-2" }));
  await act(async () => {});
  expect(screen.getByText("dev-1")).toBeTruthy();
  expect(screen.queryByText(/Confirm the/)).toBeNull();
});

test("a failed create shows its message in the list", async () => {
  show({ tier: "pro" }, [{}], { create_sandbox: () => Promise.reject({ kind: "api", message: "no_capacity" }) });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(await screen.findByText("no_capacity")).toBeTruthy();
  expect(screen.getByText("dev-1")).toBeTruthy();
});

const tarBad = { kind: "setup" as const, message: "tar: bad" };

test("a failed create with a sandbox offers only Retry, not Create", async () => {
  show({ tier: "pro", progress: { kind: "create", step: "installing", machineId: "m9", ade: "t3", error: tarBad } }, [{}]);
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  expect((screen.getByRole("button", { name: "Create sandbox" }) as HTMLButtonElement).disabled).toBe(true);
  expect(screen.getAllByRole("button", { name: "Retry" }).length).toBe(1);
});

test("Cancel goes back to the list", async () => {
  show({}, [{}]);
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.getByText("dev-1")).toBeTruthy();
});

// ---- errors and progress ----

test("cooldown shows the cooling down line", async () => {
  show({ error: { kind: "cooldown", message: "x", minutes: 12 } }, [{}]);
  expect(await screen.findByText("Cooling down, ready in about 12 min")).toBeTruthy();
});

test("free limit offers Connect on the sandbox without the ADE, not create", async () => {
  picked("t3");
  show({ error: { kind: "freeLimit", message: "x" } }, [{ connected: false, ades: [] }]);
  expect(await screen.findByText("The free plan has one sandbox")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Connect to T3 Code" }));
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "a", ade: "t3" });
  expect(within(rowOf("dev-1")).getByRole("button", { name: "Connect" })).toBeTruthy();
});

test("free limit in plain Instabox offers no Connect", async () => {
  picked("instabox");
  show({ error: { kind: "freeLimit", message: "x" } }, [{ connected: false, ades: [] }]);
  expect(await screen.findByText("The free plan has one sandbox")).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Connect/ })).toBeNull();
});

test("retry after a failed create connects the existing sandbox with the same ADE", async () => {
  show({ ...mac, progress: { kind: "create", step: "installing", machineId: "m9", ade: "cmux", error: tarBad } }, [{}]);
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  expect(await screen.findByText("tar: bad")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Retry" }));
  // In T3 mode, the retry still sets up the ADE the failed create set up.
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "m9", ade: "cmux" });
  expect(invoke).not.toHaveBeenCalledWith("create_sandbox", expect.anything());
});

test("a failed connect shows one notice and one Retry, in list and new views", async () => {
  show({ error: tarBad, progress: { kind: "create", step: "installing", machineId: "m9", ade: "t3", error: tarBad } }, [{}]);
  expect((await screen.findAllByText("tar: bad")).length).toBe(1);
  expect(screen.getAllByRole("button", { name: "Retry" }).length).toBe(1);
  await userEvent.click(screen.getByRole("button", { name: "New sandbox" }));
  expect(screen.getAllByText("tar: bad").length).toBe(1);
  expect(screen.getAllByRole("button", { name: "Retry" }).length).toBe(1);
});

test("settings shows a progress error as a banner with its Retry", async () => {
  show({ error: tarBad, progress: { kind: "create", step: "installing", machineId: "m9", ade: "t3", error: tarBad } }, [{}]);
  await userEvent.click(await screen.findByRole("button", { name: "Settings" }));
  expect(screen.getAllByText("tar: bad").length).toBe(1);
  await userEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "m9", ade: "t3" });
});

test("a different state.error still shows next to a progress error", async () => {
  show(
    {
      error: { kind: "cooldown", message: "x", minutes: 12 },
      progress: { kind: "create", step: "installing", machineId: "m9", ade: "t3", error: tarBad },
    },
    [{}],
  );
  expect((await screen.findAllByText("Cooling down, ready in about 12 min")).length).toBe(1);
  expect(screen.getAllByText("tar: bad").length).toBe(1);
  expect(screen.getAllByRole("button", { name: "Retry" }).length).toBe(1);
});

test("Dismiss closes a failed progress", async () => {
  show({ progress: { kind: "create", step: "installing", machineId: "m9", ade: "t3", error: tarBad } }, [{}]);
  await userEvent.click(await screen.findByRole("button", { name: "Dismiss" }));
  expect(invoke).toHaveBeenCalledWith("dismiss_progress");
});

test("a rejected connect that is the progress error shows once", async () => {
  show({ error: tarBad, progress: { kind: "connect", step: "installing", machineId: "a", ade: "t3", error: tarBad } }, [{ connected: false }], {
    connect_sandbox: () => Promise.reject(tarBad),
  });
  const row = await screen.findByText("dev-1").then(() => within(rowOf("dev-1")));
  await userEvent.click(row.getByRole("button", { name: "Retry" }));
  await waitFor(() => expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "a", ade: "t3" }));
  expect(screen.getAllByText("tar: bad").length).toBe(1);
  expect(screen.getAllByRole("button", { name: "Retry" }).length).toBe(1);
});

test("another setup error (a reinstall) gets no Retry of the progress sandbox", async () => {
  show({ error: { kind: "setup", message: "reinstall: boom" }, progress: { kind: "create", step: "installing", machineId: "m9", ade: "t3", error: tarBad } }, [
    {},
  ]);
  expect(await screen.findByText("reinstall: boom")).toBeTruthy();
  // The one Retry is the progress's own.
  expect(screen.getAllByRole("button", { name: "Retry" }).length).toBe(1);
  expect(screen.getByText("tar: bad").closest(".progress")).toBeTruthy();
});

// ---- details ----

test("details of a sandbox without T3 offer Install T3 Code", async () => {
  picked("t3");
  show({}, [{ connected: false, ades: [] }]);
  await userEvent.click(await screen.findByText("dev-1"));
  expect(screen.queryByRole("button", { name: "Open in T3 Code" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Pair again" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Install T3 Code" }));
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "a", ade: "t3" });
  await act(async () => {});
  expect(screen.queryByText(/Confirm the/)).toBeNull();
});

test("details of a sandbox T3 is on but not paired from here: Open pairs it", async () => {
  show({}, [{ connected: false }]);
  await userEvent.click(await screen.findByText("dev-1"));
  // Pair again and Reinstall need a pairing from this computer.
  expect(screen.queryByRole("button", { name: "Pair again" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Open in T3 Code" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "a", ade: "t3" });
  await act(async () => {});
  expect(screen.queryByText(/Confirm the/)).toBeNull();
});

test("details show the T3 version against this Mac and the free plan line", async () => {
  show({}, [{}]);
  await userEvent.click(await screen.findByText("dev-1"));
  expect(within(screen.getByRole("region", { name: "Connected ADE" })).getByText("0.1.10")).toBeTruthy();
  expect(screen.getByText("Can run 1 h 20 m more")).toBeTruthy();
  expect(screen.getByText("Free plan")).toBeTruthy();
  // Delete sits at the end of the page, under the agents with their logos.
  const del = screen.getByRole("button", { name: "Delete sandbox" });
  expect(del.previousElementSibling?.tagName).toBe("HR");
  expect(screen.getByText("Claude Code").querySelector("img")).toBeTruthy();
});

test("details ask for the SSH command only when asked, then copy it", async () => {
  const user = userEvent.setup();
  show({}, [{}]);
  await user.click(await screen.findByText("dev-1"));
  await screen.findByText("Can run 1 h 20 m more");
  expect(calls("ssh_command").length).toBe(0);
  await user.click(screen.getByRole("button", { name: "Show command" }));
  expect(await screen.findByText("ssh dev-1@ssh.instabox.sh")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Copy SSH command" }));
  expect(await screen.findByRole("button", { name: "Copied" })).toBeTruthy();
  expect(await navigator.clipboard.readText()).toBe("ssh dev-1@ssh.instabox.sh");
  expect(calls("ssh_command").length).toBe(1);
});

test("a failed SSH command shows as an error", async () => {
  show({}, [{}], { ssh_command: () => Promise.reject({ kind: "api", message: "machine_not_running" }) });
  await userEvent.click(await screen.findByText("dev-1"));
  await userEvent.click(screen.getByRole("button", { name: "Show command" }));
  const err = await screen.findByText("machine_not_running");
  expect(err.getAttribute("role")).toBe("alert");
  expect(screen.queryByText("ssh dev-1@ssh.instabox.sh")).toBeNull();
});

test("details: a resize starts at the current size and asks before the restart", async () => {
  show({ tier: "pro" }, [{ free: false, size: "4 vCPU / 8 GB" }]);
  await userEvent.click(await screen.findByText("dev-1"));
  const select = screen.getByLabelText("Size") as HTMLSelectElement;
  expect(select.value).toBe("4 vCPU / 8 GB");
  expect(screen.queryByRole("button", { name: "Apply" })).toBeNull();
  await userEvent.selectOptions(select, "2 vCPU / 4 GB");
  expect(screen.getByText("Restarts the sandbox")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Apply" }));
  expect(invoke).toHaveBeenCalledWith("resize", { id: "a", vcpus: 2, memMiB: 4096 });
});

test("details: an applied resize shows no pending change, before or after the new size arrives", async () => {
  const { state } = show({ tier: "pro" }, [{ free: false, size: "4 vCPU / 8 GB" }]);
  await userEvent.click(await screen.findByText("dev-1"));
  await userEvent.selectOptions(screen.getByLabelText("Size"), "2 vCPU / 4 GB");
  await userEvent.click(screen.getByRole("button", { name: "Apply" }));
  await waitFor(() => expect(screen.queryByText("Restarts the sandbox")).toBeNull());
  act(() => emit({ ...state, sandboxes: [{ ...state.sandboxes[0], size: "2 vCPU / 4 GB" }] }));
  expect((screen.getByLabelText("Size") as HTMLSelectElement).value).toBe("2 vCPU / 4 GB");
  expect(screen.queryByText("Restarts the sandbox")).toBeNull();
});

test("details: a failed resize goes back to the current size", async () => {
  show({ tier: "pro" }, [{ free: false, size: "4 vCPU / 8 GB" }], {
    resize: () => {
      throw { kind: "api", message: "no room" };
    },
  });
  await userEvent.click(await screen.findByText("dev-1"));
  const select = screen.getByLabelText("Size") as HTMLSelectElement;
  await userEvent.selectOptions(select, "2 vCPU / 4 GB");
  await userEvent.click(screen.getByRole("button", { name: "Apply" }));
  await waitFor(() => expect(select.value).toBe("4 vCPU / 8 GB"));
  expect(screen.queryByText("Restarts the sandbox")).toBeNull();
});

test("progress buttons never submit the New sandbox form", async () => {
  picked("t3");
  show({ progress: { kind: "create", step: "creating", machineId: null, ade: "t3", error: { kind: "api", message: "boom" } } });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  await userEvent.type(screen.getByLabelText("Name"), "typed");
  for (const b of screen.getAllByRole("button", { name: "Dismiss" })) await userEvent.click(b);
  expect(calls("dismiss_progress").length).toBeGreaterThan(0);
  expect(calls("create_sandbox").length).toBe(0);
});

test("details: auto sleep applies on change; the free plan cannot change it", async () => {
  show({ tier: "pro", sleepChoices: paidSleep }, [{ free: false }]);
  await userEvent.click(await screen.findByText("dev-1"));
  await userEvent.selectOptions(screen.getByLabelText("Auto sleep"), "600");
  expect(invoke).toHaveBeenCalledWith("set_auto_sleep", { id: "a", seconds: 600 });
  cleanup();
  show({}, [{}]);
  await userEvent.click(await screen.findByText("dev-1"));
  expect((screen.getByLabelText("Auto sleep") as HTMLSelectElement).disabled).toBe(true);
  expect((screen.getByLabelText("Size") as HTMLSelectElement).disabled).toBe(true);
});

test("desktopBehind Update opens the desktop download", async () => {
  show({}, [{ desktopBehind: true, updatePending: true }]);
  await userEvent.click(await screen.findByText("dev-1"));
  expect(screen.getByText("Needs update")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Update" }));
  expect(invoke).toHaveBeenCalledWith("open_url", { url: T3_DOWNLOAD_URL });
  expect(calls("reinstall_t3")).toHaveLength(0);
  expect(screen.queryByRole("button", { name: "Reinstall T3" })).toBeNull();
});

test("updatePending offers Update that reinstalls", async () => {
  show({}, [{ updatePending: true, t3Version: "0.1.2" }]);
  await userEvent.click(await screen.findByText("dev-1"));
  expect(screen.getByText("Needs update")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Update" }));
  expect(invoke).toHaveBeenCalledWith("reinstall_t3", { id: "a", ade: "t3" });
});

test("details check agent status once for a running sandbox, never for a paused one", async () => {
  show({}, [{}, { id: "b", name: "web", state: "paused" }]);
  await userEvent.click(await screen.findByText("dev-1"));
  await waitFor(() => expect(calls("agent_status").length).toBe(2));
  // GitHub is checked the same way. Until a check says signed out, nothing is offered.
  expect(calls("github_status")).toEqual([["github_status", { id: "a" }]]);
  expect(screen.queryByRole("region", { name: "Sign in to GitHub on dev-1" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  await userEvent.click(screen.getByText("web"));
  expect(screen.getByRole("button", { name: "Resume" })).toBeTruthy();
  expect(calls("agent_status").length).toBe(2);
  expect(calls("github_status").length).toBe(1);
});

test("details: Pause, Pair again and a confirmed delete", async () => {
  show({}, [{}]);
  await userEvent.click(await screen.findByText("dev-1"));
  await userEvent.click(screen.getByRole("button", { name: "Pause" }));
  expect(invoke).toHaveBeenCalledWith("pause", { id: "a" });
  await userEvent.click(screen.getByRole("button", { name: "Pair again" }));
  expect(invoke).toHaveBeenCalledWith("pair_again", { id: "a", ade: "t3" });
  await userEvent.click(screen.getByRole("button", { name: "Delete sandbox" }));
  expect(calls("delete").length).toBe(0);
  await userEvent.click(screen.getByRole("button", { name: "Confirm delete" }));
  expect(invoke).toHaveBeenCalledWith("delete", { id: "a" });
  expect(await screen.findByText(T3_LEFTOVER)).toBeTruthy();
});

// ---- settings ----

test("settings: account, the ADEs on this Mac and start at login", async () => {
  show(
    {
      ades: [t3Ade, { ...cmuxAde, version: null }, orcaAde, paradevAde],
      orgs: [...sample.orgs, { ...orgMe, id: "org-team", name: "team", tier: "pro", personal: false }],
    },
    [{}],
  );
  await userEvent.click(await screen.findByRole("button", { name: "Settings" }));
  expect(screen.getByRole("heading", { name: "This Mac" })).toBeTruthy();
  const ades = within(screen.getByRole("list", { name: "ADEs on this Mac" }));
  expect(ades.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
    "T3 Code0.1.10",
    "cmuxNot found",
    "Orca1.4.269",
    "Paradev2.0.11",
  ]);
  // The account card shows the login; there is no email or avatar to show yet.
  expect(screen.getByText("alex")).toBeTruthy();
  expect(screen.queryByText(/Email/)).toBeNull();
  // The organization is picked in the list's footer, not here.
  expect(screen.queryByLabelText("Organization")).toBeNull();

  const login = screen.getByRole("switch", { name: "Start at login" });
  expect(login.getAttribute("aria-checked")).toBe("false");
  await userEvent.click(login);
  expect(invoke).toHaveBeenCalledWith("set_start_at_login", { on: true });

  await userEvent.click(screen.getByRole("button", { name: "Check again" }));
  expect(invoke).toHaveBeenCalledWith("refresh_t3");

  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(invoke).toHaveBeenCalledWith("sign_out");

  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  expect(screen.getByText("dev-1")).toBeTruthy();
});

test("settings: no section for agents on this Mac, whatever their MCP state", async () => {
  show({ mcp: { claudeCode: true, codex: false } }, [{}]);
  await userEvent.click(await screen.findByRole("button", { name: "Settings" }));
  expect(screen.queryByText("Let agents on this Mac manage sandboxes")).toBeNull();
  expect(screen.queryByRole("button", { name: "Add" })).toBeNull();
  expect(screen.queryByText("Added")).toBeNull();
  expect(calls("add_mcp").length).toBe(0);
});

// ---- updates of InstaADE ----

/** The updates of InstaADE 0.1.7, a build that updates itself. */
const updates = (over: Partial<UpdateView> = {}): UpdateView => ({
  current: "0.1.7",
  enabled: true,
  step: "idle",
  version: null,
  percent: null,
  error: null,
  ...over,
});
const offered = updates({ step: "available", version: "0.2.0" });
const openSettings = async () => userEvent.click(await screen.findByRole("button", { name: /^Settings/ }));
const updatesSection = () => within(screen.getByRole("heading", { name: "Updates" }).closest("section") as HTMLElement);

test("updates: the Settings button has a dot only while an update is on offer, and the popover no row", async () => {
  const { state } = show({ update: updates() }, [{}]);
  const gear = await screen.findByRole("button", { name: "Settings" });
  expect(gear.querySelector(".badge")).toBeNull();

  act(() => emit({ ...state, update: offered }));
  const dotted = screen.getByRole("button", { name: "Settings, update available" });
  expect(dotted.querySelector(".badge")).toBeTruthy();
  // Nothing pops up in the popover itself.
  expect(screen.queryByText(/is available/)).toBeNull();
  expect(screen.queryByRole("button", { name: "Update" })).toBeNull();

  act(() => emit({ ...state, update: updates({ step: "downloading", version: "0.2.0", percent: 10 }) }));
  expect(screen.getByRole("button", { name: "Settings, update available" })).toBeTruthy();
  act(() => emit({ ...state, update: updates({ step: "upToDate" }) }));
  expect(screen.getByRole("button", { name: "Settings" }).querySelector(".badge")).toBeNull();
});

test("updates: Check for updates shows checking, then up to date", async () => {
  const { state } = show({ update: updates() }, [{}]);
  await openSettings();
  const section = updatesSection();
  const versionRow = section.getByText("Version").closest(".group-row") as HTMLElement;
  expect(within(versionRow).getByText("0.1.7")).toBeTruthy();
  expect(section.getByText("Checks every few hours")).toBeTruthy();
  await userEvent.click(section.getByRole("button", { name: "Check for updates" }));
  expect(invoke).toHaveBeenCalledWith("check_for_updates");

  act(() => emit({ ...state, update: updates({ step: "checking" }) }));
  expect(updatesSection().getByText("Checking for updates…")).toBeTruthy();
  expect((updatesSection().getByRole("button", { name: "Check for updates" }) as HTMLButtonElement).disabled).toBe(true);

  act(() => emit({ ...state, update: updates({ step: "upToDate" }) }));
  expect(updatesSection().getByText("Up to date")).toBeTruthy();
  expect((updatesSection().getByRole("button", { name: "Check for updates" }) as HTMLButtonElement).disabled).toBe(false);
});

test("updates: a failed check shows why inline", async () => {
  const message = "Could not check for updates: offline";
  show({ update: updates({ step: "checkFailed", error: { kind: "other", message } }) }, [{}], {
    check_for_updates: () => Promise.reject({ kind: "other", message }),
  });
  await openSettings();
  const row = updatesSection().getByText(message).closest(".group-row") as HTMLElement;
  expect(row.getAttribute("role")).toBe("alert");
  await userEvent.click(updatesSection().getByRole("button", { name: "Check for updates" }));
  // The rejection shows in state.update only.
  await act(() => new Promise((r) => setTimeout(r, 0)));
  expect(screen.getAllByText(message).length).toBe(1);
});

test("updates: Update downloads with progress, then installs", async () => {
  const { state } = show({ update: offered }, [{}]);
  await openSettings();
  expect(updatesSection().getByText("0.2.0 is available")).toBeTruthy();
  // The update is the one action: no check while it is on offer.
  expect(updatesSection().queryByRole("button", { name: "Check for updates" })).toBeNull();
  await userEvent.click(updatesSection().getByRole("button", { name: "Update" }));
  expect(invoke).toHaveBeenCalledWith("install_update");

  // The back end reports the download. The size may come later.
  act(() => emit({ ...state, update: { ...offered, step: "downloading" } }));
  expect(updatesSection().getByText("Downloading 0.2.0")).toBeTruthy();
  expect(updatesSection().getByRole("progressbar", { name: "Update progress" }).getAttribute("aria-valuenow")).toBeNull();
  expect(updatesSection().queryByRole("button")).toBeNull();
  act(() => emit({ ...state, update: { ...offered, step: "downloading", percent: 42 } }));
  expect(updatesSection().getByText("Downloading 0.2.0 (42%)")).toBeTruthy();
  expect(updatesSection().getByRole("progressbar", { name: "Update progress" }).getAttribute("aria-valuenow")).toBe("42");
  act(() => emit({ ...state, update: { ...offered, step: "installing" } }));
  expect(updatesSection().getByText("Installing 0.2.0, then restarting")).toBeTruthy();
  expect(calls("install_update").length).toBe(1);
});

test("updates: a failed update shows why with Retry, and no second banner", async () => {
  const error = { kind: "other" as const, message: "Could not update to 0.2.0: signature mismatch" };
  show({ update: { ...offered, step: "failed", error } }, [{}], { install_update: () => Promise.reject(error) });
  await openSettings();
  const row = updatesSection().getByText(error.message).closest(".group-row") as HTMLElement;
  expect(row.getAttribute("role")).toBe("alert");
  await userEvent.click(within(row).getByRole("button", { name: "Retry" }));
  expect(calls("install_update").length).toBe(1);
  // The rejection shows in state.update only.
  await act(() => new Promise((r) => setTimeout(r, 0)));
  expect(screen.getAllByText(error.message).length).toBe(1);
});

test("updates: a dev or preview build shows its version and never checks", async () => {
  show({ update: updates({ enabled: false }) }, [{}]);
  await openSettings();
  const section = updatesSection();
  const versionRow = section.getByText("Version").closest(".group-row") as HTMLElement;
  expect(within(versionRow).getByText("0.1.7")).toBeTruthy();
  expect(section.getByText("Updates are only for released builds")).toBeTruthy();
  const check = section.getByRole("button", { name: "Check for updates" }) as HTMLButtonElement;
  expect(check.disabled).toBe(true);
  await userEvent.click(check);
  expect(calls("check_for_updates").length).toBe(0);
});

test("updates: signed out, the sign-in page offers the update and installs it", async () => {
  const { state } = show({ ...noT3, signedIn: false, login: null, update: offered });
  await screen.findByRole("button", { name: "Sign in with GitHub" });
  const card = () => screen.getByRole("group", { name: "Update" });
  expect(within(card()).getByText("0.2.0 is available")).toBeTruthy();
  await userEvent.click(within(card()).getByRole("button", { name: "Update" }));
  expect(invoke).toHaveBeenCalledWith("install_update");
  act(() => emit({ ...state, update: { ...offered, step: "downloading", percent: 42 } }));
  expect(within(card()).getByText("Downloading 0.2.0 (42%)")).toBeTruthy();
});

test("updates: signed out with nothing on offer, the sign-in page shows no update", async () => {
  show({ ...noT3, signedIn: false, login: null, update: updates({ step: "upToDate" }) });
  await screen.findByRole("button", { name: "Sign in with GitHub" });
  expect(screen.queryByRole("group", { name: "Update" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Check for updates" })).toBeNull();
});

// ---- first run ----

test("sign-in asks for no ADE", async () => {
  show({ ...noT3, signedIn: false, login: null });
  await userEvent.click(await screen.findByRole("button", { name: "Sign in with GitHub" }));
  expect(invoke).toHaveBeenCalledWith("sign_in", { provider: "github" });
  expect(screen.getByText("Run any ADE on an InstaBox Sandbox.")).toBeTruthy();
  expect(screen.getByRole("img", { name: "InstaADE" })).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Sign in with Google" }));
  expect(invoke).toHaveBeenCalledWith("sign_in", { provider: "google" });
  expect(screen.queryByText(/T3 Code/)).toBeNull();
  expect(screen.queryByRole("button", { name: "Settings" })).toBeNull();
  expect(screen.queryByRole("button", { name: /Switch ADE/ })).toBeNull();
});

test("sign-in screen shows the device code", async () => {
  show({ signedIn: false, signInCode: "ABCD-1234" });
  expect(await screen.findByText("ABCD-1234")).toBeTruthy();
  expect(screen.getByText(/Waiting for sign-in in your browser/)).toBeTruthy();
});

// ---- launch ----

/** The state at launch, such as the restart after an update, before the saved sign-in is read. */
const launching: Partial<AppState> = { signedIn: false, login: null, starting: true };
const signInButton = () => screen.queryByRole("button", { name: "Sign in with GitHub" });

test("a launch with a saved sign-in never shows the sign-in: the signed-in view once it is read, then the list", async () => {
  const { state } = show(launching);
  await waitFor(() => expect(calls("get_state")).toHaveLength(1));
  await act(async () => {});
  expect(signInButton()).toBeNull();
  // A keychain that answers late: the apps on this computer are found first.
  act(() => emit({ ...state, ades: [t3Ade, cmuxAde] }));
  expect(signInButton()).toBeNull();
  // The session is in place before the account and the sandboxes are read.
  act(() => emit({ ...state, signedIn: true, starting: false }));
  expect(await screen.findByRole("button", { name: /Switch ADE/ })).toBeTruthy();
  expect(signInButton()).toBeNull();
  act(() => emit({ ...sample, sandboxes: [box] }));
  expect(await screen.findByText("dev-1")).toBeTruthy();
  expect(signInButton()).toBeNull();
});

test("a launch with no saved sign-in, or one that does not read, shows the sign-in once the back end says so", async () => {
  const { state } = show(launching);
  await waitFor(() => expect(calls("get_state")).toHaveLength(1));
  await act(async () => {});
  expect(signInButton()).toBeNull();
  act(() => emit({ ...state, starting: false }));
  expect(await screen.findByRole("button", { name: "Sign in with GitHub" })).toBeTruthy();
});

test("Check again shows that it is checking, then that it checked", async () => {
  let finish: () => void = () => {};
  show(noT3, [{}], { refresh_t3: () => new Promise<void>((r) => (finish = r)) });
  await userEvent.click(await screen.findByRole("button", { name: "Check again" }));
  expect((screen.getByRole("button", { name: "Checking…" }) as HTMLButtonElement).disabled).toBe(true);
  await act(async () => finish());
  expect(await screen.findByRole("button", { name: "Checked" })).toBeTruthy();
  expect(await screen.findByRole("button", { name: "Check again" }, { timeout: 2500 })).toBeTruthy();
});

const windowsAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0";

test("on Windows the copy says this PC, not this Mac", async () => {
  const ua = vi.spyOn(navigator, "userAgent", "get").mockReturnValue(windowsAgent);
  try {
    show(noT3, [{}]);
    expect(await screen.findByText("T3 Code is not on this PC")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Settings" }));
    expect(screen.getByRole("heading", { name: "This PC" })).toBeTruthy();
    expect(screen.getByRole("list", { name: "ADEs on this PC" })).toBeTruthy();
    expect(screen.queryByText(/this Mac/i)).toBeNull();
  } finally {
    ua.mockRestore();
  }
});

test("T3 mode without T3 Code on this Mac shows the card above the list", async () => {
  // A sandbox with T3 puts a v0.1.x user in T3 mode even when T3 Code is not found.
  show(noT3, [{}]);
  expect(await screen.findByText("T3 Code is not on this Mac")).toBeTruthy();
  expect(screen.getByText("dev-1")).toBeTruthy();
  // Check again is a text button, so Download stays the one action that stands out.
  expect(screen.getByRole("button", { name: "Check again" }).classList.contains("text")).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: "Download T3 Code" }));
  expect(invoke).toHaveBeenCalledWith("open_url", { url: T3_DOWNLOAD_URL });
  await userEvent.click(screen.getByRole("button", { name: "Check again" }));
  expect(invoke).toHaveBeenCalledWith("refresh_t3");
});

// ---- the ADE switcher ----

test("the switcher names the ADE and lists No ADE, the ADEs on this Mac and the ones coming soon", async () => {
  show({ ades: [t3Ade, cmuxAde, orcaAde] }, [{}, { id: "b", name: "web", ades: ["t3", "cmux"] }]);
  await screen.findByText("dev-1");
  expect(switcher().getAttribute("aria-label")).toBe("ADE: T3 Code. Switch ADE");
  // The button names the ADE next to its logo, so it reads as a control.
  expect(switcher().textContent).toBe("T3 Code");
  expect(switcher().querySelector('.ade-logo[data-ade="t3"]')).toBeTruthy();
  await userEvent.click(switcher());
  const menu = within(screen.getByRole("menu", { name: "Open sandboxes in" }));
  const items = menu.getAllByRole("menuitemradio");
  expect(items.map((b) => b.textContent)).toEqual([
    "No ADE" + "Sandboxes only, with SSH",
    "T3 Code" + "0.1.10 on this Mac · on 2 sandboxes",
    "cmux" + "0.64.25 on this Mac · on 1 sandbox",
    "Orca" + "1.4.269 on this Mac",
  ]);
  expect(items.map((b) => b.getAttribute("aria-checked"))).toEqual(["false", "true", "false", "false"]);
  expect((items[3] as HTMLButtonElement).disabled).toBe(false);
  // The checked mode has the focus, so the keyboard can walk the menu.
  expect(document.activeElement).toBe(items[1]);
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("menu")).toBeNull();
  expect(document.activeElement).toBe(switcher());
});

test("the switcher on Windows has no cmux", async () => {
  const ua = vi.spyOn(navigator, "userAgent", "get").mockReturnValue(windowsAgent);
  try {
    // The back end lists only the ADEs that run here.
    show({ ades: [t3Ade] }, [{}]);
    await userEvent.click(await screen.findByRole("button", { name: /Switch ADE/ }));
    const names = within(screen.getByRole("menu")).getAllByRole("menuitemradio").map((b) => b.textContent);
    expect(names.some((n) => n?.includes("cmux"))).toBe(false);
    expect(names[1]).toBe("T3 Code" + "0.1.10 on this PC · on 1 sandbox");
    // A cmux pick saved on another computer falls back to plain Instabox here.
    cleanup();
    picked("cmux");
    show({ ades: [t3Ade] }, [{}]);
    expect((await screen.findByRole("button", { name: /Switch ADE/ })).getAttribute("aria-label")).toBe("ADE: No ADE. Switch ADE");
  } finally {
    ua.mockRestore();
  }
});

test("picking an ADE switches the background and the row actions, and is remembered", async () => {
  show(mac, [{}, { id: "b", name: "web", ades: ["t3", "cmux"] }]);
  await screen.findByText("dev-1");
  expect(popover().dataset.mode).toBe("t3");
  expect(theme()).toBe("t3");
  await userEvent.click(switcher());
  await userEvent.click(screen.getByRole("menuitemradio", { name: /cmux/ }));
  expect(localStorage.getItem(modeKey("alex"))).toBe("cmux");
  expect(popover().dataset.mode).toBe("cmux");
  expect(theme()).toBe("cmux");
  expect(switcher().getAttribute("aria-label")).toBe("ADE: cmux. Switch ADE");
  // A switch shows no notice: each row's Install or Open says enough.
  expect(screen.queryByText(/Switched to/)).toBeNull();
  // All connected ADEs stay visible; Connect targets the newly selected cmux.
  expect(within(rowOf("dev-1")).getByRole("button", { name: "Connect" }).title).toBe("Connect to cmux");
  expect(within(rowOf("dev-1")).getByRole("img", { name: "T3 Code" })).toBeTruthy();
  expect(within(rowOf("web")).getByRole("img", { name: "cmux" })).toBeTruthy();
  expect(within(rowOf("web")).queryByRole("button", { name: "Connect" })).toBeNull();

  // Plain Instabox has T3's plain black background, and the button says No ADE, as the menu does.
  await userEvent.click(switcher());
  await userEvent.click(screen.getByRole("menuitemradio", { name: /No ADE/ }));
  expect(popover().dataset.mode).toBe("instabox");
  expect(theme()).toBe("t3");
  expect(switcher().textContent).toBe("No ADE");
  expect(switcher().querySelector(".ade-badge")).toBeTruthy();
  expect(localStorage.getItem(modeKey("alex"))).toBe("instabox");
});

test("switching the ADE drops the error of the ADE it leaves, and keeps one about the sandbox", async () => {
  const paradev = { kind: "other" as const, message: "Paradev needs git's name and email on dev-1 for a session. Click Sign in to GitHub first. It sets them." };
  // The back end drops the error of an ADE's action at the switch, as app.rs tests.
  show({ ...mac, error: paradev }, [{}], {
    ade_switched: () => act(() => emit({ ...shown, error: null })),
  });
  expect((await screen.findByRole("alert")).textContent).toBe(paradev.message);
  await userEvent.click(switcher());
  await userEvent.click(screen.getByRole("menuitemradio", { name: /cmux/ }));
  expect(invoke.mock.calls.filter(([cmd]) => cmd === "ade_switched")).toHaveLength(1);
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  // Picking the ADE that shows already is no switch.
  await userEvent.click(switcher());
  await userEvent.click(screen.getByRole("menuitemradio", { name: /cmux/ }));
  expect(invoke.mock.calls.filter(([cmd]) => cmd === "ade_switched")).toHaveLength(1);
  cleanup();
  invoke.mockReset();

  // An error about the sandbox or the connection is no ADE's: the back end keeps it, and the
  // banner stays after the switch.
  const offline = { kind: "api" as const, message: "Can't reach instabox. Check your connection.", code: "network" };
  picked("cmux");
  show({ ...mac, error: offline }, [{}]);
  expect((await screen.findByRole("alert")).textContent).toBe(offline.message);
  await userEvent.click(switcher());
  await userEvent.click(screen.getByRole("menuitemradio", { name: /T3 Code/ }));
  expect(invoke).toHaveBeenCalledWith("ade_switched");
  expect(screen.getByRole("alert").textContent).toBe(offline.message);
});

test("cmux rows: Open runs open_in_t3 with cmux, Install sets it up, neither adds a notice", async () => {
  picked("cmux");
  show(mac, [
    { id: "a", name: "dev-1", ades: ["t3"] },
    { id: "b", name: "web", ades: ["cmux"], state: "paused" },
    { id: "c", name: "busy", ades: ["cmux"], state: "waking" },
  ]);
  const install = within(await screen.findByText("dev-1").then(() => rowOf("dev-1")));
  await userEvent.click(install.getByRole("button", { name: "Connect" }));
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "a", ade: "cmux" });
  // cmux asks in its own window. The popover adds no notice once the action is done.
  await act(async () => {});
  expect(screen.queryByText(/Confirm the/)).toBeNull();

  await userEvent.click(screen.getByText("web"));
  await userEvent.click(screen.getByRole("button", { name: "Open in cmux" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "b", ade: "cmux" });
  await act(async () => {});
  expect(screen.queryByText(/Confirm the/)).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  await userEvent.click(screen.getByText("busy"));
  expect((screen.getByRole("button", { name: "Open in cmux" }) as HTMLButtonElement).disabled).toBe(true);
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));

  // The menu offers the same, with no T3 pairing or reinstall.
  await openMenu("web");
  expect(menuItems()).toEqual([
    "Open in cmux",
    "Resume",
    "Resize4 vCPU / 8 GB",
    "Auto sleepAfter 30 min",
    "Copy SSH command",
    "Open in Terminal",
    "Delete sandbox",
  ]);
});

test("installing cmux shows a progress line with no time left", async () => {
  picked("cmux");
  show({ ...mac, progress: { kind: "connect", step: "installing", machineId: "a", ade: "cmux", error: null } }, [{ ades: [] }]);
  const row = within(await screen.findByText("dev-1").then(() => rowOf("dev-1")));
  expect(row.getByText("Installing cmux, then opening")).toBeTruthy();
  expect(row.getByRole("progressbar")).toBeTruthy();
  expect(row.queryByRole("button", { name: "Install cmux" })).toBeNull();
  // No time estimates anywhere.
  expect(document.body.textContent).not.toMatch(/~|\d+\s*s\b|left/);
  act(() => emit({ ...sample, ...mac, sandboxes: [{ ...box, ades: [] }], progress: { kind: "connect", step: "done", machineId: "a", ade: "cmux", error: null } }));
  expect(row.getByText("Opening cmux")).toBeTruthy();
});

test("plain Instabox shows existing connections in details without selecting an ADE", async () => {
  picked("instabox");
  show({ ...mac, tier: "pro" }, [{ free: false }, { id: "b", name: "web", connected: false, ades: [] }]);
  await screen.findByText("dev-1");
  expect(popover().dataset.mode).toBe("instabox");
  for (const name of [/^Open in (T3|cmux)/, /^Install/, /^Connect/, /^Update$/]) expect(screen.queryByRole("button", { name })).toBeNull();
  expect(screen.queryByText(/here yet|T3 Code 0\.1\.10/)).toBeNull();
  expect(within(rowOf("dev-1")).getByText("Running")).toBeTruthy();

  await openMenu("dev-1");
  expect(menuItems()).toEqual(["Pause", "Resize4 vCPU / 8 GB", "Auto sleepAfter 30 min", "Copy SSH command", "Open in Terminal", "Delete sandbox"]);
  await userEvent.keyboard("{Escape}");

  await userEvent.click(screen.getByText("dev-1"));
  expect(screen.getByRole("button", { name: "Open in T3 Code" })).toBeTruthy();
  for (const name of [/^Install/, "Pair again", "Reinstall T3", "Reconnect"]) expect(screen.queryByRole("button", { name })).toBeNull();
  expect(screen.queryByText("ADEs on this sandbox")).toBeNull();
  expect(screen.queryByText("cmux mode")).toBeNull();

  // A new sandbox gets no ADE.
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  await userEvent.click(screen.getByRole("button", { name: "New sandbox" }));
  expect(screen.queryByText(/Installs T3|Sets the sandbox up/)).toBeNull();
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(invoke).toHaveBeenCalledWith("create_sandbox", expect.objectContaining({ name: "dev-2", ade: undefined }));
  await waitFor(() => expect(screen.queryByLabelText("Name")).toBeNull());
  expect(screen.queryByText(/Confirm/)).toBeNull();
});

test("a new sandbox in cmux mode sets cmux up", async () => {
  picked("cmux");
  show({ ...mac, tier: "pro" }, [{}]);
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  expect(screen.getByText("Sets the sandbox up for cmux. Then it opens in cmux.")).toBeTruthy();
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(invoke).toHaveBeenCalledWith("create_sandbox", expect.objectContaining({ ade: "cmux" }));
  await act(async () => {});
  expect(screen.queryByText(/Confirm the/)).toBeNull();
});

/** The next step the back end puts on sandbox `sandboxId` named `name` in `ade`, while the
 * switcher picks `cameIn` (null: No ADE), at first its own ADE. */
const stepOf = (sandboxId: string, name: string, ade: "orca" | "paseo" | "paradev" | "rex", cameIn: AdeId | null = ade): NextStepView => ({
  sandboxId,
  ade,
  alias: ade === "paradev" ? null : `instabox-${name}`,
  address: ade === "paseo" || ade === "rex" ? `ssh://instabox-${name}` : null,
  seen: null,
  kind: null,
  repo: null,
  cameIn,
});
/** Answers a command the way the back end does when it leaves next steps: in the state. */
const leaves =
  (...nextSteps: NextStepView[]): Answer =>
  () =>
    act(() => emit({ ...shown, nextSteps }));
/** Answers a create of dev-2 the way the back end does: the new sandbox is listed, with its
 * next step. */
const createsDev2 =
  (ade: "orca" | "paseo" | "paradev" | "rex"): Answer =>
  () =>
    act(() =>
      emit({
        ...shown,
        // Only a paired T3 makes a sandbox connected, and Paradev marks it once its host runs.
        sandboxes: [...shown.sandboxes, { ...box, id: "n", name: "dev-2", connected: false, ades: ade === "paradev" ? [] : [ade] }],
        nextSteps: [stepOf("n", "dev-2", ade)],
      }),
    );
/** The next-step block named `title` in `within`, or nothing. */
const stepBlock = (title: string, inside: HTMLElement = document.body) => within(inside).queryByRole("region", { name: title });

test("Orca mode: Connect writes the host and its sandbox says how to connect it in Orca", async () => {
  picked("orca");
  show({ ades: [t3Ade, cmuxAde, orcaAde] }, [{ id: "a", name: "dev-1", ades: ["t3"] }, { id: "b", name: "web", ades: ["orca"] }], {
    connect_sandbox: leaves(stepOf("a", "dev-1", "orca")),
    open_in_t3: leaves(stepOf("a", "dev-1", "orca"), stepOf("b", "web", "orca")),
  });
  await screen.findByText("dev-1");
  expect(switcher().getAttribute("aria-label")).toBe("ADE: Orca. Switch ADE");
  expect(popover().dataset.mode).toBe("orca");
  expect(theme()).toBe("orca");
  // A row without Orca offers Connect; one with it shows Orca's logo.
  const connect = within(rowOf("dev-1")).getByRole("button", { name: "Connect" });
  expect(connect.title).toBe("Connect to Orca");
  expect(within(rowOf("web")).getByRole("img", { name: "Orca" })).toBeTruthy();
  expect(within(rowOf("web")).queryByRole("button", { name: "Connect" })).toBeNull();
  await userEvent.click(connect);
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "a", ade: "orca" });
  expect(await within(rowOf("dev-1")).findByRole("region", { name: "Connect instabox-dev-1 in Orca" })).toBeTruthy();
  expect(stepBlock("Connect instabox-web in Orca")).toBeNull();

  // Details open it in Orca, and say where to connect it, on that sandbox only.
  await userEvent.click(screen.getByText("web"));
  expect(stepBlock("Connect instabox-dev-1 in Orca")).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Open in Orca" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "b", ade: "orca" });
  expect(await screen.findByRole("region", { name: "Connect instabox-web in Orca" })).toBeTruthy();
  // Orca pairs nothing: no T3 pairing or reinstall.
  for (const name of ["Pair again", "Reinstall T3"]) expect(screen.queryByRole("button", { name })).toBeNull();
});

test("Orca mode: a failed open shows the error and no next step", async () => {
  picked("orca");
  show({ ades: [t3Ade, orcaAde] }, [{ id: "b", name: "web", ades: ["orca"] }], {
    open_in_t3: () => Promise.reject({ kind: "other", message: "Could not verify the Orca app. Install it again from its official download." }),
  });
  await userEvent.click(await screen.findByText("web"));
  await userEvent.click(screen.getByRole("button", { name: "Open in Orca" }));
  expect(await screen.findByText("Could not verify the Orca app. Install it again from its official download.")).toBeTruthy();
  expect(stepBlock("Connect instabox-web in Orca")).toBeNull();
});

test("a new sandbox in Orca mode sets Orca up and says where to connect it", async () => {
  picked("orca");
  show({ ades: [t3Ade, orcaAde], tier: "pro" }, [{}], { create_sandbox: createsDev2("orca") });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  expect(screen.getByText("Sets the sandbox up for Orca. Then it opens in Orca.")).toBeTruthy();
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(invoke).toHaveBeenCalledWith("create_sandbox", expect.objectContaining({ ade: "orca" }));
  expect(await within(rowOf("dev-2")).findByRole("region", { name: "Connect instabox-dev-2 in Orca" })).toBeTruthy();
  expect(within(rowOf("dev-1")).queryByRole("region")).toBeNull();
});

test("a next step from a tray action shows on its sandbox and stays through other screens", async () => {
  picked("orca");
  show({ ades: [t3Ade, orcaAde] }, [{ id: "b", name: "web", ades: ["orca"] }]);
  await screen.findByText("web");
  expect(stepBlock("Connect instabox-web in Orca")).toBeNull();
  // The tray's Open in Orca ran in the back end.
  act(() => emit({ ...shown, nextSteps: [stepOf("b", "web", "orca")] }));
  expect(stepBlock("Connect instabox-web in Orca", rowOf("web"))).toBeTruthy();
  // A click in the block does not open the details; the row's name does, and they show it too.
  await userEvent.click(screen.getByText("Open Settings → SSH Hosts"));
  expect(screen.queryByRole("button", { name: "Back to sandboxes" })).toBeNull();
  await userEvent.click(screen.getByText("web"));
  expect(stepBlock("Connect instabox-web in Orca")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Done" }));
  expect(invoke).toHaveBeenCalledWith("dismiss_next_step", { id: "b", ade: "orca" });
});

/** Picks the ADE named `name` in the switcher. */
const pick = async (name: RegExp) => {
  await userEvent.click(switcher());
  await userEvent.click(screen.getByRole("menuitemradio", { name }));
};

test("another pick hides an ADE's next step, which stays, and its own ADE shows it again as it is now", async () => {
  picked("orca");
  show({ ades: [t3Ade, cmuxAde, orcaAde] }, [{ id: "b", name: "web", ades: ["orca"] }]);
  await screen.findByText("web");
  const title = "Connect instabox-web in Orca";
  act(() => emit({ ...shown, nextSteps: [{ ...stepOf("b", "web", "orca"), seen: "listed" }] }));
  expect(stepBlock(title, rowOf("web"))).toBeTruthy();
  // cmux: not on the row, nor in the details.
  await pick(/cmux/);
  expect(stepBlock(title)).toBeNull();
  await userEvent.click(screen.getByText("web"));
  expect(stepBlock(title)).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  // Hidden, not dismissed: Orca's ticks go on in the back end meanwhile.
  act(() => emit({ ...shown, nextSteps: [{ ...stepOf("b", "web", "orca"), seen: "connected" }] }));
  expect(stepBlock(title)).toBeNull();
  expect(calls("dismiss_next_step")).toEqual([]);
  // Orca again: the step shows with three steps ticked, and Done still takes it off.
  await pick(/Orca/);
  const block = stepBlock(title, rowOf("web"))!;
  const ticked = within(block).getAllByRole("listitem").filter((li) => li.getAttribute("aria-label")?.startsWith("Done:"));
  expect(ticked).toHaveLength(3);
  await userEvent.click(within(block).getByRole("button", { name: "Done" }));
  expect(invoke).toHaveBeenCalledWith("dismiss_next_step", { id: "b", ade: "orca" });
});

test("the GitHub sign-in is no ADE's: it shows in every pick, and in place of Paradev's repo step where that hides", async () => {
  picked("paradev");
  const signedOut: GithubView = { sandboxId: "b", status: "signedOut", login: null, code: null, url: null, copied: false, commitsAs: null, later: false };
  show(
    {
      ades: [t3Ade, orcaAde, paradevAde],
      nextSteps: [{ ...stepOf("b", "web", "paradev"), kind: "addRepo" }, stepOf("b", "web", "orca")],
      github: [signedOut],
    },
    [{ id: "b", name: "web", ades: ["orca", "paradev"] }],
  );
  await screen.findByText("web");
  const regions = () => within(rowOf("web")).getAllByRole("region").map((r) => r.getAttribute("aria-label"));
  // Paradev: its repo step offers the sign-in itself.
  expect(regions()).toEqual(["Bring your repo to Paradev"]);
  await pick(/Orca/);
  expect(regions()).toEqual(["Connect instabox-web in Orca", "Sign in to GitHub on web"]);
  await pick(/T3 Code/);
  expect(regions()).toEqual(["Sign in to GitHub on web"]);
  await pick(/Paradev/);
  expect(regions()).toEqual(["Bring your repo to Paradev"]);
});

test("No ADE shows only the next steps that came in it, such as after Open in Orca from the details", async () => {
  picked("instabox");
  show({ ades: [t3Ade, cmuxAde, orcaAde] }, [{ id: "b", name: "web", ades: ["orca"] }], {
    // The back end puts the step in the pick it heard of last: No ADE.
    open_in_t3: leaves(stepOf("b", "web", "orca", null)),
  });
  await screen.findByText("web");
  const title = "Connect instabox-web in Orca";
  // A step that came in Orca shows in Orca only.
  act(() => emit({ ...shown, nextSteps: [stepOf("b", "web", "orca")] }));
  expect(stepBlock(title)).toBeNull();
  // An Open in Orca from the details brings it to No ADE.
  await userEvent.click(screen.getByText("web"));
  await userEvent.click(screen.getByRole("button", { name: "Open in Orca" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "b", ade: "orca" });
  expect(await screen.findByRole("region", { name: title })).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  expect(stepBlock(title, rowOf("web"))).toBeTruthy();
  // cmux hides it, and No ADE and Orca show it.
  for (const [name, shows] of [[/cmux/, false], [/No ADE/, true], [/Orca/, true]] as const) {
    await pick(name);
    expect(!!stepBlock(title), String(name)).toBe(shows);
  }
});

test("an Orca pick holds on Windows too, where the back end lists Orca", async () => {
  const ua = vi.spyOn(navigator, "userAgent", "get").mockReturnValue(windowsAgent);
  try {
    picked("orca");
    show({ ades: [t3Ade, orcaAde] }, [{}]);
    expect((await screen.findByRole("button", { name: /Switch ADE/ })).getAttribute("aria-label")).toBe("ADE: Orca. Switch ADE");
    // Without Orca on this computer, the pick falls back to plain InstaBox.
    cleanup();
    picked("orca");
    show({ ades: [t3Ade] }, [{}]);
    expect((await screen.findByRole("button", { name: /Switch ADE/ })).getAttribute("aria-label")).toBe("ADE: No ADE. Switch ADE");
  } finally {
    ua.mockRestore();
  }
});

// ---- Paradev ----

test("Paradev on a Mac: one entry in the switcher, with no Superset and nothing coming soon", async () => {
  show({ ades: [t3Ade, cmuxAde, orcaAde, paradevAde] }, [{}, { id: "b", name: "web", ades: ["paradev"], connected: false }]);
  await screen.findByText("dev-1");
  await userEvent.click(switcher());
  const items = within(screen.getByRole("menu", { name: "Open sandboxes in" })).getAllByRole("menuitemradio");
  expect(items.map((b) => b.textContent)).toEqual([
    "No ADE" + "Sandboxes only, with SSH",
    "T3 Code" + "0.1.10 on this Mac · on 1 sandbox",
    "cmux" + "0.64.25 on this Mac",
    "Orca" + "1.4.269 on this Mac",
    "Paradev" + "2.0.11 on this Mac · on 1 sandbox",
  ]);
  expect(document.body.textContent).not.toMatch(/Superset|Coming soon/);
  await userEvent.click(screen.getByRole("menuitemradio", { name: /Paradev/ }));
  expect(localStorage.getItem(modeKey("alex"))).toBe("paradev");
  expect(popover().dataset.mode).toBe("paradev");
  expect(theme()).toBe("paradev");
  expect(switcher().getAttribute("aria-label")).toBe("ADE: Paradev. Switch ADE");
});

test("Paradev rows: Install leaves what to do in Paradev on the sandbox, Open opens it", async () => {
  picked("paradev");
  show(
    { ades: [t3Ade, cmuxAde, paradevAde] },
    [
      { id: "a", name: "dev-1", ades: ["t3"] },
      // Marked once its host ran. Paradev pairs nothing from here, so it is not "connected".
      { id: "b", name: "web", ades: ["paradev"], connected: false, state: "paused" },
    ],
    { connect_sandbox: leaves(stepOf("a", "dev-1", "paradev")), open_in_t3: () => null },
  );
  const dev = within(await screen.findByText("dev-1").then(() => rowOf("dev-1")));
  const install = dev.getByRole("button", { name: "Connect" });
  expect(install.title).toBe("Connect to Paradev");
  await userEvent.click(install);
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "a", ade: "paradev" });
  // The user finishes the setup in Paradev: the sandbox says how, with nothing to copy.
  const step = await within(rowOf("dev-1")).findByRole("region", { name: "Set up the host in Paradev" });
  expect(within(step).queryByRole("button", { name: /Copy/ })).toBeNull();
  // It names the button that sets Paradev up again where it shows: Connect in the row, Install
  // Paradev in the details.
  expect(within(step).getByText("Click Connect here again")).toBeTruthy();
  await userEvent.click(screen.getByText("dev-1"));
  expect(screen.getByText("Click Install Paradev here again")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Install Paradev" })).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));

  const web = within(rowOf("web"));
  expect(web.getByRole("img", { name: "Paradev" })).toBeTruthy();
  expect(web.getByText("connected")).toBeTruthy();
  expect(web.queryByRole("button", { name: "Connect" })).toBeNull();
  await userEvent.click(screen.getByText("web"));
  // The step belongs to dev-1, not to web.
  expect(stepBlock("Set up the host in Paradev")).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Open in Paradev" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "b", ade: "paradev" });
  await act(async () => {});
  expect(stepBlock("Set up the host in Paradev")).toBeNull();
  // No T3 pairing or reinstall; Reconnect checks the host again.
  expect(screen.queryByRole("button", { name: /Reinstall|Pair again/ })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "b", ade: "paradev" });
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));

  await openMenu("web");
  expect(menuItems()).toEqual([
    "Open in Paradev",
    "Resume",
    "Resize4 vCPU / 8 GB",
    "Auto sleepAfter 30 min",
    "Copy SSH command",
    "Open in Terminal",
    "Delete sandbox",
  ]);
  await userEvent.keyboard("{Escape}");
  await openMenu("dev-1");
  expect(menuItems()[0]).toBe("Install Paradev");
});

test("a Paradev step names the row's Connect only when that button sets up Paradev", async () => {
  // Orca mode: the row's Connect sets up Orca, so the Paradev step names Install Paradev.
  picked("orca");
  show({ ades: [t3Ade, orcaAde, paradevAde] }, [{ id: "a", name: "dev-1", ades: [] }]);
  await screen.findByText("dev-1");
  expect(within(rowOf("dev-1")).getByRole("button", { name: "Connect" }).title).toBe("Connect to Orca");
  // It came in Orca, such as from Install Paradev in the details: it shows here.
  act(() => emit({ ...shown, nextSteps: [stepOf("a", "dev-1", "paradev", "orca")] }));
  const step = within(rowOf("dev-1")).getByRole("region", { name: "Set up the host in Paradev" });
  expect(within(step).getByText("Click Install Paradev here again")).toBeTruthy();
  expect(within(step).getByText("Clipboard empty? Click Install Paradev again.")).toBeTruthy();
});

test("a new sandbox in Paradev mode says Paradev finishes the setup", async () => {
  picked("paradev");
  show({ ades: [t3Ade, paradevAde], tier: "pro" }, [{}], { create_sandbox: createsDev2("paradev") });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  expect(screen.getByText("Sets the new sandbox up as a host with Paradev's CLI, then opens a session on it. Without a signed-in CLI, you set it up in Paradev.")).toBeTruthy();
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(invoke).toHaveBeenCalledWith("create_sandbox", expect.objectContaining({ ade: "paradev" }));
  const step = await within(rowOf("dev-2")).findByRole("region", { name: "Set up the host in Paradev" });
  // The row's own button sets Paradev up again: Connect.
  expect(within(step).getByText("Click Connect here again")).toBeTruthy();
  expect(within(rowOf("dev-1")).queryByRole("region")).toBeNull();
});

test("Windows has no Paradev: not in the switcher, a Paradev pick falls back, details say so", async () => {
  const ua = vi.spyOn(navigator, "userAgent", "get").mockReturnValue(windowsAgent);
  try {
    // The back end lists only the ADEs that run here.
    show({ ades: [t3Ade] }, [{ ades: ["t3", "paradev"] }]);
    await userEvent.click(await screen.findByRole("button", { name: /Switch ADE/ }));
    const names = within(screen.getByRole("menu")).getAllByRole("menuitemradio").map((b) => b.textContent);
    expect(names.some((n) => n?.includes("Paradev"))).toBe(false);
    await userEvent.keyboard("{Escape}");
    await userEvent.click(screen.getByRole("button", { name: "Settings" }));
    expect(within(screen.getByRole("list", { name: "ADEs on this PC" })).queryByText("Paradev")).toBeNull();
    cleanup();

    // A Paradev pick saved on a Mac falls back to plain Instabox here.
    picked("paradev");
    show({ ades: [t3Ade] }, [{ ades: ["t3", "paradev"] }]);
    expect((await screen.findByRole("button", { name: /Switch ADE/ })).getAttribute("aria-label")).toBe("ADE: No ADE. Switch ADE");
    await userEvent.click(screen.getByText("dev-1"));
    const section = screen.getByRole("region", { name: "Connected ADE" });
    const paradev = within(within(section).getByText("Paradev").closest(".connected-ade-row") as HTMLElement);
    expect(paradev.queryByRole("button", { name: "Open in Paradev" })).toBeNull();
    expect(paradev.getByText("Not available on this PC")).toBeTruthy();
  } finally {
    ua.mockRestore();
  }
});

// ---- Paseo ----

const paseoAde: AdeView = {
  id: "paseo",
  name: "Paseo",
  shortName: "Paseo",
  version: "0.17.4",
  downloadUrl: "https://github.com/getpaseo/paseo/releases/latest",
  app: null,
};

test("Paseo in the switcher: its own entry, look and saved pick", async () => {
  show({ ades: [t3Ade, cmuxAde, orcaAde, paradevAde, paseoAde] }, [{}, { id: "b", name: "web", ades: ["paseo"], connected: false }]);
  await screen.findByText("dev-1");
  await userEvent.click(switcher());
  const items = within(screen.getByRole("menu", { name: "Open sandboxes in" })).getAllByRole("menuitemradio");
  expect(items.map((b) => b.textContent)).toEqual([
    "No ADE" + "Sandboxes only, with SSH",
    "T3 Code" + "0.1.10 on this Mac · on 1 sandbox",
    "cmux" + "0.64.25 on this Mac",
    "Orca" + "1.4.269 on this Mac",
    "Paradev" + "2.0.11 on this Mac",
    "Paseo" + "0.17.4 on this Mac · on 1 sandbox",
  ]);
  await userEvent.click(screen.getByRole("menuitemradio", { name: /Paseo/ }));
  expect(localStorage.getItem(modeKey("alex"))).toBe("paseo");
  expect(popover().dataset.mode).toBe("paseo");
  expect(theme()).toBe("paseo");
  expect(switcher().getAttribute("aria-label")).toBe("ADE: Paseo. Switch ADE");
});

test("Paseo rows: Connect sets it up and its sandbox says where to add the host, Open too", async () => {
  picked("paseo");
  show(
    { ades: [t3Ade, paseoAde] },
    [
      { id: "a", name: "dev-1", ades: ["t3"] },
      // Paseo pairs nothing from here, so a sandbox with it is not "connected".
      { id: "b", name: "web", ades: ["paseo"], connected: false },
    ],
    {
      connect_sandbox: leaves(stepOf("a", "dev-1", "paseo")),
      open_in_t3: leaves(stepOf("a", "dev-1", "paseo"), stepOf("b", "web", "paseo")),
    },
  );
  await screen.findByText("dev-1");
  const connect = within(rowOf("dev-1")).getByRole("button", { name: "Connect" });
  expect(connect.title).toBe("Connect to Paseo");
  const web = within(rowOf("web"));
  expect(web.getByRole("img", { name: "Paseo" })).toBeTruthy();
  expect(web.getByText("connected")).toBeTruthy();
  expect(web.queryByRole("button", { name: "Connect" })).toBeNull();
  await userEvent.click(connect);
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "a", ade: "paseo" });
  const step = await within(rowOf("dev-1")).findByRole("region", { name: "Add instabox-dev-1 in Paseo" });
  expect(within(step).getByRole("button", { name: "Copy address" }).title).toBe("ssh://instabox-dev-1");

  // Details open it in Paseo and say where to add it. Reconnect runs the setup again.
  await userEvent.click(screen.getByText("web"));
  expect(stepBlock("Add instabox-web in Paseo")).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Open in Paseo" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "b", ade: "paseo" });
  expect(await screen.findByRole("region", { name: "Add instabox-web in Paseo" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Reinstall|Pair again/ })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "b", ade: "paseo" });
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  await openMenu("dev-1");
  expect(menuItems()[0]).toBe("Install Paseo");
});

test("a new sandbox in Paseo mode says InstaADE runs the daemon and Paseo adds the host", async () => {
  picked("paseo");
  show({ ades: [t3Ade, paseoAde], tier: "pro" }, [{}], { create_sandbox: createsDev2("paseo") });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  expect(screen.getByText("Installs the Paseo daemon on the sandbox and opens Paseo, where you add the sandbox once.")).toBeTruthy();
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(invoke).toHaveBeenCalledWith("create_sandbox", expect.objectContaining({ ade: "paseo" }));
  expect(await within(rowOf("dev-2")).findByRole("region", { name: "Add instabox-dev-2 in Paseo" })).toBeTruthy();
  expect(within(rowOf("dev-1")).queryByRole("region")).toBeNull();
});

test("a Paseo pick holds on Windows too, where the back end lists Paseo", async () => {
  const ua = vi.spyOn(navigator, "userAgent", "get").mockReturnValue(windowsAgent);
  try {
    picked("paseo");
    show({ ades: [t3Ade, orcaAde, paseoAde] }, [{}]);
    expect((await screen.findByRole("button", { name: /Switch ADE/ })).getAttribute("aria-label")).toBe("ADE: Paseo. Switch ADE");
    // Without Paseo on this computer, the pick falls back to plain InstaBox.
    cleanup();
    picked("paseo");
    show({ ades: [t3Ade, orcaAde] }, [{}]);
    expect((await screen.findByRole("button", { name: /Switch ADE/ })).getAttribute("aria-label")).toBe("ADE: No ADE. Switch ADE");
  } finally {
    ua.mockRestore();
  }
});

// ---- Herdr ----

const herdrAde: AdeView = {
  id: "herdr",
  name: "Herdr",
  shortName: "Herdr",
  version: "OpenSSH 10.3p1",
  downloadUrl: "https://example.test/openssh",
  app: null,
};
/** Herdr Desktop on this Mac, passing its check. */
const herdrDesktop: AppView = { name: "Herdr Desktop", version: "0.1.18", verified: true };

test("Herdr in the switcher says what it needs on this Mac, and takes Herdr's look", async () => {
  show({ ades: [t3Ade, cmuxAde, orcaAde, paradevAde, herdrAde] }, [{}, { id: "b", name: "web", ades: ["herdr"], connected: false }]);
  await screen.findByText("dev-1");
  await userEvent.click(switcher());
  const items = within(screen.getByRole("menu", { name: "Open sandboxes in" })).getAllByRole("menuitemradio");
  expect(items.map((b) => b.textContent)).toEqual([
    "No ADE" + "Sandboxes only, with SSH",
    "T3 Code" + "0.1.10 on this Mac · on 1 sandbox",
    "cmux" + "0.64.25 on this Mac",
    "Orca" + "1.4.269 on this Mac",
    "Paradev" + "2.0.11 on this Mac",
    "Herdr" + "OpenSSH 10.3p1 on this Mac · on 1 sandbox",
  ]);
  await userEvent.click(screen.getByRole("menuitemradio", { name: /Herdr/ }));
  expect(localStorage.getItem(modeKey("alex"))).toBe("herdr");
  expect(popover().dataset.mode).toBe("herdr");
  expect(theme()).toBe("herdr");
  expect(switcher().getAttribute("aria-label")).toBe("ADE: Herdr. Switch ADE");
  expect(switcher().querySelector('.ade-logo[data-ade="herdr"] img')).toBeTruthy();

  await userEvent.click(screen.getByRole("button", { name: "Settings" }));
  const ades = within(screen.getByRole("list", { name: "ADEs on this Mac" }));
  expect(ades.getAllByRole("listitem").map((li) => li.textContent).at(-1)).toBe("HerdrOpenSSH 10.3p1");
});

test("Herdr rows: Install sets it up and Open opens it, neither with a notice", async () => {
  picked("herdr");
  show(
    { ades: [t3Ade, herdrAde] },
    [
      { id: "a", name: "dev-1", ades: ["t3"] },
      // Herdr pairs nothing from here, so it is not "connected", and any computer opens it.
      { id: "b", name: "web", ades: ["herdr"], connected: false, state: "paused" },
    ],
    { connect_sandbox: () => null, open_in_t3: () => null },
  );
  const dev = within(await screen.findByText("dev-1").then(() => rowOf("dev-1")));
  const install = dev.getByRole("button", { name: "Connect" });
  expect(install.title).toBe("Connect to Herdr");
  await userEvent.click(install);
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "a", ade: "herdr" });
  await act(async () => {});
  expect(screen.queryByRole("status")).toBeNull();

  const web = within(rowOf("web"));
  expect(web.getByRole("img", { name: "Herdr" })).toBeTruthy();
  expect(web.getByText("connected")).toBeTruthy();
  expect(web.queryByRole("button", { name: "Connect" })).toBeNull();
  await userEvent.click(screen.getByText("web"));
  await userEvent.click(screen.getByRole("button", { name: "Open in Herdr" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "b", ade: "herdr" });
  await act(async () => {});
  expect(screen.queryByRole("status")).toBeNull();
  // No T3 pairing or reinstall; Reconnect sets Herdr up again and opens it.
  expect(screen.queryByRole("button", { name: /Reinstall|Pair again/ })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "b", ade: "herdr" });
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));

  await openMenu("web");
  expect(menuItems()[0]).toBe("Open in Herdr");
  await userEvent.keyboard("{Escape}");
  await openMenu("dev-1");
  expect(menuItems()[0]).toBe("Install Herdr");
});

test("Herdr with Herdr Desktop: Open goes there, and Terminal in the details opens Terminal", async () => {
  picked("herdr");
  const desktop: AdeView = { ...herdrAde, app: herdrDesktop };
  show({ ades: [t3Ade, desktop] }, [{ id: "b", name: "web", ades: ["herdr"], connected: false }], {
    open_in_t3: () => null,
    open_ade_in_terminal: () => null,
  });
  await userEvent.click(await screen.findByText("web"));
  // The row has Herdr's logo and name, Terminal and Open, and no line under the name.
  const row = screen.getByRole("button", { name: "Open in Herdr" }).closest(".connected-ade-row") as HTMLElement;
  expect(row.querySelector('.card-ade-logo[data-ade="herdr"]')).toBeTruthy();
  expect(row.textContent).toBe("HerdrTerminalOpen");
  expect(screen.queryByText(/Opens in/)).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Open in Herdr" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "b", ade: "herdr" });
  const terminal = screen.getByRole("button", { name: "Open Herdr in Terminal" });
  expect(terminal.textContent).toBe("Terminal");
  expect(terminal.className).not.toContain("primary");
  await userEvent.click(terminal);
  expect(invoke).toHaveBeenCalledWith("open_ade_in_terminal", { id: "b", ade: "herdr" });
  expect(calls("open_ade_in_terminal")).toHaveLength(1);
  // The SSH section keeps its own Open in Terminal, the plain login.
  expect(screen.getByRole("button", { name: "Open in Terminal" })).toBeTruthy();
  // Settings names Herdr Desktop next to the OpenSSH client.
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  await userEvent.click(screen.getByRole("button", { name: "Settings" }));
  const ades = within(screen.getByRole("list", { name: "ADEs on this Mac" }));
  expect(ades.getAllByRole("listitem").map((li) => li.textContent).at(-1)).toBe("HerdrOpenSSH 10.3p1 · Herdr Desktop 0.1.18");
});

test("Herdr without Herdr Desktop opens in the terminal and has no Terminal button", async () => {
  picked("herdr");
  show({ ades: [t3Ade, herdrAde] }, [{ id: "b", name: "web", ades: ["herdr"], connected: false }]);
  await userEvent.click(await screen.findByText("web"));
  expect(screen.getByRole("button", { name: "Open in Herdr" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Open Herdr in Terminal" })).toBeNull();
  expect(screen.queryByText(/Opens in Herdr Desktop/)).toBeNull();
});

test("a Herdr Desktop that fails shows why in red, and Terminal stays one click away", async () => {
  picked("herdr");
  const message =
    "Herdr Desktop could not add the sandbox: cannot reach instabox-web. To use the terminal, click Terminal next to Herdr in the sandbox's details.";
  show({ ades: [t3Ade, { ...herdrAde, app: herdrDesktop }] }, [{ id: "b", name: "web", ades: ["herdr"], connected: false }], {
    open_in_t3: () => Promise.reject({ kind: "other", message }),
    open_ade_in_terminal: () => null,
  });
  await userEvent.click(await screen.findByText("web"));
  await userEvent.click(screen.getByRole("button", { name: "Open in Herdr" }));
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toBe(message);
  expect(alert.className).toContain("danger");
  // Nothing opened in Terminal by itself; the button does it.
  expect(calls("open_ade_in_terminal")).toHaveLength(0);
  await userEvent.click(screen.getByRole("button", { name: "Open Herdr in Terminal" }));
  expect(calls("open_ade_in_terminal")).toHaveLength(1);
  await act(async () => {});
  expect(screen.queryByRole("alert")).toBeNull();
});

test("a Herdr Desktop that fails its signature check still has the Terminal button its error names", async () => {
  picked("herdr");
  const message =
    "Could not verify the Herdr Desktop app. Install it again from its official download. To use the terminal, click Terminal next to Herdr in the sandbox's details.";
  show({ ades: [t3Ade, { ...herdrAde, app: { ...herdrDesktop, verified: false } }] }, [{ id: "b", name: "web", ades: ["herdr"], connected: false }], {
    open_in_t3: () => Promise.reject({ kind: "other", message }),
    open_ade_in_terminal: () => null,
  });
  await userEvent.click(await screen.findByText("web"));
  // The row says it is here but not verified, since Open fails.
  expect(screen.getByText("Herdr Desktop could not be verified")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Open in Herdr" }));
  expect((await screen.findByRole("alert")).textContent).toBe(message);
  // The button the error names is on screen, and opens Herdr in Terminal.
  await userEvent.click(screen.getByRole("button", { name: "Open Herdr in Terminal" }));
  expect(invoke).toHaveBeenCalledWith("open_ade_in_terminal", { id: "b", ade: "herdr" });
  // Settings says so too.
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  await userEvent.click(screen.getByRole("button", { name: "Settings" }));
  const ades = within(screen.getByRole("list", { name: "ADEs on this Mac" }));
  expect(ades.getAllByRole("listitem").map((li) => li.textContent).at(-1)).toBe("HerdrOpenSSH 10.3p1 · Herdr Desktop 0.1.18, not verified");
});

test("a new sandbox in Herdr mode with Herdr Desktop says it opens there", async () => {
  picked("herdr");
  show({ ades: [t3Ade, { ...herdrAde, app: herdrDesktop }], tier: "pro" }, [{}]);
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  expect(screen.getByText("Installs Herdr on the sandbox. Then it opens in Herdr Desktop.")).toBeTruthy();
});

test("a new sandbox in Herdr mode says it installs Herdr and opens a terminal", async () => {
  picked("herdr");
  show({ ades: [t3Ade, herdrAde], tier: "pro" }, [{}], { create_sandbox: () => null });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  expect(screen.getByText("Installs Herdr on the sandbox. Then it opens in a terminal on this Mac.")).toBeTruthy();
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(invoke).toHaveBeenCalledWith("create_sandbox", expect.objectContaining({ ade: "herdr" }));
});

test("Herdr on a PC without OpenSSH asks for the OpenSSH client, not for Herdr", async () => {
  const ua = vi.spyOn(navigator, "userAgent", "get").mockReturnValue(windowsAgent);
  try {
    picked("herdr");
    show({ ades: [t3Ade, orcaAde, { ...herdrAde, version: null }] }, [{}]);
    expect(await screen.findByText("OpenSSH is not on this PC")).toBeTruthy();
    expect(screen.getByText("InstaADE opens Herdr in a terminal over SSH. Install the OpenSSH client first.")).toBeTruthy();
    expect(screen.queryByText(/Herdr is not on/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Download Herdr" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Get OpenSSH" }));
    expect(invoke).toHaveBeenCalledWith("open_url", { url: "https://example.test/openssh" });
  } finally {
    ua.mockRestore();
  }
});

// ---- Amp ----

const ampAde: AdeView = {
  id: "amp",
  name: "Amp",
  shortName: "Amp",
  version: "OpenSSH 10.3p1",
  downloadUrl: "https://example.test/openssh",
  app: null,
};

test("Amp in the switcher says what it needs on this Mac, and takes Amp's look", async () => {
  show({ ades: [t3Ade, herdrAde, ampAde] }, [{}, { id: "b", name: "web", ades: ["amp"], connected: false }]);
  await screen.findByText("dev-1");
  await userEvent.click(switcher());
  const items = within(screen.getByRole("menu", { name: "Open sandboxes in" })).getAllByRole("menuitemradio");
  expect(items.map((b) => b.textContent)).toEqual([
    "No ADE" + "Sandboxes only, with SSH",
    "T3 Code" + "0.1.10 on this Mac · on 1 sandbox",
    "Herdr" + "OpenSSH 10.3p1 on this Mac",
    "Amp" + "OpenSSH 10.3p1 on this Mac · on 1 sandbox",
  ]);
  await userEvent.click(screen.getByRole("menuitemradio", { name: /Amp/ }));
  expect(localStorage.getItem(modeKey("alex"))).toBe("amp");
  expect(popover().dataset.mode).toBe("amp");
  expect(theme()).toBe("amp");
  expect(switcher().getAttribute("aria-label")).toBe("ADE: Amp. Switch ADE");
  expect(switcher().querySelector('.ade-logo[data-ade="amp"] img')).toBeTruthy();

  await userEvent.click(screen.getByRole("button", { name: "Settings" }));
  const ades = within(screen.getByRole("list", { name: "ADEs on this Mac" }));
  expect(ades.getAllByRole("listitem").map((li) => li.textContent).at(-1)).toBe("AmpOpenSSH 10.3p1");
});

test("Amp rows: Install sets it up and Open opens it, neither with a notice", async () => {
  picked("amp");
  show(
    { ades: [t3Ade, ampAde] },
    [
      { id: "a", name: "dev-1", ades: ["t3"] },
      // Like Herdr: Amp pairs nothing from here, so any computer opens it.
      { id: "b", name: "web", ades: ["amp"], connected: false, state: "paused" },
    ],
    { connect_sandbox: () => null, open_in_t3: () => null },
  );
  const dev = within(await screen.findByText("dev-1").then(() => rowOf("dev-1")));
  const install = dev.getByRole("button", { name: "Connect" });
  expect(install.title).toBe("Connect to Amp");
  await userEvent.click(install);
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "a", ade: "amp" });
  await act(async () => {});
  expect(screen.queryByRole("status")).toBeNull();

  const web = within(rowOf("web"));
  expect(web.getByRole("img", { name: "Amp" })).toBeTruthy();
  expect(web.getByText("connected")).toBeTruthy();
  expect(web.queryByRole("button", { name: "Connect" })).toBeNull();
  await userEvent.click(screen.getByText("web"));
  await userEvent.click(screen.getByRole("button", { name: "Open in Amp" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "b", ade: "amp" });
  await act(async () => {});
  expect(screen.queryByRole("status")).toBeNull();
  expect(screen.queryByRole("button", { name: /Reinstall|Pair again/ })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "b", ade: "amp" });
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));

  await openMenu("web");
  expect(menuItems()[0]).toBe("Open in Amp");
  await userEvent.keyboard("{Escape}");
  await openMenu("dev-1");
  expect(menuItems()[0]).toBe("Install Amp");
});

test("a new sandbox in Amp mode says it installs Amp and opens a terminal", async () => {
  picked("amp");
  show({ ades: [t3Ade, ampAde], tier: "pro" }, [{}], { create_sandbox: () => null });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  expect(screen.getByText("Installs Amp on the sandbox. Then it opens in a terminal on this Mac.")).toBeTruthy();
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(invoke).toHaveBeenCalledWith("create_sandbox", expect.objectContaining({ ade: "amp" }));
});

test("Amp on a PC without OpenSSH asks for the OpenSSH client, not for Amp", async () => {
  const ua = vi.spyOn(navigator, "userAgent", "get").mockReturnValue(windowsAgent);
  try {
    picked("amp");
    show({ ades: [t3Ade, orcaAde, { ...ampAde, version: null }] }, [{}]);
    expect(await screen.findByText("OpenSSH is not on this PC")).toBeTruthy();
    expect(screen.getByText("InstaADE opens Amp in a terminal over SSH. Install the OpenSSH client first.")).toBeTruthy();
    expect(screen.queryByText(/Amp is not on/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Download Amp" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Get OpenSSH" }));
    expect(invoke).toHaveBeenCalledWith("open_url", { url: "https://example.test/openssh" });
  } finally {
    ua.mockRestore();
  }
});

// ---- Rex ----

const rexAde: AdeView = {
  id: "rex",
  name: "Rex",
  shortName: "Rex",
  version: "1.0.0",
  downloadUrl: "https://superlogical.com/rex",
  app: null,
};

test("Rex in the switcher: its own entry, look and saved pick", async () => {
  show({ ades: [t3Ade, paseoAde, rexAde] }, [{}, { id: "b", name: "web", ades: ["rex"], connected: false }]);
  await screen.findByText("dev-1");
  await userEvent.click(switcher());
  const items = within(screen.getByRole("menu", { name: "Open sandboxes in" })).getAllByRole("menuitemradio");
  expect(items.map((b) => b.textContent)).toEqual([
    "No ADE" + "Sandboxes only, with SSH",
    "T3 Code" + "0.1.10 on this Mac · on 1 sandbox",
    "Paseo" + "0.17.4 on this Mac",
    "Rex" + "1.0.0 on this Mac · on 1 sandbox",
  ]);
  await userEvent.click(screen.getByRole("menuitemradio", { name: /Rex/ }));
  expect(localStorage.getItem(modeKey("alex"))).toBe("rex");
  expect(popover().dataset.mode).toBe("rex");
  expect(theme()).toBe("rex");
  expect(switcher().getAttribute("aria-label")).toBe("ADE: Rex. Switch ADE");
});

test("Rex rows: Connect sets it up and its sandbox says where to add the host, Open too", async () => {
  picked("rex");
  show(
    { ades: [t3Ade, rexAde] },
    [
      { id: "a", name: "dev-1", ades: ["t3"] },
      // Rex pairs nothing from here, so a sandbox with it is not "connected".
      { id: "b", name: "web", ades: ["rex"], connected: false },
    ],
    {
      connect_sandbox: leaves(stepOf("a", "dev-1", "rex")),
      open_in_t3: leaves(stepOf("a", "dev-1", "rex"), stepOf("b", "web", "rex")),
    },
  );
  await screen.findByText("dev-1");
  const connect = within(rowOf("dev-1")).getByRole("button", { name: "Connect" });
  expect(connect.title).toBe("Connect to Rex");
  const web = within(rowOf("web"));
  expect(web.getByRole("img", { name: "Rex" })).toBeTruthy();
  expect(web.getByText("connected")).toBeTruthy();
  expect(web.queryByRole("button", { name: "Connect" })).toBeNull();
  await userEvent.click(connect);
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "a", ade: "rex" });
  const step = await within(rowOf("dev-1")).findByRole("region", { name: "Add instabox-dev-1 in Rex" });
  expect(within(step).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
    "Open Settings → Remote Hosts → Add Remote Host…",
    "Enter ssh://instabox-dev-1 as the URL and click Add",
  ]);
  expect(within(step).getByRole("button", { name: "Copy address" }).title).toBe("ssh://instabox-dev-1");

  // Details open it in Rex and say where to add it. Reconnect runs the setup again.
  await userEvent.click(screen.getByText("web"));
  expect(stepBlock("Add instabox-web in Rex")).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Open in Rex" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "b", ade: "rex" });
  expect(await screen.findByRole("region", { name: "Add instabox-web in Rex" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Reinstall|Pair again/ })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "b", ade: "rex" });
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  await openMenu("dev-1");
  expect(menuItems()[0]).toBe("Install Rex");
});

test("a new sandbox in Rex mode says InstaADE installs the server and Rex adds the host", async () => {
  picked("rex");
  show({ ades: [t3Ade, rexAde], tier: "pro" }, [{}], { create_sandbox: createsDev2("rex") });
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  expect(screen.getByText("Installs the Rex server on the sandbox and opens Rex, where you add the sandbox once.")).toBeTruthy();
  await userEvent.type(screen.getByLabelText("Name"), "dev-2");
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(invoke).toHaveBeenCalledWith("create_sandbox", expect.objectContaining({ ade: "rex" }));
  expect(await within(rowOf("dev-2")).findByRole("region", { name: "Add instabox-dev-2 in Rex" })).toBeTruthy();
  expect(within(rowOf("dev-1")).queryByRole("region")).toBeNull();
});

// ---- first run and the default mode ----

/** The first-run picker, or nothing. */
const picker = () => screen.queryByRole("radiogroup", { name: "Where do you code?" });
const radios = () => within(picker()!).getAllByRole("radio");
const checkedRadio = () => within(picker()!).getByRole("radio", { checked: true });
const tip = () => screen.queryByRole("note", { name: "Tip" });
/** No T3 Code, cmux, Paradev or Paseo here: Orca only. */
const orcaOnly: Partial<AppState> = {
  t3: null,
  ades: [{ ...t3Ade, version: null }, { ...cmuxAde, version: null }, orcaAde, { ...paradevAde, version: null }, { ...paseoAde, version: null }],
};

test("a saved pick wins: the app goes straight to it, with no picker", async () => {
  picked("cmux");
  show(mac, [{ ades: [] }]);
  await screen.findByText("dev-1");
  expect(picker()).toBeNull();
  expect(switcher().getAttribute("aria-label")).toBe("ADE: cmux. Switch ADE");
  // A pick of No ADE holds too, also over a sandbox with T3.
  cleanup();
  picked("instabox");
  show(mac, [{}]);
  await screen.findByText("dev-1");
  expect(picker()).toBeNull();
  expect(switcher().getAttribute("aria-label")).toBe("ADE: No ADE. Switch ADE");
});

test("a v0.1.x user, with T3 on a sandbox and no pick, counts as having picked T3 Code", async () => {
  // Also without T3 Code on this computer.
  const { state } = show(noT3, [{ ades: [] }, { id: "b", name: "web", ades: ["t3"] }]);
  await screen.findByText("dev-1");
  expect(picker()).toBeNull();
  expect(popover().dataset.mode).toBe("t3");
  // Saved, so it holds once those sandboxes are gone. The save runs in an effect after the render.
  await waitFor(() => expect(localStorage.getItem(modeKey("alex"))).toBe("t3"));
  act(() => emit({ ...state, sandboxes: [] }));
  expect(await screen.findByRole("heading", { name: "Create your first sandbox" })).toBeTruthy();
  expect(picker()).toBeNull();
  expect(popover().dataset.mode).toBe("t3");
  // The pick is per user: another login on this computer is asked.
  cleanup();
  show({ login: "sam" }, [{ ades: [] }]);
  expect(await screen.findByRole("radiogroup", { name: "Where do you code?" })).toBeTruthy();
});

test("anyone else is asked once, with No ADE picked: T3 Code on this computer is no pick", async () => {
  show(mac, [{ ades: [] }, { id: "b", name: "web", ades: ["cmux"] }]);
  expect(await screen.findByRole("radiogroup", { name: "Where do you code?" })).toBeTruthy();
  expect(screen.getByText("Your sandboxes open in this app. You can change it anytime from the top bar.")).toBeTruthy();
  expect(checkedRadio().textContent).toBe("No ADE" + "Sandboxes only, with SSH");
  expect(popover().dataset.mode).toBe("instabox");
  // The picker is the whole screen: no list and no switcher until the pick is saved.
  expect(screen.queryByText("dev-1")).toBeNull();
  expect(screen.queryByRole("button", { name: /Switch ADE/ })).toBeNull();
  expect(localStorage.getItem(modeKey("alex"))).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(localStorage.getItem(modeKey("alex"))).toBe("instabox");
  expect(picker()).toBeNull();
  expect(switcher().getAttribute("aria-label")).toBe("ADE: No ADE. Switch ADE");
  expect(screen.getByText("dev-1")).toBeTruthy();
  // Once is enough: the next start goes straight to the list.
  cleanup();
  show(mac, [{ ades: [] }]);
  await screen.findByText("dev-1");
  expect(picker()).toBeNull();
});

test("a saved pick of an ADE whose app is gone stays, with its download; one this computer does not list falls back to No ADE", async () => {
  // Orca was removed from this Mac: the back end still lists it, with no version.
  picked("orca");
  show({ ades: [t3Ade, { ...orcaAde, version: null }] }, [{}]);
  expect(await screen.findByText("Orca is not on this Mac")).toBeTruthy();
  expect(switcher().getAttribute("aria-label")).toBe("ADE: Orca. Switch ADE");
  expect(screen.getByRole("button", { name: "Download Orca" })).toBeTruthy();
  // cmux on a computer whose back end lists no cmux (Windows): No ADE, and no picker.
  cleanup();
  picked("cmux");
  show({ ades: [t3Ade] }, [{}]);
  await screen.findByText("dev-1");
  expect(picker()).toBeNull();
  expect(switcher().getAttribute("aria-label")).toBe("ADE: No ADE. Switch ADE");
  expect(localStorage.getItem(modeKey("alex"))).toBe("cmux");
});

test("before the account is known, neither the picker nor the empty state shows", async () => {
  const { state } = show({ login: null });
  await screen.findByRole("button", { name: /Switch ADE/ });
  expect(picker()).toBeNull();
  expect(screen.queryByRole("heading", { name: "Create your first sandbox" })).toBeNull();
  expect(tip()).toBeNull();
  act(() => emit({ ...state, login: "alex" }));
  expect(await screen.findByRole("radiogroup", { name: "Where do you code?" })).toBeTruthy();
});

test("signing in asks where you code, and Continue lands on the empty list with the tip", async () => {
  const { state } = show({ ...noT3, signedIn: false });
  await screen.findByRole("button", { name: "Sign in with GitHub" });
  expect(picker()).toBeNull();
  act(() => emit({ ...state, signedIn: true }));
  expect(await screen.findByRole("radiogroup", { name: "Where do you code?" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Sign in with GitHub" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(await screen.findByRole("heading", { name: "Create your first sandbox" })).toBeTruthy();
  expect(tip()?.textContent).toBe("Switch ADE or use No ADE" + "Got it");
});

test("the picker lists the ADEs here, then the ones to get, then No ADE, like the switcher's menu", async () => {
  show(orcaOnly);
  await screen.findByRole("radiogroup", { name: "Where do you code?" });
  expect(radios().map((r) => r.textContent)).toEqual([
    "Orca" + "On this Mac",
    "T3 Code" + "Download it first",
    "cmux" + "Download it first",
    "Paradev" + "Download it first",
    "Paseo" + "Download it first",
    "No ADE" + "Sandboxes only, with SSH",
  ]);
  expect(radios().map((r) => r.getAttribute("aria-checked"))).toEqual(["false", "false", "false", "false", "false", "true"]);
  const labels = [...picker()!.querySelectorAll(".ade-menu-label")].map((l) => l.textContent);
  expect(labels).toEqual(["On this Mac", "Not on this Mac"]);
  expect(within(picker()!).getAllByRole("separator")).toHaveLength(2);
  // Each ADE that is not here has Get it; the others do not.
  expect(within(picker()!).getAllByRole("button", { name: /^Get it/ }).map((b) => b.getAttribute("aria-label"))).toEqual([
    "Get it: download T3 Code",
    "Get it: download cmux",
    "Get it: download Paradev",
    "Get it: download Paseo",
  ]);
  // The pick names the button, with its check on the row.
  await userEvent.click(screen.getByRole("radio", { name: /^Orca/ }));
  expect(checkedRadio().textContent).toBe("Orca" + "On this Mac");
  expect(checkedRadio().querySelector("svg")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Continue with Orca" })).toBeTruthy();
  await userEvent.click(screen.getByRole("radio", { name: /^No ADE/ }));
  expect(screen.getByRole("button", { name: "Continue" })).toBeTruthy();
});

test("the picker: Continue saves the pick and opens the list in that ADE", async () => {
  show(orcaOnly);
  await userEvent.click(await screen.findByRole("radio", { name: /^Orca/ }));
  await userEvent.click(screen.getByRole("button", { name: "Continue with Orca" }));
  expect(localStorage.getItem(modeKey("alex"))).toBe("orca");
  expect(picker()).toBeNull();
  expect(popover().dataset.mode).toBe("orca");
  expect(switcher().getAttribute("aria-label")).toBe("ADE: Orca. Switch ADE");
  expect(screen.getByText("It opens in Orca as soon as it is ready.")).toBeTruthy();
});

test("the picker: Get it opens the download and does not pick the ADE", async () => {
  show(orcaOnly);
  await userEvent.click(await screen.findByRole("button", { name: "Get it: download Paseo" }));
  expect(invoke).toHaveBeenCalledWith("open_url", { url: paseoAde.downloadUrl });
  expect(checkedRadio().textContent).toBe("No ADE" + "Sandboxes only, with SSH");
  expect(screen.getByRole("button", { name: "Continue" })).toBeTruthy();
  expect(localStorage.getItem(modeKey("alex"))).toBeNull();
});

test("the picker: an ADE that is not here can be picked, and the list then offers its download", async () => {
  show(orcaOnly);
  await userEvent.click(await screen.findByRole("radio", { name: /^Paseo/ }));
  await userEvent.click(screen.getByRole("button", { name: "Continue with Paseo" }));
  expect(localStorage.getItem(modeKey("alex"))).toBe("paseo");
  expect(screen.getByText("Paseo is not on this Mac")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Download Paseo" }));
  expect(invoke).toHaveBeenCalledWith("open_url", { url: paseoAde.downloadUrl });
});

test("the picker is a radio group for the keyboard: one tab stop, arrows move the pick", async () => {
  show({ ades: [t3Ade, orcaAde, { ...cmuxAde, version: null }] });
  await screen.findByRole("radiogroup", { name: "Where do you code?" });
  // Only the picked radio is a tab stop. Get it, next to cmux, comes before No ADE.
  expect(radios().map((r) => r.tabIndex)).toEqual([-1, -1, -1, 0]);
  await userEvent.tab();
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Get it: download cmux" }));
  await userEvent.tab();
  expect(document.activeElement).toBe(checkedRadio());
  await userEvent.keyboard("{ArrowDown}");
  expect(checkedRadio().textContent).toBe("T3 Code" + "On this Mac");
  expect(document.activeElement).toBe(checkedRadio());
  await userEvent.keyboard("{ArrowDown}");
  expect(checkedRadio().textContent).toBe("Orca" + "On this Mac");
  await userEvent.keyboard("{ArrowUp}{ArrowUp}");
  expect(checkedRadio().textContent).toBe("No ADE" + "Sandboxes only, with SSH");
  await userEvent.keyboard("{Home}");
  expect(checkedRadio().textContent).toBe("T3 Code" + "On this Mac");
  await userEvent.keyboard("{End}");
  expect(checkedRadio().textContent).toBe("No ADE" + "Sandboxes only, with SSH");
  await userEvent.keyboard("{ArrowUp}");
  expect(checkedRadio().textContent).toBe("cmux" + "Download it first");
  expect(radios().map((r) => r.tabIndex)).toEqual([-1, -1, 0, -1]);
  // Tab leaves the group for Get it, then Continue.
  await userEvent.tab();
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Get it: download cmux" }));
  await userEvent.tab();
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Continue with cmux" }));
  await userEvent.keyboard("{Enter}");
  expect(localStorage.getItem(modeKey("alex"))).toBe("cmux");
});

test("on Windows the picker says this PC", async () => {
  const ua = vi.spyOn(navigator, "userAgent", "get").mockReturnValue(windowsAgent);
  try {
    show({ ades: [t3Ade, { ...orcaAde, version: null }] });
    await screen.findByRole("radiogroup", { name: "Where do you code?" });
    const labels = [...picker()!.querySelectorAll(".ade-menu-label")].map((l) => l.textContent);
    expect(labels).toEqual(["On this PC", "Not on this PC"]);
    expect(radios()[0].textContent).toBe("T3 Code" + "On this PC");
    expect(document.body.textContent).not.toMatch(/this Mac/);
  } finally {
    ua.mockRestore();
  }
});

test("on Linux the picker says this computer", async () => {
  const ua = vi
    .spyOn(navigator, "userAgent", "get")
    .mockReturnValue("Mozilla/5.0 (X11; Ubuntu; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko)");
  try {
    show({ ades: [t3Ade, { ...herdrAde, version: null }] });
    await screen.findByRole("radiogroup", { name: "Where do you code?" });
    const labels = [...picker()!.querySelectorAll(".ade-menu-label")].map((l) => l.textContent);
    expect(labels).toEqual(["On this computer", "Not on this computer"]);
    expect(radios()[0].textContent).toBe("T3 Code" + "On this computer");
    expect(document.body.textContent).not.toMatch(/this Mac|this PC/);
  } finally {
    ua.mockRestore();
  }
});

test("the tip shows once under the switcher, and Got it ends it for good", async () => {
  show({}, [{}]);
  await screen.findByText("dev-1");
  expect(tip()?.textContent).toBe("Switch ADE or use No ADE" + "Got it");
  // Right after the bar, out of it, so its text does not drag the window, and before the list
  // heading, which it floats over.
  const bar = popover().querySelector("header")!;
  expect(bar.getAttribute("data-tauri-drag-region")).toBe("deep");
  expect(bar.nextElementSibling).toBe(tip());
  expect(tip()?.closest("[data-tauri-drag-region]")).toBeNull();
  expect(tip()?.nextElementSibling?.className).toBe("list-head");
  await userEvent.click(within(tip()!).getByRole("button", { name: "Got it" }));
  expect(tip()).toBeNull();
  // The list heading is where it was: right after the bar.
  expect(bar.nextElementSibling?.className).toBe("list-head");
  expect(localStorage.getItem(tipKey("alex"))).toBe("seen");
  cleanup();
  show({}, [{}]);
  await screen.findByText("dev-1");
  expect(tip()).toBeNull();
  // It is per user: another login on this computer sees it once too.
  cleanup();
  show({ login: "sam" }, [{}]);
  await screen.findByText("dev-1");
  expect(tip()).toBeTruthy();
});

test("opening the switcher ends the tip for good, and the menu shows without it", async () => {
  show({}, [{}]);
  await screen.findByText("dev-1");
  expect(tip()).toBeTruthy();
  await userEvent.click(switcher());
  expect(screen.getByRole("menu", { name: "Open sandboxes in" })).toBeTruthy();
  expect(tip()).toBeNull();
  expect(localStorage.getItem(tipKey("alex"))).toBe("seen");
  await userEvent.keyboard("{Escape}");
  expect(tip()).toBeNull();
});

test("the tip shows on the list only: not on other screens or the picker", async () => {
  show(mac, [{ ades: [] }]);
  await screen.findByRole("radiogroup", { name: "Where do you code?" });
  expect(tip()).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(tip()).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Settings" }));
  expect(tip()).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  expect(tip()).toBeTruthy();
});

test("the empty list in an ADE: its logo, where the sandbox opens, and the steps to a first prompt", async () => {
  picked("orca");
  show({ ades: [t3Ade, orcaAde] });
  const heading = await screen.findByRole("heading", { name: "Create your first sandbox" });
  const empty = heading.closest(".empty") as HTMLElement;
  expect(empty.querySelector('.ade-logo[data-ade="orca"]')).toBeTruthy();
  expect(within(empty).getByText("It opens in Orca as soon as it is ready.")).toBeTruthy();
  expect(within(empty).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
    "Create a sandbox",
    "Connect it in Orca",
    "Sign in Claude Code or Codex",
    "Send your first prompt",
  ]);
  await userEvent.click(within(empty).getByRole("button", { name: "New sandbox" }));
  expect(screen.getByLabelText("Name")).toBeTruthy();
});

test("the empty list in No ADE: no logo or ADE line, and steps over SSH", async () => {
  picked("instabox");
  show(mac);
  const heading = await screen.findByRole("heading", { name: "Create your first sandbox" });
  const empty = heading.closest(".empty") as HTMLElement;
  expect(empty.querySelector(".ade-logo, .ade-badge")).toBeNull();
  expect(within(empty).queryByText(/It opens in/)).toBeNull();
  expect(within(empty).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
    "Create a sandbox",
    "Open it in Terminal or over SSH",
    "Sign in Claude Code or Codex",
    "Send your first prompt",
  ]);
  expect(within(empty).getByRole("button", { name: "New sandbox" })).toBeTruthy();
});

test("a v0.1.x user lands in T3 mode with T3's own actions", async () => {
  show({}, [{}]);
  await screen.findByText("dev-1");
  expect(picker()).toBeNull();
  await userEvent.click(screen.getByText("dev-1"));
  for (const name of ["Open in T3 Code", "Pair again", "Reinstall T3"]) expect(screen.getByRole("button", { name })).toBeTruthy();
});

test("in T3 mode a plain sandbox offers Install T3 Code, and a v0.1.x one Open", async () => {
  // A sandbox created in plain Instabox has no mark, so no ADEs. One v0.1.x connected has t3.
  show({}, [
    { id: "p", name: "plain", connected: false, ades: [], t3Version: null },
    { id: "o", name: "old", ades: ["t3"] },
  ]);
  const plain = within(await screen.findByText("plain").then(() => rowOf("plain")));
  expect(plain.getByText("no ADE connected")).toBeTruthy();
  expect(plain.getByRole("button", { name: "Connect" })).toBeTruthy();
  expect(plain.queryByRole("button", { name: "Open in T3 Code" })).toBeNull();
  expect(within(rowOf("old")).getByRole("img", { name: "T3 Code" })).toBeTruthy();
  await userEvent.click(screen.getByText("plain"));
  expect(screen.getByRole("button", { name: "Install T3 Code" })).toBeTruthy();
  expect(screen.queryByText("T3 CodeIn use")).toBeNull();
  const section = within(screen.getByRole("region", { name: "Connected ADE" }));
  expect(section.getByText("No ADE connected")).toBeTruthy();
  expect(section.queryByRole("button")).toBeNull();
});

// ---- details: the ADEs on a sandbox ----

test("details show an Open button for each connected ADE and preserve adding another", async () => {
  picked("cmux");
  show(mac, [{ ades: ["t3", "cmux"] }, { id: "b", name: "web", ades: ["t3"] }]);
  await userEvent.click(await screen.findByText("dev-1"));
  const section = within(screen.getByRole("region", { name: "Connected ADE" }));
  expect(section.getAllByRole("button").map((button) => button.textContent)).toEqual(["Open", "Open"]);
  await userEvent.click(section.getByRole("button", { name: "Open in T3 Code" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "a", ade: "t3" });

  // cmux has nothing to reinstall: Reconnect runs its prep again and opens it.
  expect(screen.queryByRole("button", { name: /Reinstall|Pair again/ })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "a", ade: "cmux" });
  await userEvent.click(screen.getByRole("button", { name: "Open in cmux" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "a", ade: "cmux" });

  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  await userEvent.click(screen.getByText("web"));
  const add = screen.getByRole("button", { name: "Install cmux on web" });
  expect(add.textContent).toBe("cmux");
  expect(screen.getByRole("button", { name: "Install cmux" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Reconnect" })).toBeNull();
  await userEvent.click(add);
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "b", ade: "cmux" });
});

test("details in T3 mode offer adding cmux, never an ADE not found here", async () => {
  show({ ades: [t3Ade, { ...cmuxAde, version: null }] }, [{}]);
  await userEvent.click(await screen.findByText("dev-1"));
  const section = within(screen.getByRole("region", { name: "Connected ADE" }));
  expect(section.getByText("T3 Code")).toBeTruthy();
  expect(section.getByRole("button", { name: "Open in T3 Code" }).textContent).toBe("Open");
  expect(screen.queryByRole("button", { name: /Install cmux/ })).toBeNull();
  cleanup();
  show(mac, [{}]);
  await userEvent.click(await screen.findByText("dev-1"));
  await userEvent.click(screen.getByRole("button", { name: "Install cmux on dev-1" }));
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "a", ade: "cmux" });
});

test("machine cards prioritize updates from another ADE over connecting the selected ADE", async () => {
  picked("cmux");
  const { state } = show(mac, [{ ades: ["t3"], updatePending: true }]);
  await screen.findByText("dev-1");
  const row = within(rowOf("dev-1"));
  expect(row.getByRole("img", { name: "T3 Code" })).toBeTruthy();
  expect(row.queryByRole("button", { name: "Connect" })).toBeNull();
  await userEvent.click(row.getByRole("button", { name: "Update" }));
  expect(invoke).toHaveBeenCalledWith("reinstall_t3", { id: "a", ade: "t3" });
  act(() => emit({ ...state, sandboxes: [{ ...state.sandboxes[0], updatePending: false }] }));
  await userEvent.click(row.getByRole("button", { name: "Connect" }));
  expect(invoke).toHaveBeenCalledWith("connect_sandbox", { id: "a", ade: "cmux" });
});

test("details put Status first in Power and show per-ADE update and Open actions below it", async () => {
  show(mac, [{ ades: ["t3", "cmux"], updatePending: true }]);
  await userEvent.click(await screen.findByText("dev-1"));
  const power = screen.getByRole("region", { name: "Power" });
  const status = within(power).getByRole("group", { name: "Machine status" });
  expect(document.querySelector(".stack")?.firstElementChild).toBe(power);
  expect(status.parentElement?.firstElementChild).toBe(status);
  expect(within(status).getByText("Status")).toBeTruthy();
  expect(within(status).getByText("Running")).toBeTruthy();
  expect(within(status).queryByText("4 vCPU / 8 GB")).toBeNull();
  const section = screen.getByRole("region", { name: "Connected ADE" });
  expect(power.nextElementSibling).toBe(section);
  const t3 = within(within(section).getByText("T3 Code").closest(".connected-ade-row") as HTMLElement);
  expect(t3.getByText("Needs update")).toBeTruthy();
  expect(t3.getByRole("button", { name: "Update" })).toBeTruthy();
  const cmux = within(within(section).getByText("cmux").closest(".connected-ade-row") as HTMLElement);
  expect(cmux.queryByText("Connected")).toBeNull();
  expect(cmux.queryByText("Needs update")).toBeNull();
  await userEvent.click(cmux.getByRole("button", { name: "Open in cmux" }));
  expect(invoke).toHaveBeenCalledWith("open_in_t3", { id: "a", ade: "cmux" });
});

test("a row says connected only when this computer can open the sandbox", async () => {
  show(mac, [
    { id: "a", name: "here", ades: ["t3"] },
    // T3 was set up from another computer and is not paired from this one.
    { id: "b", name: "elsewhere", ades: ["t3"], connected: false },
    // cmux opens from a link, so it needs no pairing here.
    { id: "c", name: "link", ades: ["cmux"], connected: false },
    { id: "d", name: "none", ades: [], connected: false },
  ]);
  await screen.findByText("here");
  expect(within(rowOf("here")).getByText("connected")).toBeTruthy();
  expect(within(rowOf("elsewhere")).getByText("not connected on this Mac")).toBeTruthy();
  expect(within(rowOf("link")).getByText("connected")).toBeTruthy();
  expect(within(rowOf("none")).getByText("no ADE connected")).toBeTruthy();
});

test("details offer Open only for an ADE whose app is on this computer", async () => {
  const ua = vi.spyOn(navigator, "userAgent", "get").mockReturnValue(windowsAgent);
  try {
    // Windows lists only T3. The sandbox also has cmux, set up from a Mac.
    show({ ades: [t3Ade] }, [{ ades: ["t3", "cmux"] }]);
    await userEvent.click(await screen.findByText("dev-1"));
    const section = screen.getByRole("region", { name: "Connected ADE" });
    const cmux = within(within(section).getByText("cmux").closest(".connected-ade-row") as HTMLElement);
    expect(cmux.queryByRole("button", { name: "Open in cmux" })).toBeNull();
    expect(cmux.getByText("Not available on this PC")).toBeTruthy();
    const t3 = within(within(section).getByText("T3 Code").closest(".connected-ade-row") as HTMLElement);
    expect(t3.getByRole("button", { name: "Open in T3 Code" })).toBeTruthy();
  } finally {
    ua.mockRestore();
  }
});

test("details without T3 Code on this computer say so instead of Open", async () => {
  show(noT3, [{ ades: ["t3"] }]);
  await userEvent.click(await screen.findByText("dev-1"));
  const section = screen.getByRole("region", { name: "Connected ADE" });
  expect(within(section).queryByRole("button", { name: "Open in T3 Code" })).toBeNull();
  expect(within(section).getByText("Not installed on this Mac")).toBeTruthy();
});

// ---- the old app ----

const oldApp = { paths: ["/Applications/Instabox.app"] };
const oldAppText = "Instabox is still in Applications. InstaADE replaces it.";

test("old app: no notice without one", async () => {
  show({}, [{}]);
  await screen.findByText("dev-1");
  expect(screen.queryByText(oldAppText)).toBeNull();
  expect(screen.queryByRole("button", { name: "Move to Trash" })).toBeNull();
});

test("old app: Move to Trash asks the back end, which clears the notice", async () => {
  const { state } = show({ oldApp }, [{}]);
  const notice = (await screen.findByText(oldAppText)).closest(".banner") as HTMLElement;
  expect(notice.getAttribute("role")).toBe("status");
  await userEvent.click(within(notice).getByRole("button", { name: "Move to Trash" }));
  expect(invoke).toHaveBeenCalledWith("trash_old_app");
  act(() => emit({ ...state, oldApp: null }));
  expect(screen.queryByText(oldAppText)).toBeNull();
  expect(calls("dismiss_old_app").length).toBe(0);
});

test("old app: Not now hides it for this run", async () => {
  const { state } = show({ oldApp }, [{}]);
  const notice = (await screen.findByText(oldAppText)).closest(".banner") as HTMLElement;
  await userEvent.click(within(notice).getByRole("button", { name: "Not now" }));
  expect(invoke).toHaveBeenCalledWith("dismiss_old_app");
  act(() => emit({ ...state, oldApp: null }));
  expect(screen.queryByText(oldAppText)).toBeNull();
  expect(calls("trash_old_app").length).toBe(0);
});

test("old app: a failed move shows why and keeps the notice", async () => {
  const error = { kind: "other" as const, message: "Quit Instabox, then click Move to Trash again." };
  show({ oldApp }, [{}], { trash_old_app: () => Promise.reject(error) });
  await userEvent.click(await screen.findByRole("button", { name: "Move to Trash" }));
  // The rejection and state.error carry the same text: it shows once.
  expect((await screen.findByText(error.message)).closest(".banner")?.getAttribute("role")).toBe("alert");
  expect(screen.getByText(oldAppText)).toBeTruthy();
});

test("old app: the notice shows on the other screens too, sign-in included", async () => {
  show({ oldApp, signedIn: false });
  await screen.findByRole("button", { name: "Sign in with GitHub" });
  expect(screen.getByText(oldAppText)).toBeTruthy();
});

// ---- Amp orbs ----

const PRO_ORBS = {
  tier: "pro",
  sizes: [
    { vcpus: 2, memMiB: 4096, label: "2 vCPU / 4 GB" },
    { vcpus: 4, memMiB: 8192, label: "4 vCPU / 8 GB" },
  ],
  sleepChoices: [{ seconds: 1800, label: "After 30 min" }, { seconds: 0, label: "Never" }],
  orbs: { allowed: true, step: null, providerId: null, status: null },
} satisfies Partial<AppState>;

const ORB_STATUS = {
  version: 1,
  signedIn: true,
  tokenSaved: true,
  service: "active",
  image: { status: "ready" as const, snapshot: "amp-orb-base-1", finishedAt: "2026-12-01T00:00:00Z", error: null },
  keyId: "wkey_1",
  keyExpires: "2099-01-01T00:00:00Z",
};

const PROVIDER: Partial<SandboxView> = { id: "p", name: "amp-orb-provider", role: "ampOrbProvider", ades: [], connected: false, size: "2 vCPU / 4 GB" };
const ORB: Partial<SandboxView> = { id: "o", name: "amp-3f2a9c00-0000-4000-8000-000000000001", role: "ampOrb", ades: [], connected: false };

test("the list offers Amp orbs in Amp mode, and Later puts the offer away", async () => {
  picked("amp");
  show({ ades: [t3Ade, ampAde], ...PRO_ORBS }, [{}]);
  const card = await screen.findByRole("region", { name: "Amp orbs" });
  expect(within(card).getByText("Run Amp threads on instabox")).toBeTruthy();
  await userEvent.click(within(card).getByRole("button", { name: "Later" }));
  expect(screen.queryByRole("region", { name: "Amp orbs" })).toBeNull();
  cleanup();
  show({ ades: [t3Ade, ampAde], ...PRO_ORBS }, [{}]);
  await screen.findByText("dev-1");
  expect(screen.queryByRole("region", { name: "Amp orbs" })).toBeNull();
});

test("the offer is only in Amp mode and only while there is no provider", async () => {
  picked("t3");
  show({ ...PRO_ORBS }, [{}]);
  await screen.findByText("dev-1");
  expect(screen.queryByRole("region", { name: "Amp orbs" })).toBeNull();
  cleanup();
  picked("amp");
  show({ ades: [t3Ade, ampAde], ...PRO_ORBS }, [{}, PROVIDER]);
  await screen.findByText("dev-1");
  expect(screen.queryByRole("region", { name: "Amp orbs" })).toBeNull();
});

test("setting Amp orbs up lists its steps and costs, then runs orbs_set_up", async () => {
  picked("amp");
  show({ ades: [t3Ade, ampAde], ...PRO_ORBS }, [{}]);
  const card = await screen.findByRole("region", { name: "Amp orbs" });
  await userEvent.click(within(card).getByRole("button", { name: "Set up Amp orbs" }));
  expect(screen.getByText("Amp orbs", { selector: ".top-title" })).toBeTruthy();
  const steps = screen.getByRole("list", { name: "Setup steps" });
  expect(within(steps).getAllByRole("listitem").map((li) => li.querySelector(".orbs-step-title")?.textContent)).toEqual([
    "Paid plan",
    "Provider sandbox",
    "Sign in to Amp",
    "Add instabox to Amp",
    "Build the orb image",
    "Connect to Amp",
  ]);
  expect(screen.getByText(/runs all the time: about \$12 a month/)).toBeTruthy();
  expect(screen.getByText(/4 vCPU \/ 8 GB orb is \$0\.034 an hour/)).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Set up Amp orbs" }));
  expect(calls("orbs_set_up")).toHaveLength(1);
});

test("the Amp orbs page asks for a paid plan on Free", async () => {
  picked("instabox");
  show({}, [{}]);
  await screen.findByText("dev-1");
  await userEvent.click(screen.getByRole("button", { name: "Settings" }));
  const row = screen.getByText("Run Amp threads on instabox").closest(".group-row") as HTMLElement;
  expect(within(row).getByText("Needs a paid plan")).toBeTruthy();
  await userEvent.click(within(row).getByRole("button", { name: "Set up" }));
  expect(screen.getByText("Amp orbs need a paid plan")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "See plans" }));
  expect(invoke).toHaveBeenCalledWith("open_url", { url: "https://instabox.sh/pricing" });
  expect(calls("orbs_set_up")).toHaveLength(0);
});

test("a provider not signed in to Amp yet offers the sign-in terminal", async () => {
  picked("instabox");
  const status = { ...ORB_STATUS, signedIn: false, tokenSaved: false, image: { ...ORB_STATUS.image, status: "building" as const } };
  show({ ...PRO_ORBS, orbs: { ...PRO_ORBS.orbs, providerId: "p", status } }, [PROVIDER]);
  await userEvent.click(await screen.findByRole("button", { name: "Status" }));
  expect(calls("orbs_refresh").length).toBeGreaterThan(0);
  await userEvent.click(screen.getByRole("button", { name: "Open sign-in terminal" }));
  expect(calls("orbs_sign_in")).toHaveLength(1);
  expect(screen.getByRole("button", { name: "Repair" })).toBeTruthy();
});

test("a connected provider shows its orbs and removes only after a confirm", async () => {
  picked("instabox");
  show({ ...PRO_ORBS, orbs: { ...PRO_ORBS.orbs, providerId: "p", status: ORB_STATUS } }, [
    PROVIDER,
    ORB,
    { ...ORB, id: "o2", name: "amp-81d07e00-0000-4000-8000-000000000002", state: "paused" },
    { ...ORB, id: "o3", name: "amp-0c3e9a00-0000-4000-8000-000000000003", state: "creating" },
    { ...ORB, id: "o4", name: "amp-5d1b7f00-0000-4000-8000-000000000004", state: "error" },
  ]);
  await userEvent.click(await screen.findByRole("button", { name: "Status" }));
  expect(screen.getByText("Connected to Amp")).toBeTruthy();
  // An orb that is not running is not always paused.
  expect(screen.getByText("1 running · 1 paused · 1 creating · 1 error")).toBeTruthy();
  expect(screen.getByText("Never · about $12 a month")).toBeTruthy();
  expect(screen.getByText("Renews by itself")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Open Amp" }));
  expect(invoke).toHaveBeenCalledWith("open_url", { url: "https://ampcode.com" });
  await userEvent.click(screen.getByRole("button", { name: "Rebuild image" }));
  expect(calls("orbs_rebuild_image")).toHaveLength(1);
  await userEvent.click(screen.getByRole("button", { name: "Remove Amp orbs" }));
  expect(calls("orbs_remove")).toHaveLength(0);
  await userEvent.click(screen.getByRole("button", { name: "Confirm remove" }));
  expect(calls("orbs_remove")).toHaveLength(1);
});

test("the app reads the provider's status once it lists it, so its key renews", async () => {
  picked("instabox");
  show({ ...PRO_ORBS }, [{}]);
  await screen.findByText("dev-1");
  expect(calls("orbs_refresh")).toHaveLength(0);
  cleanup();
  invoke.mockClear();
  show({ ...PRO_ORBS }, [{}, PROVIDER]);
  await screen.findByText("dev-1");
  await waitFor(() => expect(calls("orbs_refresh")).toHaveLength(1));
});

test("orb rows open their thread and offer no ADE, power or delete", async () => {
  picked("amp");
  show({ ades: [t3Ade, ampAde], ...PRO_ORBS }, [PROVIDER, ORB]);
  const orb = within(await screen.findByText(ORB.name!).then(() => rowOf(ORB.name!)));
  expect(orb.getByText("Amp orb")).toBeTruthy();
  expect(orb.getByText("working on a thread")).toBeTruthy();
  expect(orb.queryByRole("button", { name: "Connect" })).toBeNull();
  expect(orb.queryByRole("button", { name: /^(Pause|Resume) / })).toBeNull();
  await userEvent.click(orb.getByRole("button", { name: "Open thread" }));
  expect(invoke).toHaveBeenCalledWith("open_url", { url: "https://ampcode.com/threads/T-3f2a9c00-0000-4000-8000-000000000001" });
  const provider = within(rowOf("amp-orb-provider"));
  expect(provider.getByText("Amp orbs provider")).toBeTruthy();
  expect(provider.queryByRole("button", { name: "Connect" })).toBeNull();

  // One line between the two groups: the power items between them are not there.
  const separators = () => within(screen.getByRole("menu")).getAllByRole("separator");
  await openMenu(ORB.name!);
  expect(menuItems()).toEqual(["Open thread in Amp", "Copy SSH command", "Open in Terminal"]);
  expect(separators()).toHaveLength(1);
  await userEvent.keyboard("{Escape}");
  await openMenu("amp-orb-provider");
  expect(menuItems()).toEqual(["Amp orbs status", "Copy SSH command", "Open in Terminal"]);
  expect(separators()).toHaveLength(1);
  await userEvent.keyboard("{Escape}");

  await userEvent.click(screen.getByText(ORB.name!));
  expect(screen.getByText("Amp manages this sandbox")).toBeTruthy();
  expect(screen.getByText("Amp decides")).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Delete sandbox|Install Amp/ })).toBeNull();
});

// ---- multi-account ----

const acmeSizes = [
  { vcpus: 4, memMiB: 8192, label: "4 vCPU / 8 GB" },
  { vcpus: 8, memMiB: 16384, label: "8 vCPU / 16 GB" },
];
const acmeSleep = [
  { seconds: 300, label: "After 5 min" },
  { seconds: 1800, label: "After 30 min" },
  { seconds: 0, label: "Never" },
];
const multiAccountsState = (): Partial<AppState> => ({
  selectedAccountId: null,
  orgId: null,
  accounts: [
    {
      id: "acc-alex",
      login: "alex",
      authMethod: "oauth",
      expired: false,
      orgs: [
        orgMe,
        {
          id: "org-acme",
          name: "acme",
          tier: "pro",
          personal: false,
          sizes: acmeSizes,
          sleepChoices: acmeSleep,
          snapshots: [{ id: "snap-acme", name: "acme-base" }],
          orbsAllowed: true,
        },
      ],
    },
    {
      id: "acc-sam",
      login: "sam",
      authMethod: "apiKey",
      expired: false,
      orgs: [
        {
          id: "org-sam",
          name: "sam",
          tier: "pro",
          personal: true,
          sizes: acmeSizes,
          sleepChoices: acmeSleep,
          snapshots: [{ id: "snap-sam", name: "sam-base" }],
          orbsAllowed: true,
        },
      ],
    },
    {
      id: "acc-expired",
      login: "pat",
      authMethod: "oauth",
      expired: true,
      orgs: [],
    },
  ],
});

test("sign-in screen supports collapsible API key login and cancelling device OAuth code", async () => {
  show({ signedIn: false, login: null, accounts: [], selectedAccountId: null, signInCode: "WAIT-7777" });
  expect(await screen.findByText("WAIT-7777")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(invoke).toHaveBeenCalledWith("cancel_sign_in");

  await userEvent.click(screen.getByRole("button", { name: "Sign in with API key" }));
  await userEvent.type(screen.getByLabelText("API key"), "ibk_secret_123");
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect(invoke).toHaveBeenCalledWith("sign_in_api_key", { key: "ibk_secret_123" });
});

test("footer dropdown shows All Accounts, nested workspaces, Add account, and sandbox account badges", async () => {
  picked("t3");
  show(
    multiAccountsState(),
    [
      { id: "m1", name: "alex-box", accountId: "acc-alex", accountLogin: "alex", orgId: "org-me", orgName: "org-me", free: true },
      { id: "m2", name: "sam-box", accountId: "acc-sam", accountLogin: "sam", orgId: "org-sam", orgName: "sam", free: false },
    ],
    {
      select_scope: (args) => {
        emit({
          ...shown,
          selectedAccountId: (args.accountId as string | null) ?? null,
          orgId: (args.orgId as string | null) ?? null,
        });
      },
    },
  );
  await screen.findByText("alex-box");
  expect(within(rowOf("alex-box")).getByText("alex")).toBeTruthy();
  expect(within(rowOf("sam-box")).getByText("sam")).toBeTruthy();

  const picker = screen.getByRole("combobox", { name: "Workspace" });
  expect(picker.textContent).toBe("All Accounts");
  await userEvent.click(picker);
  expect(screen.getByRole("option", { name: "alex (All)" })).toBeTruthy();
  expect(screen.getByRole("option", { name: "acme" })).toBeTruthy();
  expect(screen.getByRole("option", { name: "sam" })).toBeTruthy();
  expect(screen.getByRole("option", { name: "pat" }).getAttribute("aria-disabled")).toBe("true");
  expect(screen.getByRole("option", { name: "Add account" })).toBeTruthy();

  await userEvent.click(screen.getByRole("option", { name: "acme" }));
  expect(invoke).toHaveBeenCalledWith("select_scope", { accountId: "acc-alex", orgId: "org-acme" });
  await waitFor(() => expect(picker.textContent).toBe("acme"));

  await userEvent.click(picker);
  await userEvent.click(screen.getByRole("option", { name: "alex (All)" }));
  expect(invoke).toHaveBeenCalledWith("select_scope", { accountId: "acc-alex", orgId: null });
  await waitFor(() => expect(picker.textContent).toBe("alex"));

  await userEvent.click(picker);
  await userEvent.click(screen.getByRole("option", { name: "All Accounts" }));
  expect(invoke).toHaveBeenCalledWith("select_scope", { accountId: null, orgId: null });
  await waitFor(() => expect(picker.textContent).toBe("All Accounts"));
});

test("single-account rows omit the account badge", async () => {
  show({}, [{}]);
  const row = await screen.findByText("dev-1").then(() => rowOf("dev-1"));
  expect(row.querySelector(".sandbox-account-badge")).toBeNull();
});

test("New sandbox in All Accounts lets user pick Account and Workspace and updates limits dynamically", async () => {
  picked("t3");
  show(multiAccountsState(), []);
  await userEvent.click(await screen.findByRole("button", { name: "New sandbox" }));
  const accountSelect = screen.getByLabelText("Account") as HTMLSelectElement;
  const workspaceSelect = screen.getByLabelText("Workspace") as HTMLSelectElement;
  expect([...accountSelect.options].map((o) => o.textContent)).toEqual(["alex", "sam"]);
  // Starts in alex / org-me (Free).
  expect((screen.getByLabelText("Auto sleep") as HTMLSelectElement).disabled).toBe(true);

  // Switch alex -> acme (Pro).
  await userEvent.selectOptions(workspaceSelect, "org-acme");
  expect((screen.getByLabelText("Auto sleep") as HTMLSelectElement).disabled).toBe(false);
  expect(screen.getByRole("button", { name: "8 vCPU / 16 GB" })).toBeTruthy();

  // Switch account to sam -> org-sam (Pro) and create.
  await userEvent.selectOptions(accountSelect, "acc-sam");
  await userEvent.click(screen.getByRole("button", { name: "8 vCPU / 16 GB" }));
  await userEvent.click(screen.getByRole("button", { name: "Create sandbox" }));
  expect(invoke).toHaveBeenCalledWith("create_sandbox", {
    name: "dev-1",
    snapshotId: undefined,
    vcpus: 8,
    memMiB: 16384,
    autoSuspendAfterSeconds: 1800,
    ade: "t3",
    accountId: "acc-sam",
    orgId: "org-sam",
  });
});

test("Details and Menu resolve owning workspace tier/sizes in All Accounts mode even when focus workspace is free", async () => {
  picked("t3");
  show(multiAccountsState(), [
    { id: "m2", name: "sam-box", accountId: "acc-sam", accountLogin: "sam", orgId: "org-sam", orgName: "sam", free: false, size: "4 vCPU / 8 GB" },
  ]);
  await screen.findByText("sam-box");
  await openMenu("sam-box");
  const resizeItem = screen.getByText("Resize").closest("button") as HTMLButtonElement;
  expect(resizeItem.disabled).toBe(false);
  await userEvent.keyboard("{Escape}");

  await userEvent.click(screen.getByText("sam-box"));
  expect((screen.getByLabelText("Size") as HTMLSelectElement).disabled).toBe(false);
  expect((screen.getByLabelText("Auto sleep") as HTMLSelectElement).disabled).toBe(false);
  expect(screen.getByRole("option", { name: "8 vCPU / 16 GB" })).toBeTruthy();
  expect(screen.getByText("sam · sam")).toBeTruthy();
});

test("Settings lists multi-account badges, per-account sign-out, Add account, and Sign out all", async () => {
  picked("t3");
  show(multiAccountsState(), [], {
    sign_in_api_key: () => Promise.resolve(),
  });
  await userEvent.click(await screen.findByRole("button", { name: "Settings" }));
  expect(screen.getByRole("heading", { name: "Accounts" })).toBeTruthy();
  expect(screen.getAllByText("OAuth")).toHaveLength(2);
  expect(screen.getByText("API key")).toBeTruthy();
  expect(screen.getByText("Expired")).toBeTruthy();

  await userEvent.click(screen.getByRole("button", { name: "Sign out sam" }));
  expect(invoke).toHaveBeenCalledWith("sign_out_account", { id: "acc-sam" });

  await userEvent.click(screen.getByRole("button", { name: "Sign out all" }));
  expect(invoke).toHaveBeenCalledWith("sign_out");

  // Add account flow from Settings returns cleanly on completion and cancels OAuth on Back.
  await userEvent.click(screen.getByRole("button", { name: "Add account" }));
  expect(screen.getByRole("heading", { name: "Add account" })).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Sign in with API key" }));
  await userEvent.type(screen.getByLabelText("API key"), "ibk_new");
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect(invoke).toHaveBeenCalledWith("sign_in_api_key", { key: "ibk_new" });
  expect(await screen.findByRole("heading", { name: "Accounts" })).toBeTruthy();
});

test("Add account OAuth cancel does not auto-close the Add account view", async () => {
  picked("t3");
  let resolveSignIn!: () => void;
  const { state } = show(multiAccountsState(), [], {
    sign_in: () => new Promise<void>((r) => { resolveSignIn = r; }),
  });
  await userEvent.click(await screen.findByRole("button", { name: "Settings" }));
  await userEvent.click(screen.getByRole("button", { name: "Add account" }));
  await userEvent.click(screen.getByRole("button", { name: "Sign in with GitHub" }));
  act(() => emit({ ...state, signInCode: "ADD-8888" }));
  expect(screen.getByText("ADD-8888")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(invoke).toHaveBeenCalledWith("cancel_sign_in");
  await act(async () => resolveSignIn());
  expect(screen.getByRole("heading", { name: "Add account" })).toBeTruthy();

  // Backing out with active signInCode cancels OAuth cleanly.
  act(() => emit({ ...state, signInCode: "ADD-9999" }));
  await userEvent.click(screen.getByRole("button", { name: "Back to settings" }));
  expect(invoke).toHaveBeenCalledWith("cancel_sign_in");
  expect(screen.getByRole("heading", { name: "Accounts" })).toBeTruthy();
});
