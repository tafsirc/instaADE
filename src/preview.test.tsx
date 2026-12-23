import { act, cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import { StrictMode } from "react";

vi.mock("./hero/HeroCube", () => ({ HeroCube: () => null }));

vi.mock("@tauri-apps/api/core", () => ({
  isTauri: () => false,
  invoke: () => { throw new Error("Browser preview must not call native APIs"); },
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: () => { throw new Error("Browser preview must not listen to native events"); },
}));

import App from "./App";
import {
  connectSandbox,
  createSandbox,
  deleteSandbox,
  dismissNextStep,
  getState,
  githubCancel,
  githubDone,
  githubLater,
  githubSignIn,
  githubStatus,
  openInAde,
  openSession,
  pause,
  selectScope,
  signIn,
  signInApiKey,
  signOut,
  signOutAccount,
} from "./api";

// Each test starts from the preview's own sample data: the next import of the preview module
// builds it again.
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.resetModules(); });

test("browser preview renders, navigates and updates sample data without native APIs", async () => {
  render(<StrictMode><App /></StrictMode>);
  await userEvent.click(await screen.findByText("dev-workspace"));
  expect(screen.getByRole("button", { name: "Open in T3 Code" })).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Back to sandboxes" }));
  const open = vi.spyOn(window, "open").mockReturnValue(null);
  await userEvent.click(screen.getByRole("button", { name: "Open InstaBox dashboard" }));
  expect(open).toHaveBeenCalledWith("https://dashboard.instabox.sh/dashboard/machines", "_blank", "noopener,noreferrer");
  await act(() => pause("a"));
  expect(screen.getByRole("button", { name: "Resume dev-workspace" })).toBeTruthy();
  await userEvent.click(screen.getByRole("combobox", { name: "Workspace" }));
  await userEvent.click(screen.getByRole("option", { name: "org-team" }));
  expect(screen.getByRole("combobox", { name: "Workspace" }).textContent).toBe("org-team");
  await expect(openInAde("a", "t3")).rejects.toMatchObject({ kind: "other", message: expect.stringContaining("browser preview") });
});

test("preview update and connect actions preserve other connected ADEs", async () => {
  render(<App />);
  await screen.findByText("website");
  const website = within(screen.getByText("website").closest("li")!);
  await userEvent.click(website.getByRole("button", { name: "Update" }));
  expect(website.queryByRole("button", { name: "Update" })).toBeNull();
  const design = within(screen.getByText("design-system").closest("li")!);
  expect(design.getByRole("img", { name: "cmux" })).toBeTruthy();
  await userEvent.click(design.getByRole("button", { name: "Connect" }));
  expect(design.queryByRole("button", { name: "Connect" })).toBeNull();
  expect(design.getByRole("img", { name: "cmux" })).toBeTruthy();
  expect(design.getByRole("img", { name: "T3 Code" })).toBeTruthy();
});

test("preview shows every ADE: all eight in the switcher, Orca, Paradev, Paseo, Herdr, Amp and Rex on sample sandboxes", async () => {
  render(<App />);
  await screen.findByText("mobile-app");
  const mobile = within(screen.getByText("mobile-app").closest("li")!);
  expect(mobile.getByRole("img", { name: "Orca" })).toBeTruthy();
  expect(mobile.getByRole("img", { name: "Paradev" })).toBeTruthy();
  const design = within(screen.getByText("design-system").closest("li")!);
  expect(design.getByRole("img", { name: "Paseo" })).toBeTruthy();
  expect(design.getByRole("img", { name: "Herdr" })).toBeTruthy();
  const staging = within(screen.getByText("staging").closest("li")!);
  expect(staging.getByRole("img", { name: "Amp" })).toBeTruthy();
  expect(staging.getByRole("img", { name: "Rex" })).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: /Switch ADE/ }));
  const names = screen.getAllByRole("menuitemradio").map((item) => item.querySelector(".strong")?.textContent);
  expect(names).toEqual(["No ADE", "T3 Code", "cmux", "Orca", "Paradev", "Paseo", "Herdr", "Amp", "Rex"]);
});

test("preview: Connect in Orca mode marks the sandbox, and its row says how to connect it until Done", async () => {
  render(<App />);
  await screen.findByText("experiment");
  await userEvent.click(screen.getByRole("button", { name: /Switch ADE/ }));
  await userEvent.click(screen.getByRole("menuitemradio", { name: /Orca/ }));
  const row = within(screen.getByText("experiment").closest("li")!);
  await userEvent.click(row.getByRole("button", { name: "Connect" }));
  const block = await row.findByRole("region", { name: "Connect instabox-experiment in Orca" });
  expect(row.getByRole("img", { name: "Orca" })).toBeTruthy();
  await userEvent.click(within(block).getByRole("button", { name: "Done" }));
  expect(row.queryByRole("region", { name: "Connect instabox-experiment in Orca" })).toBeNull();
  expect((await getState()).nextSteps).toEqual([]);
});

test("preview: Connect in Paseo mode marks the sandbox, and its row says where to add it in Paseo", async () => {
  render(<App />);
  await screen.findByText("experiment");
  await userEvent.click(screen.getByRole("button", { name: /Switch ADE/ }));
  await userEvent.click(screen.getByRole("menuitemradio", { name: /Paseo/ }));
  const row = within(screen.getByText("experiment").closest("li")!);
  await userEvent.click(row.getByRole("button", { name: "Connect" }));
  const block = await row.findByRole("region", { name: "Add instabox-experiment in Paseo" });
  expect(within(block).getByRole("button", { name: "Copy address" })).toBeTruthy();
  expect(row.getByRole("img", { name: "Paseo" })).toBeTruthy();
});

test("preview: Connect in Rex mode marks the sandbox, and its row says where to add it in Rex", async () => {
  render(<App />);
  await screen.findByText("experiment");
  await userEvent.click(screen.getByRole("button", { name: /Switch ADE/ }));
  await userEvent.click(screen.getByRole("menuitemradio", { name: /Rex/ }));
  const row = within(screen.getByText("experiment").closest("li")!);
  await userEvent.click(row.getByRole("button", { name: "Connect" }));
  const block = await row.findByRole("region", { name: "Add instabox-experiment in Rex" });
  expect(within(block).getByRole("button", { name: "Copy address" })).toBeTruthy();
  expect(row.getByRole("img", { name: "Rex" })).toBeTruthy();
});

test("preview Install Paradev hands the setup over and leaves the sandbox's mark as it was", async () => {
  const before = (await getState()).sandboxes.find((s) => s.name === "api-server")!;
  expect(before.ades).toEqual(["t3", "cmux"]);
  await connectSandbox(before.id, "paradev");
  const state = await getState();
  expect(state.sandboxes.find((s) => s.id === before.id)!.ades).toEqual(["t3", "cmux"]);
  // What to do in Paradev waits on the sandbox, and only there: no earlier test left a step.
  // No screen told the preview of a pick: it came in No ADE.
  expect(state.nextSteps).toEqual([{ sandboxId: before.id, ade: "paradev", alias: null, address: null, seen: null, kind: null, repo: null, cameIn: null }]);
  // Deleting the sandbox takes it along.
  await deleteSandbox(before.id);
  expect((await getState()).nextSteps).toEqual([]);
});

test("preview: a fake GitHub sign-in shows a sample code, then a sample account until Done", async () => {
  vi.useFakeTimers();
  try {
    const github = async (id: string) => (await getState()).github.find((g) => g.sandboxId === id);
    const sandboxes = (await getState()).sandboxes;
    const id = sandboxes.find((s) => s.state === "running")!.id;
    // A sandbox that sleeps is not checked.
    const asleep = sandboxes.find((s) => s.state !== "running")!.id;
    await githubStatus(asleep);
    expect(await github(asleep)).toBeUndefined();
    await githubStatus(id);
    expect((await github(id))?.status).toBe("signedOut");
    let signIn = githubSignIn(id);
    expect((await github(id))?.status).toBe("starting");
    await vi.advanceTimersByTimeAsync(600);
    expect(await github(id)).toMatchObject({ status: "signing", code: "4F2A-91BC", copied: true });
    await githubCancel(id);
    await signIn;
    expect((await github(id))?.status).toBe("signedOut");
    signIn = githubSignIn(id);
    await vi.advanceTimersByTimeAsync(10000);
    await signIn;
    expect(await github(id)).toMatchObject({ status: "signedIn", login: "octocat", commitsAs: { name: "The Octocat" } });
    await githubDone(id);
    expect((await github(id))?.commitsAs).toBeNull();
    await githubLater(id);
    expect((await github(id))?.later).toBe(true);
  } finally {
    vi.useRealTimers();
  }
});

test("preview: ?sandboxes= fills the list, and a fake create lists the new sandbox last, then sets it up", async () => {
  window.history.replaceState(null, "", "/?sandboxes=12");
  vi.useFakeTimers();
  try {
    expect((await getState()).sandboxes).toHaveLength(12);
    const made = createSandbox({ name: "dev-1", vcpus: 4, memMiB: 8192, ade: "orca" });
    expect((await getState()).progress).toEqual({ kind: "create", step: "creating", machineId: null, ade: "orca", error: null });
    await vi.advanceTimersByTimeAsync(1500);
    let state = await getState();
    const last = state.sandboxes.at(-1)!;
    expect(state.sandboxes).toHaveLength(13);
    expect(last).toMatchObject({ name: "dev-1", state: "creating", size: "4 vCPU / 8 GB", ades: [] });
    expect(state.progress?.machineId).toBe(last.id);
    await vi.advanceTimersByTimeAsync(1500);
    expect((await getState()).progress?.step).toBe("installing");
    await vi.advanceTimersByTimeAsync(1500);
    await made;
    state = await getState();
    expect(state.progress).toBeNull();
    expect(state.sandboxes.at(-1)).toMatchObject({ name: "dev-1", state: "running", ades: ["orca"] });
    expect(state.nextSteps).toEqual([expect.objectContaining({ sandboxId: last.id, ade: "orca", alias: "instabox-dev-1" })]);
  } finally {
    vi.useRealTimers();
    window.history.replaceState(null, "", "/");
  }
});

test("preview: signing out drops the next steps, as the app does", async () => {
  const sandbox = (await getState()).sandboxes.find((s) => s.name === "experiment")!;
  // The sandbox the Paradev test deleted is back: each test has the sample data.
  expect((await getState()).sandboxes.some((s) => s.name === "api-server")).toBe(true);
  await connectSandbox(sandbox.id, "orca");
  expect((await getState()).nextSteps).toHaveLength(1);
  await signOut();
  await signIn("github");
  expect((await getState()).nextSteps).toEqual([]);
});

test("preview: ?step=paradev-repo shows Paradev's one block on a new sandbox, whose session waits for the GitHub sign-in", async () => {
  window.history.replaceState(null, "", "/?step=paradev-repo&github=signedIn");
  try {
    const state = await getState();
    const id = state.nextSteps[0].sandboxId;
    // The step comes once the host runs, which marks the sandbox with Paradev.
    expect(state.sandboxes.find((s) => s.id === id)!.ades).toContain("paradev");
    render(<App />);
    const row = within((await screen.findByText("dev-workspace")).closest("li")!);
    // The account of the sign-in shows in the block's step 1, not in a block of its own.
    expect(row.getAllByRole("region").map((r) => r.getAttribute("aria-label"))).toEqual(["Bring your repo to Paradev"]);
    await expect(openSession(id)).resolves.toBeUndefined();
    // Done on the block ends the account block too, as in the app.
    await act(() => dismissNextStep(id, "paradev"));
    expect(row.queryAllByRole("region")).toEqual([]);
    expect((await getState()).github[0].commitsAs).toBeNull();
    // A new sandbox: before the sign-in, git has no name or email, so no session.
    cleanup();
    vi.resetModules();
    window.history.replaceState(null, "", "/?step=paradev-repo");
    await expect(openSession(id)).rejects.toMatchObject({
      message: "Paradev needs git's name and email on dev-workspace for a session. Click Sign in to GitHub first. It sets them.",
    });
  } finally {
    window.history.replaceState(null, "", "/");
  }
});

test("preview: multi-account API key sign-in, All Accounts scope, and single-account sign-out work cleanly", async () => {
  render(<App />);
  await screen.findByText("dev-workspace");
  await act(() => signInApiKey("ibk_preview_2"));
  const picker = screen.getByRole("combobox", { name: "Workspace" });
  expect(picker.textContent).toBe("All Accounts");
  let state = await getState();
  expect(state.accounts).toHaveLength(2);
  expect(state.accounts[1].authMethod).toBe("apiKey");

  await act(() => selectScope(state.accounts[1].id, null));
  expect(picker.textContent).toBe(state.accounts[1].login ?? "");

  await act(() => signOutAccount(state.accounts[1].id));
  state = await getState();
  expect(state.accounts).toHaveLength(1);
  expect(state.selectedAccountId).toBeNull();
  expect(picker.textContent).toBe("All Accounts");
});

test("preview: ?firstRun= shows each first-run screen, again at each load", async () => {
  const load = async (firstRun: string) => {
    cleanup();
    vi.resetModules();
    window.history.replaceState(null, "", `/?firstRun=${firstRun}`);
    render(<App />);
  };
  const tip = () => screen.queryByRole("note", { name: "Tip" });
  try {
    await load("picker");
    await userEvent.click(await screen.findByRole("radio", { name: /^Orca/ }));
    await userEvent.click(screen.getByRole("button", { name: "Continue with Orca" }));
    expect(screen.getByText("It opens in Orca as soon as it is ready.")).toBeTruthy();
    expect(tip()).toBeTruthy();
    // A new load asks again, with No ADE picked.
    await load("picker");
    expect((await screen.findByRole("radio", { checked: true })).textContent).toBe("No ADE" + "Sandboxes only, with SSH");

    await load("empty");
    expect(await screen.findByText("It opens in Orca as soon as it is ready.")).toBeTruthy();
    expect(tip()).toBeTruthy();
    await load("empty-no-ade");
    expect(await screen.findByRole("heading", { name: "Create your first sandbox" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "ADE: No ADE. Switch ADE" })).toBeTruthy();
    expect(screen.queryByText(/It opens in/)).toBeNull();

    // The sample list, with the tip again after it was dismissed.
    await load("tip");
    await screen.findByText("dev-workspace");
    await userEvent.click(within(tip()!).getByRole("button", { name: "Got it" }));
    await load("tip");
    await screen.findByText("dev-workspace");
    expect(tip()).toBeTruthy();
  } finally {
    window.history.replaceState(null, "", "/");
  }
});

test("preview: multi-account API key sign-in, All Accounts scope, and single-account sign-out work cleanly", async () => {
  render(<App />);
  await screen.findByText("dev-workspace");
  await act(() => signInApiKey("ibk_preview_2"));
  const picker = screen.getByRole("combobox", { name: "Workspace" });
  expect(picker.textContent).toBe("All Accounts");
  let state = await getState();
  expect(state.accounts).toHaveLength(2);
  expect(state.accounts[1].authMethod).toBe("apiKey");

  await act(() => selectScope(state.accounts[1].id, null));
  expect(picker.textContent).toBe(state.accounts[1].login ?? "");

  await act(() => signOutAccount(state.accounts[1].id));
  state = await getState();
  expect(state.accounts).toHaveLength(1);
  expect(state.selectedAccountId).toBeNull();
  expect(picker.textContent).toBe("All Accounts");
});
