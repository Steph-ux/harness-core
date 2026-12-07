import { Plugin } from "@opencode/plugin/tui";
import { For, Show, createEffect, createSignal } from "solid-js";
import { spawn } from "node:child_process";
import { HarnessTasks } from "./rpc.mjs";
import {
  compactFooterText,
  formatProgressSummary,
  formatSidebarLine,
  sanitizeTerminalText,
  type TaskTreeExportResult,
  type TaskTreeSnapshot,
} from "./task-rpc-contract.ts";

const REFRESH_INTERVAL_MS = 4000;

export default Plugin.define({
  id: "harness-core.tui",
  setup(context) {
    const [snapshot, setSnapshot] = createSignal<TaskTreeSnapshot | null>(null);
    const [error, setError] = createSignal<string | null>(null);
    let activeSessionId: string | null = null;
    let inFlight: Promise<void> | undefined;
    let inFlightKey: string | undefined;
    let requestSeq = 0;
    let inMenu = false;
    let disposed = false;

    const currentTarget = () => {
      const sessionId = activeSessionId;
      const dataSession =
        sessionId && typeof context.data?.session?.get === "function"
          ? context.data.session.get(sessionId)
          : undefined;
      const defaultLocation =
        typeof context.data?.location?.default === "function"
          ? context.data.location.default()
          : undefined;
      const rawDir =
        dataSession?.location?.directory ??
        context.location?.directory ??
        defaultLocation?.directory;
      const directory =
        typeof rawDir === "string" && rawDir.trim() ? rawDir.trim() : undefined;
      return {
        sessionId,
        directory,
        callOpts: directory ? { location: { directory } } : undefined,
        key: `${sessionId ?? ""}|${directory ?? ""}`,
      };
    };

    let lastObservedKey = currentTarget().key;

    const withTimeout = <T,>(promise: Promise<T>, ms: number, label: string): Promise<T> =>
      new Promise<T>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(label)), ms);
        promise.then(
          (val) => {
            clearTimeout(timer);
            resolve(val);
          },
          (err) => {
            clearTimeout(timer);
            reject(err);
          },
        );
      });

    const refresh = (force = false) => {
      if (disposed) return Promise.resolve();
      const target = currentTarget();
      if (inFlight && !force && inFlightKey === target.key) return inFlight;
      const seq = ++requestSeq;
      inFlightKey = target.key;
      const run = (async () => {
        try {
          const rpc = context.client.rpc(HarnessTasks);
          const raw = await withTimeout(
            target.callOpts
              ? rpc.snapshot({ sessionId: target.sessionId }, target.callOpts)
              : rpc.snapshot({ sessionId: target.sessionId }),
            8000,
            "Task tree RPC timed out",
          );
          if (
            !raw ||
            typeof raw !== "object" ||
            !Array.isArray((raw as TaskTreeSnapshot).nodes)
          )
            throw new Error("Invalid task tree response");
          const next = raw as TaskTreeSnapshot;
          if (!disposed && seq === requestSeq) {
            setSnapshot(next);
            setError(null);
          }
        } catch (err) {
          if (!disposed && seq === requestSeq) {
            setError(
              err instanceof Error
                ? sanitizeTerminalText(err.message, 80)
                : "Task tree unavailable",
            );
          }
        } finally {
          if (seq === requestSeq) {
            inFlight = undefined;
            inFlightKey = undefined;
          }
        }
      })();
      inFlight = run;
      return run;
    };

    const exportMaps = async (): Promise<TaskTreeExportResult> => {
      if (disposed)
        return { mdPath: null, ctdPath: null, error: "Panel disposed" };
      try {
        const target = currentTarget();
        const rpc = context.client.rpc(HarnessTasks);
        const res = (await withTimeout(
          target.callOpts
            ? rpc.export({ sessionId: target.sessionId }, target.callOpts)
            : rpc.export({ sessionId: target.sessionId }),
          8000,
          "Coverage export timed out",
        )) as TaskTreeExportResult;
        await refresh(true);
        if (disposed) return res;
        if (res.error) {
          context.ui.toast.show({
            title: "Coverage tree",
            message: sanitizeTerminalText(res.error, 120),
            variant: "warning",
          });
        } else if (res.ctdPath) {
          context.ui.toast.show({
            title: "Coverage tree synced",
            message: "couverture.md + couverture.ctd",
            variant: "success",
          });
        }
        return res;
      } catch (err) {
        const message =
          err instanceof Error
            ? sanitizeTerminalText(err.message, 120)
            : "Export failed";
        if (!disposed) {
          context.ui.toast.show({
            title: "Coverage tree",
            message,
            variant: "error",
          });
        }
        return { mdPath: null, ctdPath: null, error: message };
      }
    };

    const openInCherryTree = async () => {
      const exported = await exportMaps();
      if (disposed || exported.error) return;
      const target = exported.ctdPath ?? snapshot()?.ctdPath;
      if (!target) return;
      try {
        const child = spawn("cherrytree", ["--", target], {
          detached: true,
          stdio: "ignore",
        });
        child.once("error", (err) => {
          if (disposed) return;
          context.ui.toast.show({
            title: "CherryTree",
            message: sanitizeTerminalText(err.message, 100),
            variant: "error",
          });
        });
        child.unref();
      } catch (err) {
        if (disposed) return;
        context.ui.toast.show({
          title: "CherryTree",
          message:
            err instanceof Error
              ? sanitizeTerminalText(err.message, 100)
              : "Failed to launch cherrytree",
          variant: "error",
        });
      }
    };

    const openMenu = async () => {
      if (disposed || inMenu) return;
      inMenu = true;
      try {
        const choice = await context.ui.dialog.select({
          title: "Coverage Tree",
          options: [
            { title: "Refresh task tree", value: "refresh" },
            { title: "Sync couverture.md + couverture.ctd", value: "export" },
            { title: "Open couverture.ctd in CherryTree", value: "open" },
          ],
        });
        if (disposed) return;
        if (choice === "refresh") await refresh();
        else if (choice === "export") await exportMaps();
        else if (choice === "open") await openInCherryTree();
      } catch {
        /* Dialog cancelled or closed. */
      } finally {
        inMenu = false;
      }
    };

    const syncPanelSession = (sessionID?: string) => {
      const next =
        typeof sessionID === "string" && sessionID.trim()
          ? sessionID.trim()
          : null;
      if (next !== activeSessionId) {
        activeSessionId = next;
        setSnapshot(null);
        setError(null);
      }
      const key = currentTarget().key;
      if (key !== lastObservedKey) {
        lastObservedKey = key;
        void refresh(true);
      }
    };

    const TaskTreePanel = (props?: { sessionID?: string }) => {
      createEffect(() => syncPanelSession(props?.sessionID));
      return (
        <box
          flexDirection="column"
          gap={1}
          paddingTop={1}
          onMouseDown={() => void openMenu()}
        >
        <text fg={context.theme.text.base}>Coverage Tree</text>
        <Show when={error()}>
          <text fg={context.theme.text.base} wrapMode="word">
            {error()}
          </text>
        </Show>
        <Show
          when={snapshot()}
          fallback={<text fg={context.theme.text.base}>Loading tasks…</text>}
        >
          {(snap) => (
            <box flexDirection="column">
              <Show when={snap().missionTitle}>
                <text fg={context.theme.text.base}>
                  {sanitizeTerminalText(snap().missionTitle, 34)}
                </text>
              </Show>
              <text fg={context.theme.text.base}>
                {formatProgressSummary(snap())}
              </text>
              <For each={snap().nodes}>
                {(node) => (
                  <text fg={context.theme.text.base}>
                    {formatSidebarLine(node, 34)}
                  </text>
                )}
              </For>
              <Show when={snap().truncated > 0}>
                <text fg={context.theme.text.base}>
                  +{snap().truncated} more (couverture.md)
                </text>
              </Show>
              <Show when={snap().ctdPath}>
                <text fg={context.theme.text.base}>couverture.ctd synced</text>
              </Show>
            </box>
          )}
        </Show>
        <text fg={context.theme.text.base}>/tasks · /tasks-open</text>
      </box>
      );
    };

    const Compact = (props?: { sessionID?: string }) => {
      createEffect(() => syncPanelSession(props?.sessionID));
      return (
        <box onMouseDown={() => void openMenu()}>
          <text fg={context.theme.text.base}>
            {snapshot() ? compactFooterText(snapshot()!) : "Tasks…"}
          </text>
        </box>
      );
    };

    context.keymap.layer(() => ({
      mode: "global",
      commands: [
        {
          id: "harness.tasks.manage",
          title: "Tasks: manage coverage tree",
          group: "Harness",
          palette: true,
          slash: { name: "tasks" },
          run: () => openMenu(),
        },
        {
          id: "harness.tasks.cherrytree",
          title: "Tasks: open couverture.ctd in CherryTree",
          group: "Harness",
          palette: true,
          slash: { name: "tasks-open" },
          run: () => openInCherryTree(),
        },
      ],
    }));

    const removePanel = context.ui.slot({
      append: "sidebar.content",
      render: (props?: { sessionID?: string }) => (
        <TaskTreePanel sessionID={props?.sessionID} />
      ),
    });
    const removeFooter = context.ui.slot({
      append: "prompt.footer.status",
      render: (props?: { sessionID?: string }) => (
        <Show when={context.renderer.width < 120}>
          <Compact sessionID={props?.sessionID} />
        </Show>
      ),
    });

    void refresh();
    const timer = setInterval(() => void refresh(), REFRESH_INTERVAL_MS);
    (timer as { unref?: () => void }).unref?.();

    return () => {
      disposed = true;
      clearInterval(timer);
      removePanel();
      removeFooter();
    };
  },
});
