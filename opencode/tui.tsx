import { Plugin } from "@opencode/plugin/tui";
import { For, Show, createSignal } from "solid-js";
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
    let inFlight: Promise<void> | undefined;
    let disposed = false;

    const refresh = () => {
      if (inFlight || disposed) return inFlight ?? Promise.resolve();
      inFlight = (async () => {
        try {
          const next = (await context.client
            .rpc(HarnessTasks)
            .snapshot({})) as TaskTreeSnapshot;
          if (!disposed) {
            setSnapshot(next);
            setError(null);
          }
        } catch (err) {
          if (!disposed) {
            setError(
              err instanceof Error
                ? sanitizeTerminalText(err.message, 80)
                : "Task tree unavailable",
            );
          }
        } finally {
          inFlight = undefined;
        }
      })();
      return inFlight;
    };

    const exportMaps = async (): Promise<TaskTreeExportResult> => {
      try {
        const res = (await context.client
          .rpc(HarnessTasks)
          .export({})) as TaskTreeExportResult;
        await refresh();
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
        context.ui.toast.show({
          title: "Coverage tree",
          message,
          variant: "error",
        });
        return { mdPath: null, ctdPath: null, error: message };
      }
    };

    const openInCherryTree = async () => {
      const exported = await exportMaps();
      const target = exported.ctdPath ?? snapshot()?.ctdPath;
      if (!target) return;
      try {
        const child = spawn("cherrytree", [target], {
          detached: true,
          stdio: "ignore",
        });
        child.once("error", (err) => {
          context.ui.toast.show({
            title: "CherryTree",
            message: sanitizeTerminalText(err.message, 100),
            variant: "error",
          });
        });
        child.unref();
      } catch (err) {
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
      const choice = await context.ui.dialog.select({
        title: "Coverage Tree",
        options: [
          { title: "Refresh task tree", value: "refresh" },
          { title: "Sync couverture.md + couverture.ctd", value: "export" },
          { title: "Open couverture.ctd in CherryTree", value: "open" },
        ],
      });
      if (choice === "refresh") await refresh();
      else if (choice === "export") await exportMaps();
      else if (choice === "open") await openInCherryTree();
    };

    const TaskTreePanel = () => (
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

    const Compact = () => (
      <box onMouseDown={() => void openMenu()}>
        <text fg={context.theme.text.base}>
          {snapshot() ? compactFooterText(snapshot()!) : "Tasks…"}
        </text>
      </box>
    );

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
      render: TaskTreePanel,
    });
    const removeFooter = context.ui.slot({
      append: "prompt.footer.status",
      render: () => (
        <Show when={context.renderer.width < 120}>
          <Compact />
        </Show>
      ),
    });

    void refresh();
    const timer = setInterval(() => void refresh(), REFRESH_INTERVAL_MS);

    return () => {
      disposed = true;
      clearInterval(timer);
      removePanel();
      removeFooter();
    };
  },
});
