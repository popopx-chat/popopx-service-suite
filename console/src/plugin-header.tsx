import { Button } from "glisse";
import { useState } from "react";
import { call } from "./api";
import { fmtInt } from "./format";
import { fuseOf, pluginMeta } from "./plugins";
import { useConsole } from "./store";
import { Chip, CodeBlock, Section } from "./ui";

export function pluginHeader(pluginKey: string, statusKey: string) {
  return <PluginHeader pluginKey={pluginKey} statusKey={statusKey} />;
}

export function PluginHeader({ pluginKey, statusKey }: { pluginKey: string; statusKey: string }) {
  const { state, loadStatus, toast } = useConsole();
  const meta = pluginMeta(pluginKey);
  const fuse = fuseOf(state.plugins, pluginKey);
  const [busy, setBusy] = useState(false);
  const [statusData, setStatusData] = useState<unknown>(null);
  const [gateData, setGateData] = useState<unknown>(null);

  if (!meta) return null;
  const pluginId = meta.id;

  async function readStatus() {
    setBusy(true);
    try {
      setStatusData(await call(statusKey));
    } catch (e) {
      const err = e as { status?: number; message?: string; payload?: unknown };
      toast(`读取失败（HTTP ${err.status ?? "?"}）：${err.message}`, "bad");
      if (err.status === 503 && err.payload) setStatusData(err.payload);
    } finally {
      setBusy(false);
    }
  }

  async function readGate() {
    setBusy(true);
    try {
      setGateData(await call("pluginStatus", { params: { plugin_id: pluginId } }));
      await loadStatus();
    } catch (e) {
      toast((e as Error).message, "bad");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section
      title={meta.name}
      note={`${meta.id} · 挂载于 ${meta.prefix} · 计量 ${meta.meter}`}
      actions={
        <>
          <Button size="sm" loading={busy} onClick={readStatus}>
            读取运行状态
          </Button>
          <Button size="sm" onClick={readGate}>
            读取网关判定
          </Button>
        </>
      }
    >
      <div className="row">
        <Chip tone={fuse.mounted ? "g" : "b"}>{fuse.mounted ? "模块已装载" : "模块未装载"}</Chip>
        <Chip tone={fuse.usable ? "g" : fuse.reason === "node_unreachable" ? "w" : "b"}>
          网关判定：{fuse.label}
        </Chip>
        {fuse.balance !== undefined && fuse.balance !== null && (
          <Chip tone="i">余额 {fmtInt(fuse.balance)}</Chip>
        )}
      </div>
      {fuse.detail && <p className={fuse.usable ? "hint" : "warnline"}>{fuse.detail}</p>}
      {fuse.error && <p className="warnline">装载错误：{fuse.error}</p>}
      {statusData != null && <CodeBlock value={statusData} />}
      {gateData != null && <CodeBlock value={gateData} />}
    </Section>
  );
}
