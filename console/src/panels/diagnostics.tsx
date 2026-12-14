import { useEffect, useState, type ReactNode } from "react";
import { call } from "../api";
import { bytes, dump, fmtInt } from "../format";
import { tables } from "../tables";
import { Chip, ErrorNote, KV, PanelHead, Section, Stat, Table } from "../ui";

/* 未预期的标量字段照原样列出，服务端加了字段时控制台不会看不见。 */
function restPairs(obj: any, known: string[]): [ReactNode, ReactNode][] {
  const pairs: [ReactNode, ReactNode][] = [];
  for (const key in obj) {
    if (known.indexOf(key) >= 0) continue;
    const v = obj[key];
    if (v === null || typeof v === "number" || typeof v === "string" || typeof v === "boolean") {
      pairs.push([key, String(v)]);
    } else {
      pairs.push([key, <pre className="code">{dump(v)}</pre>]);
    }
  }
  return pairs;
}

export function DiagnosticsPanel() {
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState<unknown>(null);

  async function load() {
    try {
      const r = await call("diagnostics");
      setData(r);
      setError(null);
      return r;
    } catch (e) {
      setError(e);
      return null;
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const integ = (data && data.integrity) || {};
  const bridge = (data && data.bridge) || {};
  const cfg = (data && data.config) || {};
  const plugins = cfg.plugins || {};
  const warns: string[] = cfg.warnings || [];
  const rows: [string, unknown][] = Object.keys(integ.rows || {}).map((k) => [k, integ.rows[k]]);

  const bridgePairs: [ReactNode, ReactNode][] = [
    ["connected", bridge.connected ? <Chip tone="g">在线</Chip> : <Chip tone="b">离线</Chip>],
    ["ws_url", <span className="mono">{bridge.ws_url || cfg.node_ws_url || "—"}</span>],
    ["user_id", <span className="mono">{bridge.user_id || "—"}</span>],
    ["contact_address", <span className="mono">{bridge.contact_address || "—"}</span>],
    ["pending_commands", String(bridge.pending_commands === undefined ? "—" : bridge.pending_commands)],
    ...restPairs(bridge, ["connected", "ws_url", "user_id", "contact_address", "pending_commands"]),
  ];

  const cfgPairs: [ReactNode, ReactNode][] = [
    ["监听", (cfg.gateway_host || "") + ":" + (cfg.gateway_port || "")],
    ["node_ws_url", <span className="mono">{cfg.node_ws_url || "—"}</span>],
    ["public_base_url", <span className="mono">{cfg.public_base_url || "—"}</span>],
    [
      "零 IP 留存隐私模式",
      <Chip tone={cfg.privacy_no_ip_log ? "g" : "w"}>
        {cfg.privacy_no_ip_log ? "已启用（访问者 IP 已抹除）" : "已停用（保留真实 IP）"}
      </Chip>,
    ],
    [
      "插件开关",
      <span className="row">
        {Object.keys(plugins).map((k) => (
          <Chip key={k} tone={plugins[k] ? "g" : "w"}>
            {k + " " + (plugins[k] ? "开" : "关")}
          </Chip>
        ))}
      </span>,
    ],
    ["outbox", JSON.stringify((data && data.outbox) || {})],
  ];

  return (
    <>
      <PanelHead title="诊断" note="数据库完整性 · 节点桥 · 生效配置 · 告警 · 路由覆盖" />

      <Section title="数据库" note="integrity_report：只读 PRAGMA 与计数，不查行">
        {error ? <ErrorNote error={error} /> : null}
        {data && (
          <>
            <div className="stat-grid">
              <Stat label="库大小" value={bytes(integ.db_bytes)} sub={integ.journal_mode || undefined} />
              <Stat label="schema" value={String(integ.schema_version)} sub="PRAGMA user_version" />
              <Stat label="WAL 未落盘" value={fmtInt(integ.wal_uncheckpointed_frames)} sub="帧" />
              <Stat label="checkpoint 忙" value={integ.wal_checkpoint_busy ? "是" : "否"} />
            </div>
            <Table
              rows={rows}
              cols={[
                { label: "表", render: (e) => <span className="mono">{e[0]}</span> },
                { label: "行数", num: true, render: (e) => fmtInt(e[1]) },
              ]}
            />
          </>
        )}
      </Section>

      <Section title="节点桥" note="bridge.state()：连接、待发命令与统计">
        {data && <KV pairs={bridgePairs} />}
      </Section>

      <Section title="生效配置" note="只显示可公开的部分；密钥与令牌永不返回">
        {data && <KV pairs={cfgPairs} />}
      </Section>

      <Section title="告警" note="config.warnings：安装期就能发现但不至于拒绝启动的问题">
        {data ? (
          warns.length ? (
            warns.map((w, i) => (
              <div key={i} className="warnline">
                · {w}
              </div>
            ))
          ) : (
            <p className="hint">✓ 没有配置告警</p>
          )
        ) : null}
      </Section>

      <Section title="路由覆盖" note="控制台 API 表与服务端注册表的对照（本地计算）">
        <p className="hint">
          共声明 {Object.keys(tables.API).length}{" "}
          个调用点；服务端注册表由 main.py 自检比对（页面无法跨进程读取，此处只做本地一致性显示）。
        </p>
      </Section>
    </>
  );
}
