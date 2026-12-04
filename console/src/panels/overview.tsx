import { Button, Glass } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { ago, cr, fmtInt, lab, localDate } from "../format";
import { useConsole } from "../store";
import {
  Chip,
  Diagnostics,
  InviteLinkRow,
  KV,
  PanelHead,
  QrImage,
  Section,
  Stat,
  Table,
  linkTo,
} from "../ui";

export function Overview() {
  const { state, toast, loadStatus, loadAccount, loadChannels } = useConsole();
  const [qrSvg, setQrSvg] = useState("");
  const [qrError, setQrError] = useState("");
  const [audit, setAudit] = useState<any[] | null>(null);
  const [registry, setRegistry] = useState<any[] | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    loadChannels().catch(() => undefined);
    loadAccount().catch(() => undefined);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const status = state.status || {};
  const service = status.service || {};
  const node = status.node || {};
  const outbox = status.outbox || {};
  const counts = status.counts || {};
  const account = state.account || {};
  const summary = (state.account && state.account.summary) || {};
  const meters = state.meters || {};
  const channels = state.channels || [];
  const plugins = state.plugins || [];

  async function refreshAll() {
    setBusy(true);
    try {
      await loadStatus();
      await loadAccount();
      await loadChannels(true);
    } catch (e) {
      toast(errorMessage(e), "bad");
    } finally {
      setBusy(false);
    }
  }

  async function readRegistry() {
    try {
      const r = await call("plugins");
      setRegistry(r.plugins || []);
      toast("插件注册表已刷新", "good");
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function readAudit() {
    try {
      const r = await call("inviteAudit", { query: { limit: 50 } });
      setAudit(r.entries || []);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function makeQr() {
    try {
      const r = await call("inviteLink", { body: { kind: "service_account" } });
      setQrSvg(r.qr_svg || "");
      setQrError(r.qr_error || "");
      toast("二维码已生成", "good");
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  return (
    <>
      <PanelHead title="总览" note="运行状态 · 零知识频道 · 连接健康" />

      <Glass className="hero-glass" style={{ borderRadius: 26, marginBottom: 14 }}>
        <div className="hero-top">
          <span className="brand-mark">PX</span>
          <div>
            <h2 className="hero-title">{service.display_name || "POPOPX 服务号"}</h2>
            <div className="hero-sub">
              <span className="mono">{service.service_id || "—"}</span> · 网关 {status.version || "—"}
            </div>
          </div>
          <span className="grow" />
          <Chip tone={node.connected ? "g" : "b"}>{node.connected ? "节点在线" : "节点离线"}</Chip>
          <Chip tone={account.status === "ONLINE" ? "g" : account.status === "SUSPENDED" ? "b" : "w"}>
            {lab("billing_status", account.status || "ONLINE")}
          </Chip>
          <Button size="sm" loading={busy} onClick={refreshAll}>
            刷新状态
          </Button>
        </div>
        <div className="hero-grid">
          <Stat label="算力余额" value={fmtInt(account.balance)} sub={cr(account.balance)} />
          <Stat label="联系人" value={fmtInt(counts.contacts)} sub={"会话 " + fmtInt(counts.eco_sessions)} />
          <Stat label="频道" value={fmtInt(counts.channels)} sub={"ZK 信封 " + (channels.length ? channels.length + " 路" : "待装载")} />
          <Stat
            label="出站队列"
            value={fmtInt(outbox.queued)}
            sub={outbox.failed ? "失败 " + fmtInt(outbox.failed) : "无失败"}
          />
        </div>
      </Glass>

      <div className="panel-grid" style={{ marginBottom: 14 }}>
        <Section
          title="零知识频道状态"
          note="ZK 信封密钥的 epoch 轮换与连接健康；identity_sec 永不离开网关"
          actions={
            <Button size="sm" onClick={() => loadChannels(true).catch((e) => toast(errorMessage(e), "bad"))}>
              读取频道
            </Button>
          }
        >
          {!channels.length && <p className="hint">还没有频道：到「频道与密钥轮换」创建，导入只创建 epoch 1。</p>}
          <div className="epoch-list">
            {channels.map((ch) => {
              const healthy = !!(ch.relay && ch.invite_link);
              const score = (ch.relay ? 60 : 20) + (ch.invite_link ? 40 : 0);
              return (
                <div className="epoch-row" key={ch.channel_id}>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div className="plugin-name">{ch.title || ch.channel_id}</div>
                    <div className="plugin-meta mono">{ch.channel_id}</div>
                  </div>
                  <Chip tone="i">Epoch {ch.current_epoch === undefined ? "—" : ch.current_epoch}</Chip>
                  <Chip tone={healthy ? "g" : "w"}>{healthy ? "连接健康" : ch.relay ? "缺邀请链接" : "缺 relay"}</Chip>
                  <span className="hint">{ch.rotated_at_ms ? "上次轮换 " + ago(ch.rotated_at_ms) : "从未轮换"}</span>
                  <span className="health-bar" style={{ width: 120 }} title={"健康度 " + score + "%"}>
                    <span className="health-fill" style={{ width: score + "%" }} />
                  </span>
                </div>
              );
            })}
          </div>
          <div className="row">
            <Chip tone={node.connected ? "g" : "b"}>
              <i className={"dot " + (node.connected ? "g" : "b")} /> ws {node.connected ? "已连接" : "离线"}
            </Chip>
            <Chip tone={outbox.failed ? "w" : "g"}>
              待发送 {fmtInt(outbox.queued)} · 失败 {fmtInt(outbox.failed)}
            </Chip>
            <Chip tone="i">POPX-CP 计费 · 默认开箱即用</Chip>
          </div>
        </Section>

        <Section title="节点链路" note="与本机 SimpleX 节点的 ws 通道">
          <KV
            pairs={[
              ["连接", <Chip tone={node.connected ? "g" : "b"}>{node.connected ? "在线" : "离线"}</Chip>],
              ["ws_url", <span className="mono">{node.ws_url || "—"}</span>],
              ["user_id", String(node.user_id === undefined ? "—" : node.user_id)],
              ["contact_address", node.contact_address ? <span className="hint">已隐藏，见服务号「高级诊断」</span> : "—"],
              ["pending_commands", String(node.pending_commands === undefined ? "—" : node.pending_commands)],
            ]}
          />
        </Section>
      </div>

      <div className="panel-grid" style={{ marginBottom: 14 }}>
        <Section title="服务号" note="网关的身份与对外地址">
          <KV
            pairs={[
              ["service_id", <span className="mono">{service.service_id || "—"}</span>],
              ["显示名", service.display_name || "—"],
              [
                "对外地址",
                service.public_base_url ? (
                  <a className="mono" href={service.public_base_url} target="_blank" rel="noopener noreferrer">
                    {service.public_base_url}
                  </a>
                ) : (
                  "—"
                ),
              ],
              [
                "邀请链接",
                service.contact_link ? (
                  <InviteLinkRow text={service.contact_link} />
                ) : (
                  <Chip tone="w">{service.contact_link_error || "尚未生成"}</Chip>
                ),
              ],
              [
                "订阅二维码",
                <div className="row">
                  <Button size="sm" onClick={makeQr}>
                    生成二维码
                  </Button>
                  {service.contact_link && <InviteLinkRow text={service.contact_link} />}
                </div>,
              ],
              ["网关版本", status.version || "—"],
              ["节点 ws", <span className="mono">{node.ws_url || "—"}</span>],
            ]}
          />
          {qrSvg && <QrImage svg={qrSvg} alt="服务号名片二维码" />}
          {qrError && <p className="warnline">二维码不可用：{qrError}</p>}
          <Diagnostics label="高级诊断：查看原始协议地址">
            <p className="hint">原始地址含中继服务器域名，仅供运维排查；对外请使用上方邀请链接。</p>
            <code className="mono">{service.contact_address || "尚未申请"}</code>
          </Diagnostics>
          {!service.contact_address && (
            <p className="warnline">还没有可扫描的联系人地址：到「服务号与节点」申请一个。</p>
          )}
          {service.contact_address && !service.contact_link && (
            <p className="warnline">邀请链接尚未生成：{service.contact_link_error || "未知原因"}</p>
          )}
        </Section>

        <Section title="算力" note="POPX-CP：兑换即入账；开启准入后耗尽即熔断插件">
          <div className="stat-grid">
            <Stat label="余额" value={fmtInt(account.balance)} sub={cr(account.balance)} />
            <Stat label="累计兑换" value={fmtInt(account.lifetime_granted)} sub="lifetime_granted" />
            <Stat label="累计消耗" value={fmtInt(account.lifetime_spent)} sub="lifetime_spent" />
            <Stat label="流水行数" value={fmtInt(summary.ledger_rows)} sub="billing_ledger" />
          </div>
          <KV
            pairs={[
              [
                "账户状态",
                <Chip tone={account.status === "ONLINE" ? "g" : account.status === "SUSPENDED" ? "b" : "w"}>
                  {lab("billing_status", account.status || "ONLINE")}
                </Chip>,
              ],
              ["可否计费", account.is_chargeable ? "可" : "否"],
              [
                "计量价目",
                <span className="row">
                  {Object.keys(meters)
                    .sort()
                    .map((k) => (
                      <Chip key={k}>
                        {k} {meters[k]}
                      </Chip>
                    ))}
                </span>,
              ],
              ["对账", summary.ledger_balanced === false ? <Chip tone="b">余额与流水不平，见诊断</Chip> : "balance == granted − spent"],
            ]}
          />
        </Section>
      </div>

      <div className="panel-grid" style={{ marginBottom: 14 }}>
        <Section title="触达与存储" note="各表行数取自 GET /api/v1/status 的 counts">
          <div className="stat-grid">
            <Stat label="联系人" value={fmtInt(counts.contacts)} sub={"会话 " + fmtInt(counts.eco_sessions)} />
            <Stat label="卡片" value={fmtInt(counts.cards)} sub={"按钮 " + fmtInt(counts.card_actions)} />
            <Stat label="频道" value={fmtInt(counts.channels)} sub={"成员 " + fmtInt(counts.channel_members)} />
            <Stat label="回调" value={fmtInt(counts.callbacks)} sub="未匹配见「回调」" />
            <Stat
              label="待发送"
              value={fmtInt(outbox.queued)}
              sub={outbox.oldest_queued_ms ? "最早 " + ago(outbox.oldest_queued_ms) : "队列为空"}
            />
            <Stat label="失败" value={fmtInt(outbox.failed)} sub={"abandoned " + fmtInt(outbox.abandoned)} />
          </div>
        </Section>

        <Section
          title="插件"
          note="九个插件的装载、开关与熔断状态"
          actions={
            <Button size="sm" onClick={readRegistry}>
              重新读取插件注册表
            </Button>
          }
        >
          <div className="row">
            {(registry || plugins).map((p) => {
              const gate = p.gate || {};
              const tone = !p.available ? "b" : gate.ok ? "g" : "w";
              const label = (p.plugin_id || "?") + "：" + (!p.available ? "未装载" : gate.ok ? "可用" : "停止");
              return (
                <Chip key={p.plugin_id} tone={tone}>
                  {label}
                </Chip>
              );
            })}
            {!plugins.length && <span className="hint">注册表为空：插件都没有装载。</span>}
          </div>
          <p className="hint">「停止」可能是运营关闭，也可能是算力熔断；插件控制台会分别显示原因。</p>
          <div className="row">{linkTo("home", "在浏览器打开服务号首页", {}, { className: "mono" })}</div>
        </Section>
      </div>

      <Section
        title="邀请链接审计"
        note="只保留脱敏前缀与生成时间，不保存密文或明文地址"
        actions={
          <Button size="sm" onClick={readAudit}>
            读取最近 50 条
          </Button>
        }
      >
        {audit === null ? (
          <p className="hint">尚未读取。</p>
        ) : (
          <Table
            rows={audit}
            empty="（尚无生成记录）"
            cols={[
              {
                label: "时间",
                render: (e) => (
                  <span className="num" title={localDate(e.created_at_ms)}>
                    {ago(e.created_at_ms)}
                  </span>
                ),
              },
              { label: "类型", render: (e) => (e.kind === "channel" ? "频道订阅" : "服务号名片") },
              { label: "对象", render: (e) => <span className="mono">{e.subject_id}</span> },
              { label: "脱敏前缀", render: (e) => <span className="mono">{String(e.code_prefix || "") + "…"}</span> },
            ]}
          />
        )}
      </Section>
    </>
  );
}
