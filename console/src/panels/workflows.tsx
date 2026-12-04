import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { Check, TargetsBox, TInput, TSelect } from "../controls";
import { ago, localDate, short } from "../format";
import type { Targets } from "../models";
import { pluginHeader } from "../plugin-header";
import { useConsole } from "../store";
import { Chip, ErrorNote, Field, PanelHead, ResultBox, Section, Table, TextArea } from "../ui";

const WF_OUT_SCOPES = ["message.received", "card.callback", "approval.pending", "approval.decided", "workflow.test"];
const WF_IN_SCOPES = ["message.send", "approval.request"];

interface OutBox {
  title: string;
  payload: unknown;
}

/* 勾选项按固定顺序回报，与后端 scope 列表一致 */
function ScopePicker({
  names,
  value,
  onChange,
}: {
  names: string[];
  value: string[];
  onChange: (value: string[]) => void;
}) {
  return (
    <div className="row" style={{ flexWrap: "wrap", gap: 8 }}>
      {names.map((name) => (
        <Check
          key={name}
          label={name}
          checked={value.indexOf(name) >= 0}
          onChange={(on) => onChange(names.filter((n) => (n === name ? on : value.indexOf(n) >= 0)))}
        />
      ))}
    </div>
  );
}

function auditTable(rows: any[], empty: string) {
  return (
    <Table
      rows={rows}
      empty={empty}
      cols={[
        { label: "时间", render: (a) => localDate(a.ts_ms).slice(5) },
        { label: "方向", render: (a) => <Chip tone={a.direction === "inbound" ? "i" : ""}>{a.direction}</Chip> },
        { label: "动作", render: (a) => a.action },
        { label: "来源", render: (a) => <span className="mono">{a.source}</span> },
        { label: "scope", render: (a) => <span className="mono">{a.scope || "—"}</span> },
        {
          label: "状态码",
          render: (a) => (a.status_code === null || a.status_code === undefined ? "—" : String(a.status_code)),
        },
        {
          label: "结果",
          render: (a) => (
            <Chip tone={a.outcome === "ok" || a.outcome === "created" || a.outcome === "updated" ? "g" : "w"}>
              {a.outcome}
            </Chip>
          ),
        },
        {
          label: "耗时",
          render: (a) => (a.latency_ms === null || a.latency_ms === undefined ? "—" : a.latency_ms + " ms"),
        },
      ]}
    />
  );
}

function isoLocal(d: Date): string {
  const p = (v: number) => (v < 10 ? "0" : "") + v;
  return (
    d.getUTCFullYear() + "-" + p(d.getUTCMonth() + 1) + "-" + p(d.getUTCDate()) + "T" +
    p(d.getUTCHours()) + ":" + p(d.getUTCMinutes()) + ":00Z"
  );
}

export function WorkflowsPanel() {
  const { toast, loadStatus, loadAccount } = useConsole();

  /* —— 出站订阅 —— */
  const [subLabel, setSubLabel] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [subPrivate, setSubPrivate] = useState(false);
  const [subScopes, setSubScopes] = useState<string[]>([
    "message.received",
    "card.callback",
    "approval.pending",
    "approval.decided",
  ]);
  const [subOut, setSubOut] = useState<OutBox | null>(null);
  const [subs, setSubs] = useState<any[] | null>(null);
  const [subsError, setSubsError] = useState<unknown>(null);

  /* —— 入站令牌 —— */
  const [tokLabel, setTokLabel] = useState("");
  const [tokExpiry, setTokExpiry] = useState("3600");
  const [tokScopes, setTokScopes] = useState<string[]>(WF_IN_SCOPES);
  const [tokOut, setTokOut] = useState<OutBox | null>(null);
  const [tokens, setTokens] = useState<any[] | null>(null);
  const [tokensError, setTokensError] = useState<unknown>(null);

  /* —— 触发自检 —— */
  const [wfToken, setWfToken] = useState("");
  const [wfTargets, setWfTargets] = useState<Targets>({ contact_ids: [] });
  const [wfKind, setWfKind] = useState("text");
  const [wfText, setWfText] = useState("");
  const [wfTitle, setWfTitle] = useState("");
  const [wfAction, setWfAction] = useState("");
  const [wfRid, setWfRid] = useState("");
  const [trigOut, setTrigOut] = useState<OutBox | null>(null);

  /* —— 投递 / 审批 / 审计 —— */
  const [deliveries, setDeliveries] = useState<any[] | null>(null);
  const [deliveriesError, setDeliveriesError] = useState<unknown>(null);
  const [approvals, setApprovals] = useState<any[] | null>(null);
  const [approvalsError, setApprovalsError] = useState<unknown>(null);
  const [wfAudit, setWfAudit] = useState<any[] | null>(null);
  const [wfAuditError, setWfAuditError] = useState<unknown>(null);

  /* —— CardDAV —— */
  const [cdUrl, setCdUrl] = useState("");
  const [cdUser, setCdUser] = useState("");
  const [cdPass, setCdPass] = useState("");
  const [cdPrivate, setCdPrivate] = useState(false);
  const [cdFields, setCdFields] = useState("");
  const [cdCfgOut, setCdCfgOut] = useState<OutBox | null>(null);
  const [cdCfgError, setCdCfgError] = useState<unknown>(null);
  const [cdTerm, setCdTerm] = useState("");
  const [cdLimit, setCdLimit] = useState("5");
  const [cdQuery, setCdQuery] = useState<{ meta: string; rows: any[] } | null>(null);
  const [cdQueryError, setCdQueryError] = useState<unknown>(null);
  const [cdRawOut, setCdRawOut] = useState<OutBox | null>(null);
  const [cdAudit, setCdAudit] = useState<any[] | null>(null);
  const [cdAuditError, setCdAuditError] = useState<unknown>(null);

  /* —— CalDAV —— */
  const [calUrl, setCalUrl] = useState("");
  const [calUser, setCalUser] = useState("");
  const [calPass, setCalPass] = useState("");
  const [calPrivate, setCalPrivate] = useState(false);
  const [calCfgOut, setCalCfgOut] = useState<OutBox | null>(null);
  const [calCfgError, setCalCfgError] = useState<unknown>(null);
  const [calAudit, setCalAudit] = useState<any[] | null>(null);
  const [calAuditError, setCalAuditError] = useState<unknown>(null);
  const [fbStart, setFbStart] = useState(() => isoLocal(new Date(Date.now() + 86400000)));
  const [fbEnd, setFbEnd] = useState(() => isoLocal(new Date(Date.now() + 2 * 86400000)));
  const [fbSlot, setFbSlot] = useState("15");
  const [fbMeta, setFbMeta] = useState<string | null>(null);
  const [fbRows, setFbRows] = useState<any[] | null>(null);
  const [fbOut, setFbOut] = useState<OutBox | null>(null);
  const [fbError, setFbError] = useState<unknown>(null);

  /* —— Slack / Discord —— */
  const [sdPlatform, setSdPlatform] = useState("slack");
  const [sdLabel, setSdLabel] = useState("");
  const [sdUrl, setSdUrl] = useState("");
  const [sdPrivate, setSdPrivate] = useState(false);
  const [sdOut, setSdOut] = useState<OutBox | null>(null);
  const [sdList, setSdList] = useState<any[] | null>(null);
  const [sdListError, setSdListError] = useState<unknown>(null);
  const [sdAudit, setSdAudit] = useState<any[] | null>(null);
  const [sdAuditError, setSdAuditError] = useState<unknown>(null);
  const [sdSendId, setSdSendId] = useState("");
  const [sdSendText, setSdSendText] = useState("");
  const [sdSendTitle, setSdSendTitle] = useState("");

  async function refreshSubs() {
    try {
      const r = await call("workflowSubs");
      setSubs(r.subscriptions || []);
      setSubsError(null);
    } catch (e) {
      setSubsError(e);
    }
  }

  async function refreshTokens() {
    try {
      const r = await call("workflowTokens");
      setTokens(r.tokens || []);
      setTokensError(null);
    } catch (e) {
      setTokensError(e);
    }
  }

  async function refreshSd() {
    try {
      const r = await call("slackDiscordWorkspaces");
      setSdList(r.workspaces || []);
      setSdListError(null);
    } catch (e) {
      setSdListError(e);
    }
  }

  async function loadCdConfig() {
    try {
      const r = await call("carddavConfig");
      const c = r.config || {};
      if (!c.configured) {
        setCdFields("FN,ORG,TITLE,TEL,EMAIL,CATEGORIES");
      } else {
        setCdUrl(c.url || "");
        setCdUser(c.username || "");
        setCdPrivate(!!c.allow_private);
        setCdFields((c.field_allowlist || []).join(","));
      }
      setCdCfgError(null);
    } catch (e) {
      setCdCfgError(e);
    }
  }

  async function loadCalConfig() {
    try {
      const r = await call("caldavConfig");
      const c = r.config || {};
      if (c.configured) {
        setCalUrl(c.url || "");
        setCalUser(c.username || "");
        setCalPrivate(!!c.allow_private);
      }
      setCalCfgError(null);
    } catch (e) {
      setCalCfgError(e);
    }
  }

  useEffect(() => {
    refreshSubs();
    refreshTokens();
    loadCdConfig();
    loadCalConfig();
    refreshSd();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function createSub() {
    if (!subUrl.trim()) {
      toast("需要 Webhook URL", "bad");
      return;
    }
    const body: any = { url: subUrl.trim(), allow_private: subPrivate, scopes: subScopes };
    if (subLabel.trim()) body.label = subLabel.trim();
    try {
      const r = await call("workflowSubAdd", { body });
      setSubOut({ title: "订阅已创建：签名密钥只显示这一次", payload: r });
      setSubUrl("");
      setSubLabel("");
      await refreshSubs();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function testSub(s: any) {
    try {
      const r = await call("workflowSubTest", { params: { subscription_id: s.id } });
      setSubOut({ title: "测试投递", payload: r });
      await refreshSubs();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function rotateSub(s: any) {
    if (!window.confirm("旧密钥立即失效，接收端必须同步改为新密钥。确认？")) return;
    try {
      const r = await call("workflowSubPatch", { params: { subscription_id: s.id }, body: { rotate_secret: true } });
      setSubOut({ title: "新签名密钥（只显示这一次）", payload: r });
      await refreshSubs();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function stopSub(s: any) {
    if (!window.confirm("停用后该订阅不再接收事件（记录保留）。确认？")) return;
    try {
      const r = await call("workflowSubDel", { params: { subscription_id: s.id } });
      setSubOut({ title: "已停用", payload: r });
      await refreshSubs();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function createToken() {
    const body: any = { expires_in_seconds: Number(tokExpiry), scopes: tokScopes };
    if (tokLabel.trim()) body.label = tokLabel.trim();
    try {
      const r = await call("workflowTokenAdd", { body });
      setTokOut({ title: "令牌只显示这一次：立即填入流程节点", payload: r });
      setTokLabel("");
      await refreshTokens();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function revokeToken(t: any) {
    if (!window.confirm("撤销后流程节点立即收到 403 token_revoked。确认？")) return;
    try {
      const r = await call("workflowTokenDel", { params: { token_id: t.id } });
      setTokOut({ title: "已撤销", payload: r });
      await refreshTokens();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function sendTrigger() {
    const ids = wfTargets.contact_ids || [];
    if (!ids.length) {
      toast("请选择一个联系人", "bad");
      return;
    }
    const token = wfToken.trim();
    if (!token) {
      toast("请粘贴流程令牌", "bad");
      return;
    }
    const body: any = { contact_id: ids[0], kind: wfKind };
    if (wfKind === "approval") {
      body.title = wfTitle.trim() || "控制台审批自检";
      body.summary = wfText.trim() || "控制台发起的审批自检";
    } else {
      body.text = wfText.trim();
    }
    if (wfRid.trim()) body.request_id = wfRid.trim();
    const actionText = wfAction.trim();
    if (actionText) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(actionText);
      } catch {
        toast("action 不是合法 JSON", "bad");
        return;
      }
      body.action = parsed;
    }
    try {
      const r = await call("workflowTrigger", { body, headers: { "x-ppx-workflow-token": token } });
      setTrigOut({ title: "触发结果", payload: r });
      /* 计量与插件熔断在图章上，触发后同步刷新 */
      await Promise.all([loadAccount().catch(() => undefined), loadStatus().catch(() => undefined)]);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function loadDeliveries() {
    try {
      const r = await call("workflowDeliveries", { query: { limit: 100 } });
      setDeliveries(r.deliveries || []);
      setDeliveriesError(null);
    } catch (e) {
      setDeliveriesError(e);
    }
  }

  async function loadApprovals() {
    try {
      const r = await call("workflowApprovals");
      setApprovals(r.approvals || []);
      setApprovalsError(null);
    } catch (e) {
      setApprovalsError(e);
    }
  }

  async function loadWfAudit() {
    try {
      const r = await call("workflowAudit", { query: { limit: 200 } });
      setWfAudit(r.audit || []);
      setWfAuditError(null);
    } catch (e) {
      setWfAuditError(e);
    }
  }

  async function saveCd() {
    const body: any = {
      url: cdUrl.trim(),
      username: cdUser.trim(),
      allow_private: cdPrivate,
      field_allowlist: cdFields.trim(),
    };
    if (cdPass.trim()) body.password = cdPass;
    try {
      const r = await call("carddavConfigPut", { body });
      setCdCfgOut({ title: "CardDAV 配置", payload: r });
      setCdPass("");
      await loadCdConfig();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function probeCd() {
    try {
      const r = await call("carddavProbe", { body: {} });
      setCdCfgOut({ title: "PROPFIND 探测", payload: r });
      await loadCdConfig();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function auditCd() {
    try {
      const r = await call("carddavAudit", { query: { limit: 200 } });
      setCdAudit(r.audit || []);
      setCdAuditError(null);
    } catch (e) {
      setCdAuditError(e);
    }
  }

  async function queryCd() {
    const term = cdTerm.trim();
    if (!term) {
      toast("需要关键词", "bad");
      return;
    }
    try {
      const r = await call("carddavQuery", { body: { term, limit: Number(cdLimit) } });
      setCdQuery({
        meta: "返回 " + r.returned + " / 扫描 " + r.scanned + "，上限 " + r.cap,
        rows: r.results || [],
      });
      setCdQueryError(null);
      setCdRawOut({ title: "原始响应", payload: r });
    } catch (e) {
      setCdQuery(null);
      setCdQueryError(e);
    }
  }

  async function saveCal() {
    const body: any = { url: calUrl.trim(), username: calUser.trim(), allow_private: calPrivate };
    if (calPass.trim()) body.password = calPass;
    try {
      const r = await call("caldavConfigPut", { body });
      setCalCfgOut({ title: "CalDAV 配置", payload: r });
      setCalPass("");
      await loadCalConfig();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function probeCal() {
    try {
      const r = await call("caldavProbe", { body: {} });
      setCalCfgOut({ title: "PROPFIND 探测", payload: r });
      await loadCalConfig();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function auditCal() {
    try {
      const r = await call("caldavAudit", { query: { limit: 200 } });
      setCalAudit(r.audit || []);
      setCalAuditError(null);
    } catch (e) {
      setCalAuditError(e);
    }
  }

  async function queryFreebusy() {
    try {
      const r = await call("caldavFreebusy", {
        body: { start: fbStart.trim(), end: fbEnd.trim(), slot_minutes: Number(fbSlot) },
      });
      setFbError(null);
      setFbMeta(
        "busy " + r.busy_count + " 段 · free " + r.free_count + " 格 · 保留事件 " + r.events_kept +
          " · 跳过 " + JSON.stringify(r.events_skipped || {}),
      );
      setFbRows((r.busy || []).concat(r.free || []));
      setFbOut({ title: "原始响应", payload: r });
    } catch (e) {
      setFbMeta(null);
      setFbRows(null);
      setFbError(e);
    }
  }

  async function createSd() {
    if (!sdUrl.trim()) {
      toast("需要 Webhook URL", "bad");
      return;
    }
    const body: any = { platform: sdPlatform, webhook_url: sdUrl.trim(), allow_private: sdPrivate };
    if (sdLabel.trim()) body.label = sdLabel.trim();
    try {
      const r = await call("slackWorkspaceAdd", { body });
      setSdOut({ title: "工作区已创建：签名密钥只显示这一次", payload: r });
      setSdUrl("");
      setSdLabel("");
      await refreshSd();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function auditSd() {
    try {
      const r = await call("slackDiscordAudit", { query: { limit: 200 } });
      setSdAudit(r.audit || []);
      setSdAuditError(null);
    } catch (e) {
      setSdAuditError(e);
    }
  }

  async function toggleSd(w: any) {
    try {
      const r = await call("slackWorkspacePatch", { params: { workspace_id: w.id }, body: { active: !w.active } });
      setSdOut({ title: "工作区", payload: r });
      await refreshSd();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function rotateSd(w: any) {
    if (!window.confirm("旧密钥立即失效。确认？")) return;
    try {
      const r = await call("slackWorkspacePatch", { params: { workspace_id: w.id }, body: { rotate_secret: true } });
      setSdOut({ title: "新签名密钥（只显示这一次）", payload: r });
      await refreshSd();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function deleteSd(w: any) {
    if (!window.confirm("删除后该工作区不再收到任何消息。确认？")) return;
    try {
      const r = await call("slackWorkspaceDel", { params: { workspace_id: w.id } });
      setSdOut({ title: "已删除", payload: r });
      await refreshSd();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function sendSd() {
    if (!sdSendId.trim()) {
      toast("需要 workspace id", "bad");
      return;
    }
    if (!sdSendText.trim()) {
      toast("需要正文", "bad");
      return;
    }
    const body: any = { workspace_id: sdSendId.trim(), text: sdSendText };
    if (sdSendTitle.trim()) body.title = sdSendTitle.trim();
    try {
      const r = await call("slackDiscordSend", { body });
      setSdOut({ title: "投递结果", payload: r });
      setSdSendText("");
      await Promise.all([
        refreshSd(),
        loadAccount().catch(() => undefined),
        loadStatus().catch(() => undefined),
      ]);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  return (
    <>
      <PanelHead title="工作流与 DAV" />
      {pluginHeader("workflow", "workflowStatus")}
      {pluginHeader("carddav", "carddavStatus")}
      {pluginHeader("caldav", "caldavStatus")}
      {pluginHeader("slackdiscord", "slackDiscordStatus")}

      <Section title="出站 Webhook 订阅" note="事件推到 Node-RED / Activepieces 的入口；每个订阅独立签名密钥，只发被勾选的 scope">
        <div className="grid2">
          <Field label="名称">
            <TInput value={subLabel} placeholder="例如 Node-RED 生产流" onChange={(e) => setSubLabel(e.target.value)} />
          </Field>
          <Field label="Webhook URL" hint="公网地址必须 HTTPS；169.254.169.254 等元数据地址永远拒绝">
            <TInput
              mono
              value={subUrl}
              placeholder="https://flow.example.com/webhook/ppx"
              onChange={(e) => setSubUrl(e.target.value)}
            />
          </Field>
        </div>
        <div style={{ marginTop: 8 }}>
          <Check label="允许私网/本机地址（仅自建的 HTTPS/HTTP 端点）" checked={subPrivate} onChange={setSubPrivate} />
        </div>
        <div style={{ marginTop: 8 }}>
          <div className="field">
            <span className="field-label">事件 scope</span>
            <ScopePicker names={WF_OUT_SCOPES} value={subScopes} onChange={setSubScopes} />
          </div>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={createSub}>
            创建订阅
          </Button>
          <Button onClick={refreshSubs}>刷新列表</Button>
        </div>
        {subsError ? <ErrorNote error={subsError} /> : null}
        {subs !== null && (
          <Table
            rows={subs}
            empty="（还没有订阅）"
            cols={[
              { label: "id", render: (s) => <span className="mono">{short(s.id, 10, 4)}</span> },
              { label: "名称", render: (s) => s.label },
              { label: "URL", render: (s) => <span className="mono" title={s.url}>{short(s.url, 34, 10)}</span> },
              { label: "scopes", render: (s) => <span className="mono">{(s.scopes || []).join(",")}</span> },
              {
                label: "状态",
                render: (s) =>
                  !s.active ? (
                    <Chip tone="b">已停用</Chip>
                  ) : s.circuit_open ? (
                    <Chip tone="w">熔断中</Chip>
                  ) : (
                    <Chip tone="g">启用</Chip>
                  ),
              },
              { label: "连续失败", render: (s) => <span className="num">{String(s.failures)}</span> },
              { label: "最近成功", render: (s) => (s.last_success_ms ? ago(s.last_success_ms) : "—") },
              {
                label: "最近错误",
                render: (s) => (s.last_error ? <span title={s.last_error}>{String(s.last_error).slice(0, 40)}</span> : "—"),
              },
              {
                label: "操作",
                render: (s) => (
                  <div className="row">
                    <Button size="sm" onClick={() => testSub(s)}>
                      探活
                    </Button>
                    <Button size="sm" onClick={() => rotateSub(s)}>
                      换密钥
                    </Button>
                    {s.active && (
                      <Button size="sm" className="danger" onClick={() => stopSub(s)}>
                        停用
                      </Button>
                    )}
                  </div>
                ),
              },
            ]}
          />
        )}
        {subOut && <ResultBox title={subOut.title} payload={subOut.payload} />}
      </Section>

      <Section title="入站触发令牌" note="流程节点调用 POST /api/v1/workflows/trigger 时携带 X-PPX-Workflow-Token；令牌只显示一次">
        <div className="grid2">
          <Field label="名称">
            <TInput value={tokLabel} placeholder="例如 审批流 / 告警自动化" onChange={(e) => setTokLabel(e.target.value)} />
          </Field>
          <Field label="有效期">
            <TSelect
              label="有效期"
              value={tokExpiry}
              onChange={setTokExpiry}
              options={[
                ["3600", "1 小时"],
                ["86400", "1 天"],
                ["2592000", "30 天"],
                ["7776000", "90 天"],
                ["0", "永不过期"],
              ]}
            />
          </Field>
        </div>
        <div style={{ marginTop: 8 }}>
          <div className="field">
            <span className="field-label">允许的入站 scope</span>
            <ScopePicker names={WF_IN_SCOPES} value={tokScopes} onChange={setTokScopes} />
          </div>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={createToken}>
            生成令牌
          </Button>
          <Button onClick={refreshTokens}>刷新列表</Button>
        </div>
        {tokensError ? <ErrorNote error={tokensError} /> : null}
        {tokens !== null && (
          <Table
            rows={tokens}
            empty="（还没有令牌）"
            cols={[
              { label: "id", render: (t) => <span className="mono">{short(t.id, 10, 4)}</span> },
              { label: "名称", render: (t) => t.label },
              { label: "前缀", render: (t) => <span className="mono">{t.prefix + "…"}</span> },
              { label: "scopes", render: (t) => <span className="mono">{(t.scopes || []).join(",")}</span> },
              {
                label: "状态",
                render: (t) =>
                  t.revoked ? (
                    <Chip tone="b">已撤销</Chip>
                  ) : t.expired ? (
                    <Chip tone="w">已过期</Chip>
                  ) : (
                    <Chip tone="g">有效</Chip>
                  ),
              },
              { label: "过期于", render: (t) => (t.expires_at_ms ? localDate(t.expires_at_ms) : "永不") },
              { label: "最近使用", render: (t) => (t.last_used_at_ms ? ago(t.last_used_at_ms) : "—") },
              {
                label: "操作",
                render: (t) =>
                  t.revoked ? (
                    "—"
                  ) : (
                    <Button size="sm" className="danger" onClick={() => revokeToken(t)}>
                      撤销
                    </Button>
                  ),
              },
            ]}
          />
        )}
        {tokOut && <ResultBox title={tokOut.title} payload={tokOut.payload} />}
      </Section>

      <Section title="触发自检" note="带 action 的请求会被强制转成人工确认卡片，不可能直接执行">
        <Field label="X-PPX-Workflow-Token" hint="控制台不会保存这个值；它只出现在本次请求头里">
          <TInput
            mono
            type="password"
            value={wfToken}
            placeholder="粘贴一条入站令牌（仅用于本次自检，不保存）"
            onChange={(e) => setWfToken(e.target.value)}
          />
        </Field>
        <TargetsBox value={wfTargets} onChange={setWfTargets} explicit />
        <div className="grid2" style={{ marginTop: 8 }}>
          <Field label="模式">
            <TSelect
              label="模式"
              value={wfKind}
              onChange={setWfKind}
              options={[["text", "文本消息"], ["approval", "审批请求（人工确认卡片）"]]}
            />
          </Field>
          <Field label="审批标题">
            <TInput value={wfTitle} placeholder="审批标题（可选）" onChange={(e) => setWfTitle(e.target.value)} />
          </Field>
        </div>
        <div className="grid2" style={{ marginTop: 8 }}>
          <Field label="文本 / summary">
            <TextArea rows={3} value={wfText} placeholder="文本内容；审批模式下作为 summary" onChange={(e) => setWfText(e.target.value)} />
          </Field>
          <Field label="action JSON">
            <TextArea
              rows={3}
              value={wfAction}
              placeholder='可选 action JSON，例如 {"kind":"external.change","target":"crm"}；非空即强制审批'
              onChange={(e) => setWfAction(e.target.value)}
            />
          </Field>
        </div>
        <div style={{ marginTop: 8 }}>
          <Field label="request_id">
            <TInput mono value={wfRid} placeholder="request_id（可选，幂等重放）" onChange={(e) => setWfRid(e.target.value)} />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={sendTrigger}>
            发送触发
          </Button>
        </div>
        {trigOut && <ResultBox title={trigOut.title} payload={trigOut.payload} />}
      </Section>

      <Section title="投递、审批与审计" note="审计只存时间、来源、scope、状态码与耗时，不存 URL、正文或密钥">
        <div className="row">
          <Button size="sm" onClick={loadDeliveries}>
            最近投递
          </Button>
          <Button size="sm" onClick={loadApprovals}>
            审批记录
          </Button>
          <Button size="sm" onClick={loadWfAudit}>
            工作流审计
          </Button>
        </div>
        {deliveriesError ? <ErrorNote error={deliveriesError} /> : null}
        {deliveries !== null && (
          <Table
            rows={deliveries}
            empty="（还没有投递记录）"
            cols={[
              { label: "时间", render: (d) => ago(d.created_at_ms) },
              { label: "事件", render: (d) => <span className="mono">{d.event_type}</span> },
              { label: "订阅", render: (d) => <span className="mono">{short(d.subscription_id, 10, 4)}</span> },
              {
                label: "状态",
                render: (d) => (
                  <Chip tone={d.status === "delivered" ? "g" : d.status === "abandoned" ? "b" : "w"}>{d.status}</Chip>
                ),
              },
              { label: "尝试", render: (d) => String(d.attempts) },
              {
                label: "HTTP",
                render: (d) => (d.last_status_code === null || d.last_status_code === undefined ? "—" : String(d.last_status_code)),
              },
              { label: "错误", render: (d) => d.last_error || "—" },
            ]}
          />
        )}
        {approvalsError ? <ErrorNote error={approvalsError} /> : null}
        {approvals !== null && (
          <Table
            rows={approvals}
            empty="（还没有审批）"
            cols={[
              { label: "时间", render: (a) => ago(a.created_at_ms) },
              { label: "联系人", render: (a) => "#" + a.contact_id },
              { label: "标题", render: (a) => a.title },
              { label: "摘要", render: (a) => <span title={a.summary}>{short(a.summary, 40, 0)}</span> },
              {
                label: "状态",
                render: (a) => (
                  <Chip
                    tone={a.status === "approved" ? "g" : a.status === "rejected" ? "b" : a.status === "pending" ? "w" : ""}
                  >
                    {a.status}
                  </Chip>
                ),
              },
              { label: "含 action", render: (a) => (a.has_action ? <Chip tone="i">是</Chip> : "—") },
              { label: "决定来源", render: (a) => a.decision_source || "—" },
              { label: "过期于", render: (a) => (a.expires_at_ms ? localDate(a.expires_at_ms) : "—") },
            ]}
          />
        )}
        {wfAuditError ? <ErrorNote error={wfAuditError} /> : null}
        {wfAudit !== null && auditTable(wfAudit, "（还没有工作流审计）")}
      </Section>

      <Section title="CardDAV 通讯录" note="只按关键词现场查询，绝不整本缓存；返回字段受白名单限制，NOTE/ADR/BDAY 永远剥离">
        <div className="grid2">
          <Field label="通讯录 URL">
            <TInput
              mono
              value={cdUrl}
              placeholder="https://cloud.example.com/remote.php/dav/addressbooks/users/team/"
              onChange={(e) => setCdUrl(e.target.value)}
            />
          </Field>
          <Field label="用户名">
            <TInput mono value={cdUser} placeholder="用户名" onChange={(e) => setCdUser(e.target.value)} />
          </Field>
        </div>
        <div className="grid2" style={{ marginTop: 8 }}>
          <Field label="密码">
            <TInput
              mono
              type="password"
              value={cdPass}
              placeholder="留空表示不修改已保存的密码"
              onChange={(e) => setCdPass(e.target.value)}
            />
          </Field>
          <Field label="字段白名单" hint="逗号分隔；FORBIDDEN 字段（NOTE/ADR/BDAY 等）会被服务端拒绝">
            <TInput
              mono
              value={cdFields}
              placeholder="FN,ORG,TITLE,TEL,EMAIL,CATEGORIES"
              onChange={(e) => setCdFields(e.target.value)}
            />
          </Field>
        </div>
        <div style={{ marginTop: 8 }}>
          <Check label="允许私网/本机地址" checked={cdPrivate} onChange={setCdPrivate} />
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={saveCd}>
            保存配置
          </Button>
          <Button onClick={probeCd}>连通性探测</Button>
          <Button size="sm" onClick={auditCd}>
            审计
          </Button>
        </div>
        {cdCfgOut && <ResultBox title={cdCfgOut.title} payload={cdCfgOut.payload} />}
        {cdCfgError ? <ErrorNote error={cdCfgError} /> : null}
        {cdAuditError ? <ErrorNote error={cdAuditError} /> : null}
        {cdAudit !== null && auditTable(cdAudit, "（还没有 CardDAV 审计）")}
        <h4 className="sub">按关键词查询</h4>
        <div className="row">
          <TInput value={cdTerm} placeholder="按姓名、组织、标签或工作联系方式搜索" onChange={(e) => setCdTerm(e.target.value)} />
          <div style={{ width: 120 }}>
            <TSelect
              label="条数"
              value={cdLimit}
              onChange={setCdLimit}
              options={[["5", "5 条（上限）"], ["3", "3 条"], ["1", "1 条"]]}
            />
          </div>
          <Button size="sm" variant="filled" onClick={queryCd}>
            查询
          </Button>
        </div>
        {cdQueryError ? <ErrorNote error={cdQueryError} /> : null}
        {cdQuery !== null && (
          <>
            <p className="hint">{cdQuery.meta}</p>
            <Table
              rows={cdQuery.rows}
              empty="（没有匹配，或白名单只剩 FN）"
              cols={[
                { label: "姓名", render: (c) => c.display_name },
                {
                  label: "字段",
                  render: (c) => (
                    <div>
                      {(c.fields || []).map((f: any, i: number) => (
                        <div key={i} className="mono">
                          {f.k}：{f.v}
                        </div>
                      ))}
                    </div>
                  ),
                },
                { label: "标签", render: (c) => ((c.tags || []).length ? c.tags.join(" / ") : "—") },
              ]}
            />
          </>
        )}
        {cdRawOut && <ResultBox title={cdRawOut.title} payload={cdRawOut.payload} />}
      </Section>

      <Section title="CalDAV 日历" note="只取时间窗内的忙闲区间；SUMMARY/DESCRIPTION/LOCATION/ATTENDEE 在解析时即丢弃，返回体里没有标题">
        <div className="grid2">
          <Field label="日历 URL">
            <TInput
              mono
              value={calUrl}
              placeholder="https://cloud.example.com/remote.php/dav/calendars/team/"
              onChange={(e) => setCalUrl(e.target.value)}
            />
          </Field>
          <Field label="用户名">
            <TInput mono value={calUser} placeholder="用户名" onChange={(e) => setCalUser(e.target.value)} />
          </Field>
        </div>
        <div className="grid2" style={{ marginTop: 8 }}>
          <Field label="密码">
            <TInput
              mono
              type="password"
              value={calPass}
              placeholder="留空表示不修改已保存的密码"
              onChange={(e) => setCalPass(e.target.value)}
            />
          </Field>
        </div>
        <div style={{ marginTop: 8 }}>
          <Check label="允许私网/本机地址" checked={calPrivate} onChange={setCalPrivate} />
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={saveCal}>
            保存配置
          </Button>
          <Button onClick={probeCal}>连通性探测</Button>
          <Button size="sm" onClick={auditCal}>
            审计
          </Button>
        </div>
        {calCfgOut && <ResultBox title={calCfgOut.title} payload={calCfgOut.payload} />}
        {calCfgError ? <ErrorNote error={calCfgError} /> : null}
        {calAuditError ? <ErrorNote error={calAuditError} /> : null}
        {calAudit !== null && auditTable(calAudit, "（还没有 CalDAV 审计）")}
        <h4 className="sub">忙闲查询</h4>
        <div className="grid2">
          <Field label="开始（ISO-8601 UTC）">
            <TInput mono value={fbStart} placeholder="2026-11-27T00:00:00Z" onChange={(e) => setFbStart(e.target.value)} />
          </Field>
          <Field label="结束" hint="窗口最多 31 天">
            <TInput mono value={fbEnd} placeholder="2026-11-28T00:00:00Z" onChange={(e) => setFbEnd(e.target.value)} />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <div style={{ width: 120 }}>
            <TSelect
              label="粒度"
              value={fbSlot}
              onChange={setFbSlot}
              options={[["15", "15 分钟"], ["30", "30 分钟"], ["60", "60 分钟"]]}
            />
          </div>
          <Button size="sm" variant="filled" onClick={queryFreebusy}>
            查询忙闲
          </Button>
        </div>
        {fbError ? <ErrorNote error={fbError} /> : null}
        {fbMeta !== null && <p className="hint">{fbMeta}</p>}
        {fbRows !== null && (
          <Table
            rows={fbRows}
            empty="（窗口内没有忙闲数据）"
            cols={[
              { label: "区间", render: (s) => s.label },
              { label: "开始", render: (s) => <span className="mono">{s.start}</span> },
              { label: "结束", render: (s) => <span className="mono">{s.end}</span> },
            ]}
          />
        )}
        {fbOut && <ResultBox title={fbOut.title} payload={fbOut.payload} />}
      </Section>

      <Section title="Slack / Discord 出站桥" note="每个工作区一个 incoming webhook；URL 与签名密钥落盘即密封，控制台只显示主机名，正文不落库">
        <div className="grid2">
          <Field label="平台">
            <TSelect
              label="平台"
              value={sdPlatform}
              onChange={setSdPlatform}
              options={[["slack", "Slack"], ["discord", "Discord"]]}
            />
          </Field>
          <Field label="名称">
            <TInput value={sdLabel} placeholder="例如 运维告警频道" onChange={(e) => setSdLabel(e.target.value)} />
          </Field>
        </div>
        <div style={{ marginTop: 8 }}>
          <Field label="Incoming Webhook URL" hint="公网必须是 Slack/Discord 官方主机；URL 本身是凭据，保存后不再回显">
            <TInput
              mono
              type="password"
              value={sdUrl}
              placeholder="https://hooks.slack.com/services/…"
              onChange={(e) => setSdUrl(e.target.value)}
            />
          </Field>
        </div>
        <div style={{ marginTop: 8 }}>
          <Check label="允许本机回环接收端（仅离线测试）" checked={sdPrivate} onChange={setSdPrivate} />
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={createSd}>
            创建工作区
          </Button>
          <Button onClick={refreshSd}>刷新列表</Button>
          <Button size="sm" onClick={auditSd}>
            审计
          </Button>
        </div>
        {sdListError ? <ErrorNote error={sdListError} /> : null}
        {sdList !== null && (
          <Table
            rows={sdList}
            empty="（还没有工作区）"
            cols={[
              { label: "id", render: (w) => <span className="mono">{short(w.id, 10, 4)}</span> },
              { label: "名称", render: (w) => w.label },
              { label: "平台", render: (w) => w.platform },
              { label: "主机", render: (w) => <span className="mono">{w.url_host}</span> },
              { label: "状态", render: (w) => (w.active ? <Chip tone="g">启用</Chip> : <Chip tone="b">已停用</Chip>) },
              { label: "密钥", render: (w) => (w.secret_set ? <Chip tone="i">已设置</Chip> : <Chip tone="w">缺失</Chip>) },
              {
                label: "最近投递",
                render: (w) =>
                  !w.last_delivery_ms ? (
                    "—"
                  ) : (
                    <span title={w.last_error || ""}>
                      {ago(w.last_delivery_ms) + (w.last_status_code ? " · HTTP " + w.last_status_code : "")}
                    </span>
                  ),
              },
              {
                label: "操作",
                render: (w) => (
                  <div className="row">
                    <Button size="sm" onClick={() => toggleSd(w)}>
                      {w.active ? "停用" : "启用"}
                    </Button>
                    <Button size="sm" onClick={() => rotateSd(w)}>
                      换密钥
                    </Button>
                    <Button size="sm" className="danger" onClick={() => deleteSd(w)}>
                      删除
                    </Button>
                  </div>
                ),
              },
            ]}
          />
        )}
        {sdAuditError ? <ErrorNote error={sdAuditError} /> : null}
        {sdAudit !== null && (
          <Table
            rows={sdAudit}
            empty="（还没有桥接审计）"
            cols={[
              { label: "时间", render: (a) => ago(a.created_at_ms) },
              { label: "工作区", render: (a) => <span className="mono">{short(a.workspace_id, 10, 4)}</span> },
              { label: "动作", render: (a) => a.action },
              { label: "结果", render: (a) => a.outcome },
              {
                label: "HTTP",
                render: (a) => (a.status_code === null || a.status_code === undefined ? "—" : String(a.status_code)),
              },
            ]}
          />
        )}
        <h4 className="sub">发送一条消息</h4>
        <div className="grid2">
          <Field label="workspace id">
            <TInput mono value={sdSendId} placeholder="workspace id（从下方列表复制）" onChange={(e) => setSdSendId(e.target.value)} />
          </Field>
          <Field label="标题">
            <TInput value={sdSendTitle} placeholder="标题（可选）" onChange={(e) => setSdSendTitle(e.target.value)} />
          </Field>
        </div>
        <div style={{ marginTop: 8 }}>
          <Field label="正文" hint="最多 2000 字；明文只存在本次请求与出站 HTTP 中">
            <TextArea
              rows={2}
              value={sdSendText}
              placeholder="发送到 Slack/Discord 的文本；服务端不保存"
              onChange={(e) => setSdSendText(e.target.value)}
            />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={sendSd}>
            发送
          </Button>
        </div>
        {sdOut && <ResultBox title={sdOut.title} payload={sdOut.payload} />}
      </Section>
    </>
  );
}
