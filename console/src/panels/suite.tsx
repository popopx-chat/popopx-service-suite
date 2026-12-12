import { Button } from "glisse";
import { useEffect, useState, type ReactNode } from "react";
import { call } from "../api";
import { TInput } from "../controls";
import { ago, fmtInt, short } from "../format";
import { apiSpec } from "../tables";
import { Chip, ErrorNote, Field, PanelHead, ResultBox, Section, Stat, Table, TextArea } from "../ui";

/* Service Suite 2.0 操作中心：身份 / 市场 / 订阅 / 权益 / 计量 / 安全通道 /
 * 集成 / 隐私与审计，八个视图。所有写操作走管理令牌；控制台从不接触派生
 * 通道密钥原文，只显示指纹。金额一律整数最小单位（POPX-CP），页面不做法币
 * 承诺。离线可用：这些面板不依赖节点在线。 */

const TABS: { k: string; n: string }[] = [
  { k: "identity", n: "服务身份" },
  { k: "market", n: "服务市场" },
  { k: "subs", n: "订阅" },
  { k: "ent", n: "权益" },
  { k: "meter", n: "计量结算" },
  { k: "channel", n: "安全通道" },
  { k: "integrate", n: "集成适配" },
  { k: "privacy", n: "隐私与审计" },
];

function parseJson(text: string, fallback: unknown = {}): unknown {
  const body = text.trim();
  if (!body) return fallback;
  return JSON.parse(body);
}

type OutItem = { title: string; payload: unknown };

function ActionBlock({
  title,
  hint,
  body,
  bodyLabel = "请求体（JSON）",
  onRun,
}: {
  title: string;
  hint?: string;
  body: string;
  bodyLabel?: string;
  onRun: (raw: string) => Promise<unknown>;
}) {
  const [text, setText] = useState(body);
  const [busy, setBusy] = useState(false);
  return (
    <div className="item" style={{ display: "grid", gap: 8 }}>
      <strong style={{ fontSize: 13 }}>{title}</strong>
      {hint ? <span className="field-hint">{hint}</span> : null}
      <TextArea rows={body.split("\n").length + 1} className="mono" value={text}
        onChange={(e) => setText(e.target.value)} aria-label={bodyLabel} />
      <div>
        <Button
          size="sm"
          onClick={async () => {
            setBusy(true);
            try {
              await onRun(text);
            } finally {
              setBusy(false);
            }
          }}
          disabled={busy}
        >
          {busy ? "执行中…" : "执行"}
        </Button>
      </div>
    </div>
  );
}

export function SuitePanel() {
  const [tab, setTab] = useState("identity");
  const [error, setError] = useState<unknown>(null);
  const [out, setOut] = useState<OutItem[]>([]);

  async function act(name: string, fn: () => Promise<unknown>) {
    setError(null);
    try {
      const payload = await fn();
      setOut((prev) => [{ title: name, payload }, ...prev].slice(0, 12));
      return payload;
    } catch (e) {
      setError(e);
      return null;
    }
  }

  /* —— 总览 —— */
  const [overview, setOverview] = useState<any>(null);
  async function loadOverview() {
    const r: any = await act("套件总览", () => call("suiteOverview"));
    if (r) setOverview(r);
    return r;
  }
  useEffect(() => {
    loadOverview();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  /* —— 身份 —— */
  const [services, setServices] = useState<any[]>([]);
  const [identityEvents, setIdentityEvents] = useState<any[]>([]);
  const [serviceId, setServiceId] = useState("chat.popopx");
  const [keys, setKeys] = useState<any[]>([]);
  const [serviceCard, setServiceCard] = useState<any>(null);

  async function loadIdentity() {
    const r: any = await act("服务身份列表", () => call("suiteServices", { query: { limit: 100 } }));
    if (r) setServices(r.services || []);
    const ev: any = await act("身份审计事件", () => call("suiteIdentityEvents", { query: { limit: 15 } }));
    if (ev) setIdentityEvents(ev.events || []);
  }
  useEffect(() => {
    if (tab === "identity" && !services.length) loadIdentity();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab]);

  async function loadKeys() {
    const r: any = await act("服务密钥", () => call("suiteServiceKeys", { params: { service_id: serviceId } }));
    if (r) setKeys(r.keys || []);
  }
  async function loadCard() {
    const r: any = await act("公开身份卡", () => call("suiteServiceCard", { params: { service_id: serviceId } }));
    if (r) setServiceCard(r.service);
  }

  /* —— 市场 —— */
  const [packages, setPackages] = useState<any[]>([]);
  const [directory, setDirectory] = useState<any[]>([]);
  const [packageId, setPackageId] = useState("");
  const [packageEvents, setPackageEvents] = useState<any[]>([]);

  async function loadMarket() {
    const r: any = await act("包列表", () => call("suitePackages", { query: { limit: 100 } }));
    if (r) setPackages(r.packages || []);
    const d: any = await act("公开市场目录", () => call("suiteDirectory"));
    if (d) setDirectory(d.directory || []);
  }
  useEffect(() => {
    if (tab === "market" && !packages.length) loadMarket();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab]);

  /* —— 订阅 —— */
  const [plans, setPlans] = useState<any[]>([]);
  const [subs, setSubs] = useState<any[]>([]);
  const [subscriptionId, setSubscriptionId] = useState("");
  const [subEvents, setSubEvents] = useState<any[]>([]);

  async function loadSubs() {
    const r: any = await act("套餐", () => call("suitePlans"));
    if (r) setPlans(r.plans || []);
    const s: any = await act("订阅列表", () => call("suiteSubscriptions", { query: { limit: 100 } }));
    if (s) setSubs(s.subscriptions || []);
  }
  useEffect(() => {
    if (tab === "subs" && !plans.length) loadSubs();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab]);

  async function loadSubEvents() {
    const r: any = await act("订阅事件", () => call("suiteSubscriptionEvents", {
      params: { subscription_id: subscriptionId }, query: { limit: 50 } }));
    if (r) setSubEvents(r.events || []);
  }

  /* —— 权益 —— */
  const [entitlements, setEntitlements] = useState<any[]>([]);
  const [entitlementId, setEntitlementId] = useState("");

  async function loadEntitlements() {
    const r: any = await act("权益列表", () => call("suiteEntitlements", { query: { limit: 100 } }));
    if (r) setEntitlements(r.entitlements || []);
  }
  useEffect(() => {
    if (tab === "ent" && !entitlements.length) loadEntitlements();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab]);

  /* —— 计量 —— */
  const [prices, setPrices] = useState<any[]>([]);
  const [summary, setSummary] = useState<any>(null);
  const [reservationId, setReservationId] = useState("");

  async function loadMetering() {
    const p: any = await act("价目", () => call("suitePrices"));
    if (p) setPrices(p.prices || []);
    const s: any = await act("计量摘要", () => call("suiteSummary"));
    if (s) setSummary(s.summary);
  }
  useEffect(() => {
    if (tab === "meter" && !prices.length) loadMetering();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab]);

  /* —— 通道 —— */
  const [sessions, setSessions] = useState<any[]>([]);
  const [channelSessionId, setChannelSessionId] = useState("");
  const [channelDetail, setChannelDetail] = useState<any>(null);

  async function loadChannels() {
    const r: any = await act("通道会话", () => call("suiteChannels", { query: { limit: 100 } }));
    if (r) setSessions(r.sessions || []);
  }
  useEffect(() => {
    if (tab === "channel" && !sessions.length) loadChannels();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab]);

  async function loadChannel() {
    const r: any = await act("通道详情", () => call("suiteChannelGet", {
      params: { channel_session_id: channelSessionId } }));
    if (r) setChannelDetail(r.session);
  }

  /* —— 集成 —— */
  const [adapters, setAdapters] = useState<any[]>([]);
  const [adapterHealth, setAdapterHealth] = useState<any>(null);
  const [issuerKey, setIssuerKey] = useState("");
  const [adapterId, setAdapterId] = useState("chat");

  async function loadAdapters() {
    const r: any = await act("适配器", () => call("suiteAdapters"));
    if (r) {
      setAdapters(r.adapters || []);
      setAdapterHealth(r.health || null);
    }
  }
  useEffect(() => {
    if (tab === "integrate" && !adapters.length) loadAdapters();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab]);

  async function loadIssuerKey() {
    const r: any = await act("凭证签发公钥", () => call("suiteCredentialKey"));
    if (r) setIssuerKey(r.public_key || "");
  }

  /* —— 版本与安全更新 —— */
  const [updateStatus, setUpdateStatus] = useState<any>(null);
  const [updateChecked, setUpdateChecked] = useState<any>(null);

  async function loadUpdateStatus() {
    const r: any = await act("更新通道状态", () => call("suiteUpdateStatus"));
    if (r) setUpdateStatus(r);
    return r;
  }
  useEffect(() => {
    if (tab === "privacy" && !updateStatus) loadUpdateStatus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab]);

  async function runUpdateCheck() {
    const r: any = await act("验签检查更新", () => call("suiteUpdateCheck"));
    if (r) setUpdateChecked(r.check || null);
    return r;
  }

  async function applyUpdate() {
    if (!window.confirm(
      "升级会先热备份数据库，然后原子切换代码树并重启网关；新版本 /healthz 探测失败会自动回滚。确认开始？",
    )) return;
    const r: any = await act("触发热更新", () => call("suiteUpdateApply", { body: { confirm: true } }));
    if (r) setUpdateChecked(null);
    return r;
  }

  /* —— 渲染 —— */
  const tabChips = TABS.map((t) => (
    <button key={t.k} className={"tab" + (tab === t.k ? " on" : "")} onClick={() => setTab(t.k)}>
      {t.n}
    </button>
  ));

  return (
    <>
      <PanelHead title="服务套件操作中心 2.0"
        note="独立服务身份 · 市场注册表 · 订阅状态机 · 权益引擎 · 计量结算 · 分层通道密钥 · 集成适配 · 隐私审计（离线可用的本机控制面）" />

      <div className="row" style={{ flexWrap: "wrap", gap: 6, marginBottom: 14 }}>{tabChips}</div>

      {error ? <ErrorNote error={error} /> : null}

      <Section title="套件总览" note="一次汇总八条数据流；核心网关始终 healthy，外部模块单独计健康">
        <div className="row" style={{ marginBottom: 8 }}>
          <Button size="sm" onClick={() => loadOverview()}>刷新总览</Button>
        </div>
        {overview ? (
          <>
            <div className="stat-grid">
              <Stat label="服务身份" value={fmtInt(overview.identity?.services)}
                sub={"active " + fmtInt(overview.identity?.active)} />
              <Stat label="市场包" value={fmtInt(overview.marketplace?.packages)}
                sub={"published " + fmtInt(overview.marketplace?.published)} />
              <Stat label="订阅" value={fmtInt(overview.subscriptions?.count)}
                sub={JSON.stringify(overview.subscriptions?.by_state || {})} />
              <Stat label="权益" value={fmtInt(overview.entitlements?.count)}
                sub={JSON.stringify(overview.entitlements?.by_status || {})} />
              <Stat label="适配器" value={String(overview.adapters?.core || "—")} sub="core（网关自身）" />
            </div>
          </>
        ) : <p className="hint">加载中…</p>}
      </Section>

      {tab === "identity" ? (
        <>
          <Section title="服务身份" note="四档信任（official / self_hosted / community / third_party）；六类主体严格分离">
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadIdentity()}>刷新列表与审计</Button>
            </div>
            <Table rows={services} cols={[
              { label: "service_id", render: (s: any) => <span className="mono">{s.service_id}</span> },
              { label: "名称", render: (s: any) => s.service_name },
              { label: "信任", render: (s: any) => <Chip tone={s.trust_level === "official" ? "g" : "i"}>{s.trust_level}</Chip> },
              { label: "状态", render: (s: any) => <Chip tone={s.lifecycle_state === "active" ? "g" : "w"}>{s.lifecycle_state}</Chip> },
              { label: "能力", render: (s: any) => <span className="mono">{(s.capabilities || []).join(", ") || "—"}</span> },
              { label: "密钥版本", render: (s: any) => fmtInt(s.key_version) },
            ]} />
            <div style={{ display: "grid", gap: 12, marginTop: 12 }}>
              <ActionBlock title="注册新服务" hint="public_key 为 32 字节 Ed25519 公钥的 base64url；可留空后轮换"
                body={'{"service_id": "demo.example", "service_name": "Demo", "trust_level": "community",\n "capabilities": ["demo.run"], "endpoint": "", "public_key": ""}'}
                onRun={(t) => act("注册服务", () => call("suiteServiceNew", { body: parseJson(t) }))} />
              <Field label="目标 service_id" hint="以下操作针对这个服务">
                <TInput value={serviceId} onChange={(e: any) => setServiceId(e.target.value)} />
              </Field>
              <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                <Button size="sm" onClick={() => loadCard()}>公开身份卡</Button>
                <Button size="sm" onClick={() => loadKeys()}>密钥列表</Button>
                {serviceCard ? <Chip tone="i">v{serviceCard.service_version} · {serviceCard.lifecycle_state}</Chip> : null}
              </div>
              <Table rows={keys} cols={[
                { label: "版本", render: (k: any) => fmtInt(k.key_version) },
                { label: "状态", render: (k: any) => <Chip tone={k.status === "active" ? "g" : k.status === "retiring" ? "w" : "b"}>{k.status}</Chip> },
                { label: "公钥", render: (k: any) => <span className="mono">{short(k.public_key, 18)}</span> },
                { label: "有效至", render: (k: any) => (k.valid_until_ms ? ago(k.valid_until_ms) : "—") },
              ]} />
              <ActionBlock title="状态流转" hint="active ⇄ suspended；active/suspended → revoked → retired"
                body={'{"state": "active", "note": "console"}'}
                onRun={(t) => act("状态流转", () => call("suiteServiceState", {
                  params: { service_id: serviceId }, body: parseJson(t) }))} />
              <ActionBlock title="轮换密钥" hint="旧钥在 overlap 窗口内仍可验签（默认 1 小时，上限 7 天）"
                body={'{"public_key": "", "overlap_ms": 3600000, "note": ""}'}
                onRun={(t) => act("轮换密钥", () => call("suiteKeyRotate", {
                  params: { service_id: serviceId }, body: parseJson(t) }))} />
              <ActionBlock title="吊销密钥" hint="立即生效；显式 key_version"
                body={'{"key_version": 1, "reason": "rotation"}'}
                onRun={(t) => act("吊销密钥", () => call("suiteKeyRevoke", {
                  params: { service_id: serviceId }, body: parseJson(t) }))} />
              <ActionBlock title="登记操作者 / 客户端" hint="Operator 与 Client 是不同主体；客户端默认不持有服务能力"
                body={'{"operator_id": "operator.demo", "display_name": "Demo Operator"}'}
                onRun={(t) => act("登记操作者", () => call("suiteOperatorNew", { body: parseJson(t) }))} />
              <ActionBlock title="登记客户端" body={'{"client_id": "client.demo", "display_name": "Demo Client"}'}
                onRun={(t) => act("登记客户端", () => call("suiteClientNew", { body: parseJson(t) }))} />
              <ActionBlock title="开启会话" hint="会话携带授予的 scope；过期自动失效"
                body={'{"client_id": "client.demo", "service_id": "chat.popopx", "scopes": ["*"], "ttl_ms": 3600000}'}
                onRun={(t) => act("开启会话", () => call("suiteSessionOpen", { body: parseJson(t) }))} />
              <ActionBlock title="吊销会话" body={'{"session_id": "ss_…"}'}
                onRun={async (t) => {
                  const body = parseJson(t) as any;
                  return act("吊销会话", () => call("suiteSessionRevoke", {
                    params: { session_id: body.session_id } }));
                }} />
            </div>
            <Table rows={identityEvents} cols={[
              { label: "时间", render: (e: any) => ago(e.created_at_ms) },
              { label: "主体", render: (e: any) => <span className="mono">{e.subject_kind}:{short(e.subject_id, 22)}</span> },
              { label: "动作", render: (e: any) => e.action },
            ]} />
          </Section>
        </>
      ) : null}

      {tab === "market" ? (
        <>
          <Section title="服务市场注册表" note="生命周期 draft → pending_review → approved → published → suspended/deprecated → retired；健康状态独立记录">
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadMarket()}>刷新包与目录</Button>
            </div>
            <Table rows={packages} cols={[
              { label: "package_id", render: (p: any) => <span className="mono">{short(p.package_id, 20)}</span> },
              { label: "service", render: (p: any) => <span className="mono">{p.service_id}</span> },
              { label: "版本", render: (p: any) => p.version },
              { label: "状态", render: (p: any) => <Chip tone={p.status === "published" ? "g" : "w"}>{p.status}</Chip> },
              { label: "健康", render: (p: any) => <Chip tone={p.health_status === "healthy" ? "g" : p.health_status === "unhealthy" ? "b" : "i"}>{p.health_status}</Chip> },
            ]} />
            <Table rows={directory} cols={[
              { label: "公开目录", render: (d: any) => <span className="mono">{d.service_id}</span> },
              { label: "名称", render: (d: any) => d.service_name || "—" },
              { label: "版本", render: (d: any) => d.version },
              { label: "能力", render: (d: any) => <span className="mono">{(d.capabilities || []).join(", ") || "—"}</span> },
            ]} />
            <div style={{ display: "grid", gap: 12, marginTop: 12 }}>
              <ActionBlock title="提交服务包清单" hint="schema=popopx.service.package.v1；字段集封闭，manifest_hash 由服务端计算"
                body={'{"manifest": {"schema": "popopx.service.package.v1", "service_id": "chat.popopx",\n "name": "Chat", "version": "1.0.0", "capabilities": ["chat.message"],\n "meters": ["requests"], "endpoint": "", "description": ""}}'}
                onRun={(t) => act("提交服务包", () => call("suitePackageNew", { body: parseJson(t) }))} />
              <Field label="目标 package_id">
                <TInput value={packageId} onChange={(e: any) => setPackageId(e.target.value)} placeholder="spk_…" />
              </Field>
              <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                <Button size="sm" onClick={() => act("包详情", () => call("suitePackageGet", { params: { package_id: packageId } }))}>包详情</Button>
                <Button size="sm" onClick={() => act("提交审核", () => call("suitePackageSubmit", { params: { package_id: packageId } }))}>提交审核</Button>
                <Button size="sm" onClick={() => act("批准上架", () => call("suitePackageReview", { params: { package_id: packageId }, body: { approve: true, note: "console" } }))}>批准</Button>
                <Button size="sm" onClick={() => act("发布", () => call("suitePackagePublish", { params: { package_id: packageId }, body: { note: "" } }))}>发布</Button>
                <Button size="sm" onClick={() => act("暂停", () => call("suitePackageSuspend", { params: { package_id: packageId }, body: { note: "" } }))}>暂停</Button>
                <Button size="sm" onClick={() => act("弃用", () => call("suitePackageDeprecate", { params: { package_id: packageId }, body: { note: "" } }))}>弃用</Button>
                <Button size="sm" onClick={() => act("退役", () => call("suitePackageRetire", { params: { package_id: packageId }, body: { note: "" } }))}>退役</Button>
              </div>
              <ActionBlock title="健康上报" hint="health_status 与生命周期状态分开；不得借健康改状态"
                body={'{"health_status": "healthy"}'}
                onRun={(t) => act("健康上报", () => call("suitePackageHealth", {
                  params: { package_id: packageId }, body: parseJson(t) }))} />
              <ActionBlock title="回滚注册表指针" hint="回滚到已 deprecated 的历史版本；不改变包自身状态"
                body={'{"target_package_id": "spk_…"}'}
                onRun={async (t) => {
                  const body = parseJson(t) as any;
                  return act("回滚", () => call("suiteRollback", {
                    params: { service_id: serviceId }, body: { target_package_id: body.target_package_id } }));
                }} />
              <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                <Button size="sm" onClick={async () => {
                  const r: any = await act("包审计事件", () => call("suiteRegistryEvents", {
                    query: { package_id: packageId } }));
                  if (r) setPackageEvents(r.events || []);
                }}>包事件</Button>
                <Button size="sm" onClick={() => act("公开目录", () => call("suiteDirectory"))}>公开目录</Button>
              </div>
            </div>
            <Table rows={packageEvents} cols={[
              { label: "时间", render: (e: any) => ago(e.created_at_ms) },
              { label: "从 → 到", render: (e: any) => e.from_status + " → " + e.to_status },
              { label: "动作", render: (e: any) => e.action },
            ]} />
          </Section>
        </>
      ) : null}

      {tab === "subs" ? (
        <>
          <Section title="订阅" note="pending → active → past_due → grace_period → suspended → cancelled/expired；支付回调先验签再流转，回调不直接改权益">
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadSubs()}>刷新套餐与订阅</Button>
              <Button size="sm" onClick={() => act("到期扫描", () => call("suiteSweep", { body: {} }))}>执行到期扫描</Button>
              <span className="field-hint">支付回调地址：<span className="mono">{apiSpec("suiteWebhook")[1]}</span>（HMAC-SHA256，X-Popopx-Signature）</span>
            </div>
            <Table rows={plans} cols={[
              { label: "plan_id", render: (p: any) => <span className="mono">{short(p.plan_id, 20)}</span> },
              { label: "服务", render: (p: any) => <span className="mono">{p.service_id}</span> },
              { label: "名称", render: (p: any) => p.name },
              { label: "类型", render: (p: any) => p.kind },
              { label: "价格(分)", render: (p: any) => fmtInt(p.price_minor) },
              { label: "状态", render: (p: any) => <Chip tone={p.status === "active" ? "g" : "b"}>{p.status}</Chip> },
            ]} />
            <Table rows={subs} cols={[
              { label: "subscription_id", render: (s: any) => <span className="mono">{short(s.subscription_id, 20)}</span> },
              { label: "主体", render: (s: any) => <span className="mono">{s.subject_id}</span> },
              { label: "状态", render: (s: any) => <Chip tone={s.state === "active" ? "g" : s.state === "suspended" ? "b" : "w"}>{s.state}</Chip> },
              { label: "本期结束", render: (s: any) => (s.current_period_end_ms ? ago(s.current_period_end_ms) : "—") },
              { label: "期限", render: (s: any) => (s.state_deadline_ms ? ago(s.state_deadline_ms) : "—") },
            ]} />
            <div style={{ display: "grid", gap: 12, marginTop: 12 }}>
              <ActionBlock title="创建套餐" hint="八种类型；currency 固定 POPX-CP；quota_json.capabilities 决定激活时签发哪些权益"
                body={'{"service_id": "chat.popopx", "name": "月度专业版", "kind": "monthly",\n "price_minor": 990, "period_days": 30,\n "quota_json": {"capabilities": [{"capability_id": "chat.message", "quota": 1000}]}}'}
                onRun={(t) => act("创建套餐", () => call("suitePlanNew", { body: parseJson(t) }))} />
              <ActionBlock title="下架套餐" body={'{"plan_id": "pln_…"}'}
                onRun={async (t) => {
                  const body = parseJson(t) as any;
                  return act("下架套餐", () => call("suitePlanRetire", { params: { plan_id: body.plan_id } }));
                }} />
              <ActionBlock title="订阅（公开入口，幂等）" hint="free/trial 立即生效并同步权益；付费套餐进入 pending 等回调"
                body={'{"plan_id": "pln_…", "subject_id": "pw_subject_01", "idempotency_key": "idem-0001"}'}
                onRun={(t) => act("订阅", () => call("suiteSubscribe", { body: parseJson(t) }))} />
              <Field label="目标 subscription_id">
                <TInput value={subscriptionId} onChange={(e: any) => setSubscriptionId(e.target.value)} placeholder="sub_…" />
              </Field>
              <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                <Button size="sm" onClick={() => act("订阅详情", () => call("suiteSubscriptionGet", { params: { subscription_id: subscriptionId } }))}>详情</Button>
                <Button size="sm" onClick={() => loadSubEvents()}>事件</Button>
                <Button size="sm" onClick={() => act("取消订阅", () => call("suiteSubscriptionCancel", {
                  params: { subscription_id: subscriptionId }, body: { reason: "console" } }))}>取消</Button>
              </div>
              <ActionBlock title="变更套餐" hint="仅 active 状态；同服务内升降级并重签权益"
                body={'{"plan_id": "pln_…"}'}
                onRun={async (t) => {
                  const body = parseJson(t) as any;
                  return act("变更套餐", () => call("suiteSubscriptionChangePlan", {
                    params: { subscription_id: subscriptionId }, body: { plan_id: body.plan_id } }));
                }} />
            </div>
            <Table rows={subEvents} cols={[
              { label: "时间", render: (e: any) => ago(e.created_at_ms) },
              { label: "类型", render: (e: any) => e.kind },
              { label: "从 → 到", render: (e: any) => e.from_state + " → " + e.to_state },
            ]} />
          </Section>
        </>
      ) : null}

      {tab === "ent" ? (
        <>
          <Section title="权益" note="订阅 ≠ 权益 ≠ 余额 ≠ 本机执行授权：权益由订阅/运营授予/离线签名凭证/委托四源之一签发，签名可离线验证">
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadEntitlements()}>刷新权益</Button>
            </div>
            <Table rows={entitlements} cols={[
              { label: "entitlement_id", render: (e: any) => <span className="mono">{short(e.entitlement_id, 20)}</span> },
              { label: "主体", render: (e: any) => <span className="mono">{e.subject_id}</span> },
              { label: "服务/能力", render: (e: any) => <span className="mono">{e.service_id} / {e.capability_id}</span> },
              { label: "配额", render: (e: any) => fmtInt(e.quota_used) + " / " + (e.quota_total ? fmtInt(e.quota_total) : "∞") },
              { label: "来源", render: (e: any) => e.source },
              { label: "状态", render: (e: any) => <Chip tone={e.status === "active" ? "g" : "b"}>{e.status}</Chip> },
            ]} />
            <div style={{ display: "grid", gap: 12, marginTop: 12 }}>
              <ActionBlock title="签发权益（运营授予）" hint="订阅/委托类权益由引擎签发，这里只接受 operator_grant / offline_credential"
                body={'{"subject_id": "pw_subject_01", "service_id": "chat.popopx", "capability_id": "chat.message",\n "quota_total": 100, "source": "operator_grant", "scope": "*"}'}
                onRun={(t) => act("签发权益", () => call("suiteEntitlementNew", { body: parseJson(t) }))} />
              <Field label="目标 entitlement_id">
                <TInput value={entitlementId} onChange={(e: any) => setEntitlementId(e.target.value)} placeholder="ent_…" />
              </Field>
              <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                <Button size="sm" onClick={() => act("权益详情", () => call("suiteEntitlementGet", { params: { entitlement_id: entitlementId } }))}>详情</Button>
                <Button size="sm" onClick={() => act("吊销权益", () => call("suiteEntitlementRevoke", {
                  params: { entitlement_id: entitlementId }, body: { reason: "console" } }))}>吊销</Button>
                <Button size="sm" onClick={() => act("暂停权益", () => call("suiteEntitlementSuspend", {
                  params: { entitlement_id: entitlementId }, body: { reason: "console" } }))}>暂停</Button>
              </div>
              <ActionBlock title="委托能力" hint="链深度 ≤ 3；子配额不超过父剩余；吊销父级级联子级"
                body={'{"to_service_id": "botstudio.popopx", "quota_total": 50}'}
                onRun={(t) => act("委托", () => call("suiteEntitlementDelegate", {
                  params: { entitlement_id: entitlementId }, body: parseJson(t) }))} />
              <ActionBlock title="消耗配额" body={'{"quantity": 1}'}
                onRun={(t) => act("消耗", () => call("suiteEntitlementConsume", {
                  params: { entitlement_id: entitlementId }, body: parseJson(t) }))} />
              <ActionBlock title="离线验签（公开入口）" hint="把导出的 wire（含 signature）贴进来；无需数据库即可验证签名与时效"
                body={'{"wire": {"schema": "popopx.suite.entitlement.v1"}}'}
                onRun={(t) => act("离线验签", () => call("suiteEntitlementVerify", { body: parseJson(t) }))} />
            </div>
          </Section>
        </>
      ) : null}

      {tab === "meter" ? (
        <>
          <Section title="计量与结算" note="金额由服务端定价（不信任调用方上报）；幂等键去重；预留/释放/捕获/退款；结算平台费 bps 整数运算">
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadMetering()}>刷新价目与摘要</Button>
            </div>
            {summary ? (
              <div className="stat-grid">
                <Stat label="事件" value={fmtInt(summary.events?.count)} sub={"数量 " + fmtInt(summary.events?.quantity)} />
                <Stat label="金额(分)" value={fmtInt(summary.events?.amount_minor)} sub="POPX-CP" />
                <Stat label="预留" value={fmtInt(summary.reservations_total)} sub={JSON.stringify(summary.reservations || {})} />
                <Stat label="账本链" value={summary.ledger?.chain_valid ? "有效" : "—"} sub="verify_chain" />
              </div>
            ) : null}
            <Table rows={prices} cols={[
              { label: "服务", render: (p: any) => <span className="mono">{p.service_id}</span> },
              { label: "计量器", render: (p: any) => p.meter },
              { label: "单价(分)", render: (p: any) => fmtInt(p.unit_price_minor) },
              { label: "币种", render: (p: any) => p.currency },
            ]} />
            <div style={{ display: "grid", gap: 12, marginTop: 12 }}>
              <ActionBlock title="设置单价" hint="计量器：requests / tokens / compute_ms / storage_mb / media"
                body={'{"service_id": "chat.popopx", "meter": "requests", "unit_price_minor": 3}'}
                onRun={(t) => act("设置单价", () => call("suitePriceSet", { body: parseJson(t) }))} />
              <ActionBlock title="记录用量（幂等）" hint="amount 由单价×数量服务端计算；重复 key 返回原事件不再计费"
                body={'{"service_id": "chat.popopx", "subject_id": "pw_subject_01", "meter": "requests",\n "quantity": 5, "idempotency_key": "usage-0001", "entitlement_id": ""}'}
                onRun={(t) => act("记录用量", () => call("suiteUsage", { body: parseJson(t) }))} />
              <ActionBlock title="预留额度" hint="带 wallet_id 时先记账本 reservations；随后捕获/释放/退款"
                body={'{"service_id": "chat.popopx", "subject_id": "pw_subject_01", "meter": "requests",\n "quantity": 10, "idempotency_key": "resv-0001", "wallet_id": ""}'}
                onRun={(t) => act("预留", () => call("suiteReserve", { body: parseJson(t) }))} />
              <Field label="目标 reservation_id">
                <TInput value={reservationId} onChange={(e: any) => setReservationId(e.target.value)} placeholder="rsv_…" />
              </Field>
              <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                <Button size="sm" onClick={() => act("捕获", () => call("suiteCapture", { params: { reservation_id: reservationId } }))}>捕获</Button>
                <Button size="sm" onClick={() => act("释放", () => call("suiteRelease", { params: { reservation_id: reservationId } }))}>释放</Button>
                <Button size="sm" onClick={() => act("退款", () => call("suiteRefund", {
                  params: { reservation_id: reservationId }, body: { reason: "console" } }))}>退款</Button>
              </div>
              <ActionBlock title="周期结算" hint="平台费 = 总额 × bps ÷ 10000（整数）；写结算运行与账本"
                body={'{"period_start_ms": 0, "period_end_ms": 0}'}
                onRun={(t) => act("结算", () => call("suiteSettle", { body: parseJson(t) }))} />
              <ActionBlock title="对账" hint="比对事件总额与账本流水；差异逐条列出"
                body={'{"service_id": "chat.popopx"}'}
                onRun={(t) => act("对账", () => call("suiteReconcile", { body: parseJson(t) }))} />
            </div>
          </Section>
        </>
      ) : null}

      {tab === "channel" ? (
        <>
          <Section title="安全通道" note="Identity → Session → Epoch 三层 HKDF 派生；库中只存 SHA-256 指纹；轮换后旧纪元仍可解密，吊销即拒绝">
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadChannels()}>刷新会话</Button>
            </div>
            <Table rows={sessions} cols={[
              { label: "channel_session_id", render: (s: any) => <span className="mono">{short(s.channel_session_id, 22)}</span> },
              { label: "类型", render: (s: any) => s.channel_kind },
              { label: "发起/响应", render: (s: any) => <span className="mono">{s.initiator_id} → {s.responder_id}</span> },
              { label: "纪元", render: (s: any) => fmtInt(s.epoch) },
              { label: "状态", render: (s: any) => <Chip tone={s.state === "active" ? "g" : "b"}>{s.state}</Chip> },
              { label: "到期", render: (s: any) => ago(s.expires_at_ms) },
            ]} />
            <div style={{ display: "grid", gap: 12, marginTop: 12 }}>
              <ActionBlock title="开启通道" hint="三种通道：user_service / service_service / private；TTL 60s–30d"
                body={'{"channel_kind": "user_service", "initiator_id": "pw_subject_01",\n "responder_id": "chat.popopx", "ttl_ms": 3600000}'}
                onRun={(t) => act("开启通道", () => call("suiteChannelOpen", { body: parseJson(t) }))} />
              <Field label="目标 channel_session_id">
                <TInput value={channelSessionId} onChange={(e: any) => setChannelSessionId(e.target.value)} placeholder="scs_…" />
              </Field>
              <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                <Button size="sm" onClick={() => loadChannel()}>详情</Button>
                <Button size="sm" onClick={() => act("轮换纪元", () => call("suiteChannelRotate", {
                  params: { channel_session_id: channelSessionId } }))}>轮换纪元</Button>
                <Button size="sm" onClick={() => act("关闭通道", () => call("suiteChannelClose", {
                  params: { channel_session_id: channelSessionId }, body: { revoke: false } }))}>关闭</Button>
                <Button size="sm" onClick={() => act("吊销通道", () => call("suiteChannelClose", {
                  params: { channel_session_id: channelSessionId }, body: { revoke: true } }))}>吊销</Button>
              </div>
              <ActionBlock title="吊销单纪元" body={'{"epoch": 1}'}
                onRun={async (t) => {
                  const body = parseJson(t) as any;
                  return act("吊销纪元", () => call("suiteChannelEpochRevoke", {
                    params: { channel_session_id: channelSessionId, epoch: body.epoch } }));
                }} />
              {channelDetail ? (
                <p className="hint">当前会话纪元 {channelDetail.epoch}，状态 {channelDetail.state}；
                  密钥原文从不出库，派生结果只以指纹承诺。</p>
              ) : null}
            </div>
          </Section>
        </>
      ) : null}

      {tab === "integrate" ? (
        <>
          <Section title="集成适配器" note="Chat / Bot Studio / Mac Node 三个平行模块：独立凭据、独立权限、独立健康；任一离线都不影响网关本体">
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadAdapters()}>刷新适配器</Button>
              <span className="field-hint">core 恒为 healthy；外部模块 degraded &lt; 3 次失败，之后 disconnected，指数退避 3s→60s</span>
            </div>
            <Table rows={adapters} cols={[
              { label: "adapter_id", render: (a: any) => <span className="mono">{a.adapter_id}</span> },
              { label: "状态", render: (a: any) => <Chip tone={a.status === "enabled" ? "g" : a.status === "revoked" ? "b" : "w"}>{a.status}</Chip> },
              { label: "健康", render: (a: any) => <Chip tone={a.health_status === "healthy" ? "g" : a.health_status === "disconnected" ? "b" : "i"}>{a.health_status}</Chip> },
              { label: "连续失败", render: (a: any) => fmtInt(a.failure_count) },
              { label: "下次重试", render: (a: any) => (a.next_retry_ms ? ago(a.next_retry_ms) : "—") },
            ]} />
            {adapterHealth ? (
              <p className="hint">core = {adapterHealth.core}；外部模块健康来自最后一次探测/心跳，不伪造。</p>
            ) : null}
            <div style={{ display: "grid", gap: 12, marginTop: 12 }}>
              <Field label="目标 adapter_id" hint="chat / bot_studio / mac_node">
                <TInput value={adapterId} onChange={(e: any) => setAdapterId(e.target.value)} />
              </Field>
              <ActionBlock title="启用 / 停用 / 吊销适配器" hint="吊销是终态；停用可再启用"
                body={'{"action": "enable"}'}
                onRun={(t) => act("适配器状态", () => call("suiteAdapterState", {
                  params: { adapter_id: adapterId }, body: parseJson(t) }))} />
              <ActionBlock title="主动探测" hint="留空 adapter_id 时仅探测到期且启用中的适配器；失败计入退避"
                body={'{"adapter_id": ""}'}
                onRun={(t) => act("探测", () => call("suiteAdapterProbe", { body: parseJson(t) }))} />
              <ActionBlock title="签发服务凭证" hint="popopx.service.credential.v1：绑定 client/service/capability/audience/时效/唯一 id，Ed25519 签名"
                body={'{"client_id": "client.demo", "service_id": "chat.popopx",\n "capability_id": "chat.message", "audience": "botstudio.popopx", "ttl_ms": 600000, "quota": 100}'}
                onRun={(t) => act("签发凭证", () => call("suiteCredentialNew", { body: parseJson(t) }))} />
              <ActionBlock title="验证凭证（公开入口）" body={'{"credential": {}, "audience": ""}'}
                onRun={(t) => act("验证凭证", () => call("suiteCredentialVerify", { body: parseJson(t) }))} />
              <ActionBlock title="吊销凭证" body={'{"credential_id": "pxsc_…"}'}
                onRun={async (t) => {
                  const body = parseJson(t) as any;
                  return act("吊销凭证", () => call("suiteCredentialRevoke", {
                    params: { credential_id: body.credential_id } }));
                }} />
              <div className="row" style={{ flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                <Button size="sm" onClick={() => loadIssuerKey()}>读取签发公钥</Button>
                {issuerKey ? <span className="mono">{short(issuerKey, 26)}</span> : null}
              </div>
            </div>
          </Section>
        </>
      ) : null}

      {tab === "privacy" ? (
        <>
          <Section title="隐私与审计" note="审计事件只含主体/动作/时间，绝不含消息体、密钥或 PII；数据分类与保留策略在引擎层执行">
            <p className="hint">
              分级：public（目录） · operational（订阅/权益状态） · confidential（签名凭证、配额）
              · secret（通道密钥原文——只存在于派生内存与调用方，库中仅有指纹）。
              保留：使用事件与审计长期保留用于对账；撤销的凭证与密钥保留吊销记录；
              不采集聊天正文。导出：审计事件为普通 JSON，可直接归档签署。
            </p>
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadIdentity()}>刷新审计</Button>
              <Button size="sm" onClick={() => act("注册表事件流", () => call("suiteRegistryEvents", {
                query: { package_id: packageId || "—", limit: 1 } }))}>试读包事件</Button>
            </div>
            <Table rows={identityEvents} cols={[
              { label: "时间", render: (e: any) => ago(e.created_at_ms) },
              { label: "主体", render: (e: any) => <span className="mono">{e.subject_kind}:{short(e.subject_id, 24)}</span> },
              { label: "动作", render: (e: any) => e.action },
            ]} />
          </Section>

          <Section title="版本与安全更新"
            note="签名 Release 清单：分离式 Ed25519 签名 + SHA-256 逐字节校验；检查只读验签，升级先热备份数据库再原子切换，/healthz 失败自动回滚">
            <div className="row" style={{ marginBottom: 8, flexWrap: "wrap", gap: 6 }}>
              <Button size="sm" onClick={() => loadUpdateStatus()}>刷新更新状态</Button>
              <Button size="sm" onClick={() => runUpdateCheck()}>验签检查更新</Button>
              <Button size="sm" onClick={() => applyUpdate()}>安装更新</Button>
            </div>
            <Table rows={[
              { k: "当前版本", v: updateStatus ? (updateStatus.current_version || "未知") : "…" },
              { k: "更新通道", v: !updateStatus ? "…"
                : updateStatus.enabled
                  ? "已启用（" + (updateStatus.manifest_url_host || "?") + "）"
                  : "未配置（POPOPX_UPDATE_MANIFEST_URL 为空）" },
              { k: "自动更新模式", v: updateStatus ? String(updateStatus.mode) : "…" },
              { k: "安装布局", v: updateStatus
                ? String(updateStatus.layout) + " @ " + String(updateStatus.install_root) : "…" },
              { k: "发布公钥指纹", v: updateStatus && updateStatus.public_key_fingerprint
                ? short(updateStatus.public_key_fingerprint, 32) : "—" },
              { k: "审计链", v: updateStatus
                ? (updateStatus.audit.verified ? "已验证" : "BROKEN") +
                  " · " + fmtInt(updateStatus.audit.events) + " 事件"
                : "…" },
              { k: "最近检查", v: !updateChecked ? "尚未检查"
                : (updateChecked.newer
                    ? "有新版 → " + updateChecked.latest.version
                    : "已是最新") +
                  " · 验签 " + updateChecked.verification +
                  " · 策略 " + (updateChecked.policy_allowed ? "允许" : "拒绝：" + updateChecked.policy_reason) },
            ]} cols={[
              { label: "项", render: (r: any) => r.k },
              { label: "值", render: (r: any) => <span className="mono">{r.v}</span> },
            ]} />
            <p className="hint">
              升级在独立子进程中执行：拉取并验签清单 → 下载归档校验 SHA-256 →
              热备份数据库（integrity_check 通过、0600）→ 原子切换双目录/暂存旧树 →
              重启并探测 /healthz（比对版本号），任一步失败自动回滚代码与数据库。
              本机没有更新通道时按钮只返回「未配置」，不会发起任何网络请求。
            </p>
          </Section>
        </>
      ) : null}

      <Section title="最近结果" note="最近 12 次操作的服务端原始响应">
        {out.length ? (
          out.map((item, i) => <ResultBox key={i} title={item.title} payload={item.payload} />)
        ) : (
          <p className="hint">还没有操作。所有写操作都要求管理令牌。</p>
        )}
      </Section>
    </>
  );
}
