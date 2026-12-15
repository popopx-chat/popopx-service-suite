import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call } from "../api";
import { Check, TInput, TSelect } from "../controls";
import { ago, fmtInt, short } from "../format";
import {
  Chip,
  CopyButton,
  ErrorNote,
  Field,
  PanelHead,
  QrImage,
  ResultBox,
  Section,
  Stat,
  Table,
  TextArea,
  linkTo,
} from "../ui";

/* Business Commerce & Workflow 控制台：零配置开店向导、行业预置包、签名
 * 身份卡与连接 URI/二维码、商品目录、订单状态机、售后、AI 任务、ERP 出站
 * 与沙盒演练。顾客侧只认按商户会话隔离的成对匿名标识（pairwise）：本面板
 * 不显示也不接受手机号、邮箱或任何全局用户 ID。数字商品走权益/计量核销，
 * 卡片里不生成绕过平台内购的外部支付链接。 */

const INDUSTRIES: [string, string][] = [
  ["ecommerce", "电商 ecommerce"],
  ["retail", "零售 retail"],
  ["service", "预约服务 service"],
  ["consulting", "专业咨询 consulting"],
  ["ai_agent", "AI 智能体 ai_agent"],
  ["saas", "SaaS 软件 saas"],
  ["creator", "内容创作者 creator"],
  ["automation", "企业自动化 automation"],
];

const ROUTING: [string, string][] = [
  ["bot_first", "智能自动（bot_first）"],
  ["hybrid", "混合（hybrid）"],
  ["human_only", "人工（human_only）"],
];

const SANDBOX_STEPS: [string, string][] = [
  ["connect", "① 连接（生成 pairwise 会话）"],
  ["catalog", "② 浏览目录卡片"],
  ["order", "③ 一键下单并确认"],
  ["booking", "④ 预约时段"],
  ["quote", "⑤ 报价审批 → 转订单"],
  ["after_sales", "⑥ 售后申请 → 退款"],
  ["ai", "⑦ AI 客服问答"],
  ["reset", "⑧ 撤销同意并断开"],
];

const ORDER_STATES: [string, string][] = [
  ["confirmed", "confirmed"],
  ["processing", "processing"],
  ["fulfilled", "fulfilled"],
  ["completed", "completed"],
  ["cancelled", "cancelled"],
  ["refund_requested", "refund_requested"],
  ["refunded", "refunded"],
];

type RouteKey =
  | "bizRedeem" | "bizMerchantInfo" | "bizCatalog" | "bizVideoGet" | "bizCart"
  | "bizOrderNew" | "bizOrders" | "bizOrderConfirm" | "bizOrderCancel"
  | "bizSlots" | "bizBook" | "bizBookCancel" | "bizBookMove"
  | "bizQuoteNew" | "bizQuoteDecide" | "bizWorkflows" | "bizFile"
  | "bizTicketList" | "bizTicketNew" | "bizTicketCancel" | "bizTicketProgress"
  | "bizSupport" | "bizTask" | "bizMine" | "bizDisconnect" | "bizErpInbound";

/* 顾客侧协议演练：沙盒会话建立后，控制器带上 X-Business-Pairwise 与
 * X-Business-Session 直接调用这些真实公开路由，看到的是客户端会收到的
 * 同一份卡片。连接兑换（bizRedeem）不需要会话，单独提供表单。 */
const CUSTOMER_ROUTES: { key: RouteKey; label: string }[] = [
  { key: "bizMerchantInfo", label: "商家身份卡 GET /business/merchant" },
  { key: "bizCatalog", label: "目录卡片 GET /business/catalog" },
  { key: "bizVideoGet", label: "视频号内容 GET /business/videos/{video_id}" },
  { key: "bizCart", label: "购物车 POST /business/cart" },
  { key: "bizOrderNew", label: "下单 POST /business/orders" },
  { key: "bizOrders", label: "我的订单 GET /business/orders" },
  { key: "bizOrderConfirm", label: "确认订单 POST /business/orders/confirm" },
  { key: "bizOrderCancel", label: "取消订单 POST /business/orders/cancel" },
  { key: "bizSlots", label: "可约时段 GET /business/bookings/slots" },
  { key: "bizBook", label: "预约 POST /business/bookings" },
  { key: "bizBookCancel", label: "取消预约 POST /business/bookings/cancel" },
  { key: "bizBookMove", label: "改约 POST /business/bookings/reschedule" },
  { key: "bizQuoteNew", label: "申请报价 POST /business/quotes" },
  { key: "bizQuoteDecide", label: "审批报价 POST /business/quotes/decide" },
  { key: "bizWorkflows", label: "我的流程 GET /business/workflows" },
  { key: "bizFile", label: "文件提交 POST /business/files" },
  { key: "bizTicketList", label: "售后列表 GET /business/after-sales" },
  { key: "bizTicketNew", label: "发起售后 POST /business/after-sales" },
  { key: "bizTicketCancel", label: "撤销售后 POST /business/after-sales/cancel" },
  { key: "bizTicketProgress", label: "售后进度 GET /business/after-sales/progress" },
  { key: "bizSupport", label: "AI 客服 POST /business/ai/support" },
  { key: "bizTask", label: "AI 任务 GET /business/ai/task" },
  { key: "bizMine", label: "我的服务 GET /business/mine" },
  { key: "bizDisconnect", label: "断开并吊销授权 POST /business/connect/disconnect" },
  { key: "bizErpInbound", label: "ERP 回调 POST /business/erp/inbound/{merchant_id}" },
];

function parseJson(text: string, fallback: unknown = {}): unknown {
  const body = text.trim();
  if (!body) return fallback;
  return JSON.parse(body);
}

function ActionBlock({
  title,
  hint,
  body,
  onRun,
}: {
  title: string;
  hint?: string;
  body: string;
  onRun: (raw: string) => Promise<unknown>;
}) {
  const [text, setText] = useState(body);
  const [busy, setBusy] = useState(false);
  return (
    <div className="item" style={{ display: "grid", gap: 8 }}>
      <strong style={{ fontSize: 13 }}>{title}</strong>
      {hint ? <span className="field-hint">{hint}</span> : null}
      <TextArea rows={body.split("\n").length + 1} className="mono" value={text}
        onChange={(e) => setText(e.target.value)} aria-label={title} />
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

function CardPreview({ card }: { card: any }) {
  if (!card) return null;
  const actions = Array.isArray(card.actions) ? card.actions : [];
  return (
    <div className="item">
      <div className="item-head">
        <strong className="item-title">{card.title || card.card_type}</strong>
        <Chip tone="i">{card.card_type || "card"}</Chip>
      </div>
      {card.body ? <p className="hint">{card.body}</p> : null}
      <div className="subitems">
        {actions.map((a: any, i: number) => (
          <span key={i} className="chip">
            {a.label || a.action_id} → <span className="mono">{a.endpoint}</span>
          </span>
        ))}
      </div>
    </div>
  );
}

export function BusinessPanel() {
  const [tab, setTab] = useState("wizard");
  const [error, setError] = useState<unknown>(null);
  const [out, setOut] = useState<{ title: string; payload: unknown }[]>([]);

  async function act(name: string, fn: () => Promise<unknown>) {
    setError(null);
    try {
      const payload = await fn();
      setOut((prev) => [{ title: name, payload }, ...prev].slice(0, 14));
      return payload;
    } catch (e) {
      setError(e);
      return null;
    }
  }

  /* —— 开店状态与商家列表 —— */
  const [onboarding, setOnboarding] = useState<any>(null);
  const [merchants, setMerchants] = useState<any[]>([]);
  const [merchantId, setMerchantId] = useState("");
  const [merchant, setMerchant] = useState<any>(null);
  const [card, setCard] = useState<any>(null);
  const [overview, setOverview] = useState<any>(null);

  async function loadMerchants() {
    const r: any = await act("开店状态", () => call("bizOnboarding"));
    if (!r) return null;
    setOnboarding(r);
    setMerchants(r.merchants || []);
    if (!merchantId && (r.merchants || []).length) setMerchantId(r.merchants[0].merchant_id);
    return r;
  }

  async function loadOverview() {
    const r: any = await act("商业总览", () => call("bizOverview"));
    if (r) setOverview(r);
    return r;
  }

  useEffect(() => {
    loadMerchants().then((r: any) => {
      if (r && r.needs_onboarding) setTab("wizard");
    });
    loadOverview();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function loadMerchantList() {
    const r: any = await act("商户列表", () => call("bizMerchants", {
      query: { industry: "" },
    }));
    if (r) {
      setMerchants(r.merchants || []);
      if (!merchantId && (r.merchants || []).length) setMerchantId(r.merchants[0].merchant_id);
    }
    return r;
  }

  async function loadMerchant(id = merchantId) {
    if (!id) return null;
    const r: any = await act("商家档案", () => call("bizMerchant", { params: { merchant_id: id } }));
    if (r) {
      setMerchant(r.merchant);
      setCard(r.card);
      setBizName(r.merchant.display_name || "");
      setBizDesc(r.merchant.description || "");
      setBizRouting(r.merchant.routing_mode || "bot_first");
      setBizWelcome(r.merchant.welcome_message || "");
      setBizAvailability(r.merchant.availability || "online");
    }
    return r;
  }

  /* —— 向导 —— */
  const [wizStep, setWizStep] = useState(1);
  const [wizName, setWizName] = useState("");
  const [wizDesc, setWizDesc] = useState("");
  const [wizRouting, setWizRouting] = useState("bot_first");
  const [wizIndustry, setWizIndustry] = useState("ecommerce");
  const [wizMerchant, setWizMerchant] = useState<any>(null);
  const [done, setDone] = useState<any>(null);

  function resetWizard() {
    setWizStep(1);
    setWizName("");
    setWizDesc("");
    setWizRouting("bot_first");
    setWizIndustry("ecommerce");
    setWizMerchant(null);
    setDone(null);
  }

  async function wizardCreate() {
    const r: any = await act("向导：创建商家并应用行业模板", () => call("bizMerchantCreate", {
      body: {
        display_name: wizName.trim(),
        description: wizDesc.trim(),
        industry: wizIndustry,
        routing_mode: wizRouting,
        apply_template: true,
      },
    }));
    if (r) {
      setWizMerchant(r.merchant);
      setMerchantId(r.merchant.merchant_id);
      setWizStep(3);
      await loadMerchants();
      await loadOverview();
    }
  }

  async function wizardComplete() {
    if (!wizMerchant) return;
    const r: any = await act("向导：生成签名身份卡与连接令牌", () => call("bizMerchantComplete", {
      params: { merchant_id: wizMerchant.merchant_id },
    }));
    if (r) {
      setDone(r);
      setMerchant(r.merchant);
      setCard(r.card);
      await loadMerchants();
      await loadOverview();
    }
  }

  /* —— 商家资料 —— */
  const [bizName, setBizName] = useState("");
  const [bizDesc, setBizDesc] = useState("");
  const [bizRouting, setBizRouting] = useState("bot_first");
  const [bizWelcome, setBizWelcome] = useState("");
  const [bizAvailability, setBizAvailability] = useState("online");
  const [applyIndustry, setApplyIndustry] = useState("ecommerce");

  async function saveMerchant() {
    if (!merchantId) return;
    const r: any = await act("更新商家资料", () => call("bizMerchantUpdate", {
      params: { merchant_id: merchantId },
      body: {
        display_name: bizName.trim(),
        description: bizDesc.trim(),
        routing_mode: bizRouting,
        welcome_message: bizWelcome,
        availability: bizAvailability,
      },
    }));
    if (r) {
      setMerchant(r.merchant);
      await loadMerchants();
    }
  }

  /* —— 目录 —— */
  const [items, setItems] = useState<any[]>([]);
  const [itemId, setItemId] = useState("");

  async function loadCatalog() {
    if (!merchantId) return null;
    const r: any = await act("商品目录", () => call("bizCatalogAdmin", {
      params: { merchant_id: merchantId },
    }));
    if (r) setItems(r.items || []);
    return r;
  }
  useEffect(() => {
    if (tab === "catalog" && merchantId) loadCatalog();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, merchantId]);

  /* —— 视频号 —— */
  const [videos, setVideos] = useState<any[]>([]);
  const [videoId, setVideoId] = useState("");

  async function loadVideos() {
    if (!merchantId) return null;
    const r: any = await act("视频号内容", () => call("bizVideosAdmin", {
      params: { merchant_id: merchantId },
    }));
    if (r) setVideos(r.videos || []);
    return r;
  }
  useEffect(() => {
    if (tab === "merchant" && merchantId) loadVideos();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, merchantId]);

  /* —— 订单 —— */
  const [orders, setOrders] = useState<any[]>([]);
  const [orderId, setOrderId] = useState("");
  const [orderState, setOrderState] = useState("processing");

  async function loadOrders() {
    const r: any = await act("订单列表", () => call("bizOrdersAdmin", {
      query: { merchant_id: merchantId },
    }));
    if (r) setOrders(r.orders || []);
    return r;
  }
  useEffect(() => {
    if (tab === "orders" && merchantId) loadOrders();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, merchantId]);

  /* —— 售后 —— */
  const [tickets, setTickets] = useState<any[]>([]);
  const [ticketId, setTicketId] = useState("");
  const [ticketState, setTicketState] = useState("approved");

  async function loadTickets() {
    const r: any = await act("售后工单", () => call("bizTicketsAdmin", {
      params: { merchant_id: merchantId },
    }));
    if (r) setTickets(r.tickets || []);
    return r;
  }
  useEffect(() => {
    if (tab === "orders" && merchantId) loadTickets();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, merchantId]);

  /* —— AI 与 ERP —— */
  const [tasks, setTasks] = useState<any[]>([]);
  const [taskId, setTaskId] = useState("");
  const [deliveries, setDeliveries] = useState<any[]>([]);
  const [erpUrl, setErpUrl] = useState("");
  const [erpEnabled, setErpEnabled] = useState(true);

  async function loadAiTasks() {
    const r: any = await act("AI 工单", () => call("bizAiTasks", {
      query: { merchant_id: merchantId },
    }));
    if (r) setTasks(r.tasks || []);
    return r;
  }

  async function loadDeliveries() {
    if (!merchantId) return null;
    const r: any = await act("ERP 投递记录", () => call("bizDeliveries", {
      params: { merchant_id: merchantId },
      query: { limit: 100 },
    }));
    if (r) setDeliveries(r.deliveries || []);
    return r;
  }
  useEffect(() => {
    if (tab === "ai" && merchantId) {
      loadAiTasks();
      loadDeliveries();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, merchantId]);

  /* —— 沙盒 —— */
  const [sand, setSand] = useState<any>(null);
  const [sandStep, setSandStep] = useState("order");
  const [sandCards, setSandCards] = useState<any[]>([]);
  const [sandHistory, setSandHistory] = useState<{ step: string; payload: unknown }[]>([]);

  async function sandboxStart() {
    if (!merchantId) return;
    const r: any = await act("沙盒：连接", () => call("bizSandboxStart", {
      params: { merchant_id: merchantId },
    }));
    if (r) {
      setSand(r);
      setSandCards(Array.isArray(r.cards) ? r.cards : []);
      setSandHistory([{ step: "connect", payload: r }]);
    }
  }

  async function sandboxStep(step: string) {
    if (!merchantId || !sand) return;
    const r: any = await act("沙盒：" + step, () => call("bizSandboxStep", {
      params: { merchant_id: merchantId },
      body: {
        step,
        pairwise_connection_id: sand.pairwise_connection_id,
        message: "What do you sell?",
      },
    }));
    if (r) {
      setSandCards(Array.isArray(r.cards) ? r.cards : []);
      setSandHistory((prev) => [{ step, payload: r }, ...prev].slice(0, 12));
      if (step === "reset") setSand(null);
    }
  }

  /* —— 顾客协议演练 —— */
  const [customerKey, setCustomerKey] = useState<RouteKey>("bizCatalog");
  const [customerBody, setCustomerBody] = useState("{}");
  const [customerResult, setCustomerResult] = useState<unknown>(null);
  const [redeemToken, setRedeemToken] = useState("");
  const [redeemNonce, setRedeemNonce] = useState("console-" + Math.random().toString(36).slice(2));

  async function runCustomer() {
    const headers = sand
      ? {
          "X-Business-Pairwise": sand.pairwise_connection_id,
          "X-Business-Session": sand.session_token,
          "X-Business-Merchant": merchantId,
        }
      : {};
    const r: any = await act("顾客协议：" + customerKey, () => call(customerKey, {
      headers,
      params: { merchant_id: merchantId },
      body: customerBody.trim() ? parseJson(customerBody) : undefined,
    }));
    setCustomerResult(r);
    if (r && Array.isArray(r.cards)) setSandCards(r.cards);
  }

  async function redeem() {
    const r: any = await act("兑换连接令牌", () => call("bizRedeem", {
      body: { token: redeemToken.trim(), client_nonce: redeemNonce.trim() },
    }));
    if (r) {
      setSand(r);
      setSandCards(Array.isArray(r.cards) ? r.cards : []);
      setSandHistory([{ step: "redeem", payload: r }]);
    }
  }

  const tabs: [string, string][] = [
    ["wizard", "开店向导"],
    ["merchant", "商家与目录"],
    ["orders", "订单与售后"],
    ["ai", "AI 与 ERP"],
    ["sandbox", "沙盒演练"],
  ];
  const tabChips = tabs.map(([k, n]) => (
    <Button key={k} size="sm" variant={tab === k ? "filled" : undefined} onClick={() => setTab(k)}>
      {n}
    </Button>
  ));

  const merchantOptions: [string, string][] = merchants.map((m) => [
    m.merchant_id,
    (m.display_name || m.merchant_id) + " · " + m.onboarding_state,
  ]);

  return (
    <>
      <PanelHead title="商业套件 Business Commerce & Workflow"
        note="零配置免费开店 · 六类原生商业模块 · popopx.business.card.v1 卡片协议 · 成对匿名顾客标识（无手机号/邮箱/全局 ID）· 数字商品走权益与计量核销" />

      <div className="row" style={{ flexWrap: "wrap", gap: 6, marginBottom: 14 }}>{tabChips}</div>

      {error ? <ErrorNote error={error} /> : null}

      {tab === "wizard" ? (
        <>
          <Section title="3 步免费开店向导"
            note={onboarding && !onboarding.needs_onboarding
              ? "已有商户完成开店；向导仍可创建新商户，每个商户拥有独立的签名身份与连接入口"
              : "填写店铺资料 → 选择行业预置包 → 生成签名身份卡与可连接服务号；不需要任何外部账号或付费"}>
            <ol style={{ margin: "0 0 12px 18px", lineHeight: 1.9 }}>
              <li className={wizStep === 1 ? "mono" : undefined}>Step 1：企业/店铺名称、简介与客服接待模式</li>
              <li className={wizStep === 2 ? "mono" : undefined}>Step 2：选择行业模板，一键预置商品、时段、欢迎语与问答</li>
              <li className={wizStep === 3 ? "mono" : undefined}>Step 3：完成开店，生成身份卡与连接 URI/二维码</li>
            </ol>

            {wizStep === 1 ? (
              <div className="form-grid">
                <Field label="企业/店铺名称（必填，≤120 字）">
                  <TInput value={wizName} onChange={(e: any) => setWizName(e.target.value)}
                    placeholder="例如：山丘咖啡 / Acme Studio" />
                </Field>
                <Field label="简介（会写入签名身份卡）">
                  <TInput value={wizDesc} onChange={(e: any) => setWizDesc(e.target.value)}
                    placeholder="一句话说明你提供什么" />
                </Field>
                <Field label="客服接待模式">
                  <TSelect value={wizRouting} onChange={setWizRouting} options={ROUTING} label="客服接待模式" />
                </Field>
                <div className="span-2 row">
                  <Button variant="filled" size="sm" disabled={!wizName.trim()}
                    onClick={() => setWizStep(2)}>下一步：选择行业模板</Button>
                </div>
              </div>
            ) : null}

            {wizStep === 2 ? (
              <div className="form-grid">
                <Field label="行业模板" hint="模板会预置示例商品/服务、可用预约时段、自动客服欢迎语与常见问答；之后可随时修改">
                  <TSelect value={wizIndustry} onChange={setWizIndustry} options={INDUSTRIES} label="行业模板" />
                </Field>
                <div className="span-2 row">
                  <Button size="sm" onClick={() => setWizStep(1)}>上一步</Button>
                  <Button variant="filled" size="sm" onClick={() => wizardCreate()}>
                    创建店铺并应用「{INDUSTRIES.find(([k]) => k === wizIndustry)?.[1] || wizIndustry}」模板
                  </Button>
                </div>
              </div>
            ) : null}

            {wizStep === 3 ? (
              <div style={{ display: "grid", gap: 12 }}>
                {wizMerchant ? (
                  <>
                    <div className="stat-grid">
                      <Stat label="店铺" value={wizMerchant.display_name} sub={wizMerchant.service_id} />
                      <Stat label="行业" value={wizMerchant.industry} sub={wizMerchant.routing_mode} />
                      <Stat label="状态" value={wizMerchant.onboarding_state}
                        sub={"认证 " + wizMerchant.certification_status} />
                    </div>
                    <div className="row">
                      <Button variant="filled" size="sm" onClick={() => wizardComplete()}>
                        完成开店：生成身份卡与连接入口
                      </Button>
                      <Button size="sm" onClick={resetWizard}>重新开始向导</Button>
                    </div>
                  </>
                ) : <p className="hint">还没有创建店铺，请回到 Step 2。</p>}

                {done ? (
                  <>
                    <div className="grid2">
                      <div>
                        <h4 className="subhead">可连接服务号</h4>
                        <p className="mono" style={{ wordBreak: "break-all", fontSize: 12.5 }}>{done.uri}</p>
                        <div className="row">
                          <CopyButton value={done.uri} label="复制连接 URI" />
                          <Chip tone="g">token {done.token_prefix}…</Chip>
                        </div>
                        <p className="hint">
                          顾客用 POPOPX Chat 扫码或打开 URI 后，客户端以随机 nonce 兑换
                          成对匿名连接标识；商户侧只知道 pairwise，不知道顾客的手机号、邮箱或平台 ID。
                        </p>
                      </div>
                      <div>
                        <QrImage svg={done.qr_svg || ""} alt="商业连接二维码" />
                        {!done.qr_svg ? <p className="warnline">本机未安装 qrcode 可选依赖；URI 仍可复制使用。</p> : null}
                      </div>
                    </div>
                    <div>
                      <h4 className="subhead">签名身份卡（popopx.business.card.v1）</h4>
                      <CardPreview card={done.card} />
                      <ResultBox title="身份卡原始 JSON" payload={done.card} />
                    </div>
                  </>
                ) : null}
              </div>
            ) : null}
          </Section>

          <Section title="现有商户" note="每个商户独立签名、独立目录与独立客户关系；选择商户后可进入其余页签管理">
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadMerchants()}>刷新</Button>
              <Button size="sm" onClick={() => loadOverview()}>刷新总览</Button>
            </div>
            {overview ? (
              <div className="stat-grid">
                <Stat label="商户" value={fmtInt(overview.merchants?.total)}
                  sub={"ready " + fmtInt(overview.merchants?.ready)} />
                <Stat label="商品" value={fmtInt(overview.catalog?.items)}
                  sub={"listed " + fmtInt(overview.catalog?.listed)} />
                <Stat label="订单" value={fmtInt(overview.orders?.total)} />
                <Stat label="待处理售后" value={fmtInt(overview.after_sales?.open)} />
                <Stat label="ERP 待投递" value={fmtInt(overview.erp_deliveries?.pending)}
                  sub={"dead " + fmtInt(overview.erp_deliveries?.dead_letter)} />
              </div>
            ) : null}
            <Table rows={merchants} cols={[
              { label: "merchant_id", render: (m: any) => <span className="mono">{short(m.merchant_id, 20)}</span> },
              { label: "店铺", render: (m: any) => m.display_name },
              { label: "service_id", render: (m: any) => <span className="mono">{m.service_id}</span> },
              { label: "行业", render: (m: any) => m.industry },
              { label: "接待", render: (m: any) => m.routing_mode },
              { label: "状态", render: (m: any) => (
                <Chip tone={m.onboarding_state === "ready" ? "g" : "w"}>{m.onboarding_state}</Chip>
              ) },
            ]} />
          </Section>
        </>
      ) : null}

      {tab === "merchant" ? (
        <>
          <Section title="选择商户">
            <div className="row" style={{ marginBottom: 8, flexWrap: "wrap" }}>
              <div style={{ minWidth: 320 }}>
                <TSelect value={merchantId} onChange={(v) => { setMerchantId(v); loadMerchant(v); }}
                  options={merchantOptions} label="选择商户" />
              </div>
              <Button size="sm" onClick={() => loadMerchant()}>读取档案</Button>
              <Button size="sm" onClick={() => loadMerchantList()}>刷新列表</Button>
            </div>
            {merchant ? (
              <div className="stat-grid">
                <Stat label="店铺" value={merchant.display_name} sub={merchant.service_id} />
                <Stat label="merchant_id" value={<span className="mono">{short(merchant.merchant_id, 22)}</span>}
                  sub={merchant.industry} />
                <Stat label="接待模式" value={merchant.routing_mode} sub={merchant.availability} />
                <Stat label="认证" value={merchant.certification_status} sub={merchant.onboarding_state} />
              </div>
            ) : <p className="hint">选择商户后读取档案。</p>}
            {card ? (
              <>
                <h4 className="subhead">签名身份卡</h4>
                <CardPreview card={card} />
                <ResultBox title="身份卡原始 JSON" payload={card} />
              </>
            ) : null}
          </Section>

          <Section title="资料与行业模板" note="修改会立即反映到之后下发的签名身份卡；重新应用模板只会补齐缺失的种子商品与时段，不覆盖已改内容">
            <div className="form-grid">
              <Field label="店铺名称">
                <TInput value={bizName} onChange={(e: any) => setBizName(e.target.value)} />
              </Field>
              <Field label="简介">
                <TInput value={bizDesc} onChange={(e: any) => setBizDesc(e.target.value)} />
              </Field>
              <Field label="接待模式">
                <TSelect value={bizRouting} onChange={setBizRouting} options={ROUTING} label="接待模式" />
              </Field>
              <Field label="可用状态" hint="online / away / offline">
                <TInput value={bizAvailability} onChange={(e: any) => setBizAvailability(e.target.value)} />
              </Field>
              <Field label="自动客服欢迎语" className="span-2">
                <TInput value={bizWelcome} onChange={(e: any) => setBizWelcome(e.target.value)} />
              </Field>
              <div className="span-2 row">
                <Button variant="filled" size="sm" onClick={() => saveMerchant()} disabled={!merchantId}>
                  保存资料
                </Button>
              </div>
            </div>
            <div className="row" style={{ marginTop: 12, flexWrap: "wrap" }}>
              <div style={{ minWidth: 260 }}>
                <TSelect value={applyIndustry} onChange={setApplyIndustry} options={INDUSTRIES} label="行业模板" />
              </div>
              <Button size="sm" disabled={!merchantId} onClick={() => act("重新应用行业模板", () => call("bizTemplate", {
                params: { merchant_id: merchantId }, body: { industry: applyIndustry },
              })).then(() => loadCatalog())}>应用行业模板</Button>
            </div>
          </Section>

          <Section title="商品目录" note="四种履约类型：physical_goods / local_service / digital_entitlement / ai_compute；后两者由权益与计量引擎核销，目录与卡片拒绝任何外部支付链接">
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadCatalog()}>刷新目录</Button>
            </div>
            <Table rows={items} cols={[
              { label: "item_id", render: (i: any) => <span className="mono">{short(i.item_id, 20)}</span> },
              { label: "标题", render: (i: any) => i.title },
              { label: "履约", render: (i: any) => <Chip tone={i.fulfillment_type === "physical_goods" ? "i" : "g"}>{i.fulfillment_type}</Chip> },
              { label: "价格(分)", render: (i: any) => fmtInt(i.price_minor) + " " + i.currency },
              { label: "库存", render: (i: any) => fmtInt(i.inventory) },
              { label: "上架", render: (i: any) => <Chip tone={i.listing_state === "listed" ? "g" : "w"}>{i.listing_state}</Chip> },
            ]} />
            <div style={{ display: "grid", gap: 12, marginTop: 12 }}>
              <ActionBlock title="新建商品"
                hint="数字/算力商品不需要库存；ai_compute 建议在 metadata 里写明 credit_unit"
                body={'{"external_item_id": "sku.handmade.mug", "title": "手作马克杯",\n "description": "每只略有不同。", "fulfillment_type": "physical_goods",\n "price_minor": 5900, "currency": "CNY", "inventory": 20}'}
                onRun={(t) => act("新建商品", () => call("bizCatalogCreate", {
                  params: { merchant_id: merchantId }, body: parseJson(t),
                })).then(() => loadCatalog())} />
              <ActionBlock title="批量同步目录"
                hint="按 external_item_id 幂等：存在则更新，不存在则创建"
                body={'{"items": [{"external_item_id": "sku.handmade.mug", "title": "手作马克杯",\n "fulfillment_type": "physical_goods", "price_minor": 6200, "currency": "CNY", "inventory": 18}]}'}
                onRun={(t) => act("同步目录", () => call("bizCatalogSync", {
                  params: { merchant_id: merchantId }, body: parseJson(t),
                })).then(() => loadCatalog())} />
              <Field label="目标 item_id（更新单个商品）">
                <TInput value={itemId} onChange={(e: any) => setItemId(e.target.value)} placeholder="item_…" />
              </Field>
              <ActionBlock title="更新单个商品"
                body={'{"price_minor": 5500, "inventory": 16, "listing_state": "listed"}'}
                onRun={(t) => act("更新商品", () => call("bizCatalogUpdate", {
                  params: { merchant_id: merchantId, item_id: itemId }, body: parseJson(t),
                })).then(() => loadCatalog())} />
              <ActionBlock title="发布可预约时段"
                hint="starts_at_ms/ends_at_ms 为毫秒时间戳；留空 item_id 表示通用时段"
                body={'{"slots": [{"starts_at_ms": 1893456000000, "ends_at_ms": 1893459600000,\n "capacity": 1, "item_id": ""}]}'}
                onRun={(t) => act("发布时段", () => call("bizSlotsPublish", {
                  params: { merchant_id: merchantId }, body: parseJson(t),
                }))} />
              <ActionBlock title="新增知识库问答"
                hint="AI 客服先查知识库；未命中且无人接单时生成需要人工审批的任务"
                body={'{"title": "退换货政策", "body": "签收后 7 天内可申请无理由退货，数字商品激活后不支持退款。"}'}
                onRun={(t) => act("新增知识库", () => call("bizKbAdd", {
                  params: { merchant_id: merchantId }, body: parseJson(t),
                }))} />
            </div>
          </Section>

          <Section title="视频号内容" note="上架视频号条目：封面、标题、时长与加密媒体访问引用；付费视频绑定 digital_entitlement 商品，购买后自动解锁 /h5/ 签名播放器页面；卡片类型 video_content">
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadVideos()}>刷新视频号</Button>
            </div>
            <Table rows={videos} cols={[
              { label: "video_id", render: (v: any) => <span className="mono">{short(v.video_id, 20)}</span> },
              { label: "标题", render: (v: any) => v.title },
              { label: "时长(秒)", render: (v: any) => Math.round((v.duration_ms || 0) / 1000) },
              { label: "付费权益", render: (v: any) => v.required_item_id
                ? <Chip tone="w">{short(v.required_item_id, 14)}</Chip>
                : <Chip tone="g">公开</Chip> },
              { label: "上架", render: (v: any) => <Chip tone={v.listing_state === "listed" ? "g" : "w"}>{v.listing_state}</Chip> },
              { label: "H5 播放", render: (v: any) => linkTo("videoH5", "打开 H5", { video_id: v.video_id }, { className: "mono" }) },
            ]} />
            <div style={{ display: "grid", gap: 12, marginTop: 12 }}>
              <ActionBlock title="新建并上架视频"
                hint="media_ref 为原始访问引用，入库即封装（vault 或单向 vref_）；required_item_id 留空表示公开视频"
                body={'{"title": "创作者手记 01", "description": "幕后花絮",\n "cover_url": "https://cdn.example.test/cover.jpg",\n "duration_ms": 90000, "media_ref": "xftp://media/ep01.mp4",\n "external_video_id": "ep01", "listing_state": "listed"}'}
                onRun={(t) => act("新建视频", () => call("bizVideoCreate", {
                  params: { merchant_id: merchantId }, body: parseJson(t),
                })).then(() => loadVideos())} />
              <Field label="目标 video_id（更新单个视频）">
                <TInput value={videoId} onChange={(e: any) => setVideoId(e.target.value)} placeholder="vid_…" />
              </Field>
              <ActionBlock title="更新视频（上/下架或替换标题）"
                body={'{"listing_state": "listed", "title": "创作者手记 01（修订）"}'}
                onRun={(t) => act("更新视频", () => call("bizVideoUpdate", {
                  params: { merchant_id: merchantId, video_id: videoId }, body: parseJson(t),
                })).then(() => loadVideos())} />
            </div>
          </Section>
        </>
      ) : null}

      {tab === "orders" ? (
        <>
          <Section title="订单状态机" note="draft → pending_confirmation → confirmed → processing → fulfilled → completed；取消/退款会回补库存；每次流转都会生成新的订单卡并触发 ERP 出站（已配置且启用时）">
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadOrders()}>刷新订单</Button>
            </div>
            <Table rows={orders} cols={[
              { label: "order_id", render: (o: any) => <span className="mono">{short(o.order_id, 20)}</span> },
              { label: "顾客（pairwise）", render: (o: any) => <span className="mono">{short(o.pairwise_connection_id, 20)}</span> },
              { label: "金额(分)", render: (o: any) => fmtInt(o.total_minor) + " " + o.currency },
              { label: "状态", render: (o: any) => <Chip tone={o.state === "completed" ? "g" : o.state === "cancelled" || o.state === "refunded" ? "b" : "w"}>{o.state}</Chip> },
              { label: "外部单号", render: (o: any) => o.external_order_id ? <span className="mono">{o.external_order_id}</span> : "—" },
              { label: "更新时间", render: (o: any) => ago(o.updated_at_ms) },
            ]} />
            <div style={{ display: "grid", gap: 12, marginTop: 12 }}>
              <div className="grid2">
                <Field label="目标 order_id">
                  <TInput value={orderId} onChange={(e: any) => setOrderId(e.target.value)} placeholder="ord_…" />
                </Field>
                <Field label="目标状态">
                  <TSelect value={orderState} onChange={setOrderState} options={ORDER_STATES} label="订单目标状态" />
                </Field>
              </div>
              <div className="row" style={{ flexWrap: "wrap" }}>
                <Button size="sm" onClick={() => act("流转订单", () => call("bizOrderTransition", {
                  params: { order_id: orderId }, body: { state: orderState },
                })).then(() => loadOrders())}>执行流转</Button>
                <Button size="sm" onClick={() => act("绑定外部单号", () => call("bizOrderExternal", {
                  params: { order_id: orderId }, body: { external_order_id: "EXT-" + Date.now().toString(36) },
                })).then(() => loadOrders())}>绑定外部单号</Button>
              </div>
            </div>
          </Section>

          <Section title="售后工单" note="顾客在卡片里发起退款/退货/咨询；商户审批后完成退款会流转订单并回补库存。工单卡片只带相对动作端点，不含外部支付链接">
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadTickets()}>刷新工单</Button>
            </div>
            <Table rows={tickets} cols={[
              { label: "ticket_id", render: (t: any) => <span className="mono">{short(t.ticket_id, 20)}</span> },
              { label: "类型", render: (t: any) => t.kind },
              { label: "原因", render: (t: any) => <span title={t.reason}>{short(t.reason, 40)}</span> },
              { label: "订单", render: (t: any) => t.order_id ? <span className="mono">{short(t.order_id, 18)}</span> : "—" },
              { label: "状态", render: (t: any) => <Chip tone={t.state === "resolved" || t.state === "approved" ? "g" : t.state === "open" ? "w" : "b"}>{t.state}</Chip> },
              { label: "更新时间", render: (t: any) => ago(t.updated_at_ms) },
            ]} />
            <div style={{ display: "grid", gap: 12, marginTop: 12 }}>
              <div className="grid2">
                <Field label="目标 ticket_id">
                  <TInput value={ticketId} onChange={(e: any) => setTicketId(e.target.value)} placeholder="tc_…" />
                </Field>
                <Field label="目标状态">
                  <TSelect value={ticketState} onChange={setTicketState} options={[
                    ["approved", "approved"], ["rejected", "rejected"],
                    ["resolved", "resolved"], ["cancelled", "cancelled"],
                  ]} label="售后目标状态" />
                </Field>
              </div>
              <div className="row">
                <Button size="sm" onClick={() => act("更新工单", () => call("bizTicketUpdate", {
                  params: { ticket_id: ticketId }, body: { state: ticketState },
                })).then(() => loadTickets())}>更新工单</Button>
                <Button size="sm" onClick={() => act("完成退款", () => call("bizTicketRefund", {
                  params: { ticket_id: ticketId }, body: {},
                })).then(() => { loadTickets(); loadOrders(); })}>完成退款</Button>
              </div>
            </div>
          </Section>
        </>
      ) : null}

      {tab === "ai" ? (
        <>
          <Section title="AI 客服与人工任务" note="AI 先查商户知识库与商品目录；超出能力或顾客要求人工时生成 human_review 任务，审批后附带卡片回复，完成结果回写流程">
            <div className="row" style={{ marginBottom: 8 }}>
              <Button size="sm" onClick={() => loadAiTasks()}>刷新任务</Button>
            </div>
            <Table rows={tasks} cols={[
              { label: "task_id", render: (t: any) => <span className="mono">{short(t.task_id, 20)}</span> },
              { label: "顾客（pairwise）", render: (t: any) => <span className="mono">{short(t.pairwise_connection_id, 20)}</span> },
              { label: "问题", render: (t: any) => <span title={t.question}>{short(t.question, 48)}</span> },
              { label: "状态", render: (t: any) => <Chip tone={t.state === "completed" ? "g" : t.state === "pending_review" ? "w" : "b"}>{t.state}</Chip> },
              { label: "创建", render: (t: any) => ago(t.created_at_ms) },
            ]} />
            <div style={{ display: "grid", gap: 12, marginTop: 12 }}>
              <Field label="目标 task_id">
                <TInput value={taskId} onChange={(e: any) => setTaskId(e.target.value)} placeholder="task_…" />
              </Field>
              <div className="row">
                <Button size="sm" onClick={() => act("审批 AI 任务", () => call("bizAiApprove", {
                  params: { task_id: taskId }, body: {},
                })).then(() => loadAiTasks())}>审批通过</Button>
              </div>
              <ActionBlock title="完成 AI 任务" hint="附带的人工答复会作为卡片回复顾客；ok=false 表示无法处理并转入售后"
                body={'{"ok": true, "result": {"answer": "已为您登记，客服会在 24 小时内联系。"}}'}
                onRun={(t) => act("完成 AI 任务", () => call("bizAiComplete", {
                  params: { task_id: taskId }, body: parseJson(t),
                })).then(() => loadAiTasks())} />
            </div>
          </Section>

          <Section title="ERP 出站与回调" note="出站事件按商户密钥做 HMAC-SHA256（X-Popopx-Signature），失败指数退避、可重放，超过上限进入 dead_letter；入站回调先验签再解析，event_id 按商户去重">
            <div className="form-grid">
              <Field label="ERP Webhook URL" hint="留空保存表示停用出站；回调地址模板：POST /api/v1/business/erp/inbound/{merchant_id}">
                <TInput value={erpUrl} onChange={(e: any) => setErpUrl(e.target.value)} placeholder="https://erp.example.com/popopx" />
              </Field>
              <Field label="启用出站">
                <Check label={erpEnabled ? "已启用" : "已停用"} checked={erpEnabled} onChange={setErpEnabled} />
              </Field>
            </div>
            <div className="row" style={{ marginTop: 8, flexWrap: "wrap" }}>
              <Button size="sm" onClick={() => act("配置 ERP", () => call("bizErpConfigure", {
                params: { merchant_id: merchantId }, body: { webhook_url: erpUrl.trim(), enabled: erpEnabled },
              }))}>保存 ERP 配置</Button>
              <Button size="sm" onClick={() => act("立即补投", () => call("bizErpFlush", {
                params: { merchant_id: merchantId }, body: {},
              })).then(() => loadDeliveries())}>立即补投</Button>
              <Button size="sm" onClick={() => loadDeliveries()}>刷新投递记录</Button>
            </div>
            <Table rows={deliveries} cols={[
              { label: "event_id", render: (d: any) => <span className="mono">{short(d.event_id, 18)}</span> },
              { label: "方向", render: (d: any) => d.direction },
              { label: "类型", render: (d: any) => d.event_type },
              { label: "状态", render: (d: any) => <Chip tone={d.status === "delivered" ? "g" : d.status === "dead_letter" ? "b" : "w"}>{d.status}</Chip> },
              { label: "尝试", render: (d: any) => fmtInt(d.attempts) },
              { label: "下次重试", render: (d: any) => d.next_attempt_at_ms ? ago(d.next_attempt_at_ms) : "—" },
              { label: "响应", render: (d: any) => d.last_status ? String(d.last_status) : "—" },
            ]} />
          </Section>
        </>
      ) : null}

      {tab === "sandbox" ? (
        <>
          <Section title="内置互动沙盒" note="不需要外接 ERP 或手机端：服务端用真实 consent/session 机制模拟一位顾客，逐步返回客户端将收到的 popopx.business.card.v1 卡片">
            <div className="row" style={{ marginBottom: 8, flexWrap: "wrap" }}>
              <Button variant="filled" size="sm" onClick={() => sandboxStart()} disabled={!merchantId}>
                开始沙盒（生成 pairwise 会话）
              </Button>
              {sand && <Chip tone="g">pairwise {short(sand.pairwise_connection_id, 22)}</Chip>}
              {!merchantId ? <span className="warnline">先在「商家与目录」选择商户。</span> : null}
            </div>
            <p className="hint">
              沙盒会话保存在页面内存里；关闭页面或在最后一步执行「撤销同意并断开」后，
              会话令牌与由同意派生的权益立刻失效，数据库里只留下不可逆的成对标识。
            </p>
            {sand ? (
              <>
                <div className="row" style={{ flexWrap: "wrap", gap: 6, margin: "10px 0" }}>
                  {SANDBOX_STEPS.filter(([k]) => k !== "connect").map(([k, n]) => (
                    <Button key={k} size="sm" onClick={() => sandboxStep(k)}>{n}</Button>
                  ))}
                </div>
                <div className="grid2">
                  <div>
                    <h4 className="subhead">最近一次返回的卡片</h4>
                    {sandCards.length ? sandCards.map((c, i) => <CardPreview key={i} card={c} />) : (
                      <p className="hint">点击上方任一步骤生成卡片。</p>
                    )}
                  </div>
                  <div>
                    <h4 className="subhead">会话摘要</h4>
                    <p className="mono" style={{ fontSize: 12 }}>
                      merchant {short(sand.merchant?.merchant_id || merchantId, 22)}<br />
                      pairwise {short(sand.pairwise_connection_id, 26)}<br />
                      scopes {Array.isArray(sand.consent?.scopes) ? sand.consent.scopes.join(", ") : "—"}
                    </p>
                  </div>
                </div>
              </>
            ) : null}
          </Section>

          <Section title="顾客协议演练" note="用沙盒会话直接调用顾客侧公开路由（带 X-Business-Pairwise / X-Business-Session），看到的是真实客户端会收到的响应；成对标识之外没有任何用户信息">
            <div className="form-grid">
              <Field label="顾客路由">
                <TSelect value={customerKey} onChange={(v) => setCustomerKey(v as RouteKey)}
                  options={CUSTOMER_ROUTES.map((r) => [r.key, r.label])} label="顾客路由" />
              </Field>
              <Field label="请求体（JSON；GET 可留空）">
                <TextArea rows={3} className="mono" value={customerBody}
                  onChange={(e: any) => setCustomerBody(e.target.value)} aria-label="顾客请求体" />
              </Field>
            </div>
            <div className="row" style={{ marginTop: 8, flexWrap: "wrap" }}>
              <Button size="sm" onClick={() => runCustomer()}>{sand ? "以沙盒会话发送" : "发送（无会话）"}</Button>
              <Button size="sm" onClick={() => { setCustomerBody("{}"); setCustomerResult(null); }}>清空</Button>
            </div>
            {customerResult !== null ? <ResultBox title="顾客路由响应" payload={customerResult} /> : null}
            <h4 className="subhead" style={{ marginTop: 16 }}>连接令牌兑换（顾客首次连接）</h4>
            <div className="form-grid">
              <Field label="连接令牌（bct_…）" hint="完成开店或沙盒开始时由服务端签发">
                <TInput value={redeemToken} onChange={(e: any) => setRedeemToken(e.target.value)} mono placeholder="bct_…" />
              </Field>
              <Field label="客户端随机 nonce" hint="同一 nonce 重放会被拒绝；这里每次使用新的随机值">
                <TInput value={redeemNonce} onChange={(e: any) => setRedeemNonce(e.target.value)} mono />
              </Field>
            </div>
            <div className="row" style={{ marginTop: 8 }}>
              <Button size="sm" onClick={() => redeem()} disabled={!redeemToken.trim() || !redeemNonce.trim()}>
                兑换为 pairwise 会话
              </Button>
            </div>
          </Section>
        </>
      ) : null}

      <Section title="最近结果" note="最近 14 次操作的服务端原始响应">
        {out.length ? (
          out.map((item, i) => <ResultBox key={i} title={item.title} payload={item.payload} />)
        ) : (
          <p className="hint">还没有操作。所有管理操作都要求管理令牌。</p>
        )}
      </Section>
    </>
  );
}
