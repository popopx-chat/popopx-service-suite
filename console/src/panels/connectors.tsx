import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call } from "../api";
import { TInput, TSelect } from "../controls";
import { ago, fmtInt, inOrAgo, short } from "../format";
import { Chip, ErrorNote, PanelHead, ResultBox, Section, Table } from "../ui";

interface OutBox {
  title: string;
  payload: unknown;
}

const STOCK_OPTIONS: [string, string][] = [
  ["in_stock", "in_stock"],
  ["preorder", "preorder"],
  ["out_of_stock", "out_of_stock"],
  ["discontinued", "discontinued"],
];

const RECEIVER_KINDS: [string, string][] = [
  ["google_sheets", "google_sheets"],
  ["notion", "notion"],
  ["generic", "generic"],
];

const SIGN_ENDPOINTS = [
  {
    key: "paymentWebhook",
    route: "POST /api/v1/connectors/payment/webhook",
    proof: "Stripe-Signature 或 X-Popopx-Signature（t=…,v1=… HMAC-SHA256，300 秒窗口）",
  },
  {
    key: "commerceWebhook",
    route: "POST /api/v1/connectors/commerce/webhook",
    proof: "X-Shopify-Hmac-Sha256 或 X-WC-Webhook-Signature（base64 HMAC）",
  },
  {
    key: "paymentRefund",
    route: "POST /api/v1/admin/connectors/payment/refund",
    proof: "根管理令牌 + X-Popopx-Signature 双凭据；控制台不持有退款密钥",
  },
];

export function ConnectorsPanel() {
  /* —— 支付 —— */
  const [payAmount, setPayAmount] = useState("");
  const [payCurrency, setPayCurrency] = useState("CNY");
  const [payCredits, setPayCredits] = useState("");
  const [payPlan, setPayPlan] = useState("");
  const [payUrl, setPayUrl] = useState("");
  const [payOrder, setPayOrder] = useState("");
  const [payOut, setPayOut] = useState<OutBox | null>(null);
  const [payError, setPayError] = useState<unknown>(null);
  const [sessions, setSessions] = useState<any[]>([]);
  const [sessionsError, setSessionsError] = useState<unknown>(null);
  const [refunds, setRefunds] = useState<any[]>([]);
  const [refundsError, setRefundsError] = useState<unknown>(null);

  /* —— 电商 —— */
  const [skuId, setSkuId] = useState("");
  const [skuName, setSkuName] = useState("");
  const [skuPrice, setSkuPrice] = useState("");
  const [skuCurrency, setSkuCurrency] = useState("CNY");
  const [skuStock, setSkuStock] = useState("in_stock");
  const [skuOut, setSkuOut] = useState<OutBox | null>(null);
  const [skuError, setSkuError] = useState<unknown>(null);
  const [skus, setSkus] = useState<any[]>([]);
  const [skusError, setSkusError] = useState<unknown>(null);
  const [ordSku, setOrdSku] = useState("");
  const [ordQty, setOrdQty] = useState("1");
  const [ordRef, setOrdRef] = useState("");
  const [ordOut, setOrdOut] = useState<OutBox | null>(null);
  const [ordError, setOrdError] = useState<unknown>(null);
  const [orders, setOrders] = useState<any[]>([]);
  const [ordersError, setOrdersError] = useState<unknown>(null);

  /* —— 文档 / 表格 —— */
  const [recvKind, setRecvKind] = useState("google_sheets");
  const [recvUrl, setRecvUrl] = useState("");
  const [recvSecret, setRecvSecret] = useState("");
  const [receivers, setReceivers] = useState<any[]>([]);
  const [allowedDomains, setAllowedDomains] = useState<string[] | null>(null);
  const [docsOut, setDocsOut] = useState<OutBox | null>(null);
  const [docsError, setDocsError] = useState<unknown>(null);
  const [docsListError, setDocsListError] = useState<unknown>(null);

  async function loadSessions() {
    try {
      const r = await call("paymentSessions", { query: { limit: 50 } });
      setSessions(r.sessions || []);
      setSessionsError(null);
    } catch (e) {
      setSessionsError(e);
    }
  }

  async function loadRefunds() {
    try {
      const r = await call("paymentRefunds", { query: { limit: 50 } });
      setRefunds(r.refunds || []);
      setRefundsError(null);
    } catch (e) {
      setRefundsError(e);
    }
  }

  async function loadSkus() {
    try {
      const r = await call("commerceSkus", { query: { limit: 100, include_inactive: "true" } });
      setSkus(r.skus || []);
      setSkusError(null);
    } catch (e) {
      setSkusError(e);
    }
  }

  async function loadOrders() {
    try {
      const r = await call("commerceOrders", { query: { limit: 100 } });
      setOrders(r.orders || []);
      setOrdersError(null);
    } catch (e) {
      setOrdersError(e);
    }
  }

  async function loadDocs() {
    try {
      const r = await call("docsReceivers");
      setReceivers(r.receivers || []);
      setAllowedDomains(r.allowed_domains || []);
      setDocsListError(null);
    } catch (e) {
      setDocsListError(e);
    }
  }

  useEffect(() => {
    loadSessions();
    loadRefunds();
    loadSkus();
    loadOrders();
    loadDocs();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function createCheckout() {
    const body: Record<string, unknown> = {
      amount_cents: Number(payAmount),
      checkout_url: payUrl.trim(),
    };
    if (payCurrency.trim()) body.currency = payCurrency.trim();
    if (payCredits.trim()) body.credits = Number(payCredits);
    if (payPlan.trim()) body.plan = payPlan.trim();
    if (payOrder.trim()) body.order_id = payOrder.trim();
    try {
      const r = await call("paymentCheckout", { body });
      setPayError(null);
      setPayOut({ title: "创建收银卡片", payload: r });
      await loadSessions();
    } catch (e) {
      setPayOut(null);
      setPayError(e);
    }
  }

  async function showSession(sessionId: string) {
    try {
      const r = await call("paymentSession", { params: { session_id: sessionId } });
      setPayError(null);
      setPayOut({ title: "详情", payload: r });
    } catch (e) {
      setPayOut(null);
      setPayError(e);
    }
  }

  async function saveSku() {
    try {
      const r = await call("commerceSkuUpsert", {
        body: {
          sku: {
            sku_id: skuId.trim(),
            name: skuName.trim(),
            price_cents: Number(skuPrice),
            currency: skuCurrency.trim(),
            stock_status: skuStock,
            active: true,
          },
        },
      });
      setSkuError(null);
      setSkuOut({ title: "保存 SKU", payload: r });
      await loadSkus();
    } catch (e) {
      setSkuOut(null);
      setSkuError(e);
    }
  }

  async function createOrder() {
    try {
      const r = await call("commerceOrderNew", {
        body: {
          sku_id: ordSku.trim(),
          quantity: Number(ordQty),
          external_ref: ordRef.trim(),
        },
      });
      setOrdError(null);
      setOrdOut({ title: "创建订单", payload: r });
      await loadOrders();
    } catch (e) {
      setOrdOut(null);
      setOrdError(e);
    }
  }

  async function confirmOrder(orderId: string) {
    const receipt = window.prompt("粘贴用户端生成的 pxaa1. 回执", "");
    if (!receipt) return;
    try {
      const r = await call("commerceConfirm", {
        params: { order_id: orderId },
        body: { receipt: receipt.trim() },
      });
      setOrdError(null);
      setOrdOut({ title: "回执确认", payload: r });
      await loadOrders();
    } catch (e) {
      setOrdOut(null);
      setOrdError(e);
    }
  }

  async function fulfillOrder(orderId: string) {
    try {
      const r = await call("commerceFulfill", { params: { order_id: orderId } });
      setOrdError(null);
      setOrdOut({ title: "履约", payload: r });
      await loadOrders();
    } catch (e) {
      setOrdOut(null);
      setOrdError(e);
    }
  }

  async function refundOrder(orderId: string) {
    if (!window.confirm("订单退款只改变订单状态；POPX-CP 扣回请走支付退款端点。确认？")) return;
    try {
      const r = await call("commerceRefund", { params: { order_id: orderId } });
      setOrdError(null);
      setOrdOut({ title: "退款", payload: r });
      await loadOrders();
    } catch (e) {
      setOrdOut(null);
      setOrdError(e);
    }
  }

  async function addReceiver() {
    try {
      const r = await call("docsReceiverAdd", {
        body: { kind: recvKind, url: recvUrl.trim(), secret: recvSecret },
      });
      setDocsError(null);
      setDocsOut({ title: "注册接收端", payload: r });
      await loadDocs();
    } catch (e) {
      setDocsOut(null);
      setDocsError(e);
    }
  }

  async function toggleReceiver(x: any) {
    try {
      const r = await call("docsReceiverActive", {
        params: { receiver_id: x.receiver_id },
        body: { active: !x.active },
      });
      setDocsError(null);
      setDocsOut({ title: x.active ? "停用" : "启用", payload: r });
      await loadDocs();
    } catch (e) {
      setDocsOut(null);
      setDocsError(e);
    }
  }

  async function pushDocs(x: any) {
    const raw = window.prompt(
      "粘贴要推送的 JSON（姓名/电话/卡号等字段会在发送前被剥离）",
      '{"event":"booking_receipt","entries":[{"slot_id":"slot_1","amount_cents":9900}]}',
    );
    if (!raw) return;
    let payload: unknown;
    try {
      payload = JSON.parse(raw);
    } catch (e) {
      setDocsOut(null);
      setDocsError(new Error("JSON 解析失败：" + (e as Error).message));
      return;
    }
    try {
      const r = await call("docsPush", {
        params: { receiver_id: x.receiver_id },
        body: { payload: payload, event: "summary" },
      });
      setDocsError(null);
      setDocsOut({ title: "推送", payload: r });
    } catch (e) {
      setDocsOut(null);
      setDocsError(e);
    }
  }

  async function pullMenu(x: any) {
    try {
      const r = await call("docsPull", { params: { receiver_id: x.receiver_id } });
      setDocsError(null);
      setDocsOut({ title: "拉取菜单", payload: r });
    } catch (e) {
      setDocsOut(null);
      setDocsError(e);
    }
  }

  return (
    <>
      <PanelHead title="商业连接器" note="支付网关 · 电商订单 · 文档与表格同步" />

      <Section
        title="支付结算"
        note="卡号与持卡人信息从不经过网关；回调必须带时间戳签名，重复 event_id 不重复发放 POPX-CP"
      >
        <div className="row">
          <TInput
            className="mini"
            type="number"
            placeholder="金额（分）"
            value={payAmount}
            onChange={(e) => setPayAmount(e.target.value)}
          />
          <TInput className="mini" placeholder="CNY" value={payCurrency} onChange={(e) => setPayCurrency(e.target.value)} />
          <TInput
            className="mini"
            type="number"
            placeholder="赠 POPX-CP"
            value={payCredits}
            onChange={(e) => setPayCredits(e.target.value)}
          />
          <TInput className="mini" placeholder="订阅计划名（可选）" value={payPlan} onChange={(e) => setPayPlan(e.target.value)} />
        </div>
        <div className="row" style={{ margin: "8px 0" }}>
          <TInput placeholder="商户收银台 https://…" value={payUrl} onChange={(e) => setPayUrl(e.target.value)} />
          <TInput
            className="mini"
            placeholder="关联订单 order_id（可选）"
            value={payOrder}
            onChange={(e) => setPayOrder(e.target.value)}
          />
          <Button variant="filled" onClick={createCheckout}>
            创建收银卡片
          </Button>
        </div>
        {payError ? <ErrorNote error={payError} /> : null}
        {payOut && <ResultBox title={payOut.title} payload={payOut.payload} />}
        <div className="row" style={{ margin: "10px 0" }}>
          <Button size="sm" onClick={loadSessions}>
            刷新会话
          </Button>
          <Button size="sm" onClick={loadRefunds}>
            刷新退款
          </Button>
        </div>
        {sessionsError ? (
          <ErrorNote error={sessionsError} />
        ) : (
          <Table
            rows={sessions}
            empty="（还没有收银会话）"
            cols={[
              { label: "会话", render: (s) => <span className="mono">{short(s.session_id, 10, 6)}</span> },
              { label: "金额", render: (s) => fmtInt(s.amount_cents) + " " + s.currency },
              { label: "POPX-CP", render: (s) => (s.credits ? fmtInt(s.credits) : "—") },
              { label: "计划", render: (s) => s.plan || "—" },
              { label: "状态", render: (s) => <Chip tone={s.status === "paid" ? "g" : ""}>{s.status || ""}</Chip> },
              { label: "订单", render: (s) => s.order_id || "—" },
              { label: "到期", render: (s) => inOrAgo(s.expires_at_ms) },
              {
                label: "操作",
                render: (s) => (
                  <Button size="sm" onClick={() => showSession(s.session_id)}>
                    详情
                  </Button>
                ),
              },
            ]}
          />
        )}
        {refundsError ? (
          <ErrorNote error={refundsError} />
        ) : (
          <Table
            rows={refunds}
            empty="（还没有退款）"
            cols={[
              { label: "退款", render: (f) => <span className="mono">{short(f.refund_id, 10, 6)}</span> },
              { label: "会话", render: (f) => <span className="mono">{short(f.session_id, 10, 6)}</span> },
              { label: "金额", render: (f) => fmtInt(f.amount_cents) },
              { label: "扣回 CP", render: (f) => (f.credits_revoked ? fmtInt(f.credits_revoked) : "—") },
              { label: "状态", render: (f) => <Chip tone={f.status === "applied" ? "g" : "w"}>{f.status || ""}</Chip> },
              { label: "时间", render: (f) => ago(f.created_at_ms) },
            ]}
          />
        )}
      </Section>

      <Section
        title="电商 SKU 与订单"
        note="订单先进入待支付，需要用户端的 pxaa1 回执确认；付款回调核对金额后才进入已支付，履约/退款是单向流转"
      >
        <div className="row">
          <TInput className="mini" placeholder="sku_id" value={skuId} onChange={(e) => setSkuId(e.target.value)} />
          <TInput className="mini" placeholder="商品名" value={skuName} onChange={(e) => setSkuName(e.target.value)} />
          <TInput
            className="mini"
            type="number"
            placeholder="价格（分）"
            value={skuPrice}
            onChange={(e) => setSkuPrice(e.target.value)}
          />
          <TInput className="mini" placeholder="CNY" value={skuCurrency} onChange={(e) => setSkuCurrency(e.target.value)} />
          <div style={{ flex: "1 1 150px", minWidth: 150 }}>
            <TSelect label="库存状态" value={skuStock} onChange={setSkuStock} options={STOCK_OPTIONS} />
          </div>
          <Button size="sm" onClick={saveSku}>
            保存 SKU
          </Button>
        </div>
        {skuError ? <ErrorNote error={skuError} /> : null}
        {skuOut && <ResultBox title={skuOut.title} payload={skuOut.payload} />}
        {skusError ? (
          <ErrorNote error={skusError} />
        ) : (
          <Table
            rows={skus}
            empty="（还没有 SKU）"
            cols={[
              { label: "sku_id", render: (s) => <span className="mono">{s.sku_id}</span> },
              { label: "名称", render: (s) => s.name },
              { label: "价格", render: (s) => fmtInt(s.price_cents) + " " + s.currency },
              {
                label: "库存",
                render: (s) => (
                  <Chip
                    tone={
                      s.stock_status === "in_stock"
                        ? "g"
                        : s.stock_status === "out_of_stock" || s.stock_status === "discontinued"
                          ? "w"
                          : ""
                    }
                  >
                    {s.stock_status || ""}
                  </Chip>
                ),
              },
              { label: "上架", render: (s) => (s.active ? <Chip tone="g">是</Chip> : <Chip tone="w">否</Chip>) },
              { label: "更新时间", render: (s) => ago(s.updated_at_ms) },
            ]}
          />
        )}

        <div className="row" style={{ margin: "10px 0" }}>
          <TInput className="mini" placeholder="sku_id" value={ordSku} onChange={(e) => setOrdSku(e.target.value)} />
          <TInput className="mini" type="number" value={ordQty} onChange={(e) => setOrdQty(e.target.value)} />
          <TInput className="mini" placeholder="外部单号（可选）" value={ordRef} onChange={(e) => setOrdRef(e.target.value)} />
          <Button variant="filled" onClick={createOrder}>
            创建订单
          </Button>
        </div>
        {ordError ? <ErrorNote error={ordError} /> : null}
        {ordOut && <ResultBox title={ordOut.title} payload={ordOut.payload} />}
        <div className="row" style={{ margin: "10px 0" }}>
          <Button size="sm" onClick={loadSkus}>
            刷新 SKU
          </Button>
          <Button size="sm" onClick={loadOrders}>
            刷新订单
          </Button>
        </div>
        {ordersError ? (
          <ErrorNote error={ordersError} />
        ) : (
          <Table
            rows={orders}
            empty="（还没有订单）"
            cols={[
              { label: "订单", render: (o) => <span className="mono">{short(o.order_id, 10, 6)}</span> },
              { label: "SKU", render: (o) => o.sku_id },
              { label: "数量", render: (o) => o.quantity },
              { label: "金额", render: (o) => fmtInt(o.amount_cents) + " " + o.currency },
              {
                label: "状态",
                render: (o) => (
                  <Chip
                    tone={
                      o.status === "fulfilled" ? "g" : o.status === "refunded" || o.status === "cancelled" ? "w" : ""
                    }
                  >
                    {o.status || ""}
                  </Chip>
                ),
              },
              {
                label: "回执",
                render: (o) => (
                  <Chip tone={o.approval_state === "confirmed" ? "g" : ""}>{o.approval_state || ""}</Chip>
                ),
              },
              {
                label: "操作",
                render: (o) => {
                  if (o.status === "pending_payment" && o.approval_state === "pending") {
                    return (
                      <Button size="sm" onClick={() => confirmOrder(o.order_id)}>
                        回执确认
                      </Button>
                    );
                  }
                  if (o.status === "paid") {
                    return (
                      <span className="row">
                        <Button size="sm" onClick={() => fulfillOrder(o.order_id)}>
                          履约
                        </Button>
                        <Button size="sm" className="danger" onClick={() => refundOrder(o.order_id)}>
                          退款
                        </Button>
                      </span>
                    );
                  }
                  return "—";
                },
              },
            ]}
          />
        )}
      </Section>

      <Section
        title="文档 / 表格同步"
        note="出站推送先脱敏再签名（邮箱、手机、卡号按形状替换）；接收端与菜单链接都只允许管理员配置的域名"
      >
        <div className="row">
          <div style={{ flex: "1 1 150px", minWidth: 150 }}>
            <TSelect label="接收端类型" value={recvKind} onChange={setRecvKind} options={RECEIVER_KINDS} />
          </div>
          <TInput placeholder="https://…（必须在允许域名内）" value={recvUrl} onChange={(e) => setRecvUrl(e.target.value)} />
          <TInput
            className="mini"
            type="password"
            placeholder="签名密钥 ≥16 字符"
            value={recvSecret}
            onChange={(e) => setRecvSecret(e.target.value)}
          />
          <Button size="sm" onClick={addReceiver}>
            注册接收端
          </Button>
        </div>
        {allowedDomains !== null && (
          <p className="hint">
            {"允许域名：" +
              (allowedDomains.length
                ? allowedDomains.join("、")
                : "（未配置 POPOPX_CONNECTOR_ALLOWED_DOMAINS，注册会被拒绝）")}
          </p>
        )}
        {docsListError ? (
          <ErrorNote error={docsListError} />
        ) : (
          <Table
            rows={receivers}
            empty="（还没有接收端）"
            cols={[
              { label: "接收端", render: (x) => <span className="mono">{short(x.receiver_id, 8, 6)}</span> },
              { label: "类型", render: (x) => <Chip tone="i">{x.kind}</Chip> },
              { label: "主机", render: (x) => <span className="mono">{x.host}</span> },
              { label: "启用", render: (x) => (x.active ? <Chip tone="g">是</Chip> : <Chip tone="w">否</Chip>) },
              {
                label: "操作",
                render: (x) => (
                  <span className="row">
                    <Button size="sm" onClick={() => toggleReceiver(x)}>
                      {x.active ? "停用" : "启用"}
                    </Button>
                    <Button size="sm" onClick={() => pushDocs(x)}>
                      推送
                    </Button>
                    <Button size="sm" onClick={() => pullMenu(x)}>
                      拉取菜单
                    </Button>
                  </span>
                ),
              },
            ]}
          />
        )}
        {docsError ? <ErrorNote error={docsError} /> : null}
        {docsOut && <ResultBox title={docsOut.title} payload={docsOut.payload} />}
      </Section>

      <Section title="外部签名端点" note="这三个端点由支付商、Shopify/WooCommerce 或运维脚本持密钥调用，控制台不代签">
        <Table
          rows={SIGN_ENDPOINTS}
          empty="（无）"
          cols={[
            { label: "控制台键", render: (x) => <span className="mono">{x.key}</span> },
            { label: "路由", render: (x) => <span className="mono">{x.route}</span> },
            { label: "鉴权", render: (x) => x.proof },
          ]}
        />
      </Section>
    </>
  );
}
