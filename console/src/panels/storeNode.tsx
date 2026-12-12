import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call } from "../api";
import { TInput, TSelect } from "../controls";
import { ago, fmtInt, short } from "../format";
import { useConsole } from "../store";
import { Chip, ErrorNote, Field, PanelHead, ResultBox, Section, Table, TextArea } from "../ui";

/* 自托管店铺控制台：店铺资料、商品与库存、订单处置、支付配置、买家链路
 * （报价 → 签名订单 → 一次性交付）、联邦目录与平台账本。账本是整数分的
 * 内部记账，不是法币结算；sandbox 支付是模拟，页面文案不做结算承诺。 */

const PROFILE_STATUS: [string, string][] = [
  ["draft", "draft（未营业）"],
  ["open", "open（接单中）"],
  ["closed", "closed（打烊）"],
];

const PROVIDERS: [string, string][] = [
  ["sandbox", "sandbox（模拟，无签名）"],
  ["btcpay", "btcpay（HMAC 回调）"],
  ["webhook", "webhook（HMAC 回调）"],
];

function parseJson(text: string, fallback: unknown = {}): unknown {
  const body = text.trim();
  if (!body) return fallback;
  return JSON.parse(body);
}

export function StorePanel() {
  const { toast } = useConsole();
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

  /* —— 资料 —— */
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [currency, setCurrency] = useState("USD");
  const [baseUrl, setBaseUrl] = useState("");
  const [profileStatus, setProfileStatus] = useState("draft");
  const [fulfillment, setFulfillment] = useState("digital");
  const [payments, setPayments] = useState("sandbox");
  const [profileLoaded, setProfileLoaded] = useState(false);

  async function loadProfile() {
    const r: any = await act("读取店铺资料", () => call("storeProfile"));
    const p = r?.profile;
    if (p) {
      setName(p.name || "");
      setDesc(p.description || "");
      setCurrency(p.currency || "USD");
      setBaseUrl(p.public_base_url || "");
      setProfileStatus(p.status || "draft");
      setFulfillment(p.fulfillment_methods || "digital");
      setPayments(p.payment_methods || "sandbox");
      setProfileLoaded(true);
    }
  }

  useEffect(() => {
    loadProfile();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function saveProfile() {
    const r = await act("保存店铺资料", () =>
      call("storeProfileSet", {
        body: {
          name,
          description: desc,
          currency,
          public_base_url: baseUrl,
          status: profileStatus,
          fulfillment_methods: fulfillment,
          payment_methods: payments,
        },
      }),
    );
    if (r) toast("店铺资料已保存", "good");
  }

  /* —— 商品与库存 —— */
  const [products, setProducts] = useState<any[]>([]);
  const [productId, setProductId] = useState("");
  const [sku, setSku] = useState("");
  const [pname, setPname] = useState("");
  const [price, setPrice] = useState("");
  const [kind, setKind] = useState("digital");
  const [stock, setStock] = useState("");

  async function loadProducts() {
    const r: any = await act("商品列表", () => call("storeProducts"));
    setProducts(r?.products || []);
  }

  async function createProduct() {
    const r = await act("新建商品", () =>
      call("storeProductNew", {
        body: {
          sku,
          name: pname,
          price_minor: price ? parseInt(price, 10) : 0,
          kind,
          stock: stock ? parseInt(stock, 10) : 0,
        },
      }),
    );
    const p = (r as any)?.product;
    if (p?.product_id) setProductId(p.product_id);
    if (r) await loadProducts();
  }

  async function updateProduct() {
    const body: Record<string, unknown> = {};
    if (sku) body.sku = sku;
    if (pname) body.name = pname;
    if (price) body.price_minor = parseInt(price, 10);
    body.kind = kind;
    const r = await act("更新商品", () =>
      call("storeProductSet", { params: { product_id: productId.trim() }, body }),
    );
    if (r) await loadProducts();
  }

  async function readProduct() {
    const r: any = await act("读取商品", () =>
      call("storeProduct", { params: { product_id: productId.trim() } }),
    );
    const p = r?.product;
    if (p) {
      setSku(p.sku || "");
      setPname(p.name || "");
      setPrice(String(p.price_minor ?? ""));
      setKind(p.kind || "digital");
    }
  }

  async function setStockNow() {
    const r = await act("调整库存", () =>
      call("storeStock", {
        params: { product_id: productId.trim() },
        body: { on_hand: stock ? parseInt(stock, 10) : undefined },
      }),
    );
    if (r) await loadProducts();
  }

  /* —— 订单 —— */
  const [orders, setOrders] = useState<any[]>([]);
  const [orderStatus, setOrderStatus] = useState("");
  const [orderId, setOrderId] = useState("");
  const [paymentRef, setPaymentRef] = useState("");
  const [deliveryJson, setDeliveryJson] = useState('{"license_key": "POPX-DEMO-0001"}');
  const [refundReason, setRefundReason] = useState("buyer_request");

  async function loadOrders() {
    const r: any = await act("订单列表", () =>
      call("storeOrders", { query: orderStatus ? { status: orderStatus } : undefined }),
    );
    setOrders(r?.orders || []);
  }

  async function readOrder() {
    await act("订单详情", () => call("storeOrder", { params: { order_id: orderId.trim() } }));
  }

  async function orderEvents() {
    await act("订单事件", () => call("storeOrderEvents", { params: { order_id: orderId.trim() } }));
  }

  async function payOrder() {
    const r = await act("确认收款", () =>
      call("storePay", {
        params: { order_id: orderId.trim() },
        body: { payment_ref: paymentRef.trim(), provider: "admin" },
      }),
    );
    if (r) await loadOrders();
  }

  async function fulfillOrder() {
    const r = await act("交付订单", () =>
      call("storeFulfill", {
        params: { order_id: orderId.trim() },
        body: { delivery: JSON.parse(deliveryJson) },
      }),
    );
    if (r) await loadOrders();
  }

  async function refundOrder() {
    const r = await act("退款", () =>
      call("storeRefund", {
        params: { order_id: orderId.trim() },
        body: { reason: refundReason },
      }),
    );
    if (r) await loadOrders();
  }

  async function cancelOrder() {
    const r = await act("取消订单", () => call("storeCancel", { params: { order_id: orderId.trim() } }));
    if (r) await loadOrders();
  }

  async function revealAddress() {
    await act("揭示收货地址", () => call("storeReveal", { params: { order_id: orderId.trim() } }));
  }

  /* —— 支付配置 —— */
  const [provider, setProvider] = useState("sandbox");
  const [endpoint, setEndpoint] = useState("");
  const [webhookSecret, setWebhookSecret] = useState("");
  const [secretSet, setSecretSet] = useState(false);

  async function loadPaymentConfig() {
    const r: any = await act("读取支付配置", () => call("storePaymentConfig"));
    const p = r?.payment;
    if (p) {
      setProvider(p.provider || "sandbox");
      setEndpoint(p.endpoint_url || "");
      setSecretSet(Boolean(p.webhook_secret_set));
    }
  }

  async function savePaymentConfig() {
    const body: Record<string, unknown> = { provider, endpoint_url: endpoint };
    if (webhookSecret) body.webhook_secret = webhookSecret;
    const r = await act("保存支付配置", () => call("storePaymentConfigSet", { body }));
    if (r) {
      setWebhookSecret("");
      await loadPaymentConfig();
    }
  }

  /* —— 买家链路演练（公开端点） —— */
  const [pairwise, setPairwise] = useState("pw_agent_demo_01");
  const [quoteSku, setQuoteSku] = useState("");
  const [quantity, setQuantity] = useState("1");
  const [quote, setQuote] = useState<any>(null);
  const [buyPayload, setBuyPayload] = useState("");
  const [buySignature, setBuySignature] = useState("");
  const [buyToken, setBuyToken] = useState("");
  const [buyOrderId, setBuyOrderId] = useState("");
  const [mcpCall, setMcpCall] = useState('{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}');

  async function makeQuote() {
    const r: any = await act("创建签名报价", () =>
      call("storeQuote", {
        body: { sku: quoteSku, quantity: parseInt(quantity, 10) || 1, pairwise_uid: pairwise },
      }),
    );
    if (r) {
      setQuote(r);
      setBuyPayload(r.payload_b64 || "");
      setBuySignature(r.signature_b64 || "");
      setBuyToken(r.approval_token || "");
    }
  }

  async function submitOrder() {
    const r: any = await act("提交签名订单", () =>
      call("storeOrderNew", {
        body: { payload_b64: buyPayload.trim(), signature_b64: buySignature.trim(), approval_token: buyToken.trim() },
      }),
    );
    if (r?.order?.order_id) setBuyOrderId(r.order.order_id);
  }

  async function buyerOrder() {
    await act("买家查单", () =>
      call("storeOrderGet", { params: { order_id: buyOrderId.trim() }, query: { pairwise_uid: pairwise } }),
    );
  }

  async function pullDelivery() {
    await act("买家领取交付", () =>
      call("storeDelivery", { params: { order_id: buyOrderId.trim() }, query: { pairwise_uid: pairwise } }),
    );
  }

  async function submitAddress() {
    await act("买家提交地址", () =>
      call("storeAddress", {
        params: { order_id: buyOrderId.trim() },
        body: { pairwise_uid: pairwise, address: { name: "Demo Buyer", line1: "1 Demo Road", city: "Demo", country: "ZZ" } },
      }),
    );
  }

  async function simulateCallback() {
    await act("模拟支付回调", () =>
      call("storeCallback", { body: { order_id: buyOrderId.trim(), payment_ref: paymentRef.trim() || undefined } }),
    );
  }

  async function mcpSend() {
    await act("MCP 调用", () => call("storeMcp", { body: JSON.parse(mcpCall) }));
  }

  /* —— 预约与礼品卡（Phase 2.5） —— */
  const [bkProduct, setBkProduct] = useState("");
  const [bkDays, setBkDays] = useState("14");
  const [scheduleJson, setScheduleJson] = useState(
    '{"duration_minutes": 60, "buffer_minutes": 0, "capacity": 1, "cancel_cutoff_minutes": 120, '
    + '"weekly": [{"weekday": 0, "start": "09:00", "end": "17:00"}]}',
  );
  const [checkinToken, setCheckinToken] = useState("");
  const [cardStatus, setCardStatus] = useState("");
  const [cardRows, setCardRows] = useState<any[]>([]);
  const [giftCardId, setGiftCardId] = useState("");
  const [claimSecret, setClaimSecret] = useState("");
  const [reschedStart, setReschedStart] = useState("");

  async function readSchedule() {
    await act("读取排期", () =>
      call("storeSchedule", { params: { product_id: bkProduct.trim() } }),
    );
  }

  async function saveSchedule() {
    const r = await act("保存排期", () =>
      call("storeScheduleSet", {
        params: { product_id: bkProduct.trim() },
        body: parseJson(scheduleJson),
      }),
    );
    if (r) toast("排期已保存", "good");
  }

  async function readSlots() {
    await act("时段余量", () =>
      call("storeSlots", {
        params: { product_id: bkProduct.trim() },
        query: { days: parseInt(bkDays, 10) || 14 },
      }),
    );
  }

  async function checkinNow() {
    const r = await act("核销签到", () =>
      call("storeCheckin", { body: { token: checkinToken.trim() } }),
    );
    if (r) setCheckinToken("");
  }

  async function loadCards() {
    const r: any = await act("礼品卡列表", () =>
      call("storeGiftCards", { query: cardStatus ? { status: cardStatus } : undefined }),
    );
    setCardRows(r?.cards || []);
  }

  async function readCard() {
    await act("礼品卡详情", () => call("storeGiftCard", { params: { card_id: giftCardId.trim() } }));
  }

  async function claimCard() {
    const r = await act("领取礼品卡", () =>
      call("storeGiftCardClaim", {
        body: { claim_secret: claimSecret.trim(), pairwise_uid: pairwise },
      }),
    );
    if (r) {
      setClaimSecret("");
      await loadCards();
    }
  }

  async function pullNotifications() {
    await act("拉取匿名通知", () =>
      call("storeNotifications", { query: { pairwise_uid: pairwise } }),
    );
  }

  async function rescheduleOrder() {
    const r = await act("预约改期", () =>
      call("storeReschedule", {
        params: { order_id: buyOrderId.trim() },
        body: { pairwise_uid: pairwise, start_at_ms: parseInt(reschedStart, 10) },
      }),
    );
    if (r) await loadOrders();
  }

  async function cancelBookingOrder() {
    const r = await act("取消预约（免费窗口）", () =>
      call("storeBookingCancel", {
        params: { order_id: buyOrderId.trim() },
        body: { pairwise_uid: pairwise },
      }),
    );
    if (r) await loadOrders();
  }

  async function payGiftCard() {
    const r = await act("礼品卡支付", () =>
      call("storePayGiftCard", {
        params: { order_id: buyOrderId.trim() },
        body: { pairwise_uid: pairwise, card_id: giftCardId.trim() || undefined },
      }),
    );
    if (r) await loadOrders();
  }

  /* —— 联邦目录 —— */
  const [directoryRows, setDirectoryRows] = useState<any[]>([]);
  const [directoryId, setDirectoryId] = useState("");
  const [manifestJson, setManifestJson] = useState("");

  async function loadDirectory() {
    const r: any = await act("目录列表", () => call("directoryStores", { query: { limit: 50 } }));
    setDirectoryRows(r?.stores || []);
  }

  async function getDirectoryStore() {
    await act("目录条目", () => call("directoryStore", { params: { store_id: directoryId.trim() } }));
  }

  async function ingestManifest() {
    const r = await act("摄入签名清单", () => call("directoryIngest", { body: JSON.parse(manifestJson) }));
    if (r) await loadDirectory();
  }

  /* —— 平台账本 —— */
  const [ledgerSummary, setLedgerSummary] = useState<any>(null);
  const [txns, setTxns] = useState<any[]>([]);
  const [wallets, setWallets] = useState<any[]>([]);
  const [txnId, setTxnId] = useState("");
  const [walletId, setWalletId] = useState("");
  const [walletOwner, setWalletOwner] = useState("");
  const [walletCurrency, setWalletCurrency] = useState("USD");
  const [grantAmount, setGrantAmount] = useState("");
  const [grantKey, setGrantKey] = useState("");

  async function loadLedger() {
    const s: any = await act("账本摘要", () => call("ledgerSummary"));
    if (s) setLedgerSummary(s);
    const t: any = await act("账本流水", () => call("ledgerTxns", { query: { limit: 50 } }));
    if (t) setTxns(t.transactions || []);
    const w: any = await act("钱包列表", () => call("ledgerWallets", { query: { limit: 50 } }));
    if (w) setWallets(w.wallets || []);
  }

  async function readEntries() {
    await act("分录明细", () => call("ledgerEntries", { params: { txn_id: txnId.trim() } }));
  }

  async function createWallet() {
    const r = await act("创建钱包", () =>
      call("ledgerWalletNew", {
        body: { wallet_id: walletId.trim(), owner: walletOwner.trim(), currency: walletCurrency },
      }),
    );
    if (r) await loadLedger();
  }

  async function grantQuota() {
    const r = await act("发放额度", () =>
      call("ledgerGrant", {
        body: {
          wallet_id: walletId.trim(),
          amount_minor: parseInt(grantAmount, 10),
          idempotency_key: grantKey.trim(),
        },
      }),
    );
    if (r) await loadLedger();
  }

  return (
    <>
      <PanelHead
        title="线上店铺与平台账本"
        note="一商户一实例 · 匿名 pairwise_uid 交易 · 整数分内部记账（非法币结算）"
      />

      {error ? <ErrorNote error={error} /> : null}

      <Section title="店铺概览" note="公钥身份与签名清单可被任何节点独立验证">
        <div className="row">
          <Button size="sm" onClick={() => act("店铺摘要", () => call("storeSummary"))}>
            店铺摘要
          </Button>
          <Button size="sm" onClick={() => act("公钥身份", () => call("storeIdentity"))}>
            公钥身份
          </Button>
          <Button size="sm" onClick={() => act("公开目录", () => call("storeCatalog"))}>
            公开目录
          </Button>
          <Button size="sm" onClick={() => act("签名清单", () => call("storeManifest"))}>
            签名清单
          </Button>
        </div>
      </Section>

      <Section
        title="店铺资料"
        note={profileLoaded ? "保存在本实例数据库；public_base_url 必须公网可达" : "尚未建档，先保存一次"}
        actions={
          <Button size="sm" onClick={loadProfile}>
            读取
          </Button>
        }
      >
        <div className="grid2">
          <Field label="名称">
            <TInput value={name} placeholder="店铺名称（≤120）" onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field label="currency">
            <TInput mono value={currency} placeholder="USD" onChange={(e) => setCurrency(e.target.value)} />
          </Field>
          <Field label="public_base_url">
            <TInput mono value={baseUrl} placeholder="https://store.example.com" onChange={(e) => setBaseUrl(e.target.value)} />
          </Field>
          <Field label="状态">
            <TSelect label="状态" value={profileStatus} onChange={setProfileStatus} options={PROFILE_STATUS} />
          </Field>
          <Field label="fulfillment_methods" hint="空格分隔：digital physical booking gift_card">
            <TInput mono value={fulfillment} onChange={(e) => setFulfillment(e.target.value)} />
          </Field>
          <Field label="payment_methods" hint="空格分隔：sandbox btcpay webhook">
            <TInput mono value={payments} onChange={(e) => setPayments(e.target.value)} />
          </Field>
        </div>
        <Field label="描述">
          <TextArea rows={2} value={desc} onChange={(e) => setDesc(e.target.value)} />
        </Field>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={saveProfile}>
            保存资料
          </Button>
        </div>
      </Section>

      <Section
        title="商品与库存"
        note="报价永远读这里的价格；reserved 是已下单未结清的数量"
        actions={
          <Button size="sm" onClick={loadProducts}>
            刷新
          </Button>
        }
      >
        <div className="grid2">
          <Field label="sku">
            <TInput mono value={sku} placeholder="COPY-001" onChange={(e) => setSku(e.target.value)} />
          </Field>
          <Field label="名称">
            <TInput value={pname} onChange={(e) => setPname(e.target.value)} />
          </Field>
          <Field label="price_minor" hint="整数分，例如 500 = 5.00">
            <TInput mono type="number" value={price} onChange={(e) => setPrice(e.target.value)} />
          </Field>
          <Field label="kind">
            <TSelect
              label="kind"
              value={kind}
              onChange={setKind}
              options={[
                ["digital", "digital（零 PII 交付）"],
                ["physical", "physical（一次性地址）"],
                ["booking", "booking（时段预约）"],
                ["gift_card", "gift_card（单店预付卡）"],
              ]}
            />
          </Field>
          <Field label="product_id / stock" hint="新建可留空 product_id；填 stock 作为初始库存">
            <TInput mono value={productId} placeholder="prd_…（更新/查库存用）" onChange={(e) => setProductId(e.target.value)} />
          </Field>
          <Field label="on_hand">
            <TInput mono type="number" value={stock} onChange={(e) => setStock(e.target.value)} />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={createProduct}>
            新建
          </Button>
          <Button size="sm" onClick={readProduct}>
            读取
          </Button>
          <Button size="sm" onClick={updateProduct}>
            更新
          </Button>
          <Button size="sm" onClick={setStockNow}>
            设定库存
          </Button>
        </div>
        <Table
          rows={products}
          empty="（还没有商品）"
          cols={[
            { label: "sku", render: (p) => <span className="mono">{p.sku}</span> },
            { label: "名称", render: (p) => p.name },
            { label: "单价(分)", num: true, render: (p) => fmtInt(p.price_minor) },
            { label: "kind", render: (p) => p.kind },
            { label: "on_hand", num: true, render: (p) => fmtInt(p.on_hand) },
            { label: "reserved", num: true, render: (p) => fmtInt(p.reserved) },
            { label: "available", num: true, render: (p) => fmtInt(p.available) },
            {
              label: "状态",
              render: (p) => <Chip tone={p.status === "active" ? "g" : "w"}>{p.status}</Chip>,
            },
          ]}
        />
      </Section>

      <Section
        title="预约排期与礼品卡"
        note="booking 按周窗口生成时段（UTC，weekday 0=周一）；礼品卡是单商户预付凭证，不跨店流通、不兑法币"
      >
        <div className="grid2">
          <Field label="product_id（booking / gift_card）">
            <TInput mono value={bkProduct} placeholder="prd_…" onChange={(e) => setBkProduct(e.target.value)} />
          </Field>
          <Field label="查询天数 / 卡状态筛选">
            <div className="row">
              <TInput mono type="number" className="mini" value={bkDays} onChange={(e) => setBkDays(e.target.value)} />
              <TSelect
                label="卡状态"
                value={cardStatus}
                onChange={setCardStatus}
                options={[
                  ["", "全部状态"],
                  ["issued", "issued"],
                  ["claimed", "claimed"],
                  ["partially_redeemed", "partially_redeemed"],
                  ["depleted", "depleted"],
                  ["expired", "expired"],
                  ["revoked", "revoked"],
                ]}
              />
            </div>
          </Field>
        </div>
        <Field label="排期 JSON" hint="duration_minutes/buffer_minutes/capacity/cancel_cutoff_minutes/weekly[]">
          <TextArea rows={3} className="mono" value={scheduleJson} onChange={(e) => setScheduleJson(e.target.value)} />
        </Field>
        <div className="row" style={{ marginTop: 8 }}>
          <Button size="sm" onClick={readSchedule}>
            读取排期
          </Button>
          <Button size="sm" onClick={saveSchedule}>
            保存排期
          </Button>
          <Button size="sm" onClick={readSlots}>
            时段余量
          </Button>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <Field label="核销 token（chk1.…）">
            <TInput mono value={checkinToken} onChange={(e) => setCheckinToken(e.target.value)} />
          </Field>
          <Button size="sm" onClick={checkinNow}>
            核销签到
          </Button>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <Field label="card_id">
            <TInput mono value={giftCardId} placeholder="gift_…" onChange={(e) => setGiftCardId(e.target.value)} />
          </Field>
          <Button size="sm" onClick={loadCards}>
            卡列表
          </Button>
          <Button size="sm" onClick={readCard}>
            卡详情
          </Button>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <Field label="claim_secret" hint="领取后立即失效，明文只出现一次">
            <TInput mono value={claimSecret} placeholder="pxgc1.…" onChange={(e) => setClaimSecret(e.target.value)} />
          </Field>
          <Button size="sm" onClick={claimCard}>
            领取礼品卡
          </Button>
        </div>
        <Table
          rows={cardRows}
          empty="（还没有礼品卡）"
          cols={[
            { label: "card_id", render: (c) => <span className="mono">{short(c.card_id, 14, 4)}</span> },
            { label: "面额(分)", num: true, render: (c) => fmtInt(c.initial_minor) },
            { label: "余额(分)", num: true, render: (c) => fmtInt(c.balance_minor) },
            {
              label: "状态",
              render: (c) => (
                <Chip tone={c.status === "claimed" ? "g" : c.status === "depleted" || c.status === "revoked" ? "w" : "i"}>
                  {c.status}
                </Chip>
              ),
            },
            { label: "持有", render: (c) => (c.claimed ? "已绑定" : "未领取") },
            { label: "expires_at_ms", num: true, render: (c) => fmtInt(c.expires_at_ms) },
            { label: "签名", render: (c) => (c.signature_valid === false ? <Chip tone="w">invalid</Chip> : "ok") },
          ]}
        />
      </Section>

      <Section
        title="订单处置"
        note="authorized → paid → fulfilled；退款会回补库存并对冲账本"
        actions={
          <TSelect
            label="状态筛选"
            value={orderStatus}
            onChange={setOrderStatus}
            options={[
              ["", "全部状态"],
              ["pending_approval", "pending_approval"],
              ["authorized", "authorized"],
              ["paid", "paid"],
              ["executing", "executing"],
              ["fulfilled", "fulfilled"],
              ["refunded", "refunded"],
              ["cancelled", "cancelled"],
            ]}
          />
        }
      >
        <div className="row">
          <Button size="sm" onClick={loadOrders}>
            刷新订单
          </Button>
          <Field label="order_id">
            <TInput mono value={orderId} placeholder="ord_…" onChange={(e) => setOrderId(e.target.value)} />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <Button size="sm" onClick={readOrder}>
            详情
          </Button>
          <Button size="sm" onClick={orderEvents}>
            事件
          </Button>
          <Button size="sm" onClick={cancelOrder}>
            取消
          </Button>
          <Button size="sm" onClick={revealAddress}>
            揭示地址（一次性）
          </Button>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <Field label="payment_ref">
            <TInput mono value={paymentRef} placeholder="provider:ref" onChange={(e) => setPaymentRef(e.target.value)} />
          </Field>
          <Button size="sm" onClick={payOrder}>
            确认收款
          </Button>
          <Field label="退款原因">
            <TInput value={refundReason} onChange={(e) => setRefundReason(e.target.value)} />
          </Field>
          <Button size="sm" onClick={refundOrder}>
            退款
          </Button>
        </div>
        <Field label="交付内容 JSON" hint="≤8 KiB；数字商品即授权码/许可证，实体商品只放运单信息">
          <TextArea rows={2} value={deliveryJson} onChange={(e) => setDeliveryJson(e.target.value)} />
        </Field>
        <div className="row" style={{ marginTop: 8 }}>
          <Button size="sm" onClick={fulfillOrder}>
            交付
          </Button>
        </div>
        <Table
          rows={orders}
          empty="（还没有订单）"
          cols={[
            {
              label: "order_id",
              render: (o) => (
                <span className="mono" title={o.order_id}>
                  {short(o.order_id, 12, 4)}
                </span>
              ),
            },
            { label: "sku", render: (o) => o.sku || "—" },
            { label: "数量", num: true, render: (o) => o.quantity },
            { label: "总额(分)", num: true, render: (o) => fmtInt(o.total_minor) },
            {
              label: "状态",
              render: (o) => (
                <Chip tone={o.status === "fulfilled" ? "g" : o.status === "cancelled" || o.status === "refunded" ? "w" : "i"}>
                  {o.status}
                </Chip>
              ),
            },
            { label: "买家", render: (o) => <span className="mono">{short(o.pairwise_uid, 10, 4)}</span> },
            { label: "创建", render: (o) => ago(o.created_at_ms) },
          ]}
        />
      </Section>

      <Section
        title="支付配置"
        note="webhook_secret 只写不读；sandbox 是模拟通道，页面不承诺真实结算"
        actions={
          <Button size="sm" onClick={loadPaymentConfig}>
            读取
          </Button>
        }
      >
        <div className="grid2">
          <Field label="provider">
            <TSelect label="provider" value={provider} onChange={setProvider} options={PROVIDERS} />
          </Field>
          <Field label="endpoint_url">
            <TInput mono value={endpoint} placeholder="https://pay.example.com/callback" onChange={(e) => setEndpoint(e.target.value)} />
          </Field>
        </div>
        <Field label="webhook_secret" hint={secretSet ? "已设置（留空则不修改，至少 16 字节）" : "未设置；设置后回调须带 X-Popopx-Signature"}>
          <TInput mono type="password" value={webhookSecret} onChange={(e) => setWebhookSecret(e.target.value)} />
        </Field>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={savePaymentConfig}>
            保存配置
          </Button>
        </div>
      </Section>

      <Section title="买家链路演练" note="匿名 pairwise_uid：报价 → 签名订单 → 领取交付，全程无注册">
        <div className="grid2">
          <Field label="pairwise_uid">
            <TInput mono value={pairwise} onChange={(e) => setPairwise(e.target.value)} />
          </Field>
          <Field label="sku / 数量">
            <div className="row">
              <TInput mono value={quoteSku} style={{ flex: 1 }} onChange={(e) => setQuoteSku(e.target.value)} />
              <TInput mono type="number" className="mini" value={quantity} onChange={(e) => setQuantity(e.target.value)} />
            </div>
          </Field>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <Button variant="filled" onClick={makeQuote}>
            创建报价
          </Button>
          <Button size="sm" onClick={submitOrder}>
            提交订单
          </Button>
          <Button size="sm" onClick={buyerOrder}>
            买家查单
          </Button>
          <Button size="sm" onClick={pullDelivery}>
            领取交付
          </Button>
          <Button size="sm" onClick={submitAddress}>
            提交地址
          </Button>
          <Button size="sm" onClick={simulateCallback}>
            模拟支付回调
          </Button>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <Field label="新时段 start_at_ms" hint="改期到哪个网格时段">
            <TInput mono type="number" value={reschedStart} onChange={(e) => setReschedStart(e.target.value)} />
          </Field>
          <Button size="sm" onClick={rescheduleOrder}>
            改期
          </Button>
          <Button size="sm" onClick={cancelBookingOrder}>
            取消预约
          </Button>
          <Button size="sm" onClick={payGiftCard}>
            礼品卡支付
          </Button>
          <Button size="sm" onClick={pullNotifications}>
            拉取通知
          </Button>
        </div>
        {quote ? (
          <p className="hint">
            报价 <span className="mono">{quote.quote_id}</span> · 总额 {fmtInt((quote as any).total_minor ?? "?")} 分 ·
            <span className="mono"> {short(quote.store?.store_id || "", 12, 4)}</span>
          </p>
        ) : null}
        <Field label="quote payload_b64 / signature_b64 / approval_token" hint="创建报价后自动填入；也可手工粘贴">
          <TextArea rows={2} className="mono" value={buyPayload} onChange={(e) => setBuyPayload(e.target.value)} />
        </Field>
        <TextArea rows={2} className="mono" value={buySignature} onChange={(e) => setBuySignature(e.target.value)} />
        <TInput mono value={buyToken} placeholder="pxst1.…" onChange={(e) => setBuyToken(e.target.value)} />
        <Field label="order_id">
          <TInput mono value={buyOrderId} placeholder="提交订单后自动填入" onChange={(e) => setBuyOrderId(e.target.value)} />
        </Field>
        <Field label="MCP 请求 JSON" hint="JSON-RPC 2.0：initialize / tools/list / tools/call">
          <TextArea rows={2} className="mono" value={mcpCall} onChange={(e) => setMcpCall(e.target.value)} />
        </Field>
        <div className="row" style={{ marginTop: 8 }}>
          <Button size="sm" onClick={mcpSend}>
            MCP 调用
          </Button>
        </div>
      </Section>

      <Section
        title="联邦目录"
        note="只收录签名公开摘要：无订单、无资金、无买家身份"
        actions={
          <Button size="sm" onClick={loadDirectory}>
            刷新
          </Button>
        }
      >
        <div className="row">
          <Field label="store_id">
            <TInput mono value={directoryId} placeholder="store_…" onChange={(e) => setDirectoryId(e.target.value)} />
          </Field>
          <Button size="sm" onClick={getDirectoryStore}>
            查看条目
          </Button>
        </div>
        <Field label="清单信封 JSON" hint="对端 GET /api/v1/store/manifest 的响应体（manifest_b64/signature_b64/public_key/key_id）">
          <TextArea rows={3} className="mono" value={manifestJson} onChange={(e) => setManifestJson(e.target.value)} />
        </Field>
        <div className="row" style={{ marginTop: 8 }}>
          <Button size="sm" onClick={ingestManifest}>
            摄入清单
          </Button>
        </div>
        <Table
          rows={directoryRows}
          empty="（目录为空）"
          cols={[
            { label: "store_id", render: (s) => <span className="mono">{short(s.store_id, 12, 4)}</span> },
            { label: "名称", render: (s) => s.name },
            { label: "currency", render: (s) => s.currency },
            { label: "商品数", num: true, render: (s) => fmtInt(s.product_count) },
            { label: "公钥", render: (s) => <span className="mono">{short(s.public_key, 10, 6)}</span> },
            { label: "更新", render: (s) => ago(s.updated_at_ms) },
          ]}
        />
      </Section>

      <Section
        title="平台账本（内部记账）"
        note="整数分复式记账 · 追加写 + 哈希链；不是法币银行结算"
        actions={
          <Button size="sm" onClick={loadLedger}>
            刷新账本
          </Button>
        }
      >
        {ledgerSummary ? (
          <div className="row" style={{ gap: 16, flexWrap: "wrap" }}>
            <Chip tone="i">{"流水 " + fmtInt(ledgerSummary.transactions)}</Chip>
            <Chip tone="i">{"钱包 " + fmtInt(ledgerSummary.wallets)}</Chip>
            <Chip tone={ledgerSummary.balanced ? "g" : "w"}>
              {"借贷平衡 " + (ledgerSummary.balanced ? "是" : "否")}
            </Chip>
            <Chip tone={ledgerSummary.chain_valid ? "g" : "w"}>
              {"哈希链 " + (ledgerSummary.chain_valid ? "完整" : "断裂")}
            </Chip>
          </div>
        ) : (
          <p className="hint">刷新后显示摘要；COMMERCIAL_BILLING=0 时订单不写账本。</p>
        )}
        <div className="grid2" style={{ marginTop: 10 }}>
          <Field label="wallet_id" hint="例如 quota:pw_agent_demo_01">
            <TInput mono value={walletId} onChange={(e) => setWalletId(e.target.value)} />
          </Field>
          <Field label="owner / currency">
            <div className="row">
              <TInput value={walletOwner} placeholder="owner" style={{ flex: 1 }} onChange={(e) => setWalletOwner(e.target.value)} />
              <TInput mono className="mini" value={walletCurrency} onChange={(e) => setWalletCurrency(e.target.value)} />
            </div>
          </Field>
          <Field label="grant amount_minor / idempotency_key">
            <div className="row">
              <TInput mono type="number" value={grantAmount} style={{ flex: 1 }} onChange={(e) => setGrantAmount(e.target.value)} />
              <TInput mono value={grantKey} placeholder="grant:demo-1" style={{ flex: 1 }} onChange={(e) => setGrantKey(e.target.value)} />
            </div>
          </Field>
          <Field label="txn_id">
            <div className="row">
              <TInput mono value={txnId} placeholder="txn_…" style={{ flex: 1 }} onChange={(e) => setTxnId(e.target.value)} />
              <Button size="sm" onClick={readEntries}>
                分录
              </Button>
            </div>
          </Field>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <Button size="sm" onClick={createWallet}>
            创建钱包
          </Button>
          <Button size="sm" onClick={grantQuota}>
            发放额度
          </Button>
        </div>
        <Table
          rows={wallets}
          empty="（还没有钱包）"
          cols={[
            { label: "wallet_id", render: (w) => <span className="mono">{short(w.wallet_id, 16, 4)}</span> },
            { label: "owner", render: (w) => w.owner },
            { label: "currency", render: (w) => w.currency },
            { label: "可用(分)", num: true, render: (w) => fmtInt(w.available_minor) },
            { label: "冻结(分)", num: true, render: (w) => fmtInt(w.reserved_minor) },
          ]}
        />
        <Table
          rows={txns}
          empty="（还没有流水）"
          cols={[
            { label: "txn_id", render: (t) => <span className="mono">{short(t.txn_id, 12, 4)}</span> },
            { label: "kind", render: (t) => <Chip tone="i">{t.kind}</Chip> },
            { label: "wallet", render: (t) => <span className="mono">{short(t.wallet_id, 14, 4)}</span> },
            { label: "金额(分)", num: true, render: (t) => fmtInt(t.amount_minor) },
            { label: "幂等键", render: (t) => <span className="mono">{t.idempotency_key}</span> },
            { label: "时间", render: (t) => ago(t.created_at_ms) },
          ]}
        />
      </Section>

      <Section title="最近响应" note="每次操作的结果按时间倒序保留">
        {out.length === 0 ? (
          <p className="hint">（还没有操作）</p>
        ) : (
          out.map((item, i) => <ResultBox key={out.length - i} title={item.title} payload={item.payload} />)
        )}
      </Section>
    </>
  );
}
