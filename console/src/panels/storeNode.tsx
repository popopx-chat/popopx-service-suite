import { Button, Dialog } from "glisse";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { call, pageUrl } from "../api";
import { Check, TInput, TSelect } from "../controls";
import { ago, fmtInt, short } from "../format";
import { useConsole } from "../store";
import { Chip, ErrorNote, Field, PanelHead, ResultBox, Section, Table, TextArea } from "../ui";

/* 线上店铺 · 商户实战工作台。首屏回答三件事：店铺营不营业、顾客从哪来、
 * 今天有没有单。商品用「元」输入并精确换算到整数分（不做 parseInt 截断），
 * 订单按行操作且危险动作二次确认；聊天进度走 store_notifications 队列，
 * 买家绑定了连接卡时同一句进度也送达会话。账本是整数分内部记账，不是
 * 法币结算；sandbox 支付是模拟通道，页面文案不做结算承诺。 */

const PROFILE_STATUS: [string, string][] = [
  ["draft", "draft（未营业）"],
  ["open", "open（接单中）"],
  ["closed", "closed（打烊）"],
];

const PROVIDERS: [string, string][] = [
  ["direct_address", "direct_address（个人直连收款地址，零服务器）"],
  ["selfhosted_crypto", "安全收款服务（推荐 · 一键开通）"],
  ["sandbox", "sandbox（模拟通道，无签名）"],
  ["btcpay", "btcpay（BTCPay 非托管 · 可一键自动开通）"],
  ["webhook", "webhook（HMAC 回调）"],
];

const PAYMENT_METHODS: [string, string][] = [
  ["direct_address", "个人直连收款地址（direct_address）"],
  ["selfhosted_crypto", "安全收款服务（推荐 · 一键开通）"],
  ["btcpay", "BTCPay 非托管收款（btcpay）"],
  ["webhook", "Webhook 回调（webhook）"],
  ["sandbox", "Sandbox 模拟测试（sandbox）"],
];

const GATEWAY_ASSETS: [string, string][] = [
  ["USDT-TRC20", "USDT-TRC20 · TRON"],
  ["USDT-POLYGON", "USDT-POLYGON · Polygon"],
  ["BTC", "BTC · Bitcoin"],
  ["LTC", "LTC · Litecoin"],
  ["USDT-ERC20", "USDT-ERC20 · Ethereum"],
  ["ETH", "ETH · Ethereum"],
  ["TRX", "TRX · TRON"],
];

const GATEWAY_WALLET_RULES: Record<string, { re: RegExp; hint: string }> = {
  "USDT-TRC20": { re: /^T[1-9A-HJ-NP-Za-km-z]{33}$/, hint: "TRC20 地址应以 T 开头，共 34 位" },
  "USDT-POLYGON": { re: /^0x[0-9a-fA-F]{40}$/, hint: "Polygon 地址应为 0x 开头的 42 位十六进制" },
  BTC: { re: /^(bc1[ac-hj-np-z02-9]{11,71}|[13][1-9A-HJ-NP-Za-km-z]{25,34})$/, hint: "Bitcoin 地址应为 bc1 开头或 1/3 开头的传统地址" },
  LTC: { re: /^(ltc1[ac-hj-np-z02-9]{11,71}|[LM3][1-9A-HJ-NP-Za-km-z]{25,34})$/, hint: "Litecoin 地址应为 ltc1 开头或 L/M/3 开头的传统地址" },
  "USDT-ERC20": { re: /^0x[0-9a-fA-F]{40}$/, hint: "Ethereum 地址应为 0x 开头的 42 位十六进制" },
  ETH: { re: /^0x[0-9a-fA-F]{40}$/, hint: "Ethereum 地址应为 0x 开头的 42 位十六进制" },
  TRX: { re: /^T[1-9A-HJ-NP-Za-km-z]{33}$/, hint: "TRON 地址应以 T 开头，共 34 位" },
};

function walletFormatError(asset: string, value: string): string {
  const address = value.trim();
  if (!address) return "";
  const rule = GATEWAY_WALLET_RULES[asset];
  if (!rule) return "";
  return rule.re.test(address) ? "" : "地址格式不正确：" + rule.hint;
}

const GATEWAY_STATUS_TONE: Record<string, "g" | "w" | "i"> = {
  ready: "g",
  syncing: "w",
  offline: "w",
};

const GATEWAY_INVOICE_STATUS: Record<string, string> = {
  pending: "待确认",
  paid: "已收款",
  expired: "已过期",
  cancelled: "已取消",
};

function gatewayCallbackUrl(): string {
  const callbackKey = "storeCryptoGatewayCallback";
  const api = (window as any).POPOPX_TABLES?.API || {};
  const entry = api[callbackKey];
  return entry && entry[1] ? window.location.origin + String(entry[1]) : "";
}

function paymentMethodSet(raw: string): Set<string> {
  return new Set(
    String(raw || "")
      .split(/[\s,]+/)
      .map((item) => item.trim())
      .filter(Boolean),
  );
}

const ORDER_FILTER: [string, string][] = [
  ["", "全部状态"],
  ["authorized", "authorized · 待收款"],
  ["paid", "paid · 待交付"],
  ["fulfilled", "fulfilled · 已交付"],
  ["refunded", "refunded · 已退款"],
  ["cancelled", "cancelled · 已取消"],
];

const PRODUCT_STATUS: [string, string][] = [
  ["active", "active（上架）"],
  ["archived", "archived（下架）"],
];

const TRIGGER_PHRASES = ["商城", "商品", "店铺", "买东西"];

/* 只读概览：买家视角看本店对外公开的三份数据。字面量键名同时是
 * check-tables 的引述来源（构建产物里每个 API 键都必须以字符串出现）。 */
const OVERVIEW_SOURCES = [
  { key: "storeIdentity", label: "店铺身份", hint: "store_id 与 Ed25519 公钥" },
  { key: "storeCatalog", label: "在售目录", hint: "公开商品与整数分价格" },
  { key: "storeManifest", label: "签名清单", hint: "联邦可校验的 manifest 信封" },
] as const;

function parseJson(text: string, fallback: unknown = {}): unknown {
  const body = text.trim();
  if (!body) return fallback;
  return JSON.parse(body);
}

/** 元 → 整数分。字符串按位换算，`5.00` 永远是 500 分而不是 5。 */
function minorFromYuan(text: string): number | null {
  const m = /^(\d{1,9})(?:\.(\d{1,2}))?$/.exec(text.trim());
  if (!m) return null;
  const cents = m[2] ? (m[2] + "0").slice(0, 2) : "00";
  return parseInt(m[1], 10) * 100 + parseInt(cents, 10);
}

/** 整数分 → "129.90"（展示用，不做浮点除法）。 */
function yuan(minor: unknown): string {
  const n = Number(minor);
  if (!Number.isFinite(n) || n < 0) return "—";
  return Math.floor(n / 100) + "." + String(Math.floor(n % 100)).padStart(2, "0");
}

function deliveryFromForm(license: string, tracking: string, note: string): Record<string, string> {
  const delivery: Record<string, string> = {};
  if (license.trim()) delivery.license_key = license.trim();
  if (tracking.trim()) delivery.tracking_number = tracking.trim();
  if (note.trim()) delivery.note = note.trim();
  return delivery;
}

type OrderActionKind = "detail" | "events" | "pay" | "fulfill" | "refund" | "cancel" | "reveal";
interface OrderAction {
  kind: OrderActionKind;
  order: any;
}

export function StorePanel() {
  const { toast } = useConsole();
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState("");
  const [out, setOut] = useState<{ title: string; payload: unknown }[]>([]);

  async function act(name: string, fn: () => Promise<unknown>, quiet = false): Promise<any> {
    setBusy(name);
    setError(null);
    try {
      const payload = await fn();
      if (!quiet) setOut((prev) => [{ title: name, payload }, ...prev].slice(0, 14));
      return payload;
    } catch (e) {
      setError(e);
      return null;
    } finally {
      setBusy("");
    }
  }

  async function copyToClipboard(text: string, label: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      toast(label + "已复制", "good");
    } catch {
      toast("复制失败，请手动选中复制", "bad");
    }
  }

  function go(view: string): void {
    window.location.hash = "#" + view;
  }

  /* —— 资料与营业状态 —— */
  const [profile, setProfile] = useState<any>(null);
  const [summary, setSummary] = useState<any>(null);
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [currency, setCurrency] = useState("USD");
  const [baseUrl, setBaseUrl] = useState("");
  const [profileStatus, setProfileStatus] = useState("draft");
  const [fulfillment, setFulfillment] = useState("digital");
  const [payments, setPayments] = useState("direct_address,sandbox");

  const selectedPayments = paymentMethodSet(payments);

  function togglePaymentMethod(method: string, on: boolean): void {
    const next = new Set(selectedPayments);
    if (on) next.add(method);
    else next.delete(method);
    setPayments(PAYMENT_METHODS.map(([value]) => value).filter((value) => next.has(value)).join(","));
  }

  async function loadProfile() {
    const r = await act("读取店铺资料", () => call("storeProfile"), true);
    const p = r?.profile;
    setProfile(p ?? null);
    if (p) {
      setName(p.name || "");
      setDesc(p.description || "");
      setCurrency(p.currency || "USD");
      setBaseUrl(p.public_base_url || "");
      setProfileStatus(p.status || "draft");
      setFulfillment(p.fulfillment_methods || "digital");
      setPayments(p.payment_methods || "sandbox");
    }
  }

  async function loadSummary() {
    const r = await act("店铺摘要", () => call("storeSummary"), true);
    if (r?.summary) setSummary(r.summary);
  }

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
    if (r) {
      setProfile(r.profile ?? profile);
      toast("店铺资料已保存", "good");
    }
  }

  async function setStoreStatus(next: "open" | "closed") {
    if (!profile) return;
    const r = await act(next === "open" ? "设为营业中" : "暂停营业", () =>
      call("storeProfileSet", {
        body: {
          name: profile.name,
          description: profile.description || "",
          logo_url: profile.logo_url || "",
          public_base_url: profile.public_base_url || "",
          currency: profile.currency,
          status: next,
          fulfillment_methods: profile.fulfillment_methods,
          payment_methods: profile.payment_methods,
        },
      }),
    );
    if (r) {
      await loadProfile();
      toast(next === "open" ? "店铺已开始营业" : "店铺已暂停接单", "good");
    }
  }

  function scrollToProfile(): void {
    document.getElementById("store-profile")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  /* —— 商品与库存 —— */
  const [products, setProducts] = useState<any[]>([]);
  const [productId, setProductId] = useState("");
  const [editMeta, setEditMeta] = useState<unknown>(null);
  const [sku, setSku] = useState("");
  const [pname, setPname] = useState("");
  const [price, setPrice] = useState("");
  const [kind, setKind] = useState("digital");
  const [pstatus, setPstatus] = useState("active");
  const [pdesc, setPdesc] = useState("");
  const [stock, setStock] = useState("");
  const formRef = useRef<HTMLDivElement | null>(null);

  const priceMinor = minorFromYuan(price);
  const priceInvalid = price.trim() !== "" && priceMinor === null;

  async function reloadProducts() {
    const r = await act("商品列表", () => call("storeProducts"), true);
    if (r) setProducts(r.products || []);
  }

  function clearProductForm() {
    setProductId("");
    setEditMeta(null);
    setSku("");
    setPname("");
    setPrice("");
    setKind("digital");
    setPstatus("active");
    setPdesc("");
    setStock("");
  }

  async function createProduct() {
    if (priceMinor === null) {
      toast("单价格式无效：最多两位小数", "bad");
      return;
    }
    const hasStock = stock.trim() !== "";
    const stockVal = hasStock ? parseInt(stock, 10) : (kind === "digital" ? 1000 : 0);
    if (!Number.isFinite(stockVal) || stockVal < 0) {
      toast("库存必须是非负整数", "bad");
      return;
    }
    const r = await act("新建商品", () =>
      call("storeProductNew", {
        body: {
          sku: sku.trim(),
          name: pname.trim(),
          price_minor: priceMinor,
          kind,
          status: pstatus,
          description: pdesc,
          stock: stockVal,
        },
      }),
    );
    if (r) {
      toast("商品已创建" + (kind === "digital" && !hasStock ? "，数字商品默认库存 1000" : ""), "good");
      clearProductForm();
      await reloadProducts();
      await loadSummary();
    }
  }

  async function readProduct() {
    if (!productId.trim()) return;
    const r = await act("读取商品", () =>
      call("storeProduct", { params: { product_id: productId.trim() } }),
    );
    const p = r?.product;
    if (p) {
      setSku(p.sku || "");
      setPname(p.name || "");
      setPrice(yuan(p.price_minor));
      setKind(p.kind || "digital");
      setPstatus(p.status || "active");
      setPdesc(p.description || "");
      setStock(String(p.on_hand ?? 0));
      setEditMeta(p.metadata ?? {});
    }
  }

  async function updateProduct() {
    if (!productId.trim()) return;
    if (editMeta === null) {
      toast("请先点该商品行的「编辑」载入数据，避免覆盖商品元数据", "bad");
      return;
    }
    if (priceMinor === null) {
      toast("单价格式无效：最多两位小数", "bad");
      return;
    }
    if (!sku.trim() || !pname.trim()) {
      toast("sku 与名称必填", "bad");
      return;
    }
    const r = await act("更新商品 " + short(productId.trim(), 10, 4), () =>
      call("storeProductSet", {
        params: { product_id: productId.trim() },
        body: {
          sku: sku.trim(),
          name: pname.trim(),
          price_minor: priceMinor,
          kind,
          status: pstatus,
          description: pdesc,
          metadata: editMeta,
        },
      }),
    );
    if (r) {
      setEditMeta(r.product?.metadata ?? editMeta);
      await reloadProducts();
      toast("商品已保存", "good");
    }
  }

  async function setStockNow() {
    if (!productId.trim()) {
      toast("先选择或编辑一个商品", "bad");
      return;
    }
    const val = stock.trim() === "" ? null : parseInt(stock, 10);
    if (val === null || !Number.isFinite(val) || val < 0) {
      toast("库存必须是非负整数", "bad");
      return;
    }
    const r = await act("调整库存", () =>
      call("storeStock", { params: { product_id: productId.trim() }, body: { on_hand: val } }),
    );
    if (r) {
      await reloadProducts();
      toast("库存已更新", "good");
    }
  }

  function startEdit(p: any): void {
    setProductId(String(p.product_id || ""));
    setEditMeta(p.metadata ?? {});
    setSku(p.sku || "");
    setPname(p.name || "");
    setPrice(yuan(p.price_minor));
    setKind(p.kind || "digital");
    setPstatus(p.status || "active");
    setPdesc(p.description || "");
    setStock(String(p.on_hand ?? 0));
    requestAnimationFrame(() => {
      formRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }

  async function toggleProductStatus(p: any) {
    const next = p.status === "active" ? "archived" : "active";
    const r = await act((next === "active" ? "上架 " : "下架 ") + p.sku, () =>
      call("storeProductSet", {
        params: { product_id: p.product_id },
        body: {
          sku: p.sku,
          name: p.name,
          price_minor: p.price_minor,
          kind: p.kind,
          status: next,
          description: p.description || "",
          metadata: p.metadata || {},
        },
      }),
    );
    if (r) {
      await reloadProducts();
      toast(next === "active" ? "已上架，报价恢复接单" : "已下架，公开目录不再展示", "good");
    }
  }

  /* —— 订单 —— */
  const [orders, setOrders] = useState<any[]>([]);
  const [orderStatus, setOrderStatus] = useState("");
  const [action, setAction] = useState<OrderAction | null>(null);
  const [actionEvents, setActionEvents] = useState<any[]>([]);
  const [payRef, setPayRef] = useState("");
  const [refundReason, setRefundReason] = useState("buyer_request");
  const [ffLicense, setFfLicense] = useState("");
  const [ffTracking, setFfTracking] = useState("");
  const [ffNote, setFfNote] = useState("");
  const [revealResult, setRevealResult] = useState<any>(null);
  const [claimShow, setClaimShow] = useState<{ orderId: string; secret: string } | null>(null);

  async function loadOrders() {
    const r = await act("订单列表", () =>
      call("storeOrders", { query: orderStatus ? { status: orderStatus } : undefined }),
      true,
    );
    if (r) setOrders(r.orders || []);
  }

  async function reloadOrders() {
    await loadOrders();
    await loadSummary();
  }

  useEffect(() => {
    void loadOrders();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [orderStatus]);

  function openOrderAction(kind: OrderActionKind, order: any): void {
    setRevealResult(null);
    setActionEvents([]);
    setAction({ kind, order });
    if (kind === "pay") setPayRef("");
    if (kind === "fulfill") {
      setFfLicense("");
      setFfTracking("");
      setFfNote("");
    }
    if (kind === "detail") {
      // Pull a fresh row so a stale table cannot drive a settlement.
      void act("订单详情 " + short(order.order_id, 12, 4), () =>
        call("storeOrder", { params: { order_id: order.order_id } }), true,
      ).then((r: any) => {
        if (r?.order) {
          setAction((current) =>
            current && current.kind === "detail" ? { ...current, order: r.order } : current);
        }
      });
    }
    if (kind === "events") {
      void act("订单事件 " + short(order.order_id, 12, 4), () =>
        call("storeOrderEvents", { params: { order_id: order.order_id } }), true,
      ).then((r: any) => {
        if (r) setActionEvents(r.events || []);
      });
    }
  }

  function closeAction(): void {
    setAction(null);
  }

  async function payNow(order: any, overrideRef?: string) {
    const ref = (overrideRef !== undefined ? overrideRef : payRef).trim();
    const r = await act("确认收款 " + short(order.order_id, 12, 4), () =>
      call("storePay", {
        params: { order_id: order.order_id },
        body: { payment_ref: ref, provider: "admin" },
      }),
    );
    if (r) {
      closeAction();
      toast("收款已确认", "good");
      await reloadOrders();
    }
  }

  async function fulfillNow(order: any) {
    const gift = String(order.fulfillment) === "gift_card";
    const delivery = gift ? {} : deliveryFromForm(ffLicense, ffTracking, ffNote);
    if (!gift && Object.keys(delivery).length === 0) {
      toast("至少填写一项交付内容", "bad");
      return;
    }
    const r = await act("交付 " + short(order.order_id, 12, 4), () =>
      call("storeFulfill", { params: { order_id: order.order_id }, body: { delivery } }),
    );
    if (r) {
      closeAction();
      const secret = String(r.delivery?.claim_secret || "");
      if (secret) setClaimShow({ orderId: String(order.order_id), secret });
      toast("已交付", "good");
      await reloadOrders();
    }
  }

  async function refundNow(order: any) {
    const r = await act("退款 " + short(order.order_id, 12, 4), () =>
      call("storeRefund", {
        params: { order_id: order.order_id },
        body: { reason: refundReason.trim() },
      }),
    );
    if (r) {
      closeAction();
      toast("已退款", "good");
      await reloadOrders();
    }
  }

  async function cancelNow(order: any) {
    const r = await act("取消订单 " + short(order.order_id, 12, 4), () =>
      call("storeCancel", { params: { order_id: order.order_id } }),
    );
    if (r) {
      closeAction();
      toast("订单已取消", "good");
      await reloadOrders();
    }
  }

  async function revealNow(order: any) {
    const r = await act("揭示收货地址 " + short(order.order_id, 12, 4), () =>
      call("storeReveal", { params: { order_id: order.order_id } }),
    );
    if (r) {
      setRevealResult(r);
      await reloadOrders();
    }
  }

  /* —— 支付配置 —— */
  const [provider, setProvider] = useState("direct_address");
  const [endpoint, setEndpoint] = useState("");
  const [webhookSecret, setWebhookSecret] = useState("");
  const [secretSet, setSecretSet] = useState(false);
  const [directAddress, setDirectAddress] = useState("");
  const [directNetwork, setDirectNetwork] = useState("");
  const [directInstructions, setDirectInstructions] = useState("");
  const [btcpayStoreId, setBtcpayStoreId] = useState("");
  const [btcpayXpubMasked, setBtcpayXpubMasked] = useState("");
  const [btcpayWebhookReady, setBtcpayWebhookReady] = useState(false);
  const [btcpayXpubInput, setBtcpayXpubInput] = useState("");
  const [wallet, setWallet] = useState<any>(null);
  const [invoices, setInvoices] = useState<any[]>([]);
  const [walletDialogOpen, setWalletDialogOpen] = useState(false);
  const [newXpub, setNewXpub] = useState("");
  const [gwApiKey, setGwApiKey] = useState("");
  const [gwWebhookSecret, setGwWebhookSecret] = useState("");
  const [gwApiKeySet, setGwApiKeySet] = useState(false);
  const [gwWebhookSecretSet, setGwWebhookSecretSet] = useState(false);
  const [gwAssets, setGwAssets] = useState<string[]>(["USDT-TRC20", "USDT-POLYGON", "BTC", "LTC"]);
  const [gwWallets, setGwWallets] = useState<Record<string, string>>({});
  const [gwPayoutSecretSet, setGwPayoutSecretSet] = useState(false);
  const [gwBaseUrl, setGwBaseUrl] = useState("");
  const [gwStatus, setGwStatus] = useState<any>(null);
  const [gwInvoices, setGwInvoices] = useState<any[]>([]);
  const [gwTest, setGwTest] = useState<any>(null);
  const [gwRotateOpen, setGwRotateOpen] = useState(false);
  const [gwRotateKey, setGwRotateKey] = useState("");
  const [gwRotateSecret, setGwRotateSecret] = useState("");
  const [gwRotatePayout, setGwRotatePayout] = useState("");

  function toggleGwAsset(asset: string, on: boolean): void {
    setGwAssets((current) => {
      const next = new Set(current);
      if (on) next.add(asset);
      else next.delete(asset);
      return GATEWAY_ASSETS.map(([value]) => value).filter((value) => next.has(value));
    });
  }

  function setGwWallet(asset: string, value: string): void {
    setGwWallets((current) => ({ ...current, [asset]: value }));
  }

  async function pasteGwWallet(asset: string): Promise<void> {
    try {
      const text = await navigator.clipboard.readText();
      const clean = String(text || "").trim();
      if (!clean) {
        toast("剪贴板为空，请先复制收款钱包地址", "bad");
        return;
      }
      setGwWallet(asset, clean);
      toast("已粘贴 " + asset + " 收款钱包地址", "good");
    } catch {
      toast("浏览器未授权读取剪贴板，请手动粘贴到输入框", "bad");
    }
  }

  async function enableGateway(): Promise<void> {
    const r = await act("一键启用收款服务", () => call("storeGatewayEnable", { body: {} }));
    if (r?.payment) {
      setProvider("selfhosted_crypto");
      toast("安全收款通道已启用", "good");
      await loadPaymentConfig();
      await loadGatewayStatus(true);
    }
  }

  async function payoutGateway(): Promise<void> {
    const r = await act("立即转入我的钱包", () => call("storeGatewayPayout", { body: {} }));
    if (r?.payout) {
      toast(r.payout.message || "已发起转入，款项将进入您填写的收款钱包", r.payout.errors?.length ? "bad" : "good");
      await loadGatewayStatus(true);
    }
  }

  async function loadGatewayStatus(quiet = false) {
    const r = await act("刷新节点与发票", () =>
      call("storeGatewayStatus", { query: { limit: 20 } }), quiet);
    if (r) {
      setGwStatus(r.gateway || null);
      setGwInvoices(r.invoices || []);
    }
  }

  async function testGateway() {
    const r = await act("测试连接与开票能力", () => call("storeGatewayTest", { body: {} }));
    if (r?.test) {
      setGwTest(r.test);
      if (r.test.ok) toast("连接测试通过", "good");
      else toast("连接测试未通过，请查看结果", "bad");
    }
  }

  async function rotateGateway() {
    const body: Record<string, unknown> = {};
    if (gwRotateKey.trim()) body.gateway_api_key = gwRotateKey.trim();
    if (gwRotateSecret.trim()) body.gateway_webhook_secret = gwRotateSecret.trim();
    if (gwRotatePayout.trim()) body.gateway_payout_secret = gwRotatePayout.trim();
    if (!body.gateway_api_key && !body.gateway_webhook_secret && !body.gateway_payout_secret) {
      toast("请至少填写一个新的安全凭据", "bad");
      return;
    }
    const r = await act("更新安全凭据", () => call("storeGatewayRotate", { body }));
    if (r?.payment) {
      setGwRotateOpen(false);
      setGwRotateKey("");
      setGwRotateSecret("");
      setGwRotatePayout("");
      toast("安全凭据已更新；历史已支付订单与发票查询不受影响", "good");
      await loadPaymentConfig();
      await loadGatewayStatus(true);
    }
  }

  async function loadWallet(quiet = false) {
    const r = await act("读取钱包状态", () => call("storeBtcpayWallet"), quiet);
    if (r?.wallet) {
      setWallet(r.wallet);
      setBtcpayStoreId(r.wallet.store_id || "");
      setBtcpayXpubMasked(r.wallet.xpub_masked || "");
      setBtcpayWebhookReady(Boolean(r.wallet.webhook_ready));
    }
  }

  async function loadInvoices(quiet = false) {
    const r = await act("刷新发票流水", () => call("storeBtcpayInvoices"), quiet);
    if (r) setInvoices(r.invoices || []);
  }

  async function loadPaymentConfig() {
    const r = await act("读取支付配置", () => call("storePaymentConfig"), true);
    const p = r?.payment;
    if (p) {
      setProvider(p.provider || "sandbox");
      setEndpoint(p.endpoint_url || "");
      setSecretSet(Boolean(p.webhook_secret_set));
      setDirectAddress(p.direct_address || "");
      setDirectNetwork(p.direct_network || "");
      setDirectInstructions(p.direct_instructions || "");
      setBtcpayStoreId(p.btcpay_store_id || "");
      setBtcpayXpubMasked(p.btcpay_xpub_masked || "");
      setBtcpayWebhookReady(Boolean(p.btcpay_webhook_ready));
      setGwBaseUrl(p.gateway_base_url || "");
      setGwApiKeySet(Boolean(p.gateway_api_key_set));
      setGwWebhookSecretSet(Boolean(p.gateway_webhook_secret_set));
      if (Array.isArray(p.gateway_enabled_assets) && p.gateway_enabled_assets.length) {
        setGwAssets(p.gateway_enabled_assets.map((a: unknown) => String(a)));
      }
      const wallets = p.gateway_wallets && typeof p.gateway_wallets === "object" ? p.gateway_wallets : {};
      setGwWallets(Object.fromEntries(Object.entries(wallets).map(([k, v]) => [String(k), String(v || "")])));
      setGwPayoutSecretSet(Boolean(p.gateway_payout_secret_set));
      if (p.gateway_base_url) void loadGatewayStatus(true);
      if (p.btcpay_store_id && p.btcpay_api_key_set) {
        void (async () => {
          await loadWallet(true);
          await loadInvoices(true);
        })();
      } else {
        setWallet(null);
        setInvoices([]);
      }
    }
  }

  async function savePaymentConfig() {
    let body: Record<string, unknown>;
    if (provider === "direct_address") {
      if (!directAddress.trim()) {
        toast("请填写收款钱包地址或闪电地址", "bad");
        return;
      }
      body = {
        provider,
        direct_address: directAddress,
        direct_network: directNetwork,
        direct_instructions: directInstructions,
      };
    } else if (provider === "selfhosted_crypto") {
      if (!gwAssets.length) {
        toast("请至少勾选一个支持收款的币种", "bad");
        return;
      }
      for (const asset of gwAssets) {
        const err = walletFormatError(asset, gwWallets[asset] || "");
        if (err) {
          toast(asset + " " + err, "bad");
          return;
        }
      }
      const hasCredentials = gwApiKeySet && gwWebhookSecretSet;
      if (!hasCredentials && (!gwBaseUrl.trim() || !gwApiKey.trim() || !gwWebhookSecret.trim())) {
        toast("安全收款服务尚未启用：请点击「一键启用收款服务」，或在高级接入设置中填写完整接入信息", "bad");
        return;
      }
      const cleanWallets: Record<string, string> = {};
      for (const [asset, address] of Object.entries(gwWallets)) {
        if (address.trim()) cleanWallets[asset] = address.trim();
      }
      body = {
        provider,
        enabled_assets: gwAssets,
        gateway_wallets: cleanWallets,
      };
      if (gwBaseUrl.trim()) body.gateway_base_url = gwBaseUrl.trim();
      if (gwApiKey.trim()) body.gateway_api_key = gwApiKey.trim();
      if (gwWebhookSecret.trim()) body.gateway_webhook_secret = gwWebhookSecret.trim();
    } else {
      body = { provider, endpoint_url: endpoint };
      if (webhookSecret) body.webhook_secret = webhookSecret;
    }
    const r = await act("保存支付配置", () => call("storePaymentConfigSet", { body }));
    if (r) {
      setWebhookSecret("");
      if (provider === "selfhosted_crypto") {
        setGwApiKey("");
        setGwWebhookSecret("");
      }
      await loadPaymentConfig();
    }
  }

  async function provisionBtcpay() {
    const xpub = btcpayXpubInput.trim();
    if (!xpub) {
      toast("请粘贴钱包只读 zpub / xpub", "bad");
      return;
    }
    const r = await act("一键开通 BTCPay", () =>
      call("storeBtcpayProvision", { body: { xpub } }),
    );
    if (r) {
      setBtcpayXpubInput("");
      toast("BTCPay 已自动开通，Webhook 已就绪", "good");
      if (r.payment) {
        setBtcpayStoreId(r.payment.btcpay_store_id || r.store_id || "");
        setBtcpayXpubMasked(r.payment.btcpay_xpub_masked || r.xpub_masked || "");
        setBtcpayWebhookReady(Boolean(r.payment.btcpay_webhook_ready ?? r.webhook_ready));
      }
      await loadPaymentConfig();
    }
  }

  async function updateWallet() {
    const xpub = newXpub.trim();
    if (!xpub) {
      toast("请填写新的只读 zpub / xpub", "bad");
      return;
    }
    const r = await act("更换收款钱包", () =>
      call("storeBtcpayWalletSet", { body: { xpub } }),
    );
    if (r?.wallet) {
      setWallet(r.wallet);
      setBtcpayXpubMasked(r.wallet.xpub_masked || "");
      setBtcpayWebhookReady(Boolean(r.wallet.webhook_ready));
      setNewXpub("");
      setWalletDialogOpen(false);
      toast("收款钱包已更新并刷新预览地址", "good");
    }
  }

  /* —— 买家链路演练（公开端点，开发者工具） —— */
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
    const r = await act("创建签名报价", () =>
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
    const r = await act("提交签名订单", () =>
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
      call("storeCallback", { body: { order_id: buyOrderId.trim(), payment_ref: payRef.trim() || undefined } }),
    );
  }

  async function mcpSend() {
    await act("MCP 调用", () => call("storeMcp", { body: JSON.parse(mcpCall) }));
  }

  /* —— 预约与礼品卡 —— */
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
    const r = await act("礼品卡列表", () =>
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
    if (r) await reloadOrders();
  }

  async function cancelBookingOrder() {
    const r = await act("取消预约（免费窗口）", () =>
      call("storeBookingCancel", {
        params: { order_id: buyOrderId.trim() },
        body: { pairwise_uid: pairwise },
      }),
    );
    if (r) await reloadOrders();
  }

  async function payGiftCard() {
    const r = await act("礼品卡支付", () =>
      call("storePayGiftCard", {
        params: { order_id: buyOrderId.trim() },
        body: { pairwise_uid: pairwise, card_id: giftCardId.trim() || undefined },
      }),
    );
    if (r) await reloadOrders();
  }

  /* —— 联邦目录 —— */
  const [directoryRows, setDirectoryRows] = useState<any[]>([]);
  const [directoryId, setDirectoryId] = useState("");
  const [manifestJson, setManifestJson] = useState("");

  async function loadDirectory() {
    const r = await act("目录列表", () => call("directoryStores", { query: { limit: 50 } }));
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
    const s = await act("账本摘要", () => call("ledgerSummary"));
    if (s) setLedgerSummary(s);
    const t = await act("账本流水", () => call("ledgerTxns", { query: { limit: 50 } }));
    if (t) setTxns(t.transactions || []);
    const w = await act("钱包列表", () => call("ledgerWallets", { query: { limit: 50 } }));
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

  /* —— 首屏并行加载 —— */
  const [devOpen, setDevOpen] = useState(false);
  const [overview, setOverview] = useState<Record<string, string>>({});

  async function loadOverview(key: string, label: string): Promise<void> {
    const r = await act(label, () => call(key), true);
    if (r !== null && r !== undefined) {
      setOverview((o) => ({ ...o, [key]: typeof r === "string" ? r : JSON.stringify(r, null, 1) }));
    }
  }

  useEffect(() => {
    void Promise.all([loadProfile(), reloadProducts(), loadOrders(), loadSummary(), loadPaymentConfig()]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const progress = gwStatus || null;
  const gwReady = Boolean(gwBaseUrl.trim() && gwApiKeySet && gwWebhookSecretSet);
  const gwCallbackUrl = gatewayCallbackUrl();
  const statusTone = !profile ? "i" : profileStatus === "open" ? "g" : profileStatus === "closed" ? "w" : "b";
  const statusLabel = !profile
    ? "未建档"
    : profileStatus === "open" ? "营业中" : profileStatus === "closed" ? "已打烊" : "未营业";

  let dialogActions = <Button onClick={closeAction}>关闭</Button>;
  let dialogTitle = "";
  let dialogBody: ReactNode = null;
  if (action) {
    const o = action.order;
    if (action.kind === "detail") {
      dialogTitle = "订单详情 " + o.order_id;
      dialogBody = (
        <>
          <div className="grid2">
            <Field label="order_id"><span className="mono" style={{ userSelect: "all" }}>{o.order_id}</span></Field>
            <Field label="quote_id"><span className="mono" style={{ userSelect: "all" }}>{o.quote_id}</span></Field>
            <Field label="状态"><Chip tone={o.status === "fulfilled" ? "g" : o.status === "cancelled" || o.status === "refunded" ? "w" : "i"}>{o.status}</Chip></Field>
            <Field label="交付方式">{o.fulfillment}</Field>
            <Field label="商品"><span className="mono">{o.sku}</span> × {o.quantity}</Field>
            <Field label="总额">{yuan(o.total_minor)} {o.currency}</Field>
            <Field label="买家"><span className="mono" style={{ userSelect: "all" }}>{o.pairwise_uid}</span></Field>
            <Field label="支付流水"><span className="mono">{o.payment_ref || "—"}</span></Field>
            {o.payment_method === "direct_address" && o.payment_instructions ? (
              <>
                <Field label="直连收款地址">
                  <span className="mono" style={{ userSelect: "all" }}>{o.payment_instructions.address}</span>
                </Field>
                {o.payment_instructions.network ? (
                  <Field label="网络/币种">{o.payment_instructions.network}</Field>
                ) : null}
                {o.payment_instructions.instructions ? (
                  <Field label="收款说明">{o.payment_instructions.instructions}</Field>
                ) : null}
              </>
            ) : null}
            {Array.isArray(o.payment_channels) && o.payment_channels.length ? (
              <Field label="收款渠道">
                <div>
                  {o.payment_channels.map((ch: any) => (
                    <div key={String(ch.asset || "")} className="mono" style={{ wordBreak: "break-all" }}>
                      {ch.asset} · {ch.amount_crypto} {ch.coin} · {ch.address} · {ch.status}
                    </div>
                  ))}
                  <a href={pageUrl("checkout", { order_id: o.order_id })} target="_blank" rel="noreferrer">
                    打开订单结算页
                  </a>
                </div>
              </Field>
            ) : null}
            <Field label="收货地址">{o.address_revealed ? "已揭示" : o.address_received ? "已收到（未揭示）" : "未收到"}</Field>
            <Field label="交付状态">{o.delivery_state || "—"}</Field>
            <Field label="创建">{ago(o.created_at_ms)}</Field>
            <Field label="更新">{ago(o.updated_at_ms)}</Field>
          </div>
          <div className="row" style={{ marginTop: 10 }}>
            <Button size="sm" onClick={() => openOrderAction("events", o)}>查看事件</Button>
          </div>
        </>
      );
    } else if (action.kind === "events") {
      dialogTitle = "订单事件 " + short(o.order_id, 12, 4);
      dialogBody = (
        <Table
          rows={actionEvents}
          empty="（没有事件）"
          cols={[
            { label: "从", render: (e: any) => e.from_status || "—" },
            { label: "到", render: (e: any) => <Chip tone="i">{e.to_status}</Chip> },
            { label: "说明", render: (e: any) => e.detail || "—" },
            { label: "时间", render: (e: any) => ago(e.created_at_ms) },
          ]}
        />
      );
    } else if (action.kind === "pay") {
      const directOrder = o.payment_method === "direct_address";
      dialogTitle = "确认收款 " + short(o.order_id, 12, 4);
      dialogBody = (
        <>
          {directOrder && o.payment_instructions ? (
            <div style={{ marginBottom: 10 }}>
              <p className="hint">
                买家应已按以下收款信息完成点对点转账；请核对到账后填写转账流水号/哈希，或点击「快捷确认」。
              </p>
              <div className="grid2">
                <Field label="收款地址">
                  <span className="mono" style={{ userSelect: "all" }}>{o.payment_instructions.address}</span>
                </Field>
                {o.payment_instructions.network ? (
                  <Field label="网络/币种">{o.payment_instructions.network}</Field>
                ) : null}
              </div>
              {o.payment_instructions.instructions ? (
                <p className="hint">收款说明：{o.payment_instructions.instructions}</p>
              ) : null}
            </div>
          ) : null}
          <p className="hint">
            确认收款 = 记录支付渠道的结算流水（payment_ref 必填），订单进入「待交付」。
            sandbox 是模拟通道，不会真实扣款；请在渠道核实到账后再确认。
          </p>
          <Field
            label="支付流水号 payment_ref"
            hint={directOrder ? "填写链上转账哈希，或点击下方「快捷确认」生成直连收款流水" : "例如 sandbox:order-1001 或渠道交易号"}
          >
            <TInput mono value={payRef} placeholder="provider:ref" onChange={(e) => setPayRef(e.target.value)} />
          </Field>
          <p className="hint">买家绑定过连接卡时，本次进度会自动推送到其会话，确认收款后也会通过 notify_hub 通知顾客。</p>
        </>
      );
      dialogActions = (
        <>
          <Button onClick={closeAction}>取消</Button>
          {directOrder ? (
            <Button disabled={!!busy} onClick={() => payNow(o, "direct:" + o.order_id)}>
              快捷确认
            </Button>
          ) : null}
          <Button variant="filled" disabled={!payRef.trim() || !!busy} onClick={() => payNow(o)}>
            确认收款
          </Button>
        </>
      );
    } else if (action.kind === "fulfill") {
      const gift = String(o.fulfillment) === "gift_card";
      const physicalBlocked = String(o.fulfillment) === "physical" && !o.address_received;
      const deliveryPreview = deliveryFromForm(ffLicense, ffTracking, ffNote);
      dialogTitle = "一键交付 " + short(o.order_id, 12, 4);
      dialogBody = gift ? (
        <p className="hint">
          礼品卡订单交付时自动发卡：系统生成一张面额 {yuan(o.total_minor)} {o.currency} 的店内预付卡，
          兑换密钥只在成功弹窗中明文显示一次，请立即复制并发送给买家。
        </p>
      ) : (
        <>
          {physicalBlocked ? (
            <p className="hint">买家尚未提交收货地址，实体商品暂不能交付：先让买家在订单里提交地址。</p>
          ) : null}
          <div className="grid2">
            <Field label="卡密 / 兑换码（license_key）">
              <TInput mono value={ffLicense} placeholder="POPX-XXXX-XXXX" onChange={(e) => setFfLicense(e.target.value)} />
            </Field>
            <Field label="物流单号（tracking_number）">
              <TInput mono value={ffTracking} placeholder="SF1234567890" onChange={(e) => setFfTracking(e.target.value)} />
            </Field>
          </div>
          <Field label="交付说明（note，可选）">
            <TextArea rows={2} value={ffNote} onChange={(e) => setFfNote(e.target.value)} placeholder="使用说明、有效期等" />
          </Field>
          <p className="hint">将提交的交付 JSON：<span className="mono">{JSON.stringify(deliveryPreview)}</span></p>
        </>
      );
      dialogActions = (
        <>
          <Button onClick={closeAction}>取消</Button>
          <Button variant="filled" disabled={!!busy || (gift ? false : physicalBlocked || Object.keys(deliveryPreview).length === 0)}
            onClick={() => fulfillNow(o)}>
            {gift ? "交付并发放礼品卡" : "确认交付"}
          </Button>
        </>
      );
    } else if (action.kind === "refund") {
      dialogTitle = "退款 " + short(o.order_id, 12, 4);
      dialogBody = (
        <>
          <p className="hint">
            退款不可撤销：已交付的数字/实体商品回补库存；预约释放时段并吊销签到凭证；
            礼品卡支付的金额退回原卡；账本自动对冲（{yuan(o.total_minor)} {o.currency}）。
          </p>
          <Field label="退款原因">
            <TInput value={refundReason} onChange={(e) => setRefundReason(e.target.value)} />
          </Field>
        </>
      );
      dialogActions = (
        <>
          <Button onClick={closeAction}>取消</Button>
          <Button destructive disabled={!!busy} onClick={() => refundNow(o)}>确认退款</Button>
        </>
      );
    } else if (action.kind === "cancel") {
      dialogTitle = "取消订单 " + short(o.order_id, 12, 4);
      dialogBody = (
        <p className="hint">
          取消只适用于未收款订单：立即终止订单并释放库存/时段预留，不可恢复。
          已收款订单请改用「退款」。
        </p>
      );
      dialogActions = (
        <>
          <Button onClick={closeAction}>返回</Button>
          <Button destructive disabled={!!busy} onClick={() => cancelNow(o)}>确认取消</Button>
        </>
      );
    } else if (action.kind === "reveal") {
      dialogTitle = "查看一次性收货地址 " + short(o.order_id, 12, 4);
      dialogBody = (
        <>
          <p className="hint">
            一次性揭示：读取后封存地址立即销毁，任何人（包括你）都无法再次查看。
            仅在需要发货时操作，请第一时间抄到物流面单。
          </p>
          {revealResult ? (
            <>
              <p className="hint">地址（sha256 {short(revealResult.sha256, 12, 8)}）：</p>
              <TextArea rows={4} className="mono" readOnly value={JSON.stringify(revealResult.address, null, 2)} />
              <div className="row" style={{ marginTop: 8 }}>
                <Button size="sm" onClick={() => copyToClipboard(JSON.stringify(revealResult.address), "地址")}>
                  复制地址
                </Button>
              </div>
            </>
          ) : null}
        </>
      );
      dialogActions = revealResult ? (
        <Button variant="filled" onClick={closeAction}>完成</Button>
      ) : (
        <>
          <Button onClick={closeAction}>取消</Button>
          <Button destructive disabled={!!busy} onClick={() => revealNow(o)}>揭示并销毁封存</Button>
        </>
      );
    }
  }

  return (
    <>
      <PanelHead
        title="线上店铺 · 商户工作台"
        note="一商户一实例 · 匿名 pairwise_uid 交易 · 整数分内部记账（非法币结算）"
      />

      {error ? <ErrorNote error={error} /> : null}

      <Section
        title="营业状态与聊天引流"
        note="顾客在聊天里看到的是商业套件的卡片目录；要让订单进度出现在聊天窗口，顾客必须先兑换你的连接卡片。"
      >
        <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
          <Chip tone={statusTone as "g" | "w" | "b" | "i"}>{statusLabel}</Chip>
          {profile ? <Chip tone="i">{profile.currency || "USD"}</Chip> : null}
          {summary ? (
            <>
              <Chip tone="i">商品 {fmtInt(summary.products)}</Chip>
              <Chip tone="i">订单 {fmtInt(summary.orders?.total ?? 0)}</Chip>
              <Chip tone="g">已交付 {fmtInt(summary.orders?.fulfilled ?? 0)}</Chip>
              <Chip tone="w">已退款 {fmtInt(summary.orders?.refunded ?? 0)}</Chip>
            </>
          ) : null}
          {profile?.public_base_url ? <Chip tone="i">店铺地址 {short(profile.public_base_url, 28, 0)}</Chip> : null}
        </div>
        <div className="row" style={{ marginTop: 10, gap: 8, flexWrap: "wrap" }}>
          {profile && profileStatus !== "open" ? (
            <Button variant="filled" disabled={!!busy} onClick={() => setStoreStatus("open")}>
              设为营业中（open）
            </Button>
          ) : null}
          {profile && profileStatus === "open" ? (
            <Button size="sm" disabled={!!busy} onClick={() => setStoreStatus("closed")}>
              暂停营业（closed）
            </Button>
          ) : null}
          {!profile ? (
            <Button size="sm" onClick={scrollToProfile}>先完善店铺资料</Button>
          ) : null}
          <Button size="sm" onClick={() => go("chatAuto")}>去发送连接卡片</Button>
          <Button size="sm" onClick={() => go("business")}>打开商业套件</Button>
        </div>
        <div style={{ marginTop: 12, display: "grid", gap: 6 }}>
          <div className="row" style={{ gap: 6, flexWrap: "wrap", alignItems: "center" }}>
            <span className="hint" style={{ margin: 0 }}>顾客聊天触发口令（点按即复制）：</span>
            {TRIGGER_PHRASES.map((phrase) => (
              <Button key={phrase} size="sm" onClick={() => copyToClipboard(phrase, "口令「" + phrase + "」")}>
                {phrase}
              </Button>
            ))}
          </div>
          <p className="hint" style={{ margin: 0 }}>
            1）先在「通知与广播」给目标顾客发送连接卡片；2）顾客兑换后，收款 / 交付 / 退款 / 取消
            会自动推送到该会话（未绑定则只写入买家通知队列，不猜测收件人）；
            3）聊天里的商品卡片目录由商业套件维护，本页商品同样面向店铺 API / MCP 的直连买家。
          </p>
        </div>
      </Section>

      <div id="store-profile">
        <Section
          title="店铺资料"
          note={profile ? "营业状态也可在顶部状态条一键切换；public_base_url 必须公网可达" : "尚未建档：先填写名称与币种并保存一次"}
          actions={
            <Button size="sm" onClick={loadProfile}>读取</Button>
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
            <div style={{ gridColumn: "1 / -1" }}>
              <span className="field-label">收款方式 payment_methods</span>
              <p className="hint" style={{ margin: "4px 0 8px" }}>
                零服务器门槛推荐勾选 direct_address（个人直连收款地址），无需自建 BTCPay 或 Webhook 服务器即可收款。
              </p>
              <div className="row" style={{ gap: 14, flexWrap: "wrap" }}>
                {PAYMENT_METHODS.map(([value, label]) => (
                  <Check
                    key={value}
                    label={label}
                    checked={selectedPayments.has(value)}
                    onChange={(on) => togglePaymentMethod(value, on)}
                  />
                ))}
              </div>
            </div>
          </div>
          <Field label="描述">
            <TextArea rows={2} value={desc} onChange={(e) => setDesc(e.target.value)} />
          </Field>
          <div className="row" style={{ marginTop: 10 }}>
            <Button variant="filled" disabled={!!busy} onClick={saveProfile}>保存资料</Button>
          </div>
        </Section>
      </div>

      <Section
        title="商品与库存"
        note="报价永远读这里的价格；「元」输入自动换算为整数分（5.00 → 500 分）。数字商品新建未填库存时默认入库 1000 件。"
        actions={<Button size="sm" onClick={reloadProducts}>刷新</Button>}
      >
        <div ref={formRef} className="grid2">
          <Field label="sku">
            <TInput mono value={sku} placeholder="COPY-001" onChange={(e) => setSku(e.target.value)} />
          </Field>
          <Field label="名称">
            <TInput value={pname} onChange={(e) => setPname(e.target.value)} />
          </Field>
          <Field label="单价（元）" hint={priceInvalid ? "格式无效：最多两位小数，如 5.00" : priceMinor !== null ? "= " + fmtInt(priceMinor) + " 分" : "例如 5.00"}>
            <TInput mono value={price} placeholder="5.00" onChange={(e) => setPrice(e.target.value)} />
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
          <Field label="上架状态">
            <TSelect label="上架状态" value={pstatus} onChange={setPstatus} options={PRODUCT_STATUS} />
          </Field>
          <Field label="库存 on_hand" hint={productId ? "对已选商品设定库存" : kind === "digital" ? "留空创建时默认入库 1000" : "留空创建为 0，需随后设定"}>
            <TInput mono type="number" value={stock} onChange={(e) => setStock(e.target.value)} />
          </Field>
        </div>
        <Field label="商品描述（可选）" hint="展示在公开目录，帮助顾客判断">
          <TextArea rows={2} value={pdesc} onChange={(e) => setPdesc(e.target.value)} />
        </Field>
        <div className="row" style={{ marginTop: 10, gap: 8, flexWrap: "wrap" }}>
          <Button variant="filled" disabled={!!busy || !!productId || !sku.trim() || !pname.trim() || priceMinor === null} onClick={createProduct}>
            新建商品
          </Button>
          <Button size="sm" disabled={!!busy || !productId.trim()} onClick={updateProduct}>保存修改</Button>
          <Button size="sm" onClick={readProduct} disabled={!productId.trim()}>读取</Button>
          <Button size="sm" onClick={setStockNow} disabled={!productId.trim()}>设定库存</Button>
          {productId ? (
            <>
              <Chip tone="b">编辑中 {short(productId, 10, 4)}</Chip>
              <Button size="sm" onClick={clearProductForm}>退出编辑</Button>
            </>
          ) : null}
        </div>
        <Table
          rows={products}
          empty="（还没有商品；填写上方表单创建第一个）"
          cols={[
            { label: "sku", render: (p) => <span className="mono">{p.sku}</span> },
            { label: "名称", render: (p) => p.name },
            { label: "单价", num: true, render: (p) => yuan(p.price_minor) },
            { label: "kind", render: (p) => p.kind },
            { label: "库存", num: true, render: (p) => fmtInt(p.on_hand) },
            { label: "已占", num: true, render: (p) => fmtInt(p.reserved) },
            { label: "可售", num: true, render: (p) => fmtInt(p.available) },
            {
              label: "状态",
              render: (p) => <Chip tone={p.status === "active" ? "g" : "w"}>{p.status}</Chip>,
            },
            {
              label: "操作",
              render: (p) => (
                <span>
                  <Button size="sm" onClick={() => startEdit(p)}>编辑</Button>
                  <Button size="sm" disabled={!!busy} onClick={() => toggleProductStatus(p)}>
                    {p.status === "active" ? "下架" : "上架"}
                  </Button>
                </span>
              ),
            },
          ]}
        />
      </Section>

      <Section
        title="订单处置"
        note="行内按钮直接携带订单号：收款 → 交付 →（必要时）退款。危险操作在弹窗里二次确认；每次动作都会写入买家通知队列。"
        actions={
          <TSelect
            label="状态筛选"
            value={orderStatus}
            onChange={setOrderStatus}
            options={ORDER_FILTER}
          />
        }
      >
        <div className="row">
          <Button size="sm" onClick={reloadOrders}>刷新订单</Button>
        </div>
        <Table
          rows={orders}
          empty="（还没有订单）"
          cols={[
            {
              label: "order_id",
              render: (o) => (
                <span className="mono" title={o.order_id}>{short(o.order_id, 12, 4)}</span>
              ),
            },
            { label: "sku", render: (o) => o.sku || "—" },
            { label: "数量", num: true, render: (o) => o.quantity },
            { label: "总额", num: true, render: (o) => yuan(o.total_minor) },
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
            {
              label: "操作",
              render: (o) => (
                <span>
                  <Button size="sm" onClick={() => openOrderAction("detail", o)}>详情</Button>
                  {o.status === "authorized" ? (
                    <Button size="sm" onClick={() => openOrderAction("pay", o)}>确认收款</Button>
                  ) : null}
                  {o.status === "paid" && o.fulfillment !== "booking" ? (
                    <Button size="sm" onClick={() => openOrderAction("fulfill", o)}>一键交付</Button>
                  ) : null}
                  {o.status === "paid" || o.status === "fulfilled" ? (
                    <Button size="sm" onClick={() => openOrderAction("refund", o)}>退款</Button>
                  ) : null}
                  {o.status === "authorized" ? (
                    <Button size="sm" onClick={() => openOrderAction("cancel", o)}>取消</Button>
                  ) : null}
                  {o.fulfillment === "physical" ? (
                    <Button size="sm" disabled={!o.address_received || o.address_revealed}
                      onClick={() => openOrderAction("reveal", o)}>
                      {o.address_revealed ? "地址已揭示" : "查看收货地址"}
                    </Button>
                  ) : null}
                </span>
              ),
            },
          ]}
        />
      </Section>

      <Section
        title="预约排期与礼品卡"
        note="booking 按周窗口生成时段（UTC，weekday 0=周一）；到店核销用顾客出示的签到凭证；礼品卡是单商户预付凭证，不跨店流通、不兑法币"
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
          <Button size="sm" onClick={readSchedule}>读取排期</Button>
          <Button size="sm" onClick={saveSchedule}>保存排期</Button>
          <Button size="sm" onClick={readSlots}>时段余量</Button>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <Field label="核销 token（chk1.…，顾客出示）">
            <TInput mono value={checkinToken} onChange={(e) => setCheckinToken(e.target.value)} />
          </Field>
          <Button size="sm" onClick={checkinNow}>核销签到</Button>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <Field label="card_id">
            <TInput mono value={giftCardId} placeholder="gift_…" onChange={(e) => setGiftCardId(e.target.value)} />
          </Field>
          <Button size="sm" onClick={loadCards}>卡列表</Button>
          <Button size="sm" onClick={readCard}>卡详情</Button>
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <Field label="claim_secret" hint="领取后立即失效，明文只出现一次">
            <TInput mono value={claimSecret} placeholder="pxgc1.…" onChange={(e) => setClaimSecret(e.target.value)} />
          </Field>
          <Button size="sm" onClick={claimCard}>领取礼品卡</Button>
        </div>
        <Table
          rows={cardRows}
          empty="（还没有礼品卡）"
          cols={[
            { label: "card_id", render: (c) => <span className="mono">{short(c.card_id, 14, 4)}</span> },
            { label: "面额", num: true, render: (c) => yuan(c.initial_minor) },
            { label: "余额", num: true, render: (c) => yuan(c.balance_minor) },
            {
              label: "状态",
              render: (c) => (
                <Chip tone={c.status === "claimed" ? "g" : c.status === "depleted" || c.status === "revoked" ? "w" : "i"}>
                  {c.status}
                </Chip>
              ),
            },
            { label: "持有", render: (c) => (c.claimed ? "已绑定" : "未领取") },
            { label: "签名", render: (c) => (c.signature_valid === false ? <Chip tone="w">invalid</Chip> : "ok") },
          ]}
        />
      </Section>

      <Section
        title="收款设置"
        note="默认使用安全收款服务：填钱包就能收钱；也支持个人直连地址、BTCPay 只读钱包与 Webhook 回调"
        actions={<Button size="sm" onClick={loadPaymentConfig}>读取</Button>}
      >
        <div className="grid2">
          <Field label="provider">
            <TSelect label="provider" value={provider} onChange={setProvider} options={PROVIDERS} />
          </Field>
        </div>
        {provider === "direct_address" ? (
          <>
            <Field
              label="收款钱包地址 / 闪电地址（必填）"
              hint="BTC bc1q... / Lightning alice@getalby.com / USDT 等链上地址；保存后买家下单会看到。只填收款地址，绝不填写私钥或助记词"
            >
              <TInput mono value={directAddress} placeholder="bc1q... 或 alice@getalby.com" onChange={(e) => setDirectAddress(e.target.value)} />
            </Field>
            <div className="grid2">
              <Field label="网络 / 币种标识（可选）" hint="例如 BTC-CHAIN / LIGHTNING / CUSTOM">
                <TInput mono value={directNetwork} placeholder="BTC-CHAIN" onChange={(e) => setDirectNetwork(e.target.value)} />
              </Field>
            </div>
            <Field label="给顾客的静态收款说明（≤ 500 字，可选）" hint="例如：转账时请备注订单号后 6 位，店主核对后秒发卡密">
              <TextArea rows={3} maxLength={500} value={directInstructions} onChange={(e) => setDirectInstructions(e.target.value)} />
            </Field>
            <p className="hint">
              买家创建订单后，订单详情与聊天推送会附带以上收款信息；你核对到账后在订单行点击「确认收款」即可推进订单并通知顾客。
            </p>
            <div className="row" style={{ marginTop: 10 }}>
              <Button variant="filled" disabled={!directAddress.trim() || !!busy} onClick={savePaymentConfig}>保存配置</Button>
            </div>
          </>
        ) : null}
        {provider === "btcpay" ? (
          <>
            <div style={{ padding: 12, borderRadius: 12, border: "1px solid rgba(255,255,255,0.12)", marginBottom: 12 }}>
              <div className="row" style={{ justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <strong>一键自动开通（推荐，只需贴入钱包只读 zpub/xpub）</strong>
                {btcpayStoreId ? <Chip tone="g">已绑定 Store</Chip> : <Chip tone="i">未开通</Chip>}
                {btcpayWebhookReady ? <Chip tone="g">Webhook 已就绪</Chip> : null}
              </div>
              <p className="hint" style={{ margin: "6px 0" }}>
                如何从 BlueWallet / Sparrow / 硬件钱包导出只读公钥：打开钱包账户设置 → 导出扩展公钥（选 zpub 或 xpub）→ 粘贴到下方。
                只粘贴只读公钥，绝不输入私钥或助记词。
              </p>
              <Field label="只读扩展公钥（xpub / ypub / zpub / tpub / vpub）">
                <TInput mono value={btcpayXpubInput} placeholder="zpub6... 或 xpub6..." onChange={(e) => setBtcpayXpubInput(e.target.value)} />
              </Field>
              <div className="row" style={{ marginTop: 8, gap: 8, flexWrap: "wrap" }}>
                <Button variant="filled" disabled={!btcpayXpubInput.trim() || !!busy} onClick={provisionBtcpay}>
                  一键开通
                </Button>
                {btcpayStoreId ? (
                  <Button size="sm" disabled={!!busy} onClick={() => loadWallet()}>刷新钱包状态</Button>
                ) : null}
              </div>
              {btcpayStoreId ? (
                <p className="hint" style={{ marginTop: 8 }}>
                  已绑定 Store ID：<span className="mono" style={{ userSelect: "all" }}>{btcpayStoreId}</span> · Webhook 已就绪
                </p>
              ) : null}
            </div>
            <details>
              <summary className="hint" style={{ cursor: "pointer" }}>高级：手动填写自有 BTCPay 端点与密钥</summary>
              <div style={{ marginTop: 8 }}>
                <div className="grid2">
                  <Field label="endpoint_url">
                    <TInput mono value={endpoint} placeholder="https://pay.example.com/callback" onChange={(e) => setEndpoint(e.target.value)} />
                  </Field>
                </div>
                <Field label="webhook_secret" hint={secretSet ? "已设置（留空则不修改，至少 16 字节）" : "未设置；设置后回调须带签名"}>
                  <TInput mono type="password" value={webhookSecret} onChange={(e) => setWebhookSecret(e.target.value)} />
                </Field>
                <div className="row" style={{ marginTop: 10 }}>
                  <Button variant="filled" disabled={!!busy} onClick={savePaymentConfig}>保存手动配置</Button>
                </div>
              </div>
            </details>
          </>
        ) : null}
        {provider === "webhook" || provider === "sandbox" ? (
          <>
            {provider === "webhook" ? (
              <>
                <div className="grid2">
                  <Field label="endpoint_url">
                    <TInput mono value={endpoint} placeholder="https://pay.example.com/callback" onChange={(e) => setEndpoint(e.target.value)} />
                  </Field>
                </div>
                <Field label="webhook_secret" hint={secretSet ? "已设置（留空则不修改，至少 16 字节）" : "未设置；设置后回调须带 X-Popopx-Signature"}>
                  <TInput mono type="password" value={webhookSecret} onChange={(e) => setWebhookSecret(e.target.value)} />
                </Field>
              </>
            ) : (
              <p className="hint">sandbox 是模拟通道，不会真实扣款；仅用于演练下单、交付与退款流程。</p>
            )}
            <div className="row" style={{ marginTop: 10 }}>
              <Button variant="filled" disabled={!!busy} onClick={savePaymentConfig}>保存配置</Button>
            </div>
          </>
        ) : null}
        {provider === "selfhosted_crypto" ? (
          <p className="hint">
            在下方填写收款钱包即可开始收钱；内网服务地址、访问密钥等开发者字段已收纳入「高级接入设置（一般无需修改）」。
          </p>
        ) : null}
      </Section>

      {provider === "selfhosted_crypto" ? (
        <>
          <Section
            title="安全收款服务"
            note="填钱包就收钱：勾选支持的收款币种并填入您的收款钱包地址，保存后立即生效"
            actions={<Button size="sm" disabled={!!busy} onClick={() => loadGatewayStatus()}>刷新状态</Button>}
          >
            <div style={{ padding: 12, borderRadius: 12, border: "1px solid rgba(255,255,255,0.12)", marginBottom: 12 }}>
              <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                {gwReady ? (
                  <>
                    <Chip tone="g">安全收款通道已就绪</Chip>
                    <span className="hint">已自动完成隔离部署与安全连接，无需填写任何内网地址或密钥</span>
                  </>
                ) : (
                  <>
                    <Button variant="filled" disabled={!!busy} onClick={enableGateway}>一键启用收款服务</Button>
                    <span className="hint">尚未初始化：点击后自动启用本机安全收款通道</span>
                  </>
                )}
              </div>
              {progress ? (
                <div className="row" style={{ gap: 6, flexWrap: "wrap", alignItems: "center", marginTop: 8 }}>
                  <Chip tone={GATEWAY_STATUS_TONE[progress.overall] || "i"}>
                    {progress.overall_label || progress.overall || "状态未知"}
                  </Chip>
                  {progress.last_error_code ? <Chip tone="w">{progress.last_error_code}</Chip> : null}
                  {progress.checked_at_ms ? <span className="hint">最近检查：{ago(progress.checked_at_ms)}</span> : null}
                </div>
              ) : null}
            </div>

            <div style={{ padding: 12, borderRadius: 12, border: "1px solid rgba(255,255,255,0.12)", marginBottom: 12 }}>
              <strong>我支持的收款币种与收款钱包</strong>
              <p className="hint" style={{ margin: "6px 0" }}>
                勾选支持的收款币种，填好老板自己的收款钱包地址并保存即可。只填钱包地址，绝不填写私钥或助记词。
              </p>
              {GATEWAY_ASSETS.map(([value, label]) => {
                const enabled = gwAssets.includes(value);
                const address = gwWallets[value] || "";
                const err = enabled ? walletFormatError(value, address) : "";
                return (
                  <div key={value} style={{ padding: "10px 0", borderBottom: "1px solid rgba(255,255,255,0.08)" }}>
                    <div className="row" style={{ gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                      <label className="row" style={{ gap: 6, alignItems: "center", cursor: "pointer" }}>
                        <input
                          type="checkbox"
                          checked={enabled}
                          onChange={(e) => toggleGwAsset(value, e.target.checked)}
                        />
                        <strong>{label}</strong>
                      </label>
                      {enabled && !address.trim() ? <Chip tone="w">待填写收款钱包</Chip> : null}
                      {enabled && address.trim() && !err ? <Chip tone="g">地址格式正确</Chip> : null}
                      {enabled && err ? <Chip tone="w">{err}</Chip> : null}
                    </div>
                    {enabled ? (
                      <div className="row" style={{ gap: 8, alignItems: "flex-end", marginTop: 6 }}>
                        <div style={{ flex: 1 }}>
                          <Field
                            label={`${value} 收款钱包地址`}
                            hint={`填写您自己的 ${value} 收款钱包地址；支持一键粘贴，保存后立即生效`}
                          >
                            <TInput
                              mono
                              value={address}
                              placeholder={value === "BTC" ? "bc1q..." : value === "LTC" ? "ltc1q..." : value.includes("TRC20") || value === "TRX" ? "T..." : "0x..."}
                              onChange={(e) => setGwWallet(value, e.target.value)}
                            />
                          </Field>
                        </div>
                        <Button size="sm" disabled={!!busy} onClick={() => { void pasteGwWallet(value); }}>一键粘贴</Button>
                      </div>
                    ) : null}
                  </div>
                );
              })}
              <p className="hint" style={{ marginTop: 10 }}>
                顾客支付后，款项将自动安全转入您填写的收款钱包，无需人工干预
              </p>
              <div className="row" style={{ marginTop: 10, gap: 8, flexWrap: "wrap" }}>
                <Button variant="filled" disabled={!!busy} onClick={savePaymentConfig}>保存并生效</Button>
                {gwReady ? <Button size="sm" disabled={!!busy} onClick={testGateway}>连通性自检</Button> : null}
              </div>
              {gwTest ? (
                <div style={{ marginTop: 10 }}>
                  <div className="row" style={{ gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                    <Chip tone={gwTest.ok ? "g" : "w"}>{gwTest.ok ? "自检通过" : "自检未通过"}</Chip>
                    {gwTest.overall_label ? <Chip tone={GATEWAY_STATUS_TONE[gwTest.overall] || "i"}>{gwTest.overall_label}</Chip> : null}
                  </div>
                  {gwTest.message ? <p className="hint">{gwTest.message}</p> : null}
                  {Array.isArray(gwTest.assets) && gwTest.assets.length ? (
                    <div className="row" style={{ gap: 6, flexWrap: "wrap", marginTop: 6 }}>
                      {gwTest.assets.map((a: any) => (
                        <Chip key={a.asset} tone={GATEWAY_STATUS_TONE[a.status] || "i"}>
                          {a.asset} · {a.label || a.status}
                        </Chip>
                      ))}
                    </div>
                  ) : null}
                </div>
              ) : null}
            </div>

            <details style={{ marginTop: 6 }}>
              <summary className="hint" style={{ cursor: "pointer" }}>高级接入设置（一般无需修改）</summary>
              <div style={{ marginTop: 10 }}>
                <p className="hint">
                  以下为开发者接入字段，正常使用无需改动；系统安装时已自动生成并加密保存。
                </p>
                <Field label="内网服务地址" hint="仅回环或隔离内网地址；公网地址、带账号密码或路径的地址会被拒绝">
                  <TInput mono value={gwBaseUrl} placeholder="http://127.0.0.1:5005" onChange={(e) => setGwBaseUrl(e.target.value)} />
                </Field>
                <div className="row" style={{ gap: 6, margin: "6px 0", flexWrap: "wrap" }}>
                  <Chip tone={gwApiKeySet ? "g" : "i"}>{gwApiKeySet ? "访问密钥已配置" : "访问密钥未配置"}</Chip>
                  <Chip tone={gwWebhookSecretSet ? "g" : "i"}>{gwWebhookSecretSet ? "回调验证密钥已配置" : "回调验证密钥未配置"}</Chip>
                  <Chip tone={gwPayoutSecretSet ? "g" : "i"}>{gwPayoutSecretSet ? "自动转入凭据已配置" : "自动转入凭据未配置"}</Chip>
                </div>
                <div className="grid2">
                  <Field
                    label="访问密钥（只写不读，留空则不变）"
                    hint={gwApiKeySet ? "已配置（加密保存，留空则不修改）" : "未配置；填写后加密保存，不再回显"}
                  >
                    <TInput mono type="password" value={gwApiKey} placeholder={gwApiKeySet ? "••••••••（已配置）" : "高级接入时填写"} onChange={(e) => setGwApiKey(e.target.value)} />
                  </Field>
                  <Field
                    label="回调验证密钥（只写不读，留空则不变）"
                    hint={gwWebhookSecretSet ? "已配置（加密保存，留空则不修改）" : "未配置；填写后加密保存，不再回显"}
                  >
                    <TInput mono type="password" value={gwWebhookSecret} placeholder={gwWebhookSecretSet ? "••••••••••••（已配置）" : "高级接入时填写"} onChange={(e) => setGwWebhookSecret(e.target.value)} />
                  </Field>
                </div>
                <Field label="Webhook 回调 URL" hint="系统已自动使用固定回调地址；仅接入自建外部收款服务时才需要复制">
                  <span className="mono" style={{ userSelect: "all", wordBreak: "break-all" }}>{gwCallbackUrl || "—"}</span>
                </Field>
                <div className="row" style={{ marginTop: 8, gap: 8, flexWrap: "wrap" }}>
                  <Button size="sm" disabled={!gwCallbackUrl} onClick={() => copyToClipboard(gwCallbackUrl, "Webhook 回调 URL")}>
                    一键复制回调地址
                  </Button>
                  {!gwReady ? (
                    <Button variant="filled" disabled={!!busy} onClick={enableGateway}>一键启用收款服务</Button>
                  ) : null}
                </div>
              </div>
            </details>
          </Section>

          <Section
            title="收款到账与自动转入"
            note="每币种收款状态 · 最近收款流水（订单号、币种、应付/已付、到账状态）· 随时把余额立即转入我的钱包"
            actions={
              <>
                <Button size="sm" disabled={!!busy} onClick={() => loadGatewayStatus()}>刷新状态与流水</Button>
                <Button size="sm" disabled={!!busy} onClick={payoutGateway}>立即转入我的钱包</Button>
                <Button
                  size="sm"
                  disabled={!!busy}
                  onClick={() => {
                    setGwRotateKey("");
                    setGwRotateSecret("");
                    setGwRotatePayout("");
                    setGwRotateOpen(true);
                  }}
                >
                  更新安全凭据
                </Button>
              </>
            }
          >
            {progress ? (
              <>
                <div className="row" style={{ gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                  <Chip tone={GATEWAY_STATUS_TONE[progress.overall] || "i"}>
                    {progress.overall_label || progress.overall || "状态未知"}
                  </Chip>
                  {progress.configured === false ? <Chip tone="i">未启用</Chip> : null}
                  {progress.payout_secret_set || gwPayoutSecretSet ? <Chip tone="g">自动转入已就绪</Chip> : null}
                  {progress.last_error_code ? <Chip tone="w">{progress.last_error_code}</Chip> : null}
                  {progress.checked_at_ms ? <span className="hint">检查于 {ago(progress.checked_at_ms)}</span> : null}
                </div>
                <div className="row" style={{ gap: 6, flexWrap: "wrap", marginTop: 8 }}>
                  {(progress.assets || []).map((a: any) => (
                    <Chip key={a.asset} tone={GATEWAY_STATUS_TONE[a.status] || "i"}>
                      {a.asset} · {a.label}
                    </Chip>
                  ))}
                  {!(progress.assets || []).length ? <span className="hint">（暂无启用币种状态）</span> : null}
                </div>
              </>
            ) : (
              <p className="hint">点击「刷新状态与流水」查看各币种实时状态与最近收款流水。</p>
            )}
            <div style={{ marginTop: 10 }}>
              <Table
                rows={gwInvoices}
                empty="（还没有收款流水）"
                cols={[
                  { label: "订单号", render: (inv: any) => <span className="mono">{short(inv.order_id, 14, 4)}</span> },
                  { label: "币种 / 网络", render: (inv: any) => `${inv.asset || ""} · ${inv.network || ""}` },
                  { label: "应付", num: true, render: (inv: any) => `${inv.amount_crypto || "—"} ${inv.coin || ""}` },
                  { label: "已付", num: true, render: (inv: any) => `${inv.paid_amount_crypto || "—"} ${inv.coin || ""}` },
                  {
                    label: "到账状态",
                    render: (inv: any) => (
                      <Chip tone={inv.status === "paid" ? "g" : inv.status === "pending" ? "i" : "w"}>
                        {GATEWAY_INVOICE_STATUS[inv.status] || inv.status}
                      </Chip>
                    ),
                  },
                  { label: "订单状态", render: (inv: any) => inv.order_status || "—" },
                  { label: "创建", render: (inv: any) => ago(inv.created_at_ms) },
                ]}
              />
            </div>
            <Dialog
              open={gwRotateOpen}
              onOpenChange={setGwRotateOpen}
              title="更新安全凭据"
              actions={
                <>
                  <Button onClick={() => setGwRotateOpen(false)}>取消</Button>
                  <Button
                    variant="filled"
                    disabled={!!busy || (!gwRotateKey.trim() && !gwRotateSecret.trim() && !gwRotatePayout.trim())}
                    onClick={rotateGateway}
                  >
                    确认更新
                  </Button>
                </>
              }
            >
              <p className="hint">
                至少填写一个新的安全凭据；保存后立即加密保存并刷新连通状态。
                更新只影响后续收款调用与自动转入，历史已支付订单与收款流水查询不受影响。
              </p>
              <Field label="新的访问密钥（留空则不变）">
                <TInput mono type="password" value={gwRotateKey} placeholder="至少 8 字节" onChange={(e) => setGwRotateKey(e.target.value)} />
              </Field>
              <Field label="新的回调验证密钥（留空则不变）">
                <TInput mono type="password" value={gwRotateSecret} placeholder="至少 16 字节" onChange={(e) => setGwRotateSecret(e.target.value)} />
              </Field>
              <Field label="新的自动转入凭据（留空则不变）">
                <TInput mono type="password" value={gwRotatePayout} placeholder="至少 12 字节" onChange={(e) => setGwRotatePayout(e.target.value)} />
              </Field>
            </Dialog>
          </Section>
        </>
      ) : null}

      {provider === "btcpay" || btcpayStoreId ? (
        <Section
          title="我的 Store 与收款钱包（非托管只读）"
          note="直接在店铺后台管理 BTCPay Store 与只读收款钱包；API Key 与 webhook_secret 只在服务端使用，绝不回显"
          actions={
            <Button size="sm" disabled={!!busy} onClick={() => loadWallet()}>
              刷新钱包状态
            </Button>
          }
        >
          {btcpayStoreId ? (
            <>
              <div className="grid2">
                <Field label="Store ID">
                  <span className="mono" style={{ userSelect: "all" }}>{btcpayStoreId}</span>
                </Field>
                <Field label="只读公钥摘要">
                  <span className="mono">{wallet?.xpub_masked || btcpayXpubMasked || "—"}</span>
                </Field>
                <Field label="状态">
                  <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                    <Chip tone={wallet?.enabled === false ? "w" : "g"}>
                      {wallet?.enabled === false ? "未启用" : "已启用"}
                    </Chip>
                    <Chip tone={(btcpayWebhookReady || wallet?.webhook_ready) ? "g" : "w"}>
                      Webhook 已就绪
                    </Chip>
                  </div>
                </Field>
              </div>
              <p className="hint">
                请核对第 1 个派生地址是否与您手机/硬件钱包一致，确认无误即可安心收款。
              </p>
              {wallet?.addresses?.length ? (
                <div className="grid2">
                  {wallet.addresses.slice(0, 3).map((addr: string, i: number) => (
                    <Field key={addr + "-" + i} label={"派生收款地址 #" + (i + 1)}>
                      <span className="mono" style={{ userSelect: "all" }}>{addr}</span>
                    </Field>
                  ))}
                </div>
              ) : (
                <p className="hint">还没有读取到预览地址；点击「刷新钱包状态」从 BTCPay 拉取前 3 个派生地址。</p>
              )}
              <div className="row" style={{ marginTop: 10, gap: 8, flexWrap: "wrap" }}>
                <Button
                  size="sm"
                  disabled={!!busy}
                  onClick={() => {
                    setNewXpub("");
                    setWalletDialogOpen(true);
                  }}
                >
                  更换收款钱包（更新 zpub/xpub）
                </Button>
                <Button size="sm" disabled={!!busy} onClick={() => loadInvoices()}>刷新发票流水</Button>
              </div>
              <div style={{ marginTop: 10 }}>
                <Table
                  rows={invoices}
                  empty="（还没有发票流水，点击「刷新发票流水」）"
                  cols={[
                    { label: "invoiceId", render: (inv: any) => <span className="mono">{short(inv.invoiceId, 14, 4)}</span> },
                    { label: "关联订单", render: (inv: any) => <span className="mono">{inv.orderId || "—"}</span> },
                    { label: "金额", num: true, render: (inv: any) => `${inv.amount || "—"} ${inv.currency || ""}` },
                    {
                      label: "状态",
                      render: (inv: any) => (
                        <Chip tone={inv.status === "Settled" ? "g" : inv.status === "Expired" ? "w" : "i"}>
                          {inv.status || "—"}
                        </Chip>
                      ),
                    },
                    { label: "创建时间", render: (inv: any) => (inv.createdAtMs ? ago(inv.createdAtMs) : String(inv.createdTime || "—")) },
                    {
                      label: "结账链接",
                      render: (inv: any) => (
                        inv.checkoutLink
                          ? <a href={inv.checkoutLink} target="_blank" rel="noreferrer">打开</a>
                          : "—"
                      ),
                    },
                  ]}
                />
              </div>
            </>
          ) : (
            <p className="hint">
              先在支付配置里点击「一键开通」绑定只读 zpub/xpub；开通后这里会显示 Store ID、前 3 个派生收款地址和最近 20 笔发票流水。
            </p>
          )}
          <Dialog
            open={walletDialogOpen}
            onOpenChange={setWalletDialogOpen}
            title="更换收款钱包（更新 zpub/xpub）"
            actions={
              <>
                <Button onClick={() => setWalletDialogOpen(false)}>取消</Button>
                <Button variant="filled" disabled={!newXpub.trim() || !!busy} onClick={updateWallet}>确认更换</Button>
              </>
            }
          >
            <p className="hint">
              只接受只读扩展公钥（xpub / ypub / zpub / tpub / vpub）；私钥、WIF 与助记词会被拒绝。
              更换后 BTCPay 会热更新 BTC-CHAIN 收款钱包并刷新预览地址。
            </p>
            <Field label="新的只读扩展公钥">
              <TInput mono value={newXpub} placeholder="zpub6... 或 xpub6..." onChange={(e) => setNewXpub(e.target.value)} />
            </Field>
          </Dialog>
        </Section>
      ) : null}

      <Section
        title="高级与开发者工具（Developer & Ledger Tools）"
        note="买家链路演练（MCP / payload_b64）、联邦目录、平台账本属于调试与内部记账工具，日常经营不需要，默认折叠。"
        actions={
          <Button size="sm" onClick={() => setDevOpen((v) => !v)}>
            {devOpen ? "收起工具" : "展开工具"}
          </Button>
        }
      >
        {!devOpen ? <p className="hint">已收起。展开后可运行匿名报价/订单演练、摄入联邦清单、检查账本哈希链。</p> : null}
      </Section>

      {devOpen ? (
        <>
          <Section
            title="店铺概览（只读）"
            note="以买家视角读取本店对外公开的数据：身份公钥、在售目录、签名清单信封；只读，不写库。"
          >
            <div className="row" style={{ flexWrap: "wrap" }}>
              {OVERVIEW_SOURCES.map((src) => (
                <Button key={src.key} size="sm" onClick={() => loadOverview(src.key, src.label)}>
                  {src.label}
                </Button>
              ))}
            </div>
            {OVERVIEW_SOURCES.some((src) => overview[src.key]) ? (
              <div className="grid2" style={{ marginTop: 10 }}>
                {OVERVIEW_SOURCES.filter((src) => overview[src.key]).map((src) => (
                  <Field key={src.key} label={src.label + "（" + src.hint + "）"}>
                    <TextArea rows={5} className="mono" readOnly value={overview[src.key]} />
                  </Field>
                ))}
              </div>
            ) : (
              <p className="hint">点上方按钮读取；结果只显示在当前页面。</p>
            )}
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
              <Button variant="filled" onClick={makeQuote}>创建报价</Button>
              <Button size="sm" onClick={submitOrder}>提交订单</Button>
              <Button size="sm" onClick={buyerOrder}>买家查单</Button>
              <Button size="sm" onClick={pullDelivery}>领取交付</Button>
              <Button size="sm" onClick={submitAddress}>提交地址</Button>
              <Button size="sm" onClick={simulateCallback}>模拟支付回调</Button>
            </div>
            <div className="row" style={{ marginTop: 8 }}>
              <Field label="新时段 start_at_ms" hint="改期到哪个网格时段">
                <TInput mono type="number" value={reschedStart} onChange={(e) => setReschedStart(e.target.value)} />
              </Field>
              <Button size="sm" onClick={rescheduleOrder}>改期</Button>
              <Button size="sm" onClick={cancelBookingOrder}>取消预约</Button>
              <Button size="sm" onClick={payGiftCard}>礼品卡支付</Button>
              <Button size="sm" onClick={pullNotifications}>拉取通知</Button>
            </div>
            {quote ? (
              <p className="hint">
                报价 <span className="mono">{quote.quote_id}</span> · 总额 {yuan(quote.total_minor)} {quote.currency} ·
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
              <Button size="sm" onClick={mcpSend}>MCP 调用</Button>
            </div>
          </Section>

          <Section
            title="联邦目录"
            note="只收录签名公开摘要：无订单、无资金、无买家身份"
            actions={<Button size="sm" onClick={loadDirectory}>刷新</Button>}
          >
            <div className="row">
              <Field label="store_id">
                <TInput mono value={directoryId} placeholder="store_…" onChange={(e) => setDirectoryId(e.target.value)} />
              </Field>
              <Button size="sm" onClick={getDirectoryStore}>查看条目</Button>
            </div>
            <Field label="清单信封 JSON" hint="对端 GET /api/v1/store/manifest 的响应体（manifest_b64/signature_b64/public_key/key_id）">
              <TextArea rows={3} className="mono" value={manifestJson} onChange={(e) => setManifestJson(e.target.value)} />
            </Field>
            <div className="row" style={{ marginTop: 8 }}>
              <Button size="sm" onClick={ingestManifest}>摄入清单</Button>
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
            actions={<Button size="sm" onClick={loadLedger}>刷新账本</Button>}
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
                  <Button size="sm" onClick={readEntries}>分录</Button>
                </div>
              </Field>
            </div>
            <div className="row" style={{ marginTop: 8 }}>
              <Button size="sm" onClick={createWallet}>创建钱包</Button>
              <Button size="sm" onClick={grantQuota}>发放额度</Button>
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
        </>
      ) : null}

      <Section title="最近响应" note="每次操作的结果按时间倒序保留（首屏加载不记录）">
        {out.length === 0 ? (
          <p className="hint">（还没有操作）</p>
        ) : (
          out.map((item, i) => <ResultBox key={out.length - i} title={item.title} payload={item.payload} />)
        )}
      </Section>

      <Dialog
        open={action !== null}
        onOpenChange={(open) => { if (!open) closeAction(); }}
        title={dialogTitle}
        actions={dialogActions}
      >
        {error ? <ErrorNote error={error} /> : null}
        {dialogBody}
      </Dialog>

      <Dialog
        open={claimShow !== null}
        onOpenChange={(open) => { if (!open) setClaimShow(null); }}
        title="礼品卡兑换密钥（仅此一次）"
        description={"订单 " + (claimShow?.orderId || "") + " · 请立即复制并发送给买家"}
        actions={
          <>
            <Button onClick={() => claimShow && copyToClipboard(claimShow.secret, "兑换密钥")}>复制密钥</Button>
            <Button variant="filled" onClick={() => setClaimShow(null)}>我已保存，关闭</Button>
          </>
        }
      >
        <div
          className="mono"
          style={{
            padding: "14px 16px",
            borderRadius: 12,
            background: "rgba(255, 196, 84, 0.22)",
            border: "1px solid rgba(255, 196, 84, 0.55)",
            wordBreak: "break-all",
            userSelect: "all",
            fontSize: 14,
          }}
        >
          {claimShow?.secret}
        </div>
        <p className="hint">
          关闭后商家端无法再次查看；买家可用自己的 pairwise_uid 走订单交付通道领取。
          礼品卡余额只在本店消费，不跨店、不兑法币。
        </p>
      </Dialog>
    </>
  );
}
