import { n, fromLocalInput } from "./format";
import { tables } from "./tables";

export const LIMITS: Record<string, number> = tables.LIMITS;

export const MENU_ITEM_KINDS = ["click", "view", "scancode", "location", "click_text"];
export const MENU_ACTION_KINDS = ["open_url", "send_cmd", "open_channel", "callback"];
export const CARD_ACTION_KINDS = ["callback", "pay_credits", "open_url", "open_channel", "send_cmd"];
export const ACTION_STYLES = ["primary", "secondary", "destructive"];
export const CARD_STYLES = ["standard", "receipt", "security"];

export interface MenuItem {
  title: string;
  kind: string;
  action: string;
  payload: string;
  url: string;
  sub: MenuItem[];
}

export function emptyMenuItem(): MenuItem {
  return { title: "", kind: "click", action: "", payload: "", url: "", sub: [] };
}

export function menuFromWire(items: any[] | undefined): MenuItem[] {
  return (items || []).map((it) => ({
    title: String(it.title || ""),
    kind: String(it.kind || "click"),
    action: typeof it.action === "string" ? it.action : (it.action && it.action.action) || "",
    payload: String(it.payload || (it.action && it.action.payload) || ""),
    url: String(it.url || (it.action && it.action.url) || ""),
    sub: menuFromWire(it.sub || []),
  }));
}

export function menuToWire(list: MenuItem[] | undefined): any[] {
  return (list || []).map((it) => {
    const out: any = { title: it.title, kind: it.kind };
    if (it.kind === "view") {
      out.action = "open_url";
      out.url = it.url;
      out.sub = [];
      return out;
    }
    if (it.action) {
      out.action = it.action;
      if (it.action === "open_url") out.url = it.url;
      else if (it.action === "open_channel") out.payload = it.payload;
      else if (it.action === "send_cmd" || it.action === "callback") out.payload = it.payload;
    }
    out.sub = menuToWire(it.sub);
    return out;
  });
}

export function menuProblems(list: MenuItem[] | undefined, top: boolean): string[] {
  let bad: string[] = [];
  if (top && (!list || !list.length)) bad.push("菜单至少要有一个顶级项。");
  if (list && list.length > LIMITS.max_menu_items) bad.push("顶级项 " + list.length + " 个，客户端上限 " + LIMITS.max_menu_items + " 个。");
  const seen: Record<string, boolean> = {};
  (list || []).forEach((it, i) => {
    const tag = (top ? "顶级项 " : "子项 ") + (i + 1);
    if (!String(it.title || "").trim()) bad.push(tag + "：标题为空。");
    if (String(it.title || "").length > LIMITS.max_menu_title_chars) bad.push(tag + "：标题超过 " + LIMITS.max_menu_title_chars + " 字符。");
    if (top) {
      if (seen[it.title]) bad.push(tag + "：标题与前面某项重复，客户端按标题唯一。");
      seen[it.title] = true;
    }
    if (MENU_ITEM_KINDS.indexOf(it.kind) < 0) bad.push(tag + "：未知类型 " + it.kind + "。");
    if (it.kind === "view") {
      if (!/^https?:\/\//i.test(it.url || "")) bad.push(tag + "：类型 view 需要 http(s) 链接。");
      if (it.sub && it.sub.length) bad.push(tag + "：类型 view 不允许子菜单。");
    } else if (it.kind === "scancode" || it.kind === "location") {
      if (it.action) bad.push(tag + "：类型 " + it.kind + " 由客户端本地处理，不能带动作。");
    } else if (it.action) {
      if (MENU_ACTION_KINDS.indexOf(it.action) < 0) bad.push(tag + "：菜单动作只能是 " + MENU_ACTION_KINDS.join("/") + "（收款必须走卡片）。");
      if (it.action === "open_url" && !/^https?:\/\//i.test(it.url || "")) bad.push(tag + "：open_url 需要 http(s) 链接。");
      if (it.action === "open_channel" && !/^popopx:\/\//i.test(it.payload || "")) bad.push(tag + "：open_channel 的 payload 必须是频道公开 URI（popopx://…）。");
      if ((it.action === "callback" || it.action === "send_cmd") && !String(it.payload || "").trim()) bad.push(tag + "：动作 " + it.action + " 需要 payload。");
      if (String(it.payload || "").length > LIMITS.payload) bad.push(tag + "：payload 超过 " + LIMITS.payload + " 字符。");
      if (String(it.url || "").length > LIMITS.url) bad.push(tag + "：url 超过 " + LIMITS.url + " 字符。");
    }
    if (it.sub && it.sub.length > LIMITS.max_menu_subitems) bad.push(tag + "：子项 " + it.sub.length + " 个，上限 " + LIMITS.max_menu_subitems + " 个。");
    if (!top && it.sub && it.sub.length) bad.push(tag + "：子菜单只到第二级，客户端遇到第三级会整条菜单不渲染。");
    if (it.sub && it.sub.length) bad = bad.concat(menuProblems(it.sub, false));
  });
  return bad;
}

export interface CardField {
  k: string;
  v: string;
  mono: boolean;
}

export interface CardAction {
  id: string;
  title: string;
  action: string;
  style: string;
  payload: string;
  url: string;
  amount: number;
  confirm: boolean;
}

export interface CardModel {
  title: string;
  style: string;
  body: string;
  fields: CardField[];
  progress: { on: boolean; l: string; p: number; d: string };
  actions: CardAction[];
  expires: string;
  visible_text: string;
  topic: string;
  card_id: string;
}

export function emptyCard(): CardModel {
  return {
    title: "",
    style: "standard",
    body: "",
    fields: [],
    progress: { on: false, l: "", p: 0, d: "" },
    actions: [],
    expires: "",
    visible_text: "",
    topic: "console",
    card_id: "",
  };
}

export function emptyAction(i: number): CardAction {
  return { id: "a" + (i + 1), title: "", action: "callback", style: "primary", payload: "", url: "", amount: 1, confirm: false };
}

export interface Targets {
  all_contacts?: boolean;
  contact_ids?: number[];
}

export function cardProblems(c: CardModel, targets?: Targets): string[] {
  const bad: string[] = [];
  if (!String(c.title || "").trim()) bad.push("title 不能为空。");
  if (String(c.title || "").length > LIMITS.card_title) bad.push("title 超过 " + LIMITS.card_title + " 字符。");
  if (String(c.body || "").length > LIMITS.card_body) bad.push("body 超过 " + LIMITS.card_body + " 字符。");
  if (CARD_STYLES.indexOf(c.style) < 0) bad.push("style 只能是 " + CARD_STYLES.join("/") + "。");
  if (c.fields.length > LIMITS.max_fields) bad.push("字段 " + c.fields.length + " 个，上限 " + LIMITS.max_fields + " 个。");
  c.fields.forEach((f, i) => {
    if (!String(f.k || "").trim() || !String(f.v || "").trim()) bad.push("字段 " + (i + 1) + "：k 与 v 都不能为空。");
    if (String(f.k || "").length > LIMITS.field_label) bad.push("字段 " + (i + 1) + "：k 超过 " + LIMITS.field_label + " 字符。");
    if (String(f.v || "").length > LIMITS.field_value) bad.push("字段 " + (i + 1) + "：v 超过 " + LIMITS.field_value + " 字符。");
  });
  if (c.progress.on) {
    if (!String(c.progress.l || "").trim()) bad.push("进度条需要标签。");
    const p = n(c.progress.p);
    if (!(p >= LIMITS.progress_min && p <= LIMITS.progress_max)) bad.push("进度百分比必须在 " + LIMITS.progress_min + "–" + LIMITS.progress_max + "。");
    if (String(c.progress.d || "").length > LIMITS.field_value) bad.push("进度详情超过 " + LIMITS.field_value + " 字符。");
  }
  if (c.actions.length > LIMITS.max_actions) bad.push("按钮 " + c.actions.length + " 个，上限 " + LIMITS.max_actions + " 个。");
  const ids: Record<string, boolean> = {};
  c.actions.forEach((a, i) => {
    const tag = "按钮 " + (i + 1);
    if (!String(a.id || "").trim()) bad.push(tag + "：id 为空；客户端按 id 分发点击，缺失会让整张卡解码失败。");
    if (ids[a.id]) bad.push(tag + "：id 与前面某个按钮重复。");
    ids[a.id] = true;
    if (!String(a.title || "").trim()) bad.push(tag + "：标题为空。");
    if (String(a.title || "").length > LIMITS.field_label) bad.push(tag + "：标题超过 " + LIMITS.field_label + " 字符。");
    if (CARD_ACTION_KINDS.indexOf(a.action) < 0) bad.push(tag + "：未知动作类型 " + a.action + "。");
    if (ACTION_STYLES.indexOf(a.style) < 0) bad.push(tag + "：style 只能是 " + ACTION_STYLES.join("/") + "。");
    if (a.action === "callback" || a.action === "send_cmd") {
      if (!String(a.payload || "").trim()) bad.push(tag + "：动作 " + a.action + " 需要 payload。");
    }
    if (a.action === "open_url" && !/^https?:\/\//i.test(a.url || "")) bad.push(tag + "：open_url 需要 http(s) 链接。");
    if (a.action === "open_channel" && !/^popopx:\/\//i.test(a.payload || "")) bad.push(tag + "：open_channel 的 payload 必须是频道公开 URI。");
    if (a.action === "pay_credits") {
      const am = n(a.amount);
      if (!(am >= LIMITS.credits_min && am <= LIMITS.credits_max)) bad.push(tag + "：pay_credits 的 amount 必须在 " + LIMITS.credits_min + "–" + LIMITS.credits_max + "。");
    }
    if (String(a.payload || "").length > LIMITS.payload) bad.push(tag + "：payload 超过 " + LIMITS.payload + " 字符。");
  });
  if (c.visible_text && targets && targets.all_contacts) bad.push("勾选了「全部联系人」时不要填 visible_text：无卡片模式回退是逐人行为，文案应当逐人确认。");
  return bad;
}

export function cardWire(c: CardModel): any {
  const out: any = { title: c.title, style: c.style };
  if (String(c.body || "").trim()) out.body = c.body;
  if (c.fields.length) out.fields = c.fields.map((f) => { const e: any = { k: f.k, v: f.v }; if (f.mono) e.mono = true; return e; });
  if (c.progress.on) {
    out.progress = { l: c.progress.l, p: n(c.progress.p) };
    if (String(c.progress.d || "").trim()) out.progress.d = c.progress.d;
  }
  if (c.actions.length) {
    out.actions = c.actions.map((a) => {
      const e: any = { id: a.id, title: a.title, action: a.action, style: a.style };
      if (a.action === "open_url") e.url = a.url;
      else if (a.action === "pay_credits") e.amount = n(a.amount);
      else e.payload = a.payload;
      if (a.confirm) e.confirm = true;
      return e;
    });
  }
  const et = fromLocalInput(c.expires);
  if (et) out.expires_at_ms = et;
  if (String(c.card_id || "").trim()) out.card_id = c.card_id.trim();
  if (String(c.visible_text || "").trim()) out.visible_text = c.visible_text;
  out.topic = String(c.topic || "console");
  return out;
}

export const CARD_TEMPLATES: Record<string, Partial<CardModel>> = {
  standard: { style: "standard", body: "", fields: [], progress: { on: false, l: "", p: 0, d: "" }, topic: "console" },
  receipt: {
    style: "receipt",
    body: "订单已支付，以下是本次交易凭证。",
    fields: [{ k: "订单号", v: "", mono: true }, { k: "金额", v: "", mono: true }, { k: "时间", v: "", mono: true }],
    progress: { on: false, l: "", p: 0, d: "" },
    topic: "receipt",
  },
  security: {
    style: "security",
    body: "检测到一次新的登录请求，如非本人操作请立即处理。",
    fields: [{ k: "设备", v: "", mono: false }, { k: "位置", v: "", mono: false }],
    progress: { on: false, l: "", p: 0, d: "" },
    topic: "security",
  },
};
