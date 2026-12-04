export function n(v: unknown): number {
  const x = Number(v);
  return Number.isFinite(x) ? x : 0;
}

export function pad(v: number, width: number): string {
  let s = String(v);
  while (s.length < width) s = "0" + s;
  return s;
}

export function fmtInt(v: unknown): string {
  return n(v).toLocaleString("zh-CN");
}

export function cr(v: unknown): string {
  return fmtInt(v) + " POPX-CP";
}

export function short(s: unknown, head = 10, tail = 6): string {
  const text = String(s ?? "");
  if (text.length <= head + tail + 1) return text;
  return text.slice(0, head) + "…" + text.slice(-tail);
}

export function bytes(v: unknown): string {
  let x = n(v);
  if (x < 1024) return x + " B";
  const units = ["KB", "MB", "GB"];
  for (const unit of units) {
    x /= 1024;
    if (x < 1024) return x.toFixed(1) + " " + unit;
  }
  return x.toFixed(1) + " TB";
}

export function msValue(v: unknown): number | null {
  if (v === null || v === undefined || v === "") return null;
  const x = typeof v === "number" ? v : Date.parse(String(v));
  return Number.isFinite(x) ? x : null;
}

export function localDate(v: unknown): string {
  const x = msValue(v);
  if (x === null) return "—";
  const d = new Date(x);
  return (
    d.getFullYear() + "-" + pad(d.getMonth() + 1, 2) + "-" + pad(d.getDate(), 2) + " " +
    pad(d.getHours(), 2) + ":" + pad(d.getMinutes(), 2) + ":" + pad(d.getSeconds(), 2)
  );
}

export function rel(deltaMs: number): string {
  const future = deltaMs > 0;
  const a = Math.abs(deltaMs) / 1000;
  const text =
    a < 60 ? Math.round(a) + " 秒" :
    a < 3600 ? Math.round(a / 60) + " 分钟" :
    a < 86400 ? Math.round(a / 3600) + " 小时" :
    Math.round(a / 86400) + " 天";
  return future ? "还有 " + text : text + "前";
}

export function ago(v: unknown): string {
  const x = msValue(v);
  if (x === null) return "—";
  return rel(x - Date.now());
}

export function inOrAgo(v: unknown): string {
  const x = msValue(v);
  if (x === null) return "—";
  return localDate(x) + "（" + rel(x - Date.now()) + "）";
}

export function toLocalInput(v: unknown): string {
  const x = msValue(v);
  if (x === null) return "";
  const d = new Date(x);
  return (
    d.getFullYear() + "-" + pad(d.getMonth() + 1, 2) + "-" + pad(d.getDate(), 2) + "T" +
    pad(d.getHours(), 2) + ":" + pad(d.getMinutes(), 2)
  );
}

export function fromLocalInput(s: string): number | null {
  const text = String(s || "").trim();
  if (!text) return null;
  const t = new Date(text).getTime();
  return Number.isFinite(t) ? t : null;
}

export function dump(obj: unknown): string {
  try {
    return typeof obj === "string" ? obj : JSON.stringify(obj, null, 2);
  } catch {
    return String(obj);
  }
}

export const L: Record<string, Record<string, string>> = {
  card_state: { draft: "草稿", sent: "已发送", delivered: "已送达", settled: "已完成", failed: "失败" },
  alert_status: { firing: "待确认", acknowledged: "已确认", resolved: "已解决" },
  alert_severity: { silent: "静默", debug: "调试", info: "提示", warning: "警告", critical: "严重" },
  sso_state: {
    pending: "等待扫码", scanned: "已扫码", confirmed: "已确认", delivered: "已签发",
    expired: "已过期", cancelled: "已取消",
  },
  voucher_status: { issued: "未兑换", redeemed: "已兑换", revoked: "已作废", expired: "已过期" },
  billing_status: { DRAFT: "未激活（准入模式）", ONLINE: "在线", SUSPENDED: "已停用" },
  poll_state: { open: "进行中", closed: "已结束" },
  member_status: { active: "有效", revoked: "已收回", expired: "已过期" },
};

export function lab(group: string, v: unknown): string {
  const m = L[group];
  const key = String(v ?? "");
  return (m && m[key]) || key || "—";
}
