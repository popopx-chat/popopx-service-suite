import { apiSpec, tables } from "./tables";

export type Json = any;

export interface CallOptions {
  params?: Record<string, unknown>;
  query?: Record<string, unknown>;
  body?: unknown;
  headers?: Record<string, string | null | undefined>;
  raw?: boolean;
}

export interface ApiErrorInfo {
  status?: number;
  code?: string;
  detail?: string;
  payload?: unknown;
  message?: string;
}

export class ApiError extends Error {
  status = 0;
  code = "";
  detail = "";
  payload: unknown = null;

  constructor(message: string, info: ApiErrorInfo = {}) {
    super(message);
    this.name = "ApiError";
    Object.assign(this, info);
  }
}

export const TOKEN_KEY = "popopx.admin.token";
let token = "";

export function tokenSave(value: string): void {
  token = value;
  try {
    sessionStorage.setItem(TOKEN_KEY, value);
  } catch {
    /* 隐私模式：仅本次内存 */
  }
}

export function tokenGet(): string {
  if (token) return token;
  try {
    token = sessionStorage.getItem(TOKEN_KEY) || "";
  } catch {
    token = "";
  }
  return token;
}

function headers(extra?: CallOptions["headers"]): Record<string, string> {
  const out: Record<string, string> = { accept: "application/json" };
  if (token) {
    /* 网关核心与插件中间件读 x-admin-token；alert_ops 的控制台路由读
     * X-Popopx-Admin-Token，privacy_sso 的 /verify、/audit 读 Authorization。
     * 三个头部同时发送，一个令牌不需要按路由切换。 */
    out["x-admin-token"] = token;
    out["X-Popopx-Admin-Token"] = token;
    out["authorization"] = "Bearer " + token;
  }
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      if (v === null || v === undefined) delete out[k];
      else out[k] = v;
    }
  }
  return out;
}

export function fillPath(tpl: string, params?: Record<string, unknown>): string {
  const values = params || {};
  return tpl.replace(/\{([a-z_]+)\}/gi, (all, key: string) => {
    if (!(key in values)) throw new Error(`路径 ${tpl} 缺少参数 ${key}`);
    return encodeURIComponent(String(values[key]));
  });
}

/* 导航链接的唯一来源：路径只写在 LINKS 表里，启动自检会逐条比对服务端注册的路由。
 * 任何一处手写 "/h5/…" 都会绕过这道比对，所以一处也不许写。 */
export function pageUrl(key: string, params?: Record<string, unknown>): string {
  const entry = tables.LINKS[key];
  if (!entry) throw new Error(`控制台导航表里没有 ${key}`);
  return fillPath(entry[1], params || {});
}

export function query(o?: Record<string, unknown>): string {
  if (!o) return "";
  const parts: string[] = [];
  for (const [k, v] of Object.entries(o)) {
    if (v === null || v === undefined || v === "") continue;
    if (Array.isArray(v)) {
      for (const item of v) parts.push(encodeURIComponent(k) + "=" + encodeURIComponent(String(item)));
      continue;
    }
    parts.push(encodeURIComponent(k) + "=" + encodeURIComponent(String(v)));
  }
  return parts.length ? "?" + parts.join("&") : "";
}

export function describe(status: number, data: Json, text: string): ApiErrorInfo {
  const out: ApiErrorInfo & { message?: string } = { status, code: "", detail: "", payload: null };
  if (data && typeof data === "object") {
    const d = data.detail;
    if (d && typeof d === "object" && !Array.isArray(d)) {
      out.payload = d;
      out.code = String(d.error || d.reason || data.error || "");
      out.detail = String(d.detail || d.message || "");
    } else if (Array.isArray(d)) {
      /* FastAPI 的 422：[{loc, msg, type}] */
      out.code = "request_invalid";
      out.detail = d
        .map((i: Json) => ((i.loc || []).slice(1).join(".") || (i.loc || [])[0] || "?") + "：" + (i.msg || ""))
        .join("；");
    } else if (typeof d === "string") {
      out.code = String(data.error || data.reason || "");
      out.detail = d;
    } else {
      out.code = String(data.error || data.reason || "");
      out.detail = String(data.message || "");
    }
  } else {
    out.detail = String(text || "").slice(0, 500);
  }
  if (status === 401 && !out.code) out.code = "unauthorized";
  if (out.code === "unauthorized") out.detail = "管理令牌缺失或不正确（POPOPX_ADMIN_TOKEN）。";
  out.message = (out.code ? out.code + " · " : "") + (out.detail || `HTTP ${status}`);
  return out;
}

export async function call(key: string, o: CallOptions = {}): Promise<Json> {
  const spec = apiSpec(key);
  const method = spec[0];
  const url = fillPath(spec[1], o.params) + query(o.query);
  const init: RequestInit = { method, headers: headers(o.headers), credentials: "same-origin" };
  if (method !== "GET" && method !== "HEAD") {
    (init.headers as Record<string, string>)["content-type"] = "application/json";
    init.body = JSON.stringify(o.body === undefined ? {} : o.body);
  }
  let res: Response;
  let text = "";
  try {
    res = await fetch(url, init);
  } catch (e) {
    throw new ApiError(
      `无法连接网关：${(e as Error).message}（同源部署，请确认本页面由 gateway 自身提供）`,
      { status: 0, code: "network" },
    );
  }
  try {
    text = await res.text();
  } catch {
    text = "";
  }
  if (o.raw) return { status: res.status, ok: res.ok, text, type: res.headers.get("content-type") || "" };
  let data: Json = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!res.ok) {
    const info = describe(res.status, data, text);
    throw new ApiError(info.message || `HTTP ${res.status}`, info);
  }
  if (data === null && text) return text;
  return data;
}

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return String(e);
}
