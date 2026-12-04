import { Button } from "glisse";
import { useEffect, useState, type ReactNode } from "react";
import { call, errorMessage } from "../api";
import { TInput, TSelect, TargetsBox } from "../controls";
import { bytes, cr, dump, localDate, rel } from "../format";
import type { Targets } from "../models";
import { GATE_REASONS } from "../plugins";
import { pluginHeader } from "../plugin-header";
import { useConsole } from "../store";
import { Chip, ErrorNote, Field, KV, PanelHead, ResultBox, Section, Table, TextArea } from "../ui";

/* 已知的状态字段；未预期字段由 restOf 原样补在后面，服务端加字段时控制台不会看不见。 */
const KNOWN_STATUS_KEYS = [
  "ok", "plugin", "meter", "reason", "gate", "enabled", "accepting", "model", "endpoint_configured",
  "endpoint_host", "endpoint_insecure_host", "api_key", "rate_limit", "credits_per_message",
  "history_size", "temperature", "max_tokens", "system_prompt_chars", "exhausted_message_chars", "reply_limit_chars",
];

interface CfgState {
  system_prompt: string;
  model: string;
  exhausted_message: string;
  history_size: string;
  temperature: string;
  max_tokens: string;
}

type ChatEntry = { kind: "result"; payload: unknown } | { kind: "error"; error: any };

type HistEntry =
  | { kind: "result"; title: string; payload: unknown }
  | { kind: "text"; text: string; bad?: boolean };

function chatWhy(status: string, p: any): string {
  switch (status) {
    case "rate_limited":
      return "触发限速：" + (p.detail || "") + (p.retry_after_ms ? "，请等 " + rel(p.retry_after_ms) : "");
    case "duplicate":
      return "同 item_id 已处理过（幂等保护，没有二次扣费）";
    case "unknown_contact":
      return "联系人不存在";
    case "unconfigured":
      return "模型未配置（POPOPX_AI_API_KEY / POPOPX_AI_BASE_URL）";
    case "plugin_disabled":
      return "插件被关闭";
    case "node_down":
      return "节点不可达，稍后重试";
    case "billing_held":
      return "算力不足或账户状态不允许";
    case "send_refused":
      return "节点拒绝投递（会话未建立？）";
    case "notified":
      return "余额耗尽，已发送耗尽提示而非模型回复";
    default:
      return "";
  }
}

function restOf(original: any, known: string[]): [ReactNode, ReactNode][] {
  const out: [ReactNode, ReactNode][] = [];
  for (const k in original || {}) {
    if (known.indexOf(k) >= 0) continue;
    const v = original[k];
    if (v === null || typeof v === "number" || typeof v === "string" || typeof v === "boolean") out.push([k, String(v)]);
    else out.push([k, <pre className="code">{dump(v)}</pre>]);
  }
  return out;
}

function ChatFailure({ error }: { error: any }) {
  const p = (error && error.payload) || {};
  const status = String(p.status || (error && error.code) || "");
  const why = chatWhy(status, p);
  return (
    <div className="warnline" style={{ display: "grid", gap: 6 }}>
      <div>本轮未回复：{status || (error && error.message)}</div>
      <div>
        HTTP {String(error && error.status)}
        {why ? " · " + why : ""}
      </div>
      <pre className="code">{dump(p)}</pre>
    </div>
  );
}

export function AiPanel() {
  const { state, toast, loadAccount, loadStatus, loadContacts } = useConsole();

  const [targets, setTargets] = useState<Targets>({ contact_ids: [] });
  const [chatText, setChatText] = useState("");
  const [itemId, setItemId] = useState("");
  const [chatOut, setChatOut] = useState<ChatEntry[]>([]);

  const [histContact, setHistContact] = useState("");
  const [histLimit, setHistLimit] = useState("20");
  const [histRows, setHistRows] = useState<any[] | null>(null);
  const [histCount, setHistCount] = useState<unknown>("—");
  const [histOut, setHistOut] = useState<HistEntry[]>([]);
  const [histError, setHistError] = useState<unknown>(null);

  const [cfg, setCfg] = useState<CfgState>({
    system_prompt: "",
    model: "",
    exhausted_message: "",
    history_size: "",
    temperature: "",
    max_tokens: "",
  });
  const [cfgOut, setCfgOut] = useState<{ title: string; payload: unknown }[]>([]);

  const [status, setStatus] = useState<any>(null);
  const [statusError, setStatusError] = useState<unknown>(null);

  const contactId = histContact || (state.contacts.length ? String(state.contacts[0].contact_id) : "0");
  const contactOptions: [string, string][] = state.contacts.length
    ? state.contacts.map((c): [string, string] => [
        String(c.contact_id),
        "#" + c.contact_id + " " + (c.local_display_name || c.display_name || ""),
      ])
    : [["0", "（还没有联系人）"]];

  async function refreshStatus() {
    let r: any;
    try {
      r = await call("aiStatus");
    } catch (e) {
      const err = e as { payload?: any };
      if (err && err.payload) {
        r = err.payload;
      } else {
        setStatus(null);
        setStatusError(e);
        return null;
      }
    }
    setStatus(r);
    setStatusError(null);
    setCfg((prev) => ({
      ...prev,
      model: prev.model || r.model || "",
      history_size: String(r.history_size === undefined ? "" : r.history_size),
      temperature: String(r.temperature === undefined ? "" : r.temperature),
      max_tokens: String(r.max_tokens === undefined ? "" : r.max_tokens),
    }));
    return r;
  }

  useEffect(() => {
    loadContacts().catch(() => undefined);
    refreshStatus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function send() {
    const ids = targets.contact_ids || [];
    if (!ids.length) {
      toast("请选择一个联系人", "bad");
      return;
    }
    const body: any = { contact_id: ids[0], text: chatText };
    if (itemId.trim()) body.item_id = Number(itemId);
    try {
      const r = await call("aiChat", { body });
      setChatOut((rows) => [...rows, { kind: "result", payload: r }]);
      await Promise.all([loadAccount(), loadStatus()]).catch(() => undefined);
    } catch (e) {
      setChatOut((rows) => [...rows, { kind: "error", error: e }]);
    }
  }

  async function loadHist() {
    try {
      const r = await call("aiHistory", { query: { contact_id: contactId, limit: Number(histLimit) || 20 } });
      setHistOut([]);
      setHistRows(r.messages || []);
      setHistCount(r.count === undefined ? "—" : r.count);
      setHistError(null);
      return r;
    } catch (e) {
      setHistRows([]);
      setHistCount("—");
      setHistError(e);
      return null;
    }
  }

  async function clearHistory() {
    if (!window.confirm("清空后该联系人重新从 system_prompt 开始。确认？")) return;
    try {
      const r = await call("aiHistoryDel", { query: { contact_id: contactId } });
      setHistOut((rows) => [...rows, { kind: "result", title: "已清空", payload: r }]);
      await loadHist();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function exportHistory() {
    try {
      const r = await call("aiExport", { params: { contact_id: contactId }, raw: true });
      if (r.status !== 200) {
        setHistOut((rows) => [...rows, { kind: "text", bad: true, text: "HTTP " + r.status + "：" + r.text }]);
        return;
      }
      const blob = new Blob([r.text], { type: r.type || "text/plain" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "popopx-ai-" + contactId + ".txt";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setHistOut((rows) => [
        ...rows,
        { kind: "text", text: "已下载 " + bytes(r.text.length) + "（纯文本，最多 400 行）" },
      ]);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function saveConfig() {
    const body: any = {};
    (Object.keys(cfg) as (keyof CfgState)[]).forEach((k) => {
      const v = cfg[k];
      if (v === "") return;
      body[k] = k === "history_size" || k === "max_tokens" || k === "temperature" ? Number(v) : v;
    });
    if (!Object.keys(body).length) {
      toast("没有需要提交的字段", "bad");
      return;
    }
    try {
      const r = await call("aiConfigure", { body });
      setCfgOut((rows) => [...rows, { title: "已保存（PATCH 语义，只改提交的键）", payload: r }]);
      await refreshStatus();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  const statusPairs: [ReactNode, ReactNode][] = [];
  if (status) {
    const key = status.api_key;
    const rateLimit = status.rate_limit;
    statusPairs.push(
      ["可受理", status.accepting ? <Chip tone="g">是</Chip> : <Chip tone="b">否</Chip>],
      [
        "网关判定",
        <Chip tone={status.enabled ? "g" : "w"}>{GATE_REASONS[status.reason] || status.reason || "—"}</Chip>,
      ],
      ["model", <span className="mono">{status.model || "—"}</span>],
      [
        "endpoint",
        <span className="mono">
          {status.endpoint_host || (status.endpoint_configured ? "（已配置）" : "未配置")}
        </span>,
      ],
      [
        "密钥",
        key ? (key.present ? "已配置 " + key.chars + " 字符" : "缺失（在 .env 里设置 POPOPX_AI_API_KEY）") : "—",
      ],
      [
        "限速",
        rateLimit
          ? rateLimit.messages + " 条 / " + rel((rateLimit.window_seconds || 0) * 1000)
          : "—",
      ],
      ["单价", cr(status.credits_per_message)],
      ["记忆轮数", String(status.history_size)],
      ["temperature / max_tokens", String(status.temperature) + " / " + String(status.max_tokens)],
      ["提示词长度", String(status.system_prompt_chars) + " 字符"],
      ["回复上限", String(status.reply_limit_chars) + " 字符"],
    );
    statusPairs.push(...restOf(status, KNOWN_STATUS_KEYS));
  }

  return (
    <>
      <PanelHead title="AI 客服" note="试聊 · 历史与导出 · 热配置 · 运行状态" />
      {pluginHeader("ai", "aiStatus")}

      <Section title="试聊" note="与真实链路完全相同：门禁、计量、会话历史、节点投递">
        <TargetsBox value={targets} onChange={setTargets} explicit />
        <div className="grid2" style={{ marginTop: 10 }}>
          <Field label="内容">
            <TextArea
              rows={3}
              placeholder="以粉丝身份发送一句话"
              value={chatText}
              onChange={(e) => setChatText(e.target.value)}
            />
          </Field>
          <Field label="item_id">
            <TInput
              mono
              placeholder="item_id（幂等标识，留空自动生成）"
              value={itemId}
              onChange={(e) => setItemId(e.target.value)}
            />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={send}>
            发送
          </Button>
        </div>
        {chatOut.map((entry, i) =>
          entry.kind === "result" ? (
            <ResultBox key={i} title="回复" payload={entry.payload} />
          ) : (
            <ChatFailure key={i} error={entry.error} />
          ),
        )}
      </Section>

      <Section title="历史与导出" note="history_size 决定记住几轮；导出为 text/plain">
        <div className="row">
          <TSelect label="联系人" value={contactId} onChange={setHistContact} options={contactOptions} />
          <TSelect
            label="条数"
            value={histLimit}
            onChange={setHistLimit}
            options={[
              ["20", "最近 20 条"],
              ["50", "最近 50 条"],
              ["100", "最近 100 条"],
            ]}
          />
          <Button size="sm" variant="filled" onClick={loadHist}>
            读取
          </Button>
          <Button size="sm" className="danger" onClick={clearHistory}>
            清空该联系人记忆
          </Button>
          <Button size="sm" onClick={exportHistory}>
            导出全文
          </Button>
        </div>
        {histOut.map((entry, i) =>
          entry.kind === "result" ? (
            <ResultBox key={i} title={entry.title} payload={entry.payload} />
          ) : (
            <p key={i} className={entry.bad ? "warnline" : "hint"}>
              {entry.text}
            </p>
          ),
        )}
        {histError ? <ErrorNote error={histError} /> : null}
        {histRows !== null && !histError && (
          <>
            <Table
              rows={histRows}
              empty="（无历史）"
              cols={[
                { label: "时间", render: (m) => localDate(m.ts_ms).slice(5) },
                { label: "角色", render: (m) => <Chip tone={m.role === "assistant" ? "i" : ""}>{String(m.role || "")}</Chip> },
                {
                  label: "内容",
                  render: (m) => <span title={m.content}>{String(m.content || "").slice(0, 160)}</span>,
                },
                { label: "扣费", render: (m) => (m.credits_charged ? cr(m.credits_charged) : "0") },
              ]}
            />
            <p className="hint">
              count={String(histCount)}，本页显示 {histRows.length} 条。
            </p>
          </>
        )}
        <p className="hint">导出接口返回 text/plain，不是 JSON；上限由 HISTORY_FETCH_CAP 决定。</p>
      </Section>

      <Section title="配置" note="只有这 6 个键可以热改；api_key 与 endpoint 属环境变量，改动需要重启">
        <div className="grid2">
          <Field label="system_prompt">
            <TextArea
              rows={4}
              placeholder="系统提示词（会随每轮请求发送）"
              value={cfg.system_prompt}
              onChange={(e) => setCfg({ ...cfg, system_prompt: e.target.value })}
            />
          </Field>
          <Field label="model">
            <TInput
              mono
              placeholder="gpt-4o-mini 之类"
              value={cfg.model}
              onChange={(e) => setCfg({ ...cfg, model: e.target.value })}
            />
          </Field>
          <Field label="exhausted_message">
            <TInput
              placeholder="算力耗尽时回复的固定话术"
              value={cfg.exhausted_message}
              onChange={(e) => setCfg({ ...cfg, exhausted_message: e.target.value })}
            />
          </Field>
          <Field label="history_size" hint="0 表示完全不留记忆（隐私开关）">
            <TInput
              type="number"
              min={0}
              max={50}
              value={cfg.history_size}
              onChange={(e) => setCfg({ ...cfg, history_size: e.target.value })}
            />
          </Field>
          <Field label="temperature" hint="0–2">
            <TInput
              type="number"
              min={0}
              max={2}
              step={0.05}
              value={cfg.temperature}
              onChange={(e) => setCfg({ ...cfg, temperature: e.target.value })}
            />
          </Field>
          <Field label="max_tokens">
            <TInput
              type="number"
              min={1}
              max={8000}
              value={cfg.max_tokens}
              onChange={(e) => setCfg({ ...cfg, max_tokens: e.target.value })}
            />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={saveConfig}>
            保存配置
          </Button>
          <span className="hint">未知键会被 400 拒绝，不会静默忽略。</span>
        </div>
        {cfgOut.map((entry, i) => (
          <ResultBox key={i} title={entry.title} payload={entry.payload} />
        ))}
      </Section>

      <Section title="运行状态" note="GET /api/v1/plugins/ai/status">
        {status ? (
          <>
            <KV pairs={statusPairs} />
            <p className="hint">endpoint 主机若为明文 http，状态里会标注 endpoint_insecure_host。</p>
          </>
        ) : statusError ? (
          <>
            <ErrorNote error={statusError} />
            {(statusError as { status?: number }).status === 404 ? (
              <p className="hint">404 通常是插件被关闭（POPOPX_PLUGIN_*）或未装载。</p>
            ) : null}
          </>
        ) : (
          <p className="hint">读取中…</p>
        )}
      </Section>
    </>
  );
}
