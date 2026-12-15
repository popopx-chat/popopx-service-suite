import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call } from "../api";
import { Check, TInput, TSelect } from "../controls";
import { ago, fmtInt, short } from "../format";
import {
  Chip,
  ErrorNote,
  Field,
  PanelHead,
  ResultBox,
  Section,
  Table,
  TextArea,
} from "../ui";

/* 聊天自动化面板：通知与广播（限速批量推送 + 送达统计）、业务推送记录、
 * 关键字自动回复（开关与规则编辑）、以及把连接卡片主动推给某位粉丝。
 * 所有发送都走节点桥的同一出口：节点在线即发，离线进 outbox，面板如实
 * 展示已发/排队/失败，不把“建立了行”当成“送达”。 */

interface AutoRule {
  rule_id?: string;
  priority: number;
  match_mode: "exact" | "contains";
  keywords: string;
  reply_text: string;
  business_target: "" | "store" | "booking" | "orders";
  enabled: boolean;
}

const TARGET_OPTIONS: [string, string][] = [
  ["", "纯文本回复"],
  ["store", "商城卡片（store）"],
  ["booking", "可约时段卡片（booking）"],
  ["orders", "我的订单卡片（orders）"],
];

const STATUS_TONE: Record<string, "g" | "w" | "b" | "i" | ""> = {
  running: "b",
  paused: "w",
  done: "g",
  cancelled: "",
  sent: "g",
  queued: "w",
  failed: "w",
  skipped: "i",
  recorded: "i",
};

function ruleFromRow(raw: any): AutoRule {
  return {
    rule_id: String(raw?.rule_id || ""),
    priority: Number(raw?.priority ?? 100),
    match_mode: raw?.match_mode === "contains" ? "contains" : "exact",
    keywords: Array.isArray(raw?.keywords) ? raw.keywords.join("、") : "",
    reply_text: String(raw?.reply_text || ""),
    business_target: (["store", "booking", "orders"].includes(raw?.business_target)
      ? raw.business_target : "") as AutoRule["business_target"],
    enabled: raw?.enabled !== false,
  };
}

export function ChatAutoPanel() {
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState("");
  const [result, setResult] = useState<{ title: string; payload: unknown } | null>(null);

  const [campaigns, setCampaigns] = useState<any[]>([]);
  const [title, setTitle] = useState("");
  const [bodyText, setBodyText] = useState("");
  const [rate, setRate] = useState("30");
  const [tags, setTags] = useState("");
  const [frameKind, setFrameKind] = useState("none");
  const [frameSubject, setFrameSubject] = useState("");
  const [frameMerchant, setFrameMerchant] = useState("");

  const [notify, setNotify] = useState<{ counts: Record<string, number>; events: any[] }>({
    counts: {},
    events: [],
  });

  const [enabled, setEnabled] = useState(true);
  const [rules, setRules] = useState<AutoRule[]>([]);

  const [cardMerchant, setCardMerchant] = useState("");
  const [cardContact, setCardContact] = useState("");

  async function act(name: string, fn: () => Promise<unknown>): Promise<any> {
    setBusy(name);
    setError(null);
    try {
      const payload = await fn();
      setResult({ title: name, payload });
      return payload;
    } catch (e) {
      setError(e);
      return null;
    } finally {
      setBusy("");
    }
  }

  async function loadCampaigns() {
    const r = await act("活动列表", () => call("broadcastList"));
    if (r) setCampaigns(Array.isArray(r.campaigns) ? r.campaigns : []);
  }

  async function loadNotify() {
    const r = await act("推送记录", () => call("notifyEvents", { query: { limit: 100 } }));
    if (r) setNotify({ counts: r.counts || {}, events: Array.isArray(r.events) ? r.events : [] });
  }

  async function loadReply() {
    const r = await act("自动回复状态", () => call("autoReplyGet"));
    if (r) {
      setEnabled(r.enabled !== false);
      setRules((Array.isArray(r.rules) ? r.rules : []).map(ruleFromRow));
    }
  }

  useEffect(() => {
    loadCampaigns();
    loadNotify();
    loadReply();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function createCampaign() {
    const audience = tags.split(/[,，\s]+/).map((t) => t.trim()).filter(Boolean);
    const withCard = frameKind !== "none" && !!frameSubject.trim();
    const r = await act("创建广播", () => call("broadcastCreate", {
      body: {
        title,
        body_text: bodyText,
        rate_per_minute: Number(rate) || 30,
        ...(audience.length ? { audience_tags: audience } : {}),
        ...(withCard ? {
          card_type: frameKind,
          subject_id: frameSubject.trim(),
          merchant_id: frameMerchant.trim(),
        } : {}),
      },
    }));
    if (r) {
      setTitle("");
      setBodyText("");
      loadCampaigns();
    }
  }

  async function campaignAction(verb: "pause" | "resume" | "cancel", id: string) {
    const key = verb === "pause" ? "broadcastPause"
      : verb === "resume" ? "broadcastResume" : "broadcastCancel";
    const r = await act(`${verb} ${id}`, () => call(key as any, { params: { campaign_id: id } }));
    if (r) loadCampaigns();
  }

  async function campaignDetail(id: string) {
    await act("活动详情 " + id, () => call("broadcastDetail", { params: { campaign_id: id } }));
  }

  function patchRule(index: number, patch: Partial<AutoRule>) {
    setRules((rows) => rows.map((row, i) => (i === index ? { ...row, ...patch } : row)));
  }

  async function saveReply() {
    const payload = rules.map((row) => ({
      ...(row.rule_id ? { rule_id: row.rule_id } : {}),
      keywords: row.keywords.split(/[,，、\s]+/).map((k) => k.trim()).filter(Boolean),
      match_mode: row.match_mode,
      reply_text: row.reply_text,
      business_target: row.business_target,
      priority: row.priority,
      enabled: row.enabled,
    }));
    const r = await act("保存自动回复", () => call("autoReplySet", { body: { enabled, rules: payload } }));
    if (r) {
      setRules((Array.isArray(r.rules) ? r.rules : []).map(ruleFromRow));
      setEnabled(r.enabled !== false);
    }
  }

  async function toggleEnabled() {
    const next = !enabled;
    const r = await act(next ? "开启自动回复" : "关闭自动回复",
      () => call("autoReplySet", { body: { enabled: next } }));
    if (r) setEnabled(r.enabled !== false);
  }

  async function pushConnectCard() {
    const r = await act("推送连接卡片", () => call("chatConnectCard", {
      body: { merchant_id: cardMerchant.trim(), contact_id: Number(cardContact) || 0 },
    }));
    if (r) loadNotify();
  }

  return (
    <div>
      <PanelHead title="通知与广播 · 自动回复"
        note="订单/预约状态变化会主动推进顾客会话；批量通知按每分钟速率平滑释放，逐条记录送达结果；关键字规则即开即用，可在下方编辑。" />

      {error ? <ErrorNote error={error} /> : null}

      <Section title="通知与广播" note="标题必填；正文将作为一条普通聊天消息发送，可选第二帧已签名的 popopx.business.card.v1 视频/商品卡片。速率按每分钟条数平滑释放，暂停后恢复不会补发爆发。">
        <div className="grid2">
          <Field label="标题"><TInput value={title} onChange={(e) => setTitle(e.target.value)} placeholder="到货通知" /></Field>
          <Field label="受众标签（可选，逗号分隔）"><TInput value={tags} onChange={(e) => setTags(e.target.value)} placeholder="vip, new" /></Field>
          <Field label="速率（条/分钟，1–600）"><TInput value={rate} onChange={(e) => setRate(e.target.value)} placeholder="30" /></Field>
          <Field label="第二帧卡片（可选）">
            <TSelect label="第二帧卡片" value={frameKind} onChange={setFrameKind}
              options={[["none", "仅文本（单帧）"], ["video", "视频号卡片（video_content）"], ["product", "商品卡片（catalog_item）"]]} />
          </Field>
          <Field label="卡片对象 ID（video_id / item_id）">
            <TInput value={frameSubject} onChange={(e) => setFrameSubject(e.target.value)} placeholder="vid_… / item_…" />
          </Field>
          <Field label="卡片商家 ID（可选，缺省取对象所属商家）">
            <TInput value={frameMerchant} onChange={(e) => setFrameMerchant(e.target.value)} placeholder="mch_…" />
          </Field>
        </div>
        <Field label="正文"><TextArea rows={3} value={bodyText} onChange={(e) => setBodyText(e.target.value)} placeholder="本周五新款到店，欢迎选购。" /></Field>
        <Button size="sm" disabled={!!busy || !title.trim() || !bodyText.trim()} onClick={createCampaign}>
          创建并开始发送
        </Button>

        <Table
          rows={campaigns}
          empty="暂无广播活动"
          cols={[
            { label: "活动", render: (c: any) => <span title={c.campaign_id}>{short(c.title, 16)}</span> },
            { label: "状态", render: (c: any) => <Chip tone={STATUS_TONE[c.status] ?? ""}>{c.status}</Chip> },
            { label: "总数", num: true, render: (c: any) => fmtInt(c.total) },
            { label: "已发", num: true, render: (c: any) => fmtInt(c.delivery?.sent ?? 0) },
            { label: "失败", num: true, render: (c: any) => fmtInt(c.delivery?.failed ?? 0) },
            { label: "排队", num: true, render: (c: any) => fmtInt(c.delivery?.queued ?? 0) },
            { label: "第二帧", render: (c: any) => c.has_card ? <Chip tone="b">{c.card_type || "card"}</Chip> : "—" },
            { label: "创建", render: (c: any) => ago(c.created_at_ms) },
            {
              label: "",
              render: (c: any) => (
                <span>
                  {c.status === "running" ? (
                    <Button size="sm" onClick={() => campaignAction("pause", c.campaign_id)}>暂停</Button>
                  ) : null}
                  {c.status === "paused" ? (
                    <Button size="sm" onClick={() => campaignAction("resume", c.campaign_id)}>恢复</Button>
                  ) : null}
                  {["running", "paused", "draft"].includes(c.status) ? (
                    <Button size="sm" onClick={() => campaignAction("cancel", c.campaign_id)}>取消</Button>
                  ) : null}
                  <Button size="sm" onClick={() => campaignDetail(c.campaign_id)}>详情</Button>
                </span>
              ),
            },
          ]}
        />
      </Section>

      <Section title="业务推送记录" note="订单/预约状态变化与预约提醒的逐条发送结果；未绑定会话的推送会记为 skipped 而不发送。">
        <div className="row">
          {Object.keys(notify.counts).length === 0 ? <Chip tone="i">暂无记录</Chip> : null}
          {Object.entries(notify.counts).map(([status, n]) => (
            <Chip key={status} tone={STATUS_TONE[status] ?? ""}>{status} · {fmtInt(n)}</Chip>
          ))}
        </div>
        <Table
          rows={notify.events.slice(0, 50)}
          empty="暂无推送记录"
          cols={[
            { label: "类型", render: (e: any) => e.kind },
            { label: "状态", render: (e: any) => <Chip tone={STATUS_TONE[e.status] ?? ""}>{e.status}</Chip> },
            { label: "商家", render: (e: any) => <span title={e.merchant_id}>{short(e.merchant_id, 14)}</span> },
            { label: "对象", render: (e: any) => <span title={e.subject_id}>{short(e.subject_id, 14)}</span> },
            { label: "会话", render: (e: any) => (e.contact_id ? "@" + e.contact_id : "—") },
            { label: "时间", render: (e: any) => ago(e.created_at_ms) },
          ]}
        />
      </Section>

      <Section title="关键字自动回复" note="顾客发送关键词即得到回复；选择业务目标时，只有已连接商家服务的顾客才会收到签名卡片，其余收到连接引导。">
        <div className="row">
          <Chip tone={enabled ? "g" : "w"}>{enabled ? "已开启" : "已关闭"}</Chip>
          <Button size="sm" onClick={toggleEnabled}>{enabled ? "关闭自动回复" : "开启自动回复"}</Button>
          <Button size="sm" onClick={() => setRules((rows) => [...rows, {
            priority: 100, match_mode: "exact", keywords: "", reply_text: "",
            business_target: "", enabled: true,
          }])}>新增规则</Button>
          <Button size="sm" disabled={!!busy} onClick={saveReply}>保存全部规则</Button>
          <Button size="sm" onClick={loadReply}>重新载入</Button>
        </div>
        <Table
          rows={rules}
          empty="暂无规则，点「新增规则」开始配置"
          cols={[
            {
              label: "关键词（逗号分隔）",
              render: (row: AutoRule, i: number) => (
                <TInput value={row.keywords} onChange={(e) => patchRule(i, { keywords: e.target.value })} placeholder="商城、商品" />
              ),
            },
            {
              label: "匹配",
              render: (row: AutoRule, i: number) => (
                <TSelect label="匹配方式" value={row.match_mode}
                  onChange={(e) => patchRule(i, { match_mode: e as AutoRule["match_mode"] })}
                  options={[["exact", "精确"], ["contains", "包含"]]} />
              ),
            },
            {
              label: "业务目标",
              render: (row: AutoRule, i: number) => (
                <TSelect label="业务目标" value={row.business_target}
                  onChange={(e) => patchRule(i, { business_target: e as AutoRule["business_target"] })}
                  options={TARGET_OPTIONS} />
              ),
            },
            {
              label: "回复文本",
              render: (row: AutoRule, i: number) => (
                <TInput value={row.reply_text} onChange={(e) => patchRule(i, { reply_text: e.target.value })} placeholder="（纯文本回复）" />
              ),
            },
            {
              label: "优先级",
              render: (row: AutoRule, i: number) => (
                <TInput value={String(row.priority)} onChange={(e) => patchRule(i, { priority: Number(e.target.value) || 100 })} />
              ),
            },
            {
              label: "启用",
              render: (row: AutoRule, i: number) => (
                <Check label="" checked={row.enabled} onChange={(v) => patchRule(i, { enabled: v })} />
              ),
            },
            {
              label: "",
              render: (_row: AutoRule, i: number) => (
                <Button size="sm" onClick={() => setRules((rows2) => rows2.filter((_, x) => x !== i))}>删除</Button>
              ),
            },
          ]}
        />
      </Section>

      <Section title="主动发送连接卡片" note="为指定会话生成一张连接卡片（绑定该粉丝）；顾客点击兑换后，订单推送与业务关键字即对这条会话生效。">
        <div className="grid2">
          <Field label="商家 ID"><TInput value={cardMerchant} onChange={(e) => setCardMerchant(e.target.value)} placeholder="mch_…" /></Field>
          <Field label="会话 contact_id"><TInput value={cardContact} onChange={(e) => setCardContact(e.target.value)} placeholder="42" /></Field>
        </div>
        <Button size="sm" disabled={!!busy || !cardMerchant.trim() || !cardContact.trim()} onClick={pushConnectCard}>
          发送连接卡片
        </Button>
        {result && result.title === "推送连接卡片" ? <ResultBox title={result.title} payload={result.payload} /> : null}
      </Section>
    </div>
  );
}
