import { Button, SegmentedControl } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { Check, TargetsBox, TInput, TSelect } from "../controls";
import { ago, cr, fmtInt, inOrAgo, lab, n, short, toLocalInput } from "../format";
import {
  ACTION_STYLES,
  CARD_ACTION_KINDS,
  CARD_STYLES,
  CARD_TEMPLATES,
  LIMITS,
  cardProblems,
  cardWire,
  emptyAction,
  emptyCard,
  type CardModel,
  type Targets,
} from "../models";
import { useConsole } from "../store";
import { Chip, ErrorNote, Field, PanelHead, ResultBox, Section, Table, TextArea } from "../ui";

function parseJson(v: any, fallback: any) {
  if (v === null || v === undefined) return fallback;
  if (typeof v !== "string") return v;
  try {
    return JSON.parse(v);
  } catch {
    return fallback;
  }
}

const STYLE_LABELS: Record<string, string> = { standard: "标准", receipt: "账单", security: "安全" };

export function CardsPanel() {
  const { state, toast, loadAccount } = useConsole();
  const [model, setModel] = useState<CardModel>(() => emptyCard());
  const [targets, setTargets] = useState<Targets>({ contact_ids: [] });
  const [problems, setProblems] = useState<string[]>([]);
  const [preview, setPreview] = useState<unknown>(null);
  const [deliveries, setDeliveries] = useState<any[] | null>(null);
  const [frame, setFrame] = useState<{ title: string; payload: unknown } | null>(null);
  const [history, setHistory] = useState<any[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [fTopic, setFTopic] = useState("");
  const [fContact, setFContact] = useState("");
  const [fLimit, setFLimit] = useState("100");
  const [expiresAt, setExpiresAt] = useState("");

  const cardMeter = n(state.meters.card);
  const count = targets.all_contacts ? state.contacts.length : (targets.contact_ids || []).length;
  const cost = count * cardMeter;

  function patch(next: Partial<CardModel>) {
    setModel((current) => ({ ...current, ...next }));
  }

  function applyTemplate(key: string) {
    const preset = CARD_TEMPLATES[key] || {};
    setModel((current) => ({
      ...current,
      style: key,
      body: preset.body !== undefined ? preset.body : current.body,
      fields: (preset.fields || []).map((f) => ({ ...f })),
      progress: preset.progress ? { ...preset.progress } : current.progress,
      topic: preset.topic || current.topic,
    }));
    setExpiresAt("");
    toast("已套用" + (STYLE_LABELS[key] || key) + "模板", "good");
  }

  async function refreshHistory() {
    try {
      const query: Record<string, unknown> = { limit: Number(fLimit) || 100 };
      if (fTopic.trim()) query.topic = fTopic.trim();
      if (fContact.trim()) query.contact_id = Number(fContact);
      const r = await call("cards", { query });
      setHistory(r.cards || []);
      setError(null);
    } catch (e) {
      setError(e);
    }
  }

  useEffect(() => {
    refreshHistory();
    loadAccount().catch(() => undefined);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function targetBody() {
    return targets.all_contacts ? { all_contacts: true } : { contact_ids: targets.contact_ids || [] };
  }

  function wireBody() {
    const body = cardWire({ ...model, expires: expiresAt });
    return Object.assign(body, targetBody());
  }

  function previewBody() {
    const wire = wireBody();
    setPreview(wire);
    setProblems(cardProblems({ ...model, expires: expiresAt }, targets));
  }

  async function send() {
    const bad = cardProblems({ ...model, expires: expiresAt }, targets);
    setProblems(bad);
    if (bad.length) {
      toast(bad[0], "bad");
      return;
    }
    try {
      const r = await call("cardSend", { body: wireBody() });
      setDeliveries(r.deliveries || []);
      toast("已投递 " + (r.sent || 0) + " 张", "good");
      await refreshHistory();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  function reset() {
    setModel(emptyCard());
    setExpiresAt("");
    setProblems([]);
    setPreview(null);
    setDeliveries(null);
  }

  async function loadCard(cardId: string) {
    try {
      const res = await call("cardGet", { params: { card_id: cardId } });
      const row = res.card || {};
      const pr = parseJson(row.progress_json, null);
      const next: CardModel = {
        title: row.title || "",
        style: row.style || "standard",
        body: row.body || "",
        fields: parseJson(row.fields_json, []) || [],
        progress: pr ? { on: true, l: pr.l || "", p: n(pr.p), d: pr.d || "" } : { on: false, l: "", p: 0, d: "" },
        actions: (parseJson(row.actions_json, []) || []).map((a: any) => ({
          id: a.id || "",
          title: a.title || "",
          action: a.action || "callback",
          style: a.style || "primary",
          payload: a.payload || "",
          url: a.url || "",
          amount: n(a.amount || 1),
          confirm: !!a.confirm,
        })),
        card_id: "",
        expires: row.expires_at_ms ? toLocalInput(row.expires_at_ms) : "",
        topic: row.topic || "console",
        visible_text: "",
      };
      setModel(next);
      setExpiresAt(next.expires);
      toast("已载入 " + short(cardId, 12, 5) + "，编辑后「下发卡片」会发送新卡", "good");
      document.getElementById("stage")?.scrollTo(0, 0);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function updateCard(r: any) {
    const raw = window.prompt(
      "新的进度（0-100，留空表示不改）：",
      String(r.progress === undefined || r.progress === null ? "" : r.progress),
    );
    if (raw === null) return;
    const text = String(raw).trim();
    const progress = text === "" ? null : Number(text);
    if (progress !== null && !(progress >= 0 && progress <= 100)) {
      toast("进度必须是 0 到 100", "bad");
      return;
    }
    const note = window.prompt("新的正文（留空表示不改）：", "");
    if (note === null) return;
    const body: any = {};
    if (progress !== null) body.progress = progress;
    if (String(note).trim()) body.body = String(note).trim();
    if (!Object.keys(body).length) {
      toast("进度和正文都没改，不发空更新", "bad");
      return;
    }
    const everyone = window.confirm(
      "确定：「是」推送给持有这张卡的全部联系人（按人数扣 card），「取消」只推送给 #" + r.contact_id + " 这一位。",
    );
    if (!everyone) body.contact_ids = [r.contact_id];
    try {
      const res = await call("cardUpdate", { params: { card_id: r.card_id }, body });
      setFrame({ title: "更新已推送 " + short(r.card_id, 10, 4), payload: res });
      await refreshHistory();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function settle(r: any) {
    try {
      const res = await call("cardSettle", { params: { card_id: r.card_id }, body: {} });
      setFrame({ title: "已完成 " + short(r.card_id, 10, 4), payload: res });
      await refreshHistory();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function showFrame(cardId: string) {
    try {
      const res = await call("cardGet", { params: { card_id: cardId } });
      setFrame({ title: "线上帧 " + short(cardId, 12, 5), payload: { card: res.card, wire: res.wire, actions: res.actions } });
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  return (
    <>
      <PanelHead title="卡片下发" note={`三种模板 · ${LIMITS.max_fields} 字段 / ${LIMITS.max_actions} 按钮上限`} />

      <Section title="卡片编辑" note="写出的每个键都对应 PopopxServiceCard 的线上字段" actions={
        <>
          <Button size="sm" onClick={() => applyTemplate("standard")}>标准模板</Button>
          <Button size="sm" onClick={() => applyTemplate("receipt")}>账单模板</Button>
          <Button size="sm" onClick={() => applyTemplate("security")}>安全模板</Button>
        </>
      }>
        <Field label="style（客户端 v 字段）" hint="receipt 用于账单，security 用于安全提醒">
          <SegmentedControl
            items={CARD_STYLES.map((s) => ({ value: s, label: STYLE_LABELS[s] || s }))}
            value={model.style}
            onValueChange={(v) => patch({ style: v })}
          />
        </Field>
        <div className="grid2">
          <Field label="title">
            <TInput value={model.title} placeholder="订单 #1024 已发货" onChange={(e) => patch({ title: e.target.value })} />
          </Field>
          <Field label="expires_at_ms" hint="留空即不过期">
            <TInput type="datetime-local" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} />
          </Field>
          <Field label="card_id" hint="留空自动生成；广播时作为前缀派生每人行">
            <TInput mono value={model.card_id} onChange={(e) => patch({ card_id: e.target.value })} />
          </Field>
          <Field label="topic" hint="用于把同一业务的卡片归组">
            <TInput mono value={model.topic} onChange={(e) => patch({ topic: e.target.value })} />
          </Field>
          <Field label="visible_text" hint="无卡片模式下的纯文本回退（客户端 8 分钟前且 mode=c 才显示）">
            <TInput value={model.visible_text} onChange={(e) => patch({ visible_text: e.target.value })} />
          </Field>
        </div>
        <Field label="body">
          <TextArea
            rows={3}
            value={model.body}
            placeholder={"正文（可选，最多 " + LIMITS.card_body + " 字符）"}
            onChange={(e) => patch({ body: e.target.value })}
          />
        </Field>

        <h4 className="sub">字段（最多 {LIMITS.max_fields} 条）</h4>
        {!model.fields.length && <p className="empty">（无字段）</p>}
        {model.fields.map((f, i) => (
          <div className="item" key={i}>
            <div className="item-head">
              <Chip tone="i">字段 {i + 1}</Chip>
              <span className="item-actions">
                <Button
                  size="sm"
                  className="danger"
                  onClick={() => patch({ fields: model.fields.filter((_, j) => j !== i) })}
                >
                  删除
                </Button>
              </span>
            </div>
            <div className="grid2">
              <Field label="k">
                <TInput
                  value={f.k}
                  placeholder="标签"
                  onChange={(e) => patch({ fields: model.fields.map((row, j) => (j === i ? { ...row, k: e.target.value } : row)) })}
                />
              </Field>
              <Field label="v">
                <TInput
                  value={f.v}
                  placeholder="值"
                  onChange={(e) => patch({ fields: model.fields.map((row, j) => (j === i ? { ...row, v: e.target.value } : row)) })}
                />
              </Field>
              <Check
                label="等宽（单号、金额、地址）"
                checked={f.mono}
                onChange={(on) => patch({ fields: model.fields.map((row, j) => (j === i ? { ...row, mono: on } : row)) })}
              />
            </div>
          </div>
        ))}
        <div className="row">
          <Button
            size="sm"
            onClick={() => {
              if (model.fields.length >= LIMITS.max_fields) {
                toast("字段上限 " + LIMITS.max_fields, "bad");
                return;
              }
              patch({ fields: [...model.fields, { k: "", v: "", mono: false }] });
            }}
          >
            + 字段
          </Button>
        </div>

        <h4 className="sub">进度条</h4>
        <div className="grid3">
          <Check label="启用进度条" checked={model.progress.on} onChange={(on) => patch({ progress: { ...model.progress, on } })} />
          <Field label="label">
            <TInput value={model.progress.l} placeholder="进度" onChange={(e) => patch({ progress: { ...model.progress, l: e.target.value } })} />
          </Field>
          <Field label="percent">
            <TInput
              type="number"
              min={0}
              max={100}
              value={String(model.progress.p)}
              onChange={(e) => patch({ progress: { ...model.progress, p: n(e.target.value) } })}
            />
          </Field>
          <Field label="detail">
            <TInput value={model.progress.d} onChange={(e) => patch({ progress: { ...model.progress, d: e.target.value } })} />
          </Field>
        </div>

        <h4 className="sub">按钮（最多 {LIMITS.max_actions} 个）</h4>
        {!model.actions.length && <p className="empty">（无按钮：卡片只展示，不可点击）</p>}
        {model.actions.map((a, i) => {
          const row = (next: Partial<typeof a>) =>
            patch({ actions: model.actions.map((item, j) => (j === i ? { ...item, ...next } : item)) });
          return (
            <div className="item" key={i}>
              <div className="item-head">
                <Chip tone="i">按钮 {i + 1}</Chip>
                <span className="mono hint">{a.id}</span>
                <span className="item-actions">
                  <Button
                    size="sm"
                    className="danger"
                    onClick={() => patch({ actions: model.actions.filter((_, j) => j !== i) })}
                  >
                    删除
                  </Button>
                </span>
              </div>
              <div className="grid2">
                <Field label="id">
                  <TInput mono value={a.id} onChange={(e) => row({ id: e.target.value })} />
                </Field>
                <Field label="title">
                  <TInput value={a.title} placeholder="按钮文字" onChange={(e) => row({ title: e.target.value })} />
                </Field>
                <Field label="action">
                  <TSelect label="action" value={a.action} onChange={(v) => row({ action: v })} options={CARD_ACTION_KINDS.map((k) => [k, k])} />
                </Field>
                <Field label="style">
                  <TSelect label="style" value={a.style} onChange={(v) => row({ style: v })} options={ACTION_STYLES.map((k) => [k, k])} />
                </Field>
                {a.action === "open_url" && (
                  <Field label="url">
                    <TInput mono value={a.url} placeholder="https://…" onChange={(e) => row({ url: e.target.value })} />
                  </Field>
                )}
                {a.action === "pay_credits" && (
                  <Field label="amount（POPX-CP）" hint="客户端在扣费前会二次确认">
                    <TInput
                      type="number"
                      min={1}
                      max={LIMITS.credits_max}
                      value={String(a.amount)}
                      onChange={(e) => row({ amount: n(e.target.value) })}
                    />
                  </Field>
                )}
                {a.action === "open_channel" && (
                  <Field label="payload（频道公开 URI）">
                    <TInput mono value={a.payload} onChange={(e) => row({ payload: e.target.value })} />
                  </Field>
                )}
                {(a.action === "callback" || a.action === "send_cmd") && (
                  <Field label="payload" hint="callback 的 payload 会以 ::CB:: 静默回传">
                    <TInput mono value={a.payload} onChange={(e) => row({ payload: e.target.value })} />
                  </Field>
                )}
              </div>
              <div style={{ marginTop: 7 }}>
                <Check label="点击前确认" checked={a.confirm} onChange={(on) => row({ confirm: on })} />
              </div>
            </div>
          );
        })}
        <div className="row">
          <Button
            size="sm"
            variant="filled"
            onClick={() => {
              if (model.actions.length >= LIMITS.max_actions) {
                toast("按钮上限 " + LIMITS.max_actions, "bad");
                return;
              }
              patch({ actions: [...model.actions, emptyAction(model.actions.length)] });
            }}
          >
            + 按钮
          </Button>
          <span className="hint">callback 的 payload 会以 ::CB:: 静默回传，不产生聊天消息</span>
        </div>
      </Section>

      <Section title="收件人" note="一张卡对应一个联系人的一行存储；广播会派生 card_id 后缀">
        <TargetsBox value={targets} onChange={setTargets} />
        <div className="row" style={{ marginTop: 10 }}>
          <Chip tone={state.account && n(state.account.balance) < cost ? "b" : "i"}>
            预估 {fmtInt(cost)} POPX-CP（{count} 人 × {cardMeter}）
          </Chip>
        </div>
        <p className="hint">「下发」按所选目标逐人投递；无活动会话的人会进入队列而不是失败。</p>
      </Section>

      <Section title="下发" note="每张卡按 card 计量扣算力">
        <div className="row">
          <Button onClick={previewBody}>预览请求体</Button>
          <Button variant="filled" onClick={send}>
            下发卡片
          </Button>
          <Button onClick={reset}>清空</Button>
        </div>
        {problems.length > 0 && problems.map((p, i) => <div key={i} className="warnline">· {p}</div>)}
        {problems.length === 0 && preview !== null && <div className="hint">✓ 规则自检通过</div>}
        {preview !== null && <ResultBox title="POST /api/v1/cards" payload={preview} />}
        {deliveries && (
          <>
            <h4 className="sub">下发结果</h4>
            <Table
              rows={deliveries}
              empty="（没有投递记录）"
              cols={[
                { label: "联系人", render: (r) => "#" + r.contact_id },
                { label: "card_id", render: (r) => <span className="mono" title={r.card_id}>{short(r.card_id, 14, 5)}</span> },
                { label: "结果", render: (r) => (r.sent ? <Chip tone="g">已发送</Chip> : r.queued ? <Chip tone="w">已排队</Chip> : <Chip tone="b">失败</Chip>) },
                { label: "扣费", render: (r) => (r.charged ? cr(r.charged) : "0") },
                { label: "余额", render: (r) => (r.balance_after === undefined ? "—" : fmtInt(r.balance_after)) },
                { label: "错误", render: (r) => r.error || "—" },
              ]}
            />
          </>
        )}
        {frame && (
          <>
            <ResultBox title={frame.title} payload={frame.payload} />
          </>
        )}
      </Section>

      <Section
        title="卡片历史"
        note="state=settled 表示按钮已退役"
        actions={
          <>
            <TInput className="mini" placeholder="按 topic 过滤" value={fTopic} onChange={(e) => setFTopic(e.target.value)} />
            <TInput className="mini" placeholder="按联系人 #" type="number" value={fContact} onChange={(e) => setFContact(e.target.value)} />
            <TSelect label="行数" value={fLimit} onChange={setFLimit} options={[["25", "25 行"], ["100", "100 行"], ["500", "500 行"]]} />
            <Button size="sm" variant="filled" onClick={refreshHistory}>
              查询
            </Button>
          </>
        }
      >
        {error ? <ErrorNote error={error} /> : null}
        {history !== null && (
          <Table
            rows={history}
            empty="还没有卡片。"
            cols={[
              { label: "card_id", render: (r) => <span className="mono" title={r.card_id}>{short(r.card_id, 12, 5)}</span> },
              { label: "标题", render: (r) => r.title },
              { label: "状态", render: (r) => <Chip tone={r.state === "settled" ? "" : r.state === "failed" ? "b" : "g"}>{lab("card_state", r.state)}</Chip> },
              { label: "联系人", render: (r) => "#" + r.contact_id },
              { label: "topic", render: (r) => <span className="mono">{r.topic || "—"}</span> },
              { label: "更新", render: (r) => ago(r.updated_at_ms) },
              { label: "过期", render: (r) => (r.expires_at_ms ? inOrAgo(r.expires_at_ms) : "不过期") },
              {
                label: "操作",
                render: (r) => (
                  <div className="row">
                    <Button size="sm" onClick={() => loadCard(r.card_id)}>
                      载入编辑器
                    </Button>
                    {r.state !== "settled" && (
                      <Button size="sm" onClick={() => updateCard(r)}>
                        推送更新
                      </Button>
                    )}
                    {r.state !== "settled" && (
                      <Button size="sm" onClick={() => settle(r)}>
                        标记完成
                      </Button>
                    )}
                    <Button size="sm" onClick={() => showFrame(r.card_id)}>
                      查看线上帧
                    </Button>
                  </div>
                ),
              },
            ]}
          />
        )}
      </Section>
    </>
  );
}
