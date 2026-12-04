import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { TSelect } from "../controls";
import { ago, cr, fmtInt, short } from "../format";
import { useConsole } from "../store";
import { Chip, ErrorNote, PanelHead, ResultBox, Section, Stat, Table } from "../ui";

interface ResultRow {
  title: string;
  payload: unknown;
}

const KIND_OPTIONS: [string, string][] = [
  ["", "全部帧"],
  ["handshake", "handshake"],
  ["menu", "menu"],
  ["card", "card"],
  ["card_update", "card_update"],
  ["channel_key", "channel_key"],
  ["text", "text"],
  ["article", "article"],
];

export function OutboxPanel() {
  const { toast } = useConsole();
  const [stats, setStats] = useState<any>(null);
  const [queued, setQueued] = useState<any[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [kind, setKind] = useState("");
  const [results, setResults] = useState<ResultRow[]>([]);
  const [frame, setFrame] = useState<ResultRow | null>(null);

  async function refresh() {
    try {
      const r = await call("outbox");
      setStats(r.stats || {});
      setQueued(r.queued || []);
      setError(null);
      return r;
    } catch (e) {
      setError(e);
      return null;
    }
  }

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function drain() {
    try {
      const r = await call("outboxDrain");
      setResults((rows) => [...rows, { title: "排空", payload: r }]);
      await refresh();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function abandon(id: number) {
    if (!window.confirm("放弃后该帧不再发送，也不退款（本来就没扣）。确认？")) return;
    try {
      const r = await call("outboxDelete", { params: { outbox_id: id } });
      setResults((rows) => [...rows, { title: "已放弃 #" + id, payload: r }]);
      await refresh();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function retry(id: number) {
    try {
      const r = await call("outboxRetry", { params: { outbox_id: id } });
      setResults((rows) => [...rows, { title: "已重新入队 #" + id, payload: r }]);
      await refresh();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  function viewFrame(q: any) {
    const body = q.body;
    let parsed: any = null;
    if (body !== null && body !== undefined && body !== "") {
      if (typeof body === "object") parsed = body;
      else {
        try {
          parsed = JSON.parse(String(body));
        } catch {
          parsed = null;
        }
      }
    }
    setFrame({ title: "outbox #" + q.id, payload: parsed === null ? String(body || "") : parsed });
  }

  const s = stats || {};
  const rows = queued.filter((q) => !kind || q.frame_kind === kind);

  return (
    <>
      <PanelHead title="出站队列" note="最旧优先排空 · queued 帧未扣费 · drain / retry / abandon" />

      <Section title="队列统计" note="queued 帧未扣费：abandon 不退款">
        <div className="stat-grid">
          <Stat label="queued" value={fmtInt(s.queued)} sub={s.oldest_queued_ms ? "最早 " + ago(s.oldest_queued_ms) : "空闲"} />
          <Stat label="in_flight" value={fmtInt(s.in_flight)} sub="本进程正在发送" />
          <Stat label="sent" value={fmtInt(s.sent)} />
          <Stat label="failed" value={fmtInt(s.failed)} sub="attempts 达 8 次会转 abandoned" />
          <Stat label="abandoned" value={fmtInt(s.abandoned)} />
        </div>
        <div className="row" style={{ marginTop: 12 }}>
          <div style={{ width: 160 }}>
            <TSelect label="帧类型" value={kind} onChange={setKind} options={KIND_OPTIONS} />
          </div>
          <Button variant="filled" onClick={drain}>
            立即排空
          </Button>
          <Button onClick={refresh}>刷新</Button>
        </div>
        {results.map((item, i) => (
          <ResultBox key={i} title={item.title} payload={item.payload} />
        ))}
      </Section>

      <Section title="待发送与失败" note="按最旧优先排空，粉丝等待的卡片不会被后来的广播插队">
        {error ? <ErrorNote error={error} /> : null}
        {frame && (
          <>
            <ResultBox title={frame.title} payload={frame.payload} />
            <p className="hint">body 是密封后的 ECO 帧，不含明文；要读内容看对应卡片。</p>
          </>
        )}
        <Table
          rows={rows}
          empty="（队列为空）"
          cols={[
            { label: "id", num: true, render: (q) => String(q.id) },
            { label: "入队", render: (q) => ago(q.ts_ms) },
            { label: "帧", render: (q) => <Chip tone={q.frame_kind === "card" ? "i" : ""}>{q.frame_kind}</Chip> },
            { label: "联系人", render: (q) => "#" + q.contact_id },
            {
              label: "card_id",
              render: (q) =>
                q.card_id ? (
                  <span className="mono" title={q.card_id}>
                    {short(q.card_id, 10, 4)}
                  </span>
                ) : (
                  "—"
                ),
            },
            {
              label: "状态",
              render: (q) => (
                <Chip
                  tone={
                    q.status === "queued" ? "i" : q.status === "sent" ? "g" : q.status === "failed" ? "w" : q.status === "abandoned" ? "b" : ""
                  }
                >
                  {q.status}
                </Chip>
              ),
            },
            { label: "尝试", render: (q) => <span className="num">{String(q.attempts)}</span> },
            { label: "预扣", render: (q) => (q.credits_charged ? cr(q.credits_charged) : "0") },
            {
              label: "corr",
              render: (q) =>
                q.corr_id ? (
                  <span className="mono" title={q.corr_id}>
                    {short(q.corr_id, 8, 4)}
                  </span>
                ) : (
                  "—"
                ),
            },
            {
              label: "错误",
              render: (q) => (q.last_error ? <span title={q.last_error}>{String(q.last_error).slice(0, 46)}</span> : "—"),
            },
            {
              label: "操作",
              render: (q) => (
                <div className="row">
                  <Button size="sm" onClick={() => viewFrame(q)}>
                    看帧
                  </Button>
                  {q.status === "queued" ? (
                    <Button size="sm" className="danger" onClick={() => abandon(q.id)}>
                      放弃
                    </Button>
                  ) : q.status === "failed" || q.status === "abandoned" ? (
                    <Button size="sm" onClick={() => retry(q.id)}>
                      重试
                    </Button>
                  ) : null}
                </div>
              ),
            },
          ]}
        />
        <p className="hint">本表最多显示 200 行（服务端上限）。</p>
      </Section>
    </>
  );
}
