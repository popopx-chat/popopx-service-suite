import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call } from "../api";
import { TInput, TSelect } from "../controls";
import { localDate, short } from "../format";
import { Chip, ErrorNote, PanelHead, ResultBox, Section, Table } from "../ui";

export function CallbacksPanel() {
  const [kind, setKind] = useState("");
  const [status, setStatus] = useState("");
  const [limit, setLimit] = useState("50");
  const [rows, setRows] = useState<any[] | null>(null);
  const [raw, setRaw] = useState<any | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function load() {
    const q: Record<string, unknown> = { limit: Number(limit) || 50 };
    if (kind.trim()) q.kind = kind.trim();
    if (status) q.status = status;
    setBusy(true);
    try {
      const r = await call("callbacks", { query: q });
      setRows(r.callbacks || []);
      setError(null);
      return r;
    } catch (e) {
      setError(e);
      return null;
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function colsFor(plain: boolean) {
    const cols: { label: string; render: (c: any) => any }[] = [
      { label: "时间", render: (c) => localDate(c.ts_ms).slice(5) },
      { label: "联系人", render: (c) => "#" + c.contact_id },
      { label: "kind", render: (c) => <Chip tone={c.kind === "card_callback" ? "i" : ""}>{c.kind}</Chip> },
      {
        label: "marker",
        render: (c) => (
          <span className="mono" title={c.marker}>
            {short(c.marker, 16, 4)}
          </span>
        ),
      },
      {
        label: "payload",
        render: (c) => (
          <span className="mono" title={c.payload}>
            {short(c.payload, 24, 6)}
          </span>
        ),
      },
      {
        label: "状态",
        render: (c) => (
          <Chip tone={c.status === "handled" ? "g" : c.status === "unmatched" ? "w" : c.status === "duplicate" ? "i" : "b"}>
            {c.status}
          </Chip>
        ),
      },
      { label: "处理器", render: (c) => c.handler || "—" },
      { label: "paid_ref", render: (c) => <span className="mono">{c.paid_ref || "—"}</span> },
      { label: "错误", render: (c) => c.error || "—" },
    ];
    if (!plain) {
      cols.push({
        label: "操作",
        render: (c) => (
          <Button size="sm" onClick={() => setRaw(c)}>
            原始行
          </Button>
        ),
      });
    }
    return cols;
  }

  const all = rows || [];
  const unmatched = all.filter((c) => c.status === "unmatched");

  return (
    <>
      <PanelHead title="回调" note="先记录再处理 · 未匹配回调是「按钮没接线」的唯一证据" />

      <Section
        title="入站回调"
        note="先记录再处理：节点重投递不会二次扣费"
        actions={
          <>
            <TInput
              className="mini"
              value={kind}
              placeholder="kind（card_callback / text / sso_scan / system…）"
              onChange={(e) => setKind(e.target.value)}
            />
            <div style={{ width: 130 }}>
              <TSelect
                label="状态"
                value={status}
                onChange={setStatus}
                options={[
                  ["", "全部"],
                  ["handled", "handled"],
                  ["unmatched", "unmatched"],
                  ["error", "error"],
                  ["duplicate", "duplicate"],
                ]}
              />
            </div>
            <div style={{ width: 110 }}>
              <TSelect
                label="条数"
                value={limit}
                onChange={setLimit}
                options={[
                  ["50", "50 条"],
                  ["200", "200 条"],
                  ["500", "500 条"],
                ]}
              />
            </div>
            <Button size="sm" variant="filled" loading={busy} onClick={load}>
              查询
            </Button>
          </>
        }
      >
        {error ? <ErrorNote error={error} /> : null}
        {raw !== null && <ResultBox title={"callback #" + raw.id} payload={raw} />}
        {rows !== null && <Table rows={all} empty="（还没有回调）" cols={colsFor(false)} />}
      </Section>

      <Section title="未匹配的回调" note="这是「按钮没接线」的唯一可见证据">
        {rows !== null && <Table rows={unmatched} empty="（本批没有 unmatched；换筛选条件可扩大范围）" cols={colsFor(true)} />}
        <p className="hint">
          unmatched 表示网关收到了但没有任何插件认领这个 payload：检查菜单/卡片按钮的 callback 标识拼写。
        </p>
      </Section>
    </>
  );
}
