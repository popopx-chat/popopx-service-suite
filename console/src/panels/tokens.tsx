import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { TInput, TSelect } from "../controls";
import { ago, localDate } from "../format";
import { useConsole } from "../store";
import { Chip, ErrorNote, Field, PanelHead, ResultBox, Section, Table } from "../ui";

export function TokensPanel() {
  const { toast } = useConsole();
  const [label, setLabel] = useState("");
  const [scopes, setScopes] = useState("");
  const [days, setDays] = useState("");
  const [mintOut, setMintOut] = useState<{ title: string; payload: unknown }[]>([]);
  const [tokens, setTokens] = useState<any[] | null>(null);
  const [audit, setAudit] = useState<any[] | null>(null);
  const [error, setError] = useState<unknown>(null);

  async function loadList() {
    try {
      const r = await call("adminTokens");
      setTokens(r.tokens || []);
      setError(null);
    } catch (e) {
      setError(e);
    }
  }

  async function loadAudit() {
    try {
      const r = await call("adminTokenAudit", { query: { limit: 100 } });
      setAudit(r.audit || []);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function loadAll() {
    await loadList();
    await loadAudit();
  }

  useEffect(() => {
    loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function mint() {
    const body: any = {
      label: label.trim(),
      scopes: scopes
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter((s) => !!s),
    };
    if (days) body.expires_in_days = Number(days);
    try {
      const r = await call("adminTokenMint", { body });
      setMintOut((out) => [...out, { title: "已签发；明文只出现这一次", payload: r }]);
      toast("令牌已签发", "good");
      await loadList();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function revoke(tokenId: string) {
    if (!window.confirm("吊销后该令牌立即失效，且不可恢复。确认？")) return;
    try {
      const r = await call("adminTokenRevoke", { params: { token_id: tokenId } });
      setMintOut((out) => [...out, { title: "已吊销 " + tokenId, payload: r }]);
      await loadAll();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  return (
    <>
      <PanelHead title="API 令牌" note="细粒度 scoped 令牌 · SHA-256 存储 · 即时吊销" />

      <Section title="铸造细粒度令牌" note="root 令牌只能用于这里；新令牌的明文只返回一次">
        <div className="grid2">
          <Field label="用途">
            <TInput value={label} placeholder="例如 grafana-monitor" onChange={(e) => setLabel(e.target.value)} />
          </Field>
          <Field label="作用域" hint="core:<资源>:ro|rw、plugin:<id>:ro|rw；* 为除令牌管理外的全部权限">
            <TInput mono value={scopes} placeholder="core:status:ro, plugin:slack_discord:ro" onChange={(e) => setScopes(e.target.value)} />
          </Field>
          <Field label="有效期">
            <TSelect
              label="有效期"
              value={days}
              onChange={setDays}
              options={[["", "永不过期"], ["7", "7 天"], ["30", "30 天"], ["90", "90 天"], ["365", "365 天"]]}
            />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={mint}>
            签发令牌
          </Button>
          <Button onClick={loadAll}>重新读取</Button>
        </div>
        {mintOut.map((item, i) => (
          <ResultBox key={i} title={item.title} payload={item.payload} />
        ))}
      </Section>

      <Section title="已签发令牌" note="只保存 SHA-256；列表只显示前缀，root 令牌不在表中">
        {error ? <ErrorNote error={error} /> : null}
        {tokens !== null && (
          <Table
            rows={tokens}
            empty="（还没有签发过 scoped 令牌）"
            cols={[
              { label: "用途", render: (t) => t.label },
              { label: "前缀", render: (t) => <span className="mono">{t.token_prefix || "—"}</span> },
              { label: "作用域", render: (t) => <span className="row">{(t.scopes || []).map((s: string) => <Chip key={s}>{s}</Chip>)}</span> },
              { label: "创建", render: (t) => ago(t.created_at_ms) },
              { label: "最近使用", render: (t) => (t.last_used_at_ms ? ago(t.last_used_at_ms) : "从未") },
              { label: "过期", render: (t) => (t.expires_at_ms ? localDate(t.expires_at_ms) : "永不") },
              { label: "状态", render: (t) => <Chip tone={t.revoked ? "b" : "g"}>{t.revoked ? "已吊销" : "有效"}</Chip> },
              { label: "id", render: (t) => <span className="mono">{t.id}</span> },
              {
                label: "操作",
                render: (t) =>
                  t.revoked ? (
                    "—"
                  ) : (
                    <Button size="sm" className="danger" onClick={() => revoke(t.id)}>
                      吊销
                    </Button>
                  ),
              },
            ]}
          />
        )}
      </Section>

      <Section title="令牌审计" note="scoped 请求的路径、结果与状态码；不含请求头、令牌或正文">
        {audit !== null && (
          <Table
            rows={audit}
            empty="（还没有审计记录）"
            cols={[
              { label: "时间", render: (a) => localDate(a.created_at_ms).slice(5) },
              { label: "action", render: (a) => <Chip tone={a.action === "request" ? "i" : undefined}>{a.action}</Chip> },
              {
                label: "结果",
                render: (a) => (
                  <Chip tone={a.outcome === "used" || a.outcome === "created" ? "g" : a.outcome === "scope_denied" ? "w" : "b"}>
                    {a.outcome}
                  </Chip>
                ),
              },
              { label: "状态码", render: (a) => (a.status_code === null || a.status_code === undefined ? "—" : String(a.status_code)) },
              { label: "令牌", render: (a) => (a.token_id ? <span className="mono">{a.token_id}</span> : "—") },
              { label: "路径", render: (a) => <span className="mono">{a.path || "—"}</span> },
            ]}
          />
        )}
      </Section>
    </>
  );
}
