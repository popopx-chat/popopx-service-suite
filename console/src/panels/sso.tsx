import { Button } from "glisse";
import { useEffect, useRef, useState } from "react";
import { call, errorMessage } from "../api";
import { TInput, TSelect } from "../controls";
import { ago, lab, localDate, rel, short } from "../format";
import { pluginHeader } from "../plugin-header";
import { useConsole } from "../store";
import { Chip, CopyButton, ErrorNote, Field, KV, PanelHead, ResultBox, Section, Table } from "../ui";

export function SsoPanel() {
  const { toast } = useConsole();
  const [rpUri, setRpUri] = useState("");
  const [rpName, setRpName] = useState("");
  const [scope, setScope] = useState("");
  const [nonce, setNonce] = useState("");
  const [svcUri, setSvcUri] = useState("");
  const [created, setCreated] = useState<any>(null);
  const [live, setLive] = useState<any>(null);
  const [liveError, setLiveError] = useState<unknown>(null);
  const [manualId, setManualId] = useState("");
  const [rpSession, setRpSession] = useState("");
  const [rpToken, setRpToken] = useState("");
  const [rpOut, setRpOut] = useState<unknown>(null);
  const [audit, setAudit] = useState<any[] | null>(null);
  const [auditMeta, setAuditMeta] = useState<any>(null);
  const [auditError, setAuditError] = useState<unknown>(null);
  const [audLimit, setAudLimit] = useState("20");
  const createdRef = useRef<any>(null);
  createdRef.current = created;

  async function createSession() {
    const body: any = { uri: rpUri.trim() };
    if (rpName.trim()) body.name = rpName.trim();
    if (scope.trim()) body.scope = scope.trim();
    if (nonce.trim()) body.nonce = nonce.trim();
    if (svcUri.trim()) body.service_uri = svcUri.trim();
    if (!body.uri) {
      toast("需要 rp_uri", "bad");
      return;
    }
    try {
      const r = await call("ssoCreate", { body });
      setCreated(r);
      setLive(null);
      toast("会话已生成", "good");
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function poll(silent: boolean, id?: string) {
    const sid = id || (createdRef.current && createdRef.current.session_id);
    if (!sid) {
      if (!silent) toast("没有可查询的会话", "bad");
      return null;
    }
    let r: any;
    try {
      r = await call("ssoGet", { params: { session_id: sid } });
    } catch (e) {
      if (!silent) setLiveError(e);
      return null;
    }
    setLive(r);
    setLiveError(null);
    if (r.token) {
      setRpSession(r.session_id);
      setRpToken(r.token);
      if (!silent) toast("已确认：可复制到「RP 联调」验证（会消耗该会话）", "good");
    }
    return r;
  }

  useEffect(() => {
    if (!created) return;
    const timer = window.setInterval(() => {
      if (!document.hidden) poll(true);
    }, 20000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [created && created.session_id]);

  async function cancel() {
    const sid = manualId.trim() || (created && created.session_id);
    if (!sid) {
      toast("没有可撤销的会话", "bad");
      return;
    }
    try {
      const r = await call("ssoCancel", { params: { session_id: sid } });
      setLive({ cancelled: true, payload: r });
      await refreshAudit();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function verify() {
    if (!window.confirm("这一步会消耗该会话（一次性凭证）。若这是真实用户的登录，他将被迫重新扫码。确认继续？")) return;
    try {
      const r = await call("ssoVerify", { body: { session_id: rpSession.trim(), token: rpToken.trim() } });
      setRpOut({ title: "签发成功", payload: r });
      await refreshAudit();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function refreshAudit() {
    try {
      const r = await call("ssoAudit", { query: { limit: Number(audLimit) || 20 } });
      setAudit(r.sessions || []);
      setAuditMeta(r);
      setAuditError(null);
    } catch (e) {
      setAuditError(e);
    }
  }

  useEffect(() => {
    refreshAudit();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const stateTone = (s: string) =>
    s === "confirmed" || s === "delivered" ? "g" : s === "expired" ? "b" : s === "cancelled" ? "b" : "w";

  return (
    <>
      <PanelHead title="扫码免密登录" note="popopx://sso 会话 · 一次性凭证 · RP 联调" />
      {pluginHeader("sso", "ssoStatus")}

      <Section title="发起登录会话" note="生成 popopx://sso?... 由客户端扫码；控制台只负责发起、观察与撤销">
        <div className="grid2">
          <Field label="rp_uri" hint="扫码后客户端回连的地址；必须是 https（本机调试可用 http://localhost）">
            <TInput mono value={rpUri} placeholder="https://app.example.com/sso/callback" onChange={(e) => setRpUri(e.target.value)} />
          </Field>
          <Field label="rp_name">
            <TInput value={rpName} placeholder="商家显示名（扫码后展示）" onChange={(e) => setRpName(e.target.value)} />
          </Field>
          <Field label="scope">
            <TInput mono value={scope} placeholder="openid / profile / email（可选）" onChange={(e) => setScope(e.target.value)} />
          </Field>
          <Field label="nonce">
            <TInput mono value={nonce} placeholder="nonce（防重放，建议随机）" onChange={(e) => setNonce(e.target.value)} />
          </Field>
          <Field label="service_uri">
            <TInput mono value={svcUri} placeholder="服务号邀请地址（可选，默认用网关自身）" onChange={(e) => setSvcUri(e.target.value)} />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={createSession}>
            生成会话
          </Button>
        </div>
        {created && (
          <div className="result">
            <div className="rh">
              <b>扫码载荷（交给扫码端，不要抓取）</b>
              <span className="grow" />
              <CopyButton value={created.qr_payload || ""} label="复制" />
            </div>
            <div className="rb">
              <code className="mono" style={{ fontSize: 13, wordBreak: "break-all" }}>
                {created.qr_payload}
              </code>
              <KV
                pairs={[
                  ["session_id", <span className="mono">{created.session_id}</span>],
                  ["初始状态", <Chip tone="w">{lab("sso_state", created.state)}</Chip>],
                  ["有效期", rel((created.expires_at_ms || 0) - Date.now()) + "（" + created.ttl_seconds + " 秒）"],
                  ["回调", created.callback_kind || "—"],
                ]}
              />
              <p className="hint">
                控制台按 20 秒间隔查询状态：本浏览器所在 IP 的查询限速是每分钟 3 次，而客户端 poll_interval_ms 是给原生 App 的。
              </p>
            </div>
          </div>
        )}
      </Section>

      <Section title="进行中的会话" note="确认后的 token 只在本次响应里出现一次">
        <div className="row">
          <TInput mono value={manualId} placeholder="session_id" onChange={(e) => setManualId(e.target.value)} />
          <Button size="sm" onClick={() => poll(false, manualId.trim())}>
            查询
          </Button>
          <Button size="sm" className="danger" onClick={cancel}>
            撤销
          </Button>
          <Button size="sm" onClick={refreshAudit}>
            审计
          </Button>
        </div>
        {liveError ? <ErrorNote error={liveError} /> : null}
        {live && (
          <div className="row">
            <Chip tone={stateTone(live.state || "")}>{lab("sso_state", live.state)}</Chip>
            <span className="mono hint">{live.session_id}</span>
            <span className="hint">
              scanned {live.scanned ? "是" : "否"} · approved {live.approved ? "是" : "否"}
            </span>
            <span className="hint">剩余 {rel((live.expires_at_ms || 0) - Date.now())}</span>
          </div>
        )}
        {live && live.token && (
          <div className="result" style={{ marginTop: 10 }}>
            <div className="rh">
              <b>一次性凭证（仅此次查询返回）</b>
              <span className="grow" />
              <CopyButton value={live.token} label="复制" />
            </div>
            <div className="rb">
              <code className="mono" style={{ wordBreak: "break-all" }}>
                {live.token}
              </code>
            </div>
          </div>
        )}
      </Section>

      <Section title="RP 联调" note="模拟商家服务端换凭证：这一步会消耗会话，真实登录请勿点">
        <div className="grid2">
          <Field label="session_id">
            <TInput mono value={rpSession} onChange={(e) => setRpSession(e.target.value)} />
          </Field>
          <Field label="token">
            <TInput mono value={rpToken} onChange={(e) => setRpToken(e.target.value)} />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={verify}>
            换凭证
          </Button>
        </div>
        <p className="hint">失败一律 403，reason 区分：过期、已用、不匹配、被撤销、nonce 不符、签名不符。</p>
        {rpOut !== null && <ResultBox title="签发结果" payload={rpOut} />}
      </Section>

      <Section
        title="审计"
        note="GET /audit：最近 1–200 条会话"
        actions={
          <>
            <TSelect label="条数" value={audLimit} onChange={setAudLimit} options={[["20", "20 条"], ["50", "50 条"], ["200", "200 条"]]} />
            <Button size="sm" variant="filled" onClick={refreshAudit}>
              刷新审计
            </Button>
          </>
        }
      >
        {auditError ? <ErrorNote error={auditError} /> : null}
        {audit !== null && (
          <Table
            rows={audit}
            empty="（还没有登录会话）"
            cols={[
              { label: "session", render: (s) => <span className="mono" title={s.session_id}>{short(s.session_id, 12, 4)}</span> },
              { label: "状态", render: (s) => <Chip tone={stateTone(s.state)}>{lab("sso_state", s.state)}</Chip> },
              { label: "存储态", render: (s) => s.stored_state || "—" },
              { label: "rp", render: (s) => <span className="mono" title={s.rp_uri}>{short(s.rp_uri, 26, 6)}</span> },
              { label: "scope", render: (s) => s.scope || "—" },
              { label: "联系人", render: (s) => (s.contact_id ? "#" + s.contact_id : "—") },
              { label: "创建", render: (s) => ago(s.created_at_ms) },
              {
                label: "扫码 → 确认",
                render: (s) =>
                  (s.scanned_at_ms ? ago(s.scanned_at_ms) : "—") + " → " + (s.confirmed_at_ms ? ago(s.confirmed_at_ms) : "—"),
              },
              {
                label: "操作",
                render: (s) => (
                  <Button size="sm" onClick={() => poll(false, s.session_id)}>
                    查询
                  </Button>
                ),
              },
            ]}
          />
        )}
        {auditMeta && (
          <p className="hint">
            count={auditMeta.count} · now_ms {localDate(auditMeta.now_ms)} · pairwise_uid 只在已签发的会话上出现
          </p>
        )}
      </Section>
    </>
  );
}
