import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { TInput, TSelect } from "../controls";
import { ago } from "../format";
import { useConsole } from "../store";
import { Chip, ErrorNote, Field, PanelHead, ResultBox, Section, Table, TextArea } from "../ui";

const PRODUCTS: [string, string][] = [
  ["mac-node", "mac-node（本地推理）"],
  ["bot-studio", "bot-studio（机器人执行）"],
  ["service-suite", "service-suite（配置与存储）"],
  ["client", "client（终端）"],
];

function pretty(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function PapPanel() {
  const { toast } = useConsole();
  const [view, setView] = useState<any>(null);
  const [error, setError] = useState<unknown>(null);
  const [agentId, setAgentId] = useState("");
  const [product, setProduct] = useState("mac-node");
  const [publicKey, setPublicKey] = useState("");
  const [capabilities, setCapabilities] = useState("");
  const [endpoint, setEndpoint] = useState("");
  const [envelope, setEnvelope] = useState("");
  const [taskId, setTaskId] = useState("");
  const [callback, setCallback] = useState("");
  const [leaseAgent, setLeaseAgent] = useState("");
  const [ackLease, setAckLease] = useState("");
  const [ackBody, setAckBody] = useState("");
  const [credAgent, setCredAgent] = useState("");
  const [credScopes, setCredScopes] = useState("pap:lease pap:status");
  const [credLabel, setCredLabel] = useState("");
  const [credId, setCredId] = useState("");
  const [creds, setCreds] = useState<any[] | null>(null);
  const [credAudit, setCredAudit] = useState<any[] | null>(null);
  const [out, setOut] = useState<{ title: string; payload: unknown }[]>([]);

  async function loadView() {
    try {
      setView(await call("papAgents"));
      setError(null);
    } catch (e) {
      setError(e);
    }
  }

  useEffect(() => {
    loadView();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function show(title: string, payload: unknown) {
    setOut((rows) => [{ title, payload }, ...rows].slice(0, 6));
  }

  async function register() {
    try {
      const r = await call("papRegister", {
        body: {
          agent_id: agentId.trim(),
          product,
          public_key: publicKey.trim(),
          capabilities: capabilities
            .split(/[,\s]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          endpoint: endpoint.trim(),
        },
      });
      toast("已注册 / 已记录心跳", "good");
      setAgentId("");
      setPublicKey("");
      setCapabilities("");
      setEndpoint("");
      show("注册结果", r);
      await loadView();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function dispatch() {
    try {
      const r = await call("papDispatch", { body: JSON.parse(envelope) });
      setTaskId(String(r?.task?.task_id || ""));
      toast("已派发", "good");
      show("派发结果", r);
      await loadView();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function lookup() {
    try {
      show("任务状态", await call("papTask", { params: { task_id: taskId.trim() } }));
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function sendCallback() {
    try {
      const r = await call("papCallback", { body: JSON.parse(callback) });
      toast("回调已记录", "good");
      show("回调结果", r);
      await loadView();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function heartbeatOnly() {
    try {
      const r = await call("papHeartbeat", { body: { agent_id: agentId.trim() } });
      toast("心跳已记录", "good");
      show("心跳结果", r);
      await loadView();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function lease() {
    try {
      const r = await call("papLease", { body: { agent_id: leaseAgent.trim() || agentId.trim() } });
      if (r && r.lease) {
        setTaskId(String(r.lease.task_id || ""));
        setAckLease(String(r.lease.lease_id || ""));
        toast("已领取任务", "good");
      } else {
        toast("队列为空", "good");
      }
      show("租约结果", r);
      await loadView();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function acknowledge() {
    try {
      const body = { ...JSON.parse(ackBody || "{}"), lease_id: ackLease.trim() };
      if (!body.lease_id) throw new Error("先领取租约，或填写 lease_id");
      const r = await call("papAck", { params: { task_id: taskId.trim() }, body });
      toast("回执已记录", "good");
      show("回执结果", r);
      await loadView();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function loadCredentials() {
    try {
      const r = await call("papAgentCredList", { query: { agent_id: credAgent.trim() } });
      setCreds(r.credentials || []);
      setCredAudit(null);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function mintCredential() {
    try {
      const r = await call("papAgentCredMint", {
        body: {
          agent_id: (credAgent || agentId).trim(),
          scopes: credScopes
            .split(/[,\s]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          label: credLabel.trim(),
        },
      });
      show("凭据已签发（令牌只显示这一次）", r);
      toast("凭据已签发", "good");
      await loadCredentials();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function revokeCredential() {
    try {
      const r = await call("papAgentCredRevoke", { params: { credential_id: credId.trim() } });
      toast("已吊销", "good");
      show("吊销结果", r);
      await loadCredentials();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function loadCredentialAudit() {
    try {
      const r = await call("papAgentCredAudit", { query: { limit: 100 } });
      setCredAudit(r.audit || []);
      setCreds(null);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  const agents: any[] = (view && view.agents) || [];
  const caps: any[] = (view && view.capabilities) || [];

  return (
    <>
      <PanelHead
        title="PAP 跨产品调度"
        note="PAP v1 签名信封 · 能力注册表 · 派发与回调（docs/PAP-PROTOCOL-V1.md）"
      />

      <Section title="注册 / 心跳" note="最近一次注册就是心跳；endpoint 必须 https（私有网络可用 http）">
        <div className="grid2">
          <Field label="agent_id" hint="小写字母数字与 . _ -，最长 64">
            <TInput mono value={agentId} placeholder="mac-node-1" onChange={(e) => setAgentId(e.target.value)} />
          </Field>
          <Field label="产品">
            <TSelect label="产品" value={product} onChange={setProduct} options={PRODUCTS} />
          </Field>
          <Field label="Ed25519 公钥" hint="32 字节 raw 的 base64url，无填充">
            <TInput mono value={publicKey} placeholder="A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg" onChange={(e) => setPublicKey(e.target.value)} />
          </Field>
          <Field label="能力清单" hint="点分小写：<产品>.<域>.<动作>，逗号分隔">
            <TInput mono value={capabilities} placeholder="mac-node.llm.inference" onChange={(e) => setCapabilities(e.target.value)} />
          </Field>
          <Field label="任务接收 endpoint">
            <TInput mono value={endpoint} placeholder="https://mac-node.example/pap/task" onChange={(e) => setEndpoint(e.target.value)} />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={register}>
            注册 / 心跳
          </Button>
          <Button onClick={heartbeatOnly}>仅心跳（agent_id）</Button>
          <Button onClick={loadView}>刷新能力视图</Button>
        </div>
      </Section>

      <Section title="能力视图" note="健康度由心跳推导；熔断在连续 3 次投递失败后打开，下一次心跳关闭">
        {error ? <ErrorNote error={error} /> : null}
        {view !== null && (
          <Table
            rows={agents}
            empty="（还没有注册任何 agent）"
            cols={[
              { label: "agent", render: (a) => <span className="mono">{a.agent_id}</span> },
              { label: "产品", render: (a) => <Chip>{a.product}</Chip> },
              {
                label: "能力",
                render: (a) => <span className="row">{(a.capabilities || []).map((c: string) => <Chip key={c}>{c}</Chip>)}</span>,
              },
              { label: "健康", render: (a) => <Chip tone={a.health === "healthy" ? "g" : a.health === "degraded" ? "w" : "b"}>{a.health}</Chip> },
              { label: "熔断", render: (a) => <Chip tone={a.circuit === "open" ? "w" : "g"}>{a.circuit}</Chip> },
              { label: "活跃任务", render: (a) => String(a.active_tasks ?? 0) },
              { label: "心跳", render: (a) => ago(a.last_heartbeat_ms) },
              { label: "指纹", render: (a) => <span className="mono">{a.public_key_fingerprint}</span> },
            ]}
          />
        )}
        {caps.length > 0 && (
          <Table
            rows={caps}
            empty=""
            cols={[
              { label: "能力", render: (c) => <span className="mono">{c.capability}</span> },
              {
                label: "可派发 agent",
                render: (c) =>
                  (c.dispatchable_agents || []).length
                    ? (c.dispatchable_agents || []).map((id: string) => <Chip key={id} tone="g">{id}</Chip>)
                    : <Chip tone="w">无</Chip>,
              },
              { label: "全部 agent", render: (c) => (c.agents || []).join(", ") || "—" },
            ]}
          />
        )}
      </Section>

      <Section title="派发签名信封" note="粘贴完整的 PAP v1 信封 JSON；签名在网关侧对 source_product 的注册公钥验证">
        <Field label="信封 JSON">
          <TextArea rows={10} value={envelope} placeholder={pretty({
            pap_version: "1.0",
            task_id: "demo_task_0001",
            source_product: "bot-studio",
            target_capability: "mac-node.llm.inference",
            payload: { model: "popopx-small", max_tokens: 64 },
            issued_at: 0,
            expires_at: 0,
            nonce: "demo_nonce_0000001",
            signature: "…",
          })} onChange={(e) => setEnvelope(e.target.value)} />
        </Field>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={dispatch}>
            派发
          </Button>
        </div>
      </Section>

      <Section title="任务查询与回调" note="任务状态含超时回退：到期未回的任务在读取时翻为 timed_out">
        <div className="grid2">
          <Field label="task_id">
            <TInput mono value={taskId} placeholder="demo_task_0001" onChange={(e) => setTaskId(e.target.value)} />
          </Field>
          <Field label="回调信封 JSON" hint="source_product 必须是目标任务 agent 的产品，target_capability 固定 pap.callback">
            <TextArea rows={6} value={callback} placeholder={pretty({
              status: "succeeded",
              result: { text: "ok" },
            })} onChange={(e) => setCallback(e.target.value)} />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button onClick={lookup}>查询任务</Button>
          <Button variant="filled" onClick={sendCallback}>
            提交回调
          </Button>
        </div>
      </Section>

      <Section
        title="拉取队列（pull）"
        note="NAT 后的 agent 用租约取任务：租约 60 秒有效、以信封到期为上限；回执必须携带同一 lease_id"
      >
        <div className="grid2">
          <Field label="agent_id" hint="留空则用上方注册表单里的 agent_id">
            <TInput mono value={leaseAgent} placeholder="mac-node-1" onChange={(e) => setLeaseAgent(e.target.value)} />
          </Field>
          <Field label="lease_id" hint="领取后自动填入；也可手工粘贴">
            <TInput mono value={ackLease} placeholder="pls_…" onChange={(e) => setAckLease(e.target.value)} />
          </Field>
        </div>
        <Field label="回执 JSON" hint="status 为 succeeded 或 failed；result/error 会原样记录">
          <TextArea rows={5} value={ackBody} placeholder={pretty({ status: "succeeded", result: { text: "ok" } })} onChange={(e) => setAckBody(e.target.value)} />
        </Field>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={lease}>
            领取任务
          </Button>
          <Button onClick={acknowledge}>提交回执</Button>
        </div>
      </Section>

      <Section
        title="agent 凭据（root）"
        note="pxag_ 令牌按 pap:* 范围授权，只存 SHA-256 哈希；吊销立即生效，令牌明文只在签发响应里出现一次"
      >
        <div className="grid2">
          <Field label="agent_id" hint="凭据只能用于该 agent 自己的路由">
            <TInput mono value={credAgent} placeholder="mac-node-1" onChange={(e) => setCredAgent(e.target.value)} />
          </Field>
          <Field label="label">
            <TInput value={credLabel} placeholder="node client" onChange={(e) => setCredLabel(e.target.value)} />
          </Field>
          <Field label="范围" hint="pap:register pap:heartbeat pap:dispatch pap:callback pap:status pap:lease">
            <TInput mono value={credScopes} onChange={(e) => setCredScopes(e.target.value)} />
          </Field>
          <Field label="credential_id">
            <TInput mono value={credId} placeholder="agc_…" onChange={(e) => setCredId(e.target.value)} />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={mintCredential}>
            签发凭据
          </Button>
          <Button onClick={loadCredentials}>刷新凭据列表</Button>
          <Button onClick={loadCredentialAudit}>查看审计</Button>
          <Button
            className="danger"
            onClick={() => {
              if (!window.confirm("确认吊销该凭据？使用它的 agent 会立即收到 401。")) return;
              revokeCredential();
            }}
          >
            吊销
          </Button>
        </div>
        {creds !== null && (
          <Table
            rows={creds}
            empty="（没有凭据）"
            cols={[
              { label: "credential_id", render: (c) => <span className="mono">{c.credential_id}</span> },
              { label: "agent", render: (c) => <span className="mono">{c.agent_id}</span> },
              { label: "前缀", render: (c) => <span className="mono">{c.token_prefix}</span> },
              { label: "范围", render: (c) => <span className="row">{(c.scopes || []).map((s: string) => <Chip key={s}>{s}</Chip>)}</span> },
              { label: "状态", render: (c) => <Chip tone={c.status === "active" ? "g" : "w"}>{c.status}</Chip> },
              { label: "最近使用", render: (c) => ago(c.last_used_ms) },
            ]}
          />
        )}
        {credAudit !== null && (
          <Table
            rows={credAudit}
            empty="（还没有审计记录）"
            cols={[
              { label: "时间", render: (a) => ago(a.ts_ms) },
              { label: "动作", render: (a) => <Chip tone={a.action === "auth" ? "w" : "b"}>{a.action}</Chip> },
              { label: "agent", render: (a) => <span className="mono">{a.agent_id}</span> },
              { label: "credential", render: (a) => <span className="mono">{a.credential_id}</span> },
              { label: "操作者", render: (a) => a.actor || "—" },
              { label: "详情", render: (a) => <span className="mono">{pretty(a.detail)}</span> },
            ]}
          />
        )}
      </Section>

      {out.map((item, i) => (
        <ResultBox key={i} title={item.title} payload={item.payload} />
      ))}
    </>
  );
}
