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

      {out.map((item, i) => (
        <ResultBox key={i} title={item.title} payload={item.payload} />
      ))}
    </>
  );
}
