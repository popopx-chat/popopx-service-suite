import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { TInput, TSelect } from "../controls";
import { useConsole } from "../store";
import { Chip, ErrorNote, Field, PanelHead, ResultBox, Section, Table, TextArea } from "../ui";

interface ResultRow {
  title: string;
  payload: unknown;
}

export function RuntimePanel() {
  const { toast } = useConsole();

  /* —— 数据生命周期策略 —— */
  const [polId, setPolId] = useState("");
  const [polMode, setPolMode] = useState("ephemeral");
  const [polTtl, setPolTtl] = useState("");
  const [policies, setPolicies] = useState<any[] | null>(null);
  const [polError, setPolError] = useState<unknown>(null);
  const [polOut, setPolOut] = useState<ResultRow[]>([]);

  /* —— 擦除与过期清理 —— */
  const [erTask, setErTask] = useState("");
  const [erWs, setErWs] = useState("");
  const [eraseOut, setEraseOut] = useState<ResultRow[]>([]);

  /* —— 算力节点 —— */
  const [hbNode, setHbNode] = useState("");
  const [nodes, setNodes] = useState<any[] | null>(null);
  const [nodeError, setNodeError] = useState<unknown>(null);
  const [nodeOut, setNodeOut] = useState<ResultRow[]>([]);

  /* —— 分配与工作区清理 —— */
  const [apWs, setApWs] = useState("");
  const [apNode, setApNode] = useState("");
  const [apPolicy, setApPolicy] = useState("zero_retention");
  const [apCaps, setApCaps] = useState("");
  const [apTask, setApTask] = useState("");
  const [apToken, setApToken] = useState("");
  const [allocOut, setAllocOut] = useState<ResultRow[]>([]);

  function append(setter: (fn: (rows: ResultRow[]) => ResultRow[]) => void, title: string, payload: unknown) {
    setter((rows) => [...rows, { title, payload }]);
  }

  async function loadPolicies() {
    try {
      const r = await call("policies");
      setPolicies(r.policies || []);
      setPolError(null);
      return r;
    } catch (e) {
      setPolError(e);
      return null;
    }
  }

  async function loadNodes() {
    try {
      const r = await call("computeNodes");
      setNodes(r.nodes || []);
      setNodeError(null);
      return r;
    } catch (e) {
      setNodeError(e);
      return null;
    }
  }

  useEffect(() => {
    loadPolicies();
    loadNodes();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function savePolicy() {
    const body: any = { mode: polMode };
    if (polMode === "ephemeral" && polTtl) body.temporary_ttl_seconds = Number(polTtl);
    try {
      const r = await call("policyPut", { params: { policy_id: polId.trim() }, body });
      append(setPolOut, "策略已保存", r);
      await loadPolicies();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function erase(title: string, body: Record<string, unknown>) {
    try {
      const r = await call("lifecycleErase", { body });
      append(setEraseOut, title, r);
      await loadPolicies();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function heartbeat() {
    try {
      const r = await call("nodeHeartbeat", { params: { node_id: hbNode.trim() }, body: {} });
      append(setNodeOut, "心跳已记录", r);
      await loadNodes();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function mintApproval() {
    const caps = apCaps.split(/[\s,]+/).filter(Boolean);
    try {
      const r = await call("computeApprovalMint", {
        body: {
          task_id: apTask.trim(),
          capability: caps[0] || "cpu",
          workspace_id: apWs.trim(),
          node_id: apNode.trim(),
        },
      });
      setApToken(String(r.token || ""));
      append(setAllocOut, "审批令牌已签发（一次性，绑定 task/工作区/节点/能力）", r);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function allocate() {
    const body: any = {
      workspace_id: apWs.trim(),
      node_id: apNode.trim(),
      policy_id: apPolicy.trim() || "zero_retention",
      capabilities: apCaps.split(/[\s,]+/).filter(Boolean),
      task_id: apTask.trim(),
      approval_token: apToken.trim(),
    };
    try {
      const r = await call("computeAllocate", { body });
      setApToken("");
      append(setAllocOut, "分配结果", r);
      await loadNodes();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function cleanupWorkspace() {
    try {
      const r = await call("workspaceCleanup", { params: { workspace_id: apWs.trim() } });
      append(setAllocOut, "工作区已清理", r);
      await loadNodes();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  return (
    <>
      <PanelHead title="隐私运行时" note="零留存数据生命周期 · 擦除 · 算力节点与分配（默认拒绝）" />

      <Section
        title="数据生命周期策略"
        note="零留存：正文只在进程内存中直通，首次投递即擦除；临时：按 TTL 清理状态与附件；用户自持：网关不留副本"
      >
        <div className="grid2">
          <Field label="策略 id" hint="小写字母开头，可含数字/_/-">
            <TInput mono value={polId} placeholder="policy_id（如 scratch-24h）" onChange={(e) => setPolId(e.target.value)} />
          </Field>
          <Field label="模式" hint="内置策略的模式不可更改">
            <TSelect
              label="模式"
              value={polMode}
              onChange={setPolMode}
              options={[
                ["ephemeral", "ephemeral"],
                ["user_owned", "user_owned"],
                ["zero_retention", "zero_retention（仅内置 id）"],
              ]}
            />
          </Field>
          <Field label="TTL（秒）" hint="仅 ephemeral 使用，60–2592000">
            <TInput type="number" min={60} value={polTtl} placeholder="temporary_ttl_seconds" onChange={(e) => setPolTtl(e.target.value)} />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={savePolicy}>
            保存策略
          </Button>
          <Button onClick={loadPolicies}>重新读取策略</Button>
        </div>
        {polError ? <ErrorNote error={polError} /> : null}
        {policies !== null && (
          <Table
            rows={policies}
            empty="（还没有自定义策略）"
            cols={[
              { label: "policy_id", render: (p) => <span className="mono">{p.policy_id}</span> },
              { label: "模式", render: (p) => <Chip tone={p.builtin ? "" : "w"}>{p.mode}</Chip> },
              { label: "TTL", render: (p) => (p.temporary_ttl_seconds ? String(p.temporary_ttl_seconds) + " 秒" : "—") },
              { label: "内置", render: (p) => (p.builtin ? "是" : "否") },
            ]}
          />
        )}
        {polOut.map((item, i) => (
          <ResultBox key={i} title={item.title} payload={item.payload} />
        ))}
      </Section>

      <Section title="擦除与过期清理" note="擦除请求只提交 id 或 scope，正文从不经过这里">
        <div className="grid2">
          <Field label="按任务擦除" hint="内存缓冲、状态行、临时附件与任务行一并删除">
            <TInput mono value={erTask} placeholder="task_id" onChange={(e) => setErTask(e.target.value)} />
          </Field>
          <Field label="按工作区擦除" hint="该工作区名下所有生命周期行与内存缓冲">
            <TInput mono value={erWs} placeholder="workspace_id" onChange={(e) => setErWs(e.target.value)} />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button
            className="danger"
            onClick={() => {
              if (!window.confirm("确认擦除该任务？不可恢复。")) return;
              erase("擦除结果", { task_id: erTask.trim() });
            }}
          >
            擦除任务
          </Button>
          <Button
            className="danger"
            onClick={() => {
              if (!window.confirm("确认擦除该工作区？不可恢复。")) return;
              erase("擦除结果", { workspace_id: erWs.trim() });
            }}
          >
            擦除工作区
          </Button>
          <Button onClick={() => erase("过期清理", { scope: "expired" })}>清理全部过期</Button>
        </div>
        {eraseOut.map((item, i) => (
          <ResultBox key={i} title={item.title} payload={item.payload} />
        ))}
      </Section>

      <Section title="算力节点" note="健康度由心跳时间推导；未注册的节点默认拒绝">
        <div className="row">
          <Button onClick={loadNodes}>刷新节点</Button>
          <Button variant="filled" onClick={heartbeat}>
            发送心跳
          </Button>
          <span className="grow" />
          <TInput mono value={hbNode} placeholder="node_id" onChange={(e) => setHbNode(e.target.value)} />
        </div>
        {nodeError ? <ErrorNote error={nodeError} /> : null}
        {nodes !== null && (
          <Table
            rows={nodes}
            empty="（还没有注册节点）"
            cols={[
              { label: "node_id", render: (x) => <span className="mono">{x.node_id}</span> },
              { label: "类型", render: (x) => x.kind },
              {
                label: "健康",
                render: (x) => (
                  <Chip tone={x.health === "healthy" ? "g" : x.health === "degraded" ? "w" : "b"}>{x.health}</Chip>
                ),
              },
              {
                label: "心跳",
                render: (x) =>
                  x.heartbeat_age_ms === null || x.heartbeat_age_ms === undefined
                    ? "从未"
                    : String(Math.round(x.heartbeat_age_ms / 1000)) + " 秒前",
              },
              { label: "并发", render: (x) => String(x.active_allocations) + "/" + String(x.max_concurrent_tasks) },
              { label: "能力", render: (x) => (x.capability_tokens || []).join(" ") },
            ]}
          />
        )}
        {nodeOut.map((item, i) => (
          <ResultBox key={i} title={item.title} payload={item.payload} />
        ))}
      </Section>

      <Section title="分配与工作区清理" note="默认拒绝：策略、健康节点、已声明能力与一次性签名审批（绑定 task_id），缺一不可">
        <div className="grid2">
          <Field label="工作区">
            <TInput mono value={apWs} placeholder="workspace_id" onChange={(e) => setApWs(e.target.value)} />
          </Field>
          <Field label="节点">
            <TInput mono value={apNode} placeholder="node_id" onChange={(e) => setApNode(e.target.value)} />
          </Field>
          <Field label="策略">
            <TInput mono value={apPolicy} placeholder="policy_id（默认 zero_retention）" onChange={(e) => setApPolicy(e.target.value)} />
          </Field>
          <Field label="能力" hint="空格分隔；审批令牌覆盖其中的第一个能力">
            <TInput mono value={apCaps} placeholder="能力，空格分隔（如 gpu label:llm）" onChange={(e) => setApCaps(e.target.value)} />
          </Field>
          <Field label="task_id" hint="审批与分配绑定同一个 task_id">
            <TInput mono value={apTask} placeholder="compute_task_0001" onChange={(e) => setApTask(e.target.value)} />
          </Field>
        </div>
        <Field label="审批令牌" hint="由「签发审批令牌」生成；一次性，消费后立即失效">
          <TextArea rows={3} value={apToken} placeholder="pxca1.…" onChange={(e) => setApToken(e.target.value)} />
        </Field>
        <div className="row" style={{ marginTop: 10 }}>
          <Button onClick={mintApproval}>签发审批令牌</Button>
          <Button variant="filled" onClick={allocate}>
            申请分配
          </Button>
          <Button onClick={cleanupWorkspace}>清理工作区</Button>
        </div>
        {allocOut.map((item, i) => (
          <ResultBox key={i} title={item.title} payload={item.payload} />
        ))}
      </Section>
    </>
  );
}
