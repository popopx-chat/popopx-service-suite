import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { Check, TargetsBox, TInput, TSelect } from "../controls";
import { ago, dump, lab, localDate, short } from "../format";
import type { Targets } from "../models";
import { pluginHeader } from "../plugin-header";
import { useConsole } from "../store";
import { apiSpec } from "../tables";
import {
  Chip,
  CodeBlock,
  CopyButton,
  ErrorNote,
  Field,
  KV,
  PanelHead,
  ResultBox,
  Section,
  Table,
  TextArea,
} from "../ui";

const ALERT_SEVERITY = ["silent", "debug", "info", "warning", "critical"];
const ALERT_STATUS = ["firing", "acknowledged", "resolved"];

type Tone = "g" | "w" | "b" | "i" | "";

function severityTone(severity: string): Tone {
  return severity === "critical" ? "b" : severity === "warning" ? "w" : "";
}

function statusTone(status: string): Tone {
  return status === "firing" ? "w" : status === "resolved" ? "g" : "i";
}

function parseJsonField(v: unknown, fallback: any) {
  if (v === null || v === undefined || v === "") return fallback;
  if (typeof v === "object") return v;
  try {
    return JSON.parse(String(v));
  } catch {
    return fallback === undefined ? String(v) : fallback;
  }
}

interface OutEntry {
  title: string;
  payload: unknown;
}

export function AlertsPanel() {
  const { state, toast } = useConsole();

  const [webhookToken, setWebhookToken] = useState(() => {
    try {
      return sessionStorage.getItem("popopx.alert.token") || "";
    } catch {
      return "";
    }
  });
  const [sample, setSample] = useState(() =>
    dump({
      alerts: [
        {
          status: "firing",
          labels: { alertname: "磁盘水位", severity: "warning", instance: "db-01" },
          annotations: { summary: "/data 使用率 92%" },
          startsAt: new Date(Date.now() - 60000).toISOString(),
        },
      ],
    }),
  );
  const [webhookOut, setWebhookOut] = useState<OutEntry[]>([]);

  const [targets, setTargets] = useState<Targets>({ contact_ids: [] });
  const [appendMode, setAppendMode] = useState(false);
  const [currentTargets, setCurrentTargets] = useState<any[]>([]);
  const [targetWarnings, setTargetWarnings] = useState<string[]>([]);
  const [targetsError, setTargetsError] = useState<unknown>(null);
  const [targetsOut, setTargetsOut] = useState<OutEntry[]>([]);

  const [fStatus, setFStatus] = useState("");
  const [fSev, setFSev] = useState("");
  const [fLim, setFLim] = useState("30");
  const [alerts, setAlerts] = useState<any[] | null>(null);
  const [alertCount, setAlertCount] = useState<unknown>(null);
  const [listError, setListError] = useState<unknown>(null);
  const [listOut, setListOut] = useState<OutEntry[]>([]);

  const [detail, setDetail] = useState<any>(null);
  const [detailOut, setDetailOut] = useState<OutEntry[]>([]);

  function curlTemplate(): string {
    const url = window.location.origin + apiSpec("alertWebhook")[1];
    return [
      "curl -sS -X POST " + JSON.stringify(url),
      "  -H 'content-type: application/json'",
      "  -H 'X-Popopx-Alert-Token: <POPOPX_ALERT_WEBHOOK_TOKEN>'",
      "  -d '" + sample.replace(/'/g, "'\\''") + "'",
    ].join(" \\\n");
  }

  function fixTimestamps() {
    let obj: any;
    try {
      obj = JSON.parse(sample);
    } catch (e) {
      toast("示例不是合法 JSON：" + errorMessage(e), "bad");
      return;
    }
    (obj.alerts || []).forEach((a: any) => {
      a.startsAt = new Date().toISOString();
    });
    setSample(dump(obj));
    toast("已刷新 startsAt", "good");
  }

  async function deliverWebhook() {
    if (!webhookToken.trim()) {
      toast("需要 Webhook 令牌才能模拟外部系统", "bad");
      return;
    }
    let obj: any;
    try {
      obj = JSON.parse(sample);
    } catch (e) {
      toast("示例不是合法 JSON：" + errorMessage(e), "bad");
      return;
    }
    try {
      const r = await call("alertWebhook", {
        body: obj,
        headers: {
          "X-Popopx-Alert-Token": webhookToken.trim(),
          authorization: "Bearer " + webhookToken.trim(),
        },
      });
      setWebhookOut((rows) => [...rows, { title: "已投递", payload: r }]);
      await refreshList();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function refreshTargets() {
    try {
      const r = await call("alertTargets");
      setCurrentTargets(r.targets || []);
      setTargetWarnings(r.warnings || []);
      setTargetsError(null);
      return r;
    } catch (e) {
      setTargetsError(e);
      return null;
    }
  }

  async function saveTargets() {
    if (!window.confirm(appendMode ? "追加到现有列表。确认？" : "将替换整个列表（含从 API 建立的订阅）。确认？")) {
      return;
    }
    try {
      const r = await call("alertTargetsSet", {
        body: { contact_ids: targets.contact_ids || [], append: appendMode },
      });
      setTargetsOut((rows) => [...rows, { title: "接收人", payload: r }]);
      await refreshTargets();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function removeTargets() {
    const ids = targets.contact_ids || [];
    if (
      !window.confirm(
        ids.length ? "移除所选 " + ids.length + " 人。确认？" : "未选择任何联系人：这将清空整个列表！确认清空？",
      )
    ) {
      return;
    }
    try {
      const r = await call("alertTargetsDel", { body: { contact_ids: ids } });
      setTargetsOut((rows) => [...rows, { title: "已移除", payload: r }]);
      await refreshTargets();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function refreshList() {
    const q: Record<string, unknown> = { limit: Number(fLim) || 30 };
    if (fStatus) q.status = fStatus;
    if (fSev) q.severity = fSev;
    try {
      const r = await call("alertList", { query: q });
      setAlerts(r.alerts || r.items || []);
      setAlertCount(r.count === undefined ? null : r.count);
      setListError(null);
      return r;
    } catch (e) {
      setAlerts([]);
      setAlertCount(null);
      setListError(e);
      return null;
    }
  }

  async function show(alertId: string) {
    try {
      const r = await call("alertGet", { params: { alert_id: alertId } });
      setDetail(r);
      setDetailOut([]);
      return r;
    } catch (e) {
      toast(errorMessage(e), "bad");
      return null;
    }
  }

  async function act(a: any) {
    try {
      if (a.status === "firing") {
        const r = await call("alertAck", { params: { alert_id: a.alert_id }, body: {} });
        setListOut((rows) => [...rows, { title: "已确认 " + short(a.alert_id, 10, 4), payload: r }]);
      } else {
        const r = await call("alertResolve", { params: { alert_id: a.alert_id }, body: {} });
        setListOut((rows) => [...rows, { title: "已解决 " + short(a.alert_id, 10, 4), payload: r }]);
      }
      await refreshList();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function ackDetail(alertId: string) {
    try {
      const r = await call("alertAck", { params: { alert_id: alertId }, body: {} });
      setDetailOut((rows) => [...rows, { title: "已确认", payload: r }]);
      await show(alertId);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function resolveDetail(alertId: string) {
    try {
      const r = await call("alertResolve", { params: { alert_id: alertId }, body: {} });
      setDetailOut((rows) => [...rows, { title: "已解决", payload: r }]);
      await show(alertId);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  useEffect(() => {
    refreshList();
    refreshTargets();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const a = (detail && detail.alert) || {};
  const card = (detail && detail.card) || {};
  const cardMap = (detail && detail.cards) || {};
  const labels = parseJsonField(a.labels_json || a.labels, {}) || {};
  const labelKeys = Object.keys(labels);
  const cardIds = Object.keys(cardMap);
  const timeline = [a.firing_at_ms ? localDate(a.firing_at_ms) : null, a.ack_at_ms ? localDate(a.ack_at_ms) : null, a.resolved_at_ms ? localDate(a.resolved_at_ms) : null]
    .filter(Boolean)
    .join(" / ");

  return (
    <>
      <PanelHead title="告警运营" note="Webhook 接入 · 接收人 · 告警列表 · 详情" />
      {pluginHeader("alerts", "alertsStatus")}

      <Section title="接入告警" note="POST /webhook：Alertmanager 格式，公开路径但需要独立令牌">
        <Field label="Webhook 令牌" hint="只保存在本浏览器会话；未填写则只能复制 curl 模板">
          <TInput
            mono
            type="password"
            placeholder="POPOPX_ALERT_WEBHOOK_TOKEN"
            value={webhookToken}
            onChange={(e) => {
              setWebhookToken(e.target.value);
              try {
                sessionStorage.setItem("popopx.alert.token", e.target.value.trim());
              } catch {
                /* 隐私模式：仅本次内存 */
              }
            }}
          />
        </Field>
        <div className="row">
          <CopyButton value={curlTemplate()} label="复制 curl" />
          <Button size="sm" onClick={fixTimestamps}>
            修正示例时间戳
          </Button>
          <Button size="sm" variant="filled" onClick={deliverWebhook}>
            由控制台投递
          </Button>
        </div>
        <Field label="Alertmanager 载荷（≤256 KiB、≤50 条）">
          <TextArea rows={10} value={sample} onChange={(e) => setSample(e.target.value)} />
        </Field>
        {webhookOut.map((entry, i) => (
          <ResultBox key={i} title={entry.title} payload={entry.payload} />
        ))}
        <p className="hint">响应恒为 200，逐条结果在 results/counts 里；这是为了不让 Alertmanager 因 4xx 反复重试。</p>
      </Section>

      <Section title="接收人" note="写入 settings 的 alert_ops.targets，与网关管理令牌无关">
        <TargetsBox value={targets} onChange={setTargets} explicit />
        <div className="row" style={{ marginTop: 10 }}>
          <Check label="追加而不是替换" checked={appendMode} onChange={setAppendMode} />
          <Button variant="filled" onClick={saveTargets}>
            保存接收人
          </Button>
          <Button className="danger" onClick={removeTargets}>
            移除所选
          </Button>
          <Button onClick={refreshTargets}>读取</Button>
        </div>
        <h4 className="sub">当前列表</h4>
        <div className="row">
          {!currentTargets.length && !targetsError && (
            <span className="empty">（没有接收人：新告警不会投递卡片）</span>
          )}
          {currentTargets.map((id) => {
            const c = state.contacts.find((x) => String(x.contact_id) === String(id));
            return (
              <Chip key={String(id)} tone={c && c.revoked ? "w" : ""}>
                {"#" + id + (c ? " " + (c.local_display_name || c.display_name || "") : "")}
              </Chip>
            );
          })}
          {targetWarnings.length > 0 && <span className="warnline">{targetWarnings.join("；")}</span>}
        </div>
        {targetsError ? <ErrorNote error={targetsError} /> : null}
        {targetsOut.map((entry, i) => (
          <ResultBox key={i} title={entry.title} payload={entry.payload} />
        ))}
      </Section>

      <Section
        title="告警"
        note="确认与解决各自扣 alert 计量一次；重复提交同一动作不再扣费"
        actions={
          <>
            <TSelect
              label="状态"
              value={fStatus}
              onChange={setFStatus}
              options={[["", "全部状态"], ...ALERT_STATUS.map((s): [string, string] => [s, lab("alert_status", s)])]}
            />
            <TSelect
              label="级别"
              value={fSev}
              onChange={setFSev}
              options={[
                ["", "全部级别"],
                ...ALERT_SEVERITY.map((s): [string, string] => [s, lab("alert_severity", s) + " (" + s + ")"]),
              ]}
            />
            <TSelect
              label="条数"
              value={fLim}
              onChange={setFLim}
              options={[
                ["30", "30 条"],
                ["100", "100 条"],
                ["200", "200 条"],
              ]}
            />
            <Button size="sm" variant="filled" onClick={refreshList}>
              查询
            </Button>
          </>
        }
      >
        <p className="hint">本接口返回告警历史，不是插件规格</p>
        {listOut.map((entry, i) => (
          <ResultBox key={i} title={entry.title} payload={entry.payload} />
        ))}
        {listError ? <ErrorNote error={listError} /> : null}
        {alerts !== null && !listError && (
          <>
            <Table
              rows={alerts}
              empty="（没有告警）"
              cols={[
                {
                  label: "级别",
                  render: (row) => <Chip tone={severityTone(row.severity)}>{lab("alert_severity", row.severity)}</Chip>,
                },
                {
                  label: "状态",
                  render: (row) => <Chip tone={statusTone(row.status)}>{lab("alert_status", row.status)}</Chip>,
                },
                {
                  label: "标题",
                  render: (row) => (
                    <a
                      href="#"
                      onClick={(e) => {
                        e.preventDefault();
                        show(row.alert_id);
                      }}
                    >
                      {row.title || "（无标题）"}
                    </a>
                  ),
                },
                {
                  label: "fingerprint",
                  render: (row) => (
                    <span className="mono" title={row.fingerprint}>
                      {short(row.fingerprint, 10, 4)}
                    </span>
                  ),
                },
                { label: "来源", render: (row) => row.source || "—" },
                { label: "触发", render: (row) => ago(row.firing_at_ms) },
                { label: "确认", render: (row) => (row.ack_at_ms ? ago(row.ack_at_ms) : "—") },
                { label: "卡片", render: (row) => (row.card_id ? <Chip tone="g">有</Chip> : <Chip tone="w">无</Chip>) },
                {
                  label: "操作",
                  render: (row) => (
                    <div className="row">
                      {!row.terminal && (
                        <Button size="sm" onClick={() => act(row)}>
                          {row.status === "firing" ? "确认" : "解决"}
                        </Button>
                      )}
                      <Button size="sm" onClick={() => show(row.alert_id)}>
                        详情
                      </Button>
                    </div>
                  ),
                },
              ]}
            />
            {alertCount !== null && <p className="hint">共 {String(alertCount)} 条</p>}
          </>
        )}
      </Section>

      <Section title="详情" note="一条告警对应每位接收人一张卡">
        {!detail && <p className="hint">选择上表任一「详情」查看。</p>}
        {detail && (
          <>
            <KV
              pairs={[
                ["alert_id", <span className="mono">{a.alert_id}</span>],
                ["标题", a.title || "—"],
                ["摘要", a.summary || "—"],
                [
                  "级别 / 状态",
                  <div className="row">
                    <Chip tone={severityTone(a.severity)}>{lab("alert_severity", a.severity)}</Chip>
                    <Chip tone={statusTone(a.status)}>{lab("alert_status", a.status)}</Chip>
                  </div>,
                ],
                [
                  "labels",
                  labelKeys.length ? (
                    <div className="row">
                      {labelKeys.map((k) => (
                        <Chip key={k} tone="i">
                          {k + "=" + String(labels[k])}
                        </Chip>
                      ))}
                    </div>
                  ) : (
                    "—"
                  ),
                ],
                ["触发 / 确认 / 解决", timeline || "—"],
                ["确认人", a.ack_by_contact_id ? "#" + a.ack_by_contact_id : "—"],
                ["card_id", <span className="mono">{a.card_id || "—"}</span>],
                [
                  "每位接收人的卡",
                  cardIds.length ? (
                    <div className="row">
                      {cardIds.map((cid) => (
                        <Chip key={cid} tone="">
                          {"#" + cid + " → " + String(cardMap[cid]).slice(0, 10) + "…"}
                        </Chip>
                      ))}
                    </div>
                  ) : (
                    "—"
                  ),
                ],
              ]}
            />
            <div className="row">
              {a.status === "firing" && (
                <Button variant="filled" onClick={() => ackDetail(a.alert_id)}>
                  确认
                </Button>
              )}
              {a.status !== "resolved" && (
                <Button variant="filled" onClick={() => resolveDetail(a.alert_id)}>
                  解决
                </Button>
              )}
              {a.card_id && (
                <Button
                  onClick={() => {
                    window.location.hash = "#cards";
                  }}
                >
                  打开卡片历史
                </Button>
              )}
              <Button size="sm" onClick={() => setDetailOut((rows) => [...rows, { title: "alerts 行", payload: a }])}>
                原始告警行
              </Button>
            </div>
            {Object.keys(card).length > 0 && (
              <>
                <h4 className="sub">投递出去的卡片行（*_json 为存储原文）</h4>
                <CodeBlock value={card} />
              </>
            )}
            {detailOut.map((entry, i) => (
              <ResultBox key={i} title={entry.title} payload={entry.payload} />
            ))}
          </>
        )}
      </Section>
    </>
  );
}
