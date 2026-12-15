import { Button } from "glisse";
import { useEffect, useMemo, useState } from "react";
import { call, errorMessage } from "../api";
import { useConsole } from "../store";
import { Chip, ErrorNote, Field, PanelHead, Section, Table, TextArea } from "../ui";

interface FieldStatus {
  name: string;
  scope: string;
  source: string;
  configured: boolean;
  stored?: boolean;
  env_override?: boolean;
  error?: string;
  count?: number;
  node_count?: number;
  host_count?: number;
  fingerprints?: string[];
  placeholder?: boolean;
  usable?: boolean;
  explicit_empty?: boolean;
  apply?: { state?: string; detail?: string };
}

interface RuntimeStatus {
  ok?: boolean;
  vault?: { enabled?: boolean; available?: boolean; key_id?: string; error?: string };
  write_enabled?: boolean;
  server_only_keys?: string[];
  fields?: FieldStatus[];
  apply?: { state?: string; smp?: string; xftp?: string };
  recent?: { ts_ms: number; actor: string; action: string; name: string }[];
}

const SECRET_FIELDS: { name: string; label: string; note: string }[] = [
  { name: "PAYMENT_WEBHOOK_SECRET", label: "支付回调签名密钥", note: "Stripe/自有收银台 whsec；≥16 字节" },
  { name: "COMMERCE_WEBHOOK_SECRET", label: "电商回调签名密钥", note: "Shopify / WooCommerce webhook secret；≥16 字节" },
  { name: "BOOKING_WEBHOOK_URL", label: "预订商户 Webhook URL", note: "https；与下一项必须同时设置或同时清除" },
  { name: "BOOKING_WEBHOOK_SECRET", label: "预订商户 HMAC 密钥", note: "双向签名；≥16 字节" },
  { name: "CONNECTOR_ALLOWED_DOMAINS", label: "连接器白名单域名", note: "精确裸主机名，逗号分隔；不允许 scheme/端口/通配符" },
];

const ALERT_FIELDS: { name: string; label: string; note: string }[] = [
  { name: "ALERT_WEBHOOK_TOKEN", label: "告警 Webhook Token", note: "Grafana/Alertmanager 请求头令牌；≥8 字节" },
  { name: "ALERT_WEBHOOK_SECRET", label: "告警 HMAC 密钥", note: "时间戳签名；≥16 字节" },
  { name: "ALERT_MIN_SEVERITY", label: "最低告警级别", note: "debug | info | warning | critical（留空恢复默认 warning）" },
  { name: "ALERT_RESOLVE_KEYWORDS", label: "确认关键词", note: "逗号分隔，例如 确认,已处理,ack,resolve" },
];

const POOL_FIELDS: { name: string; label: string; note: string; protocol: string }[] = [
  {
    name: "NODE_SMP_SERVERS",
    label: "SMP 节点池",
    note: "空格分隔多个 smp://…；逗号分隔同一节点的备用主机",
    protocol: "smp",
  },
  {
    name: "NODE_XFTP_SERVERS",
    label: "XFTP 节点池",
    note: "空格分隔多个 xftp://…；逗号分隔同一节点的备用主机",
    protocol: "xftp",
  },
];

const SOURCE_LABEL: Record<string, string> = {
  env: "环境变量覆写",
  vault: "加密 Vault",
  preset: "编译期预置",
  default: "默认",
  none: "未配置",
};

const APPLY_LABEL: Record<string, string> = {
  unknown: "尚未尝试",
  applied: "已生效",
  pending: "等待节点",
  partial: "部分生效",
  failed: "失败",
  unsupported_protocol: "节点不支持该命令",
  unsupported_operator_managed: "operator 托管用户，拒绝修改",
  unsupported_no_servers: "用户无现有节点可替换",
  unsupported_active_user_mismatch: "活动用户不匹配",
  not_configured: "未由网关管理",
};

function tone(state: string | undefined): "g" | "w" | "b" | "" {
  if (state === "applied") return "g";
  if (state === "pending" || state === "partial") return "w";
  if (state === "failed" || String(state || "").startsWith("unsupported")) return "b";
  return "";
}

export function RuntimeConfigPanel() {
  const { toast } = useConsole();
  const [status, setStatus] = useState<RuntimeStatus | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  const byName = useMemo(() => {
    const map: Record<string, FieldStatus> = {};
    for (const item of status?.fields || []) map[item.name] = item;
    return map;
  }, [status]);

  async function load() {
    try {
      const r = await call("runtimeConfig");
      setStatus(r as RuntimeStatus);
      setError(null);
    } catch (e) {
      setError(e);
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function setValue(name: string, value: string) {
    setDraft((current) => ({ ...current, [name]: value }));
  }

  function clearField(name: string) {
    setDraft((current) => ({ ...current, [name]: "" }));
  }

  async function save() {
    const values: Record<string, string> = {};
    for (const [name, value] of Object.entries(draft)) {
      const text = String(value || "").trim();
      if (text) values[name] = text;
      else if (byName[name]?.stored) values[name] = "";
    }
    if (!Object.keys(values).length) {
      toast("没有需要保存的改动", "bad");
      return;
    }
    setBusy(true);
    try {
      const r = await call("runtimeConfigPut", { body: { values } });
      setStatus(r as RuntimeStatus);
      setDraft({});
      toast("已加密保存并刷新生效状态", "good");
    } catch (e) {
      toast(errorMessage(e), "bad");
    } finally {
      setBusy(false);
    }
  }

  const writing = !!status?.write_enabled;

  return (
    <>
      <PanelHead
        title="加密配置"
        note="只写不回显 · AES-256-GCM Vault 落盘 · 密钥类与节点地址保存后只显示状态、数量与脱敏指纹"
      />

      <Section
        title="Vault 状态"
        note={`环境变量文件独占的服务器密钥（绝不在本页出现）：${(status?.server_only_keys || []).join("、") || "读取中"}`}
        actions={
          <Button size="sm" loading={busy} onClick={load}>
            重新读取
          </Button>
        }
      >
        {error ? <ErrorNote error={error} /> : null}
        <div className="row">
          <Chip tone={writing ? "g" : "b"}>{writing ? "可写入" : "不可写入"}</Chip>
          {status?.vault?.key_id ? <span className="mono">key-id {status.vault.key_id}</span> : null}
          {status?.vault?.enabled ? null : <Chip tone="w">POPOPX_VAULT_KEY 未配置</Chip>}
          {status?.vault?.enabled && !status?.vault?.available ? (
            <Chip tone="w">cryptography 轮子未安装</Chip>
          ) : null}
        </div>
        {status?.vault?.error ? <p className="warnline">{status.vault.error}</p> : null}
        <p className="hint">
          写入必须配置 POPOPX_VAULT_KEY；未配置时后端拒绝把密钥以明文落盘。清空某个字段会删除对应 Vault 行，
          回落到服务器环境变量或默认值。所有保存动作记入 runtime_config_audit（不含值）。
        </p>
        {!writing ? <p className="warnline">当前网关不可写：保存按钮会被后端拒绝（503 / vault_disabled）。</p> : null}
      </Section>

      <Section title="商户与连接器" note="支付 / 电商 / 预订回调与文档白名单">
        <div className="grid2">
          {SECRET_FIELDS.map((item) => (
            <Field key={item.name} label={item.label} hint={item.note}>
              <div className="row">
                <input
                  className="input grow"
                  type={item.name === "BOOKING_WEBHOOK_URL" || item.name === "CONNECTOR_ALLOWED_DOMAINS" ? "text" : "password"}
                  autoComplete="new-password"
                  placeholder={byName[item.name]?.configured ? "已配置 · 输入新值覆盖" : "未配置 · 输入后保存"}
                  value={draft[item.name] ?? ""}
                  onChange={(e) => setValue(item.name, e.target.value)}
                />
                {byName[item.name]?.stored ? (
                  <Button size="sm" onClick={() => clearField(item.name)}>
                    清除
                  </Button>
                ) : null}
              </div>
              <span className="field-hint">
                {SOURCE_LABEL[byName[item.name]?.source || "none"]}
                {byName[item.name]?.count ? ` · ${byName[item.name]?.count} 项` : ""}
                {byName[item.name]?.error ? ` · ${byName[item.name]?.error}` : ""}
              </span>
            </Field>
          ))}
        </div>
      </Section>

      <Section title="运维告警" note="Grafana / Alertmanager 入站认证与分级">
        <div className="grid2">
          {ALERT_FIELDS.map((item) => (
            <Field key={item.name} label={item.label} hint={item.note}>
              <div className="row">
                <input
                  className="input grow"
                  type={item.name === "ALERT_WEBHOOK_TOKEN" || item.name === "ALERT_WEBHOOK_SECRET" ? "password" : "text"}
                  autoComplete="new-password"
                  placeholder={byName[item.name]?.configured ? "已配置 · 输入新值覆盖" : "未配置 · 输入后保存"}
                  value={draft[item.name] ?? ""}
                  onChange={(e) => setValue(item.name, e.target.value)}
                />
                {byName[item.name]?.stored ? (
                  <Button size="sm" onClick={() => clearField(item.name)}>
                    清除
                  </Button>
                ) : null}
              </div>
              <span className="field-hint">
                {SOURCE_LABEL[byName[item.name]?.source || "none"]}
                {byName[item.name]?.error ? ` · ${byName[item.name]?.error}` : ""}
              </span>
            </Field>
          ))}
        </div>
      </Section>

      <Section
        title="SMP / XFTP 节点池"
        note="生效优先级：环境变量显式覆写 > 加密 Vault > 编译期预置。保存后立即探测、写入并读回比对；失败不会回退到旧池"
      >
        <div className="grid2">
          {POOL_FIELDS.map((item) => {
            const field = byName[item.name];
            const fingerprints = field?.fingerprints || [];
            return (
              <div className="field" key={item.name}>
                <span className="field-label">{item.label}</span>
                <TextArea
                  rows={4}
                  className="mono"
                  placeholder="smp://<公钥>=@relay.example.com smp://<公钥>=@relay2.example.com"
                  value={draft[item.name] ?? ""}
                  onChange={(e) => setValue(item.name, e.target.value)}
                />
                <span className="field-hint">{item.note}</span>
                <div className="row" style={{ marginTop: 8, flexWrap: "wrap" }}>
                  <Chip tone={field?.usable ? "g" : field?.placeholder ? "w" : "b"}>
                    {SOURCE_LABEL[field?.source || "none"]}
                  </Chip>
                  {field?.placeholder ? <Chip tone="w">占位示例（不会生效）</Chip> : null}
                  {field?.explicit_empty ? <Chip tone="b">环境变量显式禁用</Chip> : null}
                  <span className="mono">
                    {field?.node_count || 0} 节点 · {field?.host_count || 0} 主机
                  </span>
                  {field?.apply ? (
                    <Chip tone={tone(field.apply.state)}>
                      {APPLY_LABEL[field.apply.state || "unknown"] || field.apply.state}
                    </Chip>
                  ) : null}
                  {field?.stored ? (
                    <Button size="sm" onClick={() => clearField(item.name)}>
                      清除 Vault
                    </Button>
                  ) : null}
                </div>
                {field?.error ? <p className="warnline">{field.error}</p> : null}
                {fingerprints.length ? (
                  <div className="field-hint mono">脱敏公钥指纹：{fingerprints.join(" · ")}</div>
                ) : null}
                {field?.apply?.detail ? <div className="field-hint">{field.apply.detail}</div> : null}
              </div>
            );
          })}
        </div>
        <p className="hint">
          节点返回 operator 托管、无现有服务器、活动用户不匹配或不识别 /smp|/xftp 时，状态会如实标为 unsupported_*，
          不会假装生效。完整 URI 只存在于服务进程内存与节点通信中，从不写入响应或日志。
        </p>
      </Section>

      <Section title="当前生效表" note="值一律不回显；env_override 表示服务器环境变量正在覆盖 Vault">
        <Table
          rows={status?.fields || []}
          empty="尚未读取到运行时配置状态"
          cols={[
            { label: "字段", render: (row: FieldStatus) => <span className="mono">{row.name}</span> },
            { label: "来源", render: (row: FieldStatus) => SOURCE_LABEL[row.source] || row.source },
            {
              label: "已配置",
              render: (row: FieldStatus) =>
                row.configured ? <Chip tone="g">是</Chip> : <Chip tone="b">否</Chip>,
            },
            {
              label: "Vault 行",
              render: (row: FieldStatus) => (row.stored ? <Chip tone="b">已加密存储</Chip> : "—"),
            },
            {
              label: "备注",
              render: (row: FieldStatus) => (
                <span className="hint">
                  {row.error || row.apply?.detail || (row.explicit_empty ? "环境变量显式置空" : "")}
                </span>
              ),
            },
          ]}
        />
      </Section>

      <Section title="最近写审计" note="只记录动作、字段与来源；不含任何值">
        <Table
          rows={status?.recent || []}
          empty="暂无审计记录"
          cols={[
            {
              label: "时间",
              render: (row: { ts_ms: number }) => new Date(row.ts_ms).toLocaleString(),
            },
            { label: "操作者", render: (row: { actor: string }) => row.actor },
            { label: "动作", render: (row: { action: string }) => row.action },
            { label: "字段", render: (row: { name: string }) => <span className="mono">{row.name}</span> },
          ]}
        />
      </Section>

      <div className="row" style={{ marginTop: 12 }}>
        <Button variant="filled" loading={busy} disabled={!writing} onClick={save}>
          加密保存全部改动
        </Button>
        <span className="hint">保存后立即刷新状态；节点池会执行探测 → 写入 → 读回比对。</span>
      </div>
    </>
  );
}
