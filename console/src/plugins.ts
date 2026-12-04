export interface PluginMeta {
  key: string;
  id: string;
  name: string;
  meter: string;
  prefix: string;
  defaultEnabled: boolean;
}

export const PLUGINS: PluginMeta[] = [
  { key: "ai", id: "ai_agent", name: "AI 客服", meter: "ai_message", prefix: "/api/v1/plugins/ai", defaultEnabled: true },
  { key: "alerts", id: "alert_ops", name: "告警运营", meter: "alert", prefix: "/api/v1/plugins/alerts", defaultEnabled: true },
  { key: "sso", id: "privacy_sso", name: "扫码免密登录", meter: "sso_login", prefix: "/api/v1/plugins/sso", defaultEnabled: true },
  { key: "polls", id: "polls", name: "投票", meter: "poll", prefix: "/api/v1/plugins/polls", defaultEnabled: true },
  { key: "web3", id: "web3_bridge", name: "链上回执监听", meter: "web3_event", prefix: "/api/v1/plugins/web3", defaultEnabled: false },
  { key: "workflow", id: "workflow_webhook", name: "Webhook 工作流桥接", meter: "workflow_event", prefix: "/api/v1/plugins/workflow", defaultEnabled: false },
  { key: "carddav", id: "carddav_connector", name: "CardDAV 通讯录", meter: "carddav_query", prefix: "/api/v1/plugins/carddav", defaultEnabled: false },
  { key: "caldav", id: "caldav_connector", name: "CalDAV 忙闲", meter: "caldav_query", prefix: "/api/v1/plugins/caldav", defaultEnabled: false },
  {
    key: "slackdiscord", id: "slack_discord", name: "Slack / Discord 出站桥接",
    meter: "slack_discord_event", prefix: "/api/v1/plugins/slackdiscord", defaultEnabled: false,
  },
];

export const PLUGIN_ENV: Record<string, string> = {
  ai: "POPOPX_PLUGIN_AI_AGENT",
  alerts: "POPOPX_PLUGIN_ALERT_OPS",
  sso: "POPOPX_PLUGIN_PRIVACY_SSO",
  polls: "POPOPX_PLUGIN_POLLS",
  web3: "POPOPX_PLUGIN_WEB3_BRIDGE",
  workflow: "POPOPX_PLUGIN_WORKFLOW_WEBHOOK",
  carddav: "POPOPX_PLUGIN_CARDDAV_CONNECTOR",
  caldav: "POPOPX_PLUGIN_CALDAV_CONNECTOR",
  slackdiscord: "POPOPX_PLUGIN_SLACK_DISCORD",
};

export const GATE_REASONS: Record<string, string> = {
  usable: "可用",
  disabled: "已关闭",
  credit_fused: "算力熔断",
  account_suspended: "账户停用",
  account_draft: "账户未激活（仅准入模式）",
  node_unreachable: "节点离线",
};

export interface PluginRow {
  plugin_id?: string;
  available?: boolean;
  error?: string;
  enabled?: boolean;
  gate?: { ok?: boolean; reason?: string; detail?: string; balance?: number };
}

export interface PluginFuse {
  mounted: boolean;
  usable: boolean;
  reason: string;
  label: string;
  detail: string;
  balance?: number;
  error: string;
}

export function pluginMeta(key: string): PluginMeta | null {
  return PLUGINS.find((p) => p.key === key) || null;
}

export function pluginRow(rows: PluginRow[] | undefined, key: string): PluginRow | null {
  const meta = pluginMeta(key);
  if (!meta) return null;
  return (rows || []).find((row) => row.plugin_id === meta.id) || null;
}

export function fuseOf(rows: PluginRow[] | undefined, key: string): PluginFuse {
  const row = pluginRow(rows, key);
  const gate = (row && row.gate) || {};
  return {
    mounted: !!(row && row.available),
    usable: !!gate.ok,
    reason: gate.reason || "",
    label: GATE_REASONS[gate.reason || ""] || gate.reason || "未知",
    detail: gate.detail || "",
    balance: gate.balance,
    error: (row && row.error) || "",
  };
}
