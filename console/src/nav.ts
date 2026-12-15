export interface NavItem {
  k: string;
  n: string;
}

export interface NavGroup {
  grp: string;
  items: NavItem[];
}

export const NAV: NavGroup[] = [
  { grp: "概览", items: [{ k: "overview", n: "总览" }] },
  {
    grp: "账号与粉丝",
    items: [
      { k: "node", n: "服务号与节点" },
      { k: "contacts", n: "联系人" },
    ],
  },
  {
    grp: "内容与触达",
    items: [
      { k: "menu", n: "菜单编排" },
      { k: "cards", n: "卡片下发" },
      { k: "articles", n: "图文与 H5" },
      { k: "chatAuto", n: "通知与广播" },
    ],
  },
  { grp: "频道", items: [{ k: "channels", n: "频道与密钥轮换" }] },
  {
    grp: "开放生态",
    items: [
      { k: "catalog", n: "服务目录与计量" },
      { k: "store", n: "线上店铺与账本" },
      { k: "business", n: "商业套件与开店" },
      { k: "suite", n: "服务套件操作中心" },
      { k: "connectors", n: "商业连接器" },
      { k: "pap", n: "PAP 调度" },
    ],
  },
  {
    grp: "计费",
    items: [
      { k: "billing", n: "账户与流水" },
      { k: "vouchers", n: "算力激活码" },
    ],
  },
  {
    grp: "插件控制台",
    items: [
      { k: "ai", n: "AI 客服" },
      { k: "alerts", n: "告警运营" },
      { k: "sso", n: "免密登录" },
      { k: "polls", n: "投票" },
      { k: "web3", n: "Web3 桥" },
      { k: "workflows", n: "工作流与 DAV" },
    ],
  },
  {
    grp: "运维",
    items: [
      { k: "runtime", n: "隐私运行时" },
      { k: "outbox", n: "出站队列" },
      { k: "callbacks", n: "回调" },
      { k: "tokens", n: "API 令牌" },
      { k: "settings", n: "设置" },
      { k: "runtimeConfig", n: "加密配置" },
      { k: "diagnostics", n: "诊断" },
    ],
  },
];

export const NAV_TITLES: Record<string, string> = Object.fromEntries(
  NAV.flatMap((group) => group.items.map((item) => [item.k, item.n])),
);
