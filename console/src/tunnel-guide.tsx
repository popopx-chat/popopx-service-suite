import { useState } from "react";
import { Button } from "glisse";

export type GuideLang = "zh" | "en";

const G: Record<string, { zh: string; en: string }> = {
  copy: { zh: "复制", en: "Copy" },
  copied: { zh: "已复制", en: "Copied" },
  builtinHint: {
    zh: "当前服务仅监听 127.0.0.1:{port} 本地回环，所有外部流量均经 Cloudflare 加密出站隧道进入，且网关会自动剥离访问者 IP 头——无需部署 popopx-chat-cli，即可兼顾完整商城 / 预约 / 文章 H5 与双向 IP 隐身。",
    en: "This gateway listens on 127.0.0.1:{port} (loopback) only; every external request arrives through Cloudflare's outbound encrypted tunnel, and the gateway strips visitor IP headers automatically — no popopx-chat-cli needed, with the full storefront / booking / article H5 surface and two-way IP invisibility preserved.",
  },
  quickTitle: { zh: "快速隧道（临时域名，试用）", en: "Quick tunnel (temporary hostname, trial)" },
  quickNote: {
    zh: "无需域名和账号。命令运行后终端会打印一个 https://<随机名>.trycloudflare.com 地址，把它填到上方的隧道域名（或在首次启动后写回 .env）。",
    en: "No domain or account needed. The command prints a https://<random>.trycloudflare.com address — paste it into the tunnel hostname field above (or write it back into .env after first boot).",
  },
  macLinux: { zh: "macOS / Linux", en: "macOS / Linux" },
  windows: { zh: "Windows", en: "Windows" },
  quickCaveat: {
    zh: "临时地址每次重启都会变化，仅适合试用；长期使用请按下方固定域名步骤②配置。",
    en: "The temporary address changes on every restart — trial only. For production use the fixed-hostname steps in ② below.",
  },
  namedTitle: { zh: "② 固定域名隧道（Cloudflare Zero Trust）", en: "② Fixed hostname tunnel (Cloudflare Zero Trust)" },
  step1: {
    zh: "登录 Cloudflare Zero Trust 控制台 → Networks → Tunnels → Create a tunnel → 选择 Cloudflared → 命名为例如 popopx-store。",
    en: "Open the Cloudflare Zero Trust console → Networks → Tunnels → Create a tunnel → choose Cloudflared → name it e.g. popopx-store.",
  },
  step2: {
    zh: "在「Install and run a connector」中选择操作系统，复制带 --token 的安装命令并在本机运行。隧道是出站连接：无需在路由器或防火墙开放任何入站端口。",
    en: "Under “Install and run a connector”, pick the OS, copy the --token install command and run it on this host. The tunnel dials outbound — no inbound port on the router or firewall.",
  },
  step3: {
    zh: "在 Public Hostname 中添加：Subdomain / Domain 例如 shop.yourdomain.com，Service Type 选 HTTP，URL 填 127.0.0.1:{port}。",
    en: "Add a Public Hostname: Subdomain/Domain e.g. shop.yourdomain.com, Service Type HTTP, URL 127.0.0.1:{port}.",
  },
  step4: {
    zh: "把该固定域名填入上方的隧道域名，保持「零 IP 留存隐私模式（POPOPX_PRIVACY_NO_IP_LOG=true）」开启，保存并启用。",
    en: "Paste the fixed hostname into the tunnel hostname field above, keep “Zero-IP-Retention privacy mode (POPOPX_PRIVACY_NO_IP_LOG=true)” on, then save and enable.",
  },
  dashLink: {
    zh: "打开 Cloudflare Zero Trust 控制台（one.dash.cloudflare.com）",
    en: "Open the Cloudflare Zero Trust console (one.dash.cloudflare.com)",
  },
};

function g(key: string, lang: GuideLang): string {
  const entry = G[key];
  return entry ? entry[lang] : key;
}

const codeStyle = {
  fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
  wordBreak: "break-all" as const,
  flex: "1 1 18rem",
  background: "rgba(127,127,127,.12)",
  padding: "6px 8px",
  borderRadius: 8,
};

function CommandRow({ text, lang }: { text: string; lang: GuideLang }) {
  const [copied, setCopied] = useState(false);
  function copy() {
    navigator.clipboard?.writeText(text).then(
      () => {
        setCopied(true);
        window.setTimeout(() => setCopied(false), 1500);
      },
      () => setCopied(false),
    );
  }
  return (
    <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
      <code style={codeStyle}>{text}</code>
      <Button size="sm" onClick={copy}>
        {copied ? g("copied", lang) : g("copy", lang)}
      </Button>
    </div>
  );
}

/** Cloudflare Tunnel setup, embedded both in /setup and the console settings panel. */
export function TunnelGuide({ lang, port }: { lang: GuideLang; port: number }) {
  const quickMac = `cloudflared tunnel --url http://127.0.0.1:${port}`;
  const quickWin = `cloudflared.exe tunnel --url http://127.0.0.1:${port}`;
  const runToken = "cloudflared tunnel run --token <YOUR_TUNNEL_TOKEN>";
  return (
    <div style={{ display: "grid", gap: 10 }}>
      <p className="field-hint" style={{ margin: 0 }}>
        {g("builtinHint", lang).replace("{port}", String(port))}
      </p>
      <h5 style={{ margin: 0 }}>① {g("quickTitle", lang)}</h5>
      <p className="field-hint" style={{ margin: 0 }}>
        {g("quickNote", lang)}
      </p>
      <div className="field">
        <span className="field-label">{g("macLinux", lang)}</span>
        <CommandRow text={quickMac} lang={lang} />
      </div>
      <div className="field">
        <span className="field-label">{g("windows", lang)}</span>
        <CommandRow text={quickWin} lang={lang} />
      </div>
      <p className="field-hint" style={{ margin: 0 }}>
        {g("quickCaveat", lang)}
      </p>
      <h5 style={{ margin: 0 }}>{g("namedTitle", lang)}</h5>
      <ol style={{ margin: 0, paddingLeft: "1.2rem", display: "grid", gap: 8 }}>
        <li>{g("step1", lang)}</li>
        <li>
          {g("step2", lang)}
          <div style={{ marginTop: 6 }}>
            <CommandRow text={runToken} lang={lang} />
          </div>
        </li>
        <li>{g("step3", lang).replace("{port}", String(port))}</li>
        <li>{g("step4", lang)}</li>
      </ol>
      <p style={{ margin: 0 }}>
        <a href="https://one.dash.cloudflare.com/" target="_blank" rel="noreferrer">
          {g("dashLink", lang)}
        </a>
      </p>
    </div>
  );
}
