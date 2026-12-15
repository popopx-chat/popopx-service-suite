import { useEffect, useMemo, useState } from "react";
import { Button, Glass, Input } from "glisse";
import { ApiError, call, errorMessage, tokenSave } from "./api";
import { TunnelGuide } from "./tunnel-guide";

type Lang = "zh" | "en";

const T: Record<string, { zh: string; en: string }> = {
  title: { zh: "初始化向导", en: "Setup Wizard" },
  sub: {
    zh: "三步完成部署：安全认证 → 访问方式 → 可选集成。全部写入 0600 的 .env，随后自动进入控制台。",
    en: "Three steps: security → access mode → optional integrations. Everything is written to a 0600 .env, then the console opens.",
  },
  step1: { zh: "① 安全认证", en: "① Security" },
  step2: { zh: "② 访问方式", en: "② Access mode" },
  step3: { zh: "③ 可选集成与完成", en: "③ Integrations & finish" },
  codeLabel: { zh: "一次性 setup 码", en: "One-time setup code" },
  codeHint: {
    zh: "服务器启动时打印在终端（也存于 .setup-state.json，0600）。在本机 127.0.0.1 直接打开时可不填。",
    en: "Printed once in the server terminal (also stored 0600 in .setup-state.json). Not needed when opened directly on 127.0.0.1.",
  },
  tokenNote: {
    zh: "会为部署自动生成 256-bit 管理令牌（X-Admin-Token），在最后一步只显示一次并自动存入本会话。",
    en: "A 256-bit admin token (X-Admin-Token) will be generated for this deployment, shown once at the end, and stored in this session automatically.",
  },
  modePublic: { zh: "已有域名（HTTPS）", en: "Public domain (HTTPS)" },
  modePublicDesc: {
    zh: "手机通过 https 域名访问本服务。需要域名已解析到本机并配置证书（如 nginx + Let's Encrypt）。",
    en: "Phones reach this suite over an https domain. The domain must already resolve here and terminate TLS (nginx + Let's Encrypt, etc.).",
  },
  modeTunnel: { zh: "Cloudflare Tunnel", en: "Cloudflare Tunnel" },
  modeTunnelDesc: {
    zh: "没有公网入口时，用 cloudflared 打通道。命名隧道需要 token；快速隧道（trycloudflare）每次启动分配临时域名。",
    en: "No public ingress? Dial out with cloudflared. Named tunnels need a token; quick tunnels get a temporary trycloudflare hostname per boot.",
  },
  modeLan: { zh: "局域网直连", en: "LAN direct" },
  modeLanDesc: {
    zh: "同一 Wi-Fi 内的手机通过 http://<局域网 IP>:8787 访问。仅开发/店内试用，HMAC 走明文。",
    en: "Phones on the same Wi-Fi use http://<LAN IP>:8787. Development/in-store only — the HMAC travels in cleartext.",
  },
  publicUrlLabel: { zh: "公网 HTTPS 地址", en: "Public HTTPS origin" },
  publicUrlHint: { zh: "例如 https://service.example.com（不带路径）", en: "e.g. https://service.example.com (origin only)" },
  tunnelTypeLabel: { zh: "隧道类型", en: "Tunnel type" },
  tunnelNamed: { zh: "命名隧道（token）", en: "Named tunnel (token)" },
  tunnelQuick: { zh: "快速隧道（临时域名）", en: "Quick tunnel (temporary host)" },
  tunnelTokenLabel: { zh: "Tunnel token", en: "Tunnel token" },
  tunnelUrlLabel: { zh: "隧道绑定的 HTTPS 域名（可选）", en: "Tunnel HTTPS hostname (optional)" },
  tunnelUrlHint: {
    zh: "留空则以开发模式启动、基址回落到 http://127.0.0.1:<port>；把 trycloudflare 域名填回 .env 后再改这里。",
    en: "Leave empty to boot in development with the base at http://127.0.0.1:<port>; set it here once the hostname is known.",
  },
  lanLabel: { zh: "局域网地址", en: "LAN address" },
  lanMissing: {
    zh: "未检测到局域网地址（离线主机？），请改用域名或隧道。",
    en: "No LAN address detected (offline host?) — use a domain or tunnel instead.",
  },
  probes: { zh: "本机检测", en: "Host probes" },
  nodeProbeLabel: { zh: "消息节点状态", en: "Chat node status" },
  nodeProbeOn: { zh: "已连接", en: "connected" },
  nodeProbeOff: { zh: "未连接", en: "not connected" },
  nodeProbeHintOn: {
    zh: "本机节点在线：服务器主动推送、广播与机器人自动回复可即刻使用。",
    en: "The local node is online: server-initiated pushes, broadcasts and bot auto-replies work immediately.",
  },
  nodeProbeHintOff: {
    zh: "127.0.0.1:5225 无应答。install.sh 默认自动下载并在网关旁托管该节点；手动部署先运行 ./bin/popopx-chat-cli --chat-server-port 5225（systemd 用 install_ubuntu22.sh --with-node），再点「重新检测」。节点缺席时网关优雅降级：推送进入待发队列，节点连接后自动补发。",
    en: "Nothing answers on 127.0.0.1:5225. install.sh downloads and supervises this node by default; for manual installs run ./bin/popopx-chat-cli --chat-server-port 5225 (systemd: install_ubuntu22.sh --with-node), then Re-check. Without it the gateway degrades gracefully: pushes queue up and are delivered once the node connects.",
  },
  nodeProbeRecheck: { zh: "重新检测", en: "Re-check" },
  previewTitle: { zh: "顾客扫码入口预览", en: "Customer QR target preview" },
  previewNote: {
    zh: "商户二维码在本控制台「商户」面板生成；扫码终端将按这个基址回连（URI 携带 &gateway= 参数）。",
    en: "Merchant QR codes are minted from the console's merchants panel; scanning clients redeem against this base (the URI carries &gateway=).",
  },
  btcpayTitle: { zh: "BTCPay Server（可选）", en: "BTCPay Server (optional)" },
  btcpayNote: {
    zh: "填写后写入 POPOPX_BTCPAY_*，支付面板读取；留空则保持安全降级（不接入）。",
    en: "Filled values land in POPOPX_BTCPAY_* for the payment panel; empty keeps the safe no-store default.",
  },
  storeUrl: { zh: "商店地址", en: "Store URL" },
  storeId: { zh: "Store ID", en: "Store ID" },
  apiKey: { zh: "API Key", en: "API Key" },
  nodeTitle: { zh: "SimpleX 节点地址（可选）", en: "SimpleX node address (optional)" },
  nodeNote: {
    zh: "ws:// 或 wss://；远程节点在生产环境必须 wss://。留空沿用默认 ws://127.0.0.1:5225。",
    en: "ws:// or wss://; remote nodes must be wss:// in production. Empty keeps the default ws://127.0.0.1:5225.",
  },
  nodeLabel: { zh: "节点 WebSocket 地址", en: "Node WebSocket URL" },
  next: { zh: "下一步", en: "Next" },
  back: { zh: "上一步", en: "Back" },
  submit: { zh: "一键启用并进入控制台", en: "Enable & open console" },
  submitting: { zh: "正在写入配置…", en: "Writing configuration…" },
  doneTitle: { zh: "初始化完成", en: "Setup complete" },
  doneNote: {
    zh: "配置已写入。服务器正在同一进程内热切换为完整网关（约 1-2 秒），然后可进入控制台。",
    en: "Configuration written. The server is hot-switching to the full gateway in-process (~1-2 s), then the console is ready.",
  },
  adminTokenLabel: { zh: "管理令牌（只显示这一次）", en: "Admin token (shown once)" },
  adminTokenNote: {
    zh: "已自动存入本浏览器会话。请另存到密码管理器——服务器不再回显；丢失时从 .env 的 POPOPX_ADMIN_TOKEN 读取。",
    en: "Stored in this browser session. Save it in a password manager — the server never shows it again; the value lives in .env (POPOPX_ADMIN_TOKEN).",
  },
  copy: { zh: "复制", en: "Copy" },
  copied: { zh: "已复制", en: "Copied" },
  openConsole: { zh: "进入控制台", en: "Open console" },
  openLocal: { zh: "以本机地址进入", en: "Open on this host" },
  lockedTitle: { zh: "向导已完成", en: "Wizard already completed" },
  lockedNote: {
    zh: "这台部署的初始化早已完成（.setup-state.json 记录了完成位），但当前没有可用的 .env。请从 .env.bak-* 恢复，或删除 .setup-state.json 重新运行向导后重启。",
    en: "Setup completed earlier (.setup-state.json holds the completion bit) but no usable .env was found. Restore it from a .env.bak-* copy, or delete .setup-state.json and restart to re-run the wizard.",
  },
  restartHint: {
    zh: "若浏览器提示连接中断，请等待 2 秒后刷新——这是热切换时的正常现象。",
    en: "If the browser reports a dropped connection, wait 2 s and reload — the in-process hot switch does that once.",
  },
  backup: { zh: "旧环境文件备份", en: "Previous env backup" },
  mode: { zh: "访问方式", en: "Mode" },
  base: { zh: "公开基址", en: "Public base" },
  privacyTitle: { zh: "零 IP 留存隐私模式（推荐）", en: "Zero-IP-Retention privacy mode (recommended)" },
  privacyDesc: {
    zh: "网关于最外层抹除访问者来源 IP：客户端地址改写为 0.0.0.0，并剥离 X-Forwarded-For / CF-Connecting-IP 等全部 IP 头，商城、预约与文章 H5 均不受影响。关闭则保留传统 IP 记录。",
    en: "The gateway erases visitor source IPs at the outermost layer: the client address becomes 0.0.0.0 and every IP header (X-Forwarded-For, CF-Connecting-IP, …) is stripped. Storefront, booking and article H5 keep working. Off keeps legacy IP recording.",
  },
  privacyLabel: { zh: "隐私模式", en: "Privacy mode" },
  privacyOn: { zh: "已启用（零 IP 留存）", en: "Enabled (zero-IP retention)" },
  privacyOff: { zh: "已停用（保留 IP）", en: "Disabled (IPs kept)" },
  tunnelGuideTitle: { zh: "Cloudflare Tunnel 分步说明（零公网 IP 双向隐身）", en: "Cloudflare Tunnel step-by-step (zero public IP, both directions hidden)" },
};

function t(key: string, lang: Lang): string {
  const entry = T[key];
  return entry ? entry[lang] : key;
}

interface Status {
  ok?: boolean;
  setup_mode?: boolean;
  initialized?: boolean;
  completed_before?: boolean;
  token_required?: boolean;
  version?: string;
  listen?: { host?: string; port?: number };
  lan_ip?: string | null;
  probes?: { cloudflared?: boolean; nginx?: boolean; local_node?: boolean };
  privacy_no_ip_log?: boolean;
}

type Mode = "public_domain" | "tunnel" | "lan";

const inputStyle = { width: "100%" } as const;
const monoStyle = { fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace" } as const;

export function SetupWizard() {
  const [lang, setLang] = useState<Lang>("zh");
  const [status, setStatus] = useState<Status | null>(null);
  const [statusError, setStatusError] = useState("");
  const [step, setStep] = useState(1);

  const [code, setCode] = useState("");
  const [mode, setMode] = useState<Mode>("public_domain");
  const [publicUrl, setPublicUrl] = useState("");
  const [tunnelType, setTunnelType] = useState<"token" | "quick">("token");
  const [tunnelToken, setTunnelToken] = useState("");
  const [tunnelUrl, setTunnelUrl] = useState("");
  const [storeUrl, setStoreUrl] = useState("");
  const [storeId, setStoreId] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [nodeUrl, setNodeUrl] = useState("");
  const [privacy, setPrivacy] = useState(true);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<any>(null);
  const [copied, setCopied] = useState(false);

  function refreshStatus() {
    call("setupStatus")
      .then((data) => {
        setStatus(data || {});
        setStatusError("");
        if (data && data.privacy_no_ip_log === false) setPrivacy(false);
      })
      .catch((e) => setStatusError(errorMessage(e)));
  }

  useEffect(() => {
    refreshStatus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const port = status?.listen?.port || 8787;
  const lanIp = status?.lan_ip || "";

  const basePreview = useMemo(() => {
    if (mode === "public_domain") return publicUrl.trim().replace(/\/+$/, "");
    if (mode === "tunnel") return tunnelUrl.trim().replace(/\/+$/, "") || `http://127.0.0.1:${port}`;
    return lanIp ? `http://${lanIp}:${port}` : "";
  }, [mode, publicUrl, tunnelUrl, lanIp, port]);

  const scanPreview = basePreview
    ? `popopx://service/<service_id>?fp=…&channel=<bc…>&gateway=${encodeURIComponent(basePreview)}`
    : "";

  function stepValid(which: number): boolean {
    if (which === 1) return true; // 本机可免密；远程缺码会在提交时被服务器拒绝
    if (which === 2) {
      if (mode === "public_domain") return /^https:\/\/[^\s/]+/i.test(publicUrl.trim());
      if (mode === "tunnel") return tunnelType === "quick" ? !tunnelToken.trim() : !!tunnelToken.trim();
      return !!lanIp;
    }
    return true;
  }

  async function submit() {
    setBusy(true);
    setError("");
    const body: Record<string, unknown> = { mode };
    if (mode === "public_domain") body.public_url = publicUrl.trim();
    if (mode === "tunnel") {
      body.tunnel = tunnelType === "token" ? { type: "token", token: tunnelToken.trim() } : { type: "quick" };
      if (tunnelType === "token" && tunnelUrl.trim()) body.public_url = tunnelUrl.trim();
    }
    body.privacy_no_ip_log = privacy;
    if (nodeUrl.trim()) body.node_url = nodeUrl.trim();
    if (storeUrl.trim() || storeId.trim() || apiKey.trim()) {
      body.btcpay = { store_url: storeUrl.trim(), store_id: storeId.trim(), api_key: apiKey.trim() };
    }
    try {
      const response = await call("setupApply", {
        headers: { "x-setup-token": code.trim() || null },
        body,
      });
      if (response && typeof response.admin_token === "string" && response.admin_token) {
        tokenSave(response.admin_token);
      }
      setResult(response || {});
    } catch (e) {
      const err = e as ApiError;
      if (err.code === "invalid_setup_token") {
        setStep(1);
        setError(t("codeLabel", lang) + " · " + (err.detail || err.message));
      } else {
        setError(errorMessage(e));
      }
    } finally {
      setBusy(false);
    }
  }

  function copyToken() {
    const value = String(result?.admin_token || "");
    if (!value) return;
    navigator.clipboard?.writeText(value).then(
      () => setCopied(true),
      () => setCopied(false),
    );
  }

  const langToggle = (
    <div style={{ display: "flex", gap: 6 }}>
      <Button size="sm" variant={lang === "zh" ? "filled" : undefined} onClick={() => setLang("zh")}>
        中文
      </Button>
      <Button size="sm" variant={lang === "en" ? "filled" : undefined} onClick={() => setLang("en")}>
        EN
      </Button>
    </div>
  );

  const shell = (children: React.ReactNode) => (
    <div className="gate" style={{ alignItems: "flex-start", paddingTop: "6vh" }}>
      <div className="gate-card" style={{ width: "min(46rem, 94vw)", maxWidth: "46rem" }}>
        <div className="brand">
          <span className="brand-mark">PX</span>
          <div>
            <div className="brand-name">
              <b>POPOPX</b> 服务号
            </div>
            <div className="brand-sub">Setup</div>
          </div>
        </div>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
          <h1 className="gate-title" style={{ margin: 0 }}>
            {t("title", lang)}
          </h1>
          {langToggle}
        </div>
        <p className="gate-desc">{t("sub", lang)}</p>
        {children}
      </div>
    </div>
  );

  if (statusError) {
    return shell(
      <div className="gate-err">
        {t("title", lang)} · {statusError}
      </div>,
    );
  }
  if (!status) {
    return shell(<div className="gate-ping">…</div>);
  }
  if (status.completed_before) {
    return shell(
      <Glass style={{ padding: 16, borderRadius: 16 }}>
        <h3 style={{ marginTop: 0 }}>{t("lockedTitle", lang)}</h3>
        <p className="gate-desc">{t("lockedNote", lang)}</p>
      </Glass>,
    );
  }

  if (result) {
    const publicBase = String(result.public_base_url || "");
    return shell(
      <Glass style={{ padding: 16, borderRadius: 16, display: "grid", gap: 12 }}>
        <h3 style={{ margin: 0 }}>{t("doneTitle", lang)}</h3>
        <p className="gate-desc" style={{ margin: 0 }}>
          {t("doneNote", lang)}
        </p>
        <div className="field">
          <span className="field-label">{t("adminTokenLabel", lang)}</span>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <Input aria-label={t("adminTokenLabel", lang)} readOnly value={String(result.admin_token || "")} style={monoStyle} />
            <Button size="sm" onClick={copyToken}>
              {copied ? t("copied", lang) : t("copy", lang)}
            </Button>
          </div>
          <span className="field-hint">{t("adminTokenNote", lang)}</span>
        </div>
        <dl className="kv">
          <div style={{ display: "contents" }}>
            <dt>{t("mode", lang)}</dt>
            <dd className="mono">{String(result.mode || "")}</dd>
          </div>
          <div style={{ display: "contents" }}>
            <dt>{t("base", lang)}</dt>
            <dd className="mono">{publicBase || "—"}</dd>
          </div>
          <div style={{ display: "contents" }}>
            <dt>{t("privacyLabel", lang)}</dt>
            <dd>{result.privacy_no_ip_log === false ? t("privacyOff", lang) : t("privacyOn", lang)}</dd>
          </div>
          {result.backup && (
            <div style={{ display: "contents" }}>
              <dt>{t("backup", lang)}</dt>
              <dd className="mono">{String(result.backup)}</dd>
            </div>
          )}
        </dl>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Button variant="filled" onClick={() => (window.location.href = String(result.console_url || publicBase || "/"))}>
            {t("openConsole", lang)}
          </Button>
          <Button onClick={() => (window.location.href = "/")}>{t("openLocal", lang)}</Button>
        </div>
        <p className="gate-ping" style={{ margin: 0 }}>
          {t("restartHint", lang)}
        </p>
      </Glass>,
    );
  }

  const steps = (
    <ol style={{ display: "flex", gap: 14, padding: 0, listStyle: "none", margin: "4px 0 12px", flexWrap: "wrap" }}>
      {[1, 2, 3].map((n) => (
        <li
          key={n}
          className="mono"
          style={{ opacity: step === n ? 1 : 0.55, fontWeight: step === n ? 700 : 400 }}
        >
          {n === 1 ? t("step1", lang) : n === 2 ? t("step2", lang) : t("step3", lang)}
        </li>
      ))}
    </ol>
  );

  const body = (
    <Glass style={{ padding: 16, borderRadius: 16, display: "grid", gap: 12 }}>
      {step === 1 && (
        <>
          <label className="field">
            <span className="field-label">{t("codeLabel", lang)}</span>
            <Input
              aria-label={t("codeLabel", lang)}
              type="password"
              value={code}
              onValueChange={setCode}
              style={monoStyle}
            />
            <span className="field-hint">{t("codeHint", lang)}</span>
          </label>
          <p className="gate-desc" style={{ margin: 0 }}>
            {t("tokenNote", lang)}
          </p>
        </>
      )}

      {step === 2 && (
        <>
          <div style={{ display: "grid", gap: 8 }}>
            {(
              [
                ["public_domain", t("modePublic", lang), t("modePublicDesc", lang)],
                ["tunnel", t("modeTunnel", lang), t("modeTunnelDesc", lang)],
                ["lan", t("modeLan", lang), t("modeLanDesc", lang)],
              ] as [Mode, string, string][]
            ).map(([value, label, desc]) => (
              <label
                key={value}
                className="item"
                style={{
                  display: "grid",
                  gap: 4,
                  padding: "10px 12px",
                  cursor: "pointer",
                  outline: mode === value ? "2px solid var(--accent, #6c8cff)" : "1px solid rgba(127,127,127,.25)",
                  borderRadius: 14,
                }}
              >
                <span style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  <input type="radio" name="setup-mode" checked={mode === value} onChange={() => setMode(value)} />
                  <b>{label}</b>
                </span>
                <span className="field-hint">{desc}</span>
              </label>
            ))}
          </div>

          {mode === "public_domain" && (
            <label className="field">
              <span className="field-label">{t("publicUrlLabel", lang)}</span>
              <Input
                aria-label={t("publicUrlLabel", lang)}
                placeholder="https://service.example.com"
                value={publicUrl}
                onValueChange={setPublicUrl}
                style={monoStyle}
              />
              <span className="field-hint">{t("publicUrlHint", lang)}</span>
            </label>
          )}

          {mode === "tunnel" && (
            <>
              <label className="field">
                <span className="field-label">{t("tunnelTypeLabel", lang)}</span>
                <span style={{ display: "flex", gap: 14, flexWrap: "wrap" }}>
                  <label className="check" style={{ display: "flex", gap: 6 }}>
                    <input
                      type="radio"
                      name="tunnel-type"
                      checked={tunnelType === "token"}
                      onChange={() => setTunnelType("token")}
                    />
                    {t("tunnelNamed", lang)}
                  </label>
                  <label className="check" style={{ display: "flex", gap: 6 }}>
                    <input
                      type="radio"
                      name="tunnel-type"
                      checked={tunnelType === "quick"}
                      onChange={() => {
                        setTunnelType("quick");
                        setTunnelToken("");
                      }}
                    />
                    {t("tunnelQuick", lang)}
                  </label>
                </span>
              </label>
              {tunnelType === "token" ? (
                <>
                  <label className="field">
                    <span className="field-label">{t("tunnelTokenLabel", lang)}</span>
                    <Input
                      aria-label={t("tunnelTokenLabel", lang)}
                      type="password"
                      value={tunnelToken}
                      onValueChange={setTunnelToken}
                      style={monoStyle}
                    />
                  </label>
                  <label className="field">
                    <span className="field-label">{t("tunnelUrlLabel", lang)}</span>
                    <Input
                      aria-label={t("tunnelUrlLabel", lang)}
                      placeholder="https://…"
                      value={tunnelUrl}
                      onValueChange={setTunnelUrl}
                      style={monoStyle}
                    />
                    <span className="field-hint">{t("tunnelUrlHint", lang)}</span>
                  </label>
                </>
              ) : null}
              <details
                className="item"
                style={{ padding: "10px 12px", borderRadius: 14, border: "1px solid rgba(127,127,127,.25)" }}
              >
                <summary style={{ cursor: "pointer", fontWeight: 600 }}>{t("tunnelGuideTitle", lang)}</summary>
                <div style={{ marginTop: 10 }}>
                  <TunnelGuide lang={lang} port={port} />
                </div>
              </details>
            </>
          )}

          {mode === "lan" && (
            <div className="field">
              <span className="field-label">{t("lanLabel", lang)}</span>
              <code className="mono">{lanIp ? `http://${lanIp}:${port}` : t("lanMissing", lang)}</code>
            </div>
          )}

          <div className="field">
            <span className="field-label">
              {t("probes", lang)}：cloudflared {status.probes?.cloudflared ? "✓" : "—"} · nginx{" "}
              {status.probes?.nginx ? "✓" : "—"} · v{status.version || "?"}
            </span>
          </div>

          <div className="field">
            <span className="field-label">{t("previewTitle", lang)}</span>
            <code className="mono" style={{ wordBreak: "break-all" }}>
              {scanPreview || "—"}
            </code>
            <span className="field-hint">{t("previewNote", lang)}</span>
          </div>

          <label
            className="item"
            style={{
              display: "grid",
              gap: 4,
              padding: "10px 12px",
              cursor: "pointer",
              outline: privacy ? "2px solid var(--accent, #6c8cff)" : "1px solid rgba(127,127,127,.25)",
              borderRadius: 14,
            }}
          >
            <span style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <input type="checkbox" checked={privacy} onChange={(e) => setPrivacy(e.target.checked)} />
              <b>{t("privacyTitle", lang)}</b>
            </span>
            <span className="field-hint">{t("privacyDesc", lang)}</span>
          </label>
        </>
      )}

      {step === 3 && (
        <>
          <h4 style={{ margin: 0 }}>{t("btcpayTitle", lang)}</h4>
          <p className="gate-desc" style={{ margin: 0 }}>
            {t("btcpayNote", lang)}
          </p>
          <label className="field">
            <span className="field-label">{t("storeUrl", lang)}</span>
            <Input aria-label={t("storeUrl", lang)} placeholder="https://btcpay.example.com" value={storeUrl} onValueChange={setStoreUrl} style={monoStyle} />
          </label>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
            <label className="field">
              <span className="field-label">{t("storeId", lang)}</span>
              <Input aria-label={t("storeId", lang)} value={storeId} onValueChange={setStoreId} style={monoStyle} />
            </label>
            <label className="field">
              <span className="field-label">{t("apiKey", lang)}</span>
              <Input aria-label={t("apiKey", lang)} type="password" value={apiKey} onValueChange={setApiKey} style={monoStyle} />
            </label>
          </div>
          <h4 style={{ margin: 0 }}>{t("nodeTitle", lang)}</h4>
          <p className="gate-desc" style={{ margin: 0 }}>
            {t("nodeNote", lang)}
          </p>
          <label className="field">
            <span className="field-label">{t("nodeLabel", lang)}</span>
            <Input
              aria-label={t("nodeLabel", lang)}
              placeholder="wss://node.example.com:9000"
              value={nodeUrl}
              onValueChange={setNodeUrl}
              style={monoStyle}
            />
          </label>
          <div className="field">
            <span className="field-label">
              {t("nodeProbeLabel", lang)}：<span className="mono">127.0.0.1:5225</span>{" "}
              {status?.probes?.local_node ? (
                <b style={{ color: "#2e9e5b" }}>{t("nodeProbeOn", lang)}</b>
              ) : (
                <b style={{ color: "#c98a00" }}>{t("nodeProbeOff", lang)}</b>
              )}{" "}
              <Button size="sm" onClick={refreshStatus}>
                {t("nodeProbeRecheck", lang)}
              </Button>
            </span>
            <span className="field-hint">
              {status?.probes?.local_node ? t("nodeProbeHintOn", lang) : t("nodeProbeHintOff", lang)}
            </span>
          </div>
        </>
      )}
    </Glass>
  );

  return shell(
    <>
      {steps}
      {body}
      {error && <div className="gate-err" style={{ marginTop: 10 }}>{error}</div>}
      <div className="gate-row" style={{ marginTop: 12, display: "flex", gap: 8, flexWrap: "wrap" }}>
        {step > 1 && (
          <Button onClick={() => setStep(step - 1)} disabled={busy}>
            {t("back", lang)}
          </Button>
        )}
        {step < 3 && (
          <Button variant="filled" onClick={() => setStep(step + 1)} disabled={!stepValid(step) || busy}>
            {t("next", lang)}
          </Button>
        )}
        {step === 3 && (
          <Button variant="filled" onClick={submit} loading={busy} disabled={busy || !stepValid(2)}>
            {busy ? t("submitting", lang) : t("submit", lang)}
          </Button>
        )}
      </div>
    </>,
  );
}
