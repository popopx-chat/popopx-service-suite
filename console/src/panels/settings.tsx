import { Button, Switch } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { Check } from "../controls";
import { PLUGINS, PLUGIN_ENV, fuseOf } from "../plugins";
import { useConsole } from "../store";
import { TunnelGuide, type GuideLang } from "../tunnel-guide";
import { Chip, ErrorNote, Field, PanelHead, ResultBox, Section, Table, TextArea } from "../ui";

interface ResultRow {
  title: string;
  payload: unknown;
}

export function SettingsPanel() {
  const { toast } = useConsole();
  const [auto, setAuto] = useState(false);
  const [welcome, setWelcome] = useState("");
  const [results, setResults] = useState<ResultRow[]>([]);
  const [error, setError] = useState<unknown>(null);

  async function load() {
    try {
      const r = await call("settings");
      const set = r.settings || {};
      setAuto(!!set["gateway.auto_accept"]);
      setWelcome(String(set["gateway.welcome_text"] || ""));
      setError(null);
      return r;
    } catch (e) {
      setError(e);
      return null;
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function saveAuto() {
    try {
      const r = await call("settingPut", { params: { key: "gateway.auto_accept" }, body: { value: auto } });
      setResults((rows) => [...rows, { title: "已保存", payload: r }]);
      await load();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function saveWelcome() {
    try {
      const r = await call("settingPut", { params: { key: "gateway.welcome_text" }, body: { value: welcome } });
      setResults((rows) => [...rows, { title: "已保存", payload: r }]);
      await load();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  return (
    <>
      <PanelHead title="设置" note="白名单只有两个键 · 其余配置在 .env，改动需要重启" />

      <Section title="可编辑设置" note="白名单只有这两个键；其余配置都在 .env，改动需要重启">
        <div className="grid2">
          <div className="field">
            <span className="field-label">gateway.auto_accept</span>
            <Check label="自动接受新的联系人申请" checked={auto} onChange={setAuto} />
          </div>
          <Field label="gateway.welcome_text（≤2000 字符）">
            <TextArea
              rows={4}
              value={welcome}
              placeholder="新联系人建立会话后自动发送的欢迎语（留空即不发）"
              onChange={(e) => setWelcome(e.target.value)}
            />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={saveAuto}>
            保存自动接受
          </Button>
          <Button variant="filled" onClick={saveWelcome}>
            保存欢迎语
          </Button>
          <Button onClick={load}>重新读取</Button>
        </div>
        {error ? <ErrorNote error={error} /> : null}
        <p className="hint">自动接受会立即同步 service_identity.auto_accept；关闭后新申请需要在「服务号与节点」里逐条接受。</p>
        {results.map((item, i) => (
          <ResultBox key={i} title={item.title} payload={item.payload} />
        ))}
      </Section>

      <GatewayPrivacy />

      <PluginOverview />
    </>
  );
}

function GatewayPrivacy() {
  const [lang, setLang] = useState<GuideLang>("zh");
  const [privacy, setPrivacy] = useState<boolean | null>(null);
  const [port, setPort] = useState(8787);
  const [nodeUrl, setNodeUrl] = useState("");
  const [nodeConnected, setNodeConnected] = useState<boolean | null>(null);
  const [autoReply, setAutoReply] = useState<boolean | null>(null);
  const [error, setError] = useState<unknown>(null);

  function load() {
    call("diagnostics")
      .then((r) => {
        const cfg = (r && r.config) || {};
        const bridge = (r && r.bridge) || {};
        setPrivacy(!!cfg.privacy_no_ip_log);
        if (cfg.gateway_port) setPort(Number(cfg.gateway_port));
        setNodeUrl(String(cfg.node_ws_url || ""));
        setNodeConnected(!!bridge.connected);
        setAutoReply(typeof cfg.auto_reply_enabled === "boolean" ? cfg.auto_reply_enabled : null);
        setError(null);
      })
      .catch(setError);
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <Section
      title="网关与隐私"
      note="零 IP 留存隐私模式 · Cloudflare Tunnel 零公网 IP 双向隐身"
      actions={
        <div className="row">
          <Button size="sm" variant={lang === "zh" ? "filled" : undefined} onClick={() => setLang("zh")}>
            中文
          </Button>
          <Button size="sm" variant={lang === "en" ? "filled" : undefined} onClick={() => setLang("en")}>
            EN
          </Button>
        </div>
      }
    >
      {error ? <ErrorNote error={error} /> : null}
      <div className="row" style={{ marginBottom: 6 }}>
        <span className="field-label">零 IP 留存隐私模式（POPOPX_PRIVACY_NO_IP_LOG）</span>
        {privacy === null ? (
          <Chip tone="b">读取中</Chip>
        ) : privacy ? (
          <Chip tone="g">已启用 · 访问者 IP 已抹除</Chip>
        ) : (
          <Chip tone="w">已停用 · 保留真实 IP</Chip>
        )}
      </div>
      <div className="row" style={{ marginBottom: 6, marginTop: 12 }}>
        <span className="field-label">消息节点状态（popopx-chat-cli）</span>
        {nodeConnected === null ? (
          <Chip tone="b">读取中</Chip>
        ) : nodeConnected ? (
          <Chip tone="g">已连接 · {nodeUrl || "ws://127.0.0.1:5225"}</Chip>
        ) : (
          <Chip tone="w">未连接 · 推送排队待发</Chip>
        )}
        {autoReply !== null ? <Chip tone={autoReply ? "g" : "b"}>自动回复{autoReply ? "已启用" : "已停用"}</Chip> : null}
        <Button size="sm" onClick={load}>
          刷新节点状态
        </Button>
      </div>
      {nodeConnected === false ? (
        <p className="hint">
          本机节点 127.0.0.1:5225 无应答，已优雅降级：事件照常入库，主动推送进入待发队列，节点恢复后自动补发；顾客来信触发的自动回复在节点连接后生效。
          启用方式：install.sh 默认自动下载并在网关旁托管节点（POPOPX_INSTALL_CLI_NODE=false 关闭）；Ubuntu systemd 部署运行{" "}
          <span className="mono">install_ubuntu22.sh --with-node</span>（生成 Wants=/After= 的 popopx-node.service）；也可手动运行{" "}
          <span className="mono">./bin/popopx-chat-cli --chat-server-port 5225</span>。服务号地址与二维码见「服务号与节点」面板。
        </p>
      ) : null}
      <p className="hint">
        切换入口在 .env（或在 /setup 向导中勾选），改动需重启网关后生效。启用后路由、日志、限流、审计与异常记录只见{" "}
        <span className="mono">0.0.0.0</span> / <span className="mono">redacted</span>。
      </p>
      <TunnelGuide lang={lang} port={port} />
    </Section>
  );
}

function PluginOverview() {
  const { state, loadStatus } = useConsole();
  const [busy, setBusy] = useState(false);

  async function refresh() {
    setBusy(true);
    try {
      await loadStatus();
    } catch {
      /* 失败提示由 store 统一 toast，这里不重复 */
    } finally {
      setBusy(false);
    }
  }

  return (
    <Section
      title="九插件总览"
      note="只读真值：开关来自网关状态接口的插件装载与算力熔断判定，控制台不能在这里切换"
      actions={
        <Button size="sm" loading={busy} onClick={refresh}>
          刷新插件状态
        </Button>
      }
    >
      {!state.plugins.length && (
        <p className="hint">尚未读取到插件状态（状态接口未返回 plugins）；下方开关一律显示为未装载。</p>
      )}
      <Table
        rows={PLUGINS}
        cols={[
          { label: "插件", render: (p) => p.name },
          { label: "plugin_id", render: (p) => <span className="mono">{p.id}</span> },
          { label: "计量", render: (p) => p.meter },
          { label: "环境变量", render: (p) => <span className="mono">{PLUGIN_ENV[p.key] || "—"}</span> },
          { label: "默认", render: (p) => <Chip tone={p.defaultEnabled ? "g" : "w"}>{p.defaultEnabled ? "默认开启" : "默认关闭"}</Chip> },
          {
            label: "当前状态",
            render: (p) => {
              const fuse = fuseOf(state.plugins, p.key);
              return (
                <div className="row">
                  <Switch
                    checked={!!fuse.mounted}
                    disabled
                    aria-label={"插件 " + p.name + " 只读开关"}
                  />
                  {!fuse.mounted ? (
                    <Chip tone="b">未装载</Chip>
                  ) : fuse.usable ? (
                    <Chip tone="g">已装载 · 可用</Chip>
                  ) : (
                    <Chip tone="w">已装载 · {fuse.label}</Chip>
                  )}
                </div>
              );
            },
          },
        ]}
      />
      <p className="hint">
        开关为只读：插件启停只能通过网关环境变量（POPOPX_PLUGIN_&lt;KEY&gt;，即上方「环境变量」列的完整名字）配置，改动需要重启网关。
        默认开启 4 个：ai、alerts、sso、polls；默认关闭 5 个：web3、workflow、carddav、caldav、slackdiscord。
      </p>
    </Section>
  );
}
