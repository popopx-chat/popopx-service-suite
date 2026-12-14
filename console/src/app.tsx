import {
  Button,
  Input,
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarTrigger,
  Toolbar,
  ToolbarTitle,
} from "glisse";
import { useEffect, useState } from "react";
import { ApiError, call, errorMessage, pageUrl, tokenGet, tokenSave } from "./api";
import { paintAurora } from "./backdrop";
import { fmtInt } from "./format";
import { NAV, NAV_TITLES } from "./nav";
import { fuseOf } from "./plugins";
import { ConsoleProvider, useConsole } from "./store";
import { VIEWS } from "./views";

function currentRoute(): string {
  const key = (window.location.hash || "#overview").slice(1);
  return VIEWS[key] ? key : "overview";
}

export function App() {
  const [token, setToken] = useState(() => tokenGet());
  const [authed, setAuthed] = useState(false);
  const [gateError, setGateError] = useState("");
  const [route, setRoute] = useState(() => currentRoute());
  const [nonce, setNonce] = useState(0);

  function showShell() {
    setAuthed(true);
    setGateError("");
  }

  function showGate(message: string) {
    setAuthed(false);
    setGateError(message);
  }

  useEffect(() => {
    const canvas = document.getElementById("aurora") as HTMLCanvasElement | null;
    const stop = canvas ? paintAurora(canvas) : () => {};
    return stop;
  }, []);

  useEffect(() => {
    const onHash = () => setRoute(currentRoute());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    if (tokenGet()) setAuthed(true);
  }, []);

  const go = (key: string | null) => {
    const next = key && VIEWS[key] ? key : "overview";
    if (next !== route) window.location.hash = "#" + next;
  };

  if (!authed) {
    return (
      <Gate
        initial={token}
        error={gateError}
        onSubmit={(value) => {
          tokenSave(value);
          setToken(value);
          showShell();
        }}
      />
    );
  }

  return (
    <ConsoleProvider
      token={token}
      onUnauthorized={(message) => {
        tokenSave("");
        showGate(message);
      }}
    >
      <Shell
        route={route}
        nonce={nonce}
        onGo={go}
        onRefresh={() => setNonce((n) => n + 1)}
        onLogout={() => {
          tokenSave("");
          showGate("");
        }}
      />
    </ConsoleProvider>
  );
}

function Gate({
  initial,
  error,
  onSubmit,
}: {
  initial: string;
  error: string;
  onSubmit: (token: string) => void;
}) {
  const [value, setValue] = useState(initial);
  const [ping, setPing] = useState("");
  const [busy, setBusy] = useState(false);

  async function pingGateway() {
    setBusy(true);
    setPing("探测中…");
    try {
      const health = await call("healthz");
      setPing("网关在线：" + JSON.stringify(health));
    } catch (e) {
      const err = e as ApiError;
      setPing(
        err.status
          ? `网关有响应但异常（HTTP ${err.status}）：${err.message}`
          : `连不上网关：${err.message}（检查端口与 start_macos.sh 的输出）`,
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="gate">
      <div className="gate-card">
        <div className="brand">
          <span className="brand-mark">PX</span>
          <div>
            <div className="brand-name">
              <b>POPOPX</b> 服务号
            </div>
            <div className="brand-sub">Service Console</div>
          </div>
        </div>
        <h1 className="gate-title">管理后台</h1>
        <p className="gate-desc">
          管理令牌即 <span className="mono">POPOPX_ADMIN_TOKEN</span>，只在浏览器内存与本次会话中保存；
          请求以 <span className="mono">x-admin-token</span> 与 <span className="mono">Authorization</span>{" "}
          两种头部发送。
        </p>
        <form
          onSubmit={(event) => {
            event.preventDefault();
            const trimmed = value.trim();
            if (!trimmed) return;
            onSubmit(trimmed);
          }}
        >
          <Input
            aria-label="管理令牌"
            type="password"
            placeholder="sk-popopx-…"
            value={value}
            onValueChange={setValue}
            size="lg"
            style={{ width: "100%" }}
          />
          <div className="gate-row">
            <Button variant="filled" type="submit" loading={busy} disabled={!value.trim()}>
              进入控制台
            </Button>
            <Button onClick={pingGateway} disabled={busy}>
              检查连通
            </Button>
          </div>
        </form>
        {ping && <div className="gate-ping">{ping}</div>}
        {error && <div className="gate-err">{error}</div>}
        <p className="gate-desc" style={{ marginTop: 14, marginBottom: 0 }}>
          首次部署、还没有管理令牌？
          <a href={pageUrl("setup")}>打开初始化向导</a>
        </p>
      </div>
    </div>
  );
}

function Shell({
  route,
  nonce,
  onGo,
  onRefresh,
  onLogout,
}: {
  route: string;
  nonce: number;
  onGo: (key: string | null) => void;
  onRefresh: () => void;
  onLogout: () => void;
}) {
  const consoleApi = useConsole();
  const { state, toast, refreshAll, loadContacts } = consoleApi;

  useEffect(() => {
    (async () => {
      try {
        await refreshAll();
        await loadContacts();
      } catch (e) {
        if ((e as ApiError).status !== 401) toast(errorMessage(e), "bad");
      }
      /* 尚未创建商户档案时，把首次打开控制台的运营者直接带到 3 步开店向导。
       * 这只在未指定页签（默认总览）时发生一次，之后由运营者自己导航。 */
      try {
        const onboarding = await call("bizOnboarding");
        const hash = window.location.hash || "#overview";
        if (onboarding && onboarding.needs_onboarding && hash === "#overview") {
          window.location.hash = "#business";
        }
      } catch {
        /* 老库尚未迁移或商业层未启用时静默：不阻塞其余面板。 */
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const timer = window.setInterval(() => {
      if (!document.hidden) {
        consoleApi.loadStatus().catch(() => undefined);
      }
    }, 15_000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const Panel = VIEWS[route] || VIEWS.overview;
  const status = state.status || {};
  const service = status.service || {};
  const node = status.node || {};
  const billing = status.billing || {};
  const balance = state.account ? state.account.balance : billing.balance;
  const title = NAV_TITLES[route] || "总览";

  function sideBadge(key: string): string {
    const counts = status.counts || {};
    const outbox = status.outbox || {};
    if (key === "contacts") return counts.contacts ? String(counts.contacts) : "";
    if (key === "cards") return counts.cards ? String(counts.cards) : "";
    if (key === "channels") return counts.channels ? String(counts.channels) : "";
    if (key === "outbox") {
      return outbox.failed ? "!" + outbox.failed : outbox.queued ? String(outbox.queued) : "";
    }
    if (key === "callbacks") return counts.callbacks ? String(counts.callbacks) : "";
    const fuse = fuseOf(state.plugins, key);
    if (state.plugins.length && (fuse.mounted || key in { ai: 1, alerts: 1, sso: 1, polls: 1, web3: 1, workflow: 1, carddav: 1, caldav: 1, slackdiscord: 1 })) {
      return fuse.mounted ? (fuse.usable ? "" : "停") : "未装";
    }
    return "";
  }

  return (
    <SidebarProvider>
      <div className="shell">
        <Sidebar collapsible="offcanvas" value={route} onValueChange={onGo}>
          <SidebarHeader>
            <a
              className="side-brand"
              href={pageUrl("home")}
              target="_blank"
              rel="noopener noreferrer"
              title="在浏览器打开服务号首页"
            >
              <span className="brand-mark">PX</span>
              <div>
                <div className="brand-name">
                  <b>POPOPX</b> 服务号
                </div>
                <div className="brand-sub">Service Console</div>
              </div>
            </a>
          </SidebarHeader>
          <SidebarContent>
            {NAV.map((group) => (
              <SidebarGroup key={group.grp}>
                <SidebarGroupLabel>{group.grp}</SidebarGroupLabel>
                <SidebarGroupContent>
                  <SidebarMenu>
                    {group.items.map((item) => {
                      const badge = sideBadge(item.k);
                      return (
                        <SidebarMenuItem key={item.k}>
                          <SidebarMenuButton
                            isActive={item.k === route}
                            value={item.k}
                            tooltip={item.n}
                            onClick={() => onGo(item.k)}
                          >
                            <span>{item.n}</span>
                            {badge ? <SidebarMenuBadge>{badge}</SidebarMenuBadge> : null}
                          </SidebarMenuButton>
                        </SidebarMenuItem>
                      );
                    })}
                  </SidebarMenu>
                </SidebarGroupContent>
              </SidebarGroup>
            ))}
          </SidebarContent>
          <SidebarFooter>
            <div className="side-foot">
              网关 {status.version || "—"} · 令牌仅存于本机会话
            </div>
          </SidebarFooter>
        </Sidebar>
        <SidebarInset>
          <div className="shell-main">
            <div className="topbar">
              <Toolbar
                aria-label="控制台工具栏"
                items={[
                  <SidebarTrigger key="trigger" />,
                  <ToolbarTitle
                    key="title"
                    title={title}
                    subtitle={`${service.display_name || "POPOPX 服务号"} · ${service.service_id || "—"}`}
                  />,
                  "spacer",
                  <span
                    key="node"
                    className={"toolbar-chip " + (node.connected ? "good" : "bad")}
                    title="与本机 SimpleX 节点的 ws 通道"
                  >
                    <i className={"dot " + (node.connected ? "g" : "b")} />
                    节点 {node.connected ? "在线" : "离线"}
                  </span>,
                  <span
                    key="bill"
                    className={
                      "toolbar-chip " +
                      (billing.status === "SUSPENDED" ? "bad" : billing.status === "ONLINE" ? "good" : "warn")
                    }
                    title="账户状态 · 余额以 POPX-CP 计"
                  >
                    算力 {fmtInt(balance)}
                  </span>,
                  [
                    { label: "刷新", onSelect: onRefresh },
                    { label: "退出", onSelect: onLogout },
                  ],
                ]}
              />
            </div>
            <main className="stage" id="stage">
              <div className="wrap" key={route + ":" + nonce}>
                <Panel />
              </div>
            </main>
          </div>
        </SidebarInset>
      </div>
    </SidebarProvider>
  );
}
