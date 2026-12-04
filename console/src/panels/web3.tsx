import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { Check, TInput, TSelect } from "../controls";
import { ago, localDate, short } from "../format";
import { pluginHeader } from "../plugin-header";
import { useConsole } from "../store";
import { Chip, ErrorNote, Field, PanelHead, ResultBox, Section, Table } from "../ui";

/* 与旧控制台一致：只有这两条链，地址格式随链变化 */
const WEB3_CHAINS = ["evm", "solana"];

function addrHint(chain: string): string {
  return chain === "evm" ? "0x + 40 位十六进制" : "Base58，3–44 位";
}

function watchId(w: any): any {
  return w.id === undefined ? w.watch_id : w.id;
}

interface OutBox {
  title: string;
  payload: unknown;
}

export function Web3Panel() {
  const { state, toast, loadChannels } = useConsole();
  const channels = state.channels || [];
  const defaultChannel = channels.length ? String(channels[0].channel_id) : "";
  const channelOptions: [string, string][] = channels.length
    ? channels.map((c) => [String(c.channel_id), c.channel_id + " · " + (c.title || "")])
    : [["", "（还没有频道：先到频道页创建）"]];

  /* —— 监听地址 —— */
  const [wChain, setWChain] = useState("evm");
  const [wAddr, setWAddr] = useState("");
  const [wLabel, setWLabel] = useState("");
  const [wChannel, setWChannel] = useState("");
  const [wMin, setWMin] = useState("");
  const [wSymbol, setWSymbol] = useState("");
  const [wDecimals, setWDecimals] = useState("");
  const [wToken, setWToken] = useState("");
  const [wAdv, setWAdv] = useState(false);
  const [wOut, setWOut] = useState<OutBox | null>(null);
  const [watchers, setWatchers] = useState<any[] | null>(null);
  const [watchersError, setWatchersError] = useState<unknown>(null);

  /* —— 白名单 —— */
  const [lChain, setLChain] = useState("evm");
  const [lAddr, setLAddr] = useState("");
  const [lChannel, setLChannel] = useState("");
  const [lTag, setLTag] = useState("");
  const [lOut, setLOut] = useState<OutBox | null>(null);
  const [whitelist, setWhitelist] = useState<any[] | null>(null);
  const [whitelistError, setWhitelistError] = useState<unknown>(null);

  /* —— 链上事件 —— */
  const [eChain, setEChain] = useState("");
  const [eAddr, setEAddr] = useState("");
  const [eLim, setELim] = useState("50");
  const [eNot, setENot] = useState("");
  const [events, setEvents] = useState<any[] | null>(null);
  const [eventsError, setEventsError] = useState<unknown>(null);

  async function refreshWatchers() {
    try {
      const r = await call("web3Watchers");
      setWatchers(r.watchers || []);
      setWatchersError(null);
    } catch (e) {
      setWatchersError(e);
    }
  }

  async function refreshWhitelist() {
    try {
      const r = await call("web3Whitelist", { query: { chain: lChain } });
      setWhitelist(r.whitelist || []);
      setWhitelistError(null);
    } catch (e) {
      setWhitelistError(e);
    }
  }

  async function refreshEvents() {
    const q: Record<string, unknown> = { limit: Number(eLim) || 50 };
    if (eChain) q.chain = eChain;
    if (eAddr.trim()) q.address = eAddr.trim();
    if (eNot) q.notified = eNot;
    try {
      const r = await call("web3Events", { query: q });
      setEvents(r.events || []);
      setEventsError(null);
    } catch (e) {
      setEventsError(e);
    }
  }

  useEffect(() => {
    /* 板块本身不依赖频道列表；频道晚到时选择框的默认值由 defaultChannel 补齐 */
    loadChannels().then(
      () => {
        refreshWatchers();
        refreshEvents();
      },
      () => {
        refreshWatchers();
      },
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    refreshWhitelist();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lChain]);

  async function saveWatcher() {
    const body: any = { chain: wChain, address: wAddr.trim(), channel_id: wChannel || defaultChannel };
    if (wLabel.trim()) body.label = wLabel.trim();
    if (wMin.trim()) body.min_delta = wMin.trim();
    if (wAdv) {
      if (wSymbol.trim()) body.symbol = wSymbol.trim();
      if (wDecimals.trim()) body.decimals = Number(wDecimals);
      if (wToken.trim()) body.token = wToken.trim();
    }
    if (!body.address) {
      toast("需要 address", "bad");
      return;
    }
    if (!body.channel_id) {
      toast("需要 channel_id", "bad");
      return;
    }
    try {
      const r = await call("web3WatcherAdd", { body });
      setWOut({ title: (r.watcher || {}).created ? "已新增监听" : "已更新监听", payload: r });
      if (r.warnings && r.warnings.length) toast("配置提示：" + r.warnings.join("；"), "bad");
      await refreshWatchers();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function toggleWatcher(w: any) {
    try {
      const r = await call("web3WatcherPatch", { params: { watch_id: watchId(w) }, body: { active: !w.active } });
      setWOut({ title: "已更新", payload: r });
      await refreshWatchers();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function renameWatcher(w: any) {
    const value = window.prompt("新的备注名：", w.label || "");
    if (value === null) return;
    try {
      const r = await call("web3WatcherPatch", { params: { watch_id: watchId(w) }, body: { label: value } });
      setWOut({ title: "已更新", payload: r });
      await refreshWatchers();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function deleteWatcher(w: any) {
    if (!window.confirm("该接口只把监听置为停用：chain 与 address 不可改，历史事件保留。确认？")) return;
    try {
      const r = await call("web3WatcherDel", { params: { watch_id: watchId(w) } });
      setWOut({ title: "已停用（记录保留）", payload: r });
      await refreshWatchers();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function addWhitelist() {
    const body: any = { chain: lChain, address: lAddr.trim(), channel_id: lChannel || defaultChannel };
    if (lTag.trim()) body.tag = lTag.trim();
    if (!body.address || !body.channel_id) {
      toast("address 与 channel_id 都必填", "bad");
      return;
    }
    try {
      const r = await call("web3WhitelistAdd", { body });
      setLOut({ title: "已声明", payload: r });
      const kg = r.key_grant || {};
      if (kg.pending) toast("密钥待下发：轮询循环会在频道 epoch 更新时交付（提交白名单本身不是轮换）", "bad");
      await refreshWhitelist();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function removeWhitelist() {
    if (!window.confirm("移除后该链上地址不再关联到本频道成员。确认？")) return;
    const addr = window.prompt("要移除的地址（响应里地址是截断显示）：", "");
    if (!addr) return;
    try {
      const r = await call("web3WhitelistDel", { query: { chain: lChain, address: addr.trim() } });
      setLOut({ title: "已移除", payload: r });
      await refreshWhitelist();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  return (
    <>
      <PanelHead title="Web3 桥" />
      {pluginHeader("web3", "web3Status")}

      <Section title="监听地址" note="(chain, address) 唯一：重复提交是同一条更新并重新启用">
        <div className="grid3">
          <Field label="chain" hint={addrHint(wChain)}>
            <TSelect label="chain" value={wChain} onChange={setWChain} options={WEB3_CHAINS.map((c) => [c, c])} />
          </Field>
          <Field label="address">
            <TInput mono value={wAddr} placeholder="合约或账户地址" onChange={(e) => setWAddr(e.target.value)} />
          </Field>
          <Field label="label">
            <TInput value={wLabel} placeholder="备注名" onChange={(e) => setWLabel(e.target.value)} />
          </Field>
          <Field label="channel_id（必填）" hint="通知发到频道，收款归属也按频道判断">
            <TSelect label="channel_id" value={wChannel || defaultChannel} onChange={setWChannel} options={channelOptions} />
          </Field>
          <Field label="min_delta（主单位）" hint="留空即任何变动都通知">
            <TInput mono type="text" value={wMin} placeholder="0.001" onChange={(e) => setWMin(e.target.value)} />
          </Field>
          <Check label="展开代币参数" checked={wAdv} onChange={setWAdv} />
        </div>
        {wAdv && (
          <div className="grid3" style={{ marginTop: 8 }}>
            <Field label="symbol">
              <TInput mono value={wSymbol} placeholder="USDT / SOL（可选）" onChange={(e) => setWSymbol(e.target.value)} />
            </Field>
            <Field label="decimals" hint="EVM 代币精度；SOL 固定 9">
              <TInput
                type="number"
                min={0}
                max={36}
                value={wDecimals}
                placeholder="18"
                onChange={(e) => setWDecimals(e.target.value)}
              />
            </Field>
            <Field label="token" hint="监听代币账户时必须填，且不能等于 address">
              <TInput mono value={wToken} placeholder="ERC20 / SPL 代币合约（可选）" onChange={(e) => setWToken(e.target.value)} />
            </Field>
          </div>
        )}
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={saveWatcher}>
            保存监听
          </Button>
        </div>
        <h4 className="sub">当前监听</h4>
        {watchersError ? <ErrorNote error={watchersError} /> : null}
        {watchers !== null && (
          <Table
            rows={watchers}
            empty="（还没有监听）"
            cols={[
              { label: "id", render: (w) => <span className="num">{String(watchId(w))}</span> },
              { label: "chain", render: (w) => w.chain },
              { label: "address", render: (w) => <span className="mono" title={w.address}>{short(w.address, 10, 6)}</span> },
              { label: "备注", render: (w) => w.label },
              { label: "频道", render: (w) => <span className="mono">{w.channel_id || "—"}</span> },
              {
                label: "阈值",
                render: (w) => (w.min_delta === null || w.min_delta === undefined ? "任何变动" : String(w.min_delta)),
              },
              { label: "代币", render: (w) => (w.symbol ? w.symbol + " (" + w.decimals + ")" : "—") },
              { label: "启用", render: (w) => (w.active ? <Chip tone="g">是</Chip> : <Chip tone="w">否</Chip>) },
              {
                label: "最近块",
                render: (w) => (
                  <span className="num">
                    {String(w.last_block === null || w.last_block === undefined ? "—" : w.last_block)}
                  </span>
                ),
              },
              {
                label: "统计",
                render: (w) =>
                  w.stats ? <Chip>{(w.stats.events || 0) + " 事件 / " + (w.stats.notified || 0) + " 通知"}</Chip> : "—",
              },
              {
                label: "操作",
                render: (w) => (
                  <div className="row">
                    <Button size="sm" onClick={() => toggleWatcher(w)}>
                      {w.active ? "停用" : "启用"}
                    </Button>
                    <Button size="sm" onClick={() => renameWatcher(w)}>
                      改名
                    </Button>
                    <Button size="sm" className="danger" onClick={() => deleteWatcher(w)}>
                      删除
                    </Button>
                  </div>
                ),
              },
            ]}
          />
        )}
        {wOut && <ResultBox title={wOut.title} payload={wOut.payload} />}
      </Section>

      <Section title="白名单" note="声明「这个链上地址属于本频道成员」，用于把收款关联到人">
        <div className="grid3">
          <Field label="chain">
            <TSelect label="chain" value={lChain} onChange={setLChain} options={WEB3_CHAINS.map((c) => [c, c])} />
          </Field>
          <Field label="address">
            <TInput mono value={lAddr} placeholder={addrHint("evm")} onChange={(e) => setLAddr(e.target.value)} />
          </Field>
          <Field label="channel_id">
            <TSelect label="channel_id" value={lChannel || defaultChannel} onChange={setLChannel} options={channelOptions} />
          </Field>
          <Field label="tag">
            <TInput value={lTag} placeholder="tag（例如 主账户）" onChange={(e) => setLTag(e.target.value)} />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={addWhitelist}>
            声明归属
          </Button>
          <Button className="danger" onClick={removeWhitelist}>
            移除所选
          </Button>
        </div>
        {whitelistError ? <ErrorNote error={whitelistError} /> : null}
        {whitelist !== null && (
          <Table
            rows={whitelist}
            empty="（该链下还没有白名单）"
            cols={[
              { label: "chain", render: (e) => e.chain },
              { label: "address", render: (e) => <span className="mono" title={e.address}>{e.address}</span> },
              { label: "频道", render: (e) => <span className="mono">{e.channel_id || "—"}</span> },
              { label: "tag", render: (e) => e.tag },
              {
                label: "授予 epoch",
                render: (e) => String(e.granted_epoch === null || e.granted_epoch === undefined ? "待下发" : e.granted_epoch),
              },
              { label: "添加于", render: (e) => ago(e.created_at_ms) },
            ]}
          />
        )}
        {lOut && <ResultBox title={lOut.title} payload={lOut.payload} />}
      </Section>

      <Section title="链上事件" note="金额一律是主单位小数的字符串，不做浮点">
        <div className="row">
          <div style={{ width: 130 }}>
            <TSelect
              label="链"
              value={eChain}
              onChange={setEChain}
              options={[["", "全部链"]].concat(WEB3_CHAINS.map((c) => [c, c])) as [string, string][]}
            />
          </div>
          <TInput
            mono
            className="mini"
            value={eAddr}
            placeholder="按地址过滤"
            style={{ width: "auto", minWidth: 180 }}
            onChange={(e) => setEAddr(e.target.value)}
          />
          <div style={{ width: 110 }}>
            <TSelect label="条数" value={eLim} onChange={setELim} options={[["50", "50 条"], ["200", "200 条"]]} />
          </div>
          <div style={{ width: 130 }}>
            <TSelect
              label="通知"
              value={eNot}
              onChange={setENot}
              options={[["", "全部"], ["1", "仅已通知"], ["0", "仅未通知"]]}
            />
          </div>
          <Button size="sm" variant="filled" onClick={refreshEvents}>
            查询
          </Button>
        </div>
        {eventsError ? <ErrorNote error={eventsError} /> : null}
        {events !== null && (
          <Table
            rows={events}
            empty="（没有事件）"
            cols={[
              { label: "时间", render: (e) => localDate(e.observed_at_ms).slice(5) },
              { label: "chain", render: (e) => e.chain },
              { label: "地址", render: (e) => <span className="mono" title={e.address}>{short(e.address, 8, 5)}</span> },
              { label: "方向", render: (e) => <Chip tone={e.direction === "in" ? "g" : "w"}>{e.direction}</Chip> },
              { label: "资产", render: (e) => e.asset || "原生币" },
              { label: "金额", render: (e) => <span className="num">{String(e.amount)}</span> },
              { label: "区块", render: (e) => <span className="num">{String(e.block_number)}</span> },
              { label: "交易", render: (e) => <span className="mono" title={e.tx_hash}>{short(e.tx_hash, 10, 6)}</span> },
              { label: "通知", render: (e) => (e.notified ? <Chip tone="g">已通知</Chip> : <Chip tone="w">未通知</Chip>) },
            ]}
          />
        )}
      </Section>
    </>
  );
}
