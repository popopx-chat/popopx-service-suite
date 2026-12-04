import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { Check, TargetsBox, TInput, TSelect } from "../controls";
import { ago, cr, fmtInt, fromLocalInput, inOrAgo, lab, localDate, n, short } from "../format";
import type { Targets } from "../models";
import { useConsole } from "../store";
import {
  Chip,
  CopyButton,
  Diagnostics,
  ErrorNote,
  Field,
  InviteLinkRow,
  KV,
  PanelHead,
  QrImage,
  ResultBox,
  Section,
  Table,
  TextArea,
} from "../ui";

export function ChannelsPanel() {
  const { state, toast, loadChannels } = useConsole();
  const [rows, setRows] = useState<any[]>([]);
  const [listError, setListError] = useState<unknown>(null);
  const [selected, setSelected] = useState("");
  const [detail, setDetail] = useState<any>(null);
  const [detailError, setDetailError] = useState<unknown>(null);
  const [qrSvg, setQrSvg] = useState("");
  const [qrError, setQrError] = useState("");
  const [rotateOut, setRotateOut] = useState<unknown>(null);
  const [uriOut, setUriOut] = useState<unknown>(null);
  const [members, setMembers] = useState<any[]>([]);
  const [memberFilter, setMemberFilter] = useState("");
  const [memberOut, setMemberOut] = useState<unknown>(null);
  const [grantOut, setGrantOut] = useState<any[] | null>(null);
  const [memberError, setMemberError] = useState<unknown>(null);
  const [createOut, setCreateOut] = useState<unknown>(null);

  const [newId, setNewId] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newRelay, setNewRelay] = useState("");
  const [newGroup, setNewGroup] = useState("");

  const [rotExp, setRotExp] = useState("");
  const [rotRevoke, setRotRevoke] = useState(true);
  const [rotNotify, setRotNotify] = useState(true);

  const [memDays, setMemDays] = useState("30");
  const [memCredits, setMemCredits] = useState("0");
  const [memRef, setMemRef] = useState("console");
  const [memTargets, setMemTargets] = useState<Targets>({ contact_ids: [] });

  async function refreshList() {
    try {
      const list = await loadChannels(true);
      setRows(list);
      setListError(null);
      if (list.length && !selected) {
        show(list[0].channel_id);
      }
      return list;
    } catch (e) {
      setListError(e);
      return [];
    }
  }

  async function show(channelId: string) {
    setSelected(String(channelId));
    try {
      const r = await call("channelGet", { params: { channel_id: channelId } });
      setDetail(r);
      setDetailError(null);
      setQrSvg("");
      setQrError("");
      setMembers(r.members || []);
      setGrantOut(null);
      setMemberOut(null);
      return r;
    } catch (e) {
      setDetailError(e);
      return null;
    }
  }

  async function loadMembers() {
    if (!selected) return;
    try {
      const res = await call("members", {
        params: { channel_id: selected },
        query: memberFilter ? { status: memberFilter } : undefined,
      });
      setMembers(res.members || []);
      setMemberError(null);
    } catch (e) {
      setMemberError(e);
    }
  }

  useEffect(() => {
    refreshList();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (selected) loadMembers();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [memberFilter]);

  const ch = (detail && detail.channel) || {};
  const rawUri = (detail && detail.public_uri) || "";
  const link = (detail && (detail.channel || {}).invite_link) || (detail && detail.invite_link) || "";
  const epochs = (detail && detail.epochs) || [];
  const activeMembers = ((detail && detail.members) || []).filter((m: any) => m.status === "active").length;
  const price = n(state.meters.key_rotation);

  async function createChannel() {
    const body: any = { title: newTitle, relay: newRelay.trim() };
    if (newId.trim()) body.channel_id = newId.trim();
    if (String(newGroup || "").trim()) body.node_group_id = Number(newGroup);
    try {
      const r = await call("channelCreate", { body });
      setCreateOut({
        ok: r.ok,
        channel_id: (r.channel || {}).channel_id,
        invite_link: r.invite_link,
        epochs: r.epochs,
      });
      toast("频道已创建，邀请链接在结果里", "good");
      await refreshList();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function rotate() {
    const epoch = ch.current_epoch || 1;
    if (!window.confirm("轮换后，epoch " + epoch + " 以下的密钥将被撤销（取决于下方开关）。确认对 " + activeMembers + " 名成员执行？")) {
      return;
    }
    if (!rotNotify) toast("未勾选下发：只有本频道的 epoch 记录会前进，成员拿不到新密钥", "bad");
    try {
      const res = await call("channelRotate", {
        params: { channel_id: selected },
        body: { expires_at_ms: fromLocalInput(rotExp), revoke_previous: rotRevoke, notify_members: rotNotify },
      });
      setRotateOut(res);
      if (res && res.errors && res.errors.length) toast(res.errors.length + " 名成员未送达，见 errors", "bad");
      await refreshList();
      await show(selected);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function grant() {
    const ids = memTargets.contact_ids || [];
    if (!ids.length) {
      toast("至少选择一个联系人", "bad");
      return;
    }
    try {
      const res = await call("memberGrant", {
        params: { channel_id: selected },
        body: { contact_ids: ids, days: Number(memDays) || 30, credits: Number(memCredits) || 0, paid_ref: memRef },
      });
      setGrantOut(res.grants || []);
      await loadMembers();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function revokeMember(m: any) {
    if (!window.confirm("收回后该成员不再收到后续 epoch。确认？")) return;
    try {
      const res = await call("memberRevoke", { params: { channel_id: selected, contact_id: m.contact_id } });
      setMemberOut(res);
      await loadMembers();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function editRelay() {
    const value = window.prompt("新的 relay 主机名（不含 @ 与路径）：", ch.relay || "");
    if (value === null) return;
    try {
      const res = await call("channelUri", { params: { channel_id: selected }, body: { relay: value.trim() } });
      setUriOut({ ok: res.ok, invite_link: res.invite_link });
      await refreshList();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function makeQr() {
    try {
      const res = await call("inviteLink", { body: { kind: "channel", channel_id: selected } });
      setQrSvg(res.qr_svg || "");
      setQrError(res.qr_error || "");
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  return (
    <>
      <PanelHead title="频道与密钥轮换" note="ZK 信封 · epoch 历史 · 成员授权" />

      <Section title="频道" note="identity_sec 永不离开网关；对外默认只给不透明邀请链接">
        {listError ? (
          <ErrorNote error={listError} />
        ) : (
          <Table
            rows={rows}
            empty="还没有频道。"
            cols={[
              {
                label: "channel_id",
                render: (r) => (
                  <a
                    href="#"
                    className="mono"
                    onClick={(e) => {
                      e.preventDefault();
                      show(r.channel_id);
                    }}
                  >
                    {r.channel_id}
                  </a>
                ),
              },
              { label: "标题", render: (r) => r.title },
              { label: "relay", render: (r) => (r.relay ? <Chip tone="g">已设置</Chip> : <Chip tone="w">未设置</Chip>) },
              { label: "epoch", render: (r) => <span className="num">{String(r.current_epoch === undefined ? "—" : r.current_epoch)}</span> },
              { label: "创建", render: (r) => ago(r.created_at_ms) },
              { label: "上次轮换", render: (r) => (r.rotated_at_ms ? ago(r.rotated_at_ms) : "从未") },
              { label: "邀请链接", render: (r) => (r.invite_link ? <InviteLinkRow text={r.invite_link} /> : <Chip tone="w">{r.invite_link_error || "需要 relay"}</Chip>) },
            ]}
          />
        )}
      </Section>

      <Section title="新建频道" note="relay 是节点群组所在的服务器主机名">
        <div className="grid2">
          <Field label="channel_id">
            <TInput mono value={newId} placeholder="留空自动生成 ch…" onChange={(e) => setNewId(e.target.value)} />
          </Field>
          <Field label="title">
            <TInput value={newTitle} placeholder="频道标题" onChange={(e) => setNewTitle(e.target.value)} />
          </Field>
          <Field label="relay">
            <TInput mono value={newRelay} placeholder="smp.example.org" onChange={(e) => setNewRelay(e.target.value)} />
          </Field>
          <Field label="node_group_id">
            <TInput type="number" value={newGroup} placeholder="节点群组 id（可选）" onChange={(e) => setNewGroup(e.target.value)} />
          </Field>
        </div>
        <div className="row">
          <Button variant="filled" onClick={createChannel}>
            创建
          </Button>
        </div>
        {createOut !== null && <ResultBox title="已创建" payload={createOut} />}
      </Section>

      <Section title="频道详情" note={selected ? "channel_id：" + selected : "选择上表任一行"}>
        {detailError ? <ErrorNote error={detailError} /> : null}
        {detail && (
          <>
            <div className="grid2">
              <KV
                pairs={[
                  ["channel_id", <span className="mono">{ch.channel_id}</span>],
                  ["title", ch.title || "—"],
                  ["relay", ch.relay ? <Chip tone="g">已设置</Chip> : <Chip tone="w">未设置</Chip>],
                  ["current_epoch", <span className="num">{String(ch.current_epoch)}</span>],
                  ["identity_pub", <span className="mono" title={ch.identity_pub_b64url}>{short(ch.identity_pub_b64url, 18, 8)}</span>],
                  ["node_group_id", String(ch.node_group_id === undefined ? "—" : ch.node_group_id)],
                ]}
              />
              <div className="field">
                <span className="field-label">邀请链接（给新成员导入的唯一入口）</span>
                <TextArea readOnly rows={3} value={link || "（缺少 relay，无法生成）"} />
                <span className="field-hint">导入只创建 epoch 1；之后的每个 epoch 由密钥帧送达</span>
                <div className="row" style={{ marginTop: 8 }}>
                  <CopyButton value={link} label="复制邀请链接" />
                  <Button size="sm" onClick={makeQr}>
                    生成二维码
                  </Button>
                  <Button size="sm" onClick={editRelay}>
                    修改 relay
                  </Button>
                  <Button size="sm" onClick={() => show(selected)}>
                    刷新链接
                  </Button>
                </div>
                {qrSvg && <QrImage svg={qrSvg} alt="频道订阅二维码" />}
                {qrError && <p className="warnline">二维码不可用：{qrError}</p>}
                {uriOut !== null && <ResultBox title="relay 已更新" payload={uriOut} />}
              </div>
            </div>
            <Diagnostics label="高级诊断：查看原始协议地址">
              <p className="hint">原始 URI 含中继服务器域名，仅供运维排查；对外请使用上方邀请链接。</p>
              <code className="mono">{rawUri || "（缺少 relay，无法生成）"}</code>
              <CopyButton value={rawUri} label="复制原始 URI" />
              <p className="hint">relay：{ch.relay || "（未设置）"}</p>
            </Diagnostics>

            <Section
              title="密钥轮换"
              note="每个被通知的成员按 key_rotation 计量扣算力"
              actions={<Chip tone="i">成员 {activeMembers} 人 · 预估 {fmtInt(activeMembers * price)} POPX-CP</Chip>}
            >
              <div className="grid3">
                <Field label="新 epoch 过期时间" hint="留空即不过期">
                  <TInput type="datetime-local" value={rotExp} onChange={(e) => setRotExp(e.target.value)} />
                </Field>
                <Check label="撤销上一 epoch" checked={rotRevoke} onChange={setRotRevoke} />
                <Check label="向成员下发新密钥" checked={rotNotify} onChange={setRotNotify} />
              </div>
              <div className="row">
                <Button variant="filled" onClick={rotate}>
                  立即轮换
                </Button>
              </div>
              {rotateOut !== null && <ResultBox title="轮换结果" payload={rotateOut} />}
            </Section>

            <Section
              title="epoch 历史"
              note="sealed_under 表示这一把密钥是在哪一代密钥之下加密送达的"
              actions={<Chip>{epochs.length} 个 epoch</Chip>}
            >
              <Table
                rows={epochs.slice().reverse()}
                empty="（尚无 epoch）"
                cols={[
                  { label: "epoch", render: (e) => <span className="num">{String(e.epoch)}</span> },
                  { label: "创建", render: (e) => localDate(e.created_at_ms).slice(0, 16) },
                  { label: "过期", render: (e) => (e.expires_at_ms ? inOrAgo(e.expires_at_ms) : "不过期") },
                  { label: "已撤销", render: (e) => (e.revoked ? <Chip tone="b">是</Chip> : "否") },
                  { label: "密封于", render: (e) => String(e.sealed_under_epoch === null || e.sealed_under_epoch === undefined ? "—" : e.sealed_under_epoch) },
                  { label: "送达", render: (e) => (e.delivered_ms ? ago(e.delivered_ms) : "—") },
                ]}
              />
            </Section>

            <Section
              title="成员"
              note="收回只撤销资格，不撤销手机里已经存在的旧密钥"
              actions={
                <>
                  <TSelect
                    label="成员状态"
                    value={memberFilter}
                    onChange={setMemberFilter}
                    options={[["", "全部状态"], ["active", "有效"], ["expired", "已过期"], ["revoked", "已收回"]]}
                  />
                  <Chip>{members.length} 行</Chip>
                </>
              }
            >
              <TargetsBox value={memTargets} onChange={setMemTargets} explicit />
              <div className="grid3" style={{ marginTop: 10 }}>
                <Field label="days" hint="到期后需要续费（再次授权）">
                  <TInput type="number" min={1} value={memDays} onChange={(e) => setMemDays(e.target.value)} />
                </Field>
                <Field label="credits" hint="0 表示这次授权不额外扣算力">
                  <TInput type="number" min={0} value={memCredits} onChange={(e) => setMemCredits(e.target.value)} />
                </Field>
                <Field label="paid_ref" hint="写进流水，便于和订单对账">
                  <TInput mono value={memRef} onChange={(e) => setMemRef(e.target.value)} />
                </Field>
              </div>
              <div className="row" style={{ marginTop: 10 }}>
                <Button variant="filled" onClick={grant}>
                  授权并下发密钥
                </Button>
                <Button onClick={loadMembers}>刷新成员表</Button>
              </div>
              {grantOut && (
                <>
                  <h4 className="sub">授权结果</h4>
                  <Table
                    rows={grantOut}
                    empty="（没有授权记录）"
                    cols={[
                      { label: "联系人", render: (g) => "#" + g.contact_id },
                      { label: "epoch", render: (g) => String(g.epoch) },
                      { label: "续期", render: (g) => (g.renewed ? "是" : "新成员") },
                      { label: "送达", render: (g) => (g.delivered ? <Chip tone="g">密钥帧已发</Chip> : <Chip tone="w">未送达</Chip>) },
                      { label: "扣费", render: (g) => cr(g.credits_charged) },
                      { label: "到期", render: (g) => localDate(g.expires_at_ms).slice(0, 16) },
                      { label: "错误", render: (g) => g.error || "—" },
                    ]}
                  />
                </>
              )}
              {memberError ? <ErrorNote error={memberError} /> : null}
              <Table
                rows={members}
                empty="（没有符合条件的成员）"
                cols={[
                  { label: "联系人", render: (m) => "#" + m.contact_id },
                  { label: "持有 epoch", render: (m) => String(m.epoch) },
                  { label: "状态", render: (m) => <Chip tone={m.status === "active" ? "g" : m.status === "revoked" ? "b" : "w"}>{lab("member_status", m.status)}</Chip> },
                  { label: "授权于", render: (m) => ago(m.granted_at_ms) },
                  { label: "到期", render: (m) => (m.expires_at_ms ? inOrAgo(m.expires_at_ms) : "—") },
                  { label: "已扣", render: (m) => cr(m.credits_spent) },
                  { label: "paid_ref", render: (m) => <span className="mono">{m.paid_ref || "—"}</span> },
                  {
                    label: "操作",
                    render: (m) =>
                      m.status !== "active" ? (
                        "—"
                      ) : (
                        <Button size="sm" className="danger" onClick={() => revokeMember(m)}>
                          收回
                        </Button>
                      ),
                  },
                ]}
              />
              {memberOut !== null && (
                <ResultBox
                  title={"收回 #" + ((memberOut as any).contact_id ? (memberOut as any).contact_id : "")}
                  payload={memberOut}
                />
              )}
            </Section>
          </>
        )}
      </Section>
    </>
  );
}
