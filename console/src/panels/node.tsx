import { Button } from "glisse";
import { useEffect, useState } from "react";
import { ApiError, call, errorMessage } from "../api";
import { TargetsBox, TInput, TSelect } from "../controls";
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
  TextArea,
} from "../ui";

interface Outcome {
  title: string;
  payload: unknown;
}

export function NodePanel() {
  const { state, toast, loadStatus, loadContacts } = useConsole();
  const status = state.status || {};
  const svc = status.service || {};

  const [idError, setIdError] = useState<unknown>(null);
  const [qrSvg, setQrSvg] = useState("");
  const [qrError, setQrError] = useState("");
  const [busy, setBusy] = useState("");
  const [addrResults, setAddrResults] = useState<Outcome[]>([]);
  const [addrError, setAddrError] = useState<unknown>(null);

  const [profName, setProfName] = useState("");
  const [profFull, setProfFull] = useState("");
  const [profResult, setProfResult] = useState<Outcome | null>(null);
  const [profError, setProfError] = useState<unknown>(null);

  const [reqId, setReqId] = useState("");
  const [reqName, setReqName] = useState("");
  const [accResult, setAccResult] = useState<Outcome | null>(null);
  const [accError, setAccError] = useState<unknown>(null);

  const [sendTargets, setSendTargets] = useState<Targets>({ contact_ids: [] });
  const [sendOne, setSendOne] = useState("0");
  const [msg, setMsg] = useState("");
  const [sendResult, setSendResult] = useState<Outcome | null>(null);
  const [sendError, setSendError] = useState<unknown>(null);

  useEffect(() => {
    loadStatus().catch((e) => setIdError(e));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function makeQr() {
    setBusy("qr");
    try {
      const r = await call("inviteLink", { body: { kind: "service_account" } });
      setQrSvg(r.qr_svg || "");
      setQrError(r.qr_error || "");
    } catch (e) {
      toast(errorMessage(e), "bad");
    } finally {
      setBusy("");
    }
  }

  async function applyAddress(rotate: boolean) {
    setBusy(rotate ? "rotate" : "apply");
    try {
      const r = await call("nodeAddress", { body: rotate ? { rotate: true } : {} });
      setAddrResults((rows) => [
        ...rows,
        {
          title: rotate ? "已轮换" : "地址",
          payload: { ok: r.ok, contact_link: r.contact_link, contact_link_error: r.contact_link_error },
        },
      ]);
      setAddrError(null);
      setIdError(null);
      await loadStatus();
    } catch (e) {
      setAddrError(e);
    } finally {
      setBusy("");
    }
  }

  function rotateAddress() {
    if (!window.confirm("轮换会废弃当前地址：旧联系人仍然保留，但新用户无法再用旧地址添加。确认轮换？")) return;
    applyAddress(true);
  }

  async function saveProfile() {
    setBusy("profile");
    try {
      const r = await call("nodeProfile", { body: { display_name: profName, full_name: profFull } });
      setProfResult({ title: "已保存", payload: r });
      setProfError(null);
    } catch (e) {
      setProfError(e);
    } finally {
      setBusy("");
    }
  }

  async function acceptRequest() {
    setBusy("accept");
    try {
      const r = await call("nodeAccept", { body: { contact_request_id: reqId.trim(), display_name: reqName } });
      setAccResult({ title: "已接受", payload: r });
      setAccError(null);
      await loadContacts(true);
    } catch (e) {
      setAccError(e);
    } finally {
      setBusy("");
    }
  }

  async function listNodeContacts() {
    setBusy("nodeContacts");
    try {
      const r = await call("nodeContacts");
      setAccResult({ title: "节点联系人", payload: r });
      setAccError(null);
    } catch (e) {
      setAccError(e);
    } finally {
      setBusy("");
    }
  }

  const sendIds = (sendTargets.contact_ids || []).map((id) => Number(id)).filter((id) => id > 0);
  const oneOptions: [string, string][] = sendIds.length
    ? sendIds.map((id): [string, string] => [String(id), "#" + id])
    : [["0", "（先选择上方联系人）"]];
  const oneValue = sendIds.indexOf(Number(sendOne)) >= 0 ? sendOne : sendIds.length ? String(sendIds[0]) : "0";

  async function sendMessage() {
    const id = Number(oneValue);
    if (!id) {
      setSendError(new ApiError("请先选择收件人", { status: 0, code: "no_target" }));
      return;
    }
    setBusy("send");
    try {
      const r = await call("sendText", { body: { contact_id: id, text: msg } });
      setSendResult({ title: "发送结果", payload: r });
      setSendError(null);
      if (r && r.queued) toast("节点当前不可达，已入队等待", "");
    } catch (e) {
      setSendError(e);
    } finally {
      setBusy("");
    }
  }

  return (
    <>
      <PanelHead title="服务号与节点" note="身份地址 · 资料 · 联系人申请 · 文本帧" />

      <Section title="服务号身份" note="地址即 iPhone 扫描的那串文本">
        {idError ? (
          <>
            <ErrorNote error={idError} />
            <div className="row" style={{ marginTop: 10 }}>
              <Button
                size="sm"
                loading={busy === "status"}
                onClick={() => {
                  setBusy("status");
                  loadStatus()
                    .then(() => setIdError(null))
                    .catch((e) => setIdError(e))
                    .finally(() => setBusy(""));
                }}
              >
                重试
              </Button>
            </div>
          </>
        ) : (
          <>
            <KV
              pairs={[
                ["service_id", <span className="mono">{svc.service_id || "—"}</span>],
                ["显示名", svc.display_name || "—"],
                [
                  "对外地址",
                  svc.public_base_url ? (
                    <a className="mono" href={svc.public_base_url} target="_blank" rel="noopener noreferrer">
                      {svc.public_base_url}
                    </a>
                  ) : (
                    "—"
                  ),
                ],
                [
                  "邀请链接",
                  svc.contact_link ? (
                    <InviteLinkRow text={svc.contact_link} />
                  ) : (
                    <Chip tone="w">{svc.contact_link_error || "尚未生成"}</Chip>
                  ),
                ],
                [
                  "订阅二维码",
                  <div className="row">
                    <Button size="sm" loading={busy === "qr"} onClick={makeQr}>
                      生成二维码
                    </Button>
                    {svc.contact_link ? <CopyButton value={svc.contact_link} label="复制邀请链接" /> : null}
                  </div>,
                ],
              ]}
            />
            {qrSvg || qrError ? <QrImage svg={qrSvg} alt="服务号名片二维码" /> : null}
            {qrError ? <p className="warnline">二维码不可用：{qrError}</p> : null}
            <Diagnostics label="高级诊断：查看原始协议地址">
              <p className="hint">原始地址含中继服务器域名，仅供运维排查；对外请使用上方邀请链接。</p>
              <code className="mono">{svc.contact_address || "（未申请）"}</code>
              {svc.contact_address ? <CopyButton value={svc.contact_address} label="复制原始地址" /> : null}
            </Diagnostics>
            <div className="row">
              <Button variant="filled" loading={busy === "apply"} onClick={() => applyAddress(false)}>
                申请/复用地址
              </Button>
              <Button className="danger" loading={busy === "rotate"} onClick={rotateAddress}>
                轮换地址
              </Button>
              <span className="hint">轮换只影响添加方式，不影响既有会话密钥（那在「联系人」里逐人操作）。</span>
            </div>
            {addrError ? <ErrorNote error={addrError} /> : null}
            {addrResults.map((item, i) => (
              <ResultBox key={i} title={item.title} payload={item.payload} />
            ))}
          </>
        )}
      </Section>

      <Section title="显示名" note="PUT /api/v1/node/profile 改写节点侧的资料">
        <div className="grid2">
          <Field label="display_name">
            <TInput value={profName} placeholder="服务号显示名" onChange={(e) => setProfName(e.target.value)} />
          </Field>
          <Field label="full_name">
            <TInput value={profFull} placeholder="完整名称（可选）" onChange={(e) => setProfFull(e.target.value)} />
          </Field>
        </div>
        <div className="row">
          <Button variant="filled" loading={busy === "profile"} onClick={saveProfile}>
            保存资料
          </Button>
          <span className="hint">空字符串表示不修改该字段。</span>
        </div>
        {profError ? <ErrorNote error={profError} /> : null}
        {profResult && <ResultBox title={profResult.title} payload={profResult.payload} />}
      </Section>

      <Section title="接受联系人申请" note="服务号不会自动通过；打开自动接受可省去这一步">
        <div className="grid2">
          <Field label="contact_request_id">
            <TInput
              mono
              value={reqId}
              placeholder="contact_request_id（可在节点客户端复制）"
              onChange={(e) => setReqId(e.target.value)}
            />
          </Field>
          <Field label="display_name">
            <TInput value={reqName} placeholder="备注名（可选）" onChange={(e) => setReqName(e.target.value)} />
          </Field>
        </div>
        <div className="row">
          <Button loading={busy === "accept"} onClick={acceptRequest}>
            接受
          </Button>
          <Button loading={busy === "nodeContacts"} onClick={listNodeContacts}>
            列出节点待处理申请
          </Button>
          <span className="hint">自动接受开关在「设置」里。</span>
        </div>
        {accError ? <ErrorNote error={accError} /> : null}
        {accResult && <ResultBox title={accResult.title} payload={accResult.payload} />}
      </Section>

      <Section title="发送文本" note="协议里的 text 帧，用于系统通知与人工回复">
        <div className="field">
          <span className="field-label">收件人</span>
          <TargetsBox value={sendTargets} onChange={setSendTargets} explicit />
          <span className="field-hint">本接口一次只发给一个联系人；多人请用「卡片下发」。</span>
        </div>
        <div style={{ maxWidth: 320, marginTop: 8 }}>
          <TSelect label="收件人（单选）" value={oneValue} onChange={setSendOne} options={oneOptions} />
        </div>
        <Field label="内容">
          <TextArea
            rows={3}
            placeholder="文本内容（不使用 ECO 前缀，按纯文本发送）"
            value={msg}
            onChange={(e) => setMsg(e.target.value)}
          />
        </Field>
        <div className="row">
          <Button variant="filled" loading={busy === "send"} onClick={sendMessage}>
            发送
          </Button>
        </div>
        {sendError ? <ErrorNote error={sendError} /> : null}
        {sendResult && <ResultBox title={sendResult.title} payload={sendResult.payload} />}
      </Section>
    </>
  );
}
