import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call } from "../api";
import { TInput, TSelect } from "../controls";
import { ago, fmtInt, inOrAgo, lab, localDate, short } from "../format";
import { useConsole } from "../store";
import { Chip, CopyButton, ErrorNote, Field, KV, PanelHead, ResultBox, Section, Table } from "../ui";

const VOUCHER_STATUS = ["issued", "redeemed", "revoked", "expired"];

const STATUS_OPTIONS: [string, string][] = [
  ["", "全部状态"],
  ...VOUCHER_STATUS.map((s): [string, string] => [s, lab("voucher_status", s)]),
];

export function VouchersPanel() {
  const { toast, loadAccount } = useConsole();
  const [code, setCode] = useState("");
  const [who, setWho] = useState("");
  const [verify, setVerify] = useState<any>(null);
  const [verifyError, setVerifyError] = useState<unknown>(null);
  const [redeemOut, setRedeemOut] = useState<unknown>(null);
  const [redeemError, setRedeemError] = useState<unknown>(null);

  const [status, setStatus] = useState("");
  const [rows, setRows] = useState<any[]>([]);
  const [listError, setListError] = useState<unknown>(null);

  const [plan, setPlan] = useState("startup");
  const [qty, setQty] = useState("1");
  const [credits, setCredits] = useState("");
  const [ttl, setTtl] = useState("");

  async function refresh() {
    try {
      const r = await call("vouchers", { query: status ? { status } : undefined });
      setRows(r.vouchers || []);
      setListError(null);
      return r;
    } catch (e) {
      setListError(e);
      return null;
    }
  }

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status]);

  async function doVerify() {
    try {
      const r = await call("voucherVerify", { body: { code: code.trim() } });
      setVerify(r);
      setVerifyError(null);
    } catch (e) {
      setVerify(null);
      setVerifyError(e);
    }
  }

  async function doRedeem() {
    try {
      const pre = await call("voucherVerify", { body: { code: code.trim() } });
      setVerify(pre);
      setVerifyError(null);
      setRedeemOut(null);
      setRedeemError(null);
      if (!pre.valid) {
        toast("签名或格式不成立，未提交兑换", "bad");
        return;
      }
      const v = pre.voucher || {};
      if (!window.confirm("确认兑换：" + v.plan + " · " + fmtInt(v.credits) + " POPX-CP？兑换不可撤销。")) return;
      try {
        const r = await call("voucherRedeem", { body: { code: code.trim(), redeemed_by: who || "console" } });
        setRedeemOut(r);
        toast("已入账 " + fmtInt((r.result || {}).credits || 0) + " POPX-CP", "good");
        setCode("");
        await Promise.all([refresh(), loadAccount().catch(() => undefined)]);
      } catch (e) {
        setRedeemError(e);
      }
    } catch (e) {
      setVerify(null);
      setVerifyError(e);
    }
  }

  function buildCmd() {
    const parts = [
      "python3 official_tools/gen_voucher.py --mint",
      "--plan " + (plan || "startup"),
      "--qty " + (qty || "1"),
      "--keyring ./official_keys",
    ];
    if (credits) parts.push("--credits " + credits);
    if (ttl) parts.push("--ttl-days " + ttl);
    return parts.join(" ");
  }

  function renderVerify(r: any) {
    if (!r.valid) {
      return (
        <div className="warnline" style={{ display: "grid", gap: 6 }}>
          <div>{"校验未通过：" + (r.rule || "unknown")}</div>
          <div>{r.detail || ""}</div>
        </div>
      );
    }
    const v = r.voucher || {};
    return (
      <div className="result">
        <div className="rh">
          <b>{"签名有效 · " + lab("voucher_status", v.status)}</b>
          <Chip tone="i">{v.plan || "custom"}</Chip>
          <span className="grow" />
          <span className="num">{fmtInt(v.credits) + " POPX-CP"}</span>
        </div>
        <div className="rb" style={{ padding: "10px 12px" }}>
          <KV
            pairs={[
              ["voucher_id", <span className="mono">{v.voucher_id}</span>],
              ["code", <span className="mono">{short(v.code, 16, 8)}</span>],
              ["签发", v.issued_at_ms ? localDate(v.issued_at_ms) : "—"],
              ["过期", v.expires_at_ms ? inOrAgo(v.expires_at_ms) : "长期有效"],
              ["已用", v.redeemed_at_ms ? localDate(v.redeemed_at_ms) + " by " + (v.redeemed_by || "—") : "未兑换"],
              ["issuer", <span className="mono">{v.issuer_key_id || "—"}</span>],
              ["note", v.note || "—"],
            ]}
          />
        </div>
      </div>
    );
  }

  return (
    <>
      <PanelHead title="算力激活码" note="离线校验签名 · 兑换入账 · 铸造命令" />

      <Section title="兑换算力" note="先离线校验签名，再决定是否兑换">
        <Field label="code" hint="空格与换行会被去掉；校验不消耗激活码">
          <TInput mono spellCheck={false} value={code} placeholder="POPX-CP-…" onChange={(e) => setCode(e.target.value)} />
        </Field>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={doVerify}>
            校验
          </Button>
          <Button variant="filled" onClick={doRedeem}>
            兑换
          </Button>
          <span className="grow" />
          <Field label="redeemed_by">
            <TInput mono value={who} placeholder="redeemed_by（默认 console）" onChange={(e) => setWho(e.target.value)} />
          </Field>
        </div>
        {verifyError ? <ErrorNote error={verifyError} /> : null}
        {verify ? renderVerify(verify) : null}
        {redeemError ? <ErrorNote error={redeemError} /> : null}
        {redeemOut !== null && <ResultBox title="兑换结果" payload={redeemOut} />}
      </Section>

      <Section
        title="激活码记录"
        note="code 只显示头尾，避免截图泄露未兑换码"
        actions={
          <>
            <TSelect label="状态筛选" value={status} onChange={setStatus} options={STATUS_OPTIONS} />
            <Button size="sm" onClick={refresh}>
              刷新
            </Button>
          </>
        }
      >
        <p className="hint">兑换一次即写入流水，重复提交同一码返回同一结果</p>
        {listError ? (
          <ErrorNote error={listError} />
        ) : (
          <Table
            rows={rows}
            empty="（还没有激活码记录）"
            cols={[
              {
                label: "voucher_id",
                render: (v) => (
                  <span className="mono" title={v.voucher_id}>
                    {short(v.voucher_id, 14, 5)}
                  </span>
                ),
              },
              {
                label: "code",
                render: (v) => (
                  <span className="mono" title={v.code}>
                    {v.code || "—"}
                  </span>
                ),
              },
              { label: "套餐", render: (v) => v.plan },
              { label: "算力", num: true, render: (v) => fmtInt(v.credits) },
              {
                label: "状态",
                render: (v) => (
                  <Chip tone={v.status === "redeemed" ? "g" : v.status === "issued" ? "i" : "w"}>
                    {lab("voucher_status", v.status)}
                  </Chip>
                ),
              },
              { label: "过期", render: (v) => (v.expires_at_ms ? inOrAgo(v.expires_at_ms) : "长期") },
              { label: "兑换于", render: (v) => (v.redeemed_at_ms ? ago(v.redeemed_at_ms) : "—") },
              { label: "兑换人", render: (v) => v.redeemed_by || "—" },
              { label: "note", render: (v) => v.note || "—" },
            ]}
          />
        )}
      </Section>

      <Section title="铸造" note="私钥只存在于 official_tools/ 的 keyring，网关无法铸造">
        <div className="row">
          <TSelect
            label="套餐"
            value={plan}
            onChange={setPlan}
            options={[
              ["startup", "startup"],
              ["commercial", "commercial"],
              ["flagship", "flagship"],
            ]}
          />
          <TInput className="mini" type="number" min={1} max={50} value={qty} onChange={(e) => setQty(e.target.value)} />
          <TInput
            className="mini"
            type="number"
            value={credits}
            placeholder="credits（留空则用套餐额度）"
            onChange={(e) => setCredits(e.target.value)}
          />
          <TInput
            className="mini"
            type="number"
            value={ttl}
            placeholder="ttl-days"
            onChange={(e) => setTtl(e.target.value)}
          />
          <CopyButton value={buildCmd()} label="复制命令" />
        </div>
        <p className="hint">铸造出的 code 直接粘贴到上方「兑换」即可；也可交付给商家由其自然兑换。</p>
      </Section>
    </>
  );
}
