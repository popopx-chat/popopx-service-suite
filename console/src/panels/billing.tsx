import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call } from "../api";
import { TInput } from "../controls";
import { dump, fmtInt, lab, localDate, n, short } from "../format";
import { LIMITS } from "../models";
import { useConsole } from "../store";
import { Chip, ErrorNote, Field, KV, PanelHead, ResultBox, Section, Stat, Table } from "../ui";

const METER_WHY: Record<string, string> = {
  card: "每张卡片每位收件人（含卡片更新与完成态）",
  menu_push: "每次菜单帧下发（按位计）",
  key_rotation: "频道密钥轮换，按每位在管成员计",
  ai_message: "AI 客服每轮模型回复",
  alert: "告警每一次状态跃迁（确认/解决）",
  sso_login: "免密登录每一次成功签发",
  poll: "投票每一张票",
  web3_event: "链上事件每一次有效通知",
};

export function BillingPanel() {
  const { state, toast, loadAccount } = useConsole();
  const [acct, setAcct] = useState<any>(null);
  const [acctError, setAcctError] = useState<unknown>(null);
  const [ledger, setLedger] = useState<any[]>([]);
  const [ledgerError, setLedgerError] = useState<unknown>(null);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);

  const [grantCredits, setGrantCredits] = useState("");
  const [grantWhy, setGrantWhy] = useState("");
  const [grantKey, setGrantKey] = useState("");
  const [suspWhy, setSuspWhy] = useState("");
  const [actOut, setActOut] = useState<{ title: string; payload: unknown } | null>(null);
  const [actError, setActError] = useState<unknown>(null);

  const limit = 100;

  async function refreshLedger(pageOffset = offset) {
    try {
      const r = await call("ledger", { query: { limit, offset: pageOffset } });
      setTotal(n(r.total));
      setLedger(r.entries || []);
      setLedgerError(null);
      return r;
    } catch (e) {
      setLedgerError(e);
      return null;
    }
  }

  async function refresh() {
    try {
      await loadAccount();
      const data = await call("account");
      setAcct(data);
      setAcctError(null);
      await refreshLedger();
    } catch (e) {
      setAcctError(e);
    }
  }

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function prevPage() {
    const next = Math.max(0, offset - limit);
    setOffset(next);
    refreshLedger(next);
  }

  function nextPage() {
    if (offset + limit < total) {
      const next = offset + limit;
      setOffset(next);
      refreshLedger(next);
    } else {
      toast("已是最后一页", "");
    }
  }

  async function grant() {
    if (!window.confirm("赠送不产生激活码记录，属于人工调整。确认入账？")) return;
    const c = Number(grantCredits) || 0;
    if (c <= 0) {
      toast("credits 必须是正整数", "bad");
      return;
    }
    try {
      const r = await call("billingGrant", {
        body: { credits: c, reason: grantWhy || "console_grant", idempotency_key: grantKey },
      });
      setActError(null);
      setActOut({ title: "赠送", payload: r });
      setGrantKey("");
      await refresh();
    } catch (e) {
      setActOut(null);
      setActError(e);
    }
  }

  async function goOnline() {
    if (!window.confirm("恢复在线后计量动作重新开始扣费。确认？")) return;
    try {
      const r = await call("billingOnline");
      setActError(null);
      setActOut({ title: "已上线", payload: r });
      await refresh();
    } catch (e) {
      setActOut(null);
      setActError(e);
    }
  }

  async function suspend() {
    if (!window.confirm("停用会立刻熔断全部插件（不只是新卡片）。确认停用？")) return;
    try {
      const r = await call("billingSuspend", { body: { reason: suspWhy || "manual" } });
      setActError(null);
      setActOut({ title: "已停用", payload: r });
      await refresh();
    } catch (e) {
      setActOut(null);
      setActError(e);
    }
  }

  const acc = (acct && acct.account) || {};
  const sum = (acct && acct.summary) || {};
  const fusings: Record<string, boolean> = (acct && acct.fusings) || {};
  const meters = Object.keys(state.meters)
    .sort()
    .map((k) => ({ key: k, price: n(state.meters[k]) }));
  const pageNo = Math.floor(offset / limit) + 1;

  return (
    <>
      <PanelHead title="账户与流水" note="余额 · 计量价目 · 运营动作 · 流水翻页" />

      <Section title="账户" note="默认 ONLINE；DRAFT 只在开启激活码准入时出现；余额只在流水之上">
        {acctError ? <ErrorNote error={acctError} /> : null}
        {acct && (
          <>
            <div className="stat-grid">
              <Stat label="余额" value={fmtInt(acc.balance)} sub={"expected " + fmtInt(sum.expected_balance)} />
              <Stat label="累计兑换" value={fmtInt(sum.lifetime_granted)} sub="lifetime_granted" />
              <Stat label="累计消耗" value={fmtInt(sum.lifetime_spent)} sub="lifetime_spent" />
              <Stat
                label="流水行数"
                value={fmtInt(sum.ledger_rows)}
                sub={"ledger_balanced " + (sum.ledger_balanced ? "✓" : "✗")}
              />
            </div>
            <KV
              pairs={[
                [
                  "状态",
                  <Chip tone={acc.status === "ONLINE" ? "g" : acc.status === "SUSPENDED" ? "b" : "w"}>
                    {lab("billing_status", acc.status)}
                  </Chip>,
                ],
                ["停用原因", acc.suspended_reason || "—"],
                ["可否计费", acc.is_chargeable ? "可" : "否"],
                ["需要激活码", sum.require_voucher ? "是（准入模式）" : "否（默认：开箱即用）"],
                ["停用阈值", String(sum.suspend_threshold === undefined ? "—" : sum.suspend_threshold)],
                [
                  "对账",
                  sum.ledger_balanced === false ? <Chip tone="b">余额 != granted − spent，请查诊断</Chip> : "一致",
                ],
                [
                  "发行公钥",
                  sum.official_key_configured ? (
                    <Chip tone="g">已配置</Chip>
                  ) : (
                    <Chip tone="b">未配置：无法校验兑换</Chip>
                  ),
                ],
                ["校验器", sum.verifier_configured ? "就绪" : "不可用"],
              ]}
            />
            <h4 className="sub">插件熔断（余额派生，非存储字段）</h4>
            <div className="row">
              {Object.keys(fusings).map((k) => (
                <Chip key={k} tone={fusings[k] ? "g" : "w"}>
                  {k + " " + (fusings[k] ? "可运行" : "已停止")}
                </Chip>
              ))}
            </div>
            {acc.status === "SUSPENDED" && (
              <p className="warnline">账户已停用：只有「恢复在线」能解除，充值不会自动恢复。</p>
            )}
          </>
        )}
      </Section>

      <Section title="计量价目" note="价目为 0 表示该动作免费，而不是漏配">
        <Table
          rows={meters}
          empty="（无数据）"
          cols={[
            { label: "meter", render: (m) => <span className="mono">{m.key}</span> },
            { label: "单价", num: true, render: (m) => String(m.price) },
            { label: "计费对象", render: (m) => METER_WHY[m.key] || "—" },
            { label: "状态", render: (m) => (m.price === 0 ? <Chip tone="i">免费</Chip> : "计费") },
          ]}
        />
      </Section>

      <Section title="运营动作" note="赠送与兑换在流水里可区分：兑换带 voucher_id">
        <div className="grid3">
          <Field label="credits">
            <TInput
              type="number"
              min={1}
              max={LIMITS.credits_max}
              value={grantCredits}
              placeholder="算力"
              onChange={(e) => setGrantCredits(e.target.value)}
            />
          </Field>
          <Field label="reason">
            <TInput mono value={grantWhy} placeholder="reason（例如 goodwill:2026-11）" onChange={(e) => setGrantWhy(e.target.value)} />
          </Field>
          <Field label="idempotency_key">
            <TInput
              mono
              value={grantKey}
              placeholder="idempotency_key（重复提交只入账一次）"
              onChange={(e) => setGrantKey(e.target.value)}
            />
          </Field>
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={grant}>
            赠送算力
          </Button>
          <Button onClick={goOnline}>恢复在线</Button>
          <Button className="danger" onClick={suspend}>
            停用账户
          </Button>
        </div>
        <div className="grid3" style={{ marginTop: 10 }}>
          <Field label="suspend reason">
            <TInput mono value={suspWhy} placeholder="reason（会自动加 operator: 前缀）" onChange={(e) => setSuspWhy(e.target.value)} />
          </Field>
        </div>
        {actError ? <ErrorNote error={actError} /> : null}
        {actOut && <ResultBox title={actOut.title} payload={actOut.payload} />}
      </Section>

      <Section title="流水" note="按 id 倒序（同毫秒也稳定），翻页不会重复或漏行">
        <div className="row" style={{ marginBottom: 10 }}>
          <span className="hint">
            第 {pageNo} 页 · 共 {fmtInt(total)} 行
          </span>
          <span className="grow" />
          <Button size="sm" onClick={prevPage}>
            上一页
          </Button>
          <Button size="sm" onClick={nextPage}>
            下一页
          </Button>
        </div>
        {ledgerError ? (
          <ErrorNote error={ledgerError} />
        ) : (
          <Table
            rows={ledger}
            empty="（流水为空）"
            cols={[
              { label: "id", num: true, render: (e) => e.id },
              { label: "时间", render: (e) => localDate(e.ts_ms).slice(4) },
              {
                label: "类型",
                render: (e) => (
                  <Chip
                    tone={e.kind === "grant" ? "g" : e.kind === "refund" ? "i" : e.kind === "consume" ? "" : "w"}
                  >
                    {e.kind}
                  </Chip>
                ),
              },
              { label: "金额", num: true, render: (e) => (e.kind === "consume" ? "−" : "+") + fmtInt(Math.abs(n(e.amount))) },
              { label: "余额", num: true, render: (e) => fmtInt(e.balance_after) },
              { label: "ref", render: (e) => <span className="mono" title={e.ref}>{short(e.ref, 20, 6)}</span> },
              { label: "subject", render: (e) => <span className="mono" title={e.subject}>{short(e.subject, 14, 6)}</span> },
              {
                label: "幂等键",
                render: (e) => (e.idempotency_key ? <span className="mono">{short(e.idempotency_key, 12, 4)}</span> : "—"),
              },
              {
                label: "meta",
                render: (e) =>
                  !e.meta || (typeof e.meta === "object" && !Object.keys(e.meta).length) ? (
                    "—"
                  ) : (
                    <span className="chip" title={dump(e.meta)}>
                      查看
                    </span>
                  ),
              },
            ]}
          />
        )}
      </Section>
    </>
  );
}
