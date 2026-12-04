import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { Check, TInput, TSelect } from "../controls";
import { ago, fmtInt, localDate, n, short } from "../format";
import { useConsole } from "../store";
import { Chip, CodeBlock, ErrorNote, Field, KV, PanelHead, ResultBox, Section, Table } from "../ui";

const SCOPE_LABELS: [string, string][] = [
  ["catalog:read", "读目录"],
  ["catalog:write", "写目录"],
  ["plugin:invoke", "调插件"],
  ["channel:publish", "发频道"],
  ["booking:manage", "订单结算"],
  ["metering:read", "读计量"],
];

export function CatalogPanel() {
  const { toast } = useConsole();
  const [cat, setCat] = useState("");
  const [pricing, setPricing] = useState("");
  const [q, setQ] = useState("");
  const [services, setServices] = useState<any[] | null>(null);
  const [detail, setDetail] = useState<any>(null);
  const [listError, setListError] = useState<unknown>(null);
  const [revStatus, setRevStatus] = useState("pending_review");
  const [review, setReview] = useState<any[] | null>(null);
  const [manifest, setManifest] = useState("");
  const [replace, setReplace] = useState(false);
  const [quota, setQuota] = useState("");
  const [quotaWindow, setQuotaWindow] = useState("");
  const [regOut, setRegOut] = useState<unknown>(null);
  const [meterService, setMeterService] = useState("");
  const [statusCode, setStatusCode] = useState("200");
  const [cost, setCost] = useState("1");
  const [enforce, setEnforce] = useState(true);
  const [usage, setUsage] = useState<any>(null);

  const [tkLabel, setTkLabel] = useState("");
  const [tkService, setTkService] = useState("");
  const [tkPlugins, setTkPlugins] = useState("");
  const [tkDays, setTkDays] = useState("");
  const [tkScopes, setTkScopes] = useState<string[]>([]);
  const [minted, setMinted] = useState<any>(null);
  const [tkTokens, setTkTokens] = useState<any[] | null>(null);
  const [tkAudit, setTkAudit] = useState<any[] | null>(null);

  async function loadList() {
    const query: Record<string, unknown> = {};
    if (cat) query.category = cat;
    if (pricing) query.pricing = pricing;
    if (q.trim()) query.query = q.trim();
    try {
      const r = await call("catalogList", { query });
      setServices(r.services || []);
      setListError(null);
    } catch (e) {
      setListError(e);
    }
  }

  async function loadReview() {
    try {
      const r = await call("catalogAdminList", { query: { status: revStatus, limit: 100 } });
      setReview(r.services || []);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function loadUsage() {
    const serviceId = meterService.trim();
    if (!serviceId) {
      toast("先填写 service_id（可在目录行点「用量」）", "bad");
      return;
    }
    try {
      const r = await call("catalogUsage", { params: { service_id: serviceId }, query: { limit: 50 } });
      setUsage(r);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function loadTokens() {
    try {
      const r = await call("serviceTokens");
      setTkTokens(r.tokens || []);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function loadTokenAudit() {
    try {
      const r = await call("serviceTokenAudit", { query: { limit: 100 } });
      setTkAudit(r.audit || []);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  useEffect(() => {
    loadList();
    loadReview();
    loadTokens();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function openDetail(serviceId: string) {
    try {
      const r = await call("catalogGet", { params: { service_id: serviceId } });
      setDetail(r.service);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function removeService(serviceId: string) {
    if (!window.confirm("下架后浏览与详情不再返回该服务；确认？")) return;
    try {
      await call("catalogRemove", { params: { service_id: serviceId } });
      await loadList();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function reviewAct(serviceId: string, action: string, promptText?: string) {
    let reason = "";
    if (promptText) {
      const value = window.prompt(promptText, "");
      if (value === null) return;
      reason = value;
    }
    try {
      await call("catalogReview", { params: { service_id: serviceId }, body: { action, reason } });
      await loadReview();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function submit(serviceId: string) {
    try {
      await call("catalogSubmit", { params: { service_id: serviceId }, body: { action: "submit" } });
      await loadReview();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function register() {
    let parsed: any;
    try {
      parsed = JSON.parse(manifest);
    } catch (e) {
      toast("manifest 不是合法 JSON：" + (e as Error).message, "bad");
      return;
    }
    const body: any = { manifest: parsed, replace };
    if (quota) body.quota_calls = n(quota);
    if (quotaWindow) body.quota_window_ms = n(quotaWindow);
    try {
      const r = await call("catalogRegister", { body });
      setRegOut(r);
      toast("已校验并上架", "good");
      await loadList();
      await loadReview();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function record() {
    try {
      const r = await call("catalogRecord", {
        params: { service_id: meterService.trim() },
        body: { status_code: n(statusCode), cost: n(cost), enforce_quota: enforce },
      });
      setRegOut(r);
      await loadUsage();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function mintToken() {
    const body: any = {
      label: tkLabel.trim(),
      service_id: tkService.trim(),
      scopes: tkScopes,
    };
    const plugins = tkPlugins
      .split(",")
      .map((p) => p.trim())
      .filter((p) => !!p);
    if (plugins.length) body.allowed_plugins = plugins;
    if (tkDays) body.expires_in_days = n(tkDays);
    try {
      const r = await call("serviceTokenMint", { body });
      setMinted(r);
      toast("服务令牌已创建", "good");
      await loadTokens();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function revokeToken(id: string) {
    if (!window.confirm("吊销即时生效，确认？")) return;
    try {
      await call("serviceTokenRevoke", { params: { token_id: id } });
      await loadTokens();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  return (
    <>
      <PanelHead title="服务目录与计量" note="开放服务目录 · 审核发布 · 匿名计量 · pxs_ 服务令牌" />

      <Section
        title="服务目录"
        note="公开只读：任何客户端都可浏览；上架、下架与计量写入仅限本机管理员"
        actions={
          <>
            <TSelect
              label="分类"
              value={cat}
              onChange={setCat}
              options={[["", "全部分类"], ["translation", "translation"], ["media", "media"], ["booking", "booking"], ["ai_tool", "ai_tool"]]}
            />
            <TSelect
              label="定价"
              value={pricing}
              onChange={setPricing}
              options={[["", "全部定价"], ["free", "free"], ["per_call", "per_call"], ["subscription", "subscription"]]}
            />
            <TInput className="mini" placeholder="按名称 / id / 描述搜索" value={q} onChange={(e) => setQ(e.target.value)} />
            <Button size="sm" onClick={loadList}>
              搜索
            </Button>
          </>
        }
      >
        {listError ? <ErrorNote error={listError} /> : null}
        {services !== null && (
          <Table
            rows={services}
            empty="（目录为空：在下方粘贴 manifest 上架第一个服务）"
            cols={[
              { label: "service_id", render: (s) => <span className="mono">{s.service_id}</span> },
              { label: "名称", render: (s) => <b>{s.name}</b> },
              { label: "分类", render: (s) => <Chip tone="i">{s.category}</Chip> },
              { label: "定价", render: (s) => <Chip tone={s.pricing === "free" ? "g" : undefined}>{s.pricing}</Chip> },
              {
                label: "单价",
                render: (s) =>
                  s.price_per_call_cp === null || s.price_per_call_cp === undefined ? (
                    <span className="nil">—</span>
                  ) : (
                    <span className="num">{fmtInt(s.price_per_call_cp)} CP</span>
                  ),
              },
              { label: "签名", render: (s) => <Chip tone={s.signed ? "g" : "w"}>{s.signed ? "已签" : "未签"}</Chip> },
              {
                label: "配额",
                render: (s) =>
                  !s.quota_calls ? "不限" : fmtInt(s.quota_calls) + " / " + Math.round(s.quota_window_ms / 60000) + " 分钟",
              },
              {
                label: "操作",
                render: (s) => (
                  <span className="row">
                    <Button size="sm" onClick={() => openDetail(s.service_id)}>
                      详情
                    </Button>
                    <Button
                      size="sm"
                      onClick={() => {
                        setMeterService(s.service_id);
                        loadUsage();
                      }}
                    >
                      用量
                    </Button>
                    <Button size="sm" className="danger" onClick={() => removeService(s.service_id)}>
                      下架
                    </Button>
                  </span>
                ),
              },
            ]}
          />
        )}
        {detail && (
          <div className="result">
            <div className="rh">
              <b>{detail.name}</b>
              <Chip tone="i">{detail.service_id}</Chip>
              <span className="grow" />
              <Chip tone={detail.signed ? "g" : "w"}>{detail.signed ? "签名有效" : "未签名"}</Chip>
            </div>
            <div className="rb">
              <KV
                pairs={[
                  ["描述", detail.description || "—"],
                  ["能力", <span className="row">{(detail.capabilities || []).map((c: string) => <Chip key={c}>{c}</Chip>)}</span>],
                  ["版本", <span className="mono">{detail.api_version}</span>],
                  ["endpoint", <span className="mono">{detail.endpoint || "（未声明）"}</span>],
                  ["公钥", <span className="mono">{detail.public_key ? short(detail.public_key, 12, 8) : "—"}</span>],
                  ["算法", <span className="mono">{detail.key_algorithm || "—"}</span>],
                  ["manifest 哈希", <span className="mono">{detail.manifest_hash}</span>],
                  ["manifest", <CodeBlock value={detail.manifest || {}} />],
                ]}
              />
            </div>
          </div>
        )}
      </Section>

      <Section
        title="审核与发布"
        note="draft → pending_review → approved → published；驳回带原因、可暂停，公开目录只返回 published"
        actions={
          <>
            <TSelect
              label="状态"
              value={revStatus}
              onChange={setRevStatus}
              options={[
                ["pending_review", "pending_review（待审）"],
                ["draft", "draft"],
                ["approved", "approved"],
                ["rejected", "rejected"],
                ["published", "published"],
                ["suspended", "suspended"],
              ]}
            />
            <Button size="sm" onClick={loadReview}>
              刷新队列
            </Button>
          </>
        }
      >
        {review !== null && (
          <Table
            rows={review}
            empty="（该状态下没有条目）"
            cols={[
              { label: "service_id", render: (s) => <span className="mono">{s.service_id}</span> },
              { label: "名称", render: (s) => s.name },
              {
                label: "状态",
                render: (s) => (
                  <Chip tone={s.status === "published" ? "g" : s.status === "rejected" || s.status === "suspended" ? "w" : undefined}>
                    {s.status}
                  </Chip>
                ),
              },
              { label: "原因", render: (s) => s.status_reason || "—" },
              { label: "更新时间", render: (s) => ago(s.updated_at_ms) },
              {
                label: "操作",
                render: (s) => (
                  <span className="row">
                    {(s.status === "draft" || s.status === "rejected") && (
                      <Button size="sm" onClick={() => submit(s.service_id)}>
                        提交审核
                      </Button>
                    )}
                    {s.status === "pending_review" && (
                      <>
                        <Button size="sm" onClick={() => reviewAct(s.service_id, "approve")}>
                          通过
                        </Button>
                        <Button size="sm" className="danger" onClick={() => reviewAct(s.service_id, "reject", "驳回原因（必填，最多 280 字）：")}>
                          驳回
                        </Button>
                      </>
                    )}
                    {s.status === "approved" && (
                      <Button size="sm" variant="filled" onClick={() => reviewAct(s.service_id, "publish")}>
                        发布
                      </Button>
                    )}
                    {s.status === "published" && (
                      <Button size="sm" className="danger" onClick={() => reviewAct(s.service_id, "suspend", "暂停原因（可选）：")}>
                        暂停
                      </Button>
                    )}
                    {["draft", "rejected", "pending_review", "approved", "published"].indexOf(s.status) < 0 && <span className="nil">—</span>}
                  </span>
                ),
              },
            ]}
          />
        )}
      </Section>

      <Section title="本地开发者上架" note="manifest 按 popopx.service.manifest.v1 校验；替换已有条目需显式勾选">
        <Field label="manifest（JSON）" hint="service_id 与 manifest 哈希由网关计算，不要填签名">
          <textarea
            className="textarea"
            rows={10}
            spellCheck={false}
            value={manifest}
            placeholder={'{\n  "schema": "popopx.service.manifest.v1",\n  "service_id": "demo.translate",\n  "name": "示例翻译",\n  "category": "translation",\n  "capabilities": ["translate.text"],\n  "pricing": "free",\n  "api_version": "1"\n}'}
            onChange={(e) => setManifest(e.target.value)}
          />
        </Field>
        <div className="row" style={{ marginTop: 10 }}>
          <Check label="替换已有条目（同 service_id）" checked={replace} onChange={setReplace} />
          <span className="grow" />
          <TInput className="mini" type="number" min={1} placeholder="quota_calls（留空不限）" value={quota} onChange={(e) => setQuota(e.target.value)} />
          <TInput className="mini" type="number" min={1} placeholder="quota_window_ms（默认 86400000）" value={quotaWindow} onChange={(e) => setQuotaWindow(e.target.value)} />
          <Button variant="filled" onClick={register}>
            校验并上架
          </Button>
        </div>
        {regOut !== null && <ResultBox title="上架结果" payload={regOut} />}
      </Section>

      <Section title="匿名用量计量" note="账本只有 service_id、时间窗、调用次数与状态码；身份与正文类字段会被拒绝">
        <div className="row">
          <TInput mono placeholder="service_id" value={meterService} onChange={(e) => setMeterService(e.target.value)} />
          <TInput className="mini" type="number" min={100} max={599} value={statusCode} onChange={(e) => setStatusCode(e.target.value)} />
          <TInput className="mini" type="number" min={1} max={1000} value={cost} onChange={(e) => setCost(e.target.value)} />
          <Check label="超配额时拒绝（enforce_quota）" checked={enforce} onChange={setEnforce} />
          <span className="grow" />
          <Button variant="filled" onClick={record}>
            记一次调用
          </Button>
          <Button onClick={loadUsage}>读取汇总</Button>
        </div>
        {usage && (
          <>
            <div className="row" style={{ margin: "10px 0" }}>
              <Chip tone="i">总调用 {fmtInt(usage.total_calls)}</Chip>
              {usage.quota_calls ? (
                <Chip>
                  配额 {fmtInt(usage.quota_calls)} / {Math.round(usage.quota_window_ms / 60000)} 分钟
                </Chip>
              ) : (
                <Chip>未设配额</Chip>
              )}
              {Object.keys(usage.by_status || {}).map((code) => (
                <Chip key={code} tone={code === "200" ? "g" : "w"}>
                  HTTP {code} × {fmtInt(usage.by_status[code])}
                </Chip>
              ))}
            </div>
            <Table
              rows={usage.windows || []}
              empty="（该服务还没有用量记录）"
              cols={[
                { label: "时间窗起点", render: (w) => localDate(w.window_start_ms) },
                { label: "状态码", render: (w) => String(w.status_code) },
                { label: "调用次数", render: (w) => <span className="num">{fmtInt(w.calls)}</span> },
                { label: "最近更新", render: (w) => ago(w.updated_at_ms) },
              ]}
            />
          </>
        )}
      </Section>

      <Section title="服务令牌（pxs_ · 按服务隔离）" note="库中只有哈希与前缀，明文仅创建响应出现一次；吊销在下一个请求即生效；审计不含调用者与正文">
        <Field label="绑定服务" hint="一个令牌只服务一个 service_id；跨服务访问会被中间件以 insufficient_scope 拒绝">
          <div className="row">
            <TInput className="mini" placeholder="标签（必填）" value={tkLabel} onChange={(e) => setTkLabel(e.target.value)} />
            <TInput className="mini" mono placeholder="service_id，例如 demo.translate" value={tkService} onChange={(e) => setTkService(e.target.value)} />
            <TInput className="mini" type="number" min={1} max={3650} placeholder="有效天数（留空长期）" value={tkDays} onChange={(e) => setTkDays(e.target.value)} />
          </div>
        </Field>
        <div className="row" style={{ marginTop: 10 }}>
          {SCOPE_LABELS.map(([scopeKey, label]) => (
            <Check
              key={scopeKey}
              label={label + " · " + scopeKey}
              checked={tkScopes.indexOf(scopeKey) >= 0}
              onChange={(on) => setTkScopes((current) => (on ? [...current, scopeKey] : current.filter((s) => s !== scopeKey)))}
            />
          ))}
        </div>
        <div className="row" style={{ marginTop: 10 }}>
          <TInput mono className="mini" placeholder="allowed_plugins（逗号分隔，仅 plugin:invoke 需要）" value={tkPlugins} onChange={(e) => setTkPlugins(e.target.value)} />
          <span className="grow" />
          <Button variant="filled" onClick={mintToken}>
            创建令牌
          </Button>
        </div>
        {minted && (
          <div className="result">
            <div className="rh">
              <b>令牌只显示这一次</b>
              <Chip tone="i">{minted.service_id}</Chip>
            </div>
            <div className="rb">
              <KV
                pairs={[
                  ["id", <span className="mono">{minted.id}</span>],
                  ["token", <span className="mono">{minted.token}</span>],
                  ["scopes", (minted.scopes || []).join(", ")],
                  ["allowed_plugins", (minted.allowed_plugins || []).join(", ") || "—"],
                ]}
              />
            </div>
          </div>
        )}
        <div className="row" style={{ margin: "12px 0" }}>
          <Button size="sm" onClick={loadTokens}>
            刷新令牌
          </Button>
          <Button size="sm" onClick={loadTokenAudit}>
            读取审计
          </Button>
        </div>
        {tkTokens !== null && (
          <Table
            rows={tkTokens}
            empty="（还没有服务令牌）"
            cols={[
              { label: "id", render: (t) => <span className="mono">{t.id}</span> },
              { label: "服务", render: (t) => <Chip tone="i">{t.service_id}</Chip> },
              { label: "标签", render: (t) => t.label },
              { label: "前缀", render: (t) => <span className="mono">{t.token_prefix + "…"}</span> },
              { label: "scopes", render: (t) => (t.scopes || []).join(", ") },
              { label: "插件", render: (t) => (t.allowed_plugins || []).join(", ") || "—" },
              {
                label: "状态",
                render: (t) =>
                  t.revoked ? (
                    <Chip tone="w">已吊销</Chip>
                  ) : t.expires_at_ms && t.expires_at_ms < Date.now() ? (
                    <Chip tone="w">已过期</Chip>
                  ) : (
                    <Chip tone="g">有效</Chip>
                  ),
              },
              { label: "最近使用", render: (t) => (t.last_used_at_ms ? ago(t.last_used_at_ms) : "从未") },
              {
                label: "操作",
                render: (t) =>
                  t.revoked ? (
                    <span className="nil">—</span>
                  ) : (
                    <Button size="sm" className="danger" onClick={() => revokeToken(t.id)}>
                      吊销
                    </Button>
                  ),
              },
            ]}
          />
        )}
        {tkAudit !== null && (
          <Table
            rows={tkAudit}
            empty="（暂无审计记录）"
            cols={[
              { label: "时间", render: (a) => ago(a.created_at_ms) },
              { label: "令牌", render: (a) => <span className="mono">{a.token_id}</span> },
              { label: "服务", render: (a) => <Chip tone="i">{a.service_id}</Chip> },
              { label: "动作", render: (a) => <span className="mono">{a.action}</span> },
              { label: "对象", render: (a) => a.target || "—" },
              { label: "判定", render: (a) => <Chip tone={a.outcome === "allow" ? "g" : "w"}>{a.outcome}</Chip> },
              { label: "原因", render: (a) => a.reason || "—" },
            ]}
          />
        )}
      </Section>
    </>
  );
}
