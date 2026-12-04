import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { TargetsBox, TInput } from "../controls";
import { cr, localDate, short } from "../format";
import type { Targets } from "../models";
import { useConsole } from "../store";
import { Chip, ErrorNote, Field, PanelHead, ResultBox, Section, Table, TextArea, linkTo } from "../ui";

export function ArticlesPanel() {
  const { toast } = useConsole();
  const [articles, setArticles] = useState<any[]>([]);
  const [refs, setRefs] = useState<any[]>([]);
  const [listError, setListError] = useState<unknown>(null);

  const [articleId, setArticleId] = useState("");
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [url, setUrl] = useState("");
  const [editOut, setEditOut] = useState<{ title: string; payload: unknown } | null>(null);
  const [editError, setEditError] = useState<unknown>(null);

  const [targets, setTargets] = useState<Targets>({ all_contacts: false, contact_ids: [] });
  const [deliveries, setDeliveries] = useState<any[] | null>(null);
  const [sendError, setSendError] = useState<unknown>(null);

  const [h5Uid, setH5Uid] = useState("");
  const [h5Ts, setH5Ts] = useState("");
  const [h5Sig, setH5Sig] = useState("");
  const [h5Out, setH5Out] = useState<unknown>(null);
  const [h5Error, setH5Error] = useState<unknown>(null);

  async function refresh() {
    try {
      const [arts, cbs] = await Promise.all([
        call("articles"),
        call("callbacks", { query: { kind: "article_ref", limit: 100 } }),
      ]);
      setArticles(arts.articles || []);
      setRefs(cbs.callbacks || []);
      setListError(null);
    } catch (e) {
      setListError(e);
    }
  }

  useEffect(() => {
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function fill(article: any) {
    setTitle(article.title || "");
    setBody(article.body || "");
    setUrl(article.url || "");
  }

  async function loadIntoEditor(id: string) {
    setArticleId(id);
    try {
      const r = await call("articleGet", { params: { article_id: id } });
      fill(r.article || {});
      setEditError(null);
      setEditOut(null);
      toast("已载入 " + id, "good");
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function readArticle() {
    try {
      const r = await call("articleGet", { params: { article_id: articleId.trim() } });
      fill(r.article || {});
      setEditError(null);
      setEditOut({ title: "读取结果", payload: r });
    } catch (e) {
      setEditOut(null);
      setEditError(e);
    }
  }

  async function saveArticle() {
    const id = articleId.trim();
    if (!id) {
      toast("需要 article_id", "bad");
      return;
    }
    try {
      const r = await call("articlePut", { params: { article_id: id }, body: { title, body, url } });
      setEditError(null);
      setEditOut({ title: "已保存", payload: r });
      toast("图文已保存", "good");
      await refresh();
    } catch (e) {
      setEditOut(null);
      setEditError(e);
    }
  }

  async function sendCards() {
    const id = articleId.trim();
    if (!id) {
      toast("先填写 article_id", "bad");
      return;
    }
    const pick: Targets = targets.all_contacts ? { all_contacts: true } : { contact_ids: targets.contact_ids || [] };
    try {
      const r = await call("articleSend", { params: { article_id: id }, body: pick });
      setDeliveries(r.deliveries || []);
      setSendError(null);
    } catch (e) {
      setDeliveries(null);
      setSendError(e);
    }
  }

  async function checkH5() {
    try {
      const r = await call("h5Auth", { body: { popopx_uid: h5Uid.trim(), ts: h5Ts.trim(), sig: h5Sig.trim() } });
      setH5Out(r);
      setH5Error(null);
    } catch (e) {
      setH5Out(null);
      setH5Error(e);
    }
  }

  return (
    <>
      <PanelHead title="图文与 H5" note="正文 · 回执卡片下发 · H5 签名自检" />

      <Section title="图文" note="正文存在 settings 里，key 形如 article:<id>">
        {listError ? (
          <ErrorNote error={listError} />
        ) : (
          <Table
            rows={articles}
            empty="还没有图文。点标题可载入编辑器。"
            cols={[
              {
                label: "article_id",
                render: (a) => (
                  <a
                    href="#"
                    className="mono"
                    onClick={(e) => {
                      e.preventDefault();
                      loadIntoEditor(a.article_id);
                    }}
                  >
                    {a.article_id}
                  </a>
                ),
              },
              { label: "标题", render: (a) => a.title },
              { label: "H5", render: (a) => linkTo("h5", "在手机上打开", { article_id: a.article_id }, { className: "mono" }) },
              { label: "更新", render: (a) => localDate(a.updated_at_ms).slice(0, 16) },
            ]}
          />
        )}
        <div className="row">
          <Button size="sm" onClick={refresh}>
            刷新
          </Button>
        </div>
      </Section>

      <Section title="编辑图文" note="article_id 只允许字母、数字与 . _ : -，最长 64">
        <div className="grid2">
          <Field label="article_id">
            <TInput mono value={articleId} placeholder="news-2026-11" onChange={(e) => setArticleId(e.target.value)} />
          </Field>
          <Field label="title" hint={title.length + "/120"}>
            <TInput value={title} placeholder="标题（最多 120 字符）" onChange={(e) => setTitle(e.target.value)} />
          </Field>
          <Field label="url">
            <TInput mono value={url} placeholder="https:// 站外链接（可选）" onChange={(e) => setUrl(e.target.value)} />
          </Field>
        </div>
        <Field label="body">
          <TextArea
            rows={8}
            value={body}
            placeholder="正文（最多 20000 字符，渲染于 /h5/<id>）"
            onChange={(e) => setBody(e.target.value)}
          />
        </Field>
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={saveArticle}>
            保存
          </Button>
          <Button onClick={readArticle}>读取</Button>
        </div>
        {editError ? <ErrorNote error={editError} /> : null}
        {editOut && <ResultBox title={editOut.title} payload={editOut.payload} />}
      </Section>

      <Section title="下发与 H5" note="回执卡片按 ::REF:<id> 触发，链接带该联系人的签名">
        <TargetsBox value={targets} onChange={setTargets} />
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={sendCards}>
            下发回执卡片
          </Button>
          <span className="hint">下发的是带签名链接的 receipt 卡片，不是裸 URL。</span>
        </div>
        {sendError ? <ErrorNote error={sendError} /> : null}
        {deliveries && (
          <Table
            rows={deliveries}
            empty="（无投递）"
            cols={[
              { label: "联系人", render: (d) => "#" + d.contact_id },
              { label: "card_id", render: (d) => <span className="mono">{short(d.card_id, 14, 5)}</span> },
              {
                label: "结果",
                render: (d) =>
                  d.sent ? <Chip tone="g">已发送</Chip> : d.queued ? <Chip tone="w">排队</Chip> : <Chip tone="b">失败</Chip>,
              },
              { label: "扣费", render: (d) => cr(d.charged) },
              { label: "错误", render: (d) => d.error || "—" },
            ]}
          />
        )}
        <h4 className="sub">H5 签名自检（POST /api/v1/verifyH5Auth，商家服务端也用这一个接口）</h4>
        <div className="grid3">
          <Field label="uid">
            <TInput mono value={h5Uid} placeholder="popopx_uid（可从「联系人」复制）" onChange={(e) => setH5Uid(e.target.value)} />
          </Field>
          <Field label="ts">
            <TInput mono value={h5Ts} placeholder="ts" onChange={(e) => setH5Ts(e.target.value)} />
          </Field>
          <Field label="sig">
            <TInput mono value={h5Sig} placeholder="sig" onChange={(e) => setH5Sig(e.target.value)} />
          </Field>
        </div>
        <div className="row">
          <Button onClick={checkH5}>校验</Button>
          <span className="hint">该接口无管理令牌也可访问，因此签名与时间戳（±300 秒）必须自己成立。</span>
        </div>
        {h5Error ? <ErrorNote error={h5Error} /> : null}
        {h5Out !== null && <ResultBox title="校验" payload={h5Out} />}
      </Section>

      <Section title="读取记录" note="article_refs：谁在什么时候索取过">
        <Table
          rows={refs}
          empty="还没有人索取图文。"
          cols={[
            { label: "时间", render: (c) => localDate(c.ts_ms).slice(0, 16) },
            { label: "联系人", render: (c) => "#" + c.contact_id },
            { label: "payload", render: (c) => <span className="mono">{c.payload || c.marker || "—"}</span> },
            {
              label: "状态",
              render: (c) => (
                <Chip tone={c.status === "handled" ? "g" : c.status === "unmatched" ? "w" : "b"}>{c.status || "—"}</Chip>
              ),
            },
            { label: "处理器", render: (c) => c.handler || "—" },
          ]}
        />
      </Section>
    </>
  );
}
