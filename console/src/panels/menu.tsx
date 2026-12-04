import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { TargetsBox, TInput, TSelect } from "../controls";
import { ago, dump, localDate } from "../format";
import { LIMITS, MENU_ACTION_KINDS, MENU_ITEM_KINDS, emptyMenuItem, menuFromWire, menuProblems, menuToWire, type MenuItem, type Targets } from "../models";
import { useConsole } from "../store";
import { Chip, CodeBlock, ErrorNote, Field, KV, PanelHead, ResultBox, Section } from "../ui";

const ACTION_OPTIONS: [string, string][] = [
  ["", "（无动作）"],
  ...MENU_ACTION_KINDS.map((k): [string, string] => [k, k]),
];

function cloneWith(list: MenuItem[], path: number[], fn: (item: MenuItem) => MenuItem): MenuItem[] {
  if (!path.length) return list;
  const [head, ...rest] = path;
  return list.map((item, i) => {
    if (i !== head) return item;
    if (!rest.length) return fn(item);
    return { ...item, sub: cloneWith(item.sub, rest, fn) };
  });
}

function removeAt(list: MenuItem[], path: number[]): MenuItem[] {
  const [head, ...rest] = path;
  if (!rest.length) return list.filter((_, i) => i !== head);
  return list.map((item, i) => (i === head ? { ...item, sub: removeAt(item.sub, rest) } : item));
}

export function MenuPanel() {
  const { toast } = useConsole();
  const [model, setModel] = useState<MenuItem[]>([]);
  const [meta, setMeta] = useState<any>({});
  const [targets, setTargets] = useState<Targets>({ contact_ids: [] });
  const [out, setOut] = useState<{ title: string; payload: unknown } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loaded, setLoaded] = useState(false);

  const problems = menuProblems(model, true);
  const wire = menuToWire(model);

  async function load() {
    try {
      const r = await call("menuGet");
      setMeta(r.menu || {});
      setModel(menuFromWire((r.menu || {}).items));
      setLoaded(true);
      setError(null);
    } catch (e) {
      setError(e);
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function patch(path: number[], next: Partial<MenuItem>) {
    setModel((current) => cloneWith(current, path, (item) => ({ ...item, ...next })));
  }

  function onKind(path: number[], kind: string) {
    const next: Partial<MenuItem> = { kind };
    if (kind === "view") next.action = "open_url";
    if (kind === "scancode" || kind === "location") next.action = "";
    patch(path, next);
  }

  function move(path: number[], delta: number) {
    setModel((current) => {
      const parent = path.slice(0, -1);
      const index = path[path.length - 1];
      const reorder = (list: MenuItem[]): MenuItem[] => {
        const j = index + delta;
        if (j < 0 || j >= list.length) return list;
        const copy = list.slice();
        const tmp = copy[index];
        copy[index] = copy[j];
        copy[j] = tmp;
        return copy;
      };
      if (!parent.length) return reorder(current);
      return cloneWith(current, parent, (item) => ({ ...item, sub: reorder(item.sub) }));
    });
  }

  function remove(path: number[]) {
    setModel((current) => removeAt(current, path));
  }

  function addTop() {
    if (model.length >= LIMITS.max_menu_items) {
      toast("顶级项最多 " + LIMITS.max_menu_items + " 个", "bad");
      return;
    }
    setModel((current) => [...current, emptyMenuItem()]);
  }

  function addSub(path: number[]) {
    setModel((current) =>
      cloneWith(current, path, (item) => {
        if (item.sub.length >= LIMITS.max_menu_subitems) {
          toast("子项上限 " + LIMITS.max_menu_subitems + " 个", "bad");
          return item;
        }
        return { ...item, sub: [...item.sub, emptyMenuItem()] };
      }),
    );
  }

  function targetBody() {
    return targets.all_contacts ? { all_contacts: true } : { contact_ids: targets.contact_ids || [] };
  }

  async function save(andPush: boolean) {
    const bad = menuProblems(model, true);
    if (bad.length) {
      toast("规则自检未通过（见「客户端规则自检」）", "bad");
      return;
    }
    try {
      const r = await call("menuSet", { body: { items: menuToWire(model), push: !!andPush } });
      setOut({ title: andPush ? "保存并推送" : "已保存", payload: r });
      toast("菜单已写入", "good");
      await load();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function pushSaved() {
    try {
      const r = await call("menuPush", { body: targetBody() });
      setOut({ title: "推送", payload: r });
      toast("已请求推送", "good");
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  if (error) return <ErrorNote error={error} />;

  return (
    <>
      <PanelHead title="菜单编排" note={`客户端上限 ${LIMITS.max_menu_items} 个顶级项 · 每项 ${LIMITS.max_menu_subitems} 个子项`} />

      <Section title="当前线上菜单" note="GET /api/v1/menu 的存储值">
        <KV
          pairs={[
            ["service_id", <span className="mono">{meta.service_id || "—"}</span>],
            ["revision", String(meta.rev === undefined ? "—" : meta.rev)],
            ["更新时间", meta.updated_at_ms ? localDate(meta.updated_at_ms) : <span className="nil">从未</span>],
            ["最近推送", meta.last_delivered_ms ? ago(meta.last_delivered_ms) : <span className="nil">从未</span>],
            ["顶级项数", String((meta.items || []).length)],
          ]}
        />
        <h4 className="sub">待发送的 items（与 POST /api/v1/menu 完全一致）</h4>
        <CodeBlock value={wire} />
      </Section>

      <Section
        title="编排"
        note="改动只在本页，按下「保存」才会写入网关；保存即生成新的 revision"
        actions={
          <>
            <Button size="sm" variant="filled" onClick={addTop}>
              添加顶级项
            </Button>
            <Button size="sm" onClick={() => load()}>
              重新读取
            </Button>
          </>
        }
      >
        {!model.length && <p className="empty">菜单为空：点「添加顶级项」开始。</p>}
        {model.map((item, i) => (
          <MenuEditor
            key={i}
            item={item}
            isTop
            path={[i]}
            onPatch={patch}
            onKind={onKind}
            onMove={move}
            onRemove={remove}
            onAddSub={addSub}
          />
        ))}
      </Section>

      <Section title="客户端规则自检" note="与服务端 build_menu 同源，命中任何一条都不会发出">
        {problems.length ? (
          problems.map((p, i) => (
            <div key={i} className="warnline">
              · {p}
            </div>
          ))
        ) : (
          <div className="hint">
            ✓ 全部规则通过：{model.length} 个顶级项，将发送 {loaded ? dump(wire).slice(0, 60) : "…"}…
          </div>
        )}
      </Section>

      <Section title="推送" note="菜单帧只发给有活动会话的联系人">
        <TargetsBox value={targets} onChange={setTargets} />
        <div className="row" style={{ marginTop: 10 }}>
          <Button onClick={pushSaved}>仅推送已保存菜单</Button>
          <Button variant="filled" onClick={() => save(true)}>
            保存并推送
          </Button>
        </div>
        {out && <ResultBox title={out.title} payload={out.payload} />}
      </Section>
    </>
  );
}

function MenuEditor({
  item,
  isTop,
  path,
  onPatch,
  onKind,
  onMove,
  onRemove,
  onAddSub,
}: {
  item: MenuItem;
  isTop: boolean;
  path: number[];
  onPatch: (path: number[], patch: Partial<MenuItem>) => void;
  onKind: (path: number[], kind: string) => void;
  onMove: (path: number[], delta: number) => void;
  onRemove: (path: number[]) => void;
  onAddSub: (path: number[]) => void;
}) {
  const isView = item.kind === "view";
  const clickKind = item.kind === "click" || item.kind === "click_text";
  const subPath = (i: number) => [...path, i];

  return (
    <div className="item">
      <div className="item-head">
        <Chip tone="i">
          {isTop ? "顶级 " : "子项 "}
          {path[path.length - 1] + 1}
        </Chip>
        <span className="item-title">{item.title || "（未命名）"}</span>
        <span className="item-actions">
          <Button size="sm" onClick={() => onMove(path, -1)}>
            ↑
          </Button>
          <Button size="sm" onClick={() => onMove(path, 1)}>
            ↓
          </Button>
          {isTop && (
            <Button size="sm" onClick={() => onAddSub(path)}>
              + 子项
            </Button>
          )}
          <Button size="sm" className="danger" onClick={() => onRemove(path)}>
            删除
          </Button>
        </span>
      </div>

      <div className="grid2">
        <Field label="标题" hint={`${item.title.length}/${LIMITS.max_menu_title_chars}`}>
          <TInput
            value={item.title}
            maxLength={LIMITS.max_menu_title_chars + 20}
            placeholder="标题"
            onChange={(e) => onPatch(path, { title: e.target.value })}
          />
        </Field>
        <Field label="类型" hint={isView ? "view 只打开链接，不显示箭头" : undefined}>
          <TSelect
            label="类型"
            value={item.kind}
            onChange={(v) => onKind(path, v)}
            options={MENU_ITEM_KINDS.map((k) => [k, k])}
          />
        </Field>
        {!isView && clickKind && (
          <Field label="动作" hint="菜单不支持 pay_credits：付款必须用可读的卡片">
            <TSelect
              label="动作"
              value={item.action}
              onChange={(v) => onPatch(path, { action: v })}
              options={ACTION_OPTIONS}
            />
          </Field>
        )}
        {isView && (
          <Field label="url">
            <TInput mono value={item.url} placeholder="https://…" onChange={(e) => onPatch(path, { url: e.target.value })} />
          </Field>
        )}
        {!isView && item.action === "open_url" && (
          <Field label="url">
            <TInput mono value={item.url} placeholder="https://…" onChange={(e) => onPatch(path, { url: e.target.value })} />
          </Field>
        )}
        {!isView && item.action === "open_channel" && (
          <Field label="payload（频道公开 URI）" hint="在「频道与密钥轮换」里复制">
            <TInput mono value={item.payload} placeholder="popopx://…" onChange={(e) => onPatch(path, { payload: e.target.value })} />
          </Field>
        )}
        {!isView && (item.action === "send_cmd" || item.action === "callback") && (
          <Field label="payload" hint="以 :: 开头的前缀会被网关静默拦截">
            <TInput mono value={item.payload} onChange={(e) => onPatch(path, { payload: e.target.value })} />
          </Field>
        )}
      </div>

      {isTop && item.sub.length > 0 && (
        <div className="subitems">
          {item.sub.map((sub, j) => (
            <MenuEditor
              key={j}
              item={sub}
              isTop={false}
              path={subPath(j)}
              onPatch={onPatch}
              onKind={onKind}
              onMove={onMove}
              onRemove={onRemove}
              onAddSub={onAddSub}
            />
          ))}
        </div>
      )}
    </div>
  );
}
