import { Button, Glass } from "glisse";
import type { CSSProperties, ReactNode } from "react";
import { pageUrl } from "./api";
import { dump, short } from "./format";
import { useConsole } from "./store";

export function linkTo(
  key: string,
  text: ReactNode,
  params?: Record<string, unknown>,
  attrs?: { className?: string; title?: string; download?: string },
) {
  return (
    <a href={pageUrl(key, params || {})} target="_blank" rel="noopener noreferrer" {...attrs}>
      {text}
    </a>
  );
}

export function Section({
  title,
  note,
  actions,
  children,
  style,
  bodyClass,
}: {
  title?: ReactNode;
  note?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
  style?: CSSProperties;
  bodyClass?: string;
}) {
  return (
    <Glass className="sec" style={{ borderRadius: 22, ...style }}>
      {(title || note || actions) && (
        <header className="sec-head">
          <div style={{ minWidth: 0 }}>
            {title && <h3 className="sec-title">{title}</h3>}
            {note && <p className="sec-note">{note}</p>}
          </div>
          {actions && <div className="sec-actions">{actions}</div>}
        </header>
      )}
      <div className={"sec-body" + (bodyClass ? " " + bodyClass : "")}>{children}</div>
    </Glass>
  );
}

export function PanelHead({ title, note }: { title: ReactNode; note?: ReactNode }) {
  return (
    <div className="panel-head">
      <h2 className="panel-title">{title}</h2>
      {note && <p className="panel-note">{note}</p>}
    </div>
  );
}

export function Field({
  label,
  hint,
  children,
  className,
}: {
  label: ReactNode;
  hint?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <label className={"field" + (className ? " " + className : "")}>
      <span className="field-label">{label}</span>
      {children}
      {hint && <span className="field-hint">{hint}</span>}
    </label>
  );
}

export function TextArea(props: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...props} className={"textarea" + (props.className ? " " + props.className : "")} />;
}

export function Chip({ children, tone }: { children: ReactNode; tone?: "g" | "w" | "b" | "i" | "" }) {
  return <span className={"chip " + (tone || "")}>{children}</span>;
}

export function Dot({ state }: { state: boolean | string }) {
  const cls = state === true ? "g" : state === false ? "b" : String(state);
  return <i className={"dot " + cls} />;
}

export function Stat({
  label,
  value,
  sub,
  small,
}: {
  label: ReactNode;
  value: ReactNode;
  sub?: ReactNode;
  small?: boolean;
}) {
  return (
    <div className="stat">
      <div className="stat-label">{label}</div>
      <div className={"stat-value" + (small ? " small" : "")}>{value}</div>
      {sub !== undefined && <div className="stat-sub">{sub}</div>}
    </div>
  );
}

export function Empty({ children }: { children?: ReactNode }) {
  return <p className="empty">{children || "暂无数据"}</p>;
}

export function ErrorNote({ error }: { error: unknown }) {
  const e = error as { message?: string; status?: number; payload?: unknown };
  return (
    <div className="warnline" style={{ display: "grid", gap: 6 }}>
      <div>{e && e.message ? e.message : String(error)}</div>
      {e && e.payload != null && <pre className="code">{dump(e.payload)}</pre>}
    </div>
  );
}

export function ResultBox({ title, payload }: { title: string; payload: unknown }) {
  return (
    <details className="item" open={false}>
      <summary style={{ cursor: "pointer", fontSize: 12.5 }}>{title}</summary>
      <pre className="code" style={{ marginTop: 8 }}>
        {dump(payload)}
      </pre>
    </details>
  );
}

export function CodeBlock({ value }: { value: unknown }) {
  return (
    <div className="code-wrap">
      <CopyButton value={typeof value === "string" ? value : dump(value)} />
      <pre className="code">{typeof value === "string" ? value : dump(value)}</pre>
    </div>
  );
}

export function CopyButton({ value, label = "复制" }: { value: string; label?: string }) {
  const { toast } = useConsole();
  return (
    <Button
      className="code-copy"
      size="sm"
      onClick={() => {
        const clipboard = navigator.clipboard;
        if (clipboard) {
          clipboard.writeText(value).then(
            () => toast("已复制", "good"),
            () => toast("复制失败", "bad"),
          );
        } else {
          toast("此浏览器不支持剪贴板", "bad");
        }
      }}
    >
      {label}
    </Button>
  );
}

export function Table({
  cols,
  rows,
  empty = "暂无数据",
}: {
  cols: { label: ReactNode; num?: boolean; render: (row: any, i: number) => ReactNode }[];
  rows: any[];
  empty?: ReactNode;
}) {
  if (!rows.length) return <Empty>{empty}</Empty>;
  return (
    <table className="dt">
      <thead>
        <tr>
          {cols.map((col, i) => (
            <th key={i} className={col.num ? "num" : undefined}>
              {col.label}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((row, r) => (
          <tr key={r}>
            {cols.map((col, i) => (
              <td key={i} className={col.num ? "num" : undefined}>
                {col.render(row, r)}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function QrImage({ svg, alt }: { svg: string; alt: string }) {
  if (!svg) return <p className="warnline">二维码不可用</p>;
  /* 以 data: URL 加载为 <img>：不把服务端 SVG 注入 DOM，标记不会被执行。 */
  return (
    <img
      className="qr"
      alt={alt || "二维码"}
      src={"data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg)}
    />
  );
}

export function Diagnostics({ label, children }: { label: string; children?: ReactNode }) {
  return (
    <details className="adv">
      <summary>{label}</summary>
      <div>{children}</div>
    </details>
  );
}

export function InviteLinkRow({ text, getLink }: { text: string; getLink?: string }) {
  if (!text) return <Chip tone="w">尚未生成</Chip>;
  return (
    <div className="row">
      <code className="mono" title={text}>
        {short(text, 30, 10)}
      </code>
      <CopyButton value={getLink || text} label="复制邀请链接" />
    </div>
  );
}

export function KV({ pairs }: { pairs: [ReactNode, ReactNode][] }) {
  return (
    <dl className="kv">
      {pairs.map(([k, v], i) => (
        <div key={i} style={{ display: "contents" }}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function AsyncBlock({
  loading,
  error,
  children,
}: {
  loading?: boolean;
  error?: unknown;
  children?: ReactNode;
}) {
  if (error) return <ErrorNote error={error} />;
  if (loading) return <p className="hint">读取中…</p>;
  return <>{children}</>;
}
