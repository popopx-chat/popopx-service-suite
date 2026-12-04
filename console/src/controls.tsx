import { Button, Select, Switch } from "glisse";
import { useEffect, useState, type InputHTMLAttributes, type ReactNode } from "react";
import { useConsole } from "./store";
import type { Targets } from "./models";

export function TInput({
  mono,
  className,
  ...props
}: InputHTMLAttributes<HTMLInputElement> & { mono?: boolean }) {
  return <input {...props} className={"input" + (mono ? " mono" : "") + (className ? " " + className : "")} />;
}

export function TSelect({
  value,
  onChange,
  options,
  label,
}: {
  value: string;
  onChange: (value: string) => void;
  options: [string, string][];
  label: string;
}) {
  return (
    <Select
      aria-label={label}
      value={value}
      onValueChange={onChange}
      items={options.map(([v, l]) => ({ value: v, label: l }))}
      style={{ width: "100%" }}
    />
  );
}

export function Check({
  label,
  checked,
  onChange,
}: {
  label: ReactNode;
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <label className="check">
      <Switch checked={checked} onCheckedChange={onChange} aria-label={typeof label === "string" ? label : "开关"} />
      <span>{label}</span>
    </label>
  );
}

export function TargetsBox({
  value,
  onChange,
  explicit = false,
}: {
  value: Targets;
  onChange: (value: Targets) => void;
  explicit?: boolean;
}) {
  const { state, loadContacts } = useConsole();
  const [filter, setFilter] = useState("");

  useEffect(() => {
    loadContacts().catch(() => undefined);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const q = filter.trim().toLowerCase();
  const shown = state.contacts.filter((c) => {
    if (!q) return true;
    return (
      (String(c.display_name || "") + " " + String(c.local_display_name || "") + " " + c.contact_id + " " + (c.pairwise_uid || ""))
        .toLowerCase()
        .indexOf(q) >= 0
    );
  });

  const selected = new Set<number>(explicit ? value.contact_ids || [] : value.all_contacts ? [] : value.contact_ids || []);
  const count = value.all_contacts && !explicit ? state.contacts.length : selected.size;

  function selectAll(on: boolean) {
    const ids = on ? shown.map((c) => Number(c.contact_id)) : [];
    onChange({ all_contacts: false, contact_ids: ids });
  }

  return (
    <div className="targets">
      <div className="row">
        {!explicit && (
          <Check
            label="全部联系人（按人数计费）"
            checked={!!value.all_contacts}
            onChange={(on) => onChange(on ? { all_contacts: true, contact_ids: [] } : { all_contacts: false, contact_ids: [] })}
          />
        )}
        {explicit && <span className="hint">仅发送给下方明确选中的联系人</span>}
        <span className="grow" />
        <span className="count">
          {count} / {shown.length} 已选
        </span>
      </div>
      <div className="row" style={{ margin: "7px 0" }}>
        <TInput
          className="mini"
          type="search"
          placeholder="筛选名称或编号"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
        <Button size="sm" onClick={() => selectAll(true)}>
          全选
        </Button>
        <Button size="sm" onClick={() => selectAll(false)}>
          清空
        </Button>
      </div>
      <select
        className="input listbox"
        multiple
        size={8}
        aria-label="联系人列表"
        value={[...selected].map(String)}
        onChange={(e) => {
          const ids = Array.from(e.target.selectedOptions)
            .map((op) => Number(op.value))
            .filter((v) => v > 0);
          onChange({ all_contacts: false, contact_ids: ids });
        }}
      >
        {shown.map((c) => {
          const name = c.local_display_name || c.display_name || "联系人 " + c.contact_id;
          return (
            <option key={c.contact_id} value={String(c.contact_id)}>
              #{c.contact_id}  {name}
              {c.revoked ? "（会话已撤销）" : ""}
            </option>
          );
        })}
        {!shown.length && (
          <option value="0" disabled>
            （没有匹配的联系人）
          </option>
        )}
      </select>
    </div>
  );
}
