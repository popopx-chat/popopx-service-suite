import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call } from "../api";
import { Check, TInput } from "../controls";
import { ago, localDate, short } from "../format";
import { useConsole } from "../store";
import { Chip, CopyButton, ErrorNote, PanelHead, ResultBox, Section, Table } from "../ui";

interface Outcome {
  title: string;
  payload: unknown;
}

export function ContactsPanel() {
  const { state, loadContacts } = useConsole();
  const [filter, setFilter] = useState("");
  const [onlyLive, setOnlyLive] = useState(false);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [lastResult, setLastResult] = useState<Outcome | null>(null);
  const [busy, setBusy] = useState("");

  useEffect(() => {
    loadContacts().catch((e) => setLoadError(e));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const q = filter.trim().toLowerCase();
  const rows = (state.contacts || []).filter((c: any) => {
    if (onlyLive && (!c.service_id || c.revoked)) return false;
    if (!q) return true;
    return (
      (String(c.display_name || "") +
        " " +
        String(c.local_display_name || "") +
        " " +
        c.contact_id +
        " " +
        (c.pairwise_uid || "")).toLowerCase().indexOf(q) >= 0
    );
  });

  async function sync() {
    setBusy("sync");
    try {
      const r = await call("contactsSync");
      setLastResult({ title: "节点同步", payload: r });
      setActionError(null);
      setLoadError(null);
      await loadContacts(true);
    } catch (e) {
      setActionError(e);
    } finally {
      setBusy("");
    }
  }

  async function refresh() {
    setBusy("refresh");
    try {
      await loadContacts(true);
      setLoadError(null);
    } catch (e) {
      setLoadError(e);
    } finally {
      setBusy("");
    }
  }

  async function rehandshake(row: any) {
    if (!window.confirm("轮换密钥后，此前签发的 H5 链接会失效。确认对 #" + row.contact_id + " 执行？")) return;
    setBusy("handshake");
    try {
      const res = await call("handshake", { params: { contact_id: row.contact_id }, body: { rotate: true } });
      setLastResult({ title: "重新握手 #" + row.contact_id, payload: res });
      setActionError(null);
      await loadContacts(true);
    } catch (e) {
      setActionError(e);
    } finally {
      setBusy("");
    }
  }

  async function revoke(row: any) {
    if (!window.confirm("撤销后该联系人无法解密新消息，直到重新握手。确认撤销 #" + row.contact_id + "？")) return;
    setBusy("revoke");
    try {
      const res = await call("revokeSession", { params: { contact_id: row.contact_id } });
      setLastResult({ title: "撤销", payload: res });
      setActionError(null);
      await loadContacts(true);
    } catch (e) {
      setActionError(e);
    } finally {
      setBusy("");
    }
  }

  return (
    <>
      <PanelHead title="联系人" note="节点联系人 · 会话状态 · 密钥轮换" />

      <Section
        title="联系人"
        note="会话密钥永不出现在此表；撤销后需要重新握手才能收消息"
        actions={
          <>
            <TInput
              className="mini"
              type="search"
              placeholder="筛选名称、编号或 pairwise uid"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
            <Check label="只看有活动会话" checked={onlyLive} onChange={setOnlyLive} />
            <Button size="sm" loading={busy === "sync"} onClick={sync}>
              同步
            </Button>
            <Button size="sm" loading={busy === "refresh"} onClick={refresh}>
              刷新
            </Button>
          </>
        }
      >
        {actionError ? <ErrorNote error={actionError} /> : null}
        {lastResult && <ResultBox title={lastResult.title} payload={lastResult.payload} />}
        {loadError ? (
          <ErrorNote error={loadError} />
        ) : (
          <Table
            rows={rows}
            empty="还没有联系人。iPhone 添加服务号后会出现，或点「同步」从节点拉取。"
            cols={[
              { label: "#", num: true, render: (r) => String(r.contact_id) },
              {
                label: "名称",
                render: (r) => r.local_display_name || r.display_name || <span className="nil">未命名</span>,
              },
              {
                label: "pairwise uid",
                render: (r) => (
                  <span className="mono" title={r.pairwise_uid}>
                    {short(r.pairwise_uid, 12, 6)}
                  </span>
                ),
              },
              {
                label: "会话",
                render: (r) =>
                  !r.service_id ? (
                    <Chip tone="w">无会话</Chip>
                  ) : r.revoked ? (
                    <Chip tone="b">已撤销</Chip>
                  ) : (
                    <Chip tone="g">有效</Chip>
                  ),
              },
              { label: "首次", render: (r) => ago(r.first_seen_ms) },
              { label: "最近", render: (r) => ago(r.last_seen_ms) },
              {
                label: "密钥轮换",
                render: (r) =>
                  r.rotated_at_ms ? localDate(r.rotated_at_ms).slice(0, 16) : <span className="nil">从未</span>,
              },
              {
                label: "操作",
                render: (r) => (
                  <div className="row">
                    <Button size="sm" loading={busy === "handshake"} onClick={() => rehandshake(r)}>
                      重新握手
                    </Button>
                    {!r.revoked && r.service_id ? (
                      <Button size="sm" className="danger" loading={busy === "revoke"} onClick={() => revoke(r)}>
                        撤销会话
                      </Button>
                    ) : null}
                    <CopyButton value={r.pairwise_uid || ""} label="复制 uid" />
                  </div>
                ),
              },
            ]}
          />
        )}
      </Section>
    </>
  );
}
