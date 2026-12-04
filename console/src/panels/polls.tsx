import { Button } from "glisse";
import { useEffect, useState } from "react";
import { call, errorMessage } from "../api";
import { Check, TargetsBox, TInput, TSelect } from "../controls";
import { ago, cr, dump, fmtInt, fromLocalInput, inOrAgo, localDate, n, short } from "../format";
import { LIMITS, type Targets } from "../models";
import { pluginHeader } from "../plugin-header";
import { useConsole } from "../store";
import { Chip, ErrorNote, Field, KV, PanelHead, ResultBox, Section, Table } from "../ui";

const POLL_MODES: [string, string][] = [
  ["anonymous", "anonymous（匿名）"],
  ["signed", "signed（实名，可审计）"],
];

interface OutEntry {
  title: string;
  payload: unknown;
}

interface CreateEntry {
  payload: unknown;
  deliveries: any[];
  skipped: any[];
}

export function PollsPanel() {
  const { toast, loadContacts } = useConsole();

  const [question, setQuestion] = useState("");
  const [options, setOptions] = useState<string[]>(["", ""]);
  const [mode, setMode] = useState("anonymous");
  const [multi, setMulti] = useState(false);
  const [endAt, setEndAt] = useState("");
  const [targets, setTargets] = useState<Targets>({ contact_ids: [] });
  const [createOut, setCreateOut] = useState<CreateEntry[]>([]);

  const [polls, setPolls] = useState<any[] | null>(null);
  const [stateFilter, setStateFilter] = useState<unknown>(null);
  const [listError, setListError] = useState<unknown>(null);
  const [listOut, setListOut] = useState<OutEntry[]>([]);

  const [detail, setDetail] = useState<any>(null);
  const [selectedPoll, setSelectedPoll] = useState("");
  const [pollExtra, setPollExtra] = useState<OutEntry[]>([]);

  function setOption(i: number, value: string) {
    setOptions((list) => list.map((v, j) => (j === i ? value : v)));
  }

  function addOption() {
    if (options.length >= LIMITS.max_actions) {
      toast("选项上限 " + LIMITS.max_actions + " 个（卡片按钮上限）", "bad");
      return;
    }
    setOptions((list) => [...list, ""]);
  }

  function removeOption(i: number) {
    setOptions((list) => list.filter((_, j) => j !== i));
  }

  function resetForm() {
    setQuestion("");
    setOptions(["", ""]);
    setEndAt("");
    setMulti(false);
  }

  async function refreshList() {
    try {
      const r = await call("pollsList");
      setPolls(r.polls || []);
      setStateFilter(r.state_filter || null);
      setListError(null);
      return r;
    } catch (e) {
      setPolls([]);
      setStateFilter(null);
      setListError(e);
      return null;
    }
  }

  async function createPoll() {
    const body: any = {
      question: question.trim(),
      options: options.map((o) => o.trim()).filter(Boolean),
      mode,
      multi,
      targets: targets.contact_ids || [],
    };
    if (!body.question) {
      toast("需要问题", "bad");
      return;
    }
    if (body.options.length < 2) {
      toast("至少两个非空选项", "bad");
      return;
    }
    if (!body.targets.length) toast("targets 为空：投票会被创建但不发给任何人", "bad");
    const et = fromLocalInput(endAt);
    if (et) body.ends_at_ms = et;
    try {
      const r = await call("pollsCreate", { body });
      setCreateOut((rows) => [
        ...rows,
        { payload: r, deliveries: r.deliveries || [], skipped: r.skipped || [] },
      ]);
      await refreshList();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function show(pollId: string) {
    try {
      const res = await call("pollResults", { params: { poll_id: pollId } });
      setDetail(res);
      setSelectedPoll(pollId);
      setPollExtra([]);
      return res;
    } catch (e) {
      toast(errorMessage(e), "bad");
      return null;
    }
  }

  async function closePoll(p: any) {
    try {
      const r = await call("pollClose", { params: { poll_id: p.poll_id }, body: {} });
      setListOut((rows) => [...rows, { title: "已结束", payload: r }]);
      await refreshList();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function reopenPoll(p: any) {
    try {
      const r = await call("pollReopen", { params: { poll_id: p.poll_id }, body: {} });
      setListOut((rows) => [...rows, { title: "已重开", payload: r }]);
      await refreshList();
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function refreshCards(p: any) {
    if (!window.confirm("重发会为仍在管的人再下发一次卡片（按 card 计量）。确认？")) return;
    try {
      const r = await call("pollRefresh", { params: { poll_id: p.poll_id }, body: {} });
      setListOut((rows) => [...rows, { title: "已重发", payload: r }]);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  async function getPollObject(pollId: string) {
    try {
      const r = await call("pollGet", { params: { poll_id: pollId } });
      setPollExtra((rows) => [...rows, { title: "poll", payload: r }]);
    } catch (e) {
      toast(errorMessage(e), "bad");
    }
  }

  useEffect(() => {
    loadContacts().catch(() => undefined);
    refreshList();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const poll = (detail && detail.poll) || {};
  const counts = poll.counts || (detail && detail.counts) || {};
  const percentages = poll.percentages || (detail && detail.percentages) || {};
  const pollOptions: string[] = poll.options || (detail && detail.options) || [];
  const voters = (detail && (detail.voters || poll.voters)) || [];

  return (
    <>
      <PanelHead title="投票" note="创建投票 · 列表 · 结果" />
      {pluginHeader("polls", "pollsStatus")}

      <Section title="创建投票" note="2–4 个选项；每个选项对应卡片上的一个按钮">
        <Field label="question">
          <TInput
            placeholder="问题（同时作为卡片标题，≤120 字符）"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
          />
        </Field>
        <h4 className="sub">选项</h4>
        {options.map((opt, i) => (
          <div className="row" style={{ marginBottom: 6 }} key={i}>
            <TInput
              style={{ flex: 1 }}
              placeholder={"选项 " + (i + 1)}
              value={opt}
              onChange={(e) => setOption(i, e.target.value)}
            />
            {options.length > 2 && (
              <Button size="sm" className="danger" onClick={() => removeOption(i)}>
                删除
              </Button>
            )}
          </div>
        ))}
        <div className="row">
          <Button size="sm" onClick={addOption}>
            + 选项
          </Button>
          <span className="hint">
            最少 2 个，最多 {LIMITS.max_actions} 个：超出会被 400 拒绝而不是截断
          </span>
        </div>
        <div className="grid3" style={{ marginTop: 10 }}>
          <Field label="mode">
            <TSelect label="mode" value={mode} onChange={setMode} options={POLL_MODES} />
          </Field>
          <Check label="允许多选" checked={multi} onChange={setMulti} />
          <Field label="结束时间" hint="留空即手动结束">
            <TInput type="datetime-local" value={endAt} onChange={(e) => setEndAt(e.target.value)} />
          </Field>
        </div>
        <h4 className="sub">收件人（必须明确列出；留空即不发）</h4>
        <TargetsBox value={targets} onChange={setTargets} explicit />
        <div className="row" style={{ marginTop: 10 }}>
          <Button variant="filled" onClick={createPoll}>
            创建并下发
          </Button>
          <Button onClick={resetForm}>重置</Button>
        </div>
        {createOut.map((entry, i) => (
          <div key={i}>
            <ResultBox title="创建结果" payload={entry.payload} />
            <Table
              rows={entry.deliveries}
              empty="（没有投递：targets 为空或被跳过）"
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
            {entry.skipped.length > 0 && (
              <p className="warnline">
                跳过 {entry.skipped.length} 人：{dump(entry.skipped).slice(0, 300)}
              </p>
            )}
          </div>
        ))}
      </Section>

      <Section title="投票" note="匿名模式的结果里不出现任何联系人标识">
        {listOut.map((entry, i) => (
          <ResultBox key={i} title={entry.title} payload={entry.payload} />
        ))}
        {listError ? <ErrorNote error={listError} /> : null}
        {polls !== null && !listError && (
          <>
            <Table
              rows={polls}
              empty="（还没有投票）"
              cols={[
                {
                  label: "poll_id",
                  render: (p) => (
                    <a
                      href="#"
                      className="mono"
                      onClick={(e) => {
                        e.preventDefault();
                        show(p.poll_id);
                      }}
                    >
                      {short(p.poll_id, 14, 4)}
                    </a>
                  ),
                },
                { label: "问题", render: (p) => p.question },
                { label: "模式", render: (p) => <Chip tone={p.mode === "signed" ? "i" : ""}>{String(p.mode || "")}</Chip> },
                { label: "多选", render: (p) => (p.multi ? "是" : "否") },
                {
                  label: "状态",
                  render: (p) => <Chip tone={p.closed ? "" : "g"}>{p.closed ? "已结束" : "进行中"}</Chip>,
                },
                {
                  label: "票数",
                  render: (p) => <span className="num">{String(p.total_votes === undefined ? "—" : p.total_votes)}</span>,
                },
                { label: "结束", render: (p) => (p.ends_at_ms ? inOrAgo(p.ends_at_ms) : "手动") },
                { label: "创建", render: (p) => ago(p.created_at_ms) },
                {
                  label: "操作",
                  render: (p) => (
                    <div className="row">
                      <Button size="sm" onClick={() => show(p.poll_id)}>
                        结果
                      </Button>
                      {p.closed ? (
                        <Button size="sm" onClick={() => reopenPoll(p)}>
                          重开
                        </Button>
                      ) : (
                        <Button size="sm" className="danger" onClick={() => closePoll(p)}>
                          结束
                        </Button>
                      )}
                      <Button size="sm" onClick={() => refreshCards(p)}>
                        重发卡片
                      </Button>
                    </div>
                  ),
                },
              ]}
            />
            {stateFilter !== null && <p className="hint">state_filter={dump(stateFilter)}</p>}
          </>
        )}
      </Section>

      <Section title="结果" note="选中左侧任一行">
        {!detail && <p className="hint">选择上表任一「结果」查看。</p>}
        {detail && (
          <>
            <KV
              pairs={[
                ["poll_id", <span className="mono">{poll.poll_id || selectedPoll}</span>],
                ["问题", poll.question || "—"],
                [
                  "模式",
                  <>
                    <Chip tone={poll.mode === "signed" ? "i" : ""}>{String(poll.mode || "—")}</Chip>
                    {poll.multi ? " · 多选" : ""}
                  </>,
                ],
                ["状态", poll.closed ? "已结束" : "进行中"],
                ["总票数", <span className="num">{fmtInt(poll.total_votes)}</span>],
                ["结束", poll.ends_at_ms ? localDate(poll.ends_at_ms) : "手动结束"],
              ]}
            />
            {pollOptions.map((opt, i) => {
              const c = n(counts[i] === undefined ? counts[opt] : counts[i]);
              const p = n(percentages[i] === undefined ? percentages[opt] : percentages[i]);
              const w = Math.max(0, Math.min(100, p));
              return (
                <div className="item" key={i}>
                  <div className="item-head">
                    <span className="item-title">{opt}</span>
                    <span className="grow" />
                    <span className="chip num">
                      {fmtInt(c)} 票 · {p}%
                    </span>
                  </div>
                  <div className="health-bar" title={w + "%"}>
                    <div className="health-fill" style={{ width: w + "%" }} />
                  </div>
                </div>
              );
            })}
            {voters.length ? (
              <>
                <h4 className="sub">投票人（signed 模式）</h4>
                <Table
                  rows={voters}
                  empty="（无）"
                  cols={[
                    { label: "联系人", render: (v) => "#" + v.contact_id },
                    {
                      label: "选择",
                      render: (v) => {
                        const o = (poll.options || [])[v.choice_index];
                        return String(o || v.choice_index);
                      },
                    },
                  ]}
                />
                {detail.voters_truncated && <p className="warnline">投票人列表已被截断，总数见总票数。</p>}
              </>
            ) : (
              <p className="hint">匿名模式不返回任何投票人标识，这是设计而不是缺失。</p>
            )}
            <div className="row" style={{ marginTop: 10 }}>
              <Button size="sm" onClick={() => getPollObject(selectedPoll)}>
                查看投票对象
              </Button>
              <Button size="sm" onClick={() => show(selectedPoll)}>
                刷新
              </Button>
            </div>
            {pollExtra.map((entry, i) => (
              <ResultBox key={i} title={entry.title} payload={entry.payload} />
            ))}
          </>
        )}
      </Section>
    </>
  );
}
