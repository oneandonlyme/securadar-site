'use client';

import { useId, useMemo, useState } from 'react';
import type { IncidentCase, IncidentEntry, IncidentFact, SourceCheckResult } from '@/lib/types';
import { formatLooseDate, monthKey } from '@/lib/format';
import { ALL, chipCounts, filterCases, type IncidentFilter } from '@/lib/incidentFilter';
import { buildDeck, leadEntry, type DeckCard, type DeckKind } from '@/lib/incidentDeck';
import { AiBadge, BasisBadge, NeutralBadge, SourceKindBadge } from './Badges';
import { chipClass, PANEL } from './ui';

function Chips({
  label,
  values,
  value,
  onChange,
  counts,
}: {
  label: string;
  values: string[];
  value: string;
  onChange: (v: string) => void;
  counts: Record<string, number>;
}) {
  return (
    <fieldset className="flex flex-wrap items-center gap-2">
      <legend className="float-left mr-2 w-14 text-[13px] font-semibold text-muted">{label}</legend>
      {[ALL, ...values].map((v) => {
        const active = v === value;
        // 다른 필터 선택으로 0건인 칩은 흐리게만 한다(눌러서 다른 필터를 바꿀 수 있게 막지 않는다)
        const empty = v !== ALL && !counts[v];
        return (
          <button
            key={v}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(v)}
            className={chipClass(active, empty)}
          >
            {v}
            {/* 0건 칩은 이미 흐린 글자라 투명도를 더하지 않는다(밝은 테마 대비 4.5:1 유지) */}
            {v !== ALL ? <span className={empty ? 'ml-1.5 tabular-nums' : 'ml-1.5 tabular-nums opacity-80'}>{counts[v] ?? 0}</span> : null}
          </button>
        );
      })}
    </fieldset>
  );
}

// 업권·유형·범위 칩 순서. 목록에 없는 값은 뒤에, '기타'는 맨 뒤에 둔다.
const SECTOR_ORDER = ['은행', '저축은행', '카드', '증권', '보험', '전자금융·결제', '가상자산', '기타 금융', '기타'];
// 범위 칩은 공개된 사건의 범위에서만 만든다. 공개 범위는 국내외 금융이라 '국내 관련'은 데이터에
// 없다. '미분류'는 기준 데이터 범위도 모니터 판정 값도 없는 사건 중 감시 목록 근거로 국내 금융이라고 판정하지 못한 것이다.
const SCOPE_ORDER = ['국내 금융', '해외 금융', '미분류'];

function ordered(values: string[], order: string[] = []): string[] {
  const rank = (v: string) => {
    if (v === '기타') return 1000;
    const i = order.indexOf(v);
    return i >= 0 ? i : 500;
  };
  return [...values].sort((a, b) => rank(a) - rank(b) || a.localeCompare(b, 'ko'));
}

// 두 출처(모니터 보고·기준 데이터)의 카드를 같은 틀로 그린다: 날짜 줄 → AI 요약 상자 → 출처 칩.
// 모니터 보고 시각·기준 데이터 정리일과 카드마다 같던 작성·검증 안내 줄은 싣지 않고 머리말·운영 원칙에서 한 번
// 설명한다. 카드에는 독자가 알아야 할 원문 대조 결과만 작게 남긴다:
// 일부를 원문으로 확인하지 못함·원문을 열지 못함·아직 대조 전. '일치'·'원문대로 수정'은 운영 원칙 설명으로 갈음하고, 대조일은
// 화면에 두지 않는다. 표시 이름은 표준 용어.
const CHECK_NOTE: Partial<Record<SourceCheckResult, string>> = {
  '일부 미확인': '일부 정보 미확인',
  '확인 불가': '원문 확인 불가',
};

function checkNote(entry: IncidentEntry): string | null {
  if (entry.origin !== 'registry') return null;
  // 대조 여부는 대조일로만 가른다(머리말·운영 원칙 설명과 같은 기준). 내보내기가 대조일·결과를 함께 싣는다
  if (!entry.source_checked_at) return '원문 대조 전';
  return (entry.source_check_result && CHECK_NOTE[entry.source_check_result]) ?? null;
}

const DATE_FIELDS = [
  ['발생', 'occurred_at'],
  ['인지', 'recognized_at'],
  ['공지', 'announced_at'],
] as const;

// 날짜 줄. 메인 기록의 발생·인지·공지와 사건의 첫 보도(매체)를 모두 보인다.
// 메인 아래 기록은 관련 보도 덱에서 회차의 날(또는 공지일) 하나만 보인다.
function dateParts(entry: IncidentEntry, item: IncidentCase): string[] {
  const parts = DATE_FIELDS.flatMap(([label, key]) => {
    const value = entry[key];
    return value ? [`${label} ${formatLooseDate(value)}`] : [];
  });
  if (item.first_reported) {
    const by = item.first_reported_by ? `(${item.first_reported_by})` : '';
    parts.push(`최초 보도 ${formatLooseDate(item.first_reported)}${by}`);
  }
  return parts;
}

// 요약 상자의 label/value 행. 칸으로 옮긴 카드는 두 출처 모두 facts(칸마다 한 행, 내보내기가 이름·순서를 정하고
// 없는 칸은 뺀다)와 맨 위 요약 한 줄(첫 보도 사실)이고, 아직 옮기지 않은 카드는 모니터가 요약·영향·대응 문장,
// 기준 데이터가 사실 목록(facts)이다. summary: 메인 카드는 요약을 낸 기록(leadEntry)의 값, 그 밖은 그 기록의 값.
// 칸 카드 메인의 요약은 첫 보도 사실이라 이름에 시점을 둔다(아래 칸은 메인 기록 기준이라 시점이 다를 수 있다)
function summaryRows(entry: IncidentEntry, summary: string, label: string): IncidentFact[] {
  return [
    ...(summary ? [{ label, text: summary }] : []),
    ...(entry.impact ? [{ label: '영향·대응', text: entry.impact }] : []),
    ...entry.facts,
  ];
}

// 모니터 보고 표지([중요]·[후속])는 보고의 머리표라 사건 요약인 메인 카드에 두지 않는다
function EntryMeta({ entry, item }: { entry: IncidentEntry; item: IncidentCase }) {
  const dates = dateParts(entry, item);
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-muted">
      {dates.length > 0 ? <span data-date-line="">{dates.join(' · ')}</span> : null}
      <BasisBadge basis={entry.basis} label={entry.basis_label} />
    </div>
  );
}

// 칸 하나의 내용. 7칸은 한 줄이 한 사실이고 줄바꿈으로 이어져 온다. 두 줄부터 목록으로 나눠 줄바꿈된 긴 줄과 구분한다
function FactText({ text }: { text: string }) {
  const lines = text.split('\n');
  if (lines.length === 1) return text;
  return (
    <ul className="grid gap-0.5 pl-4" style={{ listStyle: 'disc' }}>
      {lines.map((line, index) => (
        <li key={index}>{line}</li>
      ))}
    </ul>
  );
}

// slotsFrom: 요약을 낸 기록과 메인 기록이 다를 때 칸의 보도 날짜(메인 기록). 요약과 칸이 다른 시점이라는 것만 한 줄로 알린다
function EntrySummary({ entry, summary = entry.summary, label = '요약', slotsFrom }: {
  entry: IncidentEntry; summary?: string; label?: string; slotsFrom?: string;
}) {
  const rows = summaryRows(entry, summary, label);
  if (rows.length === 0) return null;
  const note = checkNote(entry);
  const head = summary ? 1 : 0;
  const list = (part: IncidentFact[]) =>
    part.length > 0 ? (
      <dl className="grid grid-cols-[4rem_minmax(0,1fr)] gap-x-2 gap-y-1 sm:gap-x-3">
        {part.map((row, index) => (
          <div key={`${row.label}-${index}`} className="contents">
            <dt className="break-anywhere break-keep font-bold">{row.label}</dt>
            <dd className="break-anywhere">
              <FactText text={row.text} />
            </dd>
          </div>
        ))}
      </dl>
    ) : null;
  return (
    <div className="grid gap-1.5 rounded-md bg-sunken/60 p-3 text-sm">
      <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted">
        <AiBadge>AI 요약</AiBadge>
        {note ? <span data-check-note="">{note}</span> : null}
      </p>
      {/* 좁은 화면에서도 항목 이름(굵게)과 내용(보통)이 같은 줄에서 시작한다. 이름 칸 너비가 같아 두 목록이 맞는다 */}
      {list(rows.slice(0, head))}
      {slotsFrom && rows.length > head ? (
        <p data-slots-from="" className="text-xs text-muted">{`아래 칸은 ${formatLooseDate(slotsFrom)} 보도 기준`}</p>
      ) : null}
      {list(rows.slice(head))}
    </div>
  );
}

function SourceLinks({ entry }: { entry: IncidentEntry }) {
  return (
    <ul className="flex flex-wrap gap-x-4 text-sm" aria-label="출처">
      {entry.sources.map((source) => (
        <li key={source.url} className="flex min-h-9 items-center gap-1.5">
          <SourceKindBadge kind={source.kind} />
          <a className="break-anywhere inline-flex min-h-9 items-center" href={source.url} target="_blank" rel="noopener noreferrer">
            {source.name}
          </a>
        </li>
      ))}
    </ul>
  );
}

const DECK_BADGE: Record<DeckKind, string> = {
  first: '최초 보도', follow: '후속 보도', same: '중복 보도', sanction: '제재·조치', plain: '보도',
};

// 덱 카드 하나 = 보도 한 건: 날짜·구분·근거 → 그 보도 제목 → 추가 확인 사항 줄 → 매체. 대상·규모 칸은 두지 않는다.
// 지금 문장 카드(news가 null)의 기록은 그 기록의 문장·사실을 그대로 보인다(화면이 줄을 고르지 않는다)
function DeckItem({ card }: { card: DeckCard }) {
  const { entry, kind } = card;
  return (
    <li data-entry-id={entry.id} data-deck-kind={kind} className="relative grid gap-1.5 rounded-md border border-line bg-surface p-3">
      <span aria-hidden="true" className="absolute -left-[1.7rem] top-4 size-2.5 rounded-full border-2 border-accent bg-surface" />
      <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted">
        {card.date ? <span data-deck-date="">{formatLooseDate(card.date)}</span> : null}
        <span className={kind === 'same' || kind === 'plain' ? 'font-semibold' : 'font-semibold text-accent'}>{DECK_BADGE[kind]}</span>
        {kind === 'same' && card.outlets > 0 ? <span>{`매체 ${card.outlets}곳`}</span> : null}
        <BasisBadge basis={entry.basis} label={entry.basis_label} />
        {/* 요약 상자를 그리지 않는 7칸 카드의 기준 데이터 기록(제재·조치)도 원문 대조 결과는 남긴다 */}
        {entry.news !== null && checkNote(entry) ? <span data-check-note="">{checkNote(entry)}</span> : null}
      </p>
      <p className="break-anywhere break-keep text-sm font-semibold">{entry.title}</p>
      {entry.news === null ? (
        <EntrySummary entry={entry} />
      ) : card.lines.length > 0 ? (
        <ul className="grid gap-0.5 pl-4 text-sm" style={{ listStyle: 'disc' }}>
          {card.lines.map((line, index) => (
            <li key={index} className="break-anywhere break-keep">
              {line}
            </li>
          ))}
        </ul>
      ) : null}
      <SourceLinks entry={entry} />
    </li>
  );
}

// 사건 카드: 메인(기준 데이터 사건 기록, 없으면 가장 최근 보고)의 날짜 줄·요약·출처, 그 아래 '관련 보도' 버튼.
// 다른 보도와 제재·조치는 버튼을 눌러야 보이는 덱에 둔다
function CaseCard({ item }: { item: IncidentCase }) {
  const [main] = item.entries;
  const deck = buildDeck(item.entries, item.first_reported);
  const lead = leadEntry(item.entries);
  const [open, setOpen] = useState(false);
  const deckId = useId();
  const counts = [
    ['후속', deck.filter((c) => c.kind === 'follow').length],
    ['제재·조치', deck.filter((c) => c.kind === 'sanction').length],
  ].filter(([, n]) => n);
  return (
    <article className={`${PANEL} grid gap-3 border-l-[3px] border-l-accent p-3 md:p-4`} aria-labelledby={`${item.id}-title`}>
      {/* 한국어 제목은 낱말 안에서 줄을 바꾸지 않는다('사고 / 로'). 띄어쓰기 없는 긴 글은 break-anywhere가 넘침을 막는다 */}
      {/* 홈의 사건 링크가 오는 자리. scroll-mt는 고정 월 머리말에 제목이 가리지 않게 한다 */}
      <h3 id={`${item.id}-title`} className="scroll-mt-16 break-anywhere break-keep text-lg font-bold leading-snug">
        {item.title}
      </h3>
      <div className="flex flex-wrap items-center gap-1.5">
        <NeutralBadge>{item.sector}</NeutralBadge>
        <NeutralBadge>{item.type}</NeutralBadge>
        {/* 후속 기록에서 온 다른 유형(예: 사고 뒤 제재). 유형 필터는 이 칩까지 본다 */}
        {item.types.slice(1).map((t) => (
          <NeutralBadge key={t}>{t}</NeutralBadge>
        ))}
        {item.scope !== '미분류' ? <NeutralBadge>{item.scope}</NeutralBadge> : null}
      </div>
      {/* li에 aria-label을 두지 않는다: 일부 스크린리더가 내용 대신 이름만 읽는다 */}
      <div data-entry-id={main.id} className="grid gap-2">
        <EntryMeta entry={main} item={item} />
        <EntrySummary
          entry={main}
          summary={lead ? lead.summary : main.summary}
          label={lead ? '최초 보도 요약' : '요약'}
          slotsFrom={lead && lead !== main ? (main.reported_on ?? undefined) : undefined}
        />
        <SourceLinks entry={main} />
      </div>
      {deck.length > 0 ? (
        <div className="grid gap-3">
          {/* 펼침 상태는 aria-expanded로 알리고, 접힌 덱은 hidden이라 키보드 초점·스크린리더에서도 빠진다. 높이 44px 이상(엄지) */}
          <button
            type="button"
            aria-expanded={open}
            aria-controls={deckId}
            onClick={() => setOpen((v) => !v)}
            className="flex min-h-12 w-full items-center justify-between gap-2 rounded-md border border-line bg-sunken/60 px-3 py-2 text-left text-sm font-semibold hover:bg-sunken"
          >
            {/* 이름은 펼침과 관계없이 같고, 상태는 aria-expanded와 ▲▼가 알린다(이름이 바뀌면 '접기, 펼쳐짐'처럼 겹쳐 읽힌다) */}
            <span>
              {`관련 보도 ${deck.length}건`}
              {counts.length > 0 ? (
                <span className="ml-1 font-normal text-muted">{`(${counts.map(([k, n]) => `${k} ${n}건`).join(' · ')})`}</span>
              ) : null}
            </span>
            <svg aria-hidden="true" viewBox="0 0 16 16" className={`size-4 shrink-0 fill-none stroke-current stroke-2 ${open ? 'rotate-180' : ''}`}>
              <path d="m3 6 5 5 5-5" />
            </svg>
          </button>
          <div id={deckId} hidden={!open} className="grid gap-2">
            {deck.some((c) => c.entry.news !== null) ? (
              <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted">
                <AiBadge>AI 요약</AiBadge>
                {/* 제재·조치만 있는 덱은 당국 조치 칸 줄이라 보도 설명을 붙이지 않는다 */}
                {deck.some((c) => c.kind !== 'sanction' && c.entry.news !== null) ? (
                  <span>
                    {lead
                      ? '위 요약은 최초 보도 기준. 후속 보도는 추가 확인 사항만, 중복 보도는 매체만 표시.'
                      : '최초 보도는 처음 알려진 내용, 후속 보도는 추가 확인 사항만 표시. 중복 보도는 매체만 표시.'}
                  </span>
                ) : null}
              </p>
            ) : null}
            {/* 보도는 내보내기 순서(최근이 위) 그대로, 왼쪽 줄 위의 점으로 이어 읽는다 */}
            <ol className="ml-2 grid gap-3 border-l-2 border-line pl-5 md:ml-3">
              {deck.map((card) => (
                <DeckItem key={card.entry.id} card={card} />
              ))}
            </ol>
          </div>
        </div>
      ) : null}
    </article>
  );
}

// 목록 순서 날짜: 내보내기 정렬과 같은 규칙(사건 첫 보도 → 메인 기록 공지·인지·발생, 날짜 앞부분만).
// 내보내기가 이 날짜 최신순으로 싣고, 화면은 월 머리말만 이 날짜로 묶는다. 모두 없으면 빈 값(맨 아래)
function listDate(c: IncidentCase): string {
  const main = c.entries[0];
  const values = [c.first_reported, main?.announced_at, main?.recognized_at, main?.occurred_at];
  return values.map((v) => /^\d{4}-\d{2}(?:-\d{2})?/.exec(v ?? '')?.[0]).find(Boolean) ?? '';
}

// 월 머리말 앵커: '2026.12.' → month-202612
const monthId = (month: string) => `month-${month.replace(/\D/g, '') || 'unknown'}`;

export default function IncidentExplorer({ cases }: { cases: IncidentCase[] }) {
  const [sector, setSector] = useState(ALL);
  const [type, setType] = useState(ALL);
  const [scope, setScope] = useState(ALL);
  const sectors = useMemo(() => ordered(Array.from(new Set(cases.map((c) => c.sector))), SECTOR_ORDER), [cases]);
  const types = useMemo(() => ordered(Array.from(new Set(cases.flatMap((c) => c.types)))), [cases]);
  const scopes = useMemo(() => ordered(Array.from(new Set(cases.map((c) => c.scope))), SCOPE_ORDER), [cases]);
  const selected: IncidentFilter = { sector, type, scope };

  const filtered = filterCases(cases, selected);
  const months = filtered.reduce<{ month: string; items: IncidentCase[] }[]>((acc, c) => {
    const date = listDate(c);
    const month = date ? monthKey(date) : '날짜 미상';
    const last = acc[acc.length - 1];
    if (last && last.month === month) last.items.push(c);
    else acc.push({ month, items: [c] });
    return acc;
  }, []);

  if (cases.length === 0) {
    return (
      <p className={`${PANEL} p-6 text-muted`}>공개 기준 충족 금융권 사고 없음.</p>
    );
  }

  return (
    <div className="grid gap-4">
      <div className={`${PANEL} grid gap-3 p-3 md:p-4`}>
        {/* 칩 건수는 나머지 두 필터 선택을 반영한다(목록과 같은 matches로 센다) */}
        <Chips
          label="업권"
          values={sectors}
          value={sector}
          onChange={setSector}
          counts={chipCounts(cases, selected, 'sector', sectors)}
        />
        <Chips label="유형" values={types} value={type} onChange={setType} counts={chipCounts(cases, selected, 'type', types)} />
        <Chips label="범위" values={scopes} value={scope} onChange={setScope} counts={chipCounts(cases, selected, 'scope', scopes)} />
      </div>
      <p aria-live="polite" className="px-1 text-sm font-semibold">
        사건 {filtered.length}건 표시 / 전체 {cases.length}건
      </p>
      {/* 월 바로가기: 아래 월 머리말로 가는 같은 쪽 안 링크 */}
      {months.length > 1 ? (
        <nav aria-label="월 바로가기" className="flex flex-wrap gap-2">
          {months.map((group) => (
            <a key={group.month} href={`#${monthId(group.month)}`} className={`${chipClass(false)} no-underline`}>
              {group.month}
              <span className="ml-1.5 tabular-nums text-muted">{group.items.length}</span>
            </a>
          ))}
        </nav>
      ) : null}
      {months.length === 0 ? (
        <p className={`${PANEL} p-6 text-muted`}>조건에 맞는 사건 없음.</p>
      ) : (
        months.map((group) => (
          <section key={group.month} aria-label={`${group.month} 사건`} className="grid gap-3">
            <h2
              id={monthId(group.month)}
              className="sticky top-0 z-10 scroll-mt-1 bg-bg/95 py-2 text-base font-bold backdrop-blur"
            >
              {group.month} <span className="font-normal text-muted tabular-nums">· {group.items.length}건</span>
            </h2>
            {group.items.map((item) => (
              <CaseCard key={item.id} item={item} />
            ))}
          </section>
        ))
      )}
    </div>
  );
}
