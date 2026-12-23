'use client';

import Link from 'next/link';
import { useId, useRef, useState, useSyncExternalStore, type KeyboardEvent } from 'react';
import { flushSync } from 'react-dom';
import { arrowTarget, dayLabel, monthsOf, monthWeeks, WEEKDAYS } from '@/lib/calendar';
import { formatDate, monthKey } from '@/lib/format';

const CELL = 'flex h-10 flex-col items-center justify-center gap-0.5 rounded-md border text-sm leading-none tabular-nums no-underline';

const noSubscribe = () => () => {};
const kstToday = () => new Date(Date.now() + 9 * 60 * 60 * 1000).toISOString().slice(0, 10);

// 다이제스트 날짜 달력. 날짜는 전과 같은 주소의 링크다.
// 자바스크립트가 꺼져 있으면(noscript:) 모든 달을 펼쳐 보이고 달 넘김·접기 단추를 숨긴다.
export default function DigestCalendar({ path, dates, selected }: { path: string; dates: string[]; selected: string }) {
  const bodyId = useId();
  const bodyRef = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false); // 좁은 화면에서만 쓴다(md부터는 늘 보인다)
  const [cursor, setCursor] = useState(selected); // 탭으로 들어오는 날짜. 보이는 달도 이 날짜로 정한다
  // '오늘'은 빌드 시각이 아니라 보는 시각의 한국 날짜라 브라우저에서만 안다. 서버·자바스크립트 꺼짐은 null
  const today = useSyncExternalStore(noSubscribe, kstToday, () => null);
  const months = monthsOf(dates);
  const month = cursor.slice(0, 7);

  function onKeyDown(event: KeyboardEvent<HTMLElement>) {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return; // Alt+←(뒤로 가기) 등은 그대로 둔다
    const date = (event.target as HTMLElement).dataset.date;
    const next = date ? arrowTarget(date, event.key, months) : null;
    if (!next) return;
    event.preventDefault();
    flushSync(() => setCursor(next)); // 달이 바뀌면 그 달을 보인 뒤에 초점을 옮긴다
    bodyRef.current?.querySelector<HTMLElement>(`[data-date="${next}"]`)?.focus();
  }

  function monthButton(step: number, label: React.ReactNode) {
    const target = months[months.indexOf(month) + step];
    return (
      <button
        type="button"
        aria-disabled={!target} // disabled로 두면 끝 달에서 초점을 잃는다
        onClick={() => {
          if (!target) return;
          setCursor(selected.startsWith(target) ? selected : (dates.find((d) => d.startsWith(target)) ?? `${target}-01`));
        }}
        className={`min-h-9 rounded-md border px-2.5 text-[13px] ${
          target ? 'border-accent/40 text-accent hover:bg-accent-soft' : 'cursor-default border-transparent text-muted opacity-60'
        }`}
      >
        {label}
      </button>
    );
  }

  function dayCell(date: string) {
    const hasDigest = dates.includes(date);
    const isToday = date === today;
    const props = {
      'data-date': date,
      'aria-label': dayLabel(date, hasDigest) + (isToday ? ', 오늘' : ''),
      tabIndex: today === null ? undefined : date === cursor ? 0 : -1, // 켜진 뒤에는 탭 한 번으로 들어와 화살표로 옮긴다
    };
    const text = (
      <>
        {Number(date.slice(8))}
        {isToday ? <span className="text-[11px] font-semibold">오늘</span> : null}
      </>
    );
    if (!hasDigest) {
      return (
        <a
          {...props}
          role="link"
          aria-disabled="true"
          className={`${CELL} cursor-default border-transparent text-muted ${isToday ? '' : 'opacity-60'}`}
        >
          {text}
        </a>
      );
    }
    return (
      <Link
        {...props}
        href={`${path}/${date}`}
        aria-current={date === selected ? 'page' : undefined}
        className={`${CELL} font-bold ${
          date === selected
            ? 'border-accent bg-accent text-surface'
            : 'border-accent/40 bg-accent-soft text-accent hover:border-accent'
        }`}
      >
        {text}
      </Link>
    );
  }

  return (
    <nav aria-label="날짜 선택" className="rounded-[10px] border border-line bg-surface p-3 md:sticky md:top-4 md:self-start">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={bodyId}
        onClick={() => setOpen(!open)}
        className="flex min-h-11 w-full items-center justify-between gap-2 text-sm font-semibold md:hidden noscript:hidden"
      >
        <span>
          날짜 선택 <span className="font-normal tabular-nums text-muted">{formatDate(selected)}</span>
        </span>
        <span aria-hidden="true">{open ? '▴' : '▾'}</span>
      </button>
      <div
        id={bodyId}
        ref={bodyRef}
        onKeyDown={onKeyDown}
        className={`gap-2 noscript:grid ${open ? 'grid max-md:mt-3' : 'grid max-md:hidden'}`}
      >
        <div className="flex items-center justify-between noscript:hidden">
          {monthButton(
            -1,
            <>
              <span aria-hidden="true">‹ </span>이전 달
            </>,
          )}
          <p aria-live="polite" className="text-sm font-bold tabular-nums">
            {monthKey(month)}
          </p>
          {monthButton(
            1,
            <>
              다음 달<span aria-hidden="true"> ›</span>
            </>,
          )}
        </div>
        {months.map((m) => (
          <table
            key={m}
            role="grid"
            aria-label={`${monthKey(m)} 달력`}
            className={`w-full table-fixed ${m === month ? '' : 'hidden noscript:table'}`}
          >
            <caption className="hidden text-sm font-bold noscript:table-caption">{monthKey(m)}</caption>
            <thead>
              <tr>
                {WEEKDAYS.map((name) => (
                  <th key={name} scope="col" abbr={`${name}요일`} className="py-1 text-xs font-normal text-muted">
                    {name}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {monthWeeks(m).map((week, i) => (
                <tr key={i}>
                  {week.map((date, j) => (
                    <td key={j} className="p-0.5">
                      {date ? dayCell(date) : null}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        ))}
      </div>
    </nav>
  );
}
