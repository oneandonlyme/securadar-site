'use client';

import { useId, useMemo, useState } from 'react';
import type { Severity, VulnSummary } from '@/lib/types';
import { SEVERITY_ORDER } from '@/lib/format';
import { chipClass, PANEL, VulnRow } from './ui';

type Toggle = 'all' | 'yes';

function FilterGroup<T extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: { value: T; text: string; count?: number }[];
  value: T;
  onChange: (value: T) => void;
}) {
  return (
    <fieldset className="flex flex-wrap items-center gap-2">
      <legend className="float-left mr-2 w-14 text-[13px] font-semibold text-muted">{label}</legend>
      {options.map((option) => {
        const active = option.value === value;
        return (
          <button
            key={option.value}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(option.value)}
            className={chipClass(active)}
          >
            {option.text}
            {option.count !== undefined ? <span className="ml-1.5 tabular-nums opacity-80">{option.count}</span> : null}
          </button>
        );
      })}
    </fieldset>
  );
}

export default function VulnExplorer({ items }: { items: VulnSummary[] }) {
  const searchId = useId();
  const moreId = useId();
  const [moreOpen, setMoreOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState<Severity | 'all'>('all');
  const [kev, setKev] = useState<Toggle>('all');
  const [group, setGroup] = useState<string>('all');
  const [analysis, setAnalysis] = useState<Toggle>('all');

  const groups = useMemo(() => Array.from(new Set(items.map((i) => i.source_group))).sort(), [items]);
  // 공개 JSON에는 검토 통과·검토 전·검토 불가 AI 분석이 들어 있다. 하나도 없으면 'AI 분석' 필터를 보이지 않는다.
  const analysisCount = useMemo(() => items.filter((i) => i.has_analysis).length, [items]);
  const severities = useMemo(
    () => SEVERITY_ORDER.filter((s) => items.some((i) => i.severity === s)),
    [items],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((item) => {
      if (severity !== 'all' && item.severity !== severity) return false;
      if (kev === 'yes' && !item.kev) return false;
      if (group !== 'all' && item.source_group !== group) return false;
      if (analysis === 'yes' && !item.has_analysis) return false;
      if (!q) return true;
      const haystack = [item.title, item.source_name, ...item.cve_ids].join(' ').toLowerCase();
      return haystack.includes(q);
    });
  }, [items, query, severity, kev, group, analysis]);

  const reset = () => {
    setQuery('');
    setSeverity('all');
    setKev('all');
    setGroup('all');
    setAnalysis('all');
  };

  if (items.length === 0) {
    return <p className={`${PANEL} p-6 text-muted`}>게시된 취약점 공지 없음.</p>;
  }

  // 모바일은 검색과 위험도만 먼저 보이고 KEV·AI 분석·출처는 '필터 더보기' 안에 둔다(md부터는 모두 보인다). 접힌 조건이 적용 중이면 버튼에 건수를 알린다.
  const hiddenActive = [kev !== 'all', analysis !== 'all', group !== 'all'].filter(Boolean).length;

  return (
    <div className="grid gap-4">
      <div className={`${PANEL} grid gap-3 p-3 md:p-4`}>
        <div>
          <label htmlFor={searchId} className="text-[13px] font-semibold text-muted">
            검색
          </label>
          <input
            id={searchId}
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="제목, CVE, 출처 검색"
            className="mt-1 min-h-11 w-full rounded-md border border-[var(--field-line,var(--line))] bg-bg px-3 text-base text-ink placeholder:text-muted md:text-sm"
          />
        </div>
        <FilterGroup
          label="위험도"
          value={severity}
          onChange={setSeverity}
          options={[
            { value: 'all', text: '전체', count: items.length },
            ...severities.map((s) => ({ value: s, text: s, count: items.filter((i) => i.severity === s).length })),
          ]}
        />
        <button
          type="button"
          aria-expanded={moreOpen}
          aria-controls={moreId}
          onClick={() => setMoreOpen(!moreOpen)}
          className="flex min-h-11 items-center justify-between gap-2 rounded-md border border-line px-3 text-left text-sm font-semibold hover:bg-sunken md:hidden"
        >
          <span>
            필터 더보기 <span className="font-normal text-muted">KEV · AI 분석 · 출처</span>
            {hiddenActive > 0 ? <span className="ml-1.5 text-accent">{`적용 중 ${hiddenActive}`}</span> : null}
          </span>
          <span aria-hidden="true">{moreOpen ? '▴' : '▾'}</span>
        </button>
        <div id={moreId} className={`gap-3 md:grid ${moreOpen ? 'grid' : 'hidden'}`}>
          <div className="flex flex-wrap gap-x-8 gap-y-3">
            <FilterGroup
              label="KEV"
              value={kev}
              onChange={setKev}
              options={[
                { value: 'all', text: '전체' },
                { value: 'yes', text: 'KEV 등재만', count: items.filter((i) => i.kev).length },
              ]}
            />
            {analysisCount > 0 ? (
              <FilterGroup
                label="AI 분석"
                value={analysis}
                onChange={setAnalysis}
                options={[
                  { value: 'all', text: '전체' },
                  { value: 'yes', text: '분석 있음', count: analysisCount },
                ]}
              />
            ) : null}
          </div>
          <FilterGroup
            label="출처"
            value={group}
            onChange={setGroup}
            options={[
              { value: 'all', text: '전체' },
              ...groups.map((g) => ({ value: g, text: g, count: items.filter((i) => i.source_group === g).length })),
            ]}
          />
        </div>
      </div>

      <div className="flex min-h-11 items-center justify-between gap-3 px-1 text-sm text-muted">
        <p aria-live="polite" className="font-semibold text-ink">
          {filtered.length}건 표시 / 전체 {items.length}건
        </p>
        <button type="button" onClick={reset} className="min-h-11 text-accent underline underline-offset-2">
          조건 초기화
        </button>
      </div>

      {filtered.length === 0 ? (
        <div className={`${PANEL} grid justify-items-center gap-4 px-4 py-10 text-center`}>
          <p className="font-semibold">조건에 맞는 공지 없음.</p>
          <button
            type="button"
            onClick={reset}
            className="min-h-11 rounded-md border border-accent px-4 text-sm font-semibold text-accent hover:bg-sunken"
          >
            조건 초기화
          </button>
        </div>
      ) : (
        <ul className={`${PANEL} divide-y divide-line px-3 md:px-4`}>
          {filtered.map((item) => (
            <li key={item.id}>
              <VulnRow
                item={item}
                ai={item.has_analysis}
                meta={
                  <>
                    {item.vendor_rating ? <span>{`출처 기관 등급 ${item.vendor_rating}`}</span> : null}{' '}
                    {item.cve_total > 0 ? (
                      <span className="break-anywhere font-mono">
                        {item.cve_ids.slice(0, 3).join(' · ')}
                        {item.cve_total > 3 ? ` 외 ${item.cve_total - 3}건` : ''}
                      </span>
                    ) : (
                      <span>CVE 미기재</span>
                    )}
                  </>
                }
              />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
