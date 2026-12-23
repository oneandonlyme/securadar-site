import Link from 'next/link';
import type { Severity } from '@/lib/types';
import { formatDateTime, SEVERITY_RANGE } from '@/lib/format';

// 홈의 구성 원칙을 홈과 하위 공개 화면이 함께 쓰는 부품. 색은 globals.css 토큰·홈 태그 변수만 쓴다.

// 홈 목록 전용 진한 배지. 흰 글자 대비 4.5:1 이상이고, 다른 화면의 SeverityBadge는 그대로 둔다.
// 색은 --fill-* 토큰이다. 밝은 테마는 단색 채움, 어두운 테마는 심각만 단색이고 나머지는 어두운 바탕 + 같은 계열 글자·테두리.
const SEVERITY_FILL: Record<Severity, string> = {
  심각: 'bg-[var(--fill-crit-bg)] text-[var(--fill-crit-ink)]',
  높음: 'bg-[var(--fill-high-bg)] text-[var(--fill-high-ink)] shadow-[inset_0_0_0_1px_var(--fill-high-line)]',
  보통: 'bg-[var(--fill-med-bg)] text-[var(--fill-med-ink)] shadow-[inset_0_0_0_1px_var(--fill-med-line)]',
  낮음: 'bg-[var(--fill-low-bg)] text-[var(--fill-low-ink)] shadow-[inset_0_0_0_1px_var(--fill-low-line)]',
  없음: 'border border-line bg-sunken text-muted',
  미확인: 'border border-line bg-sunken text-muted',
};

export const PANEL = 'rounded-[10px] border border-line bg-surface';

// 필터 칩. 눈에 띄는 선택 상태·모바일 44px·데스크톱 36px 높이
export const chipClass = (active: boolean, dim = false) =>
  `inline-flex min-h-11 items-center rounded-full border px-3 text-[13px] md:min-h-9 ${
    active
      ? 'border-accent bg-accent font-semibold text-surface'
      : dim
        ? 'border-dashed border-line bg-surface text-muted hover:bg-sunken'
        : 'border-line bg-surface text-ink hover:bg-sunken'
  }`;

export function Chevron({ className = 'text-muted' }: { className?: string }) {
  return (
    <svg aria-hidden="true" viewBox="0 0 16 16" className={`size-4 fill-none stroke-current stroke-2 ${className}`}>
      <path d="m6 3 5 5-5 5" />
    </svg>
  );
}

// 패널 머리글: 제목(왼쪽)과 바로가기 링크 또는 보조 요소(오른쪽). href가 없으면 children을 오른쪽에 둔다.
export function SectionHead({
  id,
  title,
  href,
  more,
  level = 2,
  children,
}: {
  id: string;
  title: string;
  href?: string;
  more?: string;
  level?: 2 | 3;
  children?: React.ReactNode;
}) {
  const Heading = level === 2 ? 'h2' : 'h3';
  return (
    <div className="flex min-h-14 items-center justify-between gap-2 border-b border-line px-1">
      <Heading id={id} className="text-[1.1875rem] font-bold">
        {title}
      </Heading>
      {href && more ? (
        <Link href={href} className="flex min-h-11 items-center gap-1 whitespace-nowrap font-semibold no-underline hover:underline">
          {more}
          <Chevron className="" />
        </Link>
      ) : (
        children
      )}
    </div>
  );
}

// 홈 목록 행의 왼쪽 칸: 점수 → 위험도. 점수가 없으면 위험도만 보인다.
export function ScoreSeverity({ score, severity, big = false }: { score: number | null; severity: Severity; big?: boolean }) {
  return (
    <>
      {score !== null ? (
        <span className={`min-w-9 ${big ? 'text-[1.75rem] leading-none' : 'text-[1.375rem]'} font-bold tabular-nums`}>{score.toFixed(1)}</span>
      ) : null}{' '}
      <span
        className={`whitespace-nowrap rounded px-[7px] text-xs font-bold leading-[1.375rem] ${SEVERITY_FILL[severity]}`}
        title={SEVERITY_RANGE[severity]}
      >
        {severity}
      </span>
    </>
  );
}

export function KevTag() {
  return (
    <span className="home-tag home-tag-kev" title="CISA KEV(실제 악용 확인 목록) 등재">
      KEV 등재
    </span>
  );
}

export function AiTag() {
  return <span className="home-tag home-tag-ai">AI 분석</span>;
}

export interface VulnRowData {
  id: string;
  title: string;
  max_cvss: number | null;
  severity: Severity;
  source_name: string;
  detected_at: string | null;
  kev: boolean;
}

// 취약점 목록 행(홈 '최신 취약점 공지'와 /vulns가 같이 쓴다): 점수·위험도 | 제목·메타 | KEV·AI 분석 | ›. meta는 메타 줄 끝에 더하는 칸이다.
export function VulnRow({
  item,
  ai,
  meta,
}: {
  item: VulnRowData;
  ai: boolean;
  meta?: React.ReactNode;
}) {
  return (
    <Link
      href={`/vulns/${item.id}`}
      className="grid grid-cols-[minmax(0,1fr)_1rem] items-center gap-x-3 gap-y-1 rounded-md px-1 py-2.5 text-ink no-underline hover:bg-sunken md:grid-cols-[8rem_minmax(0,1fr)_auto_1rem] md:gap-x-5"
    >
      <span className="col-start-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 border-l-[3px] border-accent pl-3.5 md:self-stretch">
        <ScoreSeverity score={item.max_cvss} severity={item.severity} />
      </span>{' '}
      <span className="col-start-1 grid min-w-0 md:col-start-2 md:border-l md:border-line md:pl-5">
        <span className="break-anywhere break-keep text-base font-bold leading-snug">{item.title}</span>{' '}
        <span className="home-meta flex flex-wrap text-[13px] text-muted">
          <span>{item.source_name}</span> <span>최초 수집 {formatDateTime(item.detected_at)}</span>
          {meta}
        </span>
      </span>{' '}
      <span className="col-start-1 flex flex-wrap gap-2 md:col-start-3 md:justify-end">
        {item.kev ? <KevTag /> : null} {ai ? <AiTag /> : null}
      </span>
      <Chevron className="col-start-2 row-span-3 row-start-1 text-muted md:col-start-4 md:row-span-1" />
    </Link>
  );
}

// 화면 머리말: 제목(h1) · 설명 · 보조 줄. 모든 상위 화면이 같은 간격을 쓴다.
export function PageHeader({ title, className = '', children }: { title: string; className?: string; children?: React.ReactNode }) {
  return (
    <header className={`grid max-w-3xl gap-2 ${className}`}>
      <h1 className="text-3xl font-bold">{title}</h1>
      {children}
    </header>
  );
}
