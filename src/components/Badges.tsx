import type { Basis, Severity, SourceKind } from '@/lib/types';
import { SEVERITY_RANGE, SOURCE_KIND_TEXT } from '@/lib/format';

const SEVERITY_STYLE: Record<Severity, string> = {
  심각: 'bg-[var(--crit-chip-bg)] text-[var(--crit-chip-ink)] border-[var(--crit-chip-line)]',
  높음: 'bg-high-soft text-high border-high/30',
  보통: 'bg-med-soft text-med border-med/30',
  낮음: 'bg-low-soft text-low border-low/30',
  없음: 'bg-sunken text-muted border-line',
  미확인: 'bg-sunken text-muted border-line',
};

const BASE = 'inline-flex items-center gap-1 whitespace-nowrap rounded border px-1.5 py-0.5 text-xs font-semibold';

export function SeverityBadge({ severity, score }: { severity: Severity; score?: number | null }) {
  // 등급 글자를 항상 함께 써서 색에만 의존하지 않는다.
  return (
    <span className={`${BASE} ${SEVERITY_STYLE[severity]}`} title={SEVERITY_RANGE[severity]}>
      {severity}
      {score !== null && score !== undefined ? <span className="font-mono font-normal">{score.toFixed(1)}</span> : null}
    </span>
  );
}

export function AiBadge({ children = 'AI 분석' }: { children?: React.ReactNode }) {
  return <span className={`${BASE} border-ai/40 bg-ai-soft text-ai`}>{children}</span>;
}

// AI 분석 검토 상태 표시. 검토자 이름은 데이터 값(analysis.reviewer)을 그대로 쓴다.
// 공개 데이터의 상태는 reviewed·unreviewed·unable 셋뿐이다(수정 필요 판정은 공개 파일에 없다).
export const reviewedLabel = (reviewer: string) => `검토 완료 · ${reviewer}`;
export const unreviewedLabel = (unable: boolean) => (unable ? '검토 불가' : '미검토');

export function ReviewBadge({ reviewer }: { reviewer: string }) {
  return (
    <span className={`${BASE} border-ok/40 bg-ok-soft text-ok`}>
      <span aria-hidden="true">✓</span>
      {reviewedLabel(reviewer)}
    </span>
  );
}

// 미검토·검토 불가 AI 분석의 설명. 배지 툴팁과 분석 상자의 한 줄에 같이 쓴다.
export const unreviewedNote = (unable: boolean) =>
  unable
    ? '검토를 시도했으나 판정하지 못한 AI 분석. 원문 출처로 확인 필요.'
    : '독립 검토를 거치지 않은 AI 분석. 원문 출처로 확인 필요.';

// 미검토(unreviewed)·검토 불가(unable) 표시. 단일 보도 배지처럼 주의 색·점선 테두리로 검토 완료 배지와 구분하고 글자로도 밝힌다.
export function UnreviewedBadge({ unable }: { unable: boolean }) {
  return (
    <span className={`${BASE} border-dashed border-med bg-surface text-med`} title={unreviewedNote(unable)}>
      {unreviewedLabel(unable)}
    </span>
  );
}

const KIND_STYLE: Record<SourceKind, string> = {
  authority: 'border-ok/40 bg-ok-soft text-ok',
  institution: 'border-accent/40 bg-accent-soft text-accent',
  media: 'border-line bg-sunken text-muted',
};

export function SourceKindBadge({ kind }: { kind: SourceKind }) {
  return <span className={`${BASE} ${KIND_STYLE[kind]}`}>{SOURCE_KIND_TEXT[kind]}</span>;
}

const BASIS_STYLE: Record<Basis, string> = {
  authority: 'border-ok/40 bg-ok-soft text-ok',
  institution: 'border-accent/40 bg-accent-soft text-accent',
  media_multi: 'border-line bg-sunken text-ink',
  // 단일 보도는 주의 색에 점선 테두리와 '!' 표시를 더해 색 없이도 다른 배지와 구분한다. 글자 자체도 '단일 보도'다.
  // 바탕은 surface(KEV 배지와 같음): 당시 med-soft 위 med 글자 대비가 라이트 모드에서 4.41:1이라 4.5:1에 못 미쳤다(지금은 글자색 조정으로 5.46:1이지만 이 배지 모양은 그대로 둔다).
  media_single: 'border-dashed border-med bg-surface text-med',
};

export function BasisBadge({ basis, label }: { basis: Basis; label: string }) {
  const single = basis === 'media_single';
  return (
    <span className={`${BASE} ${BASIS_STYLE[basis]}`} title={single ? '출처가 독립 매체 1곳뿐인 보도' : undefined}>
      {single ? <span aria-hidden="true">!</span> : null}
      {label}
    </span>
  );
}

export function NeutralBadge({ children }: { children: React.ReactNode }) {
  return <span className={`${BASE} border-line bg-surface text-muted`}>{children}</span>;
}
