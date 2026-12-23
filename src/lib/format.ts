import type { Severity, SourceKind } from './types';

// 날짜는 항상 한국 시간으로, 사용자 표기 규칙(YYYY.MM.DD.)에 맞춘다.
// 서버·브라우저가 같은 결과를 내도록 시간대를 명시한다.
const PARTS = new Intl.DateTimeFormat('en-CA', {
  timeZone: 'Asia/Seoul',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  hourCycle: 'h23',
});

function parts(value: string): Record<string, string> | null {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return Object.fromEntries(PARTS.formatToParts(date).map((p) => [p.type, p.value]));
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return '';
  // 시각 없는 날짜(YYYY-MM-DD)는 그대로 바꾼다.
  const plain = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (plain) return `${plain[1]}.${plain[2]}.${plain[3]}.`;
  const p = parts(value);
  return p ? `${p.year}.${p.month}.${p.day}.` : value;
}

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return '';
  const p = parts(value);
  return p ? `${p.year}.${p.month}.${p.day}. ${p.hour}:${p.minute}` : value;
}

// FIRST EPSS 확률(0~1)을 퍼센트 문자열로 바꾼다. 0보다 크지만 0.01% 미만이면 0.00%로 보이지 않게 한다.
export function formatEpss(value: number): string {
  const percent = value * 100;
  if (percent > 0 && percent < 0.01) return '<0.01%';
  return `${percent.toFixed(2)}%`;
}

export function monthKey(value: string): string {
  // 날짜만 있는 값(YYYY-MM, YYYY-MM-DD)은 시간대 변환 없이 글자 그대로 쓴다.
  const plain = /^(\d{4})-(\d{2})(?:-\d{2})?$/.exec(value);
  if (plain) return `${plain[1]}.${plain[2]}.`;
  const p = parts(value);
  return p ? `${p.year}.${p.month}.` : value.slice(0, 7);
}

// 기준 데이터의 날짜는 월만 있거나 범위인 값이 있다(2025-08, 2026-09-16~28, 2022-03~2025-05).
// 없는 일(日)을 채우지 않도록 Date로 해석하지 않고 표기만 YYYY.MM.DD. 형식으로 바꾼다.
export function formatLooseDate(value: string | null | undefined): string {
  if (!value) return '';
  return value
    .replace(/(\d{4})-(\d{2})-(\d{2})/g, '$1.$2.$3.')
    .replace(/(\d{4})-(\d{2})(?![\d.])/g, '$1.$2.')
    .replace(/~(\d{2})-(\d{2})(?!\d)/g, '~$1.$2.');
}

export const SEVERITY_ORDER: Severity[] = ['심각', '높음', '보통', '낮음', '없음', '미확인'];

export const SEVERITY_RANGE: Record<Severity, string> = {
  심각: 'CVSS 9.0–10.0',
  높음: 'CVSS 7.0–8.9',
  보통: 'CVSS 4.0–6.9',
  낮음: 'CVSS 0.1–3.9',
  없음: 'CVSS 0.0',
  미확인: '점수 없음',
};

export const SOURCE_KIND_TEXT: Record<SourceKind, string> = {
  authority: '당국 발표',
  institution: '기관 공지',
  media: '보도',
};
