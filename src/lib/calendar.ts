// 다이제스트 달력 계산. 'YYYY-MM-DD' 글자만 다루고 UTC로 세어 브라우저 시간대에 흔들리지 않는다.
// 시험: calendar.test.mjs

export const WEEKDAYS = ['일', '월', '화', '수', '목', '금', '토'];

export function addDays(date: string, days: number): string {
  const d = new Date(`${date}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

// 첫 다이제스트 달부터 마지막 다이제스트 달까지 빠짐없이('YYYY-MM', 오래된 달 먼저)
export function monthsOf(dates: string[]): string[] {
  const sorted = [...dates].sort();
  const last = sorted[sorted.length - 1].slice(0, 7);
  const months: string[] = [];
  // 1일에 31일을 더하면 언제나 다음 달이다
  for (let m = sorted[0].slice(0, 7); m <= last; m = addDays(`${m}-01`, 31).slice(0, 7)) months.push(m);
  return months;
}

// 한 달을 일~토 주 단위로 나눈다. 앞뒤 빈 칸은 null
export function monthWeeks(month: string): (string | null)[][] {
  const first = `${month}-01`;
  const cells: (string | null)[] = Array(new Date(`${first}T00:00:00Z`).getUTCDay()).fill(null);
  for (let d = first; d.startsWith(month); d = addDays(d, 1)) cells.push(d);
  while (cells.length % 7 > 0) cells.push(null);
  return Array.from({ length: cells.length / 7 }, (_, i) => cells.slice(i * 7, i * 7 + 7));
}

const STEPS: Record<string, number> = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -7, ArrowDown: 7 };

// 화살표로 옮겨 갈 날짜. 화살표가 아니거나 달력에 있는 달을 벗어나면 null
export function arrowTarget(date: string, key: string, months: string[]): string | null {
  if (!(key in STEPS)) return null;
  const next = addDays(date, STEPS[key]);
  return months.includes(next.slice(0, 7)) ? next : null;
}

export function dayLabel(date: string, hasDigest: boolean): string {
  const [year, month, day] = date.split('-').map(Number);
  return `${year}년 ${month}월 ${day}일, 회차 ${hasDigest ? '있음' : '없음'}`;
}
