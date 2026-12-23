// 금융권 사고 필터(업권·유형·범위). 목록과 칩 건수가 같은 함수(matches)를 써서 건수와 목록이 어긋나지 않게 한다
// 시험: incidentFilter.test.mjs
import type { IncidentCase } from './types';

export const ALL = '전체';

export interface IncidentFilter {
  sector: string;
  type: string;
  scope: string;
}

// 유형은 사건에 실린 기록 전체의 유형(types)으로 본다. 맨 위 기록 유형(type)만 보면 후속 제재·조치가 걸리지 않는다.
export function matches(c: IncidentCase, f: IncidentFilter): boolean {
  return (
    (f.sector === ALL || c.sector === f.sector) &&
    (f.type === ALL || c.types.includes(f.type)) &&
    (f.scope === ALL || c.scope === f.scope)
  );
}

export function filterCases(cases: IncidentCase[], f: IncidentFilter): IncidentCase[] {
  return cases.filter((c) => matches(c, f));
}

// 칩 하나의 건수 = 나머지 두 필터는 지금 선택 그대로 두고 그 칩을 눌렀을 때 나오는 사건 수.
export function chipCounts(
  cases: IncidentCase[],
  f: IncidentFilter,
  key: keyof IncidentFilter,
  values: string[],
): Record<string, number> {
  return Object.fromEntries(values.map((v) => [v, filterCases(cases, { ...f, [key]: v }).length]));
}
