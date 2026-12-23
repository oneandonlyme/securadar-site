// 서버(빌드) 전용 모듈: node:fs를 쓰므로 클라이언트 컴포넌트에서 가져오지 않는다.
import fs from 'node:fs';
import path from 'node:path';
import type { DigestDay, IncidentCase, IncidentEntry, IncidentRegistryMeta, SiteMeta, VulnItem, VulnSummary } from './types';

// 빌드 시점에만 실행된다. 데이터 파일이 없거나 깨져도 빈 값으로 빌드를 이어 간다.
const DATA_DIR = process.env.SITE_DATA_DIR ?? path.join(process.cwd(), 'data');

function readJson<T>(name: string, fallback: T): T {
  try {
    const text = fs.readFileSync(path.join(DATA_DIR, name), 'utf-8');
    return JSON.parse(text) as T;
  } catch {
    return fallback;
  }
}

const EMPTY_META: SiteMeta = {
  schema: 1,
  generated_at: null,
  counts: { vulns: 0, incident_cases: 0, incident_entries: 0, analyses: 0 },
  vuln_sources: [],
  vuln_since: null,
};

let vulnCache: VulnItem[] | null = null;
let incidentCache: IncidentCase[] | null = null;
let registryCache: IncidentRegistryMeta | null | undefined;

export function getVulns(): VulnItem[] {
  if (!vulnCache) {
    const data = readJson<{ items?: VulnItem[] }>('vulns.json', {});
    vulnCache = Array.isArray(data.items) ? data.items : [];
  }
  return vulnCache;
}

// 정적 빌드의 경로 값은 한글·공백 등이 퍼센트 인코딩된 채로 온다(Next 15). 두 형태를 다 받는다.
export function getVuln(id: string): VulnItem | undefined {
  const items = getVulns();
  return items.find((item) => item.id === id) ?? items.find((item) => encodeURIComponent(item.id) === id);
}

export function getVulnSummaries(): VulnSummary[] {
  return getVulns().map((item) => ({
    id: item.id,
    source: item.source,
    source_name: item.source_name,
    source_group: item.source_group,
    title: item.title,
    detected_at: item.detected_at,
    severity: item.severity,
    max_cvss: item.max_cvss,
    kev: item.kev,
    cve_ids: item.cves.map((cve) => cve.id),
    cve_total: item.cve_total,
    vendor_rating: item.vendor_rating ? `${item.vendor_rating.by} ${item.vendor_rating.label}` : null,
    has_analysis: item.analysis !== null,
  }));
}

export function getIncidents(): IncidentCase[] {
  if (!incidentCache) {
    const data = readJson<{ cases?: IncidentCase[] }>('incidents.json', {});
    incidentCache = Array.isArray(data.cases) ? data.cases : [];
  }
  return incidentCache;
}

// 금융권 사고 기준 데이터의 정리일·범위. 기준 데이터를 읽지 않은 빌드는 null.
export function getIncidentRegistry(): IncidentRegistryMeta | null {
  if (registryCache === undefined) {
    const data = readJson<{ registry?: IncidentRegistryMeta | null }>('incidents.json', {});
    registryCache = data.registry && typeof data.registry === 'object' ? data.registry : null;
  }
  return registryCache;
}

// 기준 데이터 원문 대조 현황. 사고 화면 머리말과 운영 원칙이 같이 쓴다(두 문구가 어긋나지 않게).
// 대조일은 대조를 마친 기록의 값만 쓴다: 원문을 열지 못한 '확인 불가'는 대조를 마친 것으로 세지 않는다(과장 방지).
// 대조하지 않은 기록(unchecked)·원문을 열지 못한 기록(failed)이 있는지도 돌려준다.
export function registryCheckState(cases: IncidentCase[]) {
  const entries = cases.flatMap((c) => c.entries).filter((e) => e.origin === 'registry');
  const done = (e: IncidentEntry) => Boolean(e.source_checked_at) && e.source_check_result !== '확인 불가';
  return {
    any: entries.length > 0,
    dates: Array.from(new Set(entries.filter(done).map((e) => e.source_checked_at as string))).sort(),
    unchecked: entries.some((e) => !e.source_checked_at),
    failed: entries.some((e) => Boolean(e.source_checked_at) && e.source_check_result === '확인 불가'),
  };
}

// 수집 → AI 원문 대조 → 편집 절차를 적용한 첫 회차(예시 값: 예시 데이터에 두 구간이 다 보이게 고른 날짜다. 운영하면 실제
// 시작 회차로 바꾼다). 그 전 회차를 새 절차로 쓴 것처럼 적지 않는다.
export const NEWSROOM_SINCE = '2026-01-08';

// 발송된 다이제스트(새 날짜 먼저). null이면 메뉴가 꺼진 것(rules.json security_digest.publish=false)이라 메뉴·페이지를 만들지 않는다.
export function getDigestDays(file: 'digests.json' | 'ai-digests.json' = 'digests.json'): DigestDay[] | null {
  const { days } = readJson<{ days?: DigestDay[] | null }>(file, {});
  return Array.isArray(days) ? days : null;
}

export function getMeta(): SiteMeta {
  const meta = readJson<Partial<SiteMeta>>('meta.json', {});
  return { ...EMPTY_META, ...meta, counts: { ...EMPTY_META.counts, ...(meta.counts ?? {}) } };
}
