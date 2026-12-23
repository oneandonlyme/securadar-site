// 내보내기 스크립트(exporter/export_data.py)가 만드는 공개 JSON의 형태.
// 필드를 바꾸면 exporter의 ALLOWED_KEYS와 함께 고친다.

export type Severity = '심각' | '높음' | '보통' | '낮음' | '없음' | '미확인';

export interface CveFact {
  id: string;
  cvss: number | null;
  cvss_version: string | null;
  cvss_source: string | null;
  cvss_checked_at: string | null;
  severity: Severity;
  // FIRST EPSS 확률(0~1, 30일 안 악용 활동 추정). 퍼센트가 아니다. 없으면 null.
  epss: number | null;
  // FIRST가 그 점수를 계산한 기준일(YYYY-MM-DD). EPSS는 매일 다시 계산된다.
  epss_date: string | null;
  kev: boolean;
  kev_due_date: string | null;
}

export interface AnalysisLine {
  text: string;
  level: number;
}

export interface AnalysisSection {
  title: string;
  lines: AnalysisLine[];
}

// 분석을 쓴 뒤 감시 데이터에서 바뀐 공식 값(vuln-monitor changes_since).
// material=true는 중대 변경(KEV 신규 등재·CVSS 위험 등급 변경), false는 참고(같은 등급 안 점수 변화·EPSS 1%p 이상 변화).
// 내보내기 validate_public이 kind·material 조합과 형식을 검사한다.
export interface AnalysisChange {
  kind: 'kev_added' | 'cvss_band' | 'cvss_score' | 'epss';
  material: boolean;
  // 변경 시점: KEV 등재일(YYYY-MM-DD) 또는 확인 시각(ISO 일시). KEV 등재일을 아직 받지 못했으면 null
  at: string | null;
  // 표시 문자열 그대로(예: '8.8 높음' → '9.1 심각', '미등재' → '등재 (CISA 조치기한 2026-12-11)')
  before: string;
  after: string;
  source: { name: string; url: string };
}

// 공개 JSON에는 Codex 독립 검토를 통과한 분석과 검토 전·검토 불가 분석이 들어온다.
// 검토에서 수정 필요로 판정된 분석은 들어오지 않는다. 내보내기 validate_public이 verification·reviewer·reviewed_at을 검사한다.
// reviewed: 독립 검토자('Codex'·'Claude'·'DeepSeek')와 검토 일시가 있다. unreviewed(검토 전)·unable(검토 불가): 둘 다 null.
// review_model: 실제 판정 모델. 이전 Codex 통과 분석·이전 공개 JSON에는 없거나 null이다.
export type AnalysisReview =
  | { verification: 'reviewed'; reviewer: string; reviewed_at: string; review_model?: string | null }
  | { verification: 'unreviewed' | 'unable'; reviewer: null; reviewed_at: null; review_model?: null };

export type Analysis = AnalysisReview & {
  target: string;
  // 분석 완료 시각(vuln-monitor 요청의 finished_at)
  generated_at: string | null;
  model: string | null;
  headline: string[];
  // 본문 절. '확인 필요'는 남은 확인 항목이며 level 1은 하위 항목이다.
  sections: AnalysisSection[];
  sources: { name: string; url: string }[];
  // 공개 판이 수정본(Codex 불합격·중대 변경 뒤 고쳐 다시 검토받은 판)이면 그 등록 시각, 아니면 null
  revised_at: string | null;
  // 공개 판을 쓴 뒤의 공식 데이터 변경. 분석 본문에는 반영되지 않은 값이다
  changes_since: AnalysisChange[];
};

export interface VulnItem {
  id: string;
  source: string;
  source_name: string;
  source_group: string;
  title: string;
  url: string;
  published_at: string | null;
  detected_at: string | null;
  cves: CveFact[];
  cve_total: number;
  severity: Severity;
  max_cvss: number | null;
  kev: boolean;
  vendor_rating: { label: string; by: string } | null;
  products: string[];
  analysis: Analysis | null;
}

// 목록 화면(클라이언트)에 넘기는 가벼운 형태
export interface VulnSummary {
  id: string;
  source: string;
  source_name: string;
  source_group: string;
  title: string;
  detected_at: string | null;
  severity: Severity;
  max_cvss: number | null;
  kev: boolean;
  cve_ids: string[];
  cve_total: number;
  vendor_rating: string | null;
  has_analysis: boolean;
}

export type SourceKind = 'authority' | 'institution' | 'media';
// media_single: 독립 매체 1곳뿐인 모니터 보고
export type Basis = 'authority' | 'institution' | 'media_multi' | 'media_single';

export interface IncidentSource {
  name: string;
  url: string;
  kind: SourceKind;
  label: string;
}

// monitor: 금융권 모니터 정기 보고 1건 · registry: 금융권 사고 기준 데이터의 사건 1건
export type IncidentOrigin = 'monitor' | 'registry';

// 기준 데이터 원문 재대조 결과. 내보내기(validate_public)가 이 네 값만 허용한다.
export type SourceCheckResult = '일치' | '수정' | '일부 미확인' | '확인 불가';

export interface IncidentFact {
  label: string;
  text: string;
}

export interface IncidentEntry {
  id: string;
  origin: IncidentOrigin;
  tag: string;
  title: string;
  summary: string;
  impact: string;
  // 요약 7칸: 칸마다 한 행, 고정 순서, 줄은 '\n'으로 이음. summary·impact는 빈 문자열.
  // 7칸으로 옮기지 않은 카드는 기준 데이터의 사실 목록(AI 정리, 값은 원문 그대로)이고 모니터는 비어 있다
  facts: IncidentFact[];
  // 데이터에 있는 값 그대로: YYYY-MM, YYYY-MM-DD, 범위(2026-09-16~28) 등. 없으면 null.
  // 기준 데이터는 사건 dates, 모니터는 그 회차 dates.json의 같은 사건 값
  occurred_at: string | null;
  recognized_at: string | null;
  announced_at: string | null;
  basis: Basis;
  basis_label: string;
  verification: string | null; // 기준 데이터의 근거 수준(공식·복수 보도). 모니터는 null
  // 기준 데이터의 원문 대조일(YYYY-MM-DD)·결과. 둘 다 null이면 원문 재대조 전. 모니터는 늘 null
  source_checked_at: string | null;
  source_check_result: SourceCheckResult | null;
  event_key: string | null;
  follow_up: boolean;
  // 후속 보도 형식. news: 그 보도에서 새로 나온 내용 0~3줄. 7칸 카드의 기록마다 배열(빈 배열 = 같은 보도,
  // 기준 데이터 기록은 늘 빈 배열)이고 지금 문장 카드는 null. reported_on: 모니터 회차의 날(YYYY-MM-DD), 기준 데이터는 null.
  // case: 같은 기관의 다른 사고를 가르는 구분자(나뉜 카드), 없으면 null
  news: string[] | null;
  reported_on: string | null;
  case: string | null;
  type: string; // 이 기록의 유형(사건 types에 모두 들어 있다)
  sources: IncidentSource[];
}

export interface IncidentCase {
  id: string;
  title: string;
  sector: string;
  type: string; // 맨 위 기록 유형
  // 실린 기록 전체의 유형(type이 첫째, 중복 없음). 화면 유형 필터·건수는 이 목록으로 판정한다
  types: string[];
  // 국내 금융 · 해외 금융 · 미분류(기준 데이터 범위·모니터 판정 값이 없고 감시 목록 근거로 국내 금융이라고 판정하지 못한 사건)
  scope: string;
  first_date: string; // 줄기의 첫·마지막 시점(YYYY-MM 또는 YYYY-MM-DD). 사건 정렬은 첫 보도일 기준, last_date는 같은 날짜끼리 순서
  last_date: string;
  // 실린 기록 중 가장 이른 첫 보도일(YYYY-MM-DD)과 매체 이름. 데이터에 없으면 null
  first_reported: string | null;
  first_reported_by: string | null;
  entries: IncidentEntry[];
}

export interface IncidentRegistryMeta {
  updated: string | null;
  coverage: string | null;
}

// 보안 데일리 다이제스트·AI 보안 데일리 다이제스트. 문장은 AI 작성 요약 그대로, 출처는 항목마다 1개 이상.
export interface DigestItem {
  text: string;
  sources: { name: string; url: string }[];
}

export interface DigestDay {
  date: string; // YYYY-MM-DD
  sections: { title: string; items: DigestItem[] }[];
}

export interface SiteMeta {
  schema: number;
  generated_at: string | null;
  counts: { vulns: number; incident_cases: number; incident_entries: number; analyses: number };
  vuln_sources: { id: string; name: string }[];
  vuln_since: string | null;
}
