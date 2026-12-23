#!/usr/bin/env python3
"""SecuRadar 공개 데이터 내보내기.

뉴스레터 파이프라인(비공개, 기본 경로 ~/newsletter)의 수집 결과를 **읽기 전용**으로 읽어 사이트용 공개 JSON을 만든다.

- SQLite는 `file:<path>?mode=ro` URI로만 연다. 파이프라인 폴더에는 아무것도 쓰지 않는다.
- 공개 필드만 화이트리스트로 내보낸다. 내부 경로·실행 기록·Telegram message_id·영수증·오류 메시지는 넣지 않는다.
- 원문 링크가 없거나 차단 도메인(rules.json blocked_domains)이 섞인 항목은 빼고 경고를 남긴다.
- 금융권 사고는 당국·기관 발표 또는 독립 출처 2건 이상으로 확인된 항목만, 국내외 금융회사 사건만 공개한다.
- 취약점 AI 분석은 vuln-monitor 공개 파일(vuln-analysis-public/1)에 대상·분석 시각·발송 결과문 해시가 맞는 레코드가
  있어야 공개 JSON에 넣는다(rules.json ai_analysis). 검토 통과분과 검토 전·검토 불가 분석(review_status)을 싣고
  verification으로 구분한다. 검토에서 수정 필요로 판정된 분석은 공개 파일에 없다.
  파일이 없거나 비면 경고만 남기고(0건), schema·형식이 깨졌으면 아무 파일도 쓰지 않고 실패한다.
- 금융권 사고 기준 데이터(financial-incident-registry/1)를 읽어 모니터 보고와 사건 key로 합친다.
  파일이 없으면 경고만 남기고, 형식이 깨졌으면 아무 파일도 쓰지 않고 실패한다.
- 사고 요약 7칸: 모니터 회차의 <stem>.summary.json과 기준 데이터 facts[].slot을 읽는다
  (형식 예시: fixtures/incident-summary). 사건 카드의 기록이 모두 7칸일 때만 7칸으로, 아니면 카드 전체를 지금 문장으로 싣는다.
  형식 오류는 그 사건만 지금 문장으로 되돌리고 경고한다.
- 금융회사 감시 목록(financial-watchlist/1)의 이름·별칭을 금융권 판정에서 표지 정규식보다 먼저 본다.
  파일이 없거나 형식이 깨졌으면 경고만 남기고 기존 규칙만 쓴다.
- 보안 데일리 다이제스트는 rules.json security_digest.publish가 켜져 있을 때만 발송된 최근 30일치를 싣는다.
  해석하지 못한 날짜·실을 수 없는 항목은 그것만 빼고 경고한다. AI 보안 다이제스트(ai_security_digest)도 같은 함수에 채널 값만
  바꿔 싣는다.

표준 라이브러리만 쓴다.
"""

from __future__ import annotations

import sys

if sys.version_info < (3, 14):  # 확인한 버전. 낮은 버전에서는 일부 기능(Counter.total 등)이 없어 중간에 실패한다
  sys.exit(f'Python 3.14 이상이 필요하다(지금 {sys.version.split()[0]}). PYTHON=python3.14처럼 지정해 다시 실행한다.')

import argparse
import hashlib
import json
import math
import os
import re
import sqlite3
import stat
import unicodedata
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from typing import Any, Callable, Iterable

SCHEMA = 1
KST = timezone(timedelta(hours=9))
HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
NEWSLETTER = Path.home() / 'newsletter'  # 예시 기본값. 실제 위치는 명령행 인자로 준다
DEFAULTS = {
  'vuln_db': NEWSLETTER / 'vuln-monitor' / 'state' / 'vuln.db',
  'vuln_output': NEWSLETTER / 'vuln-monitor' / 'output',
  'vuln_receipts': NEWSLETTER / 'vuln-monitor' / 'receipts',
  'incident_dir': NEWSLETTER / 'financial-incident-monitor',
  'digest_dir': NEWSLETTER / 'security-digest',
  'ai_digest_dir': NEWSLETTER / 'ai-security-digest',
  'note_root': Path.home() / 'notes' / 'Cybersecurity',
  'rules': HERE / 'rules.json',
  'out_dir': PROJECT / 'data',
  'report': PROJECT / 'reports' / 'export-report.json',
}

# 취약점 감시 소스 키 → 공개 표시 이름. vuln-monitor의 소스 키와 맞춘다.
SOURCE_NAMES = {
  'kev': 'CISA KEV',
  'kisa': 'KISA 보호나라 보안공지',
  'kisa_vuln': 'KISA 보호나라 취약점 정보',
  'cisa': 'CISA 권고',
  'cisco': 'Cisco PSIRT',
  'paloalto': 'Palo Alto Networks',
  'fortinet': 'Fortinet PSIRT',
  'oracle': 'Oracle 보안 권고',
  'certcc': 'CERT/CC',
  'msrc': 'Microsoft MSRC',
  'nvidia': 'NVIDIA PSIRT',
}
SOURCE_GROUPS = {  # 목록 필터용 묶음
  'kev': 'CISA', 'cisa': 'CISA', 'kisa': 'KISA', 'kisa_vuln': 'KISA',
  'cisco': '벤더 PSIRT', 'paloalto': '벤더 PSIRT', 'fortinet': '벤더 PSIRT', 'oracle': '벤더 PSIRT',
  'msrc': '벤더 PSIRT', 'nvidia': '벤더 PSIRT', 'certcc': 'CERT/CC',
}
# FIRST CVSS v3.1·v4.0 질적 등급. 0.0은 None(없음)이다.
SEVERITY_BANDS = ((9.0, '심각'), (7.0, '높음'), (4.0, '보통'), (0.1, '낮음'))
SEVERITY_UNKNOWN = '미확인'
MSRC_RATINGS = {'Critical': '심각', 'Important': '중요', 'Moderate': '보통', 'Low': '낮음'}
SCORE_SOURCES = {'lookup': 'CVE.org·NVD', 'msrc': 'MSRC CVRF', None: 'CVE.org·NVD'}

CVE_RE = re.compile(r'CVE-\d{4}-\d{4,7}', re.I)
LINK_RE = re.compile(r'\[([^\]\n]{1,200})\]\((https?://[^\s)]{1,1000})\)')
SCORE_RE = re.compile(r'^\s*(\d{1,2}(?:\.\d)?)')
SCORE_VERSION_RE = re.compile(r'v\s*(\d(?:\.\d)?)', re.I)
PALO_SEVERITY_RE = re.compile(r'\(Severity:\s*([A-Za-z]+)\)')
REPORT_NAME_RE = re.compile(r'^(\d{4}-\d{2}-\d{2})_(\d{2})00\.md$')
REPORT_HEADER_RE = re.compile(
  r'금융권 침해사고 모니터\s*\|\s*(\d{4})\.\s*(\d{1,2})\.\s*(\d{1,2})\.\s*(\d{1,2}):(\d{2})\s*KST')
ITEM_RE = re.compile(r'^(\d{1,2})\.\s*\[([^\]]{1,10})\]\s*(.+)$')
# 공개 값에 섞이면 안 되는 내부 흔적. 키 화이트리스트와 함께 이중으로 막는다. ~/는 홈 기준 경로(~/AI·~/newsletter 등) 전부다.
FORBIDDEN_VALUE_RE = re.compile(
  r'(/Users/|/private/|/home/|~/|file://|\.env\b|\b\d{8,10}:[A-Za-z0-9_-]{30,}\b)')

# 게시 전 검사의 금지 문자열(이름, 정규식, 플래그). 빌드 결과 점검(scripts/tests/test_built_out.py)과 운영 게시 스크립트(공개본에
# 없음)가 이 목록으로 out/·data/를 검사하고, 다이제스트 내보내기는 걸릴 항목을 미리 뺀다(뉴스 한 건 때문에 게시 전체가 멈추지 않도록).
# 이 기계·파이프라인 내부에만 있는 흔적. 프레임워크 코드에 우연히 나올 일이 없어 모든 범위에 적용한다.
GATE_SPECIFIC = (
  ('내부 경로(/Users/)', r'/Users/', 0),
  ('내부 경로(/private/)', r'/private/', 0),
  ('message_id', r'message_id', re.I),
  ('chat_id', r'chat_id', re.I),
  ('10-Knowledge', r'10-knowledge', re.I),
  ('차단 도메인 예시', r'blocked\.example', re.I),
  ('봇 토큰 형식', r'\b\d{8,10}:[A-Za-z0-9_-]{30,}\b', 0),
)
# 일반 단어. 공개 데이터(data/·HTML·RSC 페이로드)에만 적용한다.
# 프레임워크 JS에는 데이터가 들어가지 않고, 라이브러리 코드에 이런 단어가 우연히 나올 수 있기 때문이다.
GATE_GENERAL = (
  ('내부 경로(/home/)', r'/home/', 0),
  ('로컬 파일 주소(file://)', r'file://', re.I),
  ('receipt', r'receipt', re.I),
  ('sha256', r'sha256', re.I),
  ('Obsidian', r'obsidian', re.I),
  ('Traceback', r'traceback', re.I),
  ('telegram', r'telegram', re.I),
)

# 공개 JSON에 허용하는 키. 여기에 없는 키가 나오면 내보내기를 실패시킨다.
ALLOWED_KEYS = frozenset({
  # 공통
  'schema', 'generated_at', 'items', 'cases', 'id', 'title', 'url', 'name', 'kind',
  # 취약점
  'source', 'source_name', 'source_group', 'published_at', 'detected_at', 'cves', 'cve_total',
  'cvss', 'cvss_version', 'cvss_source', 'cvss_checked_at', 'severity', 'epss', 'epss_date', 'kev', 'kev_due_date',
  'max_cvss', 'vendor_rating', 'label', 'by', 'products', 'analysis',
  'target', 'model', 'verification', 'headline', 'sections', 'lines', 'text', 'level', 'sources',
  # 금융권 사고
  # 모니터 보고 시각·기준 데이터 정리일(reported_at·generated_at·first_reported_at·last_reported_at·incident_since)은
  # 화면에 쓰지 않는 내부 작성 시각이라 싣지 않는다
  'sector', 'type', 'entries', 'tag',
  'summary', 'impact', 'occurred_at', 'recognized_at', 'announced_at', 'basis', 'basis_label',
  'event_key', 'follow_up',
  # 사건의 첫 보도일(YYYY-MM-DD)·매체. 사건(cases[]) 안에서만 허용
  'first_reported', 'first_reported_by',
  # meta
  'counts', 'vulns', 'incident_cases', 'incident_entries', 'analyses', 'vuln_sources',
  'vuln_since', 'notes',
  # 금융권 사고 기준 데이터
  'origin', 'facts', 'scope', 'first_date', 'last_date', 'registry', 'updated', 'coverage',
  # 사건에 실린 기록 전체의 유형. 기록(entries[])의 유형은 기존 키 type
  'types',
  # 기준 데이터 원문 대조일·결과. 사고 항목(entries) 안에서만 허용
  'source_checked_at', 'source_check_result',
  # AI 분석 검토자·검토 일시. analysis 안에서만 허용
  'reviewer', 'reviewed_at',
  # AI 분석 실제 판정 모델. analysis 안에서만 허용
  'review_model',
  # AI 분석 수정 시각·작성 이후 변경. revised_at·changes_since는
  # analysis 안, material·at·before·after는 changes_since 항목 안에서만 허용
  'revised_at', 'changes_since', 'material', 'at', 'before', 'after',
  # 보안 데일리 다이제스트. digests.json 최상위 days와 그 안의 날짜(date)에서만 허용
  'days', 'date',
  # 금융권 사고 후속 보도 형식. 사고 항목(cases[].entries[]) 안에서만 허용:
  # 그 보도에서 새로 나온 내용(news), 모니터 회차의 날(reported_on), 같은 기관의 다른 사고 구분자(case)
  'news', 'reported_on', 'case',
})


# ---------------------------------------------------------------------------
# 공통 도구
# ---------------------------------------------------------------------------

def open_ro(path: Path) -> sqlite3.Connection:
  """SQLite를 읽기 전용 URI로 연다. 파일이 없으면 만들지 않고 오류를 낸다."""
  path = Path(path).resolve()
  if not path.is_file():
    raise FileNotFoundError(f'DB 없음: {path.name}')
  uri = 'file:' + urllib.request.pathname2url(str(path)) + '?mode=ro'
  con = sqlite3.connect(uri, uri=True)
  con.row_factory = sqlite3.Row
  return con


def has_table(con: sqlite3.Connection, name: str) -> bool:
  row = con.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone()
  return row is not None


def now_kst() -> str:
  return datetime.now(KST).replace(microsecond=0).isoformat()


def host_of(url: str) -> str:
  try:
    host = (urllib.parse.urlsplit(url).hostname or '').lower().rstrip('.')  # 끝 점(supple.kr.)도 같은 호스트
  except ValueError:
    return ''
  return host[4:] if host.startswith('www.') else host


def host_matches(host: str, suffixes: Iterable[str]) -> bool:
  return any(host == s or host.endswith('.' + s) for s in suffixes)


def is_http_url(url: str | None) -> bool:
  if not url:
    return False
  try:
    parts = urllib.parse.urlsplit(url.strip())
  except ValueError:
    return False
  return parts.scheme in ('http', 'https') and bool(parts.hostname)


def url_key(url: str) -> str:
  """출처 비교용 정규화(스킴·www·끝 슬래시·조각 제거)."""
  parts = urllib.parse.urlsplit(url.strip())
  path = parts.path.rstrip('/') or '/'
  return f'{host_of(url)}{path}' + (f'?{parts.query}' if parts.query else '')


def registrable(host: str) -> str:
  """공개 접미사 목록 없이 쓰는 근사치: co.kr·or.kr·com.au 같은 2단계 접미사를 고려해 등록 도메인을 고른다."""
  labels = host.split('.')
  if len(labels) >= 3 and labels[-2] in {'co', 'or', 'go', 'ac', 'ne', 're', 'com', 'net', 'org', 'gov'} \
      and len(labels[-1]) == 2:
    return '.'.join(labels[-3:])
  return '.'.join(labels[-2:])


def short_hash(*parts: str) -> str:
  return hashlib.sha1('|'.join(parts).encode('utf-8')).hexdigest()[:10]


def slug(value: str, limit: int = 60) -> str:
  text = re.sub(r'[^A-Za-z0-9_-]+', '-', value).strip('-')
  return text[:limit].strip('-')


def severity_of(score: float | None) -> str:
  """CVSS 기본 점수를 FIRST 질적 등급으로 바꾼다. 점수가 없으면 추정하지 않고 '미확인'."""
  if score is None:
    return SEVERITY_UNKNOWN
  for floor, label in SEVERITY_BANDS:
    if score >= floor:
      return label
  return '없음'


def parse_score(text: str | None) -> tuple[float | None, str | None]:
  """'9.8 (v3.1)' 같은 저장 문자열에서 점수와 버전을 꺼낸다. 형식이 다르면 (None, None)."""
  if not text:
    return None, None
  match = SCORE_RE.match(str(text))
  if not match:
    return None, None
  value = float(match.group(1))
  if not 0.0 <= value <= 10.0:
    return None, None
  version = SCORE_VERSION_RE.search(str(text))
  return value, (version.group(1) if version else None)


@dataclass
class Report:
  """내보내기 결과 요약. 로컬 검토용이며 사이트에 올리지 않는다."""
  counts: Counter = field(default_factory=Counter)
  excluded: Counter = field(default_factory=Counter)
  warnings: list[str] = field(default_factory=list)
  excluded_items: list[dict[str, Any]] = field(default_factory=list)
  unmatched_exclusions: list[str] = field(default_factory=list)
  settings: dict[str, Any] = field(default_factory=dict)                    # 적용한 공개 정책(rules.json)
  unclassified_published: list[dict[str, str]] = field(default_factory=list)  # 업권 규칙으로 금융권 판정해 실은 미분류 사건
  # 원매체 미확인 전재 링크: 옮겨 싣는 사이트 링크 중 원매체를 몰라 독립 보도 수에 넣지 않은 것(확인해 attributions에 더할 후보)
  unattributed_republished: list[dict[str, str]] = field(default_factory=list)
  # 보고 단위 제외 목록(rules.json report_exclusions)의 항목별 적용 결과(status: REPORT_EXCLUSION_STATUS)
  report_exclusions: list[dict[str, Any]] = field(default_factory=list)
  # 기준 데이터 갱신 후보: 기준 데이터 카드가 메인인 사건에서 그 대조일보다 새 모니터 보고가 규모·유출 항목 사실을 가진 것.
  # 경고가 아니다(게시 계속). 기준 데이터를 고칠 때 본다.
  registry_stale: list[dict[str, Any]] = field(default_factory=list)
  # 화면 필터 점검: 국내 금융 근거 후보가 있는데 미분류로 둔 사건, 유형 규칙과 맞지 않는 분류 후보
  scope_review: list[dict[str, str]] = field(default_factory=list)
  type_review: list[dict[str, str]] = field(default_factory=list)
  # 날짜 줄 점검. 경고가 아니다(게시 계속). 기준 데이터·dates.json을 채울 때 본다.
  # first_reported_missing: 첫 보도일이 없는 공개 사건. dates_review: dates.json 없음·읽지 못함·key 불일치, 형식이 틀린 날짜 값
  first_reported_missing: list[dict[str, Any]] = field(default_factory=list)
  dates_review: list[dict[str, str]] = field(default_factory=list)
  # 요약 7칸 점검: 쓰지 못한 요약(사유 SUMMARY_PROBLEMS, 경고도 남긴다)과 경고 아닌 목록
  # (missing 파일 없는 회차, unknown_key 무시한 키, mixed 기록 일부만 7칸인 카드, missing_slots 늘 있어야 할 칸이 빈 카드)
  summary_review: list[dict[str, Any]] = field(default_factory=list)
  # 보고 단위 판정 목록(rules.json report_judgments)의 항목별 적용 결과(status: applied · mismatch · report_not_found)
  report_judgments: list[dict[str, Any]] = field(default_factory=list)
  # 판정 차이: 공개를 바꾸지 않는 점검 목록. 경고가 아니다(게시 계속)
  judgment_review: list[dict[str, str]] = field(default_factory=list)
  # 판정 파일 이상: 시작 회차(incident_scope.monitor_judgment_from)부터 판정 값을 쓰지 못한 회차. 회차마다 한 번 알린다
  judgment_files: list[dict[str, str]] = field(default_factory=list)

  def note_judgment(self, why: str, title: str, detail: str, stem: str = '') -> None:
    self.judgment_review.append({'why': why, 'title': title[:160], 'detail': detail[:300], 'report': stem})

  def note_republished(self, rules: 'Rules', section: str, title: str, sources: Iterable[tuple[str, str]]) -> None:
    for name, url in sources:
      if rules.unattributed_republished(name, url):
        self.counts['republished_links_unattributed'] += 1
        self.unattributed_republished.append({'section': section, 'title': title[:160], 'url': url[:300]})

  def exclude(self, section: str, reason: str, title: str, detail: str = '', case: str = '', case_id: str = '',
              case_kept: int = 0, stem: str = '') -> None:
    """제외 항목 하나를 센다. 사고 범위 판정에서 여러 항목이 묶인 줄기의 항목이면 case(줄기 대표 제목),
    case_id(줄기 대표 항목 id, 로컬 보고에서 줄기를 가르는 값), case_kept(그 줄기에서 공개한 항목 수)를 함께 남긴다."""
    self.excluded[f'{section}:{reason}'] += 1
    item: dict[str, Any] = {'section': section, 'reason': reason, 'title': title[:160], 'detail': detail[:200]}
    if stem:  # 모니터 보고 회차. 누락 점검(omission_review)이 쓴다
      item['report'] = stem
    if case:
      item['case'] = case[:160]
      item['case_id'] = case_id
      item['case_kept'] = case_kept
    self.excluded_items.append(item)

  def warn(self, message: str) -> None:
    self.warnings.append(message)
    print(f'[경고] {message}', file=sys.stderr)


# 금융권 사고 공개 범위·AI 분석 공개 정책의 기본값. rules.json에 값이 없을 때 쓴다.
DEFAULT_SCOPE_PUBLISH = ('국내 금융', '해외 금융')
DEFAULT_FINANCIAL_SECTORS = ('은행', '저축은행', '카드', '증권', '보험', '전자금융·결제', '가상자산', '기타 금융')
# reviewed_only(값이 없을 때 기본): 독립 검토를 통과한 분석만 공개. with_unreviewed: 검토 통과분과 검토 전·검토 불가
# 분석(공개 파일 review_status)을 함께 공개. none: 하나도 공개하지 않음.
ANALYSIS_POLICIES = ('reviewed_only', 'with_unreviewed', 'none')


class RulesError(ValueError):
  """rules.json 설정 오류. 내보내기를 실패시킨다(아무 파일도 쓰지 않음)."""


# 금융회사 감시 목록(financial-watchlist/1). 이름 맞춤은 낱말 경계로 한다:
# 앞은 한글·영문·숫자가 아니고, 뒤는 영문·숫자가 아니면서 한글이 아니거나 아래 조사 뒤 한글이 아닌 글자다
# (rules.json 신용정보회사 이름 꼴과 같은 조사 목록). 예: '가상페이앱'에는 '가상페이'가 맞지 않는다.
WATCHLIST_SCHEMA = 'financial-watchlist/1'
WATCH_PARTICLES = (
  '은|는|이|가|의|을|를|에서|에게|에|과|와|측|도|서|으로|로|만|까지|부터|처럼|에는|에도|에만|에서는|에서도|에서만|에서의|'
  '에게는|에게도|에게만|에게서|에게서는|으로는|으로도|으로만|으로의|으로부터|으로부터는|로는|로도|로만|로의|로부터|로부터는|'
  '과는|과도|과의|와는|와도|와의|까지는|까지도|까지만|부터는|만은|만이|만의')
CLAUSE_BREAK = re.compile(r'[,·…:;]')  # 수탁사 판정에서 구절을 끊는 문장 부호
VIRTUAL_ASSET = '가상자산'  # 가상자산사업자 사건 업권(따로 표시)
REGULATOR_WATCH_SECTOR = '금융당국·중앙은행·정책금융기관'  # 감시 목록의 금융당국 묶음(업권 칩 판정에서 회사 사건의 당국 언급을 뺀다)
WATCH_BEFORE = r'(?<![가-힣A-Za-z0-9])'
WATCH_AFTER = rf'(?![A-Za-z0-9])(?:(?![가-힣])|(?=(?:{WATCH_PARTICLES})(?![가-힣])))'


def watch_key(text: str) -> str:
  """감시 목록 이름 비교 값: NFKC, 공백·'-' 제거(subject는 '-'로 이은 slug라서), casefold."""
  return re.sub(r'[\s\-]+', '', unicodedata.normalize('NFKC', text)).casefold()


def name_pattern(values: Iterable[str]) -> str:
  """목록 이름들의 정규식 선택지. 긴 이름 먼저(같은 자리에서 '가상페이증권'이 '가상페이'보다 먼저), 이름 안 공백은
  공백·'-'·붙여 씀을 모두 맞춘다."""
  names = sorted({unicodedata.normalize('NFKC', v) for v in values}, key=lambda v: -len(watch_key(v)))
  return '|'.join(r'[\s\-]*'.join(re.escape(part) for part in name.split()) for name in names)


def parse_watchlist(data: Any) -> list[tuple[str, list[str], str, bool]]:
  """감시 목록 JSON을 검사해 (이름, 별칭, 목록 업권, 맥락 필요) 목록을 돌려준다. 형식이 틀리면 ValueError.
  한 글자 이름은 거의 모든 제목에 맞을 수 있어 형식 오류로 본다. 맥락 필요 = match "context"(목록에 생긴
  필드, 이름에만 적용하고 별칭은 바로 센다). 모르는 match 값은 뜻을 몰라 형식 오류로 본다. added·source·note 등 다른
  필드는 읽지 않는다."""
  if not isinstance(data, dict) or data.get('schema') != WATCHLIST_SCHEMA:
    raise ValueError(f'schema가 {WATCHLIST_SCHEMA}가 아님')
  entries = data.get('entries')
  if not isinstance(entries, list):
    raise ValueError('entries가 목록이 아님')
  parsed = []
  for i, entry in enumerate(entries):
    if not isinstance(entry, dict):
      raise ValueError(f'entries[{i}]가 객체가 아님')
    name, aliases, sector = entry.get('name'), entry.get('aliases', []), entry.get('sector')
    if not isinstance(aliases, list) or not isinstance(sector, str) or not sector.strip():
      raise ValueError(f'entries[{i}]: aliases는 목록, sector는 빈 값 없는 문자열이어야 함')
    if entry.get('match', 'context') != 'context':
      raise ValueError(f'entries[{i}]: match는 "context"만 쓸 수 있음')
    for value in [name, *aliases]:
      if not isinstance(value, str) or len(watch_key(value)) < 2:
        raise ValueError(f'entries[{i}]: 이름·별칭은 두 글자 이상 문자열이어야 함')
    parsed.append((name.strip(), [a.strip() for a in aliases], sector.strip(), entry.get('match') == 'context'))
  return parsed


def config_strings(section: dict[str, Any], where: str, name: str, default: Iterable[str]) -> list[str]:
  """설정 값이 없으면 기본값, 있으면 빈 값 없는 문자열 목록이어야 한다."""
  value = section.get(name, list(default))
  if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
    raise RulesError(f'{where}.{name}은 빈 값 없는 문자열 목록이어야 함')
  return value


def config_regex(section: dict[str, Any], where: str, name: str) -> re.Pattern[str]:
  """설정 정규식. 값이 없으면 아무것도 맞지 않는 식, 문자열이 아니거나 깨졌으면 RulesError."""
  value = section.get(name)
  if value is None or value == '':
    return re.compile(r'(?!)')
  if not isinstance(value, str):
    raise RulesError(f'{where}.{name}은 문자열(정규식)이어야 함')
  try:
    return re.compile(value, re.I)
  except re.error as exc:
    raise RulesError(f'{where}.{name} 정규식 오류: {exc}') from None


def outlet_label(text: str) -> str:
  """매체 이름 비교용 정규화: 공백 제거, '원매체·사이트' 형식은 앞부분, 소문자."""
  return re.sub(r'\s+', '', text or '').split('·')[0].lower()


# 설정에 적는 도메인: 소문자, 스킴·경로·공백·끝 점 없이(rules.json _comment 규칙)
DOMAIN_RE = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+')
CHECKED_RE = re.compile(r'(\d{4})\.(\d{2})\.(\d{2})\.')  # 확인일 YYYY.MM.DD.


def config_domains(section: dict[str, Any], where: str, name: str) -> list[str]:
  """도메인 목록 설정. 형식이 틀리면(대문자·스킴·공백·끝 점 등) RulesError. 조용히 고치지 않는다."""
  values = config_strings(section, where, name, ())
  for value in values:
    if not DOMAIN_RE.fullmatch(value):
      raise RulesError(f'{where}.{name}: 도메인 형식이 아님(소문자, 스킴·공백·끝 점 없이): {value[:60]!r}')
  return values


def label_domain(label: str) -> str | None:
  """링크 이름이 도메인·URL 모양이면 그 호스트(소문자, www·끝 점·스킴·경로·포트 제거), 아니면 None.
  예: 'https://supple.kr', 'supple.kr/', 'www.supple.kr.' → 'supple.kr'. 'outlet_label'로 정규화한 이름을 받는다."""
  text = label.split('://', 1)[1] if '://' in label else label
  text = re.split(r'[/?#]', text, maxsplit=1)[0].split(':', 1)[0].rstrip('.')
  text = text[4:] if text.startswith('www.') else text
  return text if DOMAIN_RE.fullmatch(text) else None


def valid_checked_date(value: str) -> bool:
  """확인일이 YYYY.MM.DD. 형식의 실제 날짜인지."""
  match = CHECKED_RE.fullmatch(value)
  if not match:
    return False
  try:
    date(*(int(x) for x in match.groups()))
  except ValueError:
    return False
  return True


def config_outlet_groups(section: Any) -> dict[str, str]:
  """rules.json outlet_groups.groups({매체 이름: [도메인]})를 도메인 → 매체 이름으로 바꾼다.
  한 도메인이 두 매체에 들어 있거나 형식이 틀리면 RulesError(내보내기 실패)."""
  groups = section.get('groups', {}) if isinstance(section, dict) else None
  if not isinstance(groups, dict):
    raise RulesError('outlet_groups.groups는 {매체 이름: [도메인]} 객체여야 함')
  by_domain: dict[str, str] = {}
  for name, domains in groups.items():
    if not name.strip():
      raise RulesError('outlet_groups.groups의 매체 이름이 비어 있음')
    for domain in config_domains(groups, 'outlet_groups.groups', name):
      if by_domain.setdefault(domain, name) != name:
        raise RulesError(f'outlet_groups.groups: {domain}가 두 매체에 들어 있음')
  return by_domain


# 옮겨 실은 기사의 원매체 확인 기록(사람이 관리하는 확인 자료). 네 값 모두 있어야 한다.
ATTRIBUTION_FIELDS = ('url', 'outlet', 'checked', 'evidence')


def config_attributions(section: dict[str, Any], republisher: list[str], known_outlets: frozenset[str],
                        republisher_labels: frozenset[str]) -> dict[str, str]:
  """republisher_domains.attributions(기사 페이지의 출처 표기로 확인한 원매체)를 정규화 URL → 원매체로 바꾼다.
  republisher는 확인 기록을 둘 수 있는 도메인(옮겨 싣는 사이트 suffixes + 자체 기사도 싣는 언론사 mixed_suffixes)이다.
  그 밖의 URL, 빈 값, 같은 URL 중복, 확인일 형식(YYYY.MM.DD.)·날짜 오류, source_names·outlet_groups에
  없는 원매체 이름(옮겨 싣는 사이트 자체 이름 포함)은 RulesError(내보내기 실패)."""
  items = section.get('attributions', [])
  if not isinstance(items, list):
    raise RulesError('republisher_domains.attributions는 목록이어야 함')
  by_url: dict[str, str] = {}
  for i, item in enumerate(items):
    where = f'republisher_domains.attributions[{i}]'
    if not isinstance(item, dict) or not all(isinstance(item.get(k), str) and item[k].strip() for k in ATTRIBUTION_FIELDS):
      raise RulesError(f'{where}는 {"·".join(ATTRIBUTION_FIELDS)} 문자열을 모두 가진 객체여야 함')
    url = item['url'].strip()
    if not is_http_url(url) or not host_matches(host_of(url), republisher):
      raise RulesError(f'{where}.url은 republisher_domains(suffixes·mixed_suffixes) 도메인의 http(s) 주소여야 함')
    if url_key(url) in by_url:
      raise RulesError(f'{where}.url이 중복됨')
    if not valid_checked_date(item['checked'].strip()):
      raise RulesError(f'{where}.checked는 실제 날짜의 YYYY.MM.DD. 형식이어야 함')
    outlet = outlet_label(item['outlet'])
    if outlet not in known_outlets or outlet in republisher_labels:
      raise RulesError(f'{where}.outlet은 source_names·outlet_groups에 있는 원매체 이름이어야 함(옮겨 싣는 사이트 이름 제외)')
    by_url[url_key(url)] = item['outlet'].strip()
  return by_url


# 보고 단위 제외 목록. 모니터 보고의 항목을 보고 파일 이름 + 본문 번호로 가리키고,
# 제목 앞부분이 함께 맞을 때만 뺀다. 사건 key로 빼지 않으므로 같은 사건의 기준 데이터 카드는 남는다.
REPORT_EXCLUSION_FIELDS = ('report', 'title_prefix', 'reason', 'decided', 'basis')
REPORT_EXCLUSION_MIN_TITLE = 8  # 제목 앞부분 최소 글자 수. 너무 짧으면 바뀐 보고의 다른 항목과 우연히 맞을 수 있다
REPORT_EXCLUSION_REASON = 'report_exclusion'
REPORT_EXCLUSION_STATUS = {  # 적용 결과 → 요약에 적는 이름
  'excluded': '뺌',
  'title_mismatch': '제목이 달라 빼지 않음(경고)',
  'index_not_found': '보고에 그 번호가 없어 빼지 않음(경고)',
  'report_not_found': '발송된 보고에 없음(공개되지 않음)',
}


def title_text(value: str) -> str:
  """제목 비교용 정규화: NFKC, 공백 하나로, 앞뒤 공백 제거."""
  return re.sub(r'\s+', ' ', unicodedata.normalize('NFKC', value or '')).strip()


def valid_report_stem(value: str) -> bool:
  """보고 파일 이름(확장자 없이)이 YYYY-MM-DD_HH00 형식의 실제 날짜·시각(00~23시)인지."""
  match = REPORT_NAME_RE.match(value + '.md')
  if not match:
    return False
  try:
    date.fromisoformat(match.group(1))
  except ValueError:
    return False
  return int(match.group(2)) <= 23


def config_digest(data: dict[str, Any], key: str) -> tuple[bool, str]:
  """다이제스트 메뉴 스위치와 공개 시작 날짜(YYYY-MM-DD, 없으면 제한 없음). 절이 없으면 꺼짐."""
  section = data.get(key, {})
  publish = section.get('publish', False) if isinstance(section, dict) else None
  if not isinstance(publish, bool):
    raise RulesError(f'{key}는 {{"publish": true 또는 false}} 객체여야 함')
  start = section.get('publish_from', date.min.isoformat())
  if calendar_date(start) is None:
    raise RulesError(f'{key}.publish_from은 실제 날짜(YYYY-MM-DD)여야 함')
  return publish, start


def config_items(section: Any, name: str) -> list[Any]:
  """rules.json의 {"items": [...]} 목록 절. 키가 아예 없으면(None) 빈 목록이지만, 있으면 빈 객체라도 items가 있어야 한다
  (키 오타·빈 객체로 목록 전체가 꺼지지 않도록). 비우려면 items를 []로."""
  if section is None:
    return []
  if not isinstance(section, dict):
    raise RulesError(f'{name}는 {{"items": [...]}} 객체여야 함')
  unknown = sorted(set(section) - {'_comment', 'items'})
  if unknown:
    raise RulesError(f'{name}에 모르는 키: {", ".join(unknown)[:60]}')
  if 'items' not in section:
    raise RulesError(f'{name}에 items가 없음(비우려면 "items": [])')
  if not isinstance(section['items'], list):
    raise RulesError(f'{name}.items는 목록이어야 함')
  return section['items']


def check_config_item(item: Any, where: str, strings: Iterable[str], others: Iterable[str]) -> None:
  """목록 항목 하나: strings 칸이 모두 빈 값 없는 문자열이고, 그 밖의 칸은 others뿐이고, 결정일(decided)이 실제 날짜인지.
  조용히 고치지 않고 RulesError(내보내기 실패)."""
  strings = list(strings)
  if not isinstance(item, dict) or not all(isinstance(item.get(k), str) and item[k].strip() for k in strings):
    raise RulesError(f'{where}는 {"·".join(strings)} 문자열을 모두 가진 객체여야 함')
  unknown = sorted(set(item) - {*strings, *others})
  if unknown:
    raise RulesError(f'{where}에 모르는 키: {", ".join(unknown)[:60]}')
  if not valid_checked_date(item['decided'].strip()):
    raise RulesError(f'{where}.decided는 실제 날짜의 YYYY.MM.DD. 형식이어야 함')


def config_report_items(section: Any, name: str, fields: tuple[str, ...],
                        others: tuple[str, ...] = ()) -> dict[tuple[str, int], dict[str, Any]]:
  """모니터 보고의 항목을 가리키는 목록(report_exclusions·report_judgments)을 (보고 이름, 번호) → 항목으로 바꾼다. 형식이
  틀리거나(빈 값, 모르는 키, 보고 이름·번호·결정일 형식, 짧은 제목 앞부분) 같은 보고·번호가 두 번 있으면 RulesError."""
  by_item: dict[tuple[str, int], dict[str, Any]] = {}
  for i, item in enumerate(config_items(section, name)):
    where = f'{name}.items[{i}]'
    check_config_item(item, where, fields, ('index', *others))
    index = item.get('index')
    if isinstance(index, bool) or not isinstance(index, int) or index < 1:
      raise RulesError(f'{where}.index는 1 이상 정수(보고 본문의 항목 번호)여야 함')
    report = item['report'].strip()
    if not valid_report_stem(report):
      raise RulesError(f'{where}.report는 보고 파일 이름(실제 날짜·시각의 YYYY-MM-DD_HH00, 확장자 없이)이어야 함')
    if len(title_text(item['title_prefix'])) < REPORT_EXCLUSION_MIN_TITLE:  # 보고·요약에는 적힌 그대로, 비교는 title_text로 맞춰서
      raise RulesError(f'{where}.title_prefix는 {REPORT_EXCLUSION_MIN_TITLE}자 이상이어야 함')
    if (report, index) in by_item:
      raise RulesError(f'{where}: 같은 보고·번호({report} {index}번)가 중복됨')
    by_item[(report, index)] = {k: v.strip() if isinstance(v, str) else v for k, v in item.items()}
  return by_item


def config_report_judgments(section: Any) -> dict[tuple[str, int], dict[str, Any]]:
  """보고 단위 판정 목록(사람이 확정한 값): 모니터 판정 값이 없는 과거 회차 항목의 공개 범위·업권."""
  by_item = config_report_items(section, 'report_judgments',
                                ('report', 'title_prefix', 'scope', 'sector', 'decided', 'basis'), ('event_key',))
  for (stem, index), rule in by_item.items():
    where = f'report_judgments의 {stem} {index}번'
    if rule['scope'] not in DEFAULT_SCOPE_PUBLISH:
      raise RulesError(f'{where}: scope는 {"·".join(DEFAULT_SCOPE_PUBLISH)} 중 하나여야 함')
    if rule['sector'] not in DEFAULT_FINANCIAL_SECTORS:
      raise RulesError(f'{where}: sector는 {"·".join(DEFAULT_FINANCIAL_SECTORS)} 중 하나여야 함')
    if 'event_key' in rule and not valid_event_key(rule['event_key']):
      raise RulesError(f'{where}: event_key는 domain|subject(slug)|event_type|YYYY-MM이어야 함')
  return by_item


def valid_event_key(value: Any) -> bool:
  """사건 key(domain|subject slug|event_type|YYYY-MM) 형식인지."""
  parts = value.split('|') if isinstance(value, str) else []
  return len(parts) == 4 and parts[0] in REGISTRY_DOMAINS and bool(parts[1]) and parts[1] == event_slug(parts[1]) \
    and bool(re.fullmatch(r'[a-z_]+', parts[2])) and bool(PERIOD_RE.fullmatch(parts[3]))


def config_key_links(section: Any) -> dict[str, str]:
  """같은 사고인데 key가 흔들린 사건의 매핑(incident_key_links, 사람이 확인한 값)을 key → 묶음의 대표(첫) key로 바꾼다."""
  links: dict[str, str] = {}
  for i, item in enumerate(config_items(section, 'incident_key_links')):
    where = f'incident_key_links.items[{i}]'
    check_config_item(item, where, ('decided', 'basis'), ('keys',))
    keys = item.get('keys')
    if not isinstance(keys, list) or len(keys) < 2 or not all(valid_event_key(k) for k in keys):
      raise RulesError(f'{where}.keys는 사건 key(domain|subject(slug)|event_type|YYYY-MM) 둘 이상의 목록이어야 함')
    for key in keys:
      if key in links:
        raise RulesError(f'{where}.keys: 같은 key가 두 번 있음: {key[:80]}')
      links[key] = keys[0]
  return links


def config_excluded_subjects(section: Any) -> tuple[dict[str, str], list[str]]:
  """명시 제외 목록(incident_scope.excluded_subjects)을 (이름·별칭 slug → 이름, 서로 다른 항목이 함께 쓴 slug)로 바꾼다."""
  names: dict[str, str] = {}
  shared: list[str] = []
  for i, item in enumerate(config_items(section, 'incident_scope.excluded_subjects')):
    where = f'incident_scope.excluded_subjects.items[{i}]'
    check_config_item(item, where, ('name', 'reason', 'decided', 'basis'), ('aliases',))
    for value in [item['name'], *config_strings(item, where, 'aliases', ())]:
      key = event_slug(value)
      if len(key) < 2:
        raise RulesError(f'{where}: 이름·별칭은 두 글자 이상이어야 함')
      if names.setdefault(key, item['name'].strip()) != item['name'].strip():
        shared.append(key)
  return names, shared


class Rules:
  """rules.json을 읽어 출처 분류·차단·업권·유형 판정과 공개 범위·AI 분석 공개 정책을 맡는다."""

  def __init__(self, data: dict[str, Any]):
    self.blocked = [d.lower() for d in data.get('blocked_domains', [])]
    self.authority = data.get('authority_domains', {}).get('suffixes', [])
    self.institution = data.get('institution_domains', {}).get('suffixes', [])
    self.media = data.get('media_domains', {}).get('suffixes', [])
    self.aggregator = data.get('aggregator_domains', {}).get('suffixes', [])
    hints = data.get('institution_hints', {})
    self.hint_label = re.compile(hints.get('label_regex') or r'(?!)', re.I)
    self.hint_path = re.compile(hints.get('path_regex') or r'(?!)', re.I)
    self.hint_tlds = hints.get('tld_suffixes', [])
    self.unconfirmed = re.compile(data.get('unconfirmed_regex') or r'(?!)')
    self.regulation_title = re.compile(data.get('regulation_title', {}).get('regex') or r'(?!)')
    self.excluded_events = {tuple(p) for p in data.get('excluded_event', {}).get('pairs', [])}
    self.sector_rules = [(label, re.compile(rx, re.I)) for label, rx in data.get('sector_rules', [])]
    self.type_by_event = data.get('type_by_event', {})
    self.type_rules = [(label, re.compile(rx, re.I)) for label, rx in data.get('type_rules', [])]
    # 유출 확정 판단과 모니터 기록 유형 보정. 기준: 유출 인원·정보가 나온
    # 기록은 정보 유출. 유출 언급은 type_rules의 정보 유출 식으로 찾고, 언급마다 바로 뒤(negation_after_regex)·앞
    # (negation_before_regex)의 부정·미확인 표현('유출되지 않았다'·'유출 여부 조사')을 본다. 확정 유출이 하나라도 있으면 유출이다.
    leak = data.get('monitor_leak_type', {})
    if not isinstance(leak, dict):
      raise RulesError('monitor_leak_type은 {"from": [유형], "negation_after_regex": 식, "negation_before_regex": 식} 객체여야 함')
    self.leak_from = frozenset(config_strings(leak, 'monitor_leak_type', 'from', ()))
    self.leak_negation_after = config_regex(leak, 'monitor_leak_type', 'negation_after_regex')
    self.leak_negation_before = config_regex(leak, 'monitor_leak_type', 'negation_before_regex')
    self.leak_rx = next((rx for label, rx in self.type_rules if label == LEAK_TYPE), None)
    self.source_names = data.get('source_names', {}).get('suffixes', {})
    # 독립 보도 수 보강: 한 언론사의 여러 누리집은 한 매체로, 다른 매체 기사를 옮겨 싣는
    # 사이트는 원매체로 센다(원매체를 모르면 세지 않는다).
    self.outlet_groups = config_outlet_groups(data.get('outlet_groups', {}))
    republisher = data.get('republisher_domains', {})
    if not isinstance(republisher, dict):
      raise RulesError('republisher_domains는 {"suffixes": [도메인]} 객체여야 함')
    self.republisher = config_domains(republisher, 'republisher_domains', 'suffixes')
    # 자체 기사도 싣는 언론사(예: 통신사 기사를 함께 싣는 지역 방송). 옮겨 싣는 사이트가 아니므로 링크는 그 언론사
    # 기사로 세고, 확인 기록(attributions)이 있는 기사만 원매체로 센다(기사 하나의 확인을
    # 도메인 전체로 넓히지 않는다).
    self.republisher_mixed = config_domains(republisher, 'republisher_domains', 'mixed_suffixes')
    overlap = [d for d in self.republisher_mixed if host_matches(d, self.republisher)
               or any(host_matches(r, [d]) for r in self.republisher)]
    if overlap:
      raise RulesError(f'republisher_domains: suffixes와 mixed_suffixes에 함께 있는 도메인: {overlap[0][:60]!r}')
    # 옮겨 싣는 사이트 자체 이름(source_names). 이 이름만 단 링크는 원매체를 모르는 것으로 본다.
    self.republisher_labels = frozenset(
      outlet_label(n) for d, n in self.source_names.items() if host_matches(d, self.republisher))
    # 같은 매체 묶음 도메인의 표시 이름은 그 매체의 별칭이다(예: 연합뉴스 한민족센터 → 연합뉴스). 모든 경로에서 대표 이름으로 센다.
    self.outlet_aliases = {outlet_label(n): outlet_label(g) for d, n in self.source_names.items()
                           if (g := self.outlet_group(d))}
    known_outlets = frozenset(outlet_label(n) for n in [*self.source_names.values(), *self.outlet_groups.values()])
    self.attributions = config_attributions(republisher, [*self.republisher, *self.republisher_mixed], known_outlets,
                                            self.republisher_labels)
    registry = data.get('incident_registry', {})
    self.registry_path = str(registry.get('path') or '')
    self.registry_sector_map = registry.get('sector_map', {})
    scope = data.get('incident_scope', {})
    self.scope_publish = frozenset(config_strings(scope, 'incident_scope', 'publish', DEFAULT_SCOPE_PUBLISH))
    self.financial_sectors = frozenset(
      config_strings(scope, 'incident_scope', 'unclassified_financial_sectors', DEFAULT_FINANCIAL_SECTORS))
    self.non_financial = config_regex(scope, 'incident_scope', 'non_financial_regex')
    # 없으면 아무것도 맞지 않아 미분류 사건은 모두 빠진다(공개 범위를 넓히지 않는 쪽).
    self.financial_institution = config_regex(scope, 'incident_scope', 'financial_institution_regex')
    self.financial_regulator_title = config_regex(scope, 'incident_scope', 'financial_regulator_title_regex')
    # 수탁사 사고: 이 낱말 앞에 금융회사가 나오는 제목은 subject 표지가 없어도 싣는다
    self.entrusted_title = config_regex(scope, 'incident_scope', 'entrusted_title_regex')
    # 유관기관 주어 제목: 감시 목록에서 이 업권 묶음·이름의 이름·별칭. set_watchlist가 식을 만든다
    self.agency_sectors = frozenset(config_strings(scope, 'incident_scope', 'agency_title_watchlist_sectors', ()))
    self.agency_names = frozenset(watch_key(n) for n in config_strings(scope, 'incident_scope', 'agency_title_watchlist_names', ()))
    # 유관기관 별칭 보충: 목록 이름 → 목록에 없는 공식·약칭. 유관기관 항목의
    # 제목 주어 판정에만 쓴다(목록 맞춤에는 넣지 않는다: 감시 목록을 고치는 것과 같아지므로)
    aliases = scope.get('agency_title_aliases', {})
    if not isinstance(aliases, dict):
      raise RulesError('incident_scope.agency_title_aliases는 {목록 이름: [별칭 문자열]} 객체여야 함')
    for name in aliases:
      if any(len(watch_key(a)) < 2 for a in config_strings(aliases, 'incident_scope.agency_title_aliases', name, ())):
        raise RulesError(f'incident_scope.agency_title_aliases.{name[:40]}: 별칭은 두 글자 이상이어야 함')
    self.agency_aliases = {watch_key(name): [a.strip() for a in values] for name, values in aliases.items()}
    if len(self.agency_aliases) != len(aliases):  # '신용 회복위원회'처럼 같은 이름을 두 번 적으면 한쪽이 조용히 사라진다
      raise RulesError('incident_scope.agency_title_aliases: 공백·대소문자를 빼면 같은 이름이 두 번 있음')
    self.agency_title_rx: re.Pattern[str] | None = None
    # 미분류 사건의 국내 금융 판정: 감시 목록에 국가 구분이 없어 업권 묶음으로 넘겨짚지 않고, 국내
    # 기관으로 확인한 감시 목록 이름(domestic_watchlist_names)만 국내 근거로 본다.
    self.domestic_names = frozenset(
      watch_key(n) for n in config_strings(scope, 'incident_scope', 'domestic_watchlist_names', ()))
    # 목록 이름 자체로 맞았을 때만 국내인 이름: SC제일은행·한국씨티은행은 해외 본사 이름
    # (스탠다드차타드·씨티)을 별칭으로 써서 domestic_watchlist_names에 둘 수 없었다. 국내 법인 이름으로 맞은 경우만 국내로 본다.
    self.domestic_own_names = frozenset(
      watch_key(n) for n in config_strings(scope, 'incident_scope', 'domestic_when_named', ()))
    if self.domestic_own_names & self.domestic_names:
      raise RulesError('incident_scope.domestic_when_named는 domestic_watchlist_names와 겹치지 않아야 함')
    # 국내 법인을 가리키는 약칭: 목록 이름(domestic_when_named) → 그 약칭. 약칭으로 맞아도 국내로
    # 보되, 제목에 명백한 해외 표지(foreign_title_regex)가 있으면 해외 본사 사고일 수 있어 국내로 보지 않는다.
    named = scope.get('domestic_name_aliases', {})
    if not isinstance(named, dict):
      raise RulesError('incident_scope.domestic_name_aliases는 {목록 이름: [약칭 문자열]} 객체여야 함')
    self.domestic_alias_keys = {}
    for name in named:
      if watch_key(name) not in self.domestic_own_names:
        raise RulesError(f'incident_scope.domestic_name_aliases.{name[:40]}: domestic_when_named에 있는 이름이어야 함')
      values = config_strings(named, 'incident_scope.domestic_name_aliases', name, ())
      if any(len(watch_key(a)) < 2 for a in values):
        raise RulesError(f'incident_scope.domestic_name_aliases.{name[:40]}: 약칭은 두 글자 이상이어야 함')
      keys = frozenset(watch_key(a) for a in values)
      if keys & (self.domestic_names | self.domestic_own_names):
        raise RulesError(f'incident_scope.domestic_name_aliases.{name[:40]}: 약칭이 국내 이름 목록의 이름과 같음')
      self.domestic_alias_keys[watch_key(name)] = keys
    self.foreign_title = config_regex(scope, 'incident_scope', 'foreign_title_regex')
    self.watch_sector_raw: dict[str, str] = {}  # 목록 이름 → 목록 업권(검토 보고용)
    self.agency_index: dict[str, tuple[str, str, bool]] = {}  # 유관기관 이름·별칭 비교 값 → (목록 이름, 사이트 업권, 맥락 필요)
    # 금융회사 감시 목록. 목록 파일은 run()이 load_watchlist로 읽어 set_watchlist로 붙인다.
    watch = data.get('financial_watchlist', {})
    if not isinstance(watch, dict) or not isinstance(watch.get('path', ''), str):
      raise RulesError('financial_watchlist는 {"path": 문자열, ...} 객체여야 함')
    self.watchlist_path = watch.get('path', '')
    self.watch_sector_map = watch.get('sector_map', {})
    if not isinstance(self.watch_sector_map, dict) or not all(
        isinstance(v, str) and v.strip() for v in self.watch_sector_map.values()):
      raise RulesError('financial_watchlist.sector_map은 {목록 업권: 사이트 업권 문자열} 객체여야 함')
    self.watch_rx: re.Pattern[str] | None = None
    self.watch_index: dict[str, tuple[str, str, bool]] = {}  # 이름 비교 값 → (목록 이름, 사이트 업권, 맥락 필요)
    analysis = data.get('ai_analysis', {})
    self.analysis_publish = analysis.get('publish', ANALYSIS_POLICIES[0])
    if self.analysis_publish not in ANALYSIS_POLICIES:
      raise RulesError(f'ai_analysis.publish 값을 모름: {str(self.analysis_publish)[:40]!r}')
    # 검토 통과 분석 공개 파일(vuln-monitor, vuln-analysis-public/1). 내보내기 --reviewed-analyses가 있으면 그것이 먼저
    reviewed_path = analysis.get('reviewed_path', '')
    if not isinstance(reviewed_path, str):
      raise RulesError('ai_analysis.reviewed_path는 문자열(파일 경로)이어야 함')
    self.reviewed_path = reviewed_path
    # 다이제스트 메뉴 스위치(보안 데일리·AI·기술 동향): rules.json 절 → (켜짐, 공개 시작 날짜)
    self.digests = {c.rules_key: config_digest(data, c.rules_key) for c in DIGEST_CHANNELS}
    # 보고 단위 제외 목록. 키가 없을 때만 빈 목록(있으면 items 필수)
    self.report_exclusions = config_report_items(data.get('report_exclusions'), 'report_exclusions', REPORT_EXCLUSION_FIELDS)
    # 모니터 판정: 과거 회차 판정 목록, key 매핑, 명시 제외 목록, 시작 회차
    self.report_judgments = config_report_judgments(data.get('report_judgments'))
    self.key_links = config_key_links(data.get('incident_key_links'))
    self.excluded_subjects, self.excluded_shared = config_excluded_subjects(scope.get('excluded_subjects'))
    self.known_slugs = {event_slug(n): n for n in config_strings(scope, 'incident_scope', 'domestic_watchlist_names', ())}
    self.judgment_from = scope.get('monitor_judgment_from')
    if self.judgment_from is not None and not (isinstance(self.judgment_from, str) and valid_report_stem(self.judgment_from)):
      raise RulesError('incident_scope.monitor_judgment_from은 null 또는 보고 파일 이름(YYYY-MM-DD_HH00)이어야 함')

  @classmethod
  def load(cls, path: Path) -> 'Rules':
    return cls(json.loads(Path(path).read_text(encoding='utf-8')))

  def is_blocked(self, url: str) -> bool:
    return host_matches(host_of(url), self.blocked)

  def source_kind(self, name: str, url: str) -> str:
    """출처 성격: authority(당국 발표) · institution(기관 공지) · media(보도)."""
    host = host_of(url)
    if host_matches(host, self.institution):
      return 'institution'
    if host_matches(host, self.authority):
      return 'authority'
    if host_matches(host, self.media) or host_matches(host, self.aggregator) or host_matches(host, self.republisher):
      return 'media'
    path = urllib.parse.urlsplit(url).path
    if self.hint_label.search(name) or self.hint_path.search(path) or host_matches(host, self.hint_tlds):
      return 'institution'
    return 'media'  # 근거가 없으면 보도로 본다(보수적 기본값)

  def source_name(self, url: str) -> str:
    """링크 이름이 없는 출처(기준 데이터)의 표시 이름. 목록에 없으면 도메인을 그대로 쓴다.
    원매체를 확인한 옮겨 실은 기사는 모니터 링크 이름과 같은 '원매체·사이트' 형식으로 쓴다(예: 연합뉴스·서플)."""
    host = host_of(url)
    site = self.display_name(host) or host
    outlet = self.attributions.get(url_key(url))  # 확인 기록은 suffixes·mixed_suffixes 도메인에만 있다
    return f'{outlet}·{site}' if outlet else site

  def display_name(self, host: str) -> str | None:
    for suffix in sorted(self.source_names, key=len, reverse=True):
      if host_matches(host, [suffix]):
        return self.source_names[suffix]
    return None

  def outlet_group(self, host: str) -> str | None:
    """같은 매체 묶음(outlet_groups)의 매체 이름. 없으면 None."""
    for suffix in sorted(self.outlet_groups, key=len, reverse=True):
      if host_matches(host, [suffix]):
        return self.outlet_groups[suffix]
    return None

  def outlet_tokens(self, name: str, url: str) -> set[str] | None:
    """매체를 가리키는 표지들. 표지가 하나라도 겹치는 출처는 같은 매체로 센다.

    원사이트: 등록 도메인 + 같은 매체 묶음 이름(outlet_groups) + 알려진 매체 이름(source_names) + 링크 이름.
    포털·옮겨 싣는 사이트(republisher_domains): 원매체 이름만. 옮겨 실은 기사는 확인 기록(attributions)이 먼저,
    없으면 링크 이름. 링크 이름이 없거나 도메인·사이트 자체 이름뿐이면 원매체를 모르므로 None(독립 출처 수에 넣지
    않는다). 원매체는 확인 기록과 링크 이름으로만 정하고 추측하지 않는다.
    자체 기사도 싣는 언론사(mixed_suffixes)는 원사이트로 보되, 확인 기록이 있는 기사만 그 원매체로 센다.
    """
    host = host_of(url)

    def norm(text: str) -> str:
      label = outlet_label(text)
      return self.outlet_aliases.get(label, label)  # 같은 매체의 별칭은 대표 이름으로

    label = norm(name)
    if url_key(url) in self.attributions:  # 옮겨 싣는 사이트·자체 기사도 싣는 언론사의 확인한 기사
      return {'name:' + norm(self.attributions[url_key(url)])}
    if host_matches(host, self.aggregator) or host_matches(host, self.republisher):
      domain = label_domain(label)
      if domain is not None:
        # 링크 이름이 도메인·URL이면 그 도메인의 알려진 매체 이름으로만 원매체를 안다. 포털·옮겨 싣는 사이트·모르는
        # 도메인이면 원매체를 모른다(예: 포털 링크 이름 'supple.kr', 서플 링크 이름 'https://supple.kr').
        known = None if host_matches(domain, self.aggregator) or host_matches(domain, self.republisher) \
          else self.outlet_group(domain) or self.display_name(domain)
        label = norm(known) if known else ''
      # 이름 없음·옮겨 싣는 사이트 자체 이름(포털에 실린 서플 기사 포함)이면 원매체를 모른다
      if not label or label in self.republisher_labels:
        return None
      return {'name:' + label}
    tokens = {'domain:' + registrable(host)}
    group = self.outlet_group(host)
    if group:
      tokens.add('name:' + norm(group))
    display = self.display_name(host)
    if display:
      tokens.add('name:' + norm(display))
    if label and label != host:
      tokens.add('name:' + label)
    return tokens

  def unattributed_republished(self, name: str, url: str) -> bool:
    """옮겨 싣는 사이트의 링크인데 원매체를 모르는지(확인 기록도, 원매체를 밝힌 링크 이름도 없음)."""
    return host_matches(host_of(url), self.republisher) and self.outlet_tokens(name, url) is None

  def count_outlets(self, sources: Iterable[dict[str, str]]) -> int:
    """서로 다른 매체 수. 같은 매체의 원사이트 기사·포털 전재·옮겨 실은 기사, 한 언론사의 여러 누리집은 1곳으로 센다."""
    groups: list[set[str]] = []
    for source in sources:
      tokens = self.outlet_tokens(source['name'], source['url'])
      if tokens is None:
        continue
      for group in [g for g in groups if g & tokens]:
        groups.remove(group)
        tokens |= group
      groups.append(tokens)
    return len(groups)

  def sector(self, *texts: str) -> str:
    """업권 칩. 첫 글(subject 쪽)의 감시 목록 이름이 가상자산사업자면 가상자산이다(제목의
    '결제' 등으로 다른 칩이 되지 않게). 그 밖에는 sector_rules가 먼저이고, 맞는 행이 없을 때만 감시 목록 업권(첫 글 일치
    먼저)을 쓴다. 첫 글의 목록 이름이 모두 금융당국 묶음 밖 회사면 금융당국 묶음 이름(금감원 등)은 업권 규칙에서 뺀다
    ('가상페이, 해킹…금감원 현장점검'이 '금감원'으로 기타 금융이 되지 않게)."""
    hits = self.watch_hits(texts[0] if texts else '', ' '.join(t for t in texts[1:] if t))
    if any(s == VIRTUAL_ASSET for _, s in hits[0]):
      return VIRTUAL_ASSET
    joined = ' '.join(t for t in texts if t)

    def regulator(name: str) -> bool:
      return self.watch_sector_raw.get(name) == REGULATOR_WATCH_SECTOR

    def drop_regulator(m: re.Match[str]) -> str:
      entry = self.watch_index.get(watch_key(m.group(1)))
      return ' ' if entry and regulator(entry[0]) else m.group(0)

    if hits[0] and not any(regulator(n) for n, _ in hits[0]):
      joined = self.watch_rx.sub(drop_regulator, joined)  # 원문에 바로 적용해 업권 규칙이 보는 나머지 글은 그대로 둔다
    for label, rx in self.sector_rules:
      if rx.search(joined):
        return label
    for found in hits:
      if found:
        return found[0][1]
    agency = self.agency_title_hit(' '.join(t for t in texts[1:] if t))  # 목록 맞춤에 없는 보충 별칭 주어('신복위, …')
    return agency[1] if agency else '기타'

  def set_watchlist(self, entries: list[tuple[str, list[str], str, bool]], report: 'Report') -> None:
    """감시 목록 이름·별칭으로 맞춤 정규식과 유관기관 주어 제목 식을 만든다. 업권 매핑(sector_map)에 없는 목록 업권은
    경고하고 기타 금융으로 본다. 목록에 없는 유관기관 이름(agency_title_watchlist_names)은 쓰지 않는다(공개를 좁히는 쪽).
    유관기관 주어 식에는 rules.json agency_title_aliases 별칭도 더한다(목록 맞춤 watch_rx에는 넣지 않는다)."""
    unmapped = sorted({s for _, _, s, _ in entries if s not in self.watch_sector_map})
    if unmapped:
      report.warn(f'감시 목록 업권이 financial_watchlist.sector_map에 없어 기타 금융으로 본다: {"·".join(unmapped)[:120]}')
    index: dict[str, tuple[str, str, bool]] = {}
    for name, aliases, sector, context in entries:
      self.watch_sector_raw.setdefault(name, sector)
      for value in [name, *aliases]:
        index.setdefault(watch_key(value), (name, self.watch_sector_map.get(sector, '기타 금융'), context and value == name))
        self.known_slugs.setdefault(event_slug(value), name)
    if not index:
      return
    self.watch_rx = re.compile(f'{WATCH_BEFORE}({name_pattern(v for name, aliases, _, _ in entries for v in [name, *aliases])}){WATCH_AFTER}', re.I)
    self.watch_index = index
    # 유관기관 이름·별칭과 보충 별칭. 맥락 필요 이름은 agency_title_hit이 같은 제목의 맥락을 따로 본다
    names: list[str] = []
    for name, aliases, sector, context in entries:
      if sector in self.agency_sectors or watch_key(name) in self.agency_names:
        for value in [name, *aliases, *self.agency_aliases.get(watch_key(name), [])]:
          names.append(value)
          self.agency_index.setdefault(watch_key(value), (name, index[watch_key(name)][1], context and value == name))
    if names:
      self.agency_title_rx = re.compile(rf'\s*[\[(]?\s*({name_pattern(names)})\s*[,·]', re.I)

  def watch_hits(self, subject: str | None, title: str | None) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """감시 목록 이름·별칭이 subject·제목에 나온 항목을 각각 (목록 이름, 사이트 업권) 목록으로 돌려준다.
    맥락이 필요한 이름(목록 match "context", 예: 상위 회사 이름 '가상그룹')은 그 이름만으로 세지 않는다. **같은 칸**(subject면
    subject, 제목이면 제목)에 그 회사의 금융 계열 이름(그 이름으로 시작하는 다른 목록 이름: 가상그룹뱅크·가상그룹페이 등,
    또는 같은 항목의 별칭: 가상우정예금 등)이 함께 있을 때만 센다. 다른 칸의 계열 이름, 다른 금융회사 이름(나비페이),
    일반 표지(은행·금융)는 부수 언급일 수 있어 맥락이 아니다(예: '가상그룹톡 장애, 나비페이 로그인에도 영향',
    '가상그룹톡 계정 정보 유출, 가상그룹페이는 영향 없음'이 subject '가상그룹'으로 실리지 않게). 그래서 subject '가상그룹'
    하나만으로는 제목과 관계없이 subject 표지가 되지 않는다."""
    if self.watch_rx is None:
      return [], []
    found = [[(key, *e) for m in self.watch_rx.finditer(unicodedata.normalize('NFKC', t or ''))
              if (e := self.watch_index.get(key := watch_key(m.group(1))))] for t in (subject, title)]

    def counted(hits: list[tuple[str, str, str, bool]], key: str, name: str, ctx: bool) -> bool:
      return not ctx or any(not c and (n == name or k.startswith(key)) for k, n, _, c in hits)

    subject_hits, title_hits = ([(n, s) for k, n, s, ctx in hits if counted(hits, k, n, ctx)] for hits in found)
    return subject_hits, title_hits

  def registry_sector(self, label: str | None) -> str | None:
    """기준 데이터의 업권 표기를 사이트 업권 칩으로 바꾼다. 목록에 없으면 None(규칙 분류로 넘김)."""
    if not label:
      return None
    value = self.registry_sector_map.get(label)
    return value if isinstance(value, str) and value else None

  def confirmed_leak(self, title: str) -> bool:
    """제목에 확정된 유출 언급이 있는지. 유출 언급(type_rules 정보 유출 식)마다 바로 뒤·앞의 부정·미확인 표현을 본다
    ('정보 유출되지 않았다'·'유출 여부 조사 중'·'미유출'은 아니고, '1만명 유출 확인, 추가 유출 여부 조사 중'은 맞다)."""
    if self.leak_rx is None:
      return False
    return any(not self.leak_negation_after.match(title[m.end():]) and not self.leak_negation_before.search(title[:m.start()])
               for m in self.leak_rx.finditer(title))

  def title_type(self, title: str) -> str:
    """제목 유형 규칙(type_rules 순서). 정보 유출은 확정된 유출 언급이 있을 때만이고, 아니면 다음 규칙으로 넘어간다."""
    value = self.incident_type(None, title)
    return self.incident_type(None, title, skip=LEAK_TYPE) if value == LEAK_TYPE and not self.confirmed_leak(title) else value

  def entry_type(self, origin: str, event_type: str | None, title: str) -> str:
    """기록 하나의 유형. 기준 데이터는 incident_type 그대로(고치지 않고 type_review로 보고한다). 모니터 기록은
    ① 확정된 유출 언급이 있고 유형(manifest 또는 제목 규칙)이 monitor_leak_type.from 안이면 정보 유출(랜섬웨어 제목 등 규칙 순서와
    관계없이) ② manifest 유형이 없으면 제목 유형 규칙(유출은 확정된 것만, title_type) ③ 그 밖에는 manifest 유형."""
    value = self.incident_type(event_type, title)
    if origin != 'monitor':
      return value
    if value in self.leak_from and self.confirmed_leak(title):
      return LEAK_TYPE
    return value if event_type in self.type_by_event else self.title_type(title)

  def incident_type(self, event_type: str | None, title: str, skip: str | None = None) -> str:
    if event_type and event_type in self.type_by_event:
      return self.type_by_event[event_type]
    for label, rx in self.type_rules:
      if label != skip and rx.search(title):
        return label
    return '기타'

  def scope_exclusion(self, scopes: list[str], sector: str, subject: str | None, title: str) -> str | None:
    """사건 항목 하나가 공개 범위(국내외 금융회사) 밖이면 보고에 남길 설명, 안이면 None.

    항목마다 그 항목의 값만으로 판정한다. 같은 줄기의 다른 항목의 제목·subject·범위를 근거로 쓰지 않는다
    (줄기 안 값을 합쳐 판정하면 금융 항목 하나가 묶인 비금융 항목까지 통과시킨다).
    scopes는 항목의 기준 데이터 범위다. 기준 데이터 사건은 자기 scope, 모니터 항목은 같은 사건으로 확정된 기준 데이터
    사건의 scope(scope_link). 있으면 incident_scope.publish로만 판정하고, 여럿이면 하나라도 목록 밖일 때 뺀다.
    미분류(기준 데이터 범위가 없는 항목)는 다음을 모두 통과해야 싣는다. 판정할 수 없으면 뺀다.
    1. 비금융 표지(non_financial_regex)가 subject·제목 어디에도 없다.
    2. 사건 기관(subject)이 있다. URL로 확정된 manifest 사건의 subject만 쓴다(순서로 붙인 manifest 사건, manifest가
       없던 옛 보고는 subject가 없다). 제목 규칙만으로는 싣지 않는다.
       예외: 제목 맨 앞 주어가 금융당국이면('금감원, …', financial_regulator_title_regex를 제목 처음에서만 맞춘다)
       금융당국 조치라 subject 없이도 아래 3·4를 거쳐 싣는다. 제목 맨 앞 주어가 금융 유관기관(감시 목록의
       agency_title_watchlist_sectors 묶음·agency_title_watchlist_names 이름과 별칭, '한국은행, …')이어도 같다.
       신용회복위원회·6개 금융협회(agency_title_watchlist_names, 목록에 없는 약칭은 agency_title_aliases, '금투협, …')도
       여기에 든다.
       유관기관 주어는 이 2만 넘고 4의 subject 면제·제재·조치 판정은 금융당국만이다.
       제목 중간에 언급되거나('…, 금감원 검사') 다른 기관이 주어인 조치('개인정보위, …')는 예외가 아니다.
    3. 업권이 금융 업권(unclassified_financial_sectors)이다.
    4. 금융회사·당국 표지(financial_institution_regex)가 제목과 subject에 있다. 업권 규칙(sector_rules)의 '결제'·
       '정보통신'처럼 피해 정보·서비스를 가리키는 낱말만으로는 싣지 않는다. 금융당국이 주어인 제목은 금융당국 조치라
       subject 검사를 면제한다(manifest subject가 조치 대상 회사 이름이라 표지가 없을 수 있다). 면제는 그 제목의
       항목에만 적용한다.
       금융회사 감시 목록을 이 표지 정규식보다 먼저 본다. subject에 목록 이름이 있으면 그 기관의
       사건이라 제목 표지도 갖춘 것으로 본다. 제목에만 있으면 제목 표지일 뿐이고 subject 표지는 따로 있어야 한다
       (비금융 기관 사건 제목에 금융회사가 함께 언급된 경우를 싣지 않도록). 1·2는 목록과 관계없이 그대로 적용한다.
       예외(수탁사 사고): 제목에서 수탁 낱말(entrusted_title_regex) **앞에** 금융회사(목록 이름
       또는 표지)가 나오면 subject 표지가 없어도 싣는다('가상코인 고객상담 수탁사 가상콜 해킹', subject 가상콜). 금융회사가
       맡긴 쪽으로 나온 제목만이다. 수탁 낱말 뒤에만 나오는 금융회사('…수탁사 해킹, 나비페이 이용자도 영향')는 부수 언급일 수
       있어 해당하지 않는다. 수탁 낱말에는 협력업체·협력사·외주도 든다
       ('갑카드 협력업체 해킹'). 같은 구절 안 금융회사 조건은 그대로다.
    """
    if scopes:
      outside = [s for s in scopes if s not in self.scope_publish]
      return f'범위 {"·".join(scopes)}' if outside else None
    marker = self.non_financial.search(' '.join(t for t in (subject, title) if t))
    if marker:
      return f'미분류 · 비금융 표지 {marker.group(0)}'
    regulator = self.is_regulator_title(title)
    agency = self.is_agency_title(title)
    if not subject and not (regulator or agency):
      return '미분류 · 사건 기관(subject) 없음(금융당국·유관기관 주어 제목 아님)'
    if sector not in self.financial_sectors:
      return f'미분류 · 업권 {sector}(금융권 판정 불가)'
    watch_subject, watch_title = self.watch_hits(subject, title)
    if not (watch_subject or watch_title or agency or self.financial_institution.search(title)):
      return f'미분류 · 업권 {sector}이나 제목에 금융회사·당국 표지 없음'
    if subject and not regulator and not (watch_subject or self.financial_institution.search(subject)
                                          or self.is_entrusted_title(title)):
      return f'미분류 · 업권 {sector}이나 사건 기관(subject)에 금융회사·당국 표지 없음'
    return None

  def is_domestic_name(self, name: str, matched: set[str], title: str) -> bool:
    """목록 이름이 국내 근거인지. matched는 subject에서 실제로 맞은 이름·별칭의 비교 값이다. domestic_when_named 이름은 그 이름
    자체로 맞았거나, 약칭(domestic_name_aliases)으로 맞았고 제목에 명백한 해외 표지가 없을 때 국내다."""
    key = watch_key(name)
    if key in self.domestic_names:
      return True
    if key not in self.domestic_own_names:
      return False
    by_alias = bool(matched & self.domestic_alias_keys.get(key, frozenset()))
    return key in matched or (by_alias and not self.foreign_title.search(unicodedata.normalize('NFKC', title)))

  def matched_keys(self, subject: str | None) -> set[str]:
    """사건 기관 subject에서 감시 목록 이름·별칭으로 맞은 글자의 비교 값(어느 이름·별칭으로 맞았는지 구분용). 국내 근거로 보는
    감시 목록 이름은 subject 맞춤뿐이라(제목 중간 언급은 근거가 아니다) 제목은 보지 않는다."""
    if self.watch_rx is None:
      return set()
    return {watch_key(m.group(1)) for m in self.watch_rx.finditer(unicodedata.normalize('NFKC', subject or ''))}

  def domestic_evidence(self, subject: str | None, title: str) -> tuple[list[str], list[str]]:
    """미분류 항목의 국내 금융 근거. (국내로 본 감시 목록 이름, 국내로 보지 않은 목록 이름).
    공개 판정에 쓴 근거와 같은 것만 본다: 사건 기관(subject, URL로 확정된 것만)의 목록 이름과 제목 맨 앞 유관기관 주어.
    국내로 보는 이름은 domestic_watchlist_names에 있는 것뿐이다(업권 묶음으로 넘겨짚지 않는다). 제목 중간의 언급, 목록에 없는
    금융당국 주어(증선위·금융당국)·회사명 표지는 근거가 아니다."""
    agency = self.agency_title_hit(title)
    names = list(dict.fromkeys([n for n, _ in self.watch_hits(subject, title)[0]] + ([agency[0]] if agency else [])))
    matched = self.matched_keys(subject)
    domestic = [n for n in names if self.is_domestic_name(n, matched, title)]
    return domestic, [n for n in names if n not in domestic]

  def is_agency_title(self, title: str) -> bool:
    return self.agency_title_hit(title) is not None

  def agency_title_hit(self, title: str) -> tuple[str, str] | None:
    """제목 맨 앞 주어인 금융 유관기관의 (목록 이름, 사이트 업권). 감시 목록 이름·별칭 또는 agency_title_aliases 보충 별칭
    다음 ','·'·'. 목록이 없으면 늘 None. 보충 별칭 주어는 목록 맞춤에 없으니 업권(sector)·제목 표지를 이 값으로 갖춘다.
    맥락 필요 이름(가상우정본부)은 같은 제목에 그 금융 계열 이름·별칭이 있을 때만이다(watch_hits와 같은 규칙):
    '가상우정본부, 가상우정예금 전산 장애'는 맞고 '가상우정본부, 우편 시스템 장애'는 아니다(가상 예시)."""
    text = unicodedata.normalize('NFKC', title)
    found = self.agency_title_rx.match(text) if self.agency_title_rx else None
    if not found:
      return None
    name, sector, context = self.agency_index[watch_key(found.group(1))]
    if context and not any(n == name for n, _ in self.watch_hits(None, text)[1]):
      return None
    return name, sector

  def is_entrusted_title(self, title: str) -> bool:
    """제목에서 금융회사(감시 목록 이름 또는 financial_institution_regex)가 수탁 낱말(entrusted_title_regex)과 위탁 관계로
    붙어 나오는지. 맡긴 쪽: 같은 구절(',·…:;'로 끊기지 않음) 안 수탁 낱말 바로 앞 세 낱말(수탁 낱말에 붙은 앞부분도 한
    낱말로 센다. '갑카드 개인정보 처리 위탁업체', '가상코인 고객상담 수탁사'), 또는 제목 주어 꼴 'X, 수탁 …'의 X 한 낱말
    ('을손보, 수탁 보험중개사'). 위탁사로 이름이 붙은 쪽: '위탁사' 바로 뒤 한 낱말('위탁사 가상코인'). 다른 구절의
    금융회사('갑카드 결제지원, 수탁 배송사')·멀리 떨어진 금융회사·수탁 낱말 뒤 부수 언급('○○몰 수탁사, 갑카드는 피해
    없어')은 세지 않는다."""
    for found in self.entrusted_title.finditer(title):
      clauses = CLAUSE_BREAK.split(title[:found.start()])
      near = clauses[-1].split()[-3:]
      if not near and len(clauses) > 1 and len(clauses[-2].split()) == 1:
        near = clauses[-2].split()
      if title[found.start():].split()[0] == '위탁사':
        near += title[found.end():].split()[1:2]
      text = ' '.join(near)
      if text and (self.watch_hits(None, text)[1] or self.financial_institution.search(text)):
        return True
    return False

  def is_regulator_title(self, title: str) -> bool:
    """제목 맨 앞 주어가 금융당국인지(financial_regulator_title_regex). 설정 식에 '^'가 없어도 제목 처음에서만 맞춘다."""
    return bool(self.financial_regulator_title.match(title))

  def warn_excluded_subjects(self, report: 'Report') -> None:
    """명시 제외 목록의 slug가 금융회사 이름(감시 목록·국내 목록)이나 다른 제외 항목과 같으면 차단 경고를 남긴다. 완전 일치로
    빼므로 겹치면 금융회사 사건이 조용히 빠진다. 감시 목록을 읽은 뒤(load_watchlist) 부른다."""
    for key, name in self.excluded_subjects.items():
      if key in self.known_slugs:
        report.warn(f'명시 제외 목록 이름이 금융회사 이름과 같음: {name[:40]} · {key[:40]} = {self.known_slugs[key][:40]}')
    for key in self.excluded_shared:
      report.warn(f'명시 제외 목록의 서로 다른 항목이 같은 이름을 씀: {key[:40]}')

  def near_excluded_subject(self, *texts: str) -> str | None:
    """명시 제외 목록 이름·별칭이 글 안 낱말 앞머리에 들어 있으면 그 이름(판정 차이 점검용, 공개는 바꾸지 않는다)."""
    joined = ' '.join(event_slug(t) for t in texts)
    return next((name for key, name in self.excluded_subjects.items() if re.search(rf'(?<!\w){re.escape(key)}', joined)), None)


# ---------------------------------------------------------------------------
# 취약점 공지
# ---------------------------------------------------------------------------

def load_scores(con: sqlite3.Connection) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
  """CVE별 CVSS를 (일반, MSRC 전용)으로 돌려준다.

  일반: 자동 분석 표(auto_scores)에 파이프라인이 기록한 값.
  MSRC 전용: msrc 표의 CVRF BaseScore. Microsoft가 CNA가 아닌 타사 CVE(NGINX 등)도 들어 있으므로
  MSRC 공지 항목에만 쓴다.
  """
  scores: dict[str, dict[str, Any]] = {}
  msrc_scores: dict[str, dict[str, Any]] = {}
  if has_table(con, 'msrc'):
    for row in con.execute('SELECT cve, score FROM msrc WHERE score IS NOT NULL'):
      value, version = parse_score(row['score'])
      if value is not None:
        msrc_scores[row['cve'].upper()] = {'cvss': value, 'cvss_version': version, 'cvss_source': 'MSRC CVRF',
                                           'cvss_checked_at': None}
  if has_table(con, 'auto_scores'):
    cols = {r['name'] for r in con.execute('PRAGMA table_info(auto_scores)')}
    source_col = 'source' if 'source' in cols else 'NULL AS source'
    for row in con.execute(f'SELECT cve, score, checked_at, {source_col} FROM auto_scores WHERE score IS NOT NULL'):
      value, version = parse_score(row['score'])
      if value is None:
        continue
      scores[row['cve'].upper()] = {'cvss': value, 'cvss_version': version,
                                    'cvss_source': SCORE_SOURCES.get(row['source'], 'CVE.org·NVD'),
                                    'cvss_checked_at': row['checked_at'] or None}
  return scores, msrc_scores


def calendar_date(value: Any) -> str | None:
  """실제 있는 날짜인 YYYY-MM-DD 문자열만 그대로 돌려준다. 그 밖은 None."""
  if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
    return None
  try:
    datetime.strptime(value, '%Y-%m-%d')
  except ValueError:
    return None
  return value


def load_epss(con: sqlite3.Connection, report: Report) -> dict[str, dict[str, Any]]:
  """CVE별 FIRST EPSS(30일 안 악용 확률, 0~1)와 점수 기준일을 돌려준다.

  epss_scores 표(vuln-monitor가 알림 때·과거분 보충 때 기록)만 읽는다. 표가 없으면 빈 값이다.
  확률은 FIRST 값 그대로(0~1) 싣는다. 범위를 벗어나거나 숫자가 아닌 값은 버리고 센다(추정·보정하지 않음).
  기준일은 FIRST 응답의 date(YYYY-MM-DD)만 쓴다. 형식이 다르면 비운다(조회 시각으로 대신하지 않음).
  대소문자만 다른 같은 CVE 행이 있으면(표 계약 밖) 기준일이 더 늦은 값을 쓰고, 같으면 대문자 행을 쓴다.
  """
  if not has_table(con, 'epss_scores'):
    report.counts['epss_table_missing'] = 1
    return {}
  cols = {r['name'] for r in con.execute('PRAGMA table_info(epss_scores)')}
  date_col = 'score_date' if 'score_date' in cols else 'NULL AS score_date'
  values: dict[str, dict[str, Any]] = {}
  # cve 순으로 읽어 결과가 행 저장 순서에 기대지 않게 한다(대문자 'CVE-'가 소문자보다 앞선다)
  for row in con.execute(f'SELECT cve, epss, {date_col} FROM epss_scores WHERE epss IS NOT NULL ORDER BY cve'):
    cve = str(row['cve'] or '').upper()
    value = row['epss']
    # SQLite REAL 열에도 문자열이 그대로 들어갈 수 있으므로 숫자만 받는다
    if (not CVE_RE.fullmatch(cve) or not isinstance(value, (int, float))
        or not math.isfinite(value) or not 0 <= value <= 1):
      report.counts['epss_rows_invalid'] += 1
      continue
    entry = {'epss': float(value), 'epss_date': calendar_date(row['score_date'])}
    if cve in values:
      report.counts['epss_rows_duplicate'] += 1
      if (entry['epss_date'] or '') <= (values[cve]['epss_date'] or ''):
        continue
    values[cve] = entry
  report.counts['epss_rows_loaded'] = len(values)
  return values


def load_kev(con: sqlite3.Connection) -> tuple[set[str], dict[str, str]]:
  kev = {r['item_id'].upper() for r in con.execute("SELECT item_id FROM seen WHERE source = 'kev'")}
  due: dict[str, str] = {}
  if has_table(con, 'kev_info'):
    for row in con.execute('SELECT cve, due_date FROM kev_info WHERE due_date IS NOT NULL'):
      kev.add(row['cve'].upper())
      due[row['cve'].upper()] = row['due_date']
  return kev, due


def vendor_rating(source: str, title: str, cves: list[str], msrc: dict[str, str]) -> dict[str, str] | None:
  """기관 등급은 피드·DB에 실린 값만 쓴다."""
  if source == 'msrc':
    labels = [msrc[c] for c in cves if msrc.get(c)]
    if labels:
      best = 'Critical' if 'Critical' in labels else labels[0]
      return {'label': MSRC_RATINGS.get(best, best), 'by': 'Microsoft'}
  if source == 'paloalto':
    match = PALO_SEVERITY_RE.search(title)
    if match:
      return {'label': match.group(1).upper(), 'by': 'Palo Alto Networks'}
  return None


def item_id_for(source: str, item_id: str, url: str, used: set[str]) -> str:
  base = item_id.rstrip('/').rsplit('/', 1)[-1] if item_id else ''
  if source == 'cisa' or not slug(base):
    base = url.rstrip('/').rsplit('/', 1)[-1]
  ident = f'{source}-{slug(base) or short_hash(source, item_id)}'.lower()
  if ident in used:
    ident = f'{ident}-{short_hash(source, item_id)}'
  used.add(ident)
  return ident


def export_vulns(con: sqlite3.Connection, rules: Rules, report: Report) -> list[dict[str, Any]]:
  """보낸 알림(alerts)과 본 공지(seen)를 묶어 공지 1건 = 항목 1건으로 만든다."""
  rows = con.execute('''
    SELECT a.source, a.item_id, a.url, a.cves, MIN(a.sent_at) AS first_sent, s.title, s.seen_at
    FROM alerts a LEFT JOIN seen s ON s.source = a.source AND s.item_id = a.item_id
    GROUP BY a.source, a.item_id
    ORDER BY first_sent DESC
  ''').fetchall()
  scores, msrc_scores = load_scores(con)
  epss = load_epss(con, report)
  kev, kev_due = load_kev(con)
  msrc_rating = {}
  if has_table(con, 'msrc'):
    msrc_rating = {r['cve'].upper(): r['severity'] for r in con.execute('SELECT cve, severity FROM msrc')}
  items: list[dict[str, Any]] = []
  used: set[str] = set()
  for row in rows:
    source, url = row['source'], (row['url'] or '').strip()
    title = (row['title'] or '').strip() or (row['item_id'] or '')
    if source not in SOURCE_NAMES:
      report.exclude('vuln', 'unknown_source', title, source)
      continue
    if not is_http_url(url):
      report.exclude('vuln', 'no_source_url', title)
      continue
    if rules.is_blocked(url):
      report.exclude('vuln', 'blocked_domain', title, host_of(url))
      report.warn(f'차단 도메인 출처로 취약점 항목 제외: {host_of(url)} · {title[:60]}')
      continue
    try:
      cve_list = [c.upper() for c in json.loads(row['cves'] or '[]') if CVE_RE.fullmatch(str(c))]
    except (TypeError, ValueError):
      cve_list = []
    if source == 'msrc' and len(cve_list) > 1:
      title = f'Microsoft 보안 업데이트 · 심각·악용 {len(cve_list)}건'
    cves = []
    for cve in dict.fromkeys(cve_list):
      score = scores.get(cve) or (msrc_scores.get(cve) if source == 'msrc' else None) or {}
      value = score.get('cvss')
      # EPSS는 CVE 하나에 FIRST 값 하나라 공지 출처와 관계없이 붙인다(MSRC 점수와 다름).
      chance = epss.get(cve) or {}
      cves.append({
        'id': cve,
        'cvss': value,
        'cvss_version': score.get('cvss_version'),
        'cvss_source': score.get('cvss_source'),
        'cvss_checked_at': score.get('cvss_checked_at'),
        'severity': severity_of(value),
        'epss': chance.get('epss'),  # 표에 없으면 None. 추정하지 않는다.
        'epss_date': chance.get('epss_date'),
        'kev': cve in kev,
        'kev_due_date': kev_due.get(cve),
      })
    known = [c['cvss'] for c in cves if c['cvss'] is not None]
    max_cvss = max(known) if known else None
    items.append({
      'id': item_id_for(source, row['item_id'] or '', url, used),
      'source': source,
      'source_name': SOURCE_NAMES[source],
      'source_group': SOURCE_GROUPS.get(source, '기타'),
      'title': title,
      'url': url,
      'published_at': None,  # 기관 게시일은 파이프라인 DB에 저장되지 않는다.
      'detected_at': row['first_sent'] or row['seen_at'],
      'cves': cves,
      'cve_total': len(cves),
      'severity': severity_of(max_cvss),
      'max_cvss': max_cvss,
      'kev': any(c['kev'] for c in cves),
      'vendor_rating': vendor_rating(source, title, cve_list, msrc_rating),
      'products': [],  # 영향 제품·버전은 DB에 구조화돼 있지 않다.
      'analysis': None,
    })
  report.counts['vuln_items'] = len(items)
  report.counts['vuln_cves_with_epss'] = sum(1 for i in items for c in i['cves'] if c['epss'] is not None)
  return items


# ---------------------------------------------------------------------------
# AI 분석 (취약점 분석 요청 결과, 검토 통과분과 검토 전·검토 불가 분석)
# ---------------------------------------------------------------------------

# vuln-monitor가 만드는 검토 통과 분석 공개 파일(연동 계약). 읽기만 한다.
# 검토 상태와 실제로 보낸 결과문의 SHA-256(result_sha256)을 레코드마다 담는다.
REVIEWED_SCHEMA = 'vuln-analysis-public/1'
# 검토 통과로 공개하는 독립 검토자 이름(공개 analysis.reviewer 값)
REVIEWERS = ('Codex', 'Claude', 'DeepSeek')
REVIEW_MODEL_MAX = 80  # review_model(실제 판정 모델 이름) 최대 길이. vuln-monitor 원장 model도 80자로 자른다
# 레코드의 본문 절(계약 필드) → 화면 절 제목. 알림 ② 형식(vuln-monitor 결과문)의 절 이름과 같게 둔다.
REVIEWED_SECTIONS = (
  ('summary', '한눈에 보기'), ('affected_versions', '영향 버전'), ('conditions', '공격 조건'), ('cause', '원인'),
  ('impact', '영향력'), ('response', '대응'), ('open_questions', '확인 필요'),
)
REVIEWED_TOP_KEYS = frozenset({'schema', 'generated_at', 'items'})
REVIEWED_RECORD_KEYS = frozenset({
  'schema', 'target', 'cve', 'advisory', 'product', 'flaw_type', 'headline', 'risk', *(k for k, _ in REVIEWED_SECTIONS),
  'sources', 'analyzed_at', 'reviewed_at', 'reviewer', 'result_sha256',
})
# 선택 키: 공개 판이 수정본이면 그 등록 시각(아니면 null), 그 판을 쓴 뒤 공식 데이터 변경 목록.
# vuln-monitor PUBLIC_CHANGE_FIELDS가 켜져야 들어온다. 값 형식이 틀리면 그 레코드만 뺀다(change_fields_problem).
# review_status: 검토 상태. 없으면 passed(이전 파일과 호환). 수정 필요(revise·fail) 판정은 파일에 없다.
# review_model: 실제 판정 모델. passed면 1~80자 문자열이고 이전 계약의 Codex 통과 레코드만 없거나 null이어도
# 된다(이전 계약). passed가 아니면 없거나 null. vuln-monitor PUBLIC_REVIEW_FIELDS가 켜져야 들어온다.
REVIEWED_OPTIONAL_KEYS = frozenset({'revised_at', 'changes_since', 'review_status', 'review_model'})
# 레코드 review_status → 공개 analysis verification. passed가 아닌 분석은 검토자·검토 일시를 싣지 않는다(null).
REVIEW_STATUS_VERIFICATION = {'passed': 'reviewed', 'unreviewed': 'unreviewed', 'unable': 'unable'}
# 작성 이후 변경 kind → 중대 여부(material). 중대: KEV 신규 등재·CVSS 위험 등급 변경 / 안내: 같은 등급 안 점수·EPSS 변화
CHANGE_KINDS = {'kev_added': True, 'cvss_band': True, 'cvss_score': False, 'epss': False}
CHANGE_KEYS = frozenset({'kind', 'material', 'at', 'before', 'after', 'source'})
CHANGE_TEXT_MAX = 80  # before·after는 표시 문자열(예: '8.8 높음', '등재 (CISA 조치기한 2026-12-11)')
REVIEWED_RISK_KEYS = frozenset({'severity', 'cvss', 'cvss_version', 'cvss_source', 'kev', 'kev_due_date', 'epss',
                                'agency_ratings'})
REVIEWED_HEADLINE_MAX = 3
REVIEWED_LINE_LEVELS = (0, 1)
SHA256_RE = re.compile(r'[0-9a-f]{64}')
# AI 분석 값에 섞이면 안 되는 운영 흔적(요청 번호·결과 파일 이름·Telegram 식별자). FORBIDDEN_VALUE_RE와 함께 본다.
ANALYSIS_INTERNAL_RE = re.compile(r'\breq-\d+|요청\s*#\s*\d+|request_id|message_id|chat_id', re.I)
# 공개 analysis 객체에 허용하는 키. 레코드의 나머지 필드(result_sha256·risk·product 등)는 판정에만 쓰고 싣지 않는다.
ANALYSIS_KEYS = frozenset({'target', 'generated_at', 'model', 'verification', 'reviewer', 'reviewed_at', 'review_model',
                           'headline', 'sections', 'sources', 'revised_at', 'changes_since'})


def review_model_ok(value: Any) -> bool:
  """실제 판정 모델 이름: 공백만이 아닌 1~80자, 줄바꿈 등 제어 문자 없음(앞뒤 공백은 공개 때 뺀다)."""
  return (isinstance(value, str) and 0 < len(value) <= REVIEW_MODEL_MAX and bool(value.strip())
          and value.isprintable())


class ReviewedFormatError(ValueError):
  """분석 공개 파일(검토 통과·검토 전·검토 불가)의 schema·형식 오류. 내보내기를 실패시킨다(아무 파일도 쓰지 않음)."""


@dataclass
class Reviewed:
  """분석 공개 파일 레코드를 분석 대상별로 묶은 것."""
  by_target: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
  total: int = 0


def read_frontmatter(path: Path) -> dict[str, str]:
  try:
    text = path.read_text(encoding='utf-8')
  except OSError:
    return {}
  if not text.startswith('---'):
    return {}
  end = text.find('\n---', 3)
  if end < 0:
    return {}
  meta = {}
  for line in text[3:end].splitlines():
    if ':' in line and not line.startswith((' ', '\t', '-')):
      key, value = line.split(':', 1)
      meta[key.strip()] = value.strip().strip('"\'')
  return meta


def revision_files(output_dir: Path, request_id: int) -> list[Path]:
  """같은 요청의 수정본(vuln-monitor output/req-<id>-r<n>.md, Telegram으로 보내지 않아 영수증 없음).

  output 폴더 바로 아래의 정해진 이름 꼴 일반 파일만 본다. 다른 이름·하위 폴더·심볼릭 링크는 무시한다(경로 조작 방지).
  """
  name = re.compile(rf'req-{int(request_id)}-r[1-9]\d{{0,5}}\.md')
  return sorted(p for p in output_dir.glob(f'req-{int(request_id)}-r*.md')
                if name.fullmatch(p.name) and not p.is_symlink() and p.is_file())


def analysis_file(output_dir: Path, receipts_dir: Path, request_id: int) -> Path | None:
  """요청 결과 본문 중 실제로 발송된(receipt status=sent) 최신 판을 고른다."""
  candidates = sorted(output_dir.glob(f'req-{request_id}-v*.md'),
                      key=lambda p: int(re.search(r'-v(\d+)\.md$', p.name).group(1))
                      if re.search(r'-v(\d+)\.md$', p.name) else 0, reverse=True)
  candidates.append(output_dir / f'req-{request_id}.md')
  for path in candidates:
    if not path.is_file():
      continue
    if receipt_status(receipts_dir / (path.stem + '.json')) == 'sent':
      return path
  return None


def receipt_status(path: Path) -> str | None:
  """영수증에서 status만 읽는다. message_id·해시는 쓰지 않는다."""
  try:
    data = json.loads(path.read_text(encoding='utf-8'))
  except (OSError, ValueError):
    return None
  return data.get('status') if isinstance(data, dict) else None


def result_sha256(text: str) -> str:
  """발송 결과문 해시. vuln-monitor 검토 판정·영수증과 같은 규칙(strip()한 본문의 UTF-8 SHA-256)이다."""
  return hashlib.sha256(text.strip().encode('utf-8')).hexdigest()


def norm_target(value: Any) -> str:
  text = str(value or '').strip()
  return text.upper() if CVE_RE.fullmatch(text) else text


def iso_datetime(value: Any) -> bool:
  """시간대가 붙은 ISO 8601 일시 문자열인지(예: 2026-11-27T09:45:00+09:00)."""
  if not isinstance(value, str) or not value:
    return False
  try:
    return datetime.fromisoformat(value).tzinfo is not None
  except ValueError:
    return False


def internal_trace(value: Any) -> bool:
  """값 어딘가에 내부 흔적(로컬 경로·토큰 형식·요청 번호·Telegram 식별자)이 있는지."""
  if isinstance(value, str):
    return bool(FORBIDDEN_VALUE_RE.search(value) or ANALYSIS_INTERNAL_RE.search(value))
  if isinstance(value, dict):
    return any(internal_trace(k) or internal_trace(v) for k, v in value.items())
  if isinstance(value, list):
    return any(internal_trace(v) for v in value)
  return False


def _reviewed_require(cond: bool, where: str, message: str) -> None:
  if not cond:
    raise ReviewedFormatError(f'{where}: {message}')


def _optional_str(value: Any) -> bool:
  return value is None or isinstance(value, str)


def _optional_number(value: Any, low: float, high: float) -> bool:
  # 범위 비교만 한다. NaN·무한대는 비교에서 거짓이고, 아주 큰 정수도 float 변환(OverflowError) 없이 거짓이 된다.
  return value is None or (isinstance(value, (int, float)) and not isinstance(value, bool) and low <= value <= high)


def valid_reviewed_risk(risk: Any) -> bool:
  """레코드 risk(공개하지 않음, 계약 형식만 본다): 계약 키 전부, 값은 정해진 형식 또는 null."""
  if not isinstance(risk, dict) or set(risk) != REVIEWED_RISK_KEYS:
    return False
  return (all(_optional_str(risk[k]) for k in ('severity', 'cvss_version', 'cvss_source'))
          and _optional_number(risk['cvss'], 0.0, 10.0) and _optional_number(risk['epss'], 0.0, 1.0)
          and (risk['kev'] is None or isinstance(risk['kev'], bool))
          and (risk['kev_due_date'] is None or calendar_date(risk['kev_due_date']) is not None)
          and isinstance(risk['agency_ratings'], list) and all(isinstance(r, str) for r in risk['agency_ratings']))


def change_fields_problem(value: dict[str, Any]) -> str:
  """선택 키 revised_at·changes_since의 형식 문제(없으면 ''). 검토 레코드와 공개 analysis에 같은 규칙을 쓴다.

  revised_at: 시간대 있는 ISO 8601 또는 null. changes_since: [{kind, material, at, before, after, source:{name, url}}],
  kind와 material은 CHANGE_KINDS 조합만, at은 종류별(KEV 등재일 YYYY-MM-DD 또는 미수신 null, CVSS 확인 시각은 시간대 있는
  ISO 8601, EPSS는 기준일 YYYY-MM-DD 또는 기준일이 없을 때의 확인 일시), before·after는
  비지 않은 문자열, source.url은 http(s). 차단 도메인은 analysis_blocked_hosts가 따로 본다.
  """
  revised = value.get('revised_at')
  if revised is not None and not iso_datetime(revised):
    return 'revised_at이 시간대 있는 ISO 8601 일시 또는 null이 아님'
  changes = value.get('changes_since', [])
  if not isinstance(changes, list):
    return 'changes_since가 목록이 아님'
  for i, change in enumerate(changes):
    where = f'changes_since[{i}]'
    if not isinstance(change, dict) or set(change) != CHANGE_KEYS:
      return f'{where}의 키가 {"·".join(sorted(CHANGE_KEYS))}와 다름'
    if not isinstance(change['kind'], str) or change['kind'] not in CHANGE_KINDS \
        or change['material'] is not CHANGE_KINDS[change['kind']]:
      return f'{where}의 kind·material 조합을 모름({str(change["kind"])[:20]!r})'
    at = change['at']
    is_date, is_time = calendar_date(at) is not None, iso_datetime(at)
    # vuln-monitor changes_since: KEV는 kev_info.date_added, CVSS는 점수 확인 시각, EPSS는 score_date(없으면 checked_at)
    if not {'kev_added': at is None or is_date, 'epss': is_date or is_time}.get(change['kind'], is_time):
      return (f'{where}.at 형식이 {change["kind"]}에 맞지 않음(KEV 등재일 YYYY-MM-DD·null, CVSS 확인 시각 ISO 8601 일시, '
              'EPSS 기준일 YYYY-MM-DD 또는 확인 일시)')
    if not all(isinstance(change[k], str) and change[k].strip() and len(change[k]) <= CHANGE_TEXT_MAX
               for k in ('before', 'after')):
      return f'{where}의 before·after가 {CHANGE_TEXT_MAX}자 이하의 비지 않은 문자열이 아님'
    source = change['source']
    if not (isinstance(source, dict) and set(source) == {'name', 'url'} and isinstance(source['name'], str)
            and source['name'].strip() and isinstance(source['url'], str) and is_http_url(source['url'])):
      return f'{where}.source가 {{name: 문자열, url: http(s) 주소}}가 아님'
  return ''


def parse_reviewed(data: Any) -> list[dict[str, Any]]:
  """공개 파일(vuln-analysis-public/1)을 검사해 레코드 목록을 돌려준다. 계약과 다르면 ReviewedFormatError.

  레코드 키는 계약 필드와 정확히 같아야 한다(빠지거나 더해진 키는 형식 오류, 선택 키 revised_at·changes_since·
  review_status만 없어도 된다). passed(키 없음 포함)는 검토자·검토 일시가 있어야 하고, 검토 전·검토 불가는 둘 다 null도
  된다. 선택 키의 값 형식은 여기서 실패시키지 않고 판정 때 그 레코드만 뺀다(change_fields_problem). 계약상 내부 경로·
  요청 번호·Telegram은 들어 있지 않으므로, 그런 흔적이 보이면(선택 키 안이라도) 공급 쪽이 깨진 것으로 보고 실패시킨다.
  """
  _reviewed_require(isinstance(data, dict), '$', '최상위가 객체가 아님')
  _reviewed_require(data.get('schema') == REVIEWED_SCHEMA, '$.schema', f'모르는 schema {str(data.get("schema"))[:40]!r}')
  missing, extra = sorted(REVIEWED_TOP_KEYS - set(data)), sorted(set(data) - REVIEWED_TOP_KEYS)
  _reviewed_require(not missing, '$', f'빠진 키 {missing}')
  _reviewed_require(not extra, '$', f'계약에 없는 키 {extra[:3]}')
  _reviewed_require(iso_datetime(data['generated_at']), '$.generated_at', '시간대가 있는 ISO 8601 일시가 아님')
  items = data['items']
  _reviewed_require(isinstance(items, list), '$.items', '목록이 아님')
  records: list[dict[str, Any]] = []
  for i, record in enumerate(items):
    where = f'$.items[{i}]'
    _reviewed_require(isinstance(record, dict), where, '객체가 아님')
    missing = sorted(REVIEWED_RECORD_KEYS - set(record))
    unknown = sorted(set(record) - REVIEWED_RECORD_KEYS - REVIEWED_OPTIONAL_KEYS)
    _reviewed_require(not missing, where, f'빠진 키 {missing[:3]}')
    _reviewed_require(not unknown, where, f'계약에 없는 키 {unknown[:3]}')
    _reviewed_require(record['schema'] == REVIEWED_SCHEMA, f'{where}.schema', f'모르는 schema {str(record["schema"])[:40]!r}')
    target = record['target']
    _reviewed_require(isinstance(target, str) and target.strip() == target and bool(target), f'{where}.target',
                      '앞뒤 공백 없는 비지 않은 문자열이어야 함')
    status = record.get('review_status', 'passed')
    _reviewed_require(isinstance(status, str) and status in REVIEW_STATUS_VERIFICATION, f'{where}.review_status',
                      f'검토 상태는 {"·".join(REVIEW_STATUS_VERIFICATION)}만 허용')
    passed = status == 'passed'
    _reviewed_require(iso_datetime(record['analyzed_at']), f'{where}.analyzed_at', '시간대가 있는 ISO 8601 일시가 아님')
    _reviewed_require(iso_datetime(record['reviewed_at']) or (not passed and record['reviewed_at'] is None),
                      f'{where}.reviewed_at', '시간대가 있는 ISO 8601 일시가 아님(검토 전·검토 불가만 null 허용)')
    _reviewed_require(record['reviewer'] in REVIEWERS or (not passed and record['reviewer'] is None), f'{where}.reviewer',
                      f'검토자는 {"·".join(REVIEWERS)}만 허용(검토 전·검토 불가만 null 허용)')
    model = record.get('review_model')
    _reviewed_require((review_model_ok(model) or (model is None and record['reviewer'] == 'Codex')) if passed else model is None,
                      f'{where}.review_model', f'통과면 1~{REVIEW_MODEL_MAX}자 판정 모델 이름(이전 Codex 통과만 없거나 null 허용), '
                      '검토 전·검토 불가는 없거나 null이어야 함')
    _reviewed_require(isinstance(record['result_sha256'], str) and bool(SHA256_RE.fullmatch(record['result_sha256'])),
                      f'{where}.result_sha256', '소문자 16진수 64자가 아님')
    headline = record['headline']
    _reviewed_require(isinstance(headline, list) and len(headline) <= REVIEWED_HEADLINE_MAX
                      and all(isinstance(h, str) for h in headline), f'{where}.headline',
                      f'문자열 {REVIEWED_HEADLINE_MAX}개 이하 목록이어야 함')
    for key, _ in REVIEWED_SECTIONS:
      lines = record[key]
      _reviewed_require(isinstance(lines, list), f'{where}.{key}', '목록이 아님')
      for j, line in enumerate(lines):
        _reviewed_require(isinstance(line, dict) and set(line) == {'text', 'level'} and isinstance(line['text'], str)
                          and type(line['level']) is int and line['level'] in REVIEWED_LINE_LEVELS,
                          f'{where}.{key}[{j}]', '{text: 문자열, level: 0 또는 1}이 아님')
    sources = record['sources']
    _reviewed_require(isinstance(sources, list), f'{where}.sources', '목록이 아님')
    for j, source in enumerate(sources):
      _reviewed_require(isinstance(source, dict) and set(source) == {'name', 'url'} and isinstance(source['name'], str)
                        and isinstance(source['url'], str) and is_http_url(source['url']),
                        f'{where}.sources[{j}]', '{name: 문자열, url: http(s) 주소}가 아님')
    for key in ('cve', 'advisory', 'product', 'flaw_type'):
      _reviewed_require(_optional_str(record[key]), f'{where}.{key}', '문자열 또는 null이어야 함')
    _reviewed_require(valid_reviewed_risk(record['risk']), f'{where}.risk',
                      '계약 키(severity·cvss·…·agency_ratings)를 모두 가진 객체가 아니거나 값 형식이 다름')
    _reviewed_require(not internal_trace(record), where, '내부 흔적(경로·요청 번호·Telegram 식별자 등)이 섞임')
    records.append(record)
  return records


def load_reviewed(explicit: Path | None, rules: Rules, report: Report) -> Reviewed:
  """분석 공개 파일을 읽기만 한다. 없거나 비면 경고 후 빈 묶음(공개 0건), 형식이 깨지면 ReviewedFormatError.

  정책이 reviewed_only면 검토 통과가 아닌 레코드(review_status unreviewed·unable)는 여기서 뺀다(경고 없음, 보고 건수
  analysis_reviewed_withheld_by_policy). 그 분석은 not_reviewed로 빠지고, 실리지 않을 레코드의 해시 불일치 경고가
  생기지 않는다. 경고 문구는 운영 게시 스크립트(공개본에 없음)의 경고 분류와 묶여 있어 바꾸지 않는다."""
  if explicit is not None:
    path: Path | None = Path(explicit).expanduser()
  else:
    path = Path(rules.reviewed_path).expanduser() if rules.reviewed_path else None
  if path is None or not path.is_file():
    report.counts['analysis_reviewed_file_missing'] = 1
    report.warn(f'Codex 검토 통과 AI 분석 파일이 없어 AI 분석을 싣지 않는다: '
                f'{path.name if path is not None else "경로 설정 없음"}')
    return Reviewed()
  try:
    data = json.loads(path.read_text(encoding='utf-8'))
  except (OSError, UnicodeDecodeError) as exc:
    raise ReviewedFormatError(f'분석 공개 파일을 읽지 못함({path.name}, {type(exc).__name__})') from None
  except (ValueError, RecursionError) as exc:  # RecursionError: 지나치게 깊이 중첩된 JSON
    raise ReviewedFormatError(f'분석 공개 파일 JSON 오류({path.name}, {exc.__class__.__name__})') from None
  records = parse_reviewed(data)
  report.counts['analysis_reviewed_records'] = len(records)
  # 작성 이후 변경 키를 가진 레코드 수(vuln-monitor PUBLIC_CHANGE_FIELDS가 꺼져 있으면 0)
  report.counts['analysis_reviewed_with_change_fields'] = sum('changes_since' in r for r in records)
  if not records:
    report.warn(f'Codex 검토 통과 AI 분석 파일에 항목이 없어 AI 분석을 싣지 않는다: {path.name}')
  if rules.analysis_publish == 'reviewed_only':
    kept = [r for r in records if r.get('review_status', 'passed') == 'passed']
    report.counts['analysis_reviewed_withheld_by_policy'] = len(records) - len(kept)
    records = kept
  reviewed = Reviewed(total=len(records))
  for record in records:
    reviewed.by_target.setdefault(norm_target(record['target']), []).append(record)
  return reviewed


def analysis_verification(row: sqlite3.Row, body: str, reviewed: Reviewed,
                          revisions: Iterable[str] = ()) -> tuple[dict[str, Any] | None, bool, str, str]:
  """분석의 독립 검토 판정. (검토 통과 레코드, 수정본 여부, 제외 사유, 설명). 통과면 (레코드, 수정본 여부, '', '').

  vuln-monitor 공개 파일에 같은 분석 대상(target)·같은 분석 완료 시각(analyzed_at = requests.finished_at)의 레코드가
  있고(검토 상태는 묻지 않되 여럿이 맞으면 검토 통과를 먼저 고른다), 그 레코드의 result_sha256이 지금 발송된 결과문(analysis_file()이 고른 판) 또는 같은 요청의 수정본
  (revision_files(), 검토 불합격·중대 변경 뒤 고쳐 다시 검토받은 판)의 해시와 같을 때만 통과다.
  어느 본문과도 해시가 다르면(고친 뒤 새 판정 전 등) 싣지 않는다. 같은 본문이면 발송된 판으로 본다.
  """
  candidates = reviewed.by_target.get(norm_target(row['target']), [])
  same_time = [r for r in candidates if r['analyzed_at'] == row['finished_at']]
  if not same_time:
    detail = '같은 대상의 검토 기록은 있으나 분석 완료 시각이 다름' if candidates else 'Codex 검토 통과 기록 없음'
    return None, False, 'not_reviewed', detail
  digests = {result_sha256(body): False}
  for text in revisions:
    digests.setdefault(result_sha256(text), True)
  for record in sorted(same_time, key=lambda r: r.get('review_status', 'passed') != 'passed'):
    if record['result_sha256'] in digests:
      return record, digests[record['result_sha256']], '', ''
  return None, False, 'review_hash_mismatch', '검토 판정 해시가 발송 결과문·수정본 어느 것과도 다름'


def reviewed_analysis(record: dict[str, Any], model: str | None) -> dict[str, Any]:
  """공개 파일 레코드 → 공개 analysis. 본문 절은 sections[{title, lines}]로, 확인 필요(open_questions)도 수준과 함께 싣는다.

  verification은 review_status를 옮긴 값(reviewed·unreviewed·unable). 검토 통과가 아니면 검토자·검토 일시·검토 모델은 null이다."""
  passed = record.get('review_status', 'passed') == 'passed'
  sections = []
  for key, title in REVIEWED_SECTIONS:
    lines = [{'text': line['text'].strip(), 'level': line['level']} for line in record[key] if line['text'].strip()]
    if lines:
      sections.append({'title': title, 'lines': lines})
  return {
    'target': norm_target(record['target']),
    'generated_at': record['analyzed_at'],
    'model': model,
    'verification': REVIEW_STATUS_VERIFICATION[record.get('review_status', 'passed')],
    'reviewer': record['reviewer'] if passed else None,
    'reviewed_at': record['reviewed_at'] if passed else None,
    'review_model': record['review_model'].strip() if passed and record.get('review_model') else None,
    'headline': [h.strip() for h in record['headline'] if h.strip()],
    'sections': sections,
    'sources': list({s['url'].strip(): {'name': s['name'].strip(), 'url': s['url'].strip()}
                     for s in record['sources']}.values()),
    # 선택 키. 형식은 attach_analyses가 change_fields_problem으로 먼저 확인했다
    'revised_at': record.get('revised_at'),
    'changes_since': [{'kind': c['kind'], 'material': c['material'], 'at': c['at'], 'before': c['before'].strip(),
                       'after': c['after'].strip(),
                       'source': {'name': c['source']['name'].strip(), 'url': c['source']['url'].strip()}}
                      for c in record.get('changes_since') or []],
  }


URL_IN_TEXT_RE = re.compile(r'https?://[^\s)\]>"\']+', re.I)


def analysis_blocked_hosts(analysis: dict[str, Any], rules: Rules) -> list[str]:
  """분석 출처·작성 이후 변경 출처와 본문 문장 속 주소 중 차단 도메인(rules.json blocked_domains)의 호스트."""
  urls = [s['url'] for s in analysis['sources']] + [c['source']['url'] for c in analysis['changes_since']]
  for text in [*analysis['headline'], *(line['text'] for s in analysis['sections'] for line in s['lines']),
               *(c[k] for c in analysis['changes_since'] for k in ('before', 'after'))]:
    urls += URL_IN_TEXT_RE.findall(text)
  return sorted({host_of(u) for u in urls if rules.is_blocked(u)})


def note_model(note: str | None, note_root: Path) -> str | None:
  """분석 노트 frontmatter의 model. 지정 노트 폴더 밖은 읽지 않는다."""
  if not note:
    return None
  try:
    resolved = Path(note).resolve()
    if resolved.is_relative_to(note_root):
      return read_frontmatter(resolved).get('model') or None
  except (OSError, ValueError):
    return None
  return None


def attach_analyses(con: sqlite3.Connection, items: list[dict[str, Any]], rules: Rules, report: Report,
                    output_dir: Path, receipts_dir: Path, note_root: Path, reviewed: Reviewed) -> None:
  """완료된 분석 요청을 같은 CVE·같은 원문 URL의 공지에 붙인다. 맞는 공지가 없으면 게시하지 않는다.

  vuln-monitor 공개 파일에 대상·분석 시각·결과문 해시가 맞는 레코드가 있는 분석만 붙인다. 레코드는 검토 통과분과
  검토 전·검토 불가 분석이고, 정책이 reviewed_only면 load_reviewed가 통과분만 남긴다. 수정 필요 판정
  분석은 공개 파일에 없어 not_reviewed로 빠진다. 화면에서 숨기는 것이 아니라 공개 JSON에 아예 넣지 않는다.
  본문은 검토를 받은 레코드의 절을 쓴다(요청 사유 줄·노트 경로는 vuln-monitor가 레코드를 만들 때 이미 뺐다).
  """
  if not has_table(con, 'requests'):
    return
  rows = con.execute("SELECT id, target, finished_at, note FROM requests WHERE status = 'done' ORDER BY id").fetchall()
  by_cve: dict[str, list[dict[str, Any]]] = {}
  by_url: dict[str, list[dict[str, Any]]] = {}
  for item in items:
    by_url.setdefault(url_key(item['url']), []).append(item)
    for cve in item['cves']:
      by_cve.setdefault(cve['id'], []).append(item)
  note_root = note_root.resolve()
  attached = attached_revised = attached_unreviewed = 0
  record_of: dict[int, dict[str, Any]] = {}  # 공개 analysis 객체 id → 그 분석을 만든 검토 레코드
  for row in rows:
    target = (row['target'] or '').strip()
    label = target if CVE_RE.fullmatch(target) else host_of(target) + urllib.parse.urlsplit(target).path
    if CVE_RE.fullmatch(target):
      matches = by_cve.get(target.upper(), [])
    elif is_http_url(target):
      matches = by_url.get(url_key(target), [])
    else:
      matches = []
    if not matches:
      report.exclude('analysis', 'no_matching_notice', label)
      continue
    if rules.analysis_publish == 'none':
      report.exclude('analysis', 'policy_none', label)
      continue
    path = analysis_file(output_dir, receipts_dir, row['id'])
    if path is None:
      report.exclude('analysis', 'output_missing_or_unsent', label)
      continue
    try:
      body = path.read_text(encoding='utf-8')
    except (OSError, UnicodeDecodeError):
      report.exclude('analysis', 'output_missing_or_unsent', label, '결과문을 읽지 못함')
      continue
    revisions = []
    for rev in revision_files(output_dir, row['id']):
      try:
        revisions.append(rev.read_text(encoding='utf-8'))
      except (OSError, UnicodeDecodeError):
        report.warn(f'수정본을 읽지 못해 검토 대조에서 뺌: {label} ({rev.name})')
    record, revised, reason, detail = analysis_verification(row, body, reviewed, revisions)
    if record is None:
      report.exclude('analysis', reason, label, detail)
      if reason == 'review_hash_mismatch':
        report.warn(f'공개 파일 레코드(검토 판정) 해시가 발송 결과문·수정본과 달라 AI 분석 제외: {label}')
      continue
    status = record.get('review_status', 'passed')
    problem = change_fields_problem(record)
    # 수정본은 수정 시각이 있어야 싣는다(없으면 원래 분석처럼 보인다. vuln-monitor PUBLIC_CHANGE_FIELDS가 꺼져 있으면 키가 없다)
    if not problem and (record.get('revised_at') is not None) != revised:
      problem = ('수정본 해시로 맞았으나 revised_at이 없음(vuln-monitor PUBLIC_CHANGE_FIELDS 확인)' if revised
                 else '발송 판 해시로 맞았으나 revised_at이 있음')
    if problem:
      # 선택 키가 깨진 레코드만 뺀다. 변경 안내 없이 분석만 실으면 중대 변경(KEV 등재 등)을 숨기게 된다
      report.exclude('analysis', 'invalid_change_fields', label, problem)
      report.warn(f'작성 이후 변경·수정 시각 형식 오류로 AI 분석 제외: {label} ({problem})')
      continue
    analysis = reviewed_analysis(record, note_model(row['note'], note_root))
    blocked = analysis_blocked_hosts(analysis, rules)
    if blocked:
      report.exclude('analysis', 'blocked_domain', label, 'blocked_source:' + ','.join(blocked))
      report.warn(f'차단 도메인 출처가 있어 AI 분석 제외: {label}')
      continue
    if not analysis['sections']:
      report.exclude('analysis', 'unparsable', label, '검토 통과 레코드에 본문 절이 없음')
      continue
    record_of[id(analysis)] = record
    attached_revised += int(revised)
    attached_unreviewed += int(status != 'passed')
    for item in matches:
      if item['analysis'] is None or (item['analysis']['generated_at'] or '') < (row['finished_at'] or ''):
        item['analysis'] = analysis
    attached += 1
  report.counts['analyses_attached'] = attached
  report.counts['analyses_attached_revised'] = attached_revised  # 그중 수정본 해시로 통과한 분석
  report.counts['analyses_attached_unreviewed'] = attached_unreviewed  # 그중 검토 전·검토 불가 분석
  report.counts['vuln_items_with_analysis'] = sum(1 for i in items if i['analysis'])
  # 공개 파일에 있지만 최종 공개 JSON에 쓰이지 않은 레코드(붙을 공지 없음·결과문 판 변경·차단 도메인·같은 공지의 더 새
  # 분석에 밀림 등). 사람이 확인할 수 있게 센다.
  published = {id(record_of[id(i['analysis'])]) for i in items if i['analysis']}
  report.counts['analysis_reviewed_unused'] = reviewed.total - len(published)


# ---------------------------------------------------------------------------
# 금융권 사고
# ---------------------------------------------------------------------------

@dataclass
class Entry:
  stem: str
  index: int
  reported_at: str
  tag: str
  title: str
  summary: str = ''
  impact: str = ''
  sources: list[tuple[str, str]] = field(default_factory=list)
  event: dict[str, Any] | None = None
  event_confirmed: bool = False  # manifest 사건이 원문 URL로 확정됐는지(순서로만 붙였으면 False)
  title_confirmed: bool = False  # 같은 URL을 공유하는 사건 중 제목의 기관 이름으로 확정했는지
  joint_events: list[dict[str, Any]] = field(default_factory=list)  # 이 항목만 인용한 원문 URL로 이어진 manifest 사건 둘 이상
  # 요약 파일의 행(load_summaries). 없거나 틀리면 빈 목록. case가 다른 행이 둘 이상이면 기록을 그 수만큼 나눈다
  summary_rows: list['SummaryRow'] = field(default_factory=list)
  # 공개 판정 값(사건의 scope·sector 칸)의 출처: 'monitor'(events.json schema 2) · 'list'(rules.json report_judgments) · ''(없음,
  # 낱말 규칙으로 판정)
  judged: str = ''
  scope: str | None = None  # 판정 범위(select_events): 남은 사건 중 하나라도 국내 금융이면 국내 금융. 사건 순서와 무관하다
  lost: tuple[str, str] | None = None  # 사건별 판정(select_events)에서 남은 사건이 없을 때 (제외 사유, 상세)
  notes: list[tuple[str, str]] = field(default_factory=list)  # 판정 차이 (사유, 상세)


def parse_report(stem: str, text: str) -> tuple[str | None, list[Entry]]:
  """정기 보고 본문을 사건 항목으로 나눈다. 무소식·점검 미완료 보고는 항목이 없다."""
  header = REPORT_HEADER_RE.search(text)
  if not header:
    return None, []
  y, mo, d, h, mi = (int(x) for x in header.groups())
  reported_at = datetime(y, mo, d, h, mi, tzinfo=KST).isoformat()
  entries: list[Entry] = []
  current: Entry | None = None
  for raw in text.replace('\r\n', '\n').split('\n'):
    line = raw.strip()
    if not line:
      continue
    item = ITEM_RE.match(line)
    if item:
      current = Entry(stem, int(item.group(1)), reported_at, item.group(2).strip(), item.group(3).strip())
      entries.append(current)
      continue
    if current is None:
      continue
    if line.startswith('편집장 메모'):
      current = None
      continue
    key, sep, value = line.partition(':')
    key = key.strip()
    if sep and key == '핵심 요약':
      current.summary = value.strip()
    elif sep and key in ('영향·대응', '영향/대응', '영향 · 대응'):
      current.impact = value.strip()
    elif sep and key == '출처':
      current.sources.extend((n.strip(), u.strip()) for n, u in LINK_RE.findall(value))
    elif current.impact:
      current.impact += ' ' + line
    elif current.summary:
      current.summary += ' ' + line
  return reported_at, entries


# events.json schema 2: 사건마다 본문 항목 번호(items)와 공개 판정(scope·sector)이 있다. 값 목록은 모니터와
# 정한 계약이라 rules.json의 공개 범위 설정과 따로 고정한다.
JUDGED_SCHEMA = 2
MONITOR_CHANNEL = 'financial-incident-monitor'
NON_FINANCIAL = '비금융'
EVENT_STRINGS = ('domain', 'subject', 'event_type', 'period')
JUDGED_FIELDS = frozenset({*EVENT_STRINGS, 'title', 'facts', 'urls', 'items', 'scope', 'sector'})


def load_manifest(path: Path) -> tuple[dict[str, Any], str]:
  """회차의 events.json 내용과 읽지 못한 이유(읽었으면 빈 문자열)."""
  try:
    data = json.loads(path.read_text(encoding='utf-8'))
  except FileNotFoundError:
    return {}, 'events.json 없음'
  except (OSError, ValueError, RecursionError):
    return {}, 'events.json을 읽지 못함'
  return (data, '') if isinstance(data, dict) else ({}, 'events.json이 객체가 아님')


def manifest_events(data: dict[str, Any]) -> list[dict[str, Any]]:
  """manifest의 사건 목록. 칸 형식이 깨진 사건은 뺀다(판정 칸 검사에 실패한 회차도 지금 방식으로 처리하므로 여기서 멈추지 않게)."""
  events = data.get('events')
  return [e for e in events if isinstance(e, dict) and all(isinstance(e.get(k, ''), str) for k in EVENT_STRINGS)
          and isinstance(e.get('urls', []), list) and all(isinstance(u, str) for u in e.get('urls', []))
          ] if isinstance(events, list) else []


def url_keys_of(urls: Iterable[str]) -> set[str]:
  return {url_key(u) for u in urls if is_http_url(u)}


def judged_problem(data: dict[str, Any], entries: list[Entry]) -> str:
  """schema 2 판정 칸 검사. 맞으면 빈 문자열, 아니면 이유. 모니터의 발송 전 검사와 같은 여섯 가지를 다시 본다:
  채널 → 값 형식(사건 key 중복 포함) → 본문 번호 중복 → 번호 집합 일치 → 사건 URL이 그 항목들 출처 안 → 번호마다 그 항목
  출처와 겹침.
  마지막 검사가 없으면 다루지 않는 항목에 금융 사건을 붙인 manifest가 통과해 비금융 항목이 실린다."""
  if data.get('channel') != MONITOR_CHANNEL or data.get('stem') != entries[0].stem:
    return '채널·회차가 다름'
  events = manifest_events(data)
  if not events or len(events) != len(data['events']):
    return '사건 목록 형식 오류'
  for n, event in enumerate(events, 1):
    items, scope = event.get('items'), event.get('scope')
    if set(event) - JUDGED_FIELDS:
      return f'사건 {n}번째에 모르는 칸'
    if not isinstance(items, list) or not items or not all(type(i) is int and 1 <= i <= 40 for i in items) \
        or len(set(items)) != len(items):
      return f'사건 {n}번째 items 형식 오류'
    if scope not in (*DEFAULT_SCOPE_PUBLISH, NON_FINANCIAL):
      return f'사건 {n}번째 scope 값 오류'
    if 'sector' in event if scope == NON_FINANCIAL else event.get('sector') not in DEFAULT_FINANCIAL_SECTORS:
      return f'사건 {n}번째 sector 값 오류'
    if event_key(event) is None:
      return f'사건 {n}번째 key 칸이 빔'
  if len({event_key(e) for e in events}) != len(events):
    return '같은 사건 key가 둘'
  numbers = [e.index for e in entries]
  if len(set(numbers)) != len(numbers):
    return '본문 항목 번호 중복'
  if set(numbers) != {i for e in events for i in e['items']}:
    return '본문 항목 번호와 items가 다름'
  links = {e.index: url_keys_of(u for _, u in e.sources) for e in entries}
  for n, event in enumerate(events, 1):
    urls = url_keys_of(event.get('urls', []))
    if not all(map(is_http_url, event.get('urls', []))) or not urls <= set().union(*(links[i] for i in event['items'])):
      return f'사건 {n}번째 urls가 그 항목의 출처 줄에 없음'
    for i in event['items']:
      if not urls & links[i]:
        return f'사건 {n}번째 urls가 {i}번 항목의 출처와 겹치지 않음'
  return ''


def attach_judged(entries: list[Entry], events: list[dict[str, Any]]) -> None:
  """검사를 통과한 schema 2 사건을 items 번호로 붙인다. URL로 짐작하지 않으므로 모두 확정이다."""
  for entry in entries:
    own = [e for e in events if entry.index in e['items']]
    entry.event, entry.joint_events = own[0], own if len(own) > 1 else []
    entry.event_confirmed = entry.title_confirmed = True
    entry.judged = 'monitor'


def title_names(event: dict[str, Any], rules: 'Rules | None') -> list[str]:
  """제목에서 그 사건 기관을 알아보는 이름: subject와 감시 목록의 같은 회사 별칭(맥락 필요 이름 제외). 비교 값은 watch_key."""
  subject = watch_key(str(event.get('subject', '')))
  names = {subject} if subject else set()
  if subject and rules is not None:
    names |= {k for k, (name, _, ctx) in rules.watch_index.items() if watch_key(name) == subject and not ctx}
  return sorted(names)


def lead_names(title: str, names: list[str]) -> bool:
  """제목의 첫 구절(','·':'·';'·'…' 앞)에 이름이 앞에 한글·영숫자가 붙지 않은 채 있는지. '가나은행'은 '나은행'이 아니고,
  첫 구절 밖의 언급('가상몰 유출, 갑은행은 피해 없음')은 사고 기관으로 세지 않는다. 공백·'-'는 watch_key처럼 무시한다."""
  lead = re.split(r'[,:;…]', unicodedata.normalize('NFKC', title).casefold(), maxsplit=1)[0]
  kept = [(k, c) for k, c in enumerate(lead) if not (c.isspace() or c == '-')]
  text = ''.join(c for _, c in kept)
  for name in names:
    start = text.find(name)
    while start != -1:
      pos = kept[start][0]
      if pos == 0 or not lead[pos - 1].isalnum():
        return True
      start = text.find(name, start + 1)
  return False


def match_events(entries: list[Entry], events: list[dict[str, Any]], rules: 'Rules | None' = None) -> None:
  """manifest 사건을 본문 항목에 붙인다. URL이 겹치는 것을 먼저, 남으면 순서로 맞춘다.

  확정(event_confirmed)은 그 항목과 원문 URL이 겹치는 사건이 그것 하나이고, 그 사건과 겹치는 항목도 그 항목 하나일
  때뿐이다. 여러 항목·사건이 같은 URL(종합 기사 등)을 공유하거나 순서로만 붙인 사건은 다른 사건일 수 있다.
  한 항목이 사건 둘 이상과 겹치고 그 사건들이 모두 이 항목하고만 겹치면(기관마다 사건 하나를 둔 '경찰, A·B 내사 착수')
  확정은 아니지만 그 사건들을 joint_events로 남긴다. 범위 판정이 기관마다 따로 본다(item_scope).
  묶기·key 표시에는 지금처럼 쓰지만, 공개 범위 판정(subject, 기준 데이터 범위 물려받기)의 근거로는 쓰지 않는다.
  같은 URL을 공유해 URL로 하나로 맞지 않는 항목·사건 덩어리(URL이 겹치는 항목·사건을 이은 것)는 제목으로
  확정한다. 덩어리의 항목 수와 사건 수가 같고, 항목마다 제목 첫 구절에 그 덩어리 사건 중 기관 이름(subject·감시 목록
  별칭, 앞에 글자가 붙지 않은 것)이 나온 사건이 정확히 하나이고, 사건마다 그런 항목이 정확히 하나일 때만이다
  하나라도 어긋나면 덩어리 전체를 확정하지 않는다.
  """
  entry_keys = [{url_key(u) for _, u in entry.sources if is_http_url(u)} for entry in entries]
  event_keys = [{url_key(u) for u in event.get('urls', []) if is_http_url(u)} for event in events]
  overlaps = {(i, j) for i, ek in enumerate(entry_keys) for j, vk in enumerate(event_keys) if ek & vk}
  free = list(range(len(events)))
  seen: set[int] = set()
  for start in range(len(entries)):  # 겹침으로 이은 덩어리
    if start in seen:
      continue
    block_entries, block_events, todo = {start}, set(), [start]
    while todo:
      i = todo.pop()
      for j in sorted(j for a, j in overlaps if a == i and j not in block_events):
        block_events.add(j)
        for a in sorted(a for a, b in overlaps if b == j and a not in block_entries):
          block_entries.add(a)
          todo.append(a)
    seen |= block_entries
    # 이름은 덩어리 안 모든 (항목, 사건) 쌍에서 센다(URL이 직접 겹치지 않는 사건의 이름이 제목에 있어도 모호하다). 고른 쌍은 URL도 겹쳐야 한다
    named = {(i, j) for i in block_entries for j in block_events
             if lead_names(entries[i].title, title_names(events[j], rules))}
    if (named <= overlaps and len(block_entries) >= 2 and len(block_entries) == len(block_events)
        and all(sum(a == i for a, _ in named) == 1 for i in block_entries)
        and all(sum(b == j for _, b in named) == 1 for j in block_events)):
      for i, j in sorted(named):
        entries[i].event, entries[i].event_confirmed, entries[i].title_confirmed = events[j], True, True
        free.remove(j)
  for i, entry in enumerate(entries):
    if entry.event is not None:
      continue
    hit = next((j for j in free if (i, j) in overlaps), None)
    if hit is None:
      continue
    entry.event = events[hit]
    entry.event_confirmed = all(j == hit for a, j in overlaps if a == i) and all(a == i for a, j in overlaps if j == hit)
    joint = sorted(j for a, j in overlaps if a == i)
    if len(joint) > 1 and all(a == i for a, j in overlaps if j in joint):  # 여러 기관 사건을 한 항목에 묶은 경우
      entry.joint_events = [events[j] for j in joint]
    free.remove(hit)
  rest = [e for e in entries if e.event is None]
  if rest and len(rest) == len(free):
    for entry, j in zip(rest, free):
      entry.event = events[j]


def event_slug(value: Any) -> str:
  """사건 key의 subject 정규화. 파이프라인 공통 이력 코드의 slug()와 같은 규칙이다
  (NFKC → casefold → 단어 문자 밖은 '-' → '_'도 '-' → 앞뒤 '-' 제거 → 120자).
  파이프라인 코드는 실행하지 않으므로 규칙만 옮겨 왔다. 그쪽 규칙이 바뀌면 여기와 테스트를 함께 고친다."""
  text = re.sub(r'[^\w]+', '-', unicodedata.normalize('NFKC', str(value)).casefold())
  return text.replace('_', '-').strip('-')[:120]


def event_key(event: dict[str, Any] | None) -> str | None:
  """manifest 사건의 key(domain|subject|event_type|period). subject는 공통 이력과 같은 slug로 맞춘다."""
  if not event:
    return None
  parts = [str(event.get(k, '')).strip() for k in ('domain', 'subject', 'event_type', 'period')]
  parts[1] = event_slug(parts[1])
  return '|'.join(parts) if all(parts) else None


# 근거 표시는 '붙어 있는 출처의 성격'을 말한다. 문장 하나하나를 그 출처가 뒷받침한다는 검증 표시가 아니다.
BASIS_LABELS = {
  'authority': '당국 원문 포함',
  'institution': '기관 공지 포함',
  'media_multi': '독립 보도 2건 이상',
  'media_single': '단일 보도',  # 모니터 보고, 기준 데이터 단일 보도·정리글
}
KIND_LABELS = {'authority': '당국 발표', 'institution': '기관 공지', 'media': '보도'}


def basis_of(public: list[dict[str, str]], rules: Rules) -> str | None:
  """붙은 출처로 공개 근거를 고른다. 당국 > 기관 > 서로 다른 매체 2곳 이상. 못 미치면 None."""
  kinds = {s['kind'] for s in public}
  if 'authority' in kinds:
    return 'authority'
  if 'institution' in kinds:
    return 'institution'
  return 'media_multi' if rules.count_outlets(s for s in public if s['kind'] == 'media') >= 2 else None


# manifest가 없는 옛 보고는 domain을 모른다. 제목이 rules.json regulation_title에 맞거나
# 사건 유형 분류가 아래 유형이면 제재·조치로 보고 공식 원문만 싣는다.
REGULATION_TYPES = frozenset({'제재', '당국 조치'})
LEAK_TYPE = '정보 유출'
OUTAGE_TYPE = '서비스 장애'
AUTHORITY_TYPES = REGULATION_TYPES | {'조사·수사'}  # 공식 원문 기준으로 정하는 당국·수사기관 조치 유형


def is_regulation_entry(entry: Entry, rules: Rules) -> bool:
  # 제목 맨 앞 주어가 금융당국이면 금융당국 조치다. 공개 범위의 금융당국 예외·면제와 같은 기준으로 공식 원문만 싣는다
  # ('금융당국, …'이 regulation_title에 없어 보도만으로 실리던 경로).
  if rules.is_regulator_title(entry.title):
    return True
  if entry.event and entry.event.get('domain') == 'regulation':
    return True
  if entry.event and entry.event_confirmed:
    return False
  # manifest가 없거나 순서로만 붙은 사건: 붙은 domain이 incident여도 제목 규칙으로 한 번 더 본다(공식 원문만 싣는 쪽)
  return bool(rules.regulation_title.search(entry.title)) or \
    rules.incident_type(None, entry.title) in REGULATION_TYPES


def official_only(public: list[dict[str, str]]) -> list[dict[str, str]]:
  """제재·정책(regulation)은 정책기관 공식 원문만 싣는다."""
  return [s for s in public if s['kind'] == 'authority']


SANCTION_WORDS = re.compile('과징금|과태료|징계|제재')


def same_event(key: str | None, subject: str | None, urls: set[str], registry: 'Kept | ScopeRef') -> bool:
  """확정된 모니터 사건이 기준 데이터 사건과 같은 사건인지: 같은 key이거나, 같은 기관이고 원문 URL이 겹칠 때."""
  return key == registry.event_key or (subject == registry.subject and bool(urls & registry.url_keys))


def select_events(entry: Entry, rules: Rules, excluded_keys: dict[str, str], refs: list['ScopeRef']) -> None:
  """사건별 판정: 싣지 않을 사건을 빼고 남은 사건 중 하나를 대표(entry.event)로 둔다.

  대표는 표시용 key·업권·날짜·요약·기준 데이터 연결을 정하므로 날짜·요약 파일을 맞추기 전에 부른다. 실을지 말지는 남은 사건이
  있는지로 정하고, 대표는 국내 사건 → 제목에 먼저 나온 기관 → key 순으로 고른다(main_first). manifest 순서로 고르면 순서에 따라
  이어지는 기준 데이터 카드가 달라져 카드 수와 범위가 바뀐다. 판정 값이 없는 항목은 지금처럼 첫 사건이다.
  사건마다 차례로: ① 기준 데이터 제외 key, 법·제도 ② 명시 제외 목록 ③ 기준 데이터 범위
  (모니터 값보다 먼저) ④ 모니터 「비금융」 ⑤ 공식 원문 없는 제재·조치. 판정 값이 없는 여러 기관 항목(schema 1 joint_events)에는
  ①만 적용하고, 그 밖의 schema 1 항목은 judge_entry·item_scope가 지금처럼 본다."""
  events = entry.joint_events or ([entry.event] if entry.judged and entry.event else [])
  official = any(rules.source_kind(n, u) == 'authority' for n, u in entry.sources if is_http_url(u))

  def registry_scopes(event: dict[str, Any]) -> list[str]:
    key, subject, urls = event_key(event), event_slug(event.get('subject', '')), url_keys_of(event.get('urls', []))
    return list(dict.fromkeys(r.scope for r in refs if r.scope and same_event(key, subject, urls, r)))

  def why_cut(event: dict[str, Any]) -> tuple[str, str] | None:
    key, subject = event_key(event), event_slug(event.get('subject', ''))
    if key in excluded_keys:
      return excluded_keys[key], ''
    if (event.get('domain'), event.get('event_type')) in rules.excluded_events:
      return 'policy_item_later_phase', ''
    if not entry.judged:
      return None
    if subject in rules.excluded_subjects:
      return 'excluded_subject', f'제외 목록 · {rules.excluded_subjects[subject]}'
    scopes = registry_scopes(event)
    outside = [s for s in scopes if s not in rules.scope_publish]
    if scopes and not (event['scope'] == NON_FINANCIAL if outside else event['scope'] in scopes):
      entry.notes.append(('기준 데이터와 다름', f'{key} · 판정 {event["scope"]} · 기준 데이터 {"·".join(scopes)}'))
    if outside:
      return NON_FINANCIAL_REASON, f'기준 데이터 범위 {"·".join(scopes)}'
    if event['scope'] == NON_FINANCIAL and not scopes:
      return NON_FINANCIAL_REASON, MONITOR_NON_FINANCIAL
    if event.get('domain') == 'regulation' and not official:
      return 'regulation_no_official', ''
    return None

  def scope_of(event: dict[str, Any]) -> str:
    return next(iter(registry_scopes(event)), event['scope'])

  def main_first(event: dict[str, Any]) -> tuple[bool, int, str]:
    title = watch_key(entry.title)
    at = [title.find(name) for name in title_names(event, rules) if name in title]
    return scope_of(event) != SCOPE_DOMESTIC, min(at, default=len(title)), event_key(event) or ''

  found = [(event, why_cut(event)) for event in events]
  kept = [event for event, cut in found if not cut]
  cuts = [(event, *cut) for event, cut in found if cut]
  if kept:
    entry.event = min(kept, key=main_first) if entry.judged else kept[0]
    if entry.judged:
      entry.scope = scope_of(entry.event)  # 국내 사건이 하나라도 있으면 그것이 대표라 국내 금융이다
    # schema 1 여러 기관 항목은 하나만 남아도 joint_events로 둔다(기관마다 국내 목록 이름인지 보는 지금 범위 판정을 유지)
    entry.joint_events = kept if entry.joint_events and (len(kept) > 1 or not entry.judged) else []
    entry.notes += [('혼합 항목에서 뺀 사건', f'{event_key(event)} · {detail or reason}') for event, reason, detail in cuts]
  elif outside_list := [event for event, _, detail in cuts if detail == MONITOR_NON_FINANCIAL]:
    entry.lost = NON_FINANCIAL_REASON, f'{MONITOR_NON_FINANCIAL}({"·".join(str(e["subject"]) for e in outside_list)})'
  elif unofficial := [event for event, reason, _ in cuts if reason == 'regulation_no_official']:
    entry.lost = 'regulation_no_official', f'{REGULATION_NO_OFFICIAL}({"·".join(str(e["subject"]) for e in unofficial)})'
  elif cuts:
    entry.lost = cuts[0][1], ' · '.join([entry.stem, *(f'{event_key(event)} {detail or reason}'
                                                       for event, reason, detail in cuts)])


def judge_entry(entry: Entry, rules: Rules,
                excluded_keys: dict[str, str] | None = None) -> tuple[str | None, str | None, list[dict[str, str]]]:
  """(basis, 제외 사유, 공개 출처 목록)을 돌려준다. 제외면 basis는 None."""
  sources = [(n, u) for n, u in entry.sources if is_http_url(u)]
  if not sources:
    return None, 'no_source_url', []
  if any(rules.is_blocked(u) for _, u in sources):
    return None, 'blocked_domain', []
  text = ' '.join((entry.tag, entry.title, entry.summary, entry.impact))
  if rules.unconfirmed.search(text) or entry.tag in ('확인 중', '미확인'):
    return None, 'unconfirmed_report', []
  if entry.lost:
    return None, entry.lost[0], []
  key = event_key(entry.event)
  if key and excluded_keys and key in excluded_keys:
    return None, excluded_keys[key], []
  if entry.event and (entry.event.get('domain'), entry.event.get('event_type')) in rules.excluded_events:
    return None, 'policy_item_later_phase', []
  public = [{'name': name, 'url': url, 'kind': rules.source_kind(name, url)} for name, url in sources]
  if entry.judged:
    # 판정 값이 있는 항목은 사건의 domain만 본다(금융당국 주어 제목이어도 현장점검 같은 조사 단계는 보도로 싣는다).
    # 제재를 사고로 잘못 적었을 수 있으면(제목에 제재 낱말, 공식 원문 없음) 싣지 않고 누락 의심으로 올린다.
    if any(e.get('domain') == 'regulation' for e in entry.joint_events or [entry.event]):
      public = official_only(public)
    elif SANCTION_WORDS.search(entry.title) and not official_only(public):
      return None, 'sanction_word_no_official', []
  elif is_regulation_entry(entry, rules):
    public = official_only(public)
    if not public:
      return None, 'regulation_no_official', []
  basis = basis_of(public, rules)
  if basis is None:
    # 독립 매체 1곳뿐인 보고는 '단일 보도'로 싣는다. 원매체를 모르는 전재·포털 링크뿐(0곳)이면 뺀다.
    if rules.count_outlets(public) != 1:
      return None, 'unattributed_only', []
    basis = 'media_single'
  return basis, None, public


class UnionFind:
  def __init__(self, n: int):
    self.parent = list(range(n))

  def find(self, x: int) -> int:
    while self.parent[x] != x:
      self.parent[x] = self.parent[self.parent[x]]
      x = self.parent[x]
    return x

  def union(self, a: int, b: int) -> None:
    ra, rb = self.find(a), self.find(b)
    if ra != rb:
      self.parent[max(ra, rb)] = min(ra, rb)


# ---------------------------------------------------------------------------
# 금융권 사고 기준 데이터 (financial-incident-registry/1)
# ---------------------------------------------------------------------------

REGISTRY_SCHEMA = 'financial-incident-registry/1'
REGISTRY_DOMAINS = ('incident', 'regulation')
# 파일 caution의 정의: 공식=기관·당국 원문 확인, 복수 보도=독립 매체 2곳 이상, 단일 보도=매체 1곳, 정리글=위키·블로그 집계만.
# 공식·복수 보도는 아래 도메인 규칙(당국·기관 원문 또는 서로 다른 매체 2곳)을 다시 통과해야 싣는다.
# 단일 보도·정리글은 '단일 보도' 배지(media_single)로 싣는다. 정리글은 출처가
# 위키·블로그라 '독립 매체 1곳' 뜻과 딱 맞지 않지만 같은 성격(다른 매체가 확인하지 않은 보도)의 가장 가까운 기존 표시다.
REGISTRY_VERIFICATION = frozenset({'공식', '복수 보도', '단일 보도', '정리글'})
SUMMARY_VERIFICATION = '정리글'
REGISTRY_SINGLE = frozenset({'단일 보도', SUMMARY_VERIFICATION})
REGISTRY_REQUIRED = ('event_key', 'domain', 'subject', 'event_type', 'period', 'title', 'verification', 'scope')
# 원문 재대조 결과 값. 사건의 source_check에서 checked_at·result만 공개하고
# opened·failed·changes(대조 작업 메모)는 읽지 않는다.
SOURCE_CHECK_RESULTS = ('일치', '수정', '일부 미확인', '확인 불가')
PERIOD_RE = re.compile(r'^\d{4}-(?:0[1-9]|1[0-2])$')
MONITOR_REPORT_RE = re.compile(r'^output/(\d{4}-\d{2}-\d{2}_\d{2}00)\.md$')
DATE_PREFIX_RE = re.compile(r'^(\d{4}-\d{2}(?:-\d{2})?)')
SCOPE_UNKNOWN = '미분류'
SCOPE_DOMESTIC = '국내 금융'  # 미분류 사건 중 감시 목록 근거로 국내 금융이라고 판정한 범위
# 사실 type(SHARED_EVENTS.md 허용 목록) → 화면 이름. 값은 기준 데이터 문장 그대로 싣는다.
FACT_LABELS = {
  'victim': '대상', 'count': '규모', 'data_scope': '유출 항목', 'status': '진행 상황', 'technique': '수법',
  'regulator_action': '당국 조치', 'attribution': '공격 주체', 'control': '통제 미흡', 'finding': '확인 사항',
  'policy': '정책', 'mitigation': '대응', 'market': '시장', 'other': '기타',
}


# 기준 데이터의 제외 목록(excluded_non_official·not_incidents)으로 뺀 사유. 보고에 항목 이름까지 남긴다.
LISTED_REASONS = frozenset({'excluded_non_official', 'not_incident'})
# 공개 범위(국내외 금융회사) 밖이라 뺀 사건 줄기. 보고·요약에 "비금융 범위 제외"로 제목까지 남긴다.
NON_FINANCIAL_REASON = 'non_financial_scope'
# 누락 의심으로 올리는 상세 머리말(omission_review): 낱말 규칙(scope_exclusion)으로 뺌, 판정 값으로 뺐거나 판정 값이 없어 뺌
WORD_PREFIX = '미분류 · '
JUDGED_PREFIX = '판정 · '
MONITOR_NON_FINANCIAL = f'{JUDGED_PREFIX}모니터 비금융, 제외 목록 밖'
REGULATION_NO_OFFICIAL = f'{JUDGED_PREFIX}제재·조치로 적혔고 공식 원문 없음'


class RegistryFormatError(ValueError):
  """기준 데이터 형식 오류. 내보내기를 실패시킨다(아무 파일도 쓰지 않음)."""


@dataclass
class Registry:
  updated: str | None
  coverage: str | None
  events: list[dict[str, Any]]
  excluded_keys: dict[str, str]          # 사건 key → 제외 사유
  excluded_listed: int = 0
  not_incidents_listed: int = 0
  unmatched: list[str] = field(default_factory=list)   # key가 없어 자동 대조하지 못하는 제외 항목(설명)


def _require(cond: bool, where: str, message: str) -> None:
  if not cond:
    raise RegistryFormatError(f'{where}: {message}')


def _str_list(value: Any) -> bool:
  return isinstance(value, list) and all(isinstance(v, str) for v in value)


def parse_registry(data: Any) -> Registry:
  """기준 데이터 JSON을 검사한다. 내부 메모(agent·model·notes·monitor_reports 등)는 읽지 않는다."""
  _require(isinstance(data, dict), '$', 'JSON 객체가 아님')
  _require(data.get('schema') == REGISTRY_SCHEMA, '$.schema', f'{REGISTRY_SCHEMA}가 아님')
  events = data.get('events')
  _require(isinstance(events, list), '$.events', '목록이 아님')
  for name in ('updated', 'coverage'):
    _require(data.get(name) is None or isinstance(data.get(name), str), f'$.{name}', '문자열이 아님')
  seen: set[str] = set()
  for i, event in enumerate(events):
    where = f'$.events[{i}]'
    _require(isinstance(event, dict), where, '객체가 아님')
    for name in REGISTRY_REQUIRED:
      _require(isinstance(event.get(name), str), f'{where}.{name}', '문자열이 아님')
      if name != 'scope':  # scope는 비면 '미분류'
        _require(bool(event[name].strip()), f'{where}.{name}', '빈 문자열')
    _require(bool(event_slug(event['subject'])), f'{where}.subject', '사건 key로 바꿀 수 없음')
    _require(_str_list(event.get('urls')), f'{where}.urls', '문자열 목록이 아님')
    _require(_str_list(event.get('related_keys', [])), f'{where}.related_keys', '문자열 목록이 아님')
    for name in ('sector', 'subject_label'):
      _require(isinstance(event.get(name, ''), str), f'{where}.{name}', '문자열이 아님')
    dates = event.get('dates', {})
    # 첫 보도일·매체는 값이 없거나 틀려도 그 날짜만 비우고 게시를 계속한다(clean_dates). 나머지 날짜는 지금처럼 문자열만
    _require(isinstance(dates, dict) and all(isinstance(v, str) for k, v in dates.items() if k not in FIRST_REPORTED_KEYS),
             f'{where}.dates', '문자열 값의 객체가 아님')
    facts = event.get('facts', [])
    _require(isinstance(facts, list) and all(isinstance(f, dict) and isinstance(f.get('type'), str)
                                             and isinstance(f.get('value'), str) for f in facts),
             f'{where}.facts', 'type·value 문자열 객체 목록이 아님')
    _require(bool(PERIOD_RE.fullmatch(event['period'])), f'{where}.period', 'YYYY-MM이 아님')
    if 'source_check' in event:  # 없으면 원문 재대조 전(단일 보도·정리글 등 대조 대상이 아니었던 사건)
      check = event['source_check']
      _require(isinstance(check, dict), f'{where}.source_check', '객체가 아님')
      _require(calendar_date(check.get('checked_at')) is not None, f'{where}.source_check.checked_at',
               '실제 날짜의 YYYY-MM-DD가 아님')
      _require(check.get('result') in SOURCE_CHECK_RESULTS, f'{where}.source_check.result',
               f'{"·".join(SOURCE_CHECK_RESULTS)} 중 하나가 아님')
    expected = '|'.join((event['domain'], event_slug(event['subject']), event['event_type'], event['period']))
    _require(event['event_key'] == expected, f'{where}.event_key', 'domain|subject(slug)|event_type|period와 다름')
    _require(event['event_key'] not in seen, f'{where}.event_key', '중복')
    seen.add(event['event_key'])
  excluded_keys: dict[str, str] = {}
  unmatched: list[str] = []
  extra = data.get('excluded_non_official', [])
  _require(isinstance(extra, list), '$.excluded_non_official', '목록이 아님')
  for i, item in enumerate(extra):
    where = f'$.excluded_non_official[{i}]'
    _require(isinstance(item, dict), where, '객체가 아님')
    _require(isinstance(item.get('key', ''), str), f'{where}.key', '문자열이 아님')
    _require(_str_list(item.get('urls', [])), f'{where}.urls', '문자열 목록이 아님')
    if item.get('key'):
      excluded_keys[item['key']] = 'excluded_non_official'
    else:
      unmatched.append('excluded_non_official: ' + str(item.get('item', ''))[:120])
  not_incidents = data.get('not_incidents', [])
  _require(isinstance(not_incidents, list), '$.not_incidents', '목록이 아님')
  for i, item in enumerate(not_incidents):
    where = f'$.not_incidents[{i}]'
    # 지금 파일은 설명 문자열 목록이다. key가 있는 객체로 바뀌면 그 key도 제외한다.
    _require(isinstance(item, str) or (isinstance(item, dict) and isinstance(item.get('key', ''), str)),
             where, '문자열 또는 key 문자열을 가진 객체가 아님')
    if isinstance(item, dict) and item.get('key'):
      excluded_keys[item['key']] = 'not_incident'
    else:
      text = item if isinstance(item, str) else str(item.get('item', ''))
      unmatched.append('not_incidents: ' + text[:120])
  return Registry(updated=data.get('updated'), coverage=data.get('coverage'), events=events,
                  excluded_keys=excluded_keys, excluded_listed=len(extra), not_incidents_listed=len(not_incidents),
                  unmatched=unmatched)


def resolve_registry_path(explicit: Path | None, configured: str) -> Path | None:
  """--registry가 있으면 그것, 없으면 rules.json incident_registry.path. 예비 경로는 두지 않는다."""
  if explicit is not None:
    return Path(explicit).expanduser()
  return Path(configured).expanduser() if configured else None


def load_registry(explicit: Path | None, rules: Rules, report: Report) -> Registry | None:
  """기준 데이터를 읽기만 한다. 없으면 경고 후 None, 읽거나 해석하지 못하면 RegistryFormatError."""
  path = resolve_registry_path(explicit, rules.registry_path)
  if path is None or not path.is_file():
    name = path.name if path is not None else '경로 설정 없음'
    report.warn(f'금융권 사고 기준 데이터가 없어 모니터 보고만 싣는다: {name}')
    return None
  try:
    data = json.loads(path.read_text(encoding='utf-8'))
  except (OSError, UnicodeDecodeError) as exc:
    raise RegistryFormatError(f'기준 데이터를 읽지 못함({path.name}, {type(exc).__name__})') from None
  except ValueError as exc:
    raise RegistryFormatError(f'기준 데이터 JSON 오류({path.name}, {exc.__class__.__name__})') from None
  registry = parse_registry(data)
  report.counts['registry_events'] = len(registry.events)
  report.counts['registry_excluded_non_official_listed'] = registry.excluded_listed
  report.counts['registry_not_incidents_listed'] = registry.not_incidents_listed
  # key가 없는 제외 항목은 기준 데이터 events에 없으므로 기준 데이터로는 공개되지 않는다. 다만 모니터 보고에
  # 같은 사건이 나오면 자동으로 대조하지 못한다. 보고에 남겨 사람이 확인하게 한다.
  report.counts['registry_exclusions_without_key'] = len(registry.unmatched)
  report.unmatched_exclusions = list(registry.unmatched)
  for event in registry.events:
    report.counts[f'registry_events_scope:{event["scope"] or SCOPE_UNKNOWN}'] += 1
  return registry


def load_watchlist(explicit: Path | None, rules: Rules, report: Report) -> None:
  """금융회사 감시 목록을 읽기만 해서 rules에 붙인다. 없거나 형식이 깨졌으면 경고만 남기고 기존 규칙만 쓴다
  (게시를 멈추지 않는다). --watchlist가 있으면 그것, 없으면 rules.json financial_watchlist.path."""
  path = resolve_registry_path(explicit, rules.watchlist_path)
  if path is None or not path.is_file():
    report.warn(f'금융회사 감시 목록이 없어 기존 규칙만 쓴다: {path.name if path is not None else "경로 설정 없음"}')
    return
  try:
    entries = parse_watchlist(json.loads(path.read_text(encoding='utf-8')))
  except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
    detail = str(exc)[:80] if type(exc) is ValueError else type(exc).__name__
    report.warn(f'금융회사 감시 목록 형식 오류라 기존 규칙만 쓴다({path.name}, {detail})')
    return
  rules.set_watchlist(entries, report)
  report.counts['watchlist_entries'] = len(entries)


def judge_registry_event(event: dict[str, Any], rules: Rules, excluded_keys: dict[str, str],
                         names: dict[str, str]) -> tuple[str | None, str | None, list[dict[str, str]]]:
  """기준 데이터 사건 하나를 모니터 보고와 같은 공개 기준으로 판정한다. (basis, 제외 사유, 공개 출처)."""
  urls = list(dict.fromkeys(u.strip() for u in event['urls'] if is_http_url(u)))
  if not urls:
    return None, 'no_source_url', []
  if any(rules.is_blocked(u) for u in urls):
    return None, 'blocked_domain', []
  if event['event_key'] in excluded_keys:
    return None, excluded_keys[event['event_key']], []
  if event['domain'] not in REGISTRY_DOMAINS:
    return None, 'unsupported_domain', []
  if (event['domain'], event['event_type']) in rules.excluded_events:
    return None, 'policy_item_later_phase', []
  verification = event['verification']
  if verification not in REGISTRY_VERIFICATION:
    return None, 'unknown_verification', []
  public = []
  for url in urls:
    name = names.get(url_key(url)) or rules.source_name(url)
    public.append({'name': name, 'url': url, 'kind': rules.source_kind(name, url)})
  if event['domain'] == 'regulation':
    public = official_only(public)
    if not public:
      return None, 'regulation_no_official', []
  basis = basis_of(public, rules)
  if verification in REGISTRY_SINGLE and basis in (None, 'media_multi'):
    # 기준 데이터 근거 수준 그대로 '단일 보도'. 위키·블로그 도메인이 둘이어도 독립 보도 2건 이상으로 올리지 않고,
    # 포털 링크뿐이어도 싣는다(매체 수는 따지지 않는다). 당국·기관 출처가 붙은 사건은 그 근거를 쓴다.
    return 'media_single', None, public
  if basis is None:
    return None, 'single_outlet', []  # '복수 보도'로 적혔지만 서로 다른 매체가 2곳 미만
  return basis, None, public


def date_part(value: str | None) -> str:
  """정렬·월 묶음용 날짜 앞부분(YYYY-MM 또는 YYYY-MM-DD). 형식이 다르면 빈 문자열."""
  match = DATE_PREFIX_RE.match(value or '')
  return match.group(1) if match else ''


# 사건 날짜 줄: 기준 데이터 사건 dates와 모니터 회차별 <stem>.dates.json에서
# 발생·인지·공지·첫 보도를 읽는다. 없거나 형식이 틀린 날짜는 그 날짜만 비우고(경고 아님) 보고서 dates_review에 남긴다.
ROUND_SCHEMA = 1  # 회차별 표시용 파일(dates.json·summary.json)의 schema
DATE_KEYS = ('occurred', 'detected', 'disclosed', 'first_reported', 'first_reported_by')
# 발생·인지·공지 표기: YYYY-MM 또는 YYYY-MM-DD, 괄호 메모 1개, 범위(~DD·~MM-DD·~YYYY-MM(-DD))와 그 메모까지.
# 예: 2025-08, 2026-11-20~21, 2022-03~2025-05, 2026-10(초)~10-24, 2026-10-11~12(1차). 시각(T08:03)이 붙은 값은 틀린 형식
LOOSE_DATE_RE = re.compile(
  r'(\d{4})-(\d{2})(?:-(\d{2}))?(?:\([^()]{1,10}\))?(?:~(?:(\d{4})-)?(\d{2})(?:-(\d{2}))?(?:\([^()]{1,10}\))?)?')


def real_date(y: str, m: str, d: str | None) -> bool:
  """실제 있는 날짜(일이 있으면) 또는 월(01~12)인지."""
  return calendar_date(f'{y}-{m}-{d}') is not None if d else 1 <= int(m) <= 12
FIRST_REPORTED_KEYS = ('first_reported', 'first_reported_by')


def date_ok(name: str, value: Any) -> bool:
  """첫 보도일은 실제 날짜의 YYYY-MM-DD, 매체는 40자 이하 이름(링크 아님), 발생·인지·공지는 LOOSE_DATE_RE 표기
  (월 단위·범위·괄호 메모 그대로, 기준 데이터 원문 표기와 같은 허용 범위)."""
  if name == 'first_reported':
    return calendar_date(value) is not None
  if not isinstance(value, str) or len(value) > 40 or FORBIDDEN_VALUE_RE.search(value):
    return False
  if name == 'first_reported_by':
    return '://' not in value
  match = LOOSE_DATE_RE.fullmatch(value)
  if not match:
    return False
  y, m, d, end_y, end_1, end_2 = match.groups()
  if not real_date(y, m, d):
    return False
  # 범위 끝도 실제 월·날짜여야 한다. 빠진 연·월은 앞 날짜에서 채운다:
  # ~YYYY-MM(-DD)는 그대로, ~MM-DD는 앞 연도, ~NN은 앞 날짜에 일이 있으면 일, 없으면 월
  if end_1 is None:
    return True
  if end_y:
    return real_date(end_y, end_1, end_2)
  if end_2:
    return real_date(y, end_1, end_2)
  return real_date(y, m, end_1) if d else real_date(y, end_1, None)


def clean_dates(raw: Any, report: 'Report', where: str, key: str) -> dict[str, str | None]:
  """사건 날짜 값(DATE_KEYS → 값 또는 None). where는 보고 이름(기준 데이터면 '기준 데이터'), key는 사건 key."""
  out: dict[str, str | None] = {}
  for name in DATE_KEYS:
    value = raw.get(name) if isinstance(raw, dict) else None
    value = value.strip() if isinstance(value, str) else value
    if value is not None and value != '' and not date_ok(name, value):
      review = {'report': where, 'problem': 'bad_value', 'key': key, 'field': name, 'value': str(value)[:60]}
      if review not in report.dates_review:  # 같은 사건 key의 항목이 여럿이면 한 번만
        report.dates_review.append(review)
      value = None
    out[name] = value or None
  return out


DATE_ITEM_PREFIX_MIN = 12           # items 제목 앞부분 최소 글자 수(표지·앞뒤 공백 뺀 NFKC 기준)
ITEM_TAG_RE = re.compile(r'^\[[^\]]{1,10}\]\s*')  # 본문 항목 표지([중요]·[후속]). ITEM_RE와 같은 꼴
# items 대조 실패: 그 날짜를 쓰지 않고 dates_review와 경고에 남긴다(게시 계속)
DATE_ITEM_PROBLEMS = {
  'item_not_found': '보고에 그 번호가 없음',
  'item_prefix_short': f'제목 앞부분이 {DATE_ITEM_PREFIX_MIN}자 미만',
  'item_title_mismatch': '그 번호 항목 제목이 앞부분으로 시작하지 않음',
  'items_ignored': 'manifest 있는 회차라 items를 쓰지 않음',
}


def read_dates_file(path: Path) -> Any:
  if not path.is_file():
    raise FileNotFoundError(path.name)
  return json.loads(path.read_text(encoding='utf-8'))


# 요약 파일 상한. 항목 3개의 칸·줄을 모두 채워 \u로 적어도 약 32KB라 그 4배로 둔다(보통 회차 파일은 이보다 훨씬 작다)
SUMMARY_BYTES_MAX = 128 * 1024
SUMMARY_DEPTH_MAX = 10  # 계약 형식의 깊이는 5. 파싱은 되고 뒤의 처리에서 재귀 한도를 넘는 값을 막는다


def unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
  """json object_pairs_hook. 중복 키는 마지막 값만 남아 앞의 값이 조용히 사라지므로 받지 않는다."""
  data = dict(pairs)
  if len(data) != len(pairs):
    raise ValueError('중복 키')
  return data


def read_summary_file(path: Path) -> Any:
  """요약 파일을 읽는다. 심볼릭 링크(파일 자체만)·일반 파일 아님·크기·깊이 초과·중복 키면 OSError·ValueError·RecursionError."""
  fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)  # NONBLOCK: FIFO에서 기다리지 않는다
  try:
    if not stat.S_ISREG(os.fstat(fd).st_mode):
      raise ValueError('일반 파일이 아님')
    with os.fdopen(fd, 'rb', closefd=False) as file:
      raw = file.read(SUMMARY_BYTES_MAX + 1)
  finally:
    os.close(fd)
  if len(raw) > SUMMARY_BYTES_MAX:
    raise ValueError('크기 상한 초과')
  data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_keys)
  level = [data]
  for _ in range(SUMMARY_DEPTH_MAX):
    level = [x for v in level if isinstance(v, (dict, list)) for x in (v.values() if isinstance(v, dict) else v)]
  if any(isinstance(v, (dict, list)) for v in level):
    raise ValueError('깊이 상한 초과')
  return data


def load_round_file(path: Path, stem: str, has_manifest: bool, manifest_keys: set[str], titles: dict[int, str],
                    note: Callable[..., None], read: Callable[[Path], Any] = read_dates_file, cased: bool = False,
                    ) -> tuple[dict[str, list[dict[str, Any]]], dict[int, list[dict[str, Any]]]]:
  """모니터 회차의 표시용 파일(<stem>.dates.json·<stem>.summary.json, schema 1)을 읽는다. (사건 key → 행 목록, 항목 번호 → 행 목록).
  행 목록은 cased(요약 파일)일 때만 둘 이상일 수 있다: 같은 key·번호라도 case가 다른 행(같은 기관의 다른 사고).

  manifest 파일(<stem>.events.json)이 있는 회차는 events(domain·subject·event_type·period, manifest와 같은 key 규칙)로
  맞추고(key로 잇지 못하면 쓰지 않음), 없는 옛 회차는 items(보고 본문 항목 번호 + 표지 뺀 제목 앞부분 12자
  이상)로 맞춘다. 한 파일에 둘 다 있으면 manifest 파일 유무로 하나만 쓴다. 없거나 읽지 못하면 빈 값이다(게시 계속).
  문제는 note(problem, key)로 알린다(날짜 note_dates · 요약 note_summary). titles는 보고 항목 번호 → 표지 뺀 제목."""
  try:
    data = read(path)
  except FileNotFoundError:
    note('missing')
    return {}, {}
  except (OSError, ValueError, RecursionError):
    data = None
  if not (isinstance(data, dict) and data.get('schema') == ROUND_SCHEMA and data.get('stem') == stem):
    note('unreadable')  # JSON·schema·stem 형식
    return {}, {}
  use = 'events' if has_manifest else 'items'
  items_ignored = has_manifest and data.get('items') is not None
  if items_ignored:
    note('items_ignored')
  if not has_manifest and data.get('events'):  # manifest가 없으면 사건 key로 맞출 항목이 없다
    note('events_ignored')
  rows = data.get(use)
  if not isinstance(rows, list):
    if rows is not None or not items_ignored:
      note('unreadable')  # 쓸 목록(events·items)이 없거나 형식 오류
    return {}, {}
  by_key: dict[str, list[dict[str, Any]]] = {}
  by_index: dict[int, list[dict[str, Any]]] = {}
  seen: set[tuple[Any, str]] = set()
  for row in rows:
    # 같은 행인지는 key·번호와 case로 가른다. case 형식은 load_summaries가 본다(repr: 목록 같은 값도 해시 가능하게)
    case = repr(row.get('case')) if cased and isinstance(row, dict) else ''
    if use == 'events':
      key = event_key(row) if isinstance(row, dict) else None
      if key is None or key not in manifest_keys:
        note('unmatched_key', key or str(row)[:120])
      elif (key, case) in seen:  # 앞의 것을 쓴다
        note('duplicate', key)
      else:
        seen.add((key, case))
        by_key.setdefault(key, []).append(row)
      continue
    index = row.get('item') if isinstance(row, dict) else None
    prefix = row.get('title_prefix') if isinstance(row, dict) else None
    prefix_key = title_text(ITEM_TAG_RE.sub('', title_text(prefix))) if isinstance(prefix, str) else ''
    if not isinstance(index, int) or isinstance(index, bool) or index not in titles:
      problem = 'item_not_found'
    elif len(prefix_key) < DATE_ITEM_PREFIX_MIN:
      problem = 'item_prefix_short'
    elif not title_text(titles[index]).startswith(prefix_key):
      problem = 'item_title_mismatch'
    elif (index, case) in seen:  # 앞의 것을 쓴다
      note('duplicate', f'{index}번')
      continue
    else:
      seen.add((index, case))
      by_index.setdefault(index, []).append(row)
      continue
    note(problem, f'{index}번 · {str(prefix)[:40]}')
  return by_key, by_index


def note_dates(report: 'Report', stem: str, problem: str, key: str = '') -> None:
  """날짜 파일 문제. 파일 없음·읽기 실패·key 불일치 등은 dates_review에만, items 대조 실패는 경고에도 남긴다."""
  report.dates_review.append({'report': stem, 'problem': problem, **({'key': key} if key else {})})
  if problem in DATE_ITEM_PROBLEMS:
    report.warn(f'날짜 파일 items를 쓰지 않음({DATE_ITEM_PROBLEMS[problem]}): {stem}' + (f' {key}' if key else ''))


# 사고 요약 칸(형식 예시: fixtures/incident-summary). 이름·순서는 고정이다.
# 대응·확인 한계 칸을 빼고 5칸, 맨 위에 요약 한 줄(summary). 기존 데이터의 두 칸은 읽고 버린다
SUMMARY_SLOTS = {'target': '대상', 'scale': '규모', 'damage': '피해 내용', 'path': '경로·주체', 'regulator': '당국 조치'}
SUMMARY_DROPPED_SLOTS = frozenset({'response', 'limits'})
SUMMARY_LINE_MAX = 80   # 줄당 글자 수. 넘으면 자르지 않고 그 사건을 지금 문장으로 되돌린다
SUMMARY_BRIEF_MAX = 100  # 요약 한 줄(summary) 글자 수(공백 포함). 넘으면 그 카드를 지금 문장으로
SUMMARY_LINES_MAX = 3   # 칸당 줄 수
SUMMARY_NEWS_MAX = 3    # 후속 보도 새 내용(news) 줄 수
SUMMARY_ROW_KEYS = frozenset({'domain', 'subject', 'event_type', 'period', 'item', 'title_prefix', 'slots',
                              'news', 'case', 'case_title', 'summary'})
# 같은 기관 안에서 사고를 가르는 구분자(case). 짧은 영문 slug(예: 2026-11-mid)
CASE_RE = re.compile(r'[a-z0-9]+(?:-[a-z0-9]+)*')
CASE_MAX = 40
# 값 없음은 '공개되지 않음'·'확인 안 됨'만 쓰고, 채우지 못한 과거 칸은 뺀다. 그 밖의 자리 채움 글은 받지 않는다
SUMMARY_PLACEHOLDER_RE = re.compile(
  r'(?:[-–—]+|n/?a|null|none|(?:기록|정보|내용|자료|(?:해당|특이)(?:\s*사항)?|알\s*수)?\s*없음|미상|불명|모름|미공개|비공개|미확인'
  r'|(?:확인되지|알려지지)\s*않음|확인\s*안됨)\.?', re.I)
# 발송·파일 흔적: 회차 이름, 파이프라인 폴더·파일 이름. 링크는 줄에 쓰지 않는다(출처는 보고 본문의 출처가 맡는다)
SUMMARY_INTERNAL_RE = re.compile(
  r'\d{4}-\d{2}-\d{2}_\d{4}|(?<![a-z0-9])(?:output|receipts|reference|history)/|\.(?:json|md|db)(?![a-z0-9])|://'
  r'|(?<![a-z0-9])www\.', re.I)
SUMMARY_PROBLEMS = {  # 요약을 쓰지 않은 사유 → 경고에 적는 이름. 그 사건(파일 전체면 그 회차)만 지금 문장으로 싣는다
  'unreadable': '파일 형식 오류',
  'unmatched_key': '보고에 없는 사건 key',
  'duplicate': '같은 사건·항목이 두 번',
  'ambiguous_key': '한 보고의 여러 항목이 같은 사건 key',
  'unconfirmed_match': '원문 URL로 확정되지 않은 사건',
  'events_ignored': 'manifest 없는 회차라 events를 쓰지 않음',
  **DATE_ITEM_PROBLEMS,
  'bad_slots': '칸 형식 오류',
  'unknown_slot': '모르는 칸',
  'no_slots': '적은 칸이 없음',
  'long_line': f'줄이 {SUMMARY_LINE_MAX}자 초과',
  'many_lines': f'칸이 {SUMMARY_LINES_MAX}줄 초과',
  'placeholder': '값 없음 표현이 정해진 말이 아님',
  'forbidden_line': '싣지 않는 문자열',
  'partial_slot': '기준 데이터 사실 일부에만 slot',
  'bad_news': 'news 형식 오류',
  'many_news': f'news가 {SUMMARY_NEWS_MAX}줄 초과',
  'bad_case': 'case·case_title 형식 오류',
  'follow_slots': '기준 데이터가 있는 사건의 후속 기록에 칸, news만 씀',
  'bad_summary': 'summary 형식 오류',
  'long_summary': f'summary가 {SUMMARY_BRIEF_MAX}자 초과',
}


def note_summary(report: 'Report', stem: str, problem: str, key: str = '') -> None:
  """요약 파일·slot 문제. 조용히 넘기지 않도록 파일 없음·무시한 키 말고는 경고로도 남긴다(참고 경고, 게시 계속)."""
  # 줄바꿈이 남으면 경고 문장이 참고 목록과 맞지 않아 live를 막고, 깨진 문자가 남으면 보고를 쓰다 내보내기가 실패한다
  key = ' '.join(key.split()).encode('utf-8', 'replace').decode('utf-8')
  report.summary_review.append({'report': stem, 'problem': problem, **({'key': key} if key else {})})
  if problem in SUMMARY_PROBLEMS:
    report.warn(f'사고 요약 7칸을 쓰지 않음({SUMMARY_PROBLEMS[problem]}): {stem}' + (f' {key}' if key else ''))


# 줄에 받지 않는 보이지 않는 글자: 제어·서식(폭 없는 문자, 방향 제어)·깨진 문자·줄 구분(유니코드 분류)과 분류가 다른 채움 문자
SUMMARY_HIDDEN_CATEGORIES = ('Cc', 'Cf', 'Cs', 'Zl', 'Zp')
SUMMARY_HIDDEN_RE = re.compile(
  '[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u3164\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]')


def forbidden_line(line: str, rules: 'Rules') -> bool:
  """싣지 않는 문자열(내부 흔적·발송 정보·링크·차단 도메인·확인 중 보도·게시 전 검사 금지 문자열)이 있는 줄인지."""
  return bool(internal_trace(line) or SUMMARY_INTERNAL_RE.search(line) or rules.unconfirmed.search(line)
              or any(d in line.lower() for d in rules.blocked)
              or any(re.search(rx, line, flags) for _, rx, flags in GATE_SPECIFIC + GATE_GENERAL))


def line_problem(raw: Any, rules: 'Rules', bad: str = 'bad_slots', limit: int = SUMMARY_LINE_MAX) -> str:
  """줄 하나의 검사(칸 줄·news·case_title·summary 공통). 문제 이름 또는 ''. 형식(빈 줄·문자열 아님·보이지 않는 글자)은 bad 이름으로."""
  # 앞뒤 공백을 떼기 전 원래 글자로 본다(strip이 앞뒤 줄바꿈·탭을 지운다)
  if not isinstance(raw, str) or not raw.strip() or any(
      unicodedata.category(c) in SUMMARY_HIDDEN_CATEGORIES or SUMMARY_HIDDEN_RE.match(c) for c in raw):
    return bad
  line = raw.strip()
  if len(line) > limit:
    return 'long_line'
  forms = (line, unicodedata.normalize('NFKC', line))  # 전각 등으로 바꿔 쓴 글자도 검사한다. 싣는 글은 원래 표기 그대로다
  if any(SUMMARY_PLACEHOLDER_RE.fullmatch(form) for form in forms):
    return 'placeholder'
  if any(forbidden_line(form, rules) for form in forms):
    return 'forbidden_line'
  return ''


def brief_problem(raw: Any, rules: 'Rules') -> str:
  """요약 한 줄(summary)의 검사. 줄 규칙은 칸 줄과 같고 길이만 100자."""
  problem = line_problem(raw, rules, 'bad_summary', SUMMARY_BRIEF_MAX)
  return 'long_summary' if problem == 'long_line' else problem


def slot_rows(slots: Any, rules: 'Rules') -> tuple[list[dict[str, str]], str]:
  """칸(칸 이름 → 줄 목록)을 공개 facts 행으로 바꾼다. (행, 문제 이름). 문제가 있으면 행은 비고 그 사건은 지금 문장으로 싣는다.

  행은 칸마다 하나, 정해진 순서이고 줄은 '\n'으로 잇는다. 빈 칸은 행이 없다(화면에서 숨김). 뺀 칸(대응·확인 한계)은
  싣지 않으므로 형식·줄 검사도 하지 않는다(뺀 칸만 있으면 no_slots)."""
  if not isinstance(slots, dict) or not all(isinstance(v, list) and all(isinstance(x, str) and x.strip() for x in v)
                                            for k, v in slots.items() if k not in SUMMARY_DROPPED_SLOTS):
    return [], 'bad_slots'
  if not set(slots) <= set(SUMMARY_SLOTS) | SUMMARY_DROPPED_SLOTS:
    return [], 'unknown_slot'
  rows = []
  for name, label in SUMMARY_SLOTS.items():
    lines = slots.get(name, [])
    problem = next(filter(None, (line_problem(x, rules) for x in lines)), '')
    if problem:
      return [], problem
    if len(lines) > SUMMARY_LINES_MAX:
      return [], 'many_lines'
    if lines:
      rows.append({'label': label, 'text': '\n'.join(x.strip() for x in lines)})
  return rows, '' if rows else 'no_slots'


@dataclass
class SummaryRow:
  """검사를 통과한 요약 파일 행 하나. slots는 공개 facts 행, news는 그 보도에서 새로 나온 내용 0~3줄,
  summary는 그 보도의 요약 한 줄(첫 보도는 처음 알려진 내용, 후속은 새로 나온 내용, 없으면 빈 값)."""
  slots: list[dict[str, str]]
  news: list[str]
  case: str | None = None
  case_title: str | None = None
  summary: str = ''


def summary_row(row: dict[str, Any], rules: 'Rules', split: bool = False) -> tuple[SummaryRow | None, str]:
  """요약 파일 행의 slots·news·case·case_title을 검사한다. (행, 문제 이름). slots가 없는 행은 news만 쓰는 후속·같은 보도다.
  split: 같은 항목에 case가 있는 행이 있음. 그때는 case 없는 행(그 사건 key의 본 사고)도 case_title로 카드 제목을 쓸 수 있다."""
  slots, problem = slot_rows(row['slots'], rules) if 'slots' in row else ([], '')
  if problem:
    return None, problem
  news = row.get('news')
  if news is None:
    news = []
  elif not isinstance(news, list):
    return None, 'bad_news'
  problem = next(filter(None, (line_problem(x, rules, 'bad_news') for x in news)), '')
  if problem:
    return None, problem
  if len(news) > SUMMARY_NEWS_MAX:
    return None, 'many_news'
  case, title = row.get('case'), row.get('case_title')
  if case is None:
    if title is not None and not split:  # 나뉜 카드의 제목이라 나뉘지 않은 항목에서는 쓰지 않는다
      return None, 'bad_case'
  elif not isinstance(case, str) or len(case) > CASE_MAX or not CASE_RE.fullmatch(case):
    return None, 'bad_case'
  if title is not None:
    problem = line_problem(title, rules, 'bad_case')
    if problem:
      return None, problem
  brief = row.get('summary')
  problem = brief_problem(brief, rules) if 'summary' in row else ''  # 키가 없으면 요약 전, 있으면 null도 형식 오류
  if problem:
    return None, problem
  return SummaryRow(slots, [x.strip() for x in news], case, title.strip() if title is not None else None,
                    brief.strip() if 'summary' in row else ''), ''


def load_summaries(path: Path, entries: list[Entry], has_manifest: bool, manifest_keys: set[str], titles: dict[int, str],
                   rules: 'Rules', report: 'Report') -> None:
  """모니터 회차의 요약 파일(<stem>.summary.json)을 항목에 붙인다(entry.summary_rows). 날짜 파일과 같은 방식으로 맞추되, 어느
  항목의 요약인지 하나로 정해지지 않으면(같은 key·번호가 두 번, 원문 URL로 확정되지 않은 사건) 쓰지 않는다. 여러 기관
  사건을 한 항목에 묶은 경우(joint_events)는 그 항목에 붙은 사건의 행을 쓴다.
  한 항목의 행이 여럿(case가 다름)이면 하나라도 틀릴 때 그 항목의 행을 모두 쓰지 않는다(나누지 않고 지금 문장)."""
  stem = entries[0].stem
  note = partial(note_summary, report, stem)
  by_key, by_index = load_round_file(path, stem, has_manifest, manifest_keys, titles, note, read_summary_file, cased=True)
  twice = {x.get('key') for x in report.summary_review if x.get('report') == stem and x['problem'] == 'duplicate'}
  wheres = Counter(event_key(e.event) or f'{e.index}번' for e in entries)
  for entry in entries:
    key = event_key(entry.event)
    where = key or f'{entry.index}번'
    rows = by_key.get(key) if key else by_index.get(entry.index)
    if not rows or where in twice:
      continue
    parsed: list[tuple[SummaryRow | None, str]] = []
    if wheres[where] > 1:
      problem = 'ambiguous_key'
    elif key and not entry.event_confirmed and entry.event not in entry.joint_events:  # 여러 기관 항목은 붙은 사건의 행을 쓴다
      problem = 'unconfirmed_match'
    else:
      split = any(row.get('case') is not None for row in rows)
      parsed = [summary_row(row, rules, split) for row in rows]
      problem = next((p for _, p in parsed if p), '')
    if problem:
      note(problem, where)
    else:
      entry.summary_rows = [r for r, _ in parsed if r]
    unknown = sorted({k for row in rows for k in row} - SUMMARY_ROW_KEYS)
    if unknown:  # 칸 밖의 모르는 키: 읽지도 싣지도 않는다
      note('unknown_key', f'{where} · {"·".join(unknown)[:80]}')


def registry_slot_rows(event: dict[str, Any], rules: 'Rules') -> tuple[list[dict[str, str]], str, str]:
  """기준 데이터 사건의 facts[].slot을 칸 행으로, 사건의 summary(첫 보도 사실 요약 한 줄)와 함께.
  (행, 요약, 문제 이름). slot이 하나도 없으면(아직 옮기지 않음) 행이 없고 summary도 쓰지 않는다. 그때 summary만 있으면
  no_slots로 알린다(요약을 먼저 쓰고 칸을 잊은 경우가 말없이 지금 문장이 되지 않게)."""
  facts = [f for f in event.get('facts', []) if f['value'].strip()]
  if not any('slot' in f for f in facts):
    return [], '', 'no_slots' if 'summary' in event else ''
  slots: dict[str, list[str]] = {}
  for fact in facts:
    if not isinstance(fact.get('slot'), str):
      return [], '', 'partial_slot'
    slots.setdefault(fact['slot'], []).append(fact['value'])
  brief = event.get('summary')
  problem = brief_problem(brief, rules) if 'summary' in event else ''  # 키가 없으면 요약 전, 있으면 null도 형식 오류
  if problem:
    return [], '', problem
  rows, problem = slot_rows(slots, rules)
  return rows, brief.strip() if 'summary' in event and rows else '', problem


def apply_summaries(ordered: list['Kept'], report: Report) -> None:
  """사건 카드 하나를 7칸 또는 지금 문장으로 정한다. 글이 있는 기록이 모두 요약을 가질 때만 7칸이다(한 카드 안에서 섞지 않는다).

  후속 보도 형식: 메인이 기준 데이터인 카드의 모니터 기록은 7칸 없이 news(새로 나온 내용)만 쓴다.
  요약 행이 있으면(news가 비어도 = 같은 보도) 요약을 가진 것이고, 칸을 적었으면 경고하고 쓰지 않는다. 기준 데이터가 없는
  카드는 기록마다 7칸이 있어야 한다(최신 기록의 7칸이 메인). 공개 news는 7칸 카드의 기록마다 배열(기준 데이터는 빈 배열),
  지금 문장 카드는 null이다(화면이 카드 형식을 이것으로 안다)."""
  registry_main = ordered[0].origin == 'registry'
  for item in ordered:
    if registry_main and item.origin == 'monitor' and item.slots:
      note_summary(report, item.stem or '', 'follow_slots', item.event_key or item.out['id'])
      item.slots = []

  def summarized(k: 'Kept') -> bool:
    return k.news is not None if registry_main and k.origin == 'monitor' else bool(k.slots)

  plain = [k for k in ordered if not summarized(k) and (k.out['summary'] or k.out['impact'] or k.out['facts'])]
  migrated = any(summarized(k) for k in ordered)
  title = ordered[0].out['title'][:160]
  if plain or not migrated:
    report.counts['incident_cases_summary:지금 문장'] += 1
    # 요약 행만 있고 칸이 없는 기록(기준 데이터 없는 카드의 news만 쓴 행)도 쓰는 쪽이 보게 남긴다
    if migrated or any(k.news is not None for k in ordered):
      report.summary_review.append({'problem': 'mixed', 'key': title, 'plain': [k.out['id'] for k in plain]})
    # 나뉜 기록의 원래 문장에는 다른 사고가 함께 들어 있어, 되돌릴 때는 싣지 않고 제목(case_title)·출처만 둔다
    for item in ordered:
      if item.split:
        item.out.update(summary='', impact='')
    return
  report.counts['incident_cases_summary:7칸'] += 1
  for item in ordered:
    # summary: 그 기록의 요약 한 줄(없으면 빈 값). 메인 카드의 요약은 화면이 고른다(기준 데이터, 없으면 가장 이른 보도)
    item.out.update(summary=item.brief, impact='', facts=item.slots, news=item.news or [])
    # 표지가 '후속'인데 새 내용(news·요약 한 줄)이 없는 기록: 화면에는 제목·매체만(같은 보도) 보이고, 쓰는 쪽이 빠뜨렸는지 볼 수 있게 남긴다
    if item is not ordered[0] and item.origin == 'monitor' and item.out['follow_up'] and not item.news and not item.brief:
      report.summary_review.append({'report': item.stem or '', 'problem': 'no_news', 'key': item.event_key or item.out['id']})
  main = ordered[0]
  need = {'대상', '당국 조치'} if is_sanction(main.out) or main.out['type'] in REGULATION_TYPES else \
    {'대상', '규모', '피해 내용', '경로·주체'} - ({'규모'} if main.out['type'] == OUTAGE_TYPE else set())
  empty = [label for label in SUMMARY_SLOTS.values() if label in need - {r['label'] for r in main.slots}]
  if empty:
    report.summary_review.append({'problem': 'missing_slots', 'key': title, 'slots': empty})


# 기준 데이터 갱신 후보(registry_stale)로 보는 manifest 사실 유형: 규모·유출 항목
STALE_FACT_TYPES = ('count', 'data_scope')


def stale_facts(entry: Entry) -> list[dict[str, str]]:
  """원문 URL로 확정된 manifest 사건의 규모·유출 항목 사실. 순서로만 붙은 사건은 다른 사건의 사실일 수 있어 쓰지 않는다."""
  if not entry.event or not entry.event_confirmed or not isinstance(entry.event.get('facts'), list):
    return []
  return [{'type': f['type'], 'value': f['value'].strip()[:200]} for f in entry.event['facts']
          if isinstance(f, dict) and f.get('type') in STALE_FACT_TYPES
          and isinstance(f.get('value'), str) and f['value'].strip()]


def is_sanction(out: dict[str, Any]) -> bool:
  """제재·조치 기록: 사건 key의 domain이 regulation. 화면(IncidentExplorer isSanction)과 같은 공개 값 기준이다.
  shortcut: manifest 없는 모니터 보고(key 없음)는 제목으로 제재여도 사고 기록으로 본다. 그런 보고가 줄기에 묶이면 key 대신 공개 필드를 더한다."""
  return (out.get('event_key') or '').startswith('regulation|')


def card_order(items: list['Kept']) -> list['Kept']:
  """사건 카드에 실을 순서: [메인, 나머지 최근 순].
  메인은 기준 데이터 사건 기록(최신 사실)이고, 없으면 가장 최근 보고다. 사고 기록이 있으면 제재·조치는 메인이 되지 않는다.
  화면은 메인 다음 사고 기록 1건과 제재·조치를 펼치고 나머지를 '이전 기록'으로 접는다(삭제하지 않는다)."""
  main = max(items, key=lambda k: (not is_sanction(k.out), k.origin == 'registry', k.when, k.order))
  rest = sorted((k for k in items if k is not main), key=lambda k: (k.when, k.order), reverse=True)
  return [main, *rest]


# 규모·유출 항목 사실의 수량 표기(1만2000명, 12,000명, 3천만 원, 50억 달러, 10개 등): (숫자·천만억조, 단위)
QUANTITY_RE = re.compile(r'(\d[\d,.]*(?:\s*[천만억조](?:\s*\d[\d,.]*)?)*)\s*(명|건|개(?!월)|곳|원|달러)?')
KOREAN_MULTIPLIERS = {'만': 10**4, '억': 10**8, '조': 10**12}


def korean_number(text: str) -> float:
  """'1억2000만'·'3천만'·'1만2000'·'12,000'을 수로 바꾼다."""
  total, group, num = 0.0, 0.0, 0.0
  for token in re.findall(r'\d+(?:\.\d+)?|[천만억조]', text.replace(',', '')):
    if token == '천':
      group, num = group + num * 1000, 0.0
    elif token in KOREAN_MULTIPLIERS:
      total, group, num = total + (group + num) * KOREAN_MULTIPLIERS[token], 0.0, 0.0
    else:
      num = float(token)
  return total + group + num


def quantity_matches(text: str) -> list[re.Match[str]]:
  """수량 표기만(단위도 천·만·억·조도 없는 숫자, 곧 날짜·시각 등은 뺀다)."""
  return [m for m in QUANTITY_RE.finditer(text) if m.group(2) or re.search('[천만억조]', m.group(1))]


def quantities(text: str) -> set[tuple[float, str]]:
  """수량 표기를 (값, 단위)로 모은다. 표기가 달라도(1만2000명·12,000명) 같은 값이면 같다."""
  return {(korean_number(m.group(1)), m.group(2) or '') for m in quantity_matches(text)}


# 수량 앞 낱말 중 대상이 아닌 군말
QUANTITY_FILLERS = frozenset({'총', '약', '누적', '기존', '최소', '최대', '모두', '추가', '공지', '등'})


def quantity_subjects(text: str) -> set[str]:
  """수량 바로 앞 한글 낱말(대상: 고객·임직원 등). 군말과 수가 붙은 낱말(2000명에서)은 뺀다."""
  words = set()
  for m in quantity_matches(text):
    tokens = re.findall(r'[^\s·,(/]+', text[:m.start()])
    if tokens and re.fullmatch(r'[가-힣]+', tokens[-1]) and tokens[-1] not in QUANTITY_FILLERS:
      words.add(tokens[-1])
  return words


def compact(text: str) -> str:
  return re.sub(r'\s', '', text)


def scope_items(text: str) -> set[str]:
  """유출 항목 글의 항목 이름: 가운뎃점·쉼표·빗금·'및'으로 나눈 조각에서 '등'·괄호·'포함' 앞까지. 수가 든 조각과
  긴 설명 구절은 뺀다(수량은 quantities로 따로 본다)."""
  names = {compact(re.split(r'\s+등|\(|\s+포함', part, maxsplit=1)[0]) for part in re.split(r'[·,/]|\s및\s', text)}
  return {n for n in names if n and len(n) <= 10 and not re.search(r'\d', n)}


def fact_unreflected(fact: dict[str, str], known_qty: set[tuple[float, str]], known_text: str, later: bool) -> bool:
  """모니터 사실이 기준 데이터 제목·사실 글에 반영되지 않았는지. 수량(값·단위)과 그 대상 낱말, 유출 항목이면 항목 이름까지
  모두 있어야 반영된 것이다(같은 200명이어도 임직원과 협력업체 직원은 다르다). 수량도 항목 이름도 없는 글은 같은 글이
  이미 있으면 반영, 없으면 대조일보다 뒷날 보고일 때만 넣는다."""
  value = fact['value']
  qty = quantities(value)
  items = scope_items(value) if fact['type'] == 'data_scope' else set()
  if not qty and not items:
    return later and compact(value) not in known_text
  words = set(re.findall(r'[가-힣]+', known_text))
  return bool(qty - known_qty) or bool(quantity_subjects(value) - words) or any(n not in known_text for n in items)


def note_registry_stale(ordered: list['Kept'], report: Report) -> None:
  """기준 데이터 카드가 메인인 사건에서, 원문 대조일(없으면 공개일·공개 월) 당일 이후 모니터 보고의 규모·유출 항목 사실이
  기준 데이터에 반영되지 않았으면(fact_unreflected) 갱신 후보로 남긴다. 대조일이 날짜 단위라 같은 날 보고의 반영 여부를
  시각으로 가를 수 없어 내용(수량·항목 이름)으로 본다. 뒷날은 기준일이 월만 있으면 뒷달이다."""
  main = ordered[0]
  if main.origin != 'registry':
    return
  since = main.out['source_checked_at'] or date_part(main.when)
  registry_text = ' '.join([main.out['title'], *(f['text'] for f in main.out['facts'])])
  known_qty, known_text = quantities(registry_text), compact(registry_text)
  for item in ordered[1:]:
    day = date_part(item.when)
    if item.origin != 'monitor' or day < since:
      continue
    later = day[:len(since)] > since
    stale = [f for f in item.key_facts if fact_unreflected(f, known_qty, known_text, later)]
    if stale:
      report.registry_stale.append({
        'case': main.out['title'][:160], 'event_key': main.out['event_key'], 'registry_since': since,
        'report': item.stem, 'reported_at': item.when, 'title': item.out['title'][:160], 'facts': stale,
      })


@dataclass
class Kept:
  """공개 기준을 통과한 항목(모니터 보고 1건 또는 기준 데이터 사건 1건)."""
  origin: str              # monitor · registry
  when: str                # 시점: 모니터는 보고 시각(ISO), 기준 데이터는 공개일(없으면 key의 최초 공개 월)
  order: tuple[Any, ...]
  out: dict[str, Any]      # 공개 항목
  event_key: str | None
  subject: str | None
  domain: str | None
  event_type: str | None
  url_keys: set[str]
  related_keys: list[str] = field(default_factory=list)
  sector_label: str | None = None
  scope: str | None = None
  stem: str | None = None                                  # 모니터: 보고 파일 이름
  report_stems: list[str] = field(default_factory=list)    # 기준 데이터: 이 사건을 다룬 모니터 보고(연결에만 쓰고 공개하지 않음)
  confirmed: bool = True   # 모니터: manifest 사건이 원문 URL로 확정됐는지. False면 key·subject를 범위 판정에 쓰지 않는다
  own_url_keys: set[str] = field(default_factory=set)  # 모니터: 같은 보고의 다른 항목이 인용하지 않은 원문 URL(범위 판정용)
  key_facts: list[dict[str, str]] = field(default_factory=list)  # 모니터: 확정된 manifest 사건의 규모·유출 항목 사실(registry_stale 전용, 공개하지 않음)
  first_reported: str | None = None     # 이 기록의 첫 보도일·매체(사건에서 가장 이른 값만 공개한다)
  first_reported_by: str | None = None
  slots: list[dict[str, str]] = field(default_factory=list)  # 요약 칸 행. 비면 지금 문장(apply_summaries가 카드 단위로 정한다)
  brief: str = ''                # 요약 한 줄(모니터는 요약 행의 summary, 기준 데이터는 사건의 summary)
  news: list[str] | None = None  # 모니터: 요약 행의 news(행이 없으면 None). 기준 데이터는 None
  case: str | None = None        # 모니터: 요약 행의 case(같은 기관의 다른 사고). 묶음 key는 event_key + case
  split: bool = False            # 모니터: 한 항목이 case로 나뉜 기록(원래 문장에 두 사고가 함께 들어 있다)
  # 모니터: joint_events의 subject(범위 판정용, 공개하지 않음). 판정 값이 있는 항목은 대표 사건을 뺀 나머지
  joint_subjects: list[str] = field(default_factory=list)
  by_title: bool = False   # 모니터: 같은 URL을 공유하는 다른 기관 사건 중 제목의 기관 이름으로 확정됨. 같은 보고의 다른 항목과 공유한 URL로는 다른 사건과 줄기를 묶지 않는다
  # 모니터 판정 값. 없으면 낱말 규칙으로 판정한다
  judged_scope: str | None = None
  judged_sector: str | None = None
  event_urls: set[str] = field(default_factory=set)  # 판정 값이 있는 항목의 대표 사건 URL(기준 데이터 범위 확인용)

  @property
  def scope_key(self) -> str | None:
    return self.event_key if self.confirmed else None

  @property
  def scope_subject(self) -> str | None:
    return self.subject if self.confirmed else None

  @property
  def evidence_subject(self) -> str | None:
    """국내 근거·검토 보고에 쓰는 기관 글: 확정된 subject, 없으면 기관마다 판정을 통과한 joint_subjects를 이은 것."""
    return self.scope_subject or ' '.join(self.joint_subjects) or None


def source_out(public: list[dict[str, str]]) -> list[dict[str, str]]:
  return [{'name': s['name'], 'url': s['url'], 'kind': s['kind'], 'label': KIND_LABELS[s['kind']]} for s in public]


def listed_entries(entries: list[Entry], rule: dict[str, Any]) -> tuple[list[Entry], bool, str]:
  """보고 단위 목록(제외·판정)의 항목이 가리키는 보고 항목. (그 번호의 항목들, 모두 제목 앞부분이 맞는지, 제목이 맞는 다른 번호 안내)."""
  key = title_text(rule['title_prefix'])
  at = [e for e in entries if e.index == rule['index']]
  elsewhere = sorted({e.index for e in entries if e.index != rule['index'] and title_text(e.title).startswith(key)})
  hint = f' (목록 제목은 {"·".join(map(str, elsewhere))}번 항목과 맞음)' if elsewhere else ''
  return at, all(title_text(e.title).startswith(key) for e in at), hint


def apply_judgments(entries: list[Entry], events: list[dict[str, Any]], has_manifest: bool, cited: Counter,
                    rules: Rules, report: Report) -> None:
  """보고 단위 판정 목록(rules.json report_judgments, 사람이 확정한 값)을 회차의 항목에 붙인다. 이미 붙은 판정 값보다 먼저다.

  번호·제목 앞부분이 맞고 붙일 사건이 하나로 정해질 때만 적용한다. event_key가 있으면 manifest에 그 key가 정확히 하나이고 그
  사건 URL이 이 항목만 인용한 URL과 겹쳐야 하고(다른 항목의 key를 잘못 적으면 공유 URL만 겹친다), 없으면 이미 사건 하나로 확정된
  항목이거나 manifest가 없는 회차여야 한다. 어긋나면 적용하지 않고 차단 경고를 남긴다: 이미 알린 누락 의심이라 다시 빠져도 경보가
  오지 않으므로 차단 경고로 사람이 보게 한다."""
  stem = entries[0].stem
  for (target, index), rule in rules.report_judgments.items():
    if target != stem:
      continue
    at, matched, hint = listed_entries(entries, rule)
    key = rule.get('event_key')
    same = [e for e in events if event_key(e) == key] if key else []
    problem, event = '', None
    if not at:
      problem = f'번호가 보고에 없음{hint}'
    elif not matched or len(at) > 1:
      problem = f'제목이 다름{hint}'
    elif key and len(same) != 1:
      problem = f'event_key가 manifest에 {len(same)}개'
    elif key:
      own = {u for u in url_keys_of(u for _, u in at[0].sources) if cited[u] == 1}
      event = same[0]
      if not own & url_keys_of(event.get('urls', [])):
        problem = 'event_key 사건이 이 항목만 인용한 원문과 겹치지 않음'
    elif not has_manifest:
      event = {}
    elif at[0].event and at[0].event_confirmed and not at[0].joint_events:
      event = at[0].event
    else:
      problem = '이어진 사건이 하나로 확정되지 않음'
    if problem:
      where = f'{stem} {index}번 · {rule["title_prefix"][:40]}'
      report.warn(f'보고 단위 판정 목록을 적용하지 않음({problem}): {where}')
      report.note_judgment('판정 목록 적용 실패', rule['title_prefix'], problem, stem)
    else:
      entry = at[0]
      entry.event = {**event, 'scope': rule['scope'], 'sector': rule['sector']}
      entry.joint_events, entry.judged = [], 'list'
      if key:
        entry.event_confirmed = entry.title_confirmed = True
    for item in report.report_judgments:
      if (item['report'], item['index']) == (target, index):
        item['status'] = 'mismatch' if problem else 'applied'


def note_word_rules(entry: Entry, rules: Rules, report: Report) -> None:
  """모니터 판정으로 실은 항목을 낱말 규칙과 견줘 다른 점을 판정 차이에 남긴다(공개는 바꾸지 않는다). 비금융을 금융으로 잘못
  적은 항목은 빠지지 않고 실리므로 누락 경보로는 보이지 않는다. 사람이 값을 정한 판정 목록 항목은 보지 않는다."""
  for event in entry.joint_events or [entry.event]:
    subject = event_slug(event['subject'])
    if why := rules.scope_exclusion([], rules.sector(subject, entry.title), subject, entry.title):
      entry.notes.append(('지금 낱말 규칙이라면 뺐을 항목', f'{subject} · {why.removeprefix(WORD_PREFIX)}'))
    if name := rules.near_excluded_subject(subject, entry.title):
      entry.notes.append(('제외 목록 이름이 제목·subject에 들어 있음', f'{subject} · {name}'))
    domestic = rules.domestic_evidence(subject, entry.title)[0]
    if event['scope'] == '해외 금융' and domestic:
      entry.notes.append(('국내 목록 이름인데 해외', f'{subject} · {"·".join(domestic)}'))
    elif event['scope'] == SCOPE_DOMESTIC and not domestic and (mark := rules.foreign_title.search(entry.title)):
      entry.notes.append(('해외 표지인데 국내', f'{subject} · {mark.group(0)}'))


def report_exclusions_for(stem: str, entries: list[Entry], rules: Rules, report: Report) -> dict[int, dict[str, Any]]:
  """발송된 보고 하나에서 보고 단위 제외 목록(rules.json report_exclusions)에 걸린 항목 번호 → 목록 항목.

  번호와 제목 앞부분이 함께 맞을 때만 뺀다. 번호는 있는데 제목이 다르거나 그 번호가 보고에 없으면 빼지 않고
  경고한다(보고가 바뀌어 엉뚱한 항목이 빠지지 않도록). 같은 제목이 다른 번호에 있으면 경고에 그 번호를 적는다.
  """
  drop: dict[int, dict[str, Any]] = {}
  for (target, index), rule in rules.report_exclusions.items():
    if target != stem:
      continue
    prefix = rule['title_prefix']
    at, matched, hint = listed_entries(entries, rule)
    if not at:
      status = 'index_not_found'
      report.warn(f'보고 단위 제외 목록의 번호가 보고에 없어 빼지 않음: {stem} {index}번 · {prefix[:40]}{hint}')
    elif not matched:
      status = 'title_mismatch'
      report.warn(f'보고 단위 제외 목록과 제목이 달라 빼지 않음: {stem} {index}번 · 목록 {prefix[:40]!r}'
                  f' · 보고 {at[0].title[:40]!r}{hint}')
    else:
      status = 'excluded'
      drop[index] = rule
    for item in report.report_exclusions:
      if (item['report'], item['index']) == (target, index):
        item['status'] = status
  return drop


def collect_monitor(incident_dir: Path, rules: Rules, report: Report, excluded_keys: dict[str, str],
                    refs: list['ScopeRef']) -> tuple[list[Kept], dict[str, str], dict[str, int]]:
  """발송된 정기 보고의 사건 항목을 판정한다. (통과 항목, 원문 URL → 링크 이름, 보고별 전체 항목 수)."""
  output_dir = incident_dir / 'output'
  receipts_dir = incident_dir / 'receipts'
  kept: list[Kept] = []
  names: dict[str, str] = {}
  sizes: dict[str, int] = {}
  if not output_dir.is_dir():
    report.warn('금융권 사고 출력 폴더가 없어 사고 항목을 비워 둔다.')
    return kept, names, sizes

  def bad_round(stem: str, why: str) -> bool:
    """시작 회차부터 판정 값을 쓰지 못한 회차를 판정 파일 이상으로 남긴다(회차마다 한 번 알림)."""
    started = bool(rules.judgment_from and stem >= rules.judgment_from)
    if started:
      report.judgment_files.append({'key': f'judgment-file|{stem}', 'report': stem, 'reason': why})
    return started

  for path in sorted(output_dir.glob('*.md')):
    if not REPORT_NAME_RE.match(path.name):
      report.counts['incident_files_skipped_nonregular'] += 1  # 테스트·이전 점검 파일
      continue
    report.counts['incident_reports'] += 1
    receipt, manifest_path = receipts_dir / f'{path.stem}.json', output_dir / f'{path.stem}.events.json'
    status = receipt_status(receipt)
    unread = status is None and receipt.exists()  # 영수증 파일이 깨짐: 발송됐는지 알 수 없어 사람이 본다
    try:
      text = path.read_text(encoding='utf-8')
    except OSError:
      report.counts['incident_reports_unreadable'] += 1
      if status == 'sent' or unread:
        bad_round(path.stem, '보고 본문을 읽지 못함')
      continue
    when, entries = parse_report(path.stem, text)
    if not entries:
      report.counts['incident_reports_without_items'] += 1  # 무소식·점검 미완료
      if status == 'sent' and (when is None or manifest_events(load_manifest(manifest_path)[0])):
        bad_round(path.stem, '보고 본문에서 항목을 읽지 못함')
      continue
    if status != 'sent':
      if unread:
        bad_round(path.stem, '영수증을 읽지 못함')
      for entry in entries:
        report.exclude('incident', 'report_not_sent', entry.title, path.stem)
      continue
    listed = report_exclusions_for(path.stem, entries, rules, report)
    sizes[path.stem] = len(entries)  # 제외된 항목도 센다(monitor_reports 연결은 항목이 하나뿐인 보고만)
    data, problem = load_manifest(manifest_path)
    events = manifest_events(data)
    cited = Counter(k for entry in entries for k in url_keys_of(u for _, u in entry.sources))
    if data.get('schema') != JUDGED_SCHEMA:
      problem = problem or f'판정 값 없음(schema {str(data.get("schema"))[:20]})'
    elif problem := judged_problem(data, entries):
      report.warn(f'판정 값을 쓰지 않고 지금 방식으로 처리({problem}): {path.stem}')
    if problem:
      match_events(entries, events, rules)
    else:
      attach_judged(entries, events)
      report.counts['incident_reports_judged'] += 1  # 모니터 판정 값을 쓴 회차
    unjudged = bool(problem) and bad_round(path.stem, problem)
    apply_judgments(entries, events, manifest_path.is_file(), cited, rules, report)
    for entry in entries:  # 대표 사건을 정한 뒤에 날짜·요약 파일을 맞춘다
      select_events(entry, rules, excluded_keys, refs)
    round_args = (manifest_path.is_file(), {k for k in map(event_key, events) if k}, {e.index: e.title for e in entries})
    dates, dated_items = load_round_file(output_dir / f'{path.stem}.dates.json', path.stem, *round_args,
                                         partial(note_dates, report, path.stem))
    load_summaries(output_dir / f'{path.stem}.summary.json', entries, *round_args, rules, report)
    for entry in entries:
      report.counts['incident_entries_seen'] += 1
      report.note_republished(rules, 'incident', entry.title, ((n, u) for n, u in entry.sources if is_http_url(u)))
      rule = listed.get(entry.index)
      if rule:  # 보고 단위 제외 목록: 이 보고의 이 항목만 뺀다(같은 사건의 기준 데이터 카드는 남는다)
        report.exclude('incident', REPORT_EXCLUSION_REASON, entry.title,
                       f'{path.stem} {entry.index}번 · {rule["reason"]} ({rule["decided"]} {rule["basis"]})', stem=path.stem)
        continue
      basis, reason, public = judge_entry(entry, rules, excluded_keys)
      if basis is not None and entry.judged == 'monitor':
        note_word_rules(entry, rules, report)
      if basis is not None or entry.lost:
        for why, detail in entry.notes:
          report.note_judgment(why, entry.title, detail, path.stem)
      if basis is None:
        key = event_key(entry.event)
        detail = f'{path.stem} · {key}' if reason in LISTED_REASONS and key else path.stem
        if entry.lost and reason == entry.lost[0]:
          detail = entry.lost[1]
        elif reason == 'sanction_word_no_official':
          detail = f'{JUDGED_PREFIX}사고로 적었으나 제재 낱말, 공식 원문 없음'
        elif reason == 'regulation_no_official':  # 싣지 않되 누락 의심으로 알린다
          written = bool(entry.event) and entry.event.get('domain') == 'regulation'
          detail = REGULATION_NO_OFFICIAL if written else \
            f'{JUDGED_PREFIX}제목 규칙(금융당국 주어·제재 낱말)으로 제재·조치이고 공식 원문 없음'
          if unjudged and not (written and entry.event_confirmed):
            detail = f'{JUDGED_PREFIX}판정 값 없음, {detail.removeprefix(JUDGED_PREFIX)}'
        report.exclude('incident', reason or 'unknown', entry.title, detail, stem=path.stem)
        if reason == 'blocked_domain':
          report.warn(f'차단 도메인 출처로 사고 항목 제외: {entry.title[:60]} ({path.stem})')
        continue
      for source in public:  # 공개 기준을 통과한 항목의 링크 이름만 기준 데이터 출처 이름으로 다시 쓴다
        if source['name'].strip():
          names.setdefault(url_key(source['url']), source['name'].strip())
      key = event_key(entry.event)
      # manifest 회차는 사건 key로, manifest 없는 회차는 항목 번호로 맞춘 날짜(load_round_file이 어느 한쪽만 채운다).
      # 원문 URL로 확정되지 않은 manifest 사건(순서·공유 URL로 붙음)은 다른 사건일 수 있어 그 날짜를 쓰지 않는다
      raw = ((dates.get(key) if key else dated_items.get(entry.index)) or [None])[0]
      if key and raw is not None and not entry.event_confirmed:
        report.dates_review.append({'report': path.stem, 'problem': 'unconfirmed_match', 'key': key})
        raw = None
      day = clean_dates(raw, report, path.stem, key or f'{entry.index}번')
      # 한 항목이 case 두 개 이상(같은 기관의 다른 사고)을 다루면 기록을 그 수만큼 만든다(출처는 같다)
      parts: list[SummaryRow | None] = list(entry.summary_rows) or [None]
      for part in parts:
        case = part.case if part else None
        # 날짜 파일은 사건 key 단위라 나뉜 사고 중 어느 쪽 날짜인지 모른다. 발생·인지·공지는 case 없는 행에만 붙이고
        # (없으면 어느 쪽에도 붙이지 않는다), 첫 보도는 두 사고를 함께 실은 그 보도의 값이라 모두에 둔다
        undated = len(parts) > 1 and case is not None
        if undated and any(day[k] for k in ('occurred', 'detected', 'disclosed')):
          report.dates_review.append({'report': path.stem, 'problem': 'split_case', 'key': f'{key or entry.index} · {case}'})
        kept.append(Kept(
          origin='monitor', when=entry.reported_at, order=(1, entry.stem, entry.index, case or ''), stem=entry.stem,
          first_reported=day['first_reported'], first_reported_by=day['first_reported_by'],
          out={
            'id': f'{entry.stem}-{entry.index}' + (f'-{case}' if case else ''),
            'origin': 'monitor',
            'tag': entry.tag,
            'title': part.case_title if part and part.case_title else entry.title,
            'summary': entry.summary,
            'impact': entry.impact,
            'facts': [],
            # 발생·인지·공지일은 그 회차 dates.json의 같은 key 사건 값만 쓴다. 없으면 비워 두고 추정하지 않는다.
            'occurred_at': None if undated else day['occurred'],
            'recognized_at': None if undated else day['detected'],
            'announced_at': None if undated else day['disclosed'],
            'basis': basis,
            'basis_label': BASIS_LABELS[basis],
            'verification': None,
            'source_checked_at': None,   # 원문 대조는 기준 데이터만. 모니터는 보고 당시 출처 열람
            'source_check_result': None,
            'event_key': key,
            'follow_up': entry.tag == '후속',
            # 관련 보도 덱의 날짜: 모니터 회차의 날만(보고 시각은 싣지 않는다)
            'reported_on': entry.reported_at[:10],
            'case': case,
            'news': None,  # 7칸 카드로 정해지면 apply_summaries가 배열로 바꾼다
            'sources': source_out(public),
          },
          event_key=key,
          subject=event_slug(entry.event.get('subject', '')) or None if entry.event else None,
          domain=entry.event.get('domain') if entry.event else None,
          event_type=entry.event.get('event_type') if entry.event else None,
          url_keys={url_key(s['url']) for s in public},
          confirmed=entry.event_confirmed,
          own_url_keys={url_key(s['url']) for s in public if cited[url_key(s['url'])] == 1},
          key_facts=stale_facts(entry),
          slots=part.slots if part else [],
          brief=part.summary if part else '',
          news=part.news if part else None,
          case=case,
          split=len(parts) > 1,
          joint_subjects=[event_slug(e.get('subject', '')) for e in entry.joint_events if not entry.judged or e is not entry.event],
          by_title=entry.title_confirmed,
          judged_scope=entry.scope,
          judged_sector=entry.event.get('sector') if entry.judged else None,
          event_urls=url_keys_of(entry.event.get('urls', [])) if entry.judged else set(),
        ))
  return kept, names, sizes


def report_stems_of(event: dict[str, Any]) -> list[str]:
  """기준 데이터 monitor_reports가 가리키는 모니터 보고 이름(연결에만 쓰고 공개하지 않음)."""
  reports = event.get('monitor_reports')
  if not isinstance(reports, list):
    return []
  return [m.group(1) for m in (MONITOR_REPORT_RE.match(r) for r in reports if isinstance(r, str)) if m]


def collect_registry(registry: Registry, rules: Rules, report: Report, names: dict[str, str]) -> list[Kept]:
  kept: list[Kept] = []
  for event in registry.events:
    title = event['title'].strip()
    report.note_republished(rules, 'registry', title, ((names.get(url_key(u)) or rules.source_name(u), u)
                                                       for u in event['urls'] if is_http_url(u)))
    basis, reason, public = judge_registry_event(event, rules, registry.excluded_keys, names)
    if basis is None:
      report.exclude('registry', reason or 'unknown', title, event['event_key'])
      if reason == 'blocked_domain':
        report.warn(f'차단 도메인 출처로 기준 데이터 사건 제외: {title[:60]}')
      elif reason == 'unknown_verification':
        report.warn(f'기준 데이터 verification 값을 몰라 제외: {event["verification"][:20]!r} · {title[:40]}')
      elif reason in ('excluded_non_official', 'not_incident'):
        report.warn(f'기준 데이터 events와 제외 목록에 같은 key가 있어 제외: {title[:60]}')
      continue
    if event['verification'] == '공식' and basis == 'media_multi':
      report.counts['registry_official_without_official_url'] += 1
      report.warn(f'기준 데이터는 공식이지만 당국·기관 원문 도메인을 찾지 못해 독립 보도로 표시: {title[:60]}')
    dates = clean_dates(event.get('dates'), report, '기준 데이터', event['event_key'])
    stems = report_stems_of(event)
    when = date_part(dates['disclosed']) or event['period']
    # 줄바꿈은 7칸의 줄 구분이라 지금 문장에는 남기지 않는다(화면에서는 원래 공백으로 보였다)
    facts = [{'label': FACT_LABELS.get(f['type'], '기타'), 'text': f['value'].strip().replace('\n', ' ')}
             for f in event.get('facts', []) if f['value'].strip()]
    slots, brief, problem = registry_slot_rows(event, rules)
    if problem:
      note_summary(report, '기준 데이터', problem, event['event_key'])
    check = event.get('source_check')  # parse_registry가 형식을 검사했다
    report.counts[f'registry_entries_source_check:{check["result"] if check else "없음"}'] += 1
    kept.append(Kept(
      origin='registry', when=when, order=(0, event['event_key']),
      first_reported=dates['first_reported'], first_reported_by=dates['first_reported_by'],
      out={
        'id': f'reg-{short_hash(event["event_key"])}',
        'origin': 'registry',
        'tag': '',
        'title': title,
        'summary': '',
        'impact': '',
        'facts': facts,
        # 데이터에 있는 값만 그대로 둔다(월만 있으면 월까지, 범위면 범위 그대로). 추정하지 않는다.
        'occurred_at': dates['occurred'],
        'recognized_at': dates['detected'],
        'announced_at': dates['disclosed'],
        'basis': basis,
        'basis_label': BASIS_LABELS[basis],
        'verification': event['verification'],
        # 원문 대조일·결과만 싣는다(대조 작업 메모 opened·failed·changes는 싣지 않음). 없으면 원문 재대조 전.
        'source_checked_at': check['checked_at'] if check else None,
        'source_check_result': check['result'] if check else None,
        'event_key': event['event_key'],
        'follow_up': False,
        'reported_on': None,
        'case': None,
        'news': None,
        'sources': source_out(public),
      },
      event_key=event['event_key'], subject=event_slug(event['subject']), domain=event['domain'],
      event_type=event['event_type'], url_keys={url_key(s['url']) for s in public},
      related_keys=list(event.get('related_keys', [])), sector_label=event.get('sector') or None,
      scope=event['scope'].strip() or None, report_stems=stems, slots=slots, brief=brief,
    ))
  report.counts['registry_entries_kept'] = len(kept)
  return kept


def weak_link(monitor: Kept, registry: 'Kept | ScopeRef', sizes: dict[str, int]) -> bool:
  """key가 같지 않은 모니터 항목과 기준 데이터 사건을 이을 근거가 있는지.

  - 모니터 key가 없음(manifest가 생기기 전 보고): 기준 데이터 monitor_reports가 그 보고를 가리키고,
    원문 URL이 겹치거나 그 보고의 항목이 (제외된 것까지 세어) 하나뿐일 때만. 공유 URL이나 보고 이름 하나만으로는 잇지 않는다.
  - 모니터 key가 있음: 같은 기관(subject)이고 원문 URL이 겹칠 때만. 확정된 key면 이 근거로 잇지 않고 판정 차이에만 남긴다(group_kept).
  """
  shared = bool(monitor.url_keys & registry.url_keys)
  if monitor.event_key is None:
    listed = bool(monitor.stem) and monitor.stem in registry.report_stems
    return listed and (shared or sizes.get(monitor.stem or '') == 1)
  return shared and monitor.subject == registry.subject


@dataclass
class ScopeRef:
  """범위 물려받기 판정용 기준 데이터 사건. 공개 기준(출처) 통과 여부, 화면용 줄기 연결과 관계없이 전체를 본다."""
  event_key: str
  subject: str
  scope: str | None
  url_keys: set[str]
  report_stems: list[str]


def scope_refs(registry: Registry | None) -> list[ScopeRef]:
  if registry is None:
    return []
  return [ScopeRef(event_key=e['event_key'], subject=event_slug(e['subject']), scope=e['scope'].strip() or None,
                   url_keys={url_key(u) for u in e['urls'] if is_http_url(u)}, report_stems=report_stems_of(e))
          for e in registry.events]


def scope_link(monitor: Kept, registry: 'Kept | ScopeRef', sizes: dict[str, int]) -> bool:
  """모니터 항목이 기준 데이터 사건과 같은 사건으로 확정돼 그 범위(scope)를 물려받는지.

  확정된 manifest 사건(match_events)의 key·subject만 쓴다.
  - 확정된 key가 있음: 같은 key이거나, 같은 기관(subject)이고 원문 URL이 겹칠 때. key가 다르면 한 카드로 묶지는 않지만
    (group_kept), 범위는 사고 난 법인의 소재지라 같은 기관이면 같다.
  - key가 없거나 확정되지 않음: 기준 데이터 monitor_reports가 그 보고를 가리키고, 그 보고의 항목이 하나뿐이거나 이 항목만
    인용한 원문 URL이 기준 데이터 사건과 겹칠 때. 보고 안 여러 항목이 함께 인용한 URL(종합 기사 등)은 근거가 아니다
    (공유 URL 하나로 같은 보고의 비금융 항목이 금융 범위를 물려받았다). 묶기의 weak_link보다 좁다.
  기준 데이터 related_keys(사고와 이후 제재처럼 관련된 다른 사건)나 같은 줄기에 묶였다는 사실만으로는 물려받지 않는다.
  """
  if monitor.origin != 'monitor':
    return False
  key = monitor.scope_key
  if key:
    return same_event(key, monitor.scope_subject, monitor.event_urls or monitor.url_keys, registry)
  listed = bool(monitor.stem) and monitor.stem in registry.report_stems
  return listed and (sizes.get(monitor.stem or '') == 1 or bool(monitor.own_url_keys & registry.url_keys))


def group_kept(kept: list[Kept], sizes: dict[str, int], report: Report, links: dict[str, str] | None = None) -> list[list[int]]:
  """같은 사건을 한 줄기로 묶는다.

  1. 기준 데이터끼리: 같은 key, related_keys(사고와 이후 제재 등)로만 묶는다. URL로는 묶지 않는다.
  2. 모니터끼리: 같은 key 또는 같은 원문 URL(기존 규칙). 요약 행의 case(같은 기관의 다른 사고)가 있으면
     key와 URL 모두 case까지 같아야 묶는다.
     URL로는 확정 기록(원문 URL·items로 정해진 사건 key가 있는 기록)의 key가 다른 줄기끼리 잇지 않는다.
     종합 기사 하나를 함께 인용한 다른 기관·같은 기관의 다른 사고가 한 카드로 합쳐지면 화면에서 알아채기 어렵다. key
     없는 기록이 두 줄기에 걸치면 먼저 이어진 줄기(보고 시각 순서)에 남는다. 같은 사고인데 key가 흔들렸으면 links
     (rules.json incident_key_links, key → 대표 key)나 기준 데이터 related_keys로만 잇는다. 확정 기록이 없는 줄기가 기준 데이터
     사건에 이어지면 그 사건의 key로 본다(그 기록을 거쳐 다른 key가 기준 데이터에 붙지 않게).
  3. 모니터 줄기 → 기준 데이터 줄기(case 있는 기록은 잇지 않는다: 기준 데이터 사건에는 case가 없다)
     - 강한 근거: 같은 사건 key(links로 이은 key 포함), 기준 데이터 related_keys가 모니터 key를 가리킴
     - 약한 근거: weak_link. 확정 기록이 없는 줄기만. 확정 key가 기준 데이터 key와 다르면 같은 기관·같은 URL이어도 잇지 않는다.
       이으면 기준 데이터가 서로 다른 key를 한 카드로 중계한다. 붙는 key는 key만으로 정해져 입력 순서와 무관하다.
     강한 근거가 있으면 그것만, 없으면 약한 근거만 본다. 이어질 기준 데이터 줄기가 정확히 하나일 때만 잇고,
     둘 이상이면 서로 다른 사건을 잘못 합칠 수 있어 잇지 않고 경고한다.
  """
  uf = UnionFind(len(kept))
  registry_idx = [i for i, k in enumerate(kept) if k.origin == 'registry']
  monitor_idx = [i for i, k in enumerate(kept) if k.origin == 'monitor']

  def union_by(indices: list[int], keys_of: Callable[[Kept], Iterable[str]]) -> None:
    first: dict[str, int] = {}
    for i in indices:
      for key in keys_of(kept[i]):
        if key in first:
          uf.union(first[key], i)
        else:
          first[key] = i

  # 1. 기준 데이터 줄기
  union_by(registry_idx, lambda k: [k.event_key] if k.event_key else [])
  reg_by_key = {kept[i].event_key: i for i in registry_idx if kept[i].event_key}
  for i in registry_idx:
    for related in kept[i].related_keys:
      if related in reg_by_key:
        uf.union(reg_by_key[related], i)
  main = lambda key: (links or {}).get(key, key)  # noqa: E731
  reg_main = {main(key) for key in reg_by_key}
  approved: dict[int, set[str]] = {}  # 기준 데이터 줄기 → 이어도 되는 대표 key(자기 key, 기준 데이터에 없는 related_keys)
  for i in registry_idx:
    approved.setdefault(uf.find(i), set()).update({main(kept[i].event_key)} | ({main(k) for k in kept[i].related_keys} - reg_main))
  # 2. 모니터 줄기
  # case 있는 기록은 사건 key로만 묶는다. case 이름(two-weeks-earlier 등)은 기관마다 겹칠 수 있어 같은 종합 기사 URL로 이으면
  # 다른 기관의 사고가 합쳐진다(같은 사건 key 안의 URL 연결은 사건 key 묶음과 같아 따로 두지 않는다)
  main_key = {i: main(kept[i].event_key) for i in monitor_idx}
  first_key: dict[tuple[str | None, str], int] = {}
  for i in monitor_idx:
    if main_key[i]:
      uf.union(first_key.setdefault((main_key[i], kept[i].case or ''), i), i)
  owner = {uf.find(i): main_key[i] for i in monitor_idx if kept[i].scope_key}  # 줄기 → 확정 기록의 대표 key(줄기마다 하나)
  apart: dict[frozenset[str], tuple[int, int]] = {}  # 잇지 않은 두 key → 기록 한 쌍(판정 차이)

  def registry_links() -> dict[int, set[int]]:
    """모니터 줄기 → 이어질 기준 데이터 줄기 후보(강한 근거가 있으면 그것만)."""
    strong: dict[int, set[int]] = {}
    weak: dict[int, set[int]] = {}
    for j in monitor_idx:
      if kept[j].case:
        continue
      root = uf.find(j)
      strong.setdefault(root, set()).update(r for r, keys in approved.items() if main_key[j] in keys)
      weak.setdefault(root, set()).update(uf.find(i) for i in registry_idx if weak_link(kept[j], kept[i], sizes))
    return {root: strong[root] or (set() if owner.get(root) else weak[root]) for root in strong}

  # 확정 기록이 없는 줄기 → 이어질 기준 데이터 줄기(하나로 정해진 것만)
  near = {root: found for root, found in registry_links().items() if not owner.get(root) and len(found) == 1}

  def clash(a: int, b: int) -> frozenset[str] | None:
    """URL로 이으면 안 되는 두 줄기의 key 쌍: 확정 key끼리 다르거나, 확정 key가 상대 줄기가 이어질 기준 데이터 사건의 key가 아님."""
    if owner.get(a) and owner.get(b):
      return frozenset((owner[a], owner[b])) if owner[a] != owner[b] else None
    for x, y in ((a, b), (b, a)):
      if owner.get(x) and near.get(y) and not any(owner[x] in approved[r] for r in near[y]):
        return frozenset((owner[x], main(kept[min(near[y])].event_key)))
    return None

  first_url: dict[str, int] = {}
  for n, i in enumerate(monitor_idx):
    item = kept[i]
    if item.case:
      continue
    usable = item.own_url_keys if item.by_title else item.url_keys
    for url in sorted(usable, key=lambda u: (first_url.get(u, i), u)):  # 먼저 나온 기록의 줄기부터(집합 순서에 따라 바뀌지 않게)
      j = first_url.setdefault(url, i)
      a, b = uf.find(j), uf.find(i)
      if keys := clash(a, b):
        apart.setdefault(keys, (j, i))
        continue
      uf.union(a, b)
      if key := owner.get(a) or owner.get(b):
        owner[uf.find(i)] = key
      near[uf.find(i)] = near.get(a, set()) | near.get(b, set())
    # 같은 기관·다른 key는 매핑 후보라, 위에서 이으려 하지 않은 공유 URL(by_title)까지 본다
    for j in monitor_idx[:n] if item.scope_key else ():
      if kept[j].scope_key and not kept[j].case and kept[j].subject == item.subject and main_key[j] != main_key[i] \
          and kept[j].url_keys & item.url_keys:
        apart.setdefault(frozenset((main_key[j], main_key[i])), (j, i))

  # 3. 모니터 줄기 → 기준 데이터 줄기
  found_links = registry_links()
  for j in monitor_idx:  # 확정 key가 달라 잇지 않는 weak_link
    key = owner.get(uf.find(j))
    if key and not found_links.get(uf.find(j)):
      for i in registry_idx:
        if not kept[j].case and weak_link(kept[j], kept[i], sizes):
          apart.setdefault(frozenset((key, main(kept[i].event_key))), (i, j))
  for root, targets in found_links.items():
    if len(targets) == 1:
      uf.union(root, next(iter(targets)))
    elif len(targets) > 1:
      report.counts['incident_links_ambiguous'] += 1
      title = next(kept[j].out['title'] for j in monitor_idx if uf.find(j) == root)
      report.warn(f'모니터 사건이 기준 데이터 사건 {len(targets)}개와 이어져 묶지 않음: {title[:60]}')
  for keys, (j, i) in apart.items():
    if uf.find(j) != uf.find(i):  # 기준 데이터로 이어졌으면 남기지 않는다
      same = len({key.split('|')[1] for key in keys}) == 1
      report.note_judgment(f'URL 공유·{"같은 기관·다른 key라" if same else "다른 기관이라"} 잇지 않음', kept[i].out['title'],
                           f'{" ↔ ".join(sorted(keys))} ({kept[j].stem or "기준 데이터"})', kept[i].stem or '')

  groups: dict[int, list[int]] = {}
  for i in range(len(kept)):
    groups.setdefault(uf.find(i), []).append(i)
  return list(groups.values())


def item_scope(item: Kept, refs: list[ScopeRef], rules: Rules,
               sizes: dict[str, int]) -> tuple[str | None, str | None, list[str]]:
  """사건 항목 하나의 공개 범위 판정.
  (제외 설명 또는 None, 미분류 판정을 거쳤으면 그 항목의 업권 또는 None, 판정에 쓴 기준 데이터 범위 목록).

  기준 데이터 사건은 자기 scope로, 모니터 항목은 같은 사건으로 확정된 기준 데이터 사건(scope_link)의 scope로 판정한다.
  물려받을 사건은 화면용 줄기와 관계없이 기준 데이터 전체에서 찾는다(줄기 연결이 모호해 보류돼도 기준 데이터가 정한
  비금융 범위를 놓치지 않도록). 여럿이면 하나라도 publish 밖일 때 뺀다.
  scope가 없으면 모니터 판정 값(대표 사건의 scope)으로, 그것도 없으면 미분류로 보고 그 항목의 subject(URL로 확정된 것만)·제목·
  업권만으로 판정한다.
  """
  if item.origin == 'registry':
    scopes = [item.scope] if item.scope else []
  else:
    scopes = list(dict.fromkeys(r.scope for r in refs if r.scope and scope_link(item, r, sizes)))
  title = item.out['title']
  if scopes:
    return rules.scope_exclusion(scopes, '', None, title), None, scopes
  if item.judged_scope:  # 모니터 판정 값·판정 목록: 낱말 규칙을 쓰지 않는다. 사건별 판정은 select_events가 했다
    return rules.scope_exclusion([item.judged_scope], '', None, title), None, []
  if item.joint_subjects:
    # 여러 기관 사건을 묶은 항목: 기관마다 지금 규칙으로 판정하고, 모든 기관이 국내 금융 감시 목록 이름이어야 싣는다
    # (금융+비금융·목록 밖 이름이 섞이면 뺀다). 같은 줄기의 다른 항목 기관은 쓰지 않는다(항목별 판정)
    sectors = []
    for subject in item.joint_subjects:
      # subject 전체가 목록 이름·별칭 하나와 같아야 한다('갑증권·가상몰'처럼 섞인 subject, 맥락 필요 이름은 뺀다)
      listed = rules.watch_index.get(watch_key(subject))
      if not listed or listed[2] or not rules.is_domestic_name(listed[0], {watch_key(subject)}, title):
        return f'미분류 · 여러 기관 항목에 국내 금융 감시 목록 밖 기관({subject[:40]})', None, []
      sector = rules.registry_sector(item.sector_label) or rules.sector(subject, title)
      why = rules.scope_exclusion([], sector, subject, title)
      if why:
        return why, None, []
      sectors.append(sector)
    return None, sectors[0], []
  subject = item.scope_subject
  sector = rules.registry_sector(item.sector_label) or rules.sector(f'{subject or ""} {item.sector_label or ""}', title)
  return rules.scope_exclusion([], sector, subject, title), sector, []


def export_incidents(incident_dir: Path, rules: Rules, report: Report,
                     registry: Registry | None = None) -> list[dict[str, Any]]:
  excluded_keys = registry.excluded_keys if registry else {}
  refs = scope_refs(registry)
  kept, names, sizes = collect_monitor(incident_dir, rules, report, excluded_keys, refs)
  report.counts['incident_entries_monitor'] = len(kept)
  if registry is not None:
    kept += collect_registry(registry, rules, report, names)

  unjudged = {x['report'] for x in report.judgment_files}
  cases = []
  ranked: list[tuple[tuple[str, str, str], dict[str, Any]]] = []  # (정렬 키, 사건). 모니터 보고 시각은 정렬에만 쓰고 싣지 않는다
  for members in group_kept(kept, sizes, report, rules.key_links):
    members.sort(key=lambda i: (kept[i].when, kept[i].order))
    group = [kept[i] for i in members]
    # 공개 범위: 국내외 금융회사만. 항목마다 그 항목의 값으로만 판정하고(item_scope),
    # 통과한 항목만 싣는다. 한 항목의 범위·제목·subject가 다른 항목을 통과시키지 않는다.
    judged = [(item, *item_scope(item, refs, rules, sizes)) for item in group]
    items = [item for item, why, _, _ in judged if not why]
    dropped = [(item, why) for item, why, _, _ in judged if why]
    if dropped:
      case_title = group[0].out['title']
      for item, why in dropped:  # 함께 빠진 항목 제목을 모두 남긴다(대표 제목만 남기지 않는다)
        if item.stem in unjudged and why.startswith(WORD_PREFIX):
          why = f'{JUDGED_PREFIX}판정 값 없음, {why.removeprefix(WORD_PREFIX)}'
        report.exclude('incident', NON_FINANCIAL_REASON, item.out['title'], why,
                       case=case_title if len(group) > 1 else '', case_id=group[0].out['id'], case_kept=len(items),
                       stem=item.stem or '')
      report.counts['incident_entries_non_financial'] += len(dropped)
      if not items:
        group_scopes = list(dict.fromkeys(sc for _, _, _, used in judged for sc in used))
        counted = next((s for s in group_scopes if s not in rules.scope_publish), SCOPE_UNKNOWN)
        report.counts[f'incident_cases_non_financial:{counted}'] += 1
        continue
      report.counts['incident_cases_partly_non_financial'] += 1
      report.warn(f'사건 줄기에서 공개 범위 밖 항목 {len(dropped)}건을 빼고 싣는다: {case_title[:40]}')
    keys_in_case = {k.event_key for k in items if k.event_key}
    for item in items:
      if item.origin == 'registry' and item.domain == 'regulation' and keys_in_case & set(item.related_keys):
        item.out['follow_up'] = True  # 사고 key에 이어진 제재·조치
    # 단일 보도 항목은 같은 줄기에 실린 기록의 출처를 합쳐 다시 본다. 독립 출처가 2곳 이상이면 기존 배지
    # 기준 데이터 정리글(위키·블로그 집계)의 출처는 매체로 세지 않고, 그 카드 자신은 올리지 않는다.
    pooled = basis_of([s for k in items if k.out['verification'] != SUMMARY_VERIFICATION for s in k.out['sources']], rules)
    for item in items:
      if pooled and item.out['basis'] == 'media_single' and item.out['verification'] != SUMMARY_VERIFICATION:
        item.out.update(basis=pooled, basis_label=BASIS_LABELS[pooled])
    lead = items[0]
    ordered = card_order(items)
    note_registry_stale(ordered, report)
    # 줄기 범위: 실린 항목을 판정한 기준 데이터 범위(모니터 항목이 줄기 밖 기준 데이터 사건에서 물려받은 것 포함)
    scopes = list(dict.fromkeys(sc for _, why, _, used in judged if not why for sc in used))
    # 업권·범위: 기준 데이터 → 모니터 판정 값(가장 늦은 기록) → 낱말 규칙
    sector = next((s for s in (*(rules.registry_sector(k.sector_label) for k in items),
                               *(k.judged_sector for k in reversed(items))) if s), None)
    if sector is None:
      subjects = ' '.join(k.subject or '' for k in items) + ' ' + ' '.join(k.sector_label or '' for k in items)
      sector = rules.sector(subjects, ' '.join(k.out['title'] for k in items))
    event_type = next((k.event_type for k in items if k.event_type), None)
    monitor_times = sorted(k.when for k in items if k.origin == 'monitor')
    dates = [date_part(k.when) for k in items if date_part(k.when)]
    # 첫 보도: 실린 기록 중 가장 이른 첫 보도일. 같은 날이면 매체 이름이 있는 기록을 쓴다
    first = min((k for k in items if k.first_reported), default=None,
                key=lambda k: (k.first_reported, not k.first_reported_by, k.order))
    if first is None:
      report.first_reported_missing.append({
        'title': ordered[0].out['title'][:160],
        'event_keys': sorted({k.event_key for k in items if k.event_key}),
        'reports': sorted({k.stem for k in items if k.stem}),
      })
    judged_scopes = list(dict.fromkeys(k.judged_scope for k in reversed(items) if k.judged_scope))
    scope = next(iter([*scopes, *judged_scopes]), SCOPE_UNKNOWN)
    if any(k.judged_scope == SCOPE_DOMESTIC and k.joint_subjects for k in items):
      scope = SCOPE_DOMESTIC  # 사고 난 법인이 여럿이고 하나라도 국내면 국내다. 같은 카드의 해외 기준 데이터가 덮어쓰지 않는다
    if not scopes and len(judged_scopes) > 1:
      report.note_judgment('한 사건의 판정 범위가 서로 다름', ordered[0].out['title'], f'{"·".join(judged_scopes)} 중 {scope}')
    if len(scopes) > 1:  # 모두 공개 범위 안일 때만 여기 온다
      report.warn(f'한 사건 줄기에 범위가 여럿이라 첫 값을 쓴다: {lead.out["title"][:40]} ({"·".join(scopes)})')
    if scope == SCOPE_UNKNOWN:
      # 기준 데이터 범위가 없는 사건: 실린 항목마다 감시 목록 근거(domestic_evidence)가 국내 금융이고
      # 국내로 보지 않은 이름이 없을 때만 국내 금융이다. 하나라도 근거가 없거나 섞이면 미분류로 두고 검토 목록에 남긴다.
      evidence = [rules.domestic_evidence(k.evidence_subject, k.out['title']) for k in items]
      if all(domestic and not other for domestic, other in evidence):
        scope = SCOPE_DOMESTIC
      elif any(domestic or other for domestic, other in evidence):
        names = list(dict.fromkeys(n for domestic, other in evidence for n in [*domestic, *other]))
        report.scope_review.append({
          'title': ordered[0].out['title'][:160],  # 화면 카드 제목(메인 기록)
          'watchlist': '·'.join(f'{n}({rules.watch_sector_raw.get(n, "")})' for n in names)[:300],
          'why': '국내로 보지 않는 목록 이름' if any(other for _, other in evidence) else '근거 없는 항목이 함께 실림',
        })
    for item, why, unclassified_sector, _ in judged:
      if not why and unclassified_sector:  # 기준 데이터 범위 없이 미분류 판정으로 실은 항목
        published = {'title': item.out['title'][:160], 'sector': unclassified_sector, 'scope': scope}
        watched = list(dict.fromkeys(n for hits in rules.watch_hits(item.evidence_subject, item.out['title']) for n, _ in hits))
        if watched:  # 감시 목록 이름이 맞은 항목은 그 이름을 함께 남긴다(검토용)
          published['watchlist'] = '·'.join(watched)[:160]
        report.unclassified_published.append(published)
    # 유형: 기록마다 유형을 싣고, 사건 types는 맨 위 유형(type)을 첫째로 실린 기록 유형을 모두 모은다.
    # 화면 유형 필터·건수는 types로 판정한다(맨 위 기록 하나만 보면 후속 제재·조치가 필터에 걸리지 않았다).
    case_type = rules.entry_type(lead.origin, event_type, lead.out['title'])
    for item in items:
      item.out['type'] = rules.entry_type(item.origin, item.event_type, item.out['title'])
      # 분류 점검(검토 목록): 확정된 유출 언급이 있는데 정보 유출이 아닌 기록(제재·당국 조치·조사·수사는 공식 원문 기준이라
      # 뺀다. 랜섬웨어처럼 규칙 순서가 앞선 제목도 본다), 제목 규칙이 제재·당국 조치인데 유형이 그 둘이 아닌 기록, 유형이
      # 기타인데 제목 규칙이 다른 유형인 기록. 침해는 다른 유형도 대개 해킹을 담아 제목 규칙만으로 가르지 않는다.
      title_type = rules.title_type(item.out['title'])
      current = item.out['type']
      leak_miss = rules.confirmed_leak(item.out['title']) and current not in (LEAK_TYPE, *AUTHORITY_TYPES)
      if leak_miss or (title_type in REGULATION_TYPES and current not in REGULATION_TYPES) \
          or (current == '기타' and title_type != '기타'):
        report.type_review.append({'origin': item.origin, 'title': item.out['title'][:160], 'type': current,
                                   'title_type': LEAK_TYPE if leak_miss else title_type, 'event_key': item.event_key or ''})
    apply_summaries(ordered, report)
    case = {
      'id': f'inc-{lead.out["id"]}',  # 줄기의 첫 기록으로 정해 메인이 바뀌어도 그대로다
      'title': ordered[0].out['title'],
      'sector': sector,
      'type': case_type,
      'types': list(dict.fromkeys([case_type, *(k.out['type'] for k in items)])),
      'scope': scope,
      'first_date': min(dates) if dates else '',
      'last_date': max(dates) if dates else '',
      'first_reported': first.first_reported if first else None,
      'first_reported_by': first.first_reported_by if first else None,
      'entries': [k.out for k in ordered],
    }
    cases.append(case)
    # 사건 정렬: 첫 보도일 최신순. 없으면 메인 기록의 공지·인지·발생 중 첫 값,
    # 모두 없으면 맨 아래. 날짜는 앞부분(YYYY-MM 또는 YYYY-MM-DD) 글자 비교라 월만 있는 값은 그달의 일 단위 값 아래다.
    # 같은 날짜는 이전 정렬(마지막 시점, 같으면 늦은 보고 먼저) 그대로. 화면 월 묶음(IncidentExplorer listDate)도 같은 규칙
    main = ordered[0].out
    list_date = next((d for d in map(date_part, (case['first_reported'], main['announced_at'], main['recognized_at'],
                                                main['occurred_at'])) if d), '')
    ranked.append(((list_date, case['last_date'], monitor_times[-1] if monitor_times else ''), case))

  public_keys = {e['event_key'] for case in cases for e in case['entries']}
  for key in rules.key_links:
    if key not in public_keys:
      report.note_judgment('key 매핑의 key가 공개 데이터에 없음', key, 'rules.json incident_key_links 오기·만료 후보')
  for case in cases:
    report.counts[f'incident_cases_scope:{case["scope"]}'] += 1
    main = case['entries'][0]  # 날짜 줄은 메인 기록의 발생·인지·공지와 사건의 첫 보도
    for label, value in (('발생', main['occurred_at']), ('인지', main['recognized_at']), ('공지', main['announced_at']),
                         ('첫 보도', case['first_reported'])):
      report.counts[f'incident_cases_date:{label}'] += bool(value)
    for entry in case['entries']:
      report.counts[f'incident_entries_basis:{entry["basis"]}'] += 1
    origins = {e['origin'] for e in case['entries']}
    if origins == {'monitor', 'registry'}:
      report.counts['incident_cases_mixed'] += 1
      report.counts['registry_entries_merged_with_monitor'] += sum(1 for e in case['entries'] if e['origin'] == 'registry')
    elif origins == {'registry'}:
      report.counts['incident_cases_registry_only'] += 1
    else:
      report.counts['incident_cases_monitor_only'] += 1
  for problem in incident_tag_problems(cases):
    report.warn(f'유형 필터 태그(types)가 기록 유형과 어긋남: {problem}')
  cases = [case for _, case in sorted(ranked, key=lambda r: r[0], reverse=True)]
  report.counts['incident_cases'] = len(cases)
  report.counts['incident_entries'] = sum(len(c['entries']) for c in cases)
  report.counts['incident_registry_stale'] = len(report.registry_stale)
  return cases


# ---------------------------------------------------------------------------
# 다이제스트: 보안 데일리 다이제스트 · AI 보안 다이제스트
# ---------------------------------------------------------------------------

DIGEST_DAYS = 30  # 오늘을 포함한 날짜 수
# 링크는 발송 코드와 같은 형식: 주소 안의 짝 맞는 괄호 한 겹까지
DIGEST_URL = r'https?://(?:[^\s()]|\([^\s()]*\))+'
DIGEST_LINK_RE = re.compile(rf'\[([^\]\n]+)\]\(({DIGEST_URL})\)')
DIGEST_ITEM = r'(.+?)\s*—\s*(LINK(?:\s*SEP\s*LINK)*)'.replace('LINK', rf'\[[^\]\n]+\]\({DIGEST_URL}\)')


@dataclass(frozen=True)
class DigestChannel:
  """다이제스트 채널마다 다른 값. 해석·제외·검증은 같은 함수를 쓴다."""
  rules_key: str  # rules.json 절(스위치·공개 시작 날짜)
  file: str  # 공개 JSON
  path: str  # 화면 주소
  kind: str  # 검토 보고 사유·건수 이름의 머리말
  warning: str  # 경고 머리말
  header: re.Pattern[str]
  item: re.Pattern[str]
  statuses: tuple[str, ...]  # 싣는 영수증 상태


DAILY_DIGEST = DigestChannel(
  rules_key='security_digest', file='digests.json', path='/digest', kind='digest', warning='보안 다이제스트',
  header=re.compile(r'(?:🗞\ufe0f?\s*)?보안 데일리 다이제스트\s*·\s*(?P<date>\d{4}-\d{2}-\d{2})\s*'
                    r'\(수집\s*[\d,]+\s*건\s*→\s*선정\s*[\d,]+\s*건\)'),
  item=re.compile(DIGEST_ITEM.replace('SEP', '·')),
  statuses=('sent',))
# 머리말은 세 형식이다: 주간('AI 보안 주간 다이제스트', '지난 7일, …'·'수집 구간 11.07~11.22, …' 같은 구간 표기 필수),
# 매일('AI 보안 데일리 다이제스트', 구간 표기 없음), 매일('AI·기술 동향 데일리 다이제스트'). 섞인 형식은 받지 않는다.
# 출처는 쉼표로도 이어진다(주간 형식). published는 발송 없이 사이트용으로 마친 날짜다.
AI_DIGEST = DigestChannel(
  rules_key='ai_security_digest', file='ai-digests.json', path='/ai-tech', kind='ai_digest',
  warning='AI 보안 다이제스트',
  header=re.compile(r'(?:🤖\ufe0f?\s*)?(?:AI 보안 (?:(?P<weekly>주간 )|데일리 )|AI·기술 동향 데일리 )다이제스트\s*·\s*(?P<date>\d{4}-\d{2}-\d{2})\s*'
                    r'\((?(weekly)(?:지난\s*\d+\s*일|수집 구간\s*[\d.~\s-]+),\s*)'
                    r'수집\s*[\d,]+\s*건\s*→\s*선정\s*[\d,]+\s*건\)'),
  item=re.compile(DIGEST_ITEM.replace('SEP', '[·,]')),
  statuses=('sent', 'published'))
DIGEST_CHANNELS = (DAILY_DIGEST, AI_DIGEST)
# 원문을 확인하지 못했다는 본문 표시(공개에서 뺀다). '피해 범위 미확인'처럼 사건 내용의 미확인은 해당하지 않는다.
DIGEST_UNVERIFIED_RE = re.compile(
  r'(?:원문|본문)[은을이]?\s*(?:(?:직접|열어|아직)\s*)*(?:미\s*(?:확인|열람)|[열보]지\s*못'
  r'|(?:확인|열람|접근)[이을]?\s*(?:전(?![가-힣])|불가|실패|못|안\s*됨|하지|되지|어렵))'
  r'|(?:피드|RSS|제목|요약)(?:[\s·/]*(?:제목|요약))*\s*기준', re.I)


class DigestFormatError(ValueError):
  """다이제스트 본문 형식이 예상과 다름. 그 날짜만 건너뛴다."""


def parse_digest(day: str, text: str, channel: DigestChannel) -> list[tuple[str, list[dict[str, Any]]]]:
  """다이제스트 본문 → [(절 제목, [{raw, text, sources}])]. 모르는 줄이 하나라도 있으면 DigestFormatError.

  항목은 `1. `(핵심 절)·`· `(그 밖의 절)로 시작하고 ` — [매체](주소) · [매체](주소)`로 끝난다. 들여 쓴 줄과 링크 줄은 앞 항목에
  잇는다. 그 밖의 줄(꼬리말 등)은 어느 항목에 걸리는 말인지 알 수 없어 해석하지 않는다. 링크가 없는 항목은 sources가 빈다.
  """
  lines = text.strip().splitlines()
  header = channel.header.fullmatch(lines[0].strip()) if lines else None
  if not header or header['date'] != day:
    raise DigestFormatError('머리말 형식이나 날짜가 다름')
  sections: list[tuple[str, list[str]]] = []
  for number, line in enumerate(lines[1:], 2):
    if not line.strip():
      continue
    if line.startswith('■'):
      sections.append((line.lstrip('■').strip(), []))
      continue
    title, items = sections[-1] if sections else ('', [])
    start = re.match(r'\d+\.\s+' if title.endswith('핵심') else r'·\s+', line) if title else None
    if start:
      items.append(line[start.end():].strip())
    elif items and (line[0].isspace() or line.startswith(('—', '['))):
      items[-1] += ' ' + line.strip()
    else:
      raise DigestFormatError(f'{number}번째 줄을 해석하지 못함')
  if not any(items for _, items in sections):
    raise DigestFormatError('항목이 없음')
  return [(title, [digest_item(raw, channel) for raw in items]) for title, items in sections]


def digest_item(raw: str, channel: DigestChannel) -> dict[str, Any]:
  match = channel.item.fullmatch(raw)
  text = match[1] if match else raw
  sources = [{'name': n.strip(), 'url': u} for n, u in DIGEST_LINK_RE.findall(match[2])] if match else []
  if not raw or '](' in text:
    raise DigestFormatError(f'항목 문장이나 끝의 출처 링크 형식이 다름: {raw[:30]}')
  return {'raw': raw, 'text': text, 'sources': sources}


def digest_item_reason(title: str, item: dict[str, Any], rules: Rules) -> str:
  """싣지 않는 사유(경고에 적는 이름). 실을 수 있으면 ''. 절 제목에 금지 문자열이 있으면 그 절의 항목이 모두 걸린다."""
  raw = f'{title}\n{item["raw"]}'
  if not item['sources'] or not all(s['name'] and is_http_url(s['url']) for s in item['sources']):
    return '원문 링크 없음'
  if any(rules.is_blocked(u) for u in [*(s['url'] for s in item['sources']), *URL_IN_TEXT_RE.findall(item['text'])]):
    return '차단 도메인'
  if FORBIDDEN_VALUE_RE.search(raw) or any(re.search(rx, raw, flags) for _, rx, flags in GATE_SPECIFIC + GATE_GENERAL):
    return '게시 금지 문자열'
  return ''


def export_digests(digest_dir: Path, rules: Rules, report: Report, today: str,
                   channel: DigestChannel = DAILY_DIGEST) -> list[dict[str, Any]] | None:
  """발송·발행된 다이제스트 최근 DIGEST_DAYS일(새 날짜 먼저). 꺼져 있으면 파일을 읽지 않고 None."""
  publish, start = rules.digests[channel.rules_key]
  if not publish:
    return None
  if not all((digest_dir / name).is_dir() for name in ('output', 'receipts')):
    report.warn(f'{channel.warning} 입력 폴더(output·receipts)가 없어 다이제스트를 비워 둔다')  # 참고 목록에 없는 경고(차단)
    return []
  newest = date.fromisoformat(today)
  oldest = max(newest - timedelta(days=DIGEST_DAYS - 1), date.fromisoformat(start))
  days: list[dict[str, Any]] = []
  for path in sorted((digest_dir / 'output').glob('*.md'), reverse=True):
    day = calendar_date(path.stem)
    if day is None or not oldest <= date.fromisoformat(day) <= newest:
      report.counts[f'{channel.kind}_files_out_of_range'] += 1
      continue
    receipt = digest_dir / 'receipts' / f'{day}.json'
    status = receipt_status(receipt)
    if status not in channel.statuses:
      report.exclude(channel.kind, 'report_not_sent', day)
      if status is None and receipt.exists():  # 미발송(영수증 없음)과 달리 입력이 깨진 것
        report.warn(f'{channel.warning} {day} 건너뜀: 영수증을 읽지 못함')
      continue
    try:
      parsed = parse_digest(day, path.read_text(encoding='utf-8'), channel)
    except (OSError, UnicodeDecodeError, DigestFormatError) as exc:
      why = str(exc) if isinstance(exc, DigestFormatError) else f'읽지 못함({type(exc).__name__})'
      report.exclude(channel.kind, 'unparsed_day', day, why)
      report.warn(f'{channel.warning} {day} 건너뜀: {why}')
      continue
    sections = []
    for title, items in parsed:
      kept = []
      for item in items:
        if DIGEST_UNVERIFIED_RE.search(f'{title}\n{item["raw"]}'):
          report.exclude(channel.kind, 'unverified_source', item['text'], day)
          continue
        reason = digest_item_reason(title, item, rules)
        if reason:
          report.exclude(channel.kind, 'unpublishable_item', item['text'], f'{day} {reason}')
          report.warn(f'{channel.warning} {day} 항목 제외({reason}): {item["text"][:40]}')
          continue
        kept.append({'text': item['text'], 'sources': item['sources']})
      if kept:
        sections.append({'title': title, 'items': kept})
        report.counts[f'{channel.kind}_items'] += len(kept)
    if not sections:
      report.warn(f'{channel.warning} {day} 건너뜀: 실을 항목이 없음')
      continue
    entry = {'date': day, 'sections': sections}
    try:
      validate_public({'days': [entry]})  # 위에서 거르지 못한 값이 있어도 내보내기 전체가 아니라 그 날짜만 빠지게 한다
    except ValueError as exc:
      report.exclude(channel.kind, 'unparsed_day', day, str(exc))
      report.warn(f'{channel.warning} {day} 건너뜀: 공개 데이터 검증 실패({exc})')
      continue
    days.append(entry)
  if not days:
    report.warn(f'{channel.warning} 최근 {DIGEST_DAYS}일에 실을 날짜가 하나도 없음')
  report.counts[f'{channel.kind}_days'] = len(days)
  return days


def incident_tag_problems(cases: list[dict[str, Any]]) -> list[str]:
  """공개 사고 JSON의 유형 필터 태그 점검. 사건 types가 맨 위 유형(type)으로 시작하고 중복 없이
  실린 기록의 유형(entries[].type)을 모두 담아야 한다. 어긋나면 화면 유형 필터에서 사건이 빠지거나 잘못 걸린다.
  내보내기 보고가 이 함수로 본다(경고)."""
  problems = []
  for case in cases:
    types = case.get('types')
    entry_types = [e.get('type') for e in case.get('entries') or []]
    if not isinstance(types, list) or not types or types[0] != case.get('type') or len(set(types)) != len(types) \
        or set(types) != {case.get('type'), *entry_types}:
      problems.append(f'{str(case.get("title"))[:40]} (type {case.get("type")}, types {types}, 기록 {entry_types})')
  return problems


def count_check_status(cases: list[dict[str, Any]], report: Report) -> None:
  """공개한 사고 항목(카드)을 화면의 검증 상태별로 센다. 모니터는 보고 당시 출처 열람, 기준 데이터는 원문 대조일·결과
  또는 원문 재대조 전(IncidentExplorer의 표시와 같은 구분)."""
  for case in cases:
    for entry in case['entries']:
      if entry['origin'] == 'monitor':
        status = '보고 당시 출처 열람'
      elif entry['source_checked_at']:
        status = f'원문 대조 {entry["source_checked_at"]} {entry["source_check_result"]}'
      else:
        status = '원문 재대조 전'
      report.counts[f'incident_entries_check:{status}'] += 1


# ---------------------------------------------------------------------------
# 검증·저장
# ---------------------------------------------------------------------------

# 특정 부모 키 바로 아래에서만 허용하는 키. incidents.json의 registry는 {updated, coverage}만, 값은 문자열 또는 null.
SCOPED_KEYS = {'updated': 'registry', 'coverage': 'registry', 'reviewer': 'analysis', 'reviewed_at': 'analysis',
               'review_model': 'analysis',
               'revised_at': 'analysis', 'changes_since': 'analysis', 'material': 'changes_since',
               'at': 'changes_since', 'before': 'changes_since', 'after': 'changes_since', 'date': 'days'}
# 첫 보도일·매체는 incidents.json 사건(cases 배열 → 사건) 안에서만(전체 경로로 본다). generated_at은 최상위와 취약점
# analysis 안에서만: 사고 항목의 기준 데이터 정리일은 뺐고 다시 들어오면 실패시킨다.
FIRST_REPORTED_PUBLIC_KEYS = ('first_reported', 'first_reported_by')
CASE_PATH_RE = re.compile(r'\$\.cases\[\d+\]')
GENERATED_AT_PARENTS = (None, 'analysis')
REGISTRY_META_KEYS = frozenset({'updated', 'coverage'})
# 원문 대조일·결과는 incidents.json 사고 항목(cases 배열 → 사건 → entries 배열 → 항목) 안에서만 허용한다.
# 부모 키 이름만 보면 다른 곳의 entries(예: items[].entries[])도 통과하므로 경로 전체를 본다.
SOURCE_CHECK_KEYS = ('source_checked_at', 'source_check_result')
INCIDENT_ENTRY_PATH_RE = re.compile(r'\$\.cases\[\d+\]\.entries\[\d+\]')
FOLLOW_UP_KEYS = ('news', 'reported_on', 'case')


def follow_up_key_ok(key: str, value: Any) -> bool:
  """사고 항목의 후속 보도 키 값. news는 null(지금 문장 카드) 또는 0~3줄(줄마다 80자 이하, 줄바꿈 없음),
  reported_on은 null 또는 실제 날짜의 YYYY-MM-DD, case는 null 또는 짧은 영문 slug."""
  if value is None:
    return True
  if key == 'news':
    return isinstance(value, list) and len(value) <= SUMMARY_NEWS_MAX and all(
      isinstance(x, str) and x.strip() == x and 0 < len(x) <= SUMMARY_LINE_MAX and '\n' not in x for x in value)
  if key == 'reported_on':
    return calendar_date(value) is not None
  return isinstance(value, str) and len(value) <= CASE_MAX and bool(CASE_RE.fullmatch(value))


def validate_source_check(value: dict[str, Any], path: str) -> None:
  """사고 항목의 원문 대조일(YYYY-MM-DD)·결과(SOURCE_CHECK_RESULTS). 둘 다 null(재대조 전)이거나 둘 다 있어야 한다."""
  if not INCIDENT_ENTRY_PATH_RE.fullmatch(path):
    raise ValueError(f'원문 대조일·결과는 사고 항목(cases[].entries[]) 밖에서는 허용되지 않음: {path}')
  checked, result = value.get('source_checked_at'), value.get('source_check_result')
  if not all(k in value for k in SOURCE_CHECK_KEYS):
    raise ValueError(f'source_checked_at·source_check_result는 함께 있어야 함: {path}')
  if (checked is None) != (result is None):
    raise ValueError(f'원문 대조일·결과 중 하나만 있음: {path}')
  if checked is not None and (calendar_date(checked) is None or result not in SOURCE_CHECK_RESULTS):
    raise ValueError(f'원문 대조일(YYYY-MM-DD)·결과({"·".join(SOURCE_CHECK_RESULTS)}) 형식이 아님: {path}')


def validate_analysis(value: Any, path: str) -> None:
  """공개 AI 분석 검사. 검토 상태(verification)가 정해진 값이고, 정해진 키만, 내부 흔적 없이.

  reviewed는 검토자(REVIEWERS)·검토 일시가 있어야 하고, 검토 전(unreviewed)·검토 불가(unable)는 둘 다 null이어야 한다
  (검토를 받은 것처럼 보이지 않게). review_model은 reviewed면 앞뒤 공백 없는 판정 모델 이름(Claude는 필수,
  Codex는 이전 공개 JSON처럼 없거나 null도 됨), 나머지는 없거나 null.
  """
  verification = value.get('verification') if isinstance(value, dict) else None
  if not isinstance(verification, str) or verification not in REVIEW_STATUS_VERIFICATION.values():
    raise ValueError(f'검토 상태(verification)를 모르는 AI 분석: {path}')
  extra = sorted(set(value) - ANALYSIS_KEYS)
  if extra:
    raise ValueError(f'AI 분석에 허용되지 않은 키: {path}.{extra[0]}')
  if verification == 'reviewed':
    if value.get('reviewer') not in REVIEWERS or not iso_datetime(value.get('reviewed_at')):
      raise ValueError(f'AI 분석에 검토자({"·".join(REVIEWERS)})·검토 일시가 없음: {path}')
    model = value.get('review_model')
    if not ((review_model_ok(model) and model.strip() == model) or (model is None and value['reviewer'] == 'Codex')):
      raise ValueError(f'AI 분석 검토 모델(review_model) 형식이 아님: {path}')
  elif value.get('review_model') is not None:
    raise ValueError(f'검토 전·검토 불가 AI 분석에 검토 모델이 있음: {path}')
  elif not ('reviewer' in value and 'reviewed_at' in value
            and value['reviewer'] is None and value['reviewed_at'] is None):
    raise ValueError(f'검토 전·검토 불가 AI 분석에 검토자·검토 일시가 null이 아님: {path}')
  problem = change_fields_problem(value)
  if problem:
    raise ValueError(f'AI 분석 수정 시각·작성 이후 변경 형식 오류({problem}): {path}')
  if internal_trace(value):
    raise ValueError(f'AI 분석에 내부 흔적(경로·요청 번호 등)이 섞임: {path}')


def validate_digest_days(days: Any) -> None:
  """digests.json days: null(꺼짐) 또는 [{date, sections: [{title, items: [{text, sources: [{name, url}]}]}]}]. 키가 정확히 맞고
  항목마다 http(s) 출처가 1개 이상이어야 한다."""
  def rows(value: Any, keys: set[str]) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(v, dict) and set(v) == keys for v in value):
      raise ValueError(f'다이제스트 형식이 아님(키 {"·".join(sorted(keys))}인 객체 목록이어야 함): $.days')
    return value

  if days is None:
    return
  for day in rows(days, {'date', 'sections'}):
    if calendar_date(day['date']) is None:
      raise ValueError('다이제스트 날짜가 YYYY-MM-DD가 아님: $.days')
    for section in rows(day['sections'], {'title', 'items'}):
      for item in rows(section['items'], {'text', 'sources'}):
        sources = rows(item['sources'], {'name', 'url'})
        texts = [section['title'], item['text'], *(s[k] for s in sources for k in ('name', 'url'))]
        if not all(isinstance(t, str) and t.strip() for t in texts):
          raise ValueError(f'다이제스트 {day["date"]}에 빈 값이 있음: $.days')
        if not sources or not all(is_http_url(s['url']) for s in sources):
          raise ValueError(f'다이제스트 {day["date"]} 항목에 원문 링크가 없음: $.days')


def validate_public(value: Any, path: str = '$', parent: str | None = None) -> None:
  """허용 키 밖의 키나 내부 흔적이 있으면 ValueError. 공개 JSON 저장 직전에 반드시 통과해야 한다."""
  if isinstance(value, dict):
    if any(k in value for k in SOURCE_CHECK_KEYS):
      validate_source_check(value, path)
    for key, inner in value.items():
      if key not in ALLOWED_KEYS:
        raise ValueError(f'허용되지 않은 키: {path}.{key}')
      if key in SCOPED_KEYS and parent != SCOPED_KEYS[key]:
        raise ValueError(f'{SCOPED_KEYS[key]} 밖에서는 허용되지 않은 키: {path}.{key}')
      if key in FIRST_REPORTED_PUBLIC_KEYS and not CASE_PATH_RE.fullmatch(path):
        raise ValueError(f'사건(cases[]) 밖에서는 허용되지 않은 키: {path}.{key}')
      if key in FOLLOW_UP_KEYS:
        if not INCIDENT_ENTRY_PATH_RE.fullmatch(path):
          raise ValueError(f'사고 항목(cases[].entries[]) 밖에서는 허용되지 않은 키: {path}.{key}')
        if not follow_up_key_ok(key, inner):
          raise ValueError(f'{key} 형식이 아님: {path}.{key}')
      if key == 'generated_at' and (parent not in GENERATED_AT_PARENTS or (parent is None and path != '$')):
        raise ValueError(f'최상위·analysis 밖에서는 허용되지 않은 키: {path}.{key}')
      if key == 'days':
        if path != '$':
          raise ValueError(f'최상위 밖에서는 허용되지 않은 키: {path}.{key}')
        validate_digest_days(inner)
      if key == 'registry' and inner is not None:
        if not isinstance(inner, dict) or not set(inner) <= REGISTRY_META_KEYS \
            or not all(isinstance(v, str) or v is None for v in inner.values()):
          raise ValueError(f'registry는 updated·coverage(문자열 또는 null)만 가진 객체여야 함: {path}.{key}')
      # AI 분석은 검토 상태(verification)를 밝힌 것만 싣는다.
      if key == 'analysis' and inner is not None:
        validate_analysis(inner, f'{path}.{key}')
      if key == 'first_reported' and inner is not None and calendar_date(inner) is None:
        raise ValueError(f'첫 보도일은 실제 날짜의 YYYY-MM-DD 또는 null이어야 함: {path}.{key}')
      if key == 'first_reported_by' and inner is not None and not date_ok(key, inner):
        raise ValueError(f'첫 보도 매체는 40자 이하 이름(링크 아님) 또는 null이어야 함: {path}.{key}')
      validate_public(inner, f'{path}.{key}', key)
  elif isinstance(value, list):
    for i, inner in enumerate(value):
      validate_public(inner, f'{path}[{i}]', parent)
  elif isinstance(value, str):
    if FORBIDDEN_VALUE_RE.search(value):
      raise ValueError(f'내부 흔적이 섞인 값: {path}')


def build_meta(vulns: list[dict[str, Any]], cases: list[dict[str, Any]], generated_at: str) -> dict[str, Any]:
  vuln_times = [v['detected_at'] for v in vulns if v['detected_at']]
  return {
    'schema': SCHEMA,
    'generated_at': generated_at,
    'counts': {
      'vulns': len(vulns),
      'incident_cases': len(cases),
      'incident_entries': sum(len(c['entries']) for c in cases),
      'analyses': sum(1 for v in vulns if v['analysis']),
    },
    'vuln_sources': [{'id': k, 'name': v} for k, v in SOURCE_NAMES.items()],
    'vuln_since': min(vuln_times) if vuln_times else None,
  }


def write_json(path: Path, data: Any) -> None:
  path.parent.mkdir(parents=True, exist_ok=True)
  tmp = path.with_suffix(path.suffix + '.tmp')
  tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1) + '\n', encoding='utf-8')
  tmp.replace(path)


def ensure_outside(target: Path, protected: Path) -> None:
  """출력 경로가 파이프라인 폴더 안이면 멈춘다(파이프라인 쪽 쓰기 방지)."""
  target, protected = target.resolve(), protected.resolve()
  if target == protected or target.is_relative_to(protected):
    raise SystemExit(f'출력 경로가 보호 폴더 안에 있다: {target}')


def run(args: argparse.Namespace) -> tuple[dict[str, Any], Report]:
  report = Report()
  rules = Rules.load(args.rules)
  # 발송된 보고에서 찾으면 collect_monitor가 상태를 바꾼다(뺌·제목 불일치·번호 없음)
  report.report_exclusions = [{**rule, 'status': 'report_not_found'} for rule in rules.report_exclusions.values()]
  report.report_judgments = [{**rule, 'status': 'report_not_found'} for rule in rules.report_judgments.values()]
  report.settings = {
    'incident_scope_publish': sorted(rules.scope_publish),
    'unclassified_financial_sectors': sorted(rules.financial_sectors),
    'ai_analysis_publish': rules.analysis_publish,
    **{f'{c.rules_key}_publish': rules.digests[c.rules_key][0] for c in DIGEST_CHANNELS},
  }
  generated_at = now_kst()
  vulns: list[dict[str, Any]] = []
  # 분석 공개 파일은 정책이 none이 아니면 취약점 DB 상태와 관계없이 늘 읽고 검사한다(none이면 읽지 않음).
  reviewed = load_reviewed(args.reviewed_analyses, rules, report) if rules.analysis_publish != 'none' else Reviewed()
  try:
    con = open_ro(args.vuln_db)
  except (FileNotFoundError, sqlite3.Error) as exc:
    report.warn(f'취약점 DB를 열지 못해 취약점 항목을 비워 둔다: {type(exc).__name__}')
  else:
    try:
      vulns = export_vulns(con, rules, report)
      attach_analyses(con, vulns, rules, report, args.vuln_output, args.vuln_receipts, args.note_root, reviewed)
    finally:
      con.close()
  registry = load_registry(args.registry, rules, report)
  load_watchlist(args.watchlist, rules, report)
  rules.warn_excluded_subjects(report)
  cases = export_incidents(args.incident_dir, rules, report, registry)
  count_check_status(cases, report)
  registry_meta = {'updated': registry.updated, 'coverage': registry.coverage} if registry else None
  outputs = {
    'vulns.json': {'schema': SCHEMA, 'generated_at': generated_at, 'items': vulns},
    'incidents.json': {'schema': SCHEMA, 'generated_at': generated_at, 'registry': registry_meta, 'cases': cases},
    'digests.json': {'schema': SCHEMA, 'generated_at': generated_at,
                     'days': export_digests(args.digest_dir, rules, report, generated_at[:10])},
    'ai-digests.json': {'schema': SCHEMA, 'generated_at': generated_at,
                        'days': export_digests(args.ai_digest_dir, rules, report, generated_at[:10], AI_DIGEST)},
    'meta.json': build_meta(vulns, cases, generated_at),
  }
  for data in outputs.values():
    validate_public(data)
  return outputs, report


REASON_LABELS = {  # 요약에 함께 적는 사람용 이름
  f'incident:{NON_FINANCIAL_REASON}': '비금융 범위 제외',
  'analysis:not_reviewed': '공개 파일에 기록 없는 AI 분석 비공개(검토 수정 필요 판정 포함)',
  'analysis:review_hash_mismatch': '공개 파일 레코드(검토 판정) 해시와 발송 결과문·수정본 불일치',
  'analysis:invalid_change_fields': '작성 이후 변경·수정 시각 형식 오류로 그 분석만 비공개',
  'analysis:policy_none': 'AI 분석 공개 안 함(설정)',
  f'incident:{REPORT_EXCLUSION_REASON}': '보고 단위 제외 목록',
  'incident:excluded_subject': '명시 제외 목록(비금융 기관)',
  'incident:sanction_word_no_official': '사고로 판정됐으나 제목에 제재 낱말, 공식 원문 없음',
  'digest:report_not_sent': '발송되지 않은 다이제스트 날짜',
  'digest:unparsed_day': '본문을 해석하지 못해 건너뛴 다이제스트 날짜',
  'digest:unverified_source': '원문을 확인하지 못했다고 표시된 다이제스트 항목',
  'digest:unpublishable_item': '링크 없음·차단 도메인·게시 금지 문자열로 뺀 다이제스트 항목',
  'ai_digest:report_not_sent': '발송·발행되지 않은 AI 보안 다이제스트 날짜',
  'ai_digest:unparsed_day': '본문을 해석하지 못해 건너뛴 AI 보안 다이제스트 날짜',
  'ai_digest:unverified_source': '원문을 확인하지 못했다고 표시된 AI 보안 다이제스트 항목',
  'ai_digest:unpublishable_item': '링크 없음·차단 도메인·게시 금지 문자열로 뺀 AI 보안 다이제스트 항목',
  'incident:unattributed_only': '원매체 미확인 전재·포털 링크뿐(독립 매체 0곳)',
}


def omission_review(report: Report) -> dict[str, Any]:
  """공개 데이터에 싣지 않은 사건 항목을 가른다. 발송되지 않은 보고의 항목은 센 대상이 아니다.
  - suspected(누락 의심): 낱말 규칙(미분류 판정)으로 빠졌거나, 모니터가 비금융으로 적었는데 명시 제외 목록 밖이거나, 제재를 사고로
    적은 듯하거나, 제재·조치인데 공식 원문이 없거나, 판정 값이 없어 낱말·제목 규칙으로 빠진 항목. 금융회사 사고인데 조용히 빠졌을 수 있어 사람이 본다. 사실이
    비금융이면 명시 제외 목록(incident_scope.excluded_subjects)이나 보고 단위 제외 목록에, 금융이면 판정 목록(report_judgments)에 더한다.
  - intended(의도한 제외): 사람이 정한 명시 규칙으로 뺀 것(보고 단위 제외 목록, 기준 데이터 제외 목록, 기준 데이터 범위
    「국내 관련」 같은 비금융 결정, 출처·확인 기준 미달 등). 사유별 건수만 센다.
  - judgment_files(판정 파일 이상): 시작 회차부터 판정 값을 쓰지 못한 회차.
  항목 key는 보고 회차+제목이라 같은 항목은 늘 같다(알림 중복 방지용)."""
  suspected: dict[str, dict[str, str]] = {}
  intended: Counter = Counter()
  for item in report.excluded_items:
    if item['section'] != 'incident' or item['reason'] == 'report_not_sent':
      continue
    if item['detail'].startswith((WORD_PREFIX, JUDGED_PREFIX)):
      stem = item.get('report') or ''
      key = hashlib.sha256(f'{stem}|{item["title"]}'.encode()).hexdigest()[:16]
      suspected.setdefault(key, {'key': key, 'title': item['title'], 'report': stem or '기준 데이터',
                                 'reason': item['detail'].removeprefix(WORD_PREFIX).removeprefix(JUDGED_PREFIX)})
    else:
      intended[item['reason']] += 1
  return {'suspected': list(suspected.values()), 'intended': dict(intended), 'judgment_files': report.judgment_files}


def summary_text(report: Report) -> str:
  lines = ['[내보내기 요약]']
  if report.settings:
    lines.append(f'  설정: 사고 공개 범위 {"·".join(report.settings["incident_scope_publish"]) or "(없음)"}'
                 f' · AI 분석 공개 {report.settings["ai_analysis_publish"]}'
                 f' · 다이제스트 {"켜짐" if report.settings["security_digest_publish"] else "꺼짐"}'
                 f' · AI 보안 다이제스트 {"켜짐" if report.settings["ai_security_digest_publish"] else "꺼짐"}')
  for key in sorted(report.counts):
    lines.append(f'  {key}: {report.counts[key]}')
  lines.append('[제외 사유별 수]')
  if not report.excluded:
    lines.append('  없음')
  for key in sorted(report.excluded):
    label = f' ({REASON_LABELS[key]})' if key in REASON_LABELS else ''
    lines.append(f'  {key}: {report.excluded[key]}{label}')
  listed = [x for x in report.excluded_items if x['reason'] in LISTED_REASONS]
  if listed:
    # 기준 데이터 제외 목록으로 빠진 항목은 이름까지 보인다(공식 원문이 나오면 다시 공개된다).
    lines.append('[기준 데이터 제외 목록으로 뺀 항목]')
    for item in listed:
      lines.append(f'  {item["section"]}:{item["reason"]} · {item["title"][:60]} ({item["detail"]})')
  outside = [x for x in report.excluded_items if x['reason'] == NON_FINANCIAL_REASON]
  if outside:
    # 항목마다 한 줄. 여러 항목이 묶인 줄기는 대표 제목 아래에 빠진 항목을 모두 적는다.
    by_case: dict[tuple[str, Any], list[dict[str, Any]]] = {}
    for n, item in enumerate(outside):
      by_case.setdefault(('case', item['case_id']) if item.get('case') else ('item', n), []).append(item)
    lines.append(f'[비금융 범위 제외] 항목 {len(outside)}건(사건 줄기 {len(by_case)}개)')
    for (kind, _), members in by_case.items():
      if kind == 'item':
        lines.append(f'  {members[0]["title"][:60]} ({members[0]["detail"]})')
        continue
      kept = members[0].get('case_kept', 0)
      lines.append(f'  줄기: {members[0]["case"][:60]}' + (f' (나머지 {kept}건은 공개)' if kept else ''))
      for item in members:
        lines.append(f'    - {item["title"][:60]} ({item["detail"]})')
  review = omission_review(report)
  # 경고 아님(게시 계속). 0건이어도 건수를 보인다.
  lines.append(f'[누락 의심] {len(review["suspected"])}건 · 의도한 제외 {sum(review["intended"].values())}건 · '
               f'판정 파일 이상 {len(review["judgment_files"])}회차')
  for item in review['suspected']:
    lines.append(f'  {item["title"][:60]} ({item["report"]} · {item["reason"]})')
  for item in review['judgment_files']:
    lines.append(f'  판정 파일 이상: {item["report"]} · {item["reason"]}')
  # 경고 아님(게시 계속). 모니터 판정이 기준 데이터·낱말 규칙과 다르거나 공유 URL로 잇지 않은 것. 사람이 원문으로 본다
  lines.append(f'[판정 차이] {len(report.judgment_review)}건')
  for item in report.judgment_review:
    lines.append(f'  {item["why"]} · {item["title"][:50]} ({item["detail"]}{" · " + item["report"] if item["report"] else ""})')
  if report.unclassified_published:
    lines.append(f'[미분류 사건 금융권 판정으로 공개] {len(report.unclassified_published)}건')
    for item in report.unclassified_published:
      lines.append(f'  {item["sector"]} · {item["title"][:60]}' + (f' (감시 목록: {item["watchlist"]})' if item.get('watchlist') else '')
                   + (f' → {item["scope"]}' if item.get('scope') == SCOPE_DOMESTIC else ''))
  if report.scope_review:
    # 국내 금융 근거 후보(감시 목록 이름)가 있는데 미분류로 둔 사건. 목록 업권·제외 이름을 고칠지 사람이 본다.
    lines.append(f'[국내 금융 근거 후보가 있으나 미분류로 둔 사건] {len(report.scope_review)}건')
    for item in report.scope_review:
      lines.append(f'  {item["title"][:60]} (감시 목록: {item["watchlist"]} · {item["why"]})')
  if report.type_review:
    # 사건 유형(event_type)과 제목 유형 규칙이 다른 기록. 기준 데이터는 고칠 후보다.
    lines.append(f'[유형 규칙과 맞지 않는 분류 후보] {len(report.type_review)}건')
    for item in report.type_review:
      lines.append(f'  {item["origin"]} · {item["title"][:60]} (유형 {item["type"]}, 제목 규칙 {item["title_type"]})')
  if report.unattributed_republished:
    # 독립 보도 수에 넣지 않은 링크. 기사 표기를 확인해 rules.json republisher_domains.attributions에 더할 후보다.
    lines.append(f'[원매체 미확인 전재 링크] {len(report.unattributed_republished)}건')
    for item in report.unattributed_republished:
      lines.append(f'  {item["section"]} · {item["title"][:50]} · {item["url"]}')
  if report.report_exclusions:
    # 보고 단위 제외 목록(rules.json report_exclusions)의 항목마다 적용 결과와 사유를 이름과 함께 보인다.
    done = sum(1 for x in report.report_exclusions if x['status'] == 'excluded')
    lines.append(f'[보고 단위 제외 목록] {len(report.report_exclusions)}건 중 {done}건 뺌')
    for item in report.report_exclusions:
      lines.append(f'  {item["report"]} {item["index"]}번 · {item["title_prefix"][:60]} · {item["reason"]}'
                   f' ({item["decided"]} {item["basis"]}) · {REPORT_EXCLUSION_STATUS[item["status"]]}')
  if report.report_judgments:
    done = Counter(x['status'] for x in report.report_judgments)
    lines.append(f'[보고 단위 판정 목록] {len(report.report_judgments)}건 중 {done["applied"]}건 적용 · 어긋남 {done["mismatch"]}건 · '
                 f'발송된 보고에 없음 {done["report_not_found"]}건')
  # 경고 아님(게시 계속). 날짜 줄의 첫 보도일이 없는 사건과 dates.json 점검. 0건이어도 건수를 보인다
  lines.append(f'[첫 보도 날짜 없는 사건] {len(report.first_reported_missing)}건')
  for item in report.first_reported_missing:
    lines.append(f'  {item["title"][:50]} ({"·".join(item["event_keys"]) or "key 없음"}'
                 f'{" · 보고 " + "·".join(item["reports"]) if item["reports"] else ""})')
  missing = [x['report'] for x in report.dates_review if x['problem'] == 'missing']
  others = [x for x in report.dates_review if x['problem'] != 'missing']
  lines.append(f'[날짜 파일 점검(dates.json)] 없는 회차 {len(missing)}개 · 그 밖 {len(others)}건')
  if missing:
    lines.append(f'  없음: {", ".join(missing)}')
  for item in others:
    detail = ' · '.join(str(item[k]) for k in ('key', 'field', 'value') if item.get(k))
    lines.append(f'  {item["problem"]} · {item["report"]}' + (f' · {detail}' if detail else ''))
  # 요약 7칸. 쓰지 못한 요약은 경고에도 있다. 회차마다 없는 파일은 옮기는 동안 많아 건수만 보인다
  kinds = Counter(x['problem'] for x in report.summary_review)
  lines.append(f'[요약 7칸 점검(summary.json·slot)] 7칸 카드 {report.counts["incident_cases_summary:7칸"]}개 · 지금 문장 카드 '
               f'{report.counts["incident_cases_summary:지금 문장"]}개(일부만 7칸이라 되돌림 {kinds.pop("mixed", 0)}개) · '
               f'파일 없는 회차 {kinds.pop("missing", 0)}개 · 그 밖 {kinds.total()}건')
  for item in report.summary_review:
    if item['problem'] != 'missing':
      detail = ' · '.join([*(item[k] for k in ('report', 'key') if item.get(k)), *item.get('slots', []), *item.get('plain', [])])
      lines.append(f'  {item["problem"]} · {detail}')
  # 경고 아님(게시 계속). 기준 데이터 대조일보다 뒷날 보고의 규모·유출 항목 사실. 0건이어도 건수를 보인다
  lines.append(f'[기준 데이터 갱신 후보(registry_stale)] {len(report.registry_stale)}건')
  for item in report.registry_stale:
    lines.append(f'  {item["case"][:50]} (기준 {item["registry_since"]}) ← {item["report"]} · {item["title"][:50]}')
  lines.append(f'[경고] {len(report.warnings)}건')
  return '\n'.join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
  parser = argparse.ArgumentParser(description='SecuRadar 공개 JSON 내보내기(파이프라인 데이터 읽기 전용)')
  parser.add_argument('--dry-run', action='store_true', help='파일을 쓰지 않고 항목 수·제외 사유만 출력')
  parser.add_argument('--vuln-db', type=Path, default=DEFAULTS['vuln_db'])
  parser.add_argument('--vuln-output', type=Path, default=DEFAULTS['vuln_output'])
  parser.add_argument('--vuln-receipts', type=Path, default=DEFAULTS['vuln_receipts'])
  parser.add_argument('--incident-dir', type=Path, default=DEFAULTS['incident_dir'])
  parser.add_argument('--registry', type=Path, default=None,
                      help='금융권 사고 기준 데이터 JSON(기본: rules.json incident_registry.path)')
  parser.add_argument('--watchlist', type=Path, default=None,
                      help='금융회사 감시 목록 JSON(기본: rules.json financial_watchlist.path)')
  parser.add_argument('--digest-dir', type=Path, default=DEFAULTS['digest_dir'])
  parser.add_argument('--ai-digest-dir', type=Path, default=DEFAULTS['ai_digest_dir'])
  parser.add_argument('--note-root', type=Path, default=DEFAULTS['note_root'])
  parser.add_argument('--reviewed-analyses', type=Path, default=None,
                      help='검토 통과 AI 분석 공개 파일(기본: rules.json ai_analysis.reviewed_path)')
  parser.add_argument('--rules', type=Path, default=DEFAULTS['rules'])
  parser.add_argument('--out-dir', type=Path, default=DEFAULTS['out_dir'])
  parser.add_argument('--report', type=Path, default=DEFAULTS['report'])
  parser.add_argument('--protected', type=Path, default=NEWSLETTER, help='쓰기 금지 폴더(기본: ~/newsletter)')
  return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
  args = parse_args(argv)
  if not args.dry_run:
    ensure_outside(args.out_dir, args.protected)
    ensure_outside(args.report, args.protected)
  try:
    outputs, report = run(args)
  except RegistryFormatError as exc:  # 기준 데이터 형식 오류: 아무 파일도 쓰지 않는다
    print(f'[실패] 금융권 사고 기준 데이터 형식 오류: {exc}', file=sys.stderr)
    return 2
  except ReviewedFormatError as exc:  # 검토 통과 분석 공개 파일 schema·형식 오류: 아무 파일도 쓰지 않는다
    print(f'[실패] Codex 검토 통과 AI 분석 파일 형식 오류: {exc}', file=sys.stderr)
    return 2
  except RulesError as exc:  # rules.json 공개 정책 설정 오류: 아무 파일도 쓰지 않는다
    print(f'[실패] rules.json 설정 오류: {exc}', file=sys.stderr)
    return 2
  except ValueError as exc:  # 공개 검증 실패: 아무 파일도 쓰지 않는다
    print(f'[실패] 공개 데이터 검증 실패: {exc}', file=sys.stderr)
    return 2
  print(summary_text(report))
  if args.dry_run:
    return 0
  for name, data in outputs.items():
    write_json(args.out_dir / name, data)
  write_json(args.report, {
    'generated_at': outputs['meta.json']['generated_at'],
    'counts': dict(report.counts),
    'excluded': dict(report.excluded),
    'warnings': report.warnings,
    'excluded_items': report.excluded_items,
    'omission_review': omission_review(report),
    'unmatched_exclusions': report.unmatched_exclusions,
    'settings': report.settings,
    'unclassified_published': report.unclassified_published,
    'unattributed_republished': report.unattributed_republished,
    'report_exclusions': report.report_exclusions,
    'report_judgments': report.report_judgments,
    'judgment_review': report.judgment_review,
    'registry_stale': report.registry_stale,
    'scope_review': report.scope_review,
    'type_review': report.type_review,
    'first_reported_missing': report.first_reported_missing,
    'dates_review': report.dates_review,
    'summary_review': report.summary_review,
  })
  print(f'[저장] {args.out_dir.name}/{", ".join(outputs)} · 검토 보고 {args.report.name}')
  return 0


if __name__ == '__main__':
  sys.exit(main())
