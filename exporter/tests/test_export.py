"""SecuRadar 내보내기 테스트. 운영 DB 대신 임시 폴더에 만든 픽스처만 쓴다.

실행: python3 -m unittest discover -s exporter/tests -v
"""

from __future__ import annotations

import hashlib
import json
import types
import os
import shutil
import sqlite3
import sys
import tempfile
import tracemalloc
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import export_data as ex  # noqa: E402


# 다이제스트 스위치(rules.json security_digest)가 켜져도 시험이 운영 파일을 읽지 않게 기본 경로를 오늘 1건짜리 임시 폴더로 바꾼다.
_DIGEST = tempfile.TemporaryDirectory()
for _key, _header in (('digest_dir', '보안 데일리 다이제스트 · {} (수집'), ('ai_digest_dir', 'AI 보안 주간 다이제스트 · {} (지난 7일, 수집')):
  ex.DEFAULTS[_key] = Path(_DIGEST.name) / _key
  for _name, _text in ((f'output/{ex.now_kst()[:10]}.md', f'{_header.format(ex.now_kst()[:10])} 1건 → 선정 1건)\n'
                        '■ 국내\n· 예시 — [예시](https://news.example/a)\n'),
                       (f'receipts/{ex.now_kst()[:10]}.json', '{"status": "sent"}')):
    (ex.DEFAULTS[_key] / _name).parent.mkdir(parents=True)
    (ex.DEFAULTS[_key] / _name).write_text(_text, encoding='utf-8')

NOTE_BODY = """---
type: knowledge
status: draft
agent: claude
model: example-claude-model
---

# CVE-2099-0001 테스트 노트
"""

# 알림 ② 결과문(vuln-monitor 형식). 내보내기는 이 본문을 해시로만 쓰고, 화면 문장은 검토 통과 레코드에서 가져온다.
ANALYSIS_NEW = """🛡️ 취약점 분석 결과
위험도: 🔴 심각 · CVSS 9.8 (v3.1) · KEV 등재(악용 확인, CISA 조치기한 2026-12-11) · EPSS 45.20% · Cisco SIR Critical
요청: 사용자

CVE-2099-0001
테스트 제품 · 인증 우회
테스트 벤더 · 11-20 공개

━━━━━━━━━━━━━━━
📌 한눈에 보기
• 위험도: CVSS 3.1 9.8 Critical (벤더)
• 조치: 1.2.3 이상

━━━━━━━━━━━━━━━
① 영향 버전
• 1.0 ~ 1.2.2 → 취약
  - 해결: 1.2.3

⑤ 대응
1. 1.2.3으로 업데이트

━━━━━━━━━━━━━━━
❓ 확인 필요
• 없음

📝 Obsidian 노트
10-Knowledge/Cybersecurity/CVE-2099-0001 테스트.md
/Users/someone/AI/secret/path.md

🔗 출처
[벤더 권고](https://vendor.example.com/advisory/1) · [NVD](https://nvd.nist.gov/vuln/detail/CVE-2099-0001)
"""

ANALYSIS_BLOCKED = """🛡️ 취약점 분석 결과
위험도: ⚪ 미확인
자동 분석 사유: CVSS 9.6(심각)

CVE-2099-0003

📌 한눈에 보기
• 위험도: 미확인

🔗 출처
[참고](https://blocked.example/some/page)
"""

FINISHED = '2026-11-20T10:20:00+09:00'  # Fixture.request의 분석 완료 시각(requests.finished_at)
REVIEWED_AT = '2026-11-20T10:44:00+09:00'

# vuln-monitor 연동 계약의 작성 이후 변경 모의 값(kind별 하나씩)
CHANGE_KEV = {'kind': 'kev_added', 'material': True, 'at': '2026-11-27', 'before': '미등재',
              'after': '등재 (CISA 조치기한 2026-12-18)',
              'source': {'name': 'CISA KEV', 'url': 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'}}
CHANGE_BAND = {'kind': 'cvss_band', 'material': True, 'at': '2026-11-27T19:30:00+09:00', 'before': '8.8 높음',
               'after': '9.1 심각', 'source': {'name': 'NVD', 'url': 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001'}}
CHANGE_SCORE = {'kind': 'cvss_score', 'material': False, 'at': '2026-11-27T19:30:00+09:00', 'before': '9.8',
                'after': '9.6', 'source': {'name': 'CVE.org', 'url': 'https://www.cve.org/CVERecord?id=CVE-2099-0001'}}
CHANGE_EPSS = {'kind': 'epss', 'material': False, 'at': '2026-11-28', 'before': '45.20%', 'after': '61.30%',
               'source': {'name': 'FIRST EPSS', 'url': 'https://api.first.org/data/v1/epss?cve=CVE-2099-0001'}}
REVISED_AT = '2026-11-28T09:52:00+09:00'
# 검토 불합격 뒤 고친 수정본(output/req-<id>-r<n>.md, 보내지 않아 영수증 없음)
ANALYSIS_REVISED = ANALYSIS_NEW.replace('• 조치: 1.2.3 이상', '• 조치: 1.2.3 이상 (1.2.2-hotfix 포함 여부는 벤더 확인)')
# 위험도 줄이 없는 이전 형식. vuln-monitor는 risk를 추정하지 않고 모두 null로 싣는다.
ANALYSIS_LEGACY = ANALYSIS_NEW.replace(ANALYSIS_NEW.splitlines()[1] + '\n', '')
RISK_NULL = {'severity': None, 'cvss': None, 'cvss_version': None, 'cvss_source': None, 'kev': None,
             'kev_due_date': None, 'epss': None, 'agency_ratings': []}


def lines(*texts: str | tuple[str, int]) -> list[dict]:
  return [{'text': t, 'level': 0} if isinstance(t, str) else {'text': t[0], 'level': t[1]} for t in texts]


def review_record(target: str, body: str, *, analyzed_at: str = FINISHED, **overrides) -> dict:
  """vuln-monitor 공개 파일(vuln-analysis-public/1)의 레코드 하나. result_sha256은 결과문 strip()의 SHA-256."""
  cve = target.upper() if ex.CVE_RE.fullmatch(target) else None
  record = {
    'schema': 'vuln-analysis-public/1', 'target': target, 'cve': cve, 'advisory': None if cve else 'ADV-2026-01',
    'product': '테스트 제품', 'flaw_type': '인증 우회',
    'headline': [cve or 'ADV-2026-01', '테스트 제품 · 인증 우회', '테스트 벤더 · 11-20 공개'],
    'risk': {'severity': '심각', 'cvss': 9.8, 'cvss_version': '3.1', 'cvss_source': None, 'kev': True,
             'kev_due_date': '2026-12-11', 'epss': 0.452, 'agency_ratings': ['Cisco SIR Critical']},
    'summary': lines('위험도: CVSS 3.1 9.8 Critical (벤더)', '조치: 1.2.3 이상'),
    'affected_versions': lines('1.0 ~ 1.2.2 → 취약', ('해결: 1.2.3', 1)),
    'conditions': [], 'cause': [], 'impact': [],
    'response': lines('1. 1.2.3으로 업데이트'),
    'open_questions': lines('재시작 없이 적용되는지', ('벤더 문서에 언급 없음', 1)),
    'sources': [{'name': '벤더 권고', 'url': 'https://vendor.example.com/advisory/1'},
                {'name': 'NVD', 'url': 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001'}],
    'analyzed_at': analyzed_at, 'reviewed_at': REVIEWED_AT, 'reviewer': 'Codex',
    'result_sha256': ex.hashlib.sha256(body.strip().encode('utf-8')).hexdigest(),
  }
  record.update(overrides)
  return record


def report_md(when: str, items: list[str]) -> str:
  head = f'🛡️ 금융권 침해사고 모니터 | {when} KST\n\n'
  return head + '\n\n'.join(items) + '\n'


def reg_event(subject: str, *, event_type: str = 'data_leak', period: str = '2026-11', domain: str = 'incident',
              verification: str = '복수 보도', urls: tuple[str, ...] = (), title: str | None = None,
              scope: str = '국내 금융', sector: str = '은행', dates: dict | None = None, facts: list | None = None,
              related_keys: list | None = None, monitor_reports: list | None = None) -> dict:
  """기준 데이터(financial-incident-registry/1) 사건 하나. 내부 메모 필드(notes 등)도 운영 파일처럼 채운다."""
  key = f'{domain}|{ex.event_slug(subject)}|{event_type}|{period}'
  return {
    'subject_label': subject, 'domain': domain, 'subject': ex.event_slug(subject), 'event_type': event_type,
    'period': period, 'title': title or f'{subject} 사건', 'sector': sector, 'scope': scope,
    'verification': verification, 'dates': dates or {'occurred': '', 'detected': '', 'disclosed': ''},
    'status': '내부 상태 메모: excluded_non_official 참고', 'facts': facts or [{'type': 'victim', 'value': subject}],
    'urls': list(urls), 'notes': '내부 메모: 공개하면 안 됨', 'monitor_reports': monitor_reports or [],
    'related_keys': related_keys or [], 'event_key': key,
  }


NO_SUBJECT = '미분류 · 사건 기관(subject) 없음(금융당국·유관기관 주어 제목 아님)'


def manifest(*items: tuple[str, ...], period: str = '2026-11') -> list[dict]:
  """보고의 manifest(.events.json) 사건 목록. (subject, url[, domain[, event_type]])마다 그 URL로 맞는 사건 하나.

  미분류 사건은 URL로 확정된 manifest subject가 있어야 공개되므로, 범위 판정이 아닌 규칙을 시험하는
  모니터 항목에도 붙인다."""
  out = []
  for subject, url, *rest in items:
    domain = rest[0] if rest else 'incident'
    event_type = rest[1] if len(rest) > 1 else ('sanction' if domain == 'regulation' else 'data_leak')
    out.append({'domain': domain, 'subject': subject, 'event_type': event_type, 'period': period,
                'title': 't', 'facts': [], 'urls': [url]})
  return out


# 시험용 명시 제외 목록과 비금융 표지(가상 기관). rules.json의 형식 예시에 기대지 않도록 시험 설정에 직접 넣는다.
SYNTH_EXCLUDED = {'items': [
  {'name': '가상공제중앙회', 'aliases': ['가상공제회', '해오름공제'], 'reason': '공제 사업을 하는 단체(시험)', 'decided': '2000.01.01.', 'basis': '시험'},
  {'name': '가상전력공사', 'aliases': ['가상전력'], 'reason': '공기업(시험)', 'decided': '2000.01.01.', 'basis': '시험'},
  {'name': '가상조폐공사', 'aliases': ['가상조폐', '누리상품권-앱'], 'reason': '공기업의 상품권 플랫폼(시험)', 'decided': '2000.01.01.', 'basis': '시험'}]}
SYNTH_SCOPE = {'excluded_subjects': SYNTH_EXCLUDED, 'non_financial_regex': '해오름공제|가상공제|가상전력|가상조폐|누리상품권'}


# 가상 사건 시험의 출처 도메인. 운영 rules.json의 분류에 같은 성격으로 더한 시험용 분류 규칙이다(가상 매체·당국·포털·
# 옮겨 싣는 사이트). 실제 매체·당국 도메인은 출처 분류 함수 자체를 보는 SourceNamesTest·OutletCountTest에만 쓴다.
SYNTH_MEDIA = {
  'wire-a.example': '가상통신', 'news-b.example': '가상전자신문', 'news-c.example': '가상일간', 'news-d.example': '가상속보',
  'news-e.example': '가상경제신문', 'news-f.example': '가상금융신문', 'news-g.example': '가상석간', 'news-h.example': '가상머니',
  'wire-r.example': '가상와이어', 'news-j.example': '가상보안신문', 'news-k.example': '가상타임스', 'news-l.example': '가상디지털',
  'news-m.example': '가상매일', 'news-n.example': '가상핌', 'news-o.example': '가상아침', 'news-p.example': '가상투데이',
  'news-q.example': '가상주간', 'news-s.example': '가상아시아', 'wire-center.example': '가상통신 센터',
}
SYNTH_GROUPS = {'가상통신': ['wire-a.example', 'wire-center.example']}  # 한 언론사의 두 누리집(운영 규칙의 연합뉴스 묶음 자리)
SYNTH_AUTHORITY = {'fsa.example': '가상감독원', 'fsc.example': '가상금융위원회', 'pipa.example': '가상개인정보위원회'}
SYNTH_PORTALS = ['portal-a.example', 'portal-c.example']
SYNTH_REPOST = {'repost.example': '가상전재'}       # 다른 매체 기사를 옮겨 싣는 사이트(운영 규칙의 서플 자리)
SYNTH_MIXED = {'wire-tv.example': '가상방송'}       # 자체 기사도 싣는 언론사(운영 규칙의 WBTV 자리)


def synth_rules() -> dict:
  """운영 rules.json + 시험용 출처 분류 규칙. 운영 분류는 그대로 두고 가상 도메인만 더한다."""
  rules = json.loads(ex.DEFAULTS['rules'].read_text(encoding='utf-8'))
  rules['authority_domains']['suffixes'] += list(SYNTH_AUTHORITY)
  rules['media_domains']['suffixes'] += [*SYNTH_MEDIA, *SYNTH_MIXED]
  rules['aggregator_domains']['suffixes'] += SYNTH_PORTALS
  rules['republisher_domains']['suffixes'] += list(SYNTH_REPOST)
  rules['republisher_domains']['mixed_suffixes'] += list(SYNTH_MIXED)
  rules['outlet_groups']['groups'].update(SYNTH_GROUPS)
  rules['source_names']['suffixes'].update({**SYNTH_MEDIA, **SYNTH_AUTHORITY, **SYNTH_REPOST, **SYNTH_MIXED})
  return rules


_SYNTH_DIR = tempfile.TemporaryDirectory(prefix='synth-rules-')  # 시험 프로세스가 끝나면 지운다
TEST_RULES = Path(_SYNTH_DIR.name) / 'rules.json'
TEST_RULES.write_text(json.dumps(synth_rules(), ensure_ascii=False), encoding='utf-8')


def rules_file(root: Path, scope: dict | None = None, **top) -> str:
  """시험용 분류 규칙(TEST_RULES)에서 최상위 절(top)과 incident_scope 값(scope)만 바꾼 설정 파일 경로. 명시 제외 목록·
  비금융 표지는 SYNTH_SCOPE를 기본으로 쓴다. 판정 목록은 시험마다 따로 주고 주지 않으면 비운다."""
  rules = json.loads(TEST_RULES.read_text(encoding='utf-8'))
  rules.update({'report_judgments': {'items': []}, **top})
  rules['incident_scope'].update({**SYNTH_SCOPE, **(scope or {})})
  path = root / f'test-rules-{len(list(root.glob("test-rules-*")))}.json'
  path.write_text(json.dumps(rules, ensure_ascii=False), encoding='utf-8')
  return str(path)


def key_links(*bundles: tuple[str, ...], period: str = '2026-11') -> dict:
  """incident_key_links 절. 묶음은 기관 이름(유출 사건) 또는 사건 key 전체. 확정 key가 다른 기록은 공유 URL로 묶이지 않으므로
 , 한 줄기에 다른 기관이 든 경우를 시험할 때 쓴다."""
  return {'items': [{'keys': [k if '|' in k else f'incident|{ex.event_slug(k)}|data_leak|{period}' for k in keys],
                     'decided': '2000.01.01.', 'basis': '시험'} for keys in bundles]}


def judged_event(subject: str, urls: list[str], items: list[int], scope: str = '국내 금융', sector: str | None = '은행', *,
                 domain: str = 'incident', event_type: str = 'data_leak', period: str = '2026-12', **extra) -> dict:
  """events.json schema 2 사건 하나. 비금융이면 sector를 쓰지 않는다."""
  event = {'domain': domain, 'subject': subject, 'event_type': event_type, 'period': period, 'title': 't', 'facts': [],
           'urls': urls, 'items': items, 'scope': scope}
  return {**event, **({'sector': sector} if scope != '비금융' else {}), **extra}


class Fixture:
  """임시 폴더에 운영과 같은 구조의 vuln.db·출력·영수증·사고 보고를 만든다."""

  def __init__(self, root: Path):
    self.root = root
    self.vuln_dir = root / 'newsletter' / 'vuln-monitor'
    self.db = self.vuln_dir / 'state' / 'vuln.db'
    self.output = self.vuln_dir / 'output'
    self.receipts = self.vuln_dir / 'receipts'
    self.incident = root / 'newsletter' / 'financial-incident-monitor'
    self.note_root = root / 'vault' / 'Cybersecurity'
    self.site = root / 'site'
    self.registry_path = root / 'bot' / 'data' / 'financial-incidents-2026.json'
    self.reviewed_path = self.vuln_dir / 'state' / 'public' / 'vuln-analyses.json'
    self.watchlist_path = self.incident / 'reference' / 'financial-watchlist.json'
    for d in (self.db.parent, self.output, self.receipts, self.incident / 'output',
              self.incident / 'receipts', self.note_root, self.site):
      d.mkdir(parents=True, exist_ok=True)
    self.con = sqlite3.connect(self.db)
    self.con.executescript('''
      CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT);
      CREATE TABLE seen (source TEXT, item_id TEXT, title TEXT, seen_at TEXT, PRIMARY KEY (source, item_id));
      CREATE TABLE alerts (message_id INTEGER PRIMARY KEY, source TEXT, item_id TEXT, url TEXT, cves TEXT, sent_at TEXT);
      CREATE TABLE requests (id INTEGER PRIMARY KEY, target TEXT NOT NULL, status TEXT NOT NULL,
        requested_at TEXT, started_at TEXT, finished_at TEXT, note TEXT, reason TEXT);
      CREATE TABLE msrc (cve TEXT PRIMARY KEY, title TEXT, severity TEXT, exploited INTEGER, score TEXT);
    ''')
    self.con.execute("INSERT INTO kv VALUES ('telegram_offset', '123456789')")
    self.next_message = 1000
    self.rules_path = rules_file(root)
    self.registry([])  # 기본은 사건 없는 기준 데이터(운영 파일을 읽지 않도록 늘 경로를 지정한다)
    self.watchlist([])  # 감시 목록도 늘 경로를 지정한다. 기본은 빈 목록(기존 규칙만, 경고 없음)
    # 검토 통과 분석 공개 파일도 늘 경로를 지정한다. 기본은 붙을 공지가 없는 레코드 1건(파일 없음·빈 items 경고가
    # 다른 시험의 경고 수에 섞이지 않게).
    self.review_items = [review_record('CVE-2099-9001', '붙을 공지 없는 결과문')]
    self.reviewed()

  def reviewed(self, items: list[dict] | None = None, *, raw: str | None = None, **top) -> None:
    """검토 통과 분석 공개 파일을 쓴다. raw가 있으면 그 원문 그대로(형식 오류 시험용)."""
    if items is not None:
      self.review_items = items
    self.reviewed_path.parent.mkdir(parents=True, exist_ok=True)
    if raw is not None:
      self.reviewed_path.write_text(raw, encoding='utf-8')
      return
    data = {'schema': 'vuln-analysis-public/1', 'generated_at': '2026-11-20T10:45:00+09:00', 'items': self.review_items}
    data.update(top)
    self.reviewed_path.write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')

  def watchlist(self, entries: list[dict], *, raw: str | None = None, **top) -> None:
    """금융회사 감시 목록(financial-watchlist/1)을 쓴다. raw가 있으면 그 원문 그대로(형식 오류 시험용)."""
    self.watchlist_path.parent.mkdir(parents=True, exist_ok=True)
    if raw is not None:
      self.watchlist_path.write_text(raw, encoding='utf-8')
      return
    data = {'schema': 'financial-watchlist/1', 'title': '시험 목록', 'count': len(entries), 'entries': entries}
    data.update(top)
    self.watchlist_path.write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')

  def review(self, target: str, body: str, **overrides) -> dict:
    """검토를 통과한 레코드 하나를 공개 파일에 더한다."""
    record = review_record(target, body, **overrides)
    self.reviewed([*self.review_items, record])
    return record

  def registry(self, events: list[dict], excluded: list | None = None, not_incidents: list | None = None,
               **top) -> None:
    data = {
      'schema': 'financial-incident-registry/1', 'agent': 'claude', 'model': 'internal-model-name',
      'created': '2026-11-25', 'coverage': '2026-01-01 ~ 2026-11-25 공개 건', 'key_rule': '내부 규칙 메모',
      'updated': '2026-11-25', 'caution': ['내부 주의 메모'],
      'aggregates': [{'as_of': '2026-11', 'source': '집계', 'value': '내부 집계', 'urls': ['https://www.fsc.example/agg']}],
      'excluded_non_official': excluded or [], 'not_incidents': not_incidents or [], 'events': events,
    }
    data.update(top)
    self.registry_path.parent.mkdir(parents=True, exist_ok=True)
    self.registry_path.write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')

  def alert(self, source: str, item_id: str, title: str, url: str, cves: list[str],
            sent_at: str = '2026-11-20T09:00:00+09:00') -> None:
    self.con.execute('INSERT OR IGNORE INTO seen VALUES (?, ?, ?, ?)', (source, item_id, title, sent_at))
    self.next_message += 1
    self.con.execute('INSERT INTO alerts VALUES (?, ?, ?, ?, ?, ?)',
                     (self.next_message, source, item_id, url, json.dumps(cves), sent_at))

  def kev(self, cve: str, name: str = 'KEV 항목') -> None:
    self.con.execute('INSERT OR IGNORE INTO seen VALUES (?, ?, ?, ?)', ('kev', cve, name, '2026-11-18T19:30:00+09:00'))

  def request(self, rid: int, target: str, body: str, status: str = 'done', receipt: str = 'sent') -> None:
    note = self.note_root / f'{target}.md'
    note.write_text(NOTE_BODY, encoding='utf-8')
    self.con.execute('INSERT INTO requests VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                     (rid, target, status, '2026-11-20T10:00:00+09:00', '2026-11-20T10:01:00+09:00',
                      '2026-11-20T10:20:00+09:00', str(note), 'Traceback (most recent call last): secret'))
    (self.output / f'req-{rid}.md').write_text(body, encoding='utf-8')
    (self.receipts / f'req-{rid}.json').write_text(
      json.dumps({'status': receipt, 'sha256': 'ab' * 32, 'message_ids': [555, 556]}), encoding='utf-8')

  def incident_report(self, stem: str, body: str, receipt: str | None = 'sent',
                      events: list[dict] | None = None) -> None:
    (self.incident / 'output' / f'{stem}.md').write_text(body, encoding='utf-8')
    if receipt:
      (self.incident / 'receipts' / f'{stem}.json').write_text(
        json.dumps({'status': receipt, 'sha256': 'cd' * 32, 'message_ids': [777]}), encoding='utf-8')
    if events is not None:
      (self.incident / 'output' / f'{stem}.events.json').write_text(
        json.dumps({'schema': 1, 'events': events, 'body_sha256': 'ef' * 32}), encoding='utf-8')

  def judged_report(self, stem: str, items: list[str], events: list[dict], receipt: str | None = 'sent', /, **top) -> None:
    """모니터 판정 값이 있는 회차(events.json schema 2)."""
    day, hour = stem.split('_')
    self.incident_report(stem, report_md(f'{day.replace("-", ".")}. {hour[:2]}:02', items), receipt)
    data = {'schema': 2, 'channel': 'financial-incident-monitor', 'stem': stem, 'events': events, **top}
    (self.incident / 'output' / f'{stem}.events.json').write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')

  def dates(self, file_stem: str, events: list[dict] | None = None, *, raw: str | None = None, **top) -> None:
    """모니터 회차의 날짜 파일(<stem>.dates.json, schema 1). raw가 있으면 그 원문 그대로(형식 오류 시험용)."""
    path = self.incident / 'output' / f'{file_stem}.dates.json'
    data = {'schema': 1, 'stem': file_stem, 'events': events or []}
    data.update(top)
    path.write_text(raw if raw is not None else json.dumps(data, ensure_ascii=False), encoding='utf-8')

  def args(self, *extra: str):
    self.con.commit()
    return ex.parse_args([
      '--vuln-db', str(self.db), '--vuln-output', str(self.output), '--vuln-receipts', str(self.receipts),
      '--incident-dir', str(self.incident), '--note-root', str(self.note_root),
      '--out-dir', str(self.site / 'data'), '--report', str(self.site / 'reports' / 'r.json'),
      '--protected', str(self.root / 'newsletter'), '--registry', str(self.registry_path),
      '--reviewed-analyses', str(self.reviewed_path), '--watchlist', str(self.watchlist_path),
      '--rules', self.rules_path, *extra,
    ])

  def run(self):
    return ex.run(self.args())

  def close(self) -> None:
    self.con.close()


class ExportTestCase(unittest.TestCase):
  def setUp(self):
    self.tmp = tempfile.TemporaryDirectory()
    self.fx = Fixture(Path(self.tmp.name))

  def tearDown(self):
    self.fx.close()
    self.tmp.cleanup()

  def vulns(self, outputs):
    return outputs['vulns.json']['items']

  def entries(self, outputs):
    return [e for c in outputs['incidents.json']['cases'] for e in c['entries']]


class ReadOnlyTest(ExportTestCase):
  def test_open_ro_rejects_writes_and_leaves_file_untouched(self):
    self.fx.alert('kisa', '1', '공지', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=1', [])
    self.fx.con.commit()
    before = (self.fx.db.stat().st_mtime_ns, self.fx.db.stat().st_size, sorted(os.listdir(self.fx.db.parent)))
    con = ex.open_ro(self.fx.db)
    try:
      with self.assertRaises(sqlite3.OperationalError):
        con.execute("INSERT INTO kv VALUES ('x', 'y')")
      self.assertEqual(con.execute('SELECT COUNT(*) FROM alerts').fetchone()[0], 1)
    finally:
      con.close()
    after = (self.fx.db.stat().st_mtime_ns, self.fx.db.stat().st_size, sorted(os.listdir(self.fx.db.parent)))
    self.assertEqual(before, after)

  def test_open_ro_does_not_create_missing_db(self):
    missing = self.fx.root / 'none' / 'vuln.db'
    with self.assertRaises(FileNotFoundError):
      ex.open_ro(missing)
    self.assertFalse(missing.exists())

  def test_full_export_writes_nothing_under_pipeline_folder(self):
    self.fx.alert('kisa', '1', '공지', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=1', [])
    self.fx.request(1, 'CVE-2099-0001', ANALYSIS_NEW)
    self.fx.con.commit()
    self.fx.close()
    pipeline = self.fx.root / 'newsletter'
    snapshot = {p: p.stat().st_mtime_ns for p in pipeline.rglob('*')}
    self.assertEqual(ex.main([str(a) for a in self._argv()]), 0)
    self.assertEqual(snapshot, {p: p.stat().st_mtime_ns for p in pipeline.rglob('*')})
    self.assertTrue((self.fx.site / 'data' / 'vulns.json').is_file())
    self.fx.con = sqlite3.connect(':memory:')  # tearDown용

  def _argv(self):
    fx = self.fx
    return ['--vuln-db', fx.db, '--vuln-output', fx.output, '--vuln-receipts', fx.receipts,
            '--incident-dir', fx.incident, '--note-root', fx.note_root, '--out-dir', fx.site / 'data',
            '--report', fx.site / 'reports' / 'r.json', '--protected', fx.root / 'newsletter',
            '--registry', fx.registry_path, '--reviewed-analyses', fx.reviewed_path,
            '--watchlist', fx.watchlist_path]

  def test_refuses_output_inside_pipeline_folder(self):
    with self.assertRaises(SystemExit):
      ex.ensure_outside(self.fx.root / 'newsletter' / 'site-data', self.fx.root / 'newsletter')


class PublicFieldsTest(ExportTestCase):
  def test_internal_fields_are_absent(self):
    self.fx.alert('kev', 'CVE-2099-0001', 'Test Product Auth Bypass', 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001',
                  ['CVE-2099-0001'])
    self.fx.kev('CVE-2099-0001')
    self.fx.request(1, 'CVE-2099-0001', ANALYSIS_NEW)
    record = self.fx.review('CVE-2099-0001', ANALYSIS_NEW)
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 테스트은행 정보 유출\n핵심 요약: 테스트.\n영향·대응: 조사 중.\n'
      '출처: [가상감독원](https://www.fsa.example/a) · [가상통신](https://www.wire-a.example/b)',
    ]))
    outputs, _ = self.fx.run()
    dumped = json.dumps(outputs, ensure_ascii=False)
    for needle in ('message_id', 'message_ids', 'receipt', 'sha256', '/Users/', 'Traceback', 'telegram_offset',
                   'Obsidian', '10-Knowledge', '"note"', '"reason"', 'requested_at', 'started_at',
                   record['result_sha256'], '"risk"', 'agency_ratings', 'Cisco SIR', '"product"', '"flaw_type"',
                   '"advisory"', 'vuln-analysis-public', '요청: 사용자'):
      self.assertNotIn(needle, dumped, needle)
    item = self.vulns(outputs)[0]
    self.assertEqual(item['analysis']['model'], 'example-claude-model')
    self.assertEqual(item['analysis']['verification'], 'reviewed')
    self.assertEqual(item['analysis']['generated_at'], '2026-11-20T10:20:00+09:00')
    self.assertEqual((item['analysis']['reviewer'], item['analysis']['reviewed_at']), ('Codex', REVIEWED_AT))
    self.assertEqual(set(item['analysis']), ex.ANALYSIS_KEYS)
    titles = [s['title'] for s in item['analysis']['sections']]
    self.assertEqual(titles, ['한눈에 보기', '영향 버전', '대응', '확인 필요'])
    self.assertEqual([s['url'] for s in item['analysis']['sources']],
                     ['https://vendor.example.com/advisory/1', 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001'])
    for data in outputs.values():
      ex.validate_public(data)

  def test_validator_rejects_unknown_keys_and_local_paths(self):
    with self.assertRaises(ValueError):
      ex.validate_public({'items': [{'message_id': 1}]})
    with self.assertRaises(ValueError):
      ex.validate_public({'title': '/Users/someone/AI/newsletter/state/vuln.db'})
    with self.assertRaises(ValueError):
      ex.validate_public({'title': '토큰 1234567890:' + 'A' * 35})  # 가짜 봇 토큰 꼴. 비밀 검사기 오탐을 피하려고 이어 붙인다
    ex.validate_public({'title': '정상 제목', 'url': 'https://example.com/a'})
    # 홈 기준 경로: 예전 값(~/newsletter·~/notes)과 ~/AI 등 홈 아래 경로 전부
    for path in ('~/AI/newsletter/example', '~/AI', '~/newsletter/x', '~/notes/Cybersecurity/a.md', '~/.config/x',
                 '/Users/someone/AI/newsletter/state/vuln.db'):
      with self.subTest(path=path), self.assertRaises(ValueError):
        ex.validate_public({'title': f'경로 {path} 참고'})
    for text in ('수집 구간 11.07~11.22', '약 1~2명', 'https://example.edu/~user/a'):  # 물결표만으로는 막지 않는다
      ex.validate_public({'title': text})

  def test_registry_meta_allows_only_updated_and_coverage(self):
    ex.validate_public({'schema': 1, 'registry': {'updated': '2026-11-25', 'coverage': '2026년 공개 건'}, 'cases': []})
    ex.validate_public({'schema': 1, 'registry': None, 'cases': []})
    for bad in ({'registry': {'updated': '2026-11-25', 'model': 'x'}},   # 화이트리스트 밖 키
                {'registry': {'updated': '2026-11-25', 'notes': 'x'}},
                {'registry': {'updated': '2026-11-25', 'title': 'x'}},   # 허용 키라도 registry 안에는 불가
                {'registry': {'updated': {'nested': 1}}},
                {'registry': 'text'},
                {'updated': '2026-11-25'},                               # registry 밖의 updated
                {'cases': [{'coverage': 'x'}]}):
      with self.subTest(bad=bad), self.assertRaises(ValueError):
        ex.validate_public(bad)

  def test_follow_up_keys_only_in_entries_with_known_values(self):
    # 후속 보도 형식: news·reported_on·case는 사고 항목 안에서만, 정해진 형식만
    entry = {'news': ['새 내용'], 'reported_on': '2026-12-11', 'case': '2026-11-mid'}
    ex.validate_public({'cases': [{'entries': [entry, {'news': None, 'reported_on': None, 'case': None}, {'news': []}]}]})
    for bad in ({'news': []}, {'cases': [{'news': []}]}, {'items': [{'entries': [{'case': 'a'}]}]},
                {'cases': [{'entries': [{'news': '문자열'}]}]}, {'cases': [{'entries': [{'news': ['가', '나', '다', '라']}]}]},
                {'cases': [{'entries': [{'news': ['가' * 81]}]}]}, {'cases': [{'entries': [{'news': ['줄\n바꿈']}]}]},
                {'cases': [{'entries': [{'news': ['']}]}]}, {'cases': [{'entries': [{'news': [' 앞 공백']}]}]},
                {'cases': [{'entries': [{'reported_on': '2026-12-11T08:03'}]}]},
                {'cases': [{'entries': [{'reported_on': '2026-02-30'}]}]}, {'cases': [{'entries': [{'case': 'Mid'}]}]},
                {'cases': [{'entries': [{'case': '/Users/me'}]}]}):
      with self.subTest(bad=bad), self.assertRaises(ValueError):
        ex.validate_public(bad)

  def test_source_check_keys_only_in_entries_with_known_values(self):
    # 원문 대조일·결과는 사고 항목 안에서만, 둘 다 null이거나 둘 다 정해진 형식이어야 한다.
    for result in ex.SOURCE_CHECK_RESULTS:
      ex.validate_public({'cases': [{'entries': [{'source_checked_at': '2026-11-26', 'source_check_result': result}]}]})
    ex.validate_public({'cases': [{'entries': [{'source_checked_at': None, 'source_check_result': None}]}]})
    ok = {'source_checked_at': '2026-11-26', 'source_check_result': '수정'}
    for bad in (ok,                                                          # 사고 항목 밖
                {'cases': [dict(ok)]},
                {'cases': [{'entries': [{'source_checked_at': '2026-11-26', 'source_check_result': None}]}]},
                {'cases': [{'entries': [{'source_checked_at': None, 'source_check_result': '수정'}]}]},
                {'cases': [{'entries': [{'source_checked_at': '2026-11-26'}]}]},   # 하나만
                {'cases': [{'entries': [{'source_check_result': '일치'}]}]},
                {'cases': [{'entries': [dict(ok, source_checked_at='2026.11.26.')]}]},
                {'cases': [{'entries': [dict(ok, source_checked_at='2026-02-30')]}]},
                {'cases': [{'entries': [dict(ok, source_check_result='부분 일치')]}]},
                {'cases': [{'entries': [dict(ok, source_check_result=['수정'])]}]},
                # 부모 키 이름만 entries인 다른 위치(취약점 항목 아래, 배열이 아닌 entries)
                {'items': [{'entries': [dict(ok)]}]},
                {'cases': [{'entries': dict(ok)}]},
                {'entries': [dict(ok)]},
                {'cases': [{'entries': [{'entries': [dict(ok)]}]}]},
                # 대조 작업 메모는 공개 키가 아니다
                {'cases': [{'entries': [dict(ok, opened=['https://www.wire-a.example/a'])]}]},
                {'cases': [{'entries': [dict(ok, changes=['메모'])]}]},
                {'cases': [{'entries': [{'source_check': {'checked_at': '2026-11-26', 'result': '일치'}}]}]}):
      with self.subTest(bad=bad), self.assertRaises(ValueError):
        ex.validate_public(bad)

  def test_analysis_text_comes_from_reviewed_record_not_result_file(self):
    # 결과문의 위험도·요청 사유 줄, 노트 경로는 싣지 않는다. 화면 문장은 검토를 받은 레코드의 절만 쓴다.
    self.fx.alert('kev', 'CVE-2099-0001', 'A', 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001', ['CVE-2099-0001'])
    self.fx.request(1, 'CVE-2099-0001', ANALYSIS_NEW)
    self.fx.review('CVE-2099-0001', ANALYSIS_NEW, conditions=lines('인증 필요'))
    outputs, _ = self.fx.run()
    analysis = self.vulns(outputs)[0]['analysis']
    self.assertEqual(analysis['headline'], ['CVE-2099-0001', '테스트 제품 · 인증 우회', '테스트 벤더 · 11-20 공개'])
    self.assertEqual([s['title'] for s in analysis['sections']], ['한눈에 보기', '영향 버전', '공격 조건', '대응', '확인 필요'])
    dumped = json.dumps(analysis, ensure_ascii=False)
    for needle in ('/Users/', '10-Knowledge', 'Obsidian', '요청: 사용자', 'KEV 등재(악용 확인'):
      self.assertNotIn(needle, dumped, needle)

  def test_unsent_or_unfinished_analysis_is_not_published(self):
    self.fx.alert('kev', 'CVE-2099-0001', 'A', 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001', ['CVE-2099-0001'])
    self.fx.request(1, 'CVE-2099-0001', ANALYSIS_NEW, receipt='needs_review')
    self.fx.request(2, 'CVE-2099-0001', ANALYSIS_NEW, status='failed')
    outputs, report = self.fx.run()
    self.assertIsNone(self.vulns(outputs)[0]['analysis'])
    self.assertEqual(report.excluded['analysis:output_missing_or_unsent'], 1)


class BlockedDomainTest(ExportTestCase):
  def test_blocked_domain_items_are_dropped_with_warning(self):
    self.fx.alert('cisa', '/node/1', '차단 출처', 'https://www.blocked.example/vuln/1', ['CVE-2099-0009'])
    self.fx.alert('cisa', '/node/2', '정상 출처', 'https://www.cisa.gov/news-events/ics-advisories/icsa-26-1-01',
                  ['CVE-2099-0003'])
    self.fx.request(3, 'CVE-2099-0003', ANALYSIS_BLOCKED)
    self.fx.review('CVE-2099-0003', ANALYSIS_BLOCKED, sources=[{'name': '참고', 'url': 'https://blocked.example/some/page'}])
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 차단 출처가 섞인 사고\n핵심 요약: 테스트.\n'
      '출처: [가상금융위](https://www.fsc.example/a) · [참고](https://sub.blocked.example/b)',
    ]))
    outputs, report = self.fx.run()
    self.assertEqual([v['title'] for v in self.vulns(outputs)], ['정상 출처'])
    self.assertIsNone(self.vulns(outputs)[0]['analysis'])
    self.assertEqual(self.entries(outputs), [])
    self.assertEqual(report.excluded['vuln:blocked_domain'], 1)
    self.assertEqual(report.excluded['incident:blocked_domain'], 1)
    self.assertEqual(report.excluded['analysis:blocked_domain'], 1)
    self.assertEqual(len(report.warnings), 3)
    self.assertNotIn('blocked.example', json.dumps(outputs))


class MissingUrlTest(ExportTestCase):
  def test_items_without_source_url_are_dropped(self):
    self.fx.alert('kisa', '1', 'URL 없음', '', ['CVE-2099-0010'])
    self.fx.alert('kisa', '2', '상대 경로', '/node/2', [])
    self.fx.alert('kisa', '3', '정상', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=3', [])
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 링크 없는 사고\n핵심 요약: 테스트.\n출처: 가상금융위원회 보도자료',
    ]))
    outputs, report = self.fx.run()
    self.assertEqual([v['title'] for v in self.vulns(outputs)], ['정상'])
    self.assertEqual(report.excluded['vuln:no_source_url'], 2)
    self.assertEqual(report.excluded['incident:no_source_url'], 1)


class IncidentConfirmationTest(ExportTestCase):

  def test_unsent_reports_and_quiet_reports_are_skipped(self):
    item = ('1. [중요] 미발송 보고의 사고\n핵심 요약: A.\n'
            '출처: [가상감독원](https://www.fsa.example/x)')
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [item]), receipt=None)
    self.fx.incident_report('2026-11-20_1400', report_md('2026.11.20. 14:02', [item]), receipt='needs_review')
    self.fx.incident_report('2026-11-20_2000', '🛡️ 금융권 침해사고 모니터 | 2026.11.20. 20:02 KST\n'
                            '✅ 점검 완료 — 새로 확인된 중요 소식 없음.\n')
    self.fx.incident_report('test-2000-01-01_000000', report_md('2000.01.01. 00:00', [item]))
    outputs, report = self.fx.run()
    self.assertEqual(self.entries(outputs), [])
    self.assertEqual(report.excluded['incident:report_not_sent'], 2)
    self.assertEqual(report.counts['incident_reports_without_items'], 1)
    self.assertEqual(report.counts['incident_files_skipped_nonregular'], 1)

  def test_policy_items_wait_for_later_phase_and_followups_are_linked(self):
    self.fx.incident_report('2026-11-24_1400', report_md('2026.11.24. 14:03', [
      '1. [중요] 테스트저축은행 고객 384명 정보 유출\n핵심 요약: 회사 발표 384명.\n'
      '출처: [테스트저축은행 사과문](https://bank-notice.example/notice/1) · [가상경제신문](https://www.news-e.example/a)',
      '2. [중요] 금융위, 가상법 제정안 추진\n핵심 요약: 법안.\n출처: [가상금융위 보도자료](https://www.fsc.example/p)',
    ]), events=[
      {'domain': 'incident', 'subject': '테스트저축은행', 'event_type': 'data_leak', 'period': '2026-11',
       'title': 't', 'facts': [], 'urls': ['https://bank-notice.example/notice/1']},
      {'domain': 'regulation', 'subject': '새법', 'event_type': 'policy', 'period': '2026-11',
       'title': 'p', 'facts': [], 'urls': ['https://www.fsc.example/p']},
    ])
    self.fx.incident_report('2026-11-24_2000', report_md('2026.11.24. 20:03', [
      '1. [후속] 테스트저축은행, 유출 항목 10개 공개\n핵심 요약: 후속.\n'
      '출처: [가상금융신문](https://www.news-f.example/b) · [가상경제신문](https://www.news-e.example/b)',
    ]), events=[
      {'domain': 'incident', 'subject': '테스트저축은행', 'event_type': 'data_leak', 'period': '2026-11',
       'title': 'f', 'facts': [], 'urls': ['https://www.news-f.example/b']},
    ])
    outputs, report = self.fx.run()
    cases = outputs['incidents.json']['cases']
    self.assertEqual(len(cases), 1)
    case = cases[0]
    self.assertEqual(case['sector'], '저축은행')  # 저축은행은 은행과 다른 칩
    self.assertEqual(case['type'], '정보 유출')
    # 모니터 보고만 있는 사건은 가장 최근 보고(후속)가 메인이다
    self.assertEqual([e['follow_up'] for e in case['entries']], [True, False])
    self.assertEqual(case['entries'][0]['occurred_at'], None)  # 날짜를 추정하지 않는다
    self.assertEqual(report.excluded['incident:policy_item_later_phase'], 1)
    # 피해 규모는 원문 문장 그대로 둔다
    self.assertIn('384명', case['entries'][1]['summary'])

  def test_only_confirmed_incidents_are_published(self):
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상은행 당국 발표 사고\n핵심 요약: A.\n출처: [가상감독원](https://www.fsa.example/x)',
      '2. [중요] 가상카드 기관 공지 사고\n핵심 요약: B.\n출처: [가상카드 공지](https://card.example/info/notice/1)',
      '3. [중요] 가상증권 독립 보도 2건 사고\n핵심 요약: C.\n'
      '출처: [가상통신](https://www.wire-a.example/c) · [가상일간](https://www.news-c.example/c)',
      '4. [중요] 가상캐피탈 단일 보도 사고\n핵심 요약: D.\n출처: [가상전자신문](https://www.news-b.example/d)',
      '5. [중요] 가상저축은행 같은 매체 두 기사\n핵심 요약: E.\n'
      '출처: [가상전자신문](https://www.news-b.example/e1) · [가상전자신문 후속](https://m.news-b.example/e2)',
      '6. [중요] 확인 중인 보도로 분류된 사고\n핵심 요약: 확인 중인 보도. 공식 발표 없음.\n'
      '출처: [가상통신](https://www.wire-a.example/f) · [가상일간](https://www.news-c.example/f)',
      '7. [확인 중] 태그로 표시된 사고\n핵심 요약: G.\n'
      '출처: [가상통신](https://www.wire-a.example/g) · [가상일간](https://www.news-c.example/g)',
      '8. [중요] 가상보험 포털 두 매체\n핵심 요약: H.\n'
      '출처: [가상속보](https://m.portal-a.example/view/1) · [가상일간](https://m.portal-a.example/view/2)',
    ]), events=manifest(('가상은행', 'https://www.fsa.example/x'), ('가상카드', 'https://card.example/info/notice/1'),
                        ('가상증권', 'https://www.wire-a.example/c'), ('가상보험', 'https://m.portal-a.example/view/1'),
                        ('가상캐피탈', 'https://www.news-b.example/d'), ('가상저축은행', 'https://www.news-b.example/e1')))
    outputs, report = self.fx.run()
    got = {e['title']: (e['basis'], e['basis_label']) for e in self.entries(outputs)}
    self.assertEqual(got, {
      '가상은행 당국 발표 사고': ('authority', '당국 원문 포함'),
      '가상카드 기관 공지 사고': ('institution', '기관 공지 포함'),
      '가상증권 독립 보도 2건 사고': ('media_multi', '독립 보도 2건 이상'),
      '가상보험 포털 두 매체': ('media_multi', '독립 보도 2건 이상'),
      # 독립 매체 1곳뿐인 모니터 보고는 '단일 보도'로 싣는다. 같은 매체 기사 두 건도 1곳이다
      '가상캐피탈 단일 보도 사고': ('media_single', '단일 보도'),
      '가상저축은행 같은 매체 두 기사': ('media_single', '단일 보도'),
    })
    single = next(e for e in self.entries(outputs) if e['title'] == '가상저축은행 같은 매체 두 기사')
    self.assertEqual([s['url'] for s in single['sources']], ['https://www.news-b.example/e1', 'https://m.news-b.example/e2'])
    self.assertNotIn('incident:single_source', report.excluded)
    self.assertEqual(report.excluded['incident:unconfirmed_report'], 2)
    self.assertEqual(report.counts['incident_entries_basis:media_single'], 2)


def stale_manifest(subject: str, url: str, *facts: tuple[str, str]) -> list[dict]:
  """사실(facts)이 붙은 manifest 사건 하나(registry_stale 시험용)."""
  return [{'domain': 'incident', 'subject': subject, 'event_type': 'data_leak', 'period': '2026-11', 'title': 't',
           'facts': [{'type': t, 'value': v} for t, v in facts], 'urls': [url]}]


class CardOrderTest(ExportTestCase):
  """사건 카드 메인=최신 사실, 나머지는 최근 순.
  메인은 기준 데이터 사건 기록, 없으면 가장 최근 보고. 화면은 메인 다음 1건과 제재·조치만 펼치고 나머지를 접는다."""

  def report(self, stem: str, when: str, tag: str, title: str, url: str, *facts: tuple[str, str],
             subject: str = '갑증권') -> None:
    self.fx.incident_report(stem, report_md(when, [
      f'1. [{tag}] {title}\n핵심 요약: {title}.\n출처: [가상전자신문](https://www.news-b.example/{url}) · '
      f'[가상경제신문](https://www.news-e.example/{url})',
    ]), events=stale_manifest(subject, f'https://www.news-b.example/{url}', *facts))

  def gap_registry(self, checked: str | None = None) -> dict:
    event = reg_event('갑증권', sector='증권', title='갑증권 해킹, 고객 1만4000명 유출', verification='공식',
                      urls=('https://www.fsa.example/a',), dates={'occurred': '', 'detected': '', 'disclosed': '2026-11-23'})
    if checked:
      event['source_check'] = {'checked_at': checked, 'result': '일치'}
    return event

  def three_reports(self) -> None:
    self.report('2026-11-23_1400', '2026.11.23. 14:01', '중요', '갑증권 고객 9500명 유출', 'a',
                ('count', '9500명'))
    self.report('2026-11-24_2000', '2026.11.24. 20:03', '후속', '갑증권 모바일 앱 일시 중단', 'b',
                ('status', '모바일 앱 일시 중단'))
    self.report('2026-11-27_2000', '2026.11.27. 20:03', '후속', '갑증권 4500명 추가, 총 1만4000명', 'c',
                ('count', '총 1만4000명'), ('data_scope', '이름·연락처 등 9개'), ('finding', '2차 검증'))

  def only_case(self, outputs) -> dict:
    cases = outputs['incidents.json']['cases']
    self.assertEqual(len(cases), 1)
    return cases[0]

  def test_registry_record_is_main_and_rest_newest_first(self):
    self.three_reports()
    self.fx.registry([self.gap_registry()])
    outputs, report = self.fx.run()
    case = self.only_case(outputs)
    titles = [e['title'] for e in case['entries']]
    self.assertEqual(titles, ['갑증권 해킹, 고객 1만4000명 유출', '갑증권 4500명 추가, 총 1만4000명',
                              '갑증권 모바일 앱 일시 중단', '갑증권 고객 9500명 유출'])
    self.assertEqual(case['title'], '갑증권 해킹, 고객 1만4000명 유출')
    # 메인을 후속에 다시 두지 않는다. 항목 수는 그대로(접기는 화면 표시만)
    self.assertEqual(len({e['id'] for e in case['entries']}), 4)
    self.assertEqual(report.counts['incident_entries'], 4)
    # 정렬·월 묶음은 지금처럼 줄기의 마지막 시점, id는 줄기의 첫 기록(기준 데이터 공개일 11-23이 보고보다 앞선다)
    self.assertEqual((case['first_date'], case['last_date']), ('2026-11-23', '2026-11-27'))
    self.assertEqual(case['id'], f'inc-{case["entries"][0]["id"]}')

  def test_registry_main_even_when_disclosed_after_first_report(self):
    self.three_reports()
    self.fx.registry([reg_event('갑증권', sector='증권', title='갑증권 기준 데이터', verification='공식',
                                urls=('https://www.fsa.example/a',),
                                dates={'occurred': '', 'detected': '', 'disclosed': '2026-11-25'})])
    outputs, _ = self.fx.run()
    case = self.only_case(outputs)
    self.assertEqual([e['origin'] for e in case['entries']], ['registry', 'monitor', 'monitor', 'monitor'])
    self.assertEqual(case['title'], '갑증권 기준 데이터')
    # 사건 id는 줄기의 첫 기록(11-23 보고)으로 정해 메인이 바뀌어도 그대로다
    self.assertEqual(case['id'], 'inc-2026-11-23_1400-1')

  def test_monitor_only_case_uses_latest_report_as_main(self):
    self.three_reports()
    outputs, _ = self.fx.run()
    case = self.only_case(outputs)
    self.assertEqual([e['id'] for e in case['entries']], ['2026-11-27_2000-1', '2026-11-24_2000-1', '2026-11-23_1400-1'])
    self.assertEqual(case['title'], '갑증권 4500명 추가, 총 1만4000명')
    self.assertEqual(case['id'], 'inc-2026-11-23_1400-1')

  def test_sanctions_are_never_main_over_incident_records(self):
    incident = reg_event('테스트카드', event_type='breach', period='2025-09', verification='공식',
                         urls=('https://www.fsc.example/a',), title='테스트카드 해킹',
                         dates={'occurred': '', 'detected': '', 'disclosed': '2025-09'},
                         related_keys=['regulation|테스트카드|sanction|2026-03', 'regulation|테스트카드|sanction|2026-07'])
    sanctions = [reg_event('테스트카드', domain='regulation', event_type='sanction', period=period, verification='공식',
                           title=f'{period} 제재', urls=(f'https://www.fsc.example/{period}',),
                           dates={'occurred': '', 'detected': '', 'disclosed': f'{period}-15'},
                           related_keys=['incident|테스트카드|breach|2025-09'])
                 for period in ('2026-03', '2026-07')]
    self.fx.registry([*sanctions, incident])
    outputs, _ = self.fx.run()
    entries = self.only_case(outputs)['entries']
    self.assertEqual([e['title'] for e in entries], ['테스트카드 해킹', '2026-07 제재', '2026-03 제재'])
    self.assertEqual([ex.is_sanction(e) for e in entries], [False, True, True])

  def test_sanction_only_case_keeps_registry_first(self):
    # 제재만 있는 사건도 같은 규칙: 기준 데이터 기록이 있으면 그것, 더 새 모니터 보고는 그 아래
    self.fx.incident_report('2026-11-24_1400', report_md('2026.11.24. 14:02', [
      '1. [후속] 금융위, 테스트카드 제재 확정\n핵심 요약: A.\n출처: [가상금융위](https://www.fsc.example/2026-07-b)',
    ]), events=manifest(('테스트카드', 'https://www.fsc.example/2026-07-b', 'regulation'), period='2026-07'))
    self.fx.registry([reg_event('테스트카드', domain='regulation', event_type='sanction', period='2026-07',
                                verification='공식', title='2026-07 제재', urls=('https://www.fsc.example/2026-07',),
                                dates={'occurred': '', 'detected': '', 'disclosed': '2026-07-15'})])
    outputs, _ = self.fx.run()
    entries = self.only_case(outputs)['entries']
    self.assertEqual([(e['origin'], e['title']) for e in entries],
                     [('registry', '2026-07 제재'), ('monitor', '금융위, 테스트카드 제재 확정')])

  def test_sanction_only_case_uses_latest_sanction(self):
    sanctions = [reg_event('테스트카드', domain='regulation', event_type='sanction', period=period, verification='공식',
                           title=f'{period} 제재', urls=(f'https://www.fsc.example/{period}',),
                           dates={'occurred': '', 'detected': '', 'disclosed': f'{period}-15'},
                           related_keys=[f'regulation|테스트카드|sanction|{other}'])
                 for period, other in (('2026-03', '2026-07'), ('2026-07', '2026-03'))]
    self.fx.registry(sanctions)
    outputs, _ = self.fx.run()
    self.assertEqual([e['title'] for e in self.only_case(outputs)['entries']], ['2026-07 제재', '2026-03 제재'])

  def test_registry_stale_lists_newer_reports_with_count_or_scope_facts(self):
    self.three_reports()
    # 대조일 11-24: 같은 날 보고(앱 중단, 사실 유형 status만)와 이전 보고는 넣지 않고 11-27 보고만 넣는다
    self.fx.registry([self.gap_registry('2026-11-24')])
    outputs, report = self.fx.run()
    self.assertEqual(report.registry_stale, [{
      'case': '갑증권 해킹, 고객 1만4000명 유출', 'event_key': 'incident|갑증권|data_leak|2026-11',
      'registry_since': '2026-11-24', 'report': '2026-11-27_2000', 'reported_at': '2026-11-27T20:03:00+09:00',
      'title': '갑증권 4500명 추가, 총 1만4000명',
      # 규모(1만4000명)는 기준 데이터 제목에 이미 있어 빠지고, 유출 항목 수(9개)만 남는다
      'facts': [{'type': 'data_scope', 'value': '이름·연락처 등 9개'}],
    }])
    self.assertEqual(report.counts['incident_registry_stale'], 1)
    self.assertEqual(report.warnings, [])  # 경고가 아니다
    self.assertIn('[기준 데이터 갱신 후보(registry_stale)] 1건', ex.summary_text(report))
    # 공개 JSON에는 manifest 사실이 들어가지 않는다
    self.assertNotIn('이름·연락처 등 9개', json.dumps(outputs, ensure_ascii=False))

  def test_registry_stale_without_source_check_compares_with_disclosed_date(self):
    self.three_reports()
    event = self.gap_registry()  # 대조일 없음: 공개일 11-23과 비교. 기준 데이터에 이미 있는 수량(9500명)은 반영된 것
    event['facts'] = [{'type': 'count', 'value': '고객 9500명'}]
    self.fx.registry([event])
    _, report = self.fx.run()
    self.assertEqual([x['report'] for x in report.registry_stale], ['2026-11-27_2000'])

  def test_registry_stale_same_day_reports_are_judged_by_quantities(self):
    # 대조일과 같은 날 보고: 수량이 기준 데이터 사실 글에 없으면 넣고(대조 뒤 나온 보고일 수 있다), 있으면 넣지 않는다.
    # 유출 항목은 항목 이름이 모두 있으면 넣지 않고, 새 이름(주민번호)이 나오면 넣는다.
    self.report('2026-11-24_0800', '2026.11.24. 08:02', '후속', '갑증권 1000명으로 늘어', 'a',
                ('count', '고객 1,000명·임직원 200명'))
    self.report('2026-11-24_1400', '2026.11.24. 14:02', '후속', '갑증권 규모 재확인', 'b',
                ('count', '고객 1만 4000명'), ('data_scope', '이름·연락처'))
    self.report('2026-11-25_0800', '2026.11.25. 08:02', '후속', '갑증권 유출 항목 추가', 'c',
                ('data_scope', '이름·연락처·주민번호'))
    event = self.gap_registry('2026-11-24')  # 제목에 1만4000명, 사실에 200명(표기 14,000명·200명 다르게 써도 같은 값)
    event['facts'] = [{'type': 'count', 'value': '임직원 200명'}, {'type': 'data_scope', 'value': '이름·연락처'}]
    self.fx.registry([event])
    _, report = self.fx.run()
    self.assertEqual([(x['report'], [f['type'] for f in x['facts']]) for x in report.registry_stale],
                     [('2026-11-25_0800', ['data_scope']), ('2026-11-24_0800', ['count'])])

  def test_registry_stale_month_only_since_and_malformed_facts(self):
    # 기준일이 월(공개일·대조일 없음 → period 2026-11)이면 같은 달 보고의 수량·항목 이름 없는 글은 넣지 않는다.
    # manifest 사실이 객체가 아니거나 값이 문자열이 아니거나 비면 건너뛴다.
    self.fx.incident_report('2026-11-24_0800', report_md('2026.11.24. 08:02', [
      '1. [후속] 갑증권 유출 항목\n핵심 요약: A.\n출처: [가상전자신문](https://www.news-b.example/a) · [가상경제신문](https://www.news-e.example/a)',
    ]), events=[{'domain': 'incident', 'subject': '갑증권', 'event_type': 'data_leak', 'period': '2026-11', 'title': 't',
                 'urls': ['https://www.news-b.example/a'],
                 'facts': ['count', {'type': 'count', 'value': 9999}, {'type': 'count', 'value': '  '},
                           {'type': 'count', 'value': '추가 인원 미공개'}, {'type': 'count', 'value': '고객 9999명'}]}])
    self.fx.registry([reg_event('갑증권', sector='증권', title='갑증권 해킹', verification='공식',
                                urls=('https://www.fsa.example/a',))])
    _, report = self.fx.run()
    self.assertEqual([(x['registry_since'], x['facts']) for x in report.registry_stale],
                     [('2026-11', [{'type': 'count', 'value': '고객 9999명'}])])

  def test_registry_stale_compares_scope_items_and_repeated_text(self):
    # 같은 수량(13개)이어도 유출 항목 이름이 다르면 넣고, 이름이 모두 있으면(표기·순서가 달라도) 넣지 않는다.
    # 수량·항목 이름이 없는 글은 같은 글이 기준 데이터에 이미 있으면 뒷날 보고여도 넣지 않는다.
    self.report('2026-11-24_0800', '2026.11.24. 08:02', '후속', '갑증권 항목 바뀜', 'a',
                ('data_scope', '계좌 비밀번호·인증정보 등 13개'))
    self.report('2026-11-24_1400', '2026.11.24. 14:02', '후속', '갑증권 항목 재확인', 'b',
                ('data_scope', '연락처·이름 등 13개 항목, 고객별 상이'))
    self.report('2026-11-25_0800', '2026.11.25. 08:02', '후속', '갑증권 같은 설명 반복', 'c',
                ('count', '추가 인원 미공개'))
    self.report('2026-11-25_1400', '2026.11.25. 14:02', '후속', '갑증권 새 설명', 'd',
                ('count', '협력업체 직원도 피해'))
    event = self.gap_registry('2026-11-24')
    event['facts'] = [{'type': 'data_scope', 'value': '이름·연락처 등 13개(고객별 상이)'},
                      {'type': 'count', 'value': '고객 1만4000명, 추가 인원 미공개'}]
    self.fx.registry([event])
    _, report = self.fx.run()
    self.assertEqual([x['report'] for x in report.registry_stale], ['2026-11-25_1400', '2026-11-24_0800'])
    self.assertEqual(ex.scope_items('이름·계좌번호·주소 등 13개 항목, 고객별 상이(회사)'), {'이름', '계좌번호', '주소', '고객별상이'})
    self.assertEqual(ex.scope_items('이름 및 계좌 비밀번호 등 13개'), {'이름', '계좌비밀번호'})

  def test_registry_stale_same_quantity_with_new_item_or_other_group(self):
    # '및' 뒤 새 항목, 같은 수(200명)라도 대상이 다르면(임직원 → 협력업체 직원) 넣는다.
    # 같은 대상·수는 군말(총·기존 공지)이나 수가 붙은 낱말(2000명에서)이 앞에 있어도 반영된 것으로 본다.
    self.report('2026-11-24_0800', '2026.11.24. 08:02', '후속', '갑증권 항목 추가', 'a',
                ('data_scope', '이름 및 계좌 비밀번호 등 13개'))
    self.report('2026-11-24_1400', '2026.11.24. 14:02', '후속', '갑증권 협력업체 피해', 'b',
                ('count', '협력업체 직원 200명 추가 피해'))
    self.report('2026-11-24_2000', '2026.11.24. 20:02', '후속', '갑증권 재확인', 'c',
                ('count', '기존 공지 고객 1만4000명·임직원 200명, 총 1만4000명(9500명에서 4500명 추가)'))
    event = self.gap_registry('2026-11-24')
    event['facts'] = [{'type': 'data_scope', 'value': '이름 등 13개'},
                      {'type': 'count', 'value': '고객 1만4000명(9500명에서 4500명 추가)·임직원 200명'}]
    self.fx.registry([event])
    _, report = self.fx.run()
    self.assertEqual([x['report'] for x in report.registry_stale], ['2026-11-24_1400', '2026-11-24_0800'])
    self.assertEqual(ex.quantity_subjects('기존 공지 고객 1000명·임직원 200명, 총 3000명(2000명에서 1000명 추가), 이름 등 10개'),
                     {'고객', '임직원'})

  def test_quantities_normalize_korean_counts(self):
    found = ex.quantities('총 1만 2000명(9,000명에서 3000명 추가), 10개 항목·10개월, 50억 달러, 1억2000만원, 3천만 원, '
                          '8천명, 3만 명, 10-12 13:49, 2026-11-27')
    self.assertEqual(found, {(12000, '명'), (9000, '명'), (3000, '명'), (10, '개'), (5e9, '달러'), (1.2e8, '원'),
                             (3e7, '원'), (8000, '명'), (30000, '명')})
    self.assertEqual(ex.quantities('12,000명'), ex.quantities('1만2000명'))
    self.assertEqual(ex.quantities('탈취액 50억 이상'), {(5e9, '')})

  def test_registry_stale_skips_monitor_main_and_unconfirmed_manifest(self):
    self.three_reports()
    _, report = self.fx.run()  # 기준 데이터 없음: 모니터 보고가 메인이라 갱신 후보가 없다
    self.assertEqual(report.registry_stale, [])
    self.assertIn('[기준 데이터 갱신 후보(registry_stale)] 0건', ex.summary_text(report))  # 0건이어도 건수를 보인다
    # 순서로만 붙은 manifest(원문 URL이 겹치지 않음)의 사실은 다른 사건의 것일 수 있어 쓰지 않는다
    fx = self.fx
    fx.incident_report('2026-11-28_0800', report_md('2026.11.28. 08:02', [
      '1. [후속] 갑증권 추가 확인\n핵심 요약: 추가.\n출처: [가상전자신문](https://www.news-b.example/d) · '
      '[가상경제신문](https://www.news-e.example/d)',
    ]), events=stale_manifest('갑증권', 'https://other.example/d', ('count', '총 2만명')))
    event = self.gap_registry('2026-11-27')  # 11-27 보고의 수량은 이미 반영됨
    event['facts'] = [{'type': 'count', 'value': '고객 1만4000명'}, {'type': 'data_scope', 'value': '이름·연락처 등 9개'}]
    fx.registry([event])
    _, report = fx.run()
    self.assertEqual(report.registry_stale, [])

  def test_registry_stale_is_saved_in_local_report_file(self):
    self.three_reports()
    self.fx.registry([self.gap_registry('2026-11-24')])
    args = [
      '--vuln-db', str(self.fx.db), '--vuln-output', str(self.fx.output), '--vuln-receipts', str(self.fx.receipts),
      '--incident-dir', str(self.fx.incident), '--note-root', str(self.fx.note_root),
      '--out-dir', str(self.fx.site / 'data'), '--report', str(self.fx.site / 'reports' / 'r.json'),
      '--protected', str(self.fx.root / 'newsletter'), '--registry', str(self.fx.registry_path),
      '--reviewed-analyses', str(self.fx.reviewed_path), '--watchlist', str(self.fx.watchlist_path),
      '--rules', self.fx.rules_path,
    ]
    self.fx.con.commit()
    self.assertEqual(ex.main(args), 0)
    saved = json.loads((self.fx.site / 'reports' / 'r.json').read_text(encoding='utf-8'))
    self.assertEqual([x['report'] for x in saved['registry_stale']], ['2026-11-27_2000'])


class SingleReportTest(ExportTestCase):
  """모니터 보고의 단일 보도 공개. 독립 매체 1곳뿐인 모니터 항목은 '단일 보도'로 싣고,
  같은 줄기에 실린 기록의 출처를 합쳐 독립 출처가 2곳 이상이면 기존 배지를 붙인다. 다른 제외 규칙은 그대로다."""

  def basis_by_title(self, outputs) -> dict[str, str]:
    return {e['title']: e['basis'] for e in self.entries(outputs)}

  def test_pooled_sources_in_a_case_give_existing_badges(self):
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상은행 유출 보도\n핵심 요약: A.\n출처: [가상전자신문](https://www.news-b.example/a)',
      '2. [중요] 가상카드 유출 보도\n핵심 요약: B.\n출처: [가상금융신문](https://www.news-f.example/c)',
      '3. [중요] 가상증권 유출 보도\n핵심 요약: C.\n출처: [가상전자신문](https://www.news-b.example/d)',
    ]), events=manifest(('가상은행', 'https://www.news-b.example/a'), ('가상카드', 'https://www.news-f.example/c'),
                        ('가상증권', 'https://www.news-b.example/d')))
    self.fx.incident_report('2026-11-20_1400', report_md('2026.11.20. 14:02', [
      '1. [후속] 가상은행 유출 후속\n핵심 요약: A2.\n출처: [가상머니](https://www.news-h.example/b)',
      # 옮겨 실은 기사(링크 이름이 원매체 가상금융신문)만 더해진 사건: 원매체가 같아 여전히 1곳
      '2. [후속] 가상카드 유출 후속\n핵심 요약: B2.\n출처: [가상금융신문](https://repost.example/news/c2)',
    ]), events=manifest(('가상은행', 'https://www.news-h.example/b'), ('가상카드', 'https://repost.example/news/c2')))
    # 기준 데이터(공식)가 붙은 사건: 당국 원문이 합쳐져 단일 보도 항목도 '당국 원문 포함'
    self.fx.registry([reg_event('가상증권', verification='공식', urls=('https://www.fsa.example/d',))])
    outputs, report = self.fx.run()
    cases = {c['title']: [(e['title'], e['basis'], e['basis_label']) for e in c['entries']]
             for c in outputs['incidents.json']['cases']}
    # 모니터 보고만 있는 사건의 제목·메인은 가장 최근 보고다
    self.assertEqual(cases['가상은행 유출 후속'], [('가상은행 유출 후속', 'media_multi', '독립 보도 2건 이상'),
                                                ('가상은행 유출 보도', 'media_multi', '독립 보도 2건 이상')])
    self.assertEqual(cases['가상카드 유출 후속'], [('가상카드 유출 후속', 'media_single', '단일 보도'),
                                                ('가상카드 유출 보도', 'media_single', '단일 보도')])
    self.assertEqual(cases['가상증권 사건'], [('가상증권 사건', 'authority', '당국 원문 포함'),
                                           ('가상증권 유출 보도', 'authority', '당국 원문 포함')])
    # 출처 목록은 항목마다 자기 것만 둔다(합쳐 판정할 뿐 출처를 옮기지 않는다)
    lead = next(e for e in self.entries(outputs) if e['title'] == '가상은행 유출 보도')
    self.assertEqual([s['url'] for s in lead['sources']], ['https://www.news-b.example/a'])
    self.assertEqual(report.counts['incident_entries_basis:media_single'], 2)
    self.assertEqual(report.counts['incident_entries_basis:media_multi'], 2)

  def test_dropped_out_of_scope_entries_do_not_count_toward_pooled_badge(self):
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상은행 유출 보도\n핵심 요약: A.\n출처: [가상전자신문](https://www.news-b.example/a)',
    ]), events=manifest(('가상은행', 'https://www.news-b.example/a')))
    # 한 줄기에 묶이지만(key 매핑) 비금융 범위로 빠지는 항목: 그 출처(가상머니)는 합산에 넣지 않는다
    self.fx.incident_report('2026-11-20_1400', report_md('2026.11.20. 14:02', [
      '1. [중요] 테스트쇼핑몰 고객 정보 유출\n핵심 요약: B.\n'
      '출처: [가상전자신문](https://www.news-b.example/a) · [가상머니](https://www.news-h.example/b)',
    ]), events=manifest(('테스트쇼핑몰', 'https://www.news-h.example/b')))
    rules = rules_file(self.fx.root, incident_key_links=key_links(('가상은행', '테스트쇼핑몰')))
    outputs, report = ex.run(self.fx.args('--rules', rules))
    self.assertEqual(self.basis_by_title(outputs), {'가상은행 유출 보도': 'media_single'})
    self.assertEqual(report.excluded['incident:non_financial_scope'], 1)
    self.assertEqual(report.counts['incident_cases_partly_non_financial'], 1)  # 한 줄기에 묶였다가 빠졌다

  def test_registry_single_and_summary_events_are_published_as_single_report(self):
    # 기준 데이터 단일 보도·정리글도 '단일 보도' 배지로 싣는다.
    # 정리글(위키·블로그 집계)은 그 출처를 매체로 세지 않아, 같은 사건 줄기의 다른 매체와 합쳐도 올라가지 않는다
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상보험 유출 보도\n핵심 요약: A.\n출처: [가상전자신문](https://www.news-b.example/e2)',
    ]), events=manifest(('가상보험', 'https://www.news-b.example/e2')))
    self.fx.registry([
      reg_event('가상보험', verification='단일 보도', scope='해외 금융', sector='보험', urls=('https://www.news-b.example/e',)),
      reg_event('가상캐피탈', verification='정리글', urls=('https://wiki-b.example/w/x', 'https://wiki-a.example/w/y')),
      reg_event('가상증권', verification='정리글', urls=('https://wiki-a.example/w/z',)),
    ])
    outputs, report = self.fx.run()
    self.assertEqual(self.basis_by_title(outputs), {'가상보험 유출 보도': 'media_single', '가상보험 사건': 'media_single',
                                                    '가상캐피탈 사건': 'media_single', '가상증권 사건': 'media_single'})
    self.assertEqual({e['title']: e['verification'] for e in self.entries(outputs)},
                     {'가상보험 유출 보도': None, '가상보험 사건': '단일 보도', '가상캐피탈 사건': '정리글', '가상증권 사건': '정리글'})
    self.assertNotIn('registry:single_source', report.excluded)
    self.assertNotIn('registry:summary_only', report.excluded)

  def test_summary_source_does_not_lift_other_single_reports(self):
    # 같은 사건의 모니터 단일 보도는 정리글 출처(위키)가 붙어도 독립 보도 2건 이상으로 올라가지 않는다. 진짜 다른 매체면 올라간다
    for registry_url, expected in (('https://wiki-a.example/w/a', 'media_single'), ('https://www.news-c.example/a', 'media_multi')):
      with self.subTest(url=registry_url):
        self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
          '1. [중요] 가상보험 유출 보도\n핵심 요약: A.\n출처: [가상전자신문](https://www.news-b.example/e2)',
        ]), events=manifest(('가상보험', 'https://www.news-b.example/e2')))
        self.fx.registry([reg_event('가상보험', verification='단일 보도' if 'news-c' in registry_url else '정리글',
                                    scope='해외 금융', sector='보험', urls=(registry_url,))])
        outputs, _ = self.fx.run()
        self.assertEqual(self.basis_by_title(outputs)['가상보험 유출 보도'], expected)

  def test_other_exclusions_still_apply_to_single_reports(self):
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상은행에 과징금 보도\n핵심 요약: A.\n출처: [가상전자신문](https://www.news-b.example/r)',
      '2. [중요] 가상카드 유출, 목록으로 뺄 항목\n핵심 요약: B.\n출처: [가상전자신문](https://www.news-b.example/l)',
      '3. [중요] 테스트쇼핑몰 고객 정보 유출\n핵심 요약: C.\n출처: [가상전자신문](https://www.news-b.example/n)',
      '4. [확인 중] 가상증권 유출 의혹\n핵심 요약: D.\n출처: [가상전자신문](https://www.news-b.example/u)',
      '5. [중요] 가상보험 제외 목록 사건\n핵심 요약: E.\n출처: [가상전자신문](https://www.news-b.example/x)',
      '6. [중요] 가상캐피탈 옮겨 실은 기사뿐\n핵심 요약: F.\n출처: [가상전재](https://repost.example/news/f)',
    ]), events=manifest(('가상은행', 'https://www.news-b.example/r', 'regulation'), ('가상카드', 'https://www.news-b.example/l'),
                        ('테스트쇼핑몰', 'https://www.news-b.example/n'), ('가상증권', 'https://www.news-b.example/u'),
                        ('가상보험', 'https://www.news-b.example/x'), ('가상캐피탈', 'https://repost.example/news/f')))
    self.fx.registry([], excluded=[{'item': 'x', 'key': 'incident|가상보험|data_leak|2026-11', 'urls': []}])
    rules = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    rules['report_exclusions']['items'] = [{'report': '2026-11-20_0800', 'index': 2, 'title_prefix': '가상카드 유출, 목록으로',
                                            'reason': '시험 사유', 'decided': '2000.01.01.', 'basis': '시험'}]
    path = self.fx.root / 'rules.json'
    path.write_text(json.dumps(rules, ensure_ascii=False), encoding='utf-8')
    outputs, report = ex.run(self.fx.args('--rules', str(path)))
    self.assertEqual(self.entries(outputs), [])
    reasons = {x['title']: x['reason'] for x in report.excluded_items if x['section'] == 'incident'}
    self.assertEqual(reasons, {
      '가상은행에 과징금 보도': 'regulation_no_official',      # 제재·조치는 공식 원문만
      '가상카드 유출, 목록으로 뺄 항목': 'report_exclusion',    # 보고 단위 제외 목록
      '테스트쇼핑몰 고객 정보 유출': 'non_financial_scope',     # 비금융 범위
      '가상증권 유출 의혹': 'unconfirmed_report',              # 확인 중 보도
      '가상보험 제외 목록 사건': 'excluded_non_official',       # 기준 데이터 제외 목록
      '가상캐피탈 옮겨 실은 기사뿐': 'unattributed_only',       # 원매체를 모르는 전재 링크뿐(독립 매체 0곳)
    })
    self.assertIn('incident:unattributed_only: 1 (원매체 미확인 전재·포털 링크뿐(독립 매체 0곳))', ex.summary_text(report))


def date_event(subject: str, **dates) -> dict:
  """dates.json 사건 하나(manifest와 같은 key 필드)."""
  return {'domain': 'incident', 'subject': subject, 'event_type': 'data_leak', 'period': '2026-11', **dates}


class DateLineTest(ExportTestCase):
  """사건 날짜 줄. 메인 기록의 발생·인지·공지 + 사건에서 가장 이른 첫 보도일·매체.
  기준 데이터가 있으면 그 dates, 모니터 단독이면 메인 보고의 dates.json. 없거나 틀린 날짜는 그 날짜만 비우고 게시 계속."""

  def report(self, stem: str, when: str, title: str, url: str, subject: str = '을은행') -> None:
    self.fx.incident_report(stem, report_md(when, [
      f'1. [중요] {title}\n핵심 요약: {title}.\n출처: [가상전자신문](https://www.news-b.example/{url}) · '
      f'[가상경제신문](https://www.news-e.example/{url})',
    ]), events=manifest((subject, f'https://www.news-b.example/{url}')))

  def only_case(self, outputs) -> dict:
    cases = outputs['incidents.json']['cases']
    self.assertEqual(len(cases), 1)
    return cases[0]

  def test_registry_main_dates_and_earliest_first_report(self):
    self.report('2026-11-25_0800', '2026.11.25. 08:03', '을은행 고객 정보 유출', 'a')
    self.fx.dates('2026-11-25_0800', [date_event('을은행', first_reported='2026-11-24', first_reported_by='가상전자신문',
                                                 occurred='2026-11-20', disclosed='2026-11-25')])
    self.fx.registry([reg_event('을은행', verification='공식', title='을은행 기준 데이터', urls=('https://www.fsa.example/a',),
                                dates={'occurred': '2026-11-19', 'detected': '2026-11', 'disclosed': '2026-11-24',
                                       'first_reported': '2026-11-24', 'first_reported_by': ''})])
    outputs, report = self.fx.run()
    case = self.only_case(outputs)
    main, record = case['entries']
    self.assertEqual(main['origin'], 'registry')
    self.assertEqual((main['occurred_at'], main['recognized_at'], main['announced_at']),
                     ('2026-11-19', '2026-11', '2026-11-24'))
    # 같은 날이면 매체 이름이 있는 기록(모니터 dates.json)을 쓴다
    self.assertEqual((case['first_reported'], case['first_reported_by']), ('2026-11-24', '가상전자신문'))
    # 모니터 기록은 자기 회차 dates.json 값(화면은 메인과 다른 값만 보인다)
    self.assertEqual((record['occurred_at'], record['recognized_at'], record['announced_at']),
                     ('2026-11-20', None, '2026-11-25'))
    self.assertEqual(report.first_reported_missing, [])
    self.assertEqual(report.counts['incident_cases_date:첫 보도'], 1)
    self.assertEqual(report.counts['incident_cases_date:인지'], 1)
    self.assertEqual(report.warnings, [])

  def test_cases_sorted_by_first_report_then_fallback_dates(self):
    # 사건은 첫 보도일 최신순. 없으면 메인 기록 공지·인지·발생 중 첫 값, 모두 없으면 맨 아래.
    # 같은 날짜는 이전 정렬(마지막 시점 최신순) 그대로. 월만 있는 값은 그달의 일 단위 값 아래(글자 비교).
    def event(subject, **dates):
      return reg_event(subject, verification='공식', urls=(f'https://www.fsa.example/{subject}',), title=subject,
                       dates={'occurred': '', 'detected': '', 'disclosed': '', **dates})
    self.fx.registry([
      event('갑은행', first_reported='2026-11-10', disclosed='2026-11-30'),  # 이전 정렬(마지막 시점)이면 맨 위
      event('을은행', first_reported='2026-11-20', disclosed='2026-11-21'),
      event('병은행', disclosed='2026-11-15', occurred='2026-11-25'),  # 공지일이 발생일보다 먼저 쓰인다
      event('정은행', detected='2026-11-12'),
      event('무은행', occurred='2026-11'),
      event('기은행'),
      event('경은행', first_reported='2026-11-20', disclosed='2026-11-28'),  # 을은행과 같은 첫 보도일, 마지막 시점이 늦다
    ])
    outputs, _ = self.fx.run()
    self.assertEqual([c['title'] for c in outputs['incidents.json']['cases']],
                     ['경은행', '을은행', '병은행', '정은행', '갑은행', '무은행', '기은행'])

  def test_monitor_only_main_report_dates_and_earliest_first_report(self):
    self.report('2026-11-23_1400', '2026.11.23. 14:01', '을은행 유출 의심', 'a')
    self.report('2026-11-26_2000', '2026.11.26. 20:02', '을은행 유출 확인', 'b')
    self.fx.dates('2026-11-23_1400', [date_event('을은행', first_reported='2026-11-22', first_reported_by='가상보안신문',
                                                 occurred='2026-11-21')])
    self.fx.dates('2026-11-26_2000', [date_event('을은행', first_reported='2026-11-23', first_reported_by='가상전자신문',
                                                 detected='2026-11-25', disclosed='2026-11-26')])
    outputs, report = self.fx.run()
    case = self.only_case(outputs)
    main = case['entries'][0]
    self.assertEqual(main['title'], '을은행 유출 확인')
    # 메인(가장 최근 보고)의 dates.json 값만 쓴다. 이전 보고의 발생일을 메인에 채우지 않는다
    self.assertEqual((main['occurred_at'], main['recognized_at'], main['announced_at']), (None, '2026-11-25', '2026-11-26'))
    # 첫 보도는 실린 기록 중 가장 이른 값
    self.assertEqual((case['first_reported'], case['first_reported_by']), ('2026-11-22', '가상보안신문'))
    self.assertEqual(report.counts['incident_cases_date:발생'], 0)
    self.assertEqual([x for x in report.dates_review if x['problem'] != 'missing'], [])

  def test_missing_or_broken_dates_files_keep_publishing(self):
    stems = ['2026-11-21_0800', '2026-11-21_1400', '2026-11-21_2000', '2026-11-22_0800']
    for n, stem in enumerate(stems):
      self.report(stem, f'2026.{stem[5:7]}.{stem[8:10]}. {stem[11:13]}:01', f'병{n}은행 고객 정보 유출', f'p{n}',
                  subject=f'병{n}은행')
    # 0: 없음 · 1: JSON 깨짐 · 2: 다른 회차 stem · 3: key 불일치 사건과 형식이 틀린 값
    self.fx.dates(stems[1], raw='{"schema": 1, "stem": ')
    self.fx.dates(stems[2], [date_event('병2은행', first_reported='2026-11-22')], stem=stems[0])
    self.fx.dates(stems[3], [date_event('없는은행', first_reported='2026-11-22'),
                             date_event('병3은행', first_reported='2026-13-01', first_reported_by='https://x.example/a',
                                        occurred='모름', detected='2026-11-23(1차)', disclosed=None)])
    outputs, report = self.fx.run()
    cases = outputs['incidents.json']['cases']
    self.assertEqual(len(cases), 4)  # 게시 계속
    self.assertEqual(report.warnings, [])  # 경고가 아니다
    for case in cases:
      self.assertIsNone(case['first_reported'])
      self.assertIsNone(case['first_reported_by'])
    by_title = {c['title']: c['entries'][0] for c in cases}
    self.assertEqual((by_title['병3은행 고객 정보 유출']['occurred_at'], by_title['병3은행 고객 정보 유출']['recognized_at']),
                     (None, '2026-11-23(1차)'))
    self.assertEqual(sorted(x['title'] for x in report.first_reported_missing), sorted(by_title))
    self.assertEqual(report.first_reported_missing[0]['event_keys'][0].split('|')[0], 'incident')
    problems = sorted((x['report'], x['problem'], x.get('field', '')) for x in report.dates_review)
    self.assertEqual(problems, [
      (stems[0], 'missing', ''), (stems[1], 'unreadable', ''), (stems[2], 'unreadable', ''),
      (stems[3], 'bad_value', 'first_reported'), (stems[3], 'bad_value', 'first_reported_by'),
      (stems[3], 'bad_value', 'occurred'), (stems[3], 'unmatched_key', ''),
    ])
    text = ex.summary_text(report)
    self.assertIn('[첫 보도 날짜 없는 사건] 4건', text)
    self.assertIn(f'[날짜 파일 점검(dates.json)] 없는 회차 1개 · 그 밖 6건', text)
    self.assertIn('unmatched_key · 2026-11-22_0800 · incident|없는은행|data_leak|2026-11', text)

  def test_items_match_by_number_and_title_prefix_without_manifest(self):
    # manifest 없는 옛 회차는 items(보고 항목 번호 + 표지 뺀 제목 앞부분 12자 이상)로 맞춘다.
    # 어긋나면 그 날짜를 쓰지 않고 dates_review·경고에 남기며 게시는 계속한다.
    stem = '2026-11-18_1400'
    titles = ['금감원, 가상업권 갑 보안 점검·개선 요청', '금감원, 가상업권 을 취약점 개선 당부',
              '금감원, 가상업권 병 보안 점검 요구', '금감원, 가상업권 정 보안 점검 착수']
    self.fx.incident_report(stem, report_md('2026.11.18. 14:02', [
      f'{n}. [{"후속" if n == 2 else "중요"}] {title}\n핵심 요약: {title}.\n출처: [가상감독원](https://www.fsa.example/a{n})'
      for n, title in enumerate(titles, 1)]))
    self.fx.dates(stem, items=[
      {'item': 1, 'title_prefix': '금감원, 가상업권 갑 보안', 'first_reported': '2026-11-18',
       'first_reported_by': '가상감독원', 'occurred': '', 'detected': '', 'disclosed': '2026-11-18'},  # 일치
      {'item': 1, 'title_prefix': '금감원, 가상업권 갑 보안', 'first_reported': '2026-11-01'},  # 같은 번호: 앞의 것
      {'item': 2, 'title_prefix': '[후속] 금감원,  가상업권 을 취약점', 'first_reported': '2026-11-17'},  # 표지·공백 빼고 비교
      {'item': 3, 'title_prefix': '금감원, 가상업권', 'first_reported': '2026-11-16'},  # 표지 빼면 12자 미만
      {'item': 4, 'title_prefix': '금감원, 가상업권 병 보안 점검', 'first_reported': '2026-11-15'},  # 번호와 제목 어긋남
      {'item': 9, 'title_prefix': '금감원, 없는 항목의 제목 앞부분', 'first_reported': '2026-11-15'},  # 번호 없음
    ])
    outputs, report = self.fx.run()
    cases = {c['title']: c for c in outputs['incidents.json']['cases']}
    self.assertEqual(sorted(cases), sorted(titles))  # 게시 계속
    first = cases[titles[0]]
    self.assertEqual((first['first_reported'], first['first_reported_by'], first['entries'][0]['announced_at']),
                     ('2026-11-18', '가상감독원', '2026-11-18'))
    self.assertEqual((cases[titles[1]]['first_reported'], cases[titles[1]]['first_reported_by']), ('2026-11-17', None))
    self.assertIsNone(cases[titles[2]]['first_reported'])
    self.assertIsNone(cases[titles[3]]['first_reported'])
    self.assertEqual([(x['problem'], x.get('key', '').split(' ')[0]) for x in report.dates_review],
                     [('duplicate', '1번'), ('item_prefix_short', '3번'), ('item_title_mismatch', '4번'),
                      ('item_not_found', '9번')])
    self.assertEqual(len(report.warnings), 3)  # items 대조 실패는 경고 목록에도(게시는 계속)
    self.assertTrue(all(w.startswith('날짜 파일 items를 쓰지 않음') for w in report.warnings))
    self.assertEqual(sorted(x['title'] for x in report.first_reported_missing), sorted(titles[2:]))

  def test_items_used_when_report_has_no_manifest_file_even_if_events_given(self):
    # manifest 파일 유무로 고른다(사건 key 수가 아님): manifest 파일이 있는데 사건이 비면 items를 쓰지 않는다
    stem = '2026-11-25_2000'
    self.fx.incident_report(stem, report_md('2026.11.25. 20:02', [
      '1. [중요] 금감원, 가상업권 갑 보안 점검·개선 요청\n핵심 요약: A.\n출처: [가상감독원](https://www.fsa.example/b1)',
    ]), events=[])
    self.fx.dates(stem, items=[{'item': 1, 'title_prefix': '금감원, 가상업권 갑 보안', 'first_reported': '2026-11-25'}])
    outputs, report = self.fx.run()
    self.assertIsNone(self.only_case(outputs)['first_reported'])
    self.assertEqual([x['problem'] for x in report.dates_review], ['items_ignored'])

  def test_items_are_ignored_for_report_with_manifest(self):
    self.report('2026-11-25_0800', '2026.11.25. 08:03', '을은행 고객 정보 유출', 'a')
    self.fx.dates('2026-11-25_0800', items=[{'item': 1, 'title_prefix': '을은행 고객 정보 유출 사건', 'first_reported': '2026-11-24'}])
    outputs, report = self.fx.run()
    self.assertIsNone(self.only_case(outputs)['first_reported'])
    self.assertEqual([x['problem'] for x in report.dates_review], ['items_ignored'])
    self.assertEqual(len(report.warnings), 1)

  def test_unconfirmed_manifest_match_gets_no_dates(self):
    # 같은 원문 URL을 두 항목이 함께 인용하고 제목에 기관 이름이 없으면 manifest 사건이 확정되지 않는다(다른 사건일 수 있음).
    # 그 날짜는 쓰지 않는다(제목에 기관 이름이 있으면 확정: test_shared_url_events_confirmed_by_title_name).
    stem = '2026-11-25_1400'
    shared = 'https://www.fsa.example/shared'
    self.fx.incident_report(stem, report_md('2026.11.25. 14:02', [
      f'{n}. [중요] 금감원, 가상업권 해킹 검사 착수 {n}\n핵심 요약: A.\n출처: [가상감독원]({shared}) · '
      f'[가상전자신문](https://www.news-b.example/{n})' for n, name in ((1, '갑은행'), (2, '을은행'))
    ]), events=[{'domain': 'regulation', 'subject': name, 'event_type': 'sanction', 'period': '2026-11', 'title': 't',
                 'facts': [], 'urls': [shared]} for name in ('갑은행', '을은행')])
    self.fx.dates(stem, [{'domain': 'regulation', 'subject': name, 'event_type': 'sanction', 'period': '2026-11',
                          'first_reported': '2026-11-24', 'occurred': '2026-11-20'} for name in ('갑은행', '을은행')])
    outputs, report = self.fx.run()
    entries = self.entries(outputs)
    self.assertEqual(len(entries), 2)
    self.assertTrue(all(e['occurred_at'] is None for e in entries))
    self.assertTrue(all(c['first_reported'] is None for c in outputs['incidents.json']['cases']))
    self.assertEqual([x['problem'] for x in report.dates_review], ['unconfirmed_match', 'unconfirmed_match'])

  def test_registry_first_reported_null_or_bad_does_not_fail(self):
    self.fx.registry([
      reg_event('정은행', verification='공식', urls=('https://www.fsa.example/a',),
                dates={'occurred': '', 'detected': '', 'disclosed': '2026-11-20', 'first_reported': None,
                       'first_reported_by': None}),
      reg_event('무은행', verification='공식', urls=('https://www.fsa.example/b',),
                dates={'occurred': '', 'detected': '', 'disclosed': '2026-11-21', 'first_reported': '2026/11/21',
                       'first_reported_by': 7}),
    ])
    outputs, report = self.fx.run()
    self.assertEqual(len(outputs['incidents.json']['cases']), 2)
    self.assertTrue(all(c['first_reported'] is None for c in outputs['incidents.json']['cases']))
    self.assertEqual(sorted((x['report'], x['field']) for x in report.dates_review),
                     [('기준 데이터', 'first_reported'), ('기준 데이터', 'first_reported_by')])
    self.assertEqual(len(report.first_reported_missing), 2)
    # 다른 날짜 값이 문자열이 아니면 지금처럼 형식 오류로 실패한다
    with self.assertRaises(ex.RegistryFormatError):
      ex.parse_registry({'schema': ex.REGISTRY_SCHEMA, 'events': [
        reg_event('정은행', dates={'occurred': None, 'detected': '', 'disclosed': ''})]})

  def test_internal_report_times_are_not_public(self):
    # 모니터 보고 시각·기준 데이터 정리일은 내부 작성 시각이라 공개 JSON에 싣지 않는다.
    # 정렬은 지금처럼 마지막 날짜, 같은 날이면 늦은 보고가 먼저다.
    self.report('2026-11-20_0800', '2026.11.20. 08:03', '을은행 고객 정보 유출', 'a')
    self.report('2026-11-20_2000', '2026.11.20. 20:03', '갑카드 고객 정보 유출', 'b', subject='갑카드')
    self.fx.registry([reg_event('정은행', verification='공식', urls=('https://www.fsa.example/a',))])
    outputs, _ = self.fx.run()
    cases = outputs['incidents.json']['cases']
    self.assertEqual([c['title'] for c in cases[:2]], ['갑카드 고객 정보 유출', '을은행 고객 정보 유출'])
    public = json.dumps(outputs, ensure_ascii=False)
    for key in ('reported_at', 'first_reported_at', 'last_reported_at', 'incident_since'):
      self.assertNotIn(f'"{key}"', public)
    for case in cases:
      for entry in case['entries']:
        self.assertNotIn('generated_at', entry)
    self.assertNotIn('08:03', public)
    # 저장 직전 검사(validate_public): 지운 키가 다시 나오거나, 첫 보도 키가 사건 밖이거나 형식이 틀리면 실패
    with self.assertRaises(ValueError):
      ex.validate_public({'cases': [{'entries': [{'reported_at': '2026-11-24T08:03:00+09:00'}]}]})
    with self.assertRaises(ValueError):
      ex.validate_public({'items': [{'first_reported': '2026-11-24'}]})
    with self.assertRaises(ValueError):
      ex.validate_public({'cases': [{'first_reported': '2026-11-24T08:03:00+09:00'}]})
    ex.validate_public({'cases': [{'first_reported': '2026-11-24', 'first_reported_by': '가상전자신문'}]})
    # 첫 보도 키는 전체 경로로 사건(cases[]) 안에서만, generated_at은 최상위·analysis 안에서만
    for bad in ({'items': [{'cases': [{'first_reported': '2026-11-24'}]}]},
                {'cases': [{'first_reported_by': 'https://x.example/a'}]},
                {'cases': [{'entries': [{'generated_at': '2026-11-25'}]}]},
                {'registry': {'generated_at': '2026-11-25'}}):
      with self.assertRaises(ValueError, msg=str(bad)):
        ex.validate_public(bad)
    ex.validate_public({'generated_at': '2026-11-25T09:00:00+09:00', 'items': []})

  def test_loose_date_format(self):
    # 발생·인지·공지: 기준 데이터 원문 표기(월·범위·괄호 메모)는 받고, 시각이 붙거나 없는 월·날짜는 형식이 틀린 값
    for good in ('2025-08', '2026-11-24', '2026-11-20~21', '2022-03~2025-05', '2026-10(초)~10-24',
                 '2026-10-11~12(1차)', '2026-11-23(1차)', '2026-09-16~10-02'):
      self.assertTrue(ex.date_ok('occurred', good), good)
    for bad in ('2026-11-24T08:03:00+09:00', '2026-11-24 08:03', '2026-13', '2026-02-30', '2026', '모름',
                '2026-11-24~', '2026.11.24.',
                # 범위 끝도 실제 월·날짜여야 한다
                '2026-11-20~99', '2026-11-20~2026-02-30', '2026-03~13', '2026-10(초)~10-32', '2026-02-27~30'):
      self.assertFalse(ex.date_ok('occurred', bad), bad)


class RegistrySlugTest(unittest.TestCase):
  def test_slug_matches_shared_events_rule(self):
    # 공통 이력(파이프라인)의 slug 규칙과 같아야 한다: NFKC → casefold → 비단어 '-' → '_'도 '-' → 앞뒤 '-' 제거
    self.assertEqual(ex.event_slug('PG사-가상페이먼츠-XY정보통신-AB PG'), 'pg사-가상페이먼츠-xy정보통신-ab-pg')
    self.assertEqual(ex.event_slug('XY가상은행'), 'xy가상은행')
    self.assertEqual(ex.event_slug(' 해오름_공제 '), '해오름-공제')
    self.assertEqual(ex.event_slug('ＸＹ캐피탈'), 'xy캐피탈')  # 전각 → NFKC
    event = {'domain': 'incident', 'subject': 'PG사-가상페이먼츠-XY정보통신-AB PG', 'event_type': 'data_leak',
             'period': '2026-11'}
    self.assertEqual(ex.event_key(event), 'incident|pg사-가상페이먼츠-xy정보통신-ab-pg|data_leak|2026-11')


SUMMARY_FIXTURES = Path(__file__).resolve().parents[2] / 'fixtures' / 'incident-summary'
LEAK_KEY, SANCTION_KEY = 'incident|가상은행|data_leak|2026-12', 'regulation|가상카드|sanction|2026-12'
LEAK_ROWS = [
  ('대상', '가상은행 인터넷뱅킹(예시 데이터)'), ('규모', '고객 1200명\n임직원 30명'),
  ('피해 내용', '이름·연락처·계좌번호\n비밀번호 유출 없음(은행 설명)'), ('경로·주체', '공개되지 않음'),
  ('당국 조치', '2026.12.10. 가상 당국 현장점검 착수(보도)'),
]  # 예시 파일의 대응·확인 한계 칸은 읽고 버린다
SANCTION_ROWS = [('대상', '가상카드(예시 데이터)'), ('당국 조치', '가상 당국 2026.12.09. 과징금 1억원·시정명령')]


class SummaryTest(ExportTestCase):
  """사고 요약 7칸. 예시 파일은 fixtures/incident-summary."""

  def summary(self, name: str, stem: str) -> None:
    shutil.copy(SUMMARY_FIXTURES / f'{name}.summary.json', self.fx.incident / 'output' / f'{stem}.summary.json')

  def first_round(self, name: str | None = None) -> None:
    stem = '2026-12-10_0800'
    self.fx.incident_report(stem, report_md('2026.12.10. 08:03', [
      '1. [중요] 가상은행 고객 정보 유출\n핵심 요약: 유출 문장.\n영향·대응: 대응 문장.\n'
      '출처: [가상전자신문](https://www.news-b.example/a) · [가상경제신문](https://www.news-e.example/a)',
      '2. [중요] 가상 당국, 가상카드에 과징금\n핵심 요약: 제재 문장.\n출처: [가상감독원](https://www.fsa.example/s)',
    ]), events=manifest(('가상은행', 'https://www.news-b.example/a'), ('가상카드', 'https://www.fsa.example/s', 'regulation'),
                        period='2026-12'))
    if name:
      self.summary(name, stem)

  def second_round(self, name: str | None = None) -> None:
    self.fx.incident_report('2026-12-11_0800', report_md('2026.12.11. 08:03', [
      '1. [후속] 가상은행 유출 1500명으로 정정\n핵심 요약: 정정 문장.\n'
      '출처: [가상전자신문](https://www.news-b.example/b) · [가상경제신문](https://www.news-e.example/b)',
    ]), events=manifest(('가상은행', 'https://www.news-b.example/b'), period='2026-12'))
    if name:
      self.summary(name, '2026-12-11_0800')

  def registry_event(self, facts: list[dict]) -> None:
    self.fx.registry([reg_event('가상은행', period='2026-12', urls=('https://www.news-b.example/r', 'https://www.news-e.example/r'),
                                facts=facts)])

  @staticmethod
  def rows(entry: dict) -> list[tuple[str, str]]:
    return [(f['label'], f['text']) for f in entry['facts']]

  def by_key(self, outputs) -> dict[str, list[dict]]:
    return {c['entries'][0]['event_key']: c['entries'] for c in outputs['incidents.json']['cases']}

  def problems(self, report) -> list[str]:
    return [x['problem'] for x in report.summary_review if x['problem'] != 'missing']

  def assert_sentence(self, entry: dict, summary: str, impact: str = '') -> None:
    self.assertEqual((entry['summary'], entry['impact'], entry['facts']), (summary, impact, []))

  def test_full_and_sanction(self):
    self.first_round('full')
    outputs, report = self.fx.run()
    cards = self.by_key(outputs)
    for key, rows in ((LEAK_KEY, LEAK_ROWS), (SANCTION_KEY, SANCTION_ROWS)):
      entry = cards[key][0]
      self.assertEqual(self.rows(entry), rows)  # 순서 고정, 없는 칸은 행이 없다
      self.assertEqual((entry['summary'], entry['impact']), ('', ''))  # 문장과 섞지 않는다
    self.assertEqual((report.warnings, self.problems(report)), ([], []))
    self.assertEqual(report.counts['incident_cases_summary:7칸'], 2)
    self.assertIn('[요약 7칸 점검(summary.json·slot)] 7칸 카드 2개 · 지금 문장 카드 0개', ex.summary_text(report))

  def test_missing_file_keeps_sentences(self):
    self.first_round()
    outputs, report = self.fx.run()
    self.assert_sentence(self.by_key(outputs)[LEAK_KEY][0], '유출 문장.', '대응 문장.')
    self.assertEqual(report.warnings, [])
    self.assertEqual(report.summary_review, [{'report': '2026-12-10_0800', 'problem': 'missing'}])

  def test_follow_up_under_registry_main_writes_news_only(self):
    # 후속 보도 형식: 기준 데이터가 메인인 카드의 모니터 기록은 7칸 없이 news(새로 나온 내용)만 싣는다.
    # 칸을 적은 행은 경고하고 칸을 쓰지 않는다(news가 없으니 같은 보도로 남는다). 문장도 싣지 않는다(한 카드에 한 형식)
    self.first_round('full')
    self.second_round('follow-news')
    self.registry_event(json.loads((SUMMARY_FIXTURES / 'registry-facts.json').read_text(encoding='utf-8')))
    outputs, report = self.fx.run()
    main, follow, first = self.by_key(outputs)[LEAK_KEY]
    self.assertEqual(self.rows(main), [  # 파일 순서와 관계없이 칸 순서, 같은 칸의 사실은 줄로
      ('대상', '가상은행 인터넷뱅킹(예시 데이터)'), ('규모', '고객 1500명\n임직원 30명'), ('피해 내용', '이름·연락처·계좌번호'),
      ('경로·주체', '외부 비정상 접근')])  # 대응 칸 사실은 싣지 않는다
    self.assertEqual((main['news'], main['reported_on'], main['case']), ([], None, None))
    self.assertEqual((follow['facts'], follow['summary'], follow['impact'], follow['news'], follow['reported_on']),
                     ([], '', '', ['유출 규모를 1500명으로 정정(은행 발표)', '추가 유출 여부 조사 중'], '2026-12-11'))
    self.assertEqual((first['facts'], first['summary'], first['impact'], first['news'], first['reported_on']),
                     ([], '', '', [], '2026-12-10'))
    self.assertEqual(report.warnings, [f'사고 요약 7칸을 쓰지 않음({ex.SUMMARY_PROBLEMS["follow_slots"]}): 2026-12-10_0800 {LEAK_KEY}'])
    self.assertEqual(self.problems(report), ['follow_slots'])
    self.assertEqual(report.counts['incident_cases_summary:7칸'], 2)
    # 표지가 [후속]인데 news가 없으면 제목·매체만(같은 보도) 싣고 summary_review에 남긴다(자동으로 줄을 고르지 않는다)
    path = self.fx.incident / 'output' / '2026-12-11_0800.summary.json'
    data = json.loads(path.read_text(encoding='utf-8'))
    del data['events'][0]['news']
    path.write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
    outputs, report = self.fx.run()
    follow = self.by_key(outputs)[LEAK_KEY][1]
    self.assertEqual((follow['news'], follow['facts'], follow['summary']), ([], [], ''))
    self.assertEqual(self.problems(report), ['follow_slots', 'no_news'])
    self.assertIn({'report': '2026-12-11_0800', 'problem': 'no_news', 'key': LEAK_KEY}, report.summary_review)
    self.assertEqual(len(report.warnings), 1)  # no_news는 경고가 아니다(같은 보도일 수 있다)

  def test_follow_up_as_main_reports_missing_slots(self):
    # 기준 데이터가 없는 사건은 가장 최근 보고가 메인이다. 바뀐 칸만 적으면 메인에 늘 있어야 할 칸이 비어 보고에 남긴다
    self.first_round('full')
    self.second_round('follow-up')
    outputs, report = self.fx.run()
    main, first = self.by_key(outputs)[LEAK_KEY]
    self.assertEqual([r[0] for r in self.rows(main)], ['규모'])
    self.assertEqual(report.summary_review, [{'problem': 'missing_slots', 'key': '가상은행 유출 1500명으로 정정',
                                              'slots': ['대상', '피해 내용', '경로·주체']}])
    self.assertEqual(report.warnings, [])
    # 기준 데이터가 없는 사건은 기록마다 칸과 news를 함께 싣는다(덱은 메인을 빼고 news를 보인다)
    self.assertEqual((main['news'], first['news'], self.rows(first)), (['유출 규모를 1500명으로 정정(은행 발표)'], [], LEAK_ROWS))
    # 칸 없이 news만 쓴 행은 그 기록에 7칸이 없어 카드 전체를 지금 문장으로 되돌린다
    self.second_round('follow-news')
    outputs, report = self.fx.run()
    main, first = self.by_key(outputs)[LEAK_KEY]
    self.assert_sentence(main, '정정 문장.')
    self.assertEqual((main['news'], first['news']), (None, None))
    self.assertEqual([x['problem'] for x in report.summary_review], ['mixed'])

  def test_news_only_row_without_any_slots_is_reported(self):
    # 기준 데이터가 없는 카드에서 news만 쓴 행은 7칸이 아니라 카드가 지금 문장이다. 다른 기록에 칸이 없어도 보고에 남긴다
    self.first_round()
    self.second_round('follow-news')
    outputs, report = self.fx.run()
    main, first = self.by_key(outputs)[LEAK_KEY]
    self.assertEqual((main['news'], first['news']), (None, None))
    self.assertEqual(report.summary_review, [{'report': '2026-12-10_0800', 'problem': 'missing'},
                                             {'problem': 'mixed', 'key': '가상은행 유출 1500명으로 정정',
                                              'plain': ['2026-12-11_0800-1', '2026-12-10_0800-1']}])

  def test_card_does_not_mix_formats(self):
    # 기록 하나라도 7칸이 아니면 카드 전체를 지금 문장으로 낸다(기준 데이터 사실·모니터 문장 그대로)
    facts = json.loads((SUMMARY_FIXTURES / 'registry-facts.json').read_text(encoding='utf-8'))
    self.first_round('full')
    self.second_round()
    self.registry_event(facts)
    outputs, report = self.fx.run()
    cards = self.by_key(outputs)
    main, follow, first = cards[LEAK_KEY]
    self.assertEqual(self.rows(main), [('대상', '가상은행 인터넷뱅킹(예시 데이터)'), ('규모', '고객 1500명'),
                                       ('유출 항목', '이름·연락처·계좌번호'), ('수법', '외부 비정상 접근'),
                                       ('대응', '외부 접근 차단, 대상 고객 개별 통지'), ('규모', '임직원 30명')])
    self.assert_sentence(follow, '정정 문장.')
    self.assert_sentence(first, '유출 문장.', '대응 문장.')
    self.assertEqual(self.rows(cards[SANCTION_KEY][0]), SANCTION_ROWS)  # 다른 카드는 7칸 그대로
    self.assertEqual([x for x in report.summary_review if x['problem'] == 'mixed'],
                     [{'problem': 'mixed', 'key': '가상은행 사건', 'plain': ['2026-12-11_0800-1']}])
    self.assertEqual([e['news'] for e in cards[LEAK_KEY]], [None, None, None])  # 지금 문장 카드는 news가 null
    self.assertEqual(cards[SANCTION_KEY][0]['news'], [])
    # 첫 보고 행의 칸은 기준 데이터 사건의 후속이라 쓰지 않는다(카드 형식과 관계없이 쓰는 쪽에 알린다)
    self.assertEqual(report.warnings, [f'사고 요약 7칸을 쓰지 않음({ex.SUMMARY_PROBLEMS["follow_slots"]}): 2026-12-10_0800 {LEAK_KEY}'])

  def test_bad_slots_revert_only_that_event_and_warn(self):
    for name, problem in (('long-line', 'long_line'), ('unknown-slot', 'unknown_slot')):
      with self.subTest(name):
        self.first_round(name)
        outputs, report = self.fx.run()
        cards = self.by_key(outputs)
        self.assert_sentence(cards[LEAK_KEY][0], '유출 문장.', '대응 문장.')
        self.assertEqual(self.rows(cards[SANCTION_KEY][0]), SANCTION_ROWS)
        self.assertEqual(report.summary_review, [{'report': '2026-12-10_0800', 'problem': problem, 'key': LEAK_KEY}])
        self.assertEqual(report.warnings, [f'사고 요약 7칸을 쓰지 않음({ex.SUMMARY_PROBLEMS[problem]}): 2026-12-10_0800 {LEAK_KEY}'])
        self.assertNotIn('가' * 81, json.dumps(outputs, ensure_ascii=False))

  def test_broken_file_reverts_that_round(self):
    self.first_round('broken')
    self.second_round('follow-up')
    outputs, report = self.fx.run()
    cards = self.by_key(outputs)
    self.assert_sentence(cards[SANCTION_KEY][0], '제재 문장.')
    self.assert_sentence(cards[LEAK_KEY][0], '정정 문장.')  # 같은 카드의 첫 보고가 문장이라 섞지 않는다
    self.assertEqual(self.problems(report), ['unreadable', 'mixed'])
    self.assertEqual(report.warnings, ['사고 요약 7칸을 쓰지 않음(파일 형식 오류): 2026-12-10_0800'])

  def test_unknown_keys_outside_slots_are_ignored_and_noted(self):
    self.first_round('unknown-key')
    outputs, report = self.fx.run()
    self.assertEqual(self.rows(self.by_key(outputs)[LEAK_KEY][0]), LEAK_ROWS)
    self.assertNotIn('읽지 않는 키', json.dumps(outputs, ensure_ascii=False))
    self.assertEqual(report.summary_review, [{'report': '2026-12-10_0800', 'problem': 'unknown_key', 'key': f'{LEAK_KEY} · memo'}])
    self.assertEqual(report.warnings, [])

  def test_items_for_round_without_manifest(self):
    stem = '2026-11-20_0800'
    self.fx.incident_report(stem, report_md('2026.11.20. 08:03', [
      '1. [중요] 가상증권 고객 정보 유출 확인\n핵심 요약: 문장.\n출처: [가상감독원](https://www.fsa.example/i)']))
    self.fx.registry([reg_event('가상증권', period='2026-11', urls=('https://www.wire-a.example/i',),
                                monitor_reports=[f'output/{stem}.md'])])  # 범위(국내 금융)만 물려준다(복수 보도 2곳 미만이라 카드는 빠진다)
    self.summary('items', stem)
    outputs, report = self.fx.run()
    self.assertEqual(self.rows(self.entries(outputs)[0]), [('대상', '가상증권(예시 데이터)'), ('피해 내용', '이름·연락처')])
    self.assertEqual(report.warnings, [])
    self.assertEqual([(x['problem'], x.get('slots')) for x in report.summary_review],
                     [('missing_slots', ['규모', '경로·주체'])])
    # 제목 앞부분이 다르면 쓰지 않고 경고한다
    path = self.fx.incident / 'output' / f'{stem}.summary.json'
    path.write_text(path.read_text(encoding='utf-8').replace('가상증권 고객 정보', '다른증권 고객 정보'), encoding='utf-8')
    outputs, report = self.fx.run()
    self.assert_sentence(self.entries(outputs)[0], '문장.')
    self.assertEqual(self.problems(report), ['item_title_mismatch'])
    self.assertEqual(len(report.warnings), 1)

  def test_ambiguous_rows_are_not_used(self):
    # 같은 key가 두 번: 어느 쪽이 맞는지 알 수 없어 그 사건만 되돌린다. 보고에 없는 key는 경고만
    self.first_round()
    data = json.loads((SUMMARY_FIXTURES / 'full.summary.json').read_text(encoding='utf-8'))
    data['events'] += [data['events'][0], {**data['events'][0], 'subject': '없는은행'}, '깨진 \ud800\n행']
    path = self.fx.incident / 'output' / '2026-12-10_0800.summary.json'
    path.write_text(json.dumps(data), encoding='utf-8')
    outputs, report = self.fx.run()
    cards = self.by_key(outputs)
    self.assert_sentence(cards[LEAK_KEY][0], '유출 문장.', '대응 문장.')
    self.assertEqual(self.rows(cards[SANCTION_KEY][0]), SANCTION_ROWS)
    self.assertEqual(self.problems(report), ['duplicate', 'unmatched_key', 'unmatched_key'])
    self.assertEqual(report.summary_review[-1]['key'], '깨진 ? 행')  # 보고를 쓰다 실패하거나 경고가 차단으로 바뀌지 않게
    self.assertEqual(len(report.warnings), 3)

  def test_unconfirmed_or_shared_key_gets_no_slots(self):
    stem = '2026-12-10_0800'
    shared = 'https://www.fsa.example/shared'
    body = [f'{n}. [중요] 금감원, 가상업권 해킹 검사 착수 {n}\n핵심 요약: {name} 문장.\n출처: [가상감독원]({shared}) · '
            f'[가상전자신문](https://www.news-b.example/{n})' for n, name in ((1, '갑은행'), (2, '을은행'))]
    row = {'domain': 'regulation', 'event_type': 'sanction', 'period': '2026-12'}
    slots = {'target': ['대상'], 'regulator': ['검사 착수']}
    for urls, subjects, problem in (([shared], ('갑은행', '을은행'), 'unconfirmed_match'),
                                    (None, ('갑은행', '갑은행'), 'ambiguous_key')):
      with self.subTest(problem):
        self.fx.incident_report(stem, report_md('2026.12.10. 08:03', body), events=[
          {**row, 'subject': name, 'title': 't', 'facts': [], 'urls': urls or [f'https://www.news-b.example/{n}']}
          for n, name in enumerate(subjects, 1)])
        (self.fx.incident / 'output' / f'{stem}.summary.json').write_text(json.dumps({
          'schema': 1, 'stem': stem, 'events': [{**row, 'subject': name, 'slots': slots} for name in dict.fromkeys(subjects)],
        }), encoding='utf-8')
        outputs, report = self.fx.run()
        self.assertTrue(all(e['facts'] == [] and e['summary'].endswith('문장.') for e in self.entries(outputs)))
        self.assertEqual(self.problems(report), [problem, problem])


  def test_summary_line_for_each_record(self):
    # 요약 한 줄: 칸 카드의 기록마다 그 보도의 요약 한 줄을 summary로 싣는다. 기준 데이터 사건은
    # 사건의 summary(첫 보도 사실), 모니터 기록은 요약 행의 summary. 메인 카드에 어느 요약을 보일지는 화면이 정한다
    brief = '가상은행은 인터넷뱅킹 외부 접근으로 고객 1500명 정보가 유출됐다고 밝힘'
    facts = json.loads((SUMMARY_FIXTURES / 'registry-facts.json').read_text(encoding='utf-8'))
    self.first_round('brief')
    outputs, report = self.fx.run()
    cards = self.by_key(outputs)
    self.assertEqual(cards[LEAK_KEY][0]['summary'], '가상은행은 9일 인터넷뱅킹 외부 접근으로 고객 1200명의 이름·연락처·계좌번호가 유출됐다고 밝힘')
    self.assertEqual(cards[SANCTION_KEY][0]['summary'], '가상 당국은 9일 가상카드에 과징금 1억원과 시정명령을 내렸다고 밝힘')
    self.assertEqual(report.warnings, [])
    self.second_round('follow-brief')
    self.fx.registry([reg_event('가상은행', period='2026-12', urls=('https://www.news-b.example/r', 'https://www.news-e.example/r'),
                                facts=facts) | {'summary': f'  {brief} '}])
    outputs, report = self.fx.run()
    main, follow, first = self.by_key(outputs)[LEAK_KEY]
    self.assertEqual([main['summary'], follow['summary'], first['summary']], [
      brief, '가상은행은 유출 규모를 1200명에서 1500명으로 정정했다고 밝힘(은행 발표)',
      '가상은행은 9일 인터넷뱅킹 외부 접근으로 고객 1200명의 이름·연락처·계좌번호가 유출됐다고 밝힘'])
    self.assertEqual((follow['news'], follow['facts'], first['facts']), ([], [], []))  # 후속은 칸 없이(follow_slots 경고)
    self.assertEqual([x['problem'] for x in report.summary_review], ['follow_slots'])
    # 100자를 넘는 요약, 키는 있는데 null인 요약(키가 없는 것과 다르다): 그 기록의 행을 쓰지 않아 카드 전체가
    # 지금 문장으로 돌아가고 경고한다(자르지 않는다)
    for where in ('monitor', 'registry'):
      for value, problem in (('가' * 101, 'long_summary'), (None, 'bad_summary')):
        with self.subTest(where, problem=problem):
          if where == 'monitor':
            path = self.fx.incident / 'output' / '2026-12-11_0800.summary.json'
            data = json.loads(path.read_text(encoding='utf-8'))
            data['events'][0]['summary'] = value
            path.write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
          else:
            self.second_round('follow-brief')
            self.fx.registry([reg_event('가상은행', period='2026-12', urls=('https://www.news-b.example/r', 'https://www.news-e.example/r'),
                                        facts=facts) | {'summary': value}])
          outputs, report = self.fx.run()
          entries = self.by_key(outputs)[LEAK_KEY]
          self.assertEqual([e['news'] for e in entries], [None, None, None])
          if value:
            self.assertNotIn(value, json.dumps(outputs, ensure_ascii=False))
          stem = '2026-12-11_0800' if where == 'monitor' else '기준 데이터'
          self.assertIn(f'사고 요약 7칸을 쓰지 않음({ex.SUMMARY_PROBLEMS[problem]}): {stem} {LEAK_KEY}', report.warnings)
          self.assertIn('mixed', [x['problem'] for x in report.summary_review])

  def test_registry_slot_problems_keep_old_facts(self):
    facts = [{'type': 'victim', 'value': '가상은행', 'slot': 'target'}, {'type': 'count', 'value': '고객 1200명'}]
    for patch, problem in (({}, 'partial_slot'), ({'slot': None}, 'partial_slot'), ({'slot': 'cause'}, 'unknown_slot'),
                           ({'slot': 'scale', 'value': '가' * 81}, 'long_line')):
      with self.subTest(patch=patch):
        second = {**facts[1], **patch}
        self.registry_event([facts[0], second])
        outputs, report = self.fx.run()  # 기준 데이터 형식 오류로 내보내기를 실패시키지 않는다
        self.assertEqual(self.rows(self.entries(outputs)[0]), [('대상', '가상은행'), ('규모', second['value'])])
        self.assertEqual(report.summary_review, [{'report': '기준 데이터', 'problem': problem, 'key': LEAK_KEY}])
        self.assertEqual(len(report.warnings), 1)


  def test_summary_line_rules(self):
    # 요약 한 줄: 줄 규칙은 칸 줄과 같고 길이만 100자(공백 포함, 앞뒤 공백 제외)
    rules = ex.Rules.load(TEST_RULES)
    for raw, problem in (('가' * 100, ''), (' ' + '가 ' * 50, ''), ('가' * 101, 'long_summary'), ('', 'bad_summary'),
                         (3, 'bad_summary'), ({'a': 1}, 'bad_summary'), ('앞\n뒤', 'bad_summary'), ('기록 없음', 'placeholder'),
                         ('https://www.fsa.example/a 참고', 'forbidden_line'), ('확인 중인 보도', 'forbidden_line')):
      self.assertEqual(ex.brief_problem(raw, rules), problem, raw)

  def revert_round(self, path: Path) -> None:
    """요약 파일을 쓰지 못한 회차는 지금 문장으로 되돌리고 경고한다(내보내기는 계속)."""
    outputs, report = self.fx.run()
    cards = self.by_key(outputs)
    self.assert_sentence(cards[LEAK_KEY][0], '유출 문장.', '대응 문장.')
    self.assert_sentence(cards[SANCTION_KEY][0], '제재 문장.')
    self.assertEqual(self.problems(report), ['unreadable'], path.name)
    self.assertEqual(report.warnings, ['사고 요약 7칸을 쓰지 않음(파일 형식 오류): 2026-12-10_0800'])

  def test_summary_file_must_be_a_regular_file(self):
    # 요약 파일은 심볼릭 링크를 따라가지 않는다. 폴더·FIFO도 그 회차만 되돌린다(FIFO에서 멈추지 않는다)
    self.first_round()
    path = self.fx.incident / 'output' / '2026-12-10_0800.summary.json'
    for make in (lambda: path.symlink_to(SUMMARY_FIXTURES / 'full.summary.json'), lambda: path.symlink_to('없는-파일.json'),
                 lambda: path.symlink_to('/dev/zero'), path.mkdir, lambda: os.mkfifo(path)):
      make()
      self.revert_round(path)
      path.rmdir() if path.is_dir() and not path.is_symlink() else path.unlink()
    os.mkfifo(path)  # 올바른 내용을 흘려 주는 FIFO도 일반 파일이 아니라 받지 않는다
    writer = os.open(path, os.O_RDWR | os.O_NONBLOCK)
    try:
      os.write(writer, (SUMMARY_FIXTURES / 'full.summary.json').read_bytes())
      self.revert_round(path)
    finally:
      os.close(writer)
    path.unlink()
    # 상위 폴더가 링크인 것은 지금처럼 둔다
    real = self.fx.incident / 'output'
    real.rename(self.fx.incident / 'output-real')
    real.symlink_to('output-real')
    self.summary('full', '2026-12-10_0800')
    outputs, report = self.fx.run()
    self.assertEqual(self.rows(self.by_key(outputs)[LEAK_KEY][0]), LEAK_ROWS)
    self.assertEqual(report.warnings, [])

  def test_summary_file_size_limit(self):
    # 상한+1바이트까지만 읽고, 넘으면 그 회차만 되돌린다. 상한과 같은 크기는 읽는다
    self.first_round('full')
    path = self.fx.incident / 'output' / '2026-12-10_0800.summary.json'
    body = path.read_bytes()
    path.write_bytes(body + b' ' * (ex.SUMMARY_BYTES_MAX - len(body)))
    outputs, report = self.fx.run()
    self.assertEqual(self.rows(self.by_key(outputs)[LEAK_KEY][0]), LEAK_ROWS)
    self.assertEqual(report.warnings, [])
    path.write_bytes(body + b' ' * (ex.SUMMARY_BYTES_MAX + 1 - len(body)))
    self.revert_round(path)
    with path.open('r+b') as file:
      file.truncate(256 * 1024 * 1024)  # 빈 구간 파일. 전부 읽으면 256MB를 잡는다
    tracemalloc.start()
    try:
      with self.assertRaises(ValueError):
        ex.read_summary_file(path)
      self.assertLess(tracemalloc.get_traced_memory()[1], 4 * ex.SUMMARY_BYTES_MAX)
    finally:
      tracemalloc.stop()
    self.revert_round(path)

  def test_summary_file_deep_nesting(self):
    # 파싱에서 넘치는 깊이도, 파싱은 되고 뒤의 처리(사건 key·행 글)에서 넘치는 깊이도 그 회차만 되돌린다
    self.first_round()
    path = self.fx.incident / 'output' / '2026-12-10_0800.summary.json'
    head = '{"schema": 1, "stem": "2026-12-10_0800", '
    for n in (ex.SUMMARY_DEPTH_MAX, 30_000, 100_000, 200_000):
      deep = '[' * n + ']' * n
      for text in (deep, f'{head}"events": {deep}}}', f'{head}"events": [{{"domain": {deep}}}]}}', f'{head}"events": [], "memo": {deep}}}'):
        path.write_text(text, encoding='utf-8')
        self.revert_round(path)
    # 크기 상한이 없어도 깊이만으로 막는다
    with mock.patch.object(ex, 'SUMMARY_BYTES_MAX', 10**6):
      path.write_text(f'{head}"events": [{{"domain": {"[" * 100_000 + "]" * 100_000}}}]}}', encoding='utf-8')
      self.revert_round(path)

  def test_summary_file_rejects_duplicate_keys_at_every_depth(self):
    # json.loads는 중복 키의 마지막 값만 남긴다. 어느 깊이든 중복이면 그 회차를 되돌린다
    self.first_round('full')
    path = self.fx.incident / 'output' / '2026-12-10_0800.summary.json'
    body = path.read_text(encoding='utf-8')
    for old, dup in (('"schema": 1,', '"schema": 1, "schema": 1,'), ('"domain": "incident",', '"domain": "incident", "domain": "incident",'),
                     ('"slots": {', '"slots": {}, "slots": {'), ('"target": [', '"target": ["다른 대상"], "target": ['),
                     ('"schema": 1,', '"schema": 1, "memo": [{"a": {"b": 1, "b": 2}}],')):
      path.write_text(body.replace(old, dup, 1), encoding='utf-8')
      self.assertNotEqual(path.read_text(encoding='utf-8'), body)
      self.revert_round(path)

  def test_forbidden_text_in_other_forms(self):
    # 전각 등으로 바꿔 쓴 금지 문자열도 막고(NFKC로도 검사), 보이지 않는 문자로 끊어 쓴 줄은 받지 않는다
    rules = ex.Rules.load(TEST_RULES)
    for line, problem in (
        ('／Ｕｓｅｒｓ／ｍｅ／ＡＩ', 'forbidden_line'), ('ｈｔｔｐｓ：／／ｗｗｗ．example.com', 'forbidden_line'), ('ｂｌｏｃｋｅｄ．ｅｘａｍｐｌｅ', 'forbidden_line'),
        ('Ｔｅｌｅｇｒａｍ 발송', 'forbidden_line'), ('２０２６-１２-１０＿０８００ 회차', 'forbidden_line'), ('ｍｅｓｓａｇｅ＿ｉｄ 7', 'forbidden_line'),
        ('ｅｖｅｎｔｓ．ｊｓｏｎ', 'forbidden_line'), ('확인\u3000중인 보도', 'forbidden_line'),
        (unicodedata.normalize('NFD', '확인 중인 보도'), 'forbidden_line'), ('Ｎ／Ａ', 'placeholder'), ('－', 'placeholder')):
      self.assertEqual(ex.slot_rows({'damage': [line]}, rules), ([], problem), line)
      self.registry_event([{'type': 'data_scope', 'value': line, 'slot': 'damage'}])  # 기준 데이터 slot도 같은 검사
      _, report = self.fx.run()
      self.assertEqual(self.problems(report), [problem], line)
    for code in (*range(0x200B, 0x2010), 0x2060, 0xFEFF, *range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x00AD, 0x061C, 0x180E,
                 0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180F, 0x3164, 0xFE00, 0xFE0F, 0xFFA0, 0xE0100, 0xE01EF):
      for line in (f'/Us{chr(code)}ers/me', f'고객 {chr(code)}명', f'{chr(code)}고객', f'고객{chr(code)}'):
        self.assertEqual(ex.slot_rows({'damage': [line]}, rules), ([], 'bad_slots'), f'U+{code:04X}')
    # 싣는 글은 원래 표기 그대로다(검사에만 NFKC). 한 글자 옆의 글이 이어져 금지 문자열로 잡히지도 않는다
    for line in ('Ａ은행 ①차 유출 １２００명', '㈜가상은행 ½ 중단…재개', '보도 내용은 확인 중', 'ＸＹ투자증권'):
      self.assertEqual(ex.slot_rows({'damage': [line]}, rules), ([{'label': '피해 내용', 'text': line}], ''), line)

  def test_control_characters_at_line_ends(self):
    # 앞뒤의 줄바꿈·탭을 떼고 검사하면 계약의 금지가 빠진다. 원래 글자에서 먼저 본다. 앞뒤 공백은 지금처럼 뗀다
    rules = ex.Rules.load(TEST_RULES)
    for ch in '\n\t\r\v\f\x1c\x1d\x1e\x1f\x85\u2028\u2029':
      for line in (f'{ch}고객 1200명', f'고객 1200명{ch}', f' {ch} 고객 1200명'):
        self.assertEqual(ex.slot_rows({'scale': [line]}, rules), ([], 'bad_slots'), repr(line))
    self.assertEqual(ex.slot_rows({'scale': [' 고객 1200명 ']}, rules), ([{'label': '규모', 'text': '고객 1200명'}], ''))
    self.registry_event([{'type': 'count', 'value': '고객 1200명\n', 'slot': 'scale'}])
    outputs, report = self.fx.run()
    self.assertEqual((self.rows(self.entries(outputs)[0]), self.problems(report)), ([('규모', '고객 1200명')], ['bad_slots']))

  def split_round(self, name: str | None = 'case-split') -> None:
    stem = '2026-12-12_0800'
    self.fx.incident_report(stem, report_md('2026.12.12. 08:03', [
      '1. [중요] 가상은행 예시 웹 시스템 해킹, 이전 사고로 7명 정보 유출도 보도\n핵심 요약: 두 사고 문장.\n'
      '출처: [가상전자신문](https://www.news-b.example/c) · [가상경제신문](https://www.news-e.example/c)',
    ]), events=manifest(('가상은행', 'https://www.news-b.example/c'), period='2026-12'))
    self.fx.dates(stem, [{'domain': 'incident', 'subject': '가상은행', 'event_type': 'data_leak', 'period': '2026-12',
                          'occurred': '2026-12-10~11', 'first_reported': '2026-12-11', 'first_reported_by': '가상전자신문'}])
    if name:
      self.summary(name, stem)

  def test_case_rows_split_one_item_into_two_cards(self):
    # 같은 기관의 다른 사고: 한 항목의 행이 case로 갈리면 기록 2건(출처 같음), 카드 2장
    self.split_round()
    outputs, report = self.fx.run()
    cases = outputs['incidents.json']['cases']
    self.assertEqual(len(cases), 2)
    by_case = {c['entries'][0]['case']: c for c in cases}
    now, past = by_case[None], by_case['2026-11-mid']
    self.assertEqual((now['id'], now['entries'][0]['id']), ('inc-2026-12-12_0800-1', '2026-12-12_0800-1'))
    self.assertEqual((past['id'], past['entries'][0]['id']), ('inc-2026-12-12_0800-1-2026-11-mid', '2026-12-12_0800-1-2026-11-mid'))
    # case 없는 행이 본 사고: case_title로 제목을 그 사고로 좁힐 수 있다(같은 항목에 case 있는 행이 있을 때)
    self.assertEqual((now['title'], past['title']), ('가상은행, 예시 웹 시스템 해킹', '가상은행, 이전 사고로 7명 정보 유출도 보도'))
    self.assertEqual(now['entries'][0]['sources'], past['entries'][0]['sources'])
    self.assertEqual(self.rows(past['entries'][0])[1], ('규모', '7명(고객 3명·직원 4명)'))
    self.assertEqual(past['entries'][0]['news'], ['이전 사고로 7명 정보 유출(보도)'])
    # 날짜 파일은 사건 key 단위라 발생일은 case 없는 행에만 붙인다. 첫 보도는 두 사고를 함께 실은 보도라 둘 다
    self.assertEqual((now['entries'][0]['occurred_at'], past['entries'][0]['occurred_at']), ('2026-12-10~11', None))
    self.assertEqual((now['first_reported'], past['first_reported']), ('2026-12-11', '2026-12-11'))
    self.assertIn({'report': '2026-12-12_0800', 'problem': 'split_case', 'key': f'{LEAK_KEY} · 2026-11-mid'}, report.dates_review)
    self.assertEqual((report.warnings, self.problems(report)), ([], []))
    ex.validate_public(outputs['incidents.json'])
    # 뒤 회차 후속: 같은 case를 쓰면 그 카드에, case가 없으면 key가 같은 다른 카드에 붙는다(원문 URL이 같아도 case가 다르면 묶지 않음)
    stem = '2026-12-13_0800'
    self.fx.incident_report(stem, report_md('2026.12.13. 08:03', [
      '1. [후속] 가상은행 이전 사고 피해 9명으로 늘어\n핵심 요약: 문장.\n'
      '출처: [가상전자신문](https://www.news-b.example/c) · [가상경제신문](https://www.news-e.example/d)',
    ]), events=manifest(('가상은행', 'https://www.news-b.example/c'), period='2026-12'))
    row = {'domain': 'incident', 'subject': '가상은행', 'event_type': 'data_leak', 'period': '2026-12'}
    for case, joins in (('2026-11-mid', '2026-11-mid'), (None, None)):
      with self.subTest(case=case):
        (self.fx.incident / 'output' / f'{stem}.summary.json').write_text(json.dumps({'schema': 1, 'stem': stem, 'events': [
          {**row, 'news': ['피해 9명으로 늘어(보도)'], **({'case': case} if case else {}),
           'slots': {'target': ['가상은행(예시 데이터)'], 'scale': ['9명(보도)']}}]}, ensure_ascii=False), encoding='utf-8')
        outputs, report = self.fx.run()
        cases = outputs['incidents.json']['cases']
        self.assertEqual(len(cases), 2)
        grown = next(c for c in cases if len(c['entries']) == 2)
        self.assertEqual({e['case'] for e in grown['entries']}, {joins})
        self.assertEqual(grown['entries'][0]['id'], f'{stem}-1' + (f'-{case}' if case else ''))

  def test_split_record_reverted_shows_no_other_case_sentence(self):
    # 나뉜 기록의 카드가 지금 문장으로 되돌아가도(뒤 회차 요약 행 빠짐) 두 사고가 함께 든 원래 문장은 붙이지 않는다
    self.split_round()
    stem = '2026-12-13_0800'
    self.fx.incident_report(stem, report_md('2026.12.13. 08:03', [
      '1. [후속] 가상은행 예시 가입 시스템 조사 계속\n핵심 요약: 후속 문장.\n'
      '출처: [가상전자신문](https://www.news-b.example/d) · [가상경제신문](https://www.news-e.example/d)',
    ]), events=manifest(('가상은행', 'https://www.news-b.example/d'), period='2026-12'))
    outputs, report = self.fx.run()
    by_case = {c['entries'][-1]['case']: c for c in outputs['incidents.json']['cases']}
    follow, now = by_case[None]['entries']
    self.assert_sentence(follow, '후속 문장.')
    self.assertEqual(now['id'], '2026-12-12_0800-1')
    self.assert_sentence(now, '')  # 제목(case_title)·출처만
    self.assertEqual(now['title'], '가상은행, 예시 웹 시스템 해킹')
    self.assertEqual(by_case['2026-11-mid']['entries'][0]['news'], ['이전 사고로 7명 정보 유출(보도)'])  # 다른 카드는 7칸 그대로
    self.assertIn('mixed', self.problems(report))

  def test_case_rows_join_only_within_event_key(self):
    # 다른 기관이 같은 종합 기사 URL과 같은 일반 case 이름을 써도 한 카드로 합치지 않는다
    self.split_round()
    stem = '2026-12-13_0800'
    self.fx.incident_report(stem, report_md('2026.12.13. 08:03', [
      '1. [중요] 가상카드도 이전 사고로 정보 유출 보도\n핵심 요약: 문장.\n'
      '출처: [가상전자신문](https://www.news-b.example/c) · [가상경제신문](https://www.news-e.example/e)',
    ]), events=manifest(('가상카드', 'https://www.news-b.example/c'), period='2026-12'))
    (self.fx.incident / 'output' / f'{stem}.summary.json').write_text(json.dumps({'schema': 1, 'stem': stem, 'events': [
      {'domain': 'incident', 'subject': '가상카드', 'event_type': 'data_leak', 'period': '2026-12', 'case': '2026-11-mid',
       'news': ['이전 사고(보도)'], 'slots': {'target': ['가상카드(예시 데이터)'], 'scale': ['10명(보도)']}}]},
      ensure_ascii=False), encoding='utf-8')
    outputs, report = self.fx.run()
    cards = sorted([e['id'] for e in c['entries']] for c in outputs['incidents.json']['cases'])
    self.assertEqual(cards, [['2026-12-12_0800-1'], ['2026-12-12_0800-1-2026-11-mid'], ['2026-12-13_0800-1-2026-11-mid']])

  def test_case_rows_join_nothing_from_registry(self):
    # case 있는 기록은 기준 데이터 사건(case 없음)과 key·URL이 같아도 잇지 않는다. case 없는 행은 지금처럼 잇는다
    self.split_round()
    self.fx.registry([reg_event('가상은행', period='2026-12', urls=('https://www.news-b.example/c', 'https://www.news-e.example/r'))])
    outputs, report = self.fx.run()
    cards = {tuple(e['origin'] for e in c['entries']): c for c in outputs['incidents.json']['cases']}
    self.assertEqual(set(cards), {('registry', 'monitor'), ('monitor',)})
    self.assertEqual(cards[('monitor',)]['entries'][0]['case'], '2026-11-mid')
    self.assertEqual(cards[('registry', 'monitor')]['entries'][1]['case'], None)

  def test_bad_row_fields_revert_that_event_without_split(self):
    # news·case·case_title 형식 오류: 그 사건의 행을 모두 쓰지 않는다(나누지 않고 지금 문장), 다른 사건은 그대로
    rules = ex.Rules.load(TEST_RULES)
    for patch, problem in (({'news': '문자열'}, 'bad_news'), ({'news': ['가', '나', '다', '라']}, 'many_news'),
                           ({'news': ['가' * 81]}, 'long_line'), ({'news': ['https://www.news-b.example/c']}, 'forbidden_line'),
                           ({'news': ['기록 없음']}, 'placeholder'), ({'news': ['고객\u200b']}, 'bad_news'), ({'news': [1]}, 'bad_news'),
                           ({'case': 'Mid Case'}, 'bad_case'), ({'case': 'a' * 41}, 'bad_case'), ({'case': 7}, 'bad_case'),
                           ({'case_title': '가' * 81}, 'long_line'), ({'case_title': ['제목']}, 'bad_case'),
                           ({'row': 0, 'case_title': '가' * 81}, 'long_line')):  # 본 사고 행의 case_title도 줄 규칙
      with self.subTest(patch=patch):
        self.split_round(None)
        data = json.loads((SUMMARY_FIXTURES / 'case-split.summary.json').read_text(encoding='utf-8'))
        patch = dict(patch)
        data['events'][patch.pop('row', 1)].update(patch)
        (self.fx.incident / 'output' / '2026-12-12_0800.summary.json').write_text(json.dumps(data, ensure_ascii=False),
                                                                                   encoding='utf-8')
        outputs, report = self.fx.run()
        (only,) = outputs['incidents.json']['cases']
        self.assert_sentence(only['entries'][0], '두 사고 문장.')
        self.assertEqual((only['entries'][0]['case'], only['entries'][0]['news']), (None, None))
        self.assertEqual(self.problems(report), [problem])
        self.assertEqual(report.warnings, [f'사고 요약 7칸을 쓰지 않음({ex.SUMMARY_PROBLEMS[problem]}): 2026-12-12_0800 {LEAK_KEY}'])
    # case 있는 행이 없는 항목의 case_title은 나뉜 카드 제목이 아니라 거부한다(제목은 보고 그대로)
    data = json.loads((SUMMARY_FIXTURES / 'case-split.summary.json').read_text(encoding='utf-8'))
    data['events'] = data['events'][:1]
    (self.fx.incident / 'output' / '2026-12-12_0800.summary.json').write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
    outputs, report = self.fx.run()
    (only,) = outputs['incidents.json']['cases']
    self.assertEqual((only['title'], self.problems(report)), ('가상은행 예시 웹 시스템 해킹, 이전 사고로 7명 정보 유출도 보도', ['bad_case']))
    self.assertEqual(only['entries'][0]['occurred_at'], '2026-12-10~11')
    del data['events'][0]['case_title']
    (self.fx.incident / 'output' / '2026-12-12_0800.summary.json').write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
    outputs, report = self.fx.run()
    self.assertEqual((outputs['incidents.json']['cases'][0]['entries'][0]['news'], self.problems(report)), (['예시 웹 시스템 해킹 보도'], []))
    # 같은 case가 두 번이면 같은 행이 두 번(앞의 것도 쓰지 않음)
    data = json.loads((SUMMARY_FIXTURES / 'case-split.summary.json').read_text(encoding='utf-8'))
    data['events'].append(data['events'][1])
    (self.fx.incident / 'output' / '2026-12-12_0800.summary.json').write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
    outputs, report = self.fx.run()
    self.assertEqual((len(outputs['incidents.json']['cases']), self.problems(report)), (1, ['duplicate']))
    self.assertEqual(ex.summary_row({'news': ['  앞뒤 공백 ']}, rules), (ex.SummaryRow([], ['앞뒤 공백']), ''))

  def test_published_item_rules_still_apply(self):
    # 요약 파일이 있어도 공개 판정은 본문 그대로: 확인 중 보도·미발송 보고는 실리지 않고, 출처는 본문의 것만 쓴다
    self.first_round('full')
    outputs, _ = self.fx.run()
    self.assertEqual([s['url'] for s in self.by_key(outputs)[SANCTION_KEY][0]['sources']], ['https://www.fsa.example/s'])
    (self.fx.incident / 'receipts' / '2026-12-10_0800.json').unlink()
    outputs, _ = self.fx.run()
    self.assertEqual(self.entries(outputs), [])

  def test_joint_events_item_gets_its_row(self):
    # 기관마다 사건을 둔 한 항목(여러 기관 항목)은 확정이 아니어도, 항목에 붙은 사건이 묶인 사건 가운데 하나면 그 요약 행을 쓴다
    stem = '2026-12-10_0800'
    a, b = 'https://www.news-b.example/1', 'https://www.news-e.example/1'
    watch = [{'name': '가람증권', 'aliases': [], 'sector': '증권·선물·자산운용·거래소'},
             {'name': '나래투자증권', 'aliases': [], 'sector': '증권·선물·자산운용·거래소'}]
    self.fx.watchlist(watch)
    self.fx.rules_path = rules_file(self.fx.root, synth_scope([e['name'] for e in watch]))
    events = manifest(('가람증권', a), ('나래투자증권', b), period='2026-12')
    events[0]['urls'] = [a, b]  # 한 사건이 두 링크를, 다른 사건이 그중 하나를 인용
    self.fx.incident_report(stem, report_md('2026.12.10. 08:03', [
      f'1. [후속] 경찰, 가람증권·나래투자증권 해킹 유출 내사 착수\n핵심 요약: 문장.\n출처: [가상전자신문]({a}) · [가상경제신문]({b})',
    ]), events=events)
    row = {k: events[0][k] for k in ('domain', 'subject', 'event_type', 'period')}
    (self.fx.incident / 'output' / f'{stem}.summary.json').write_text(json.dumps({'schema': 1, 'stem': stem, 'events': [
      {**row, 'slots': {'target': ['가람증권'], 'path': ['경찰 내사 착수(보도)']}, 'summary': '경찰이 내사에 착수했다고 보도됨'}]}),
      encoding='utf-8')
    outputs, report = self.fx.run()
    (entry,) = self.entries(outputs)
    self.assertEqual(entry['summary'], '경찰이 내사에 착수했다고 보도됨')
    self.assertEqual(self.rows(entry), [('대상', '가람증권'), ('경로·주체', '경찰 내사 착수(보도)')])
    self.assertEqual([p for p in self.problems(report) if p != 'missing_slots'], [])
    self.assertEqual(report.warnings, [])

  def test_line_rules(self):
    rules = ex.Rules.load(TEST_RULES)
    for line in ('공개되지 않음', '확인 안 됨', '침입 경로 공개되지 않음', '가' * 80, '가상거래소 탈취액 5억 달러 이상(가상통신은 약 5.5억 달러)',
                 '고객정보 유출 없음(은행 설명)', '2000-01-01~02 두 차례 외부 접근', '온라인 판매 글 확인', 'state/local agency 신고'):
      self.assertEqual(ex.slot_rows({'damage': [line]}, rules), ([{'label': '피해 내용', 'text': line}], ''), line)
    for line, problem in (
        ('가' * 81, 'long_line'), ('앞줄\n뒷줄', 'bad_slots'), ('탭\t문자', 'bad_slots'), ('기록 없음', 'placeholder'), ('-', 'placeholder'),
        ('없음', 'placeholder'), ('미공개', 'placeholder'), ('확인되지 않음', 'placeholder'), ('N/A', 'placeholder'),
        ('/Users/me/AI', 'forbidden_line'), ('~/AI/newsletter 참고', 'forbidden_line'), ('receipts/2026.json 참고', 'forbidden_line'),
        ('message_id 777', 'forbidden_line'), ('2026-12-10_0800 회차', 'forbidden_line'), ('events.json 사실', 'forbidden_line'),
        ('Telegram 발송', 'forbidden_line'), ('sha256 값', 'forbidden_line'), ('https://www.fsa.example/a', 'forbidden_line'),
        ('blocked.example 정리', 'forbidden_line'), ('확인 중인 보도', 'forbidden_line'), ('요청 #12', 'forbidden_line'),
        ('config.json을 열람', 'forbidden_line'), ('서버output/log', 'forbidden_line'), ('\u200b', 'bad_slots'),
        ('고객 \ud800명', 'bad_slots'), ('가\u202e나', 'bad_slots'), ('비공개', 'placeholder'),
        ('알 수 없음', 'placeholder'), ('특이사항 없음', 'placeholder')):
      self.assertEqual(ex.slot_rows({'damage': [line]}, rules), ([], problem), line)
    for slots, problem in ((None, 'bad_slots'), ([], 'bad_slots'), ({'damage': '문자열'}, 'bad_slots'), ({'damage': [1]}, 'bad_slots'),
                           ({'damage': ['']}, 'bad_slots'), ({'damage': None}, 'bad_slots'), ({}, 'no_slots'),
                           ({'damage': []}, 'no_slots'), ({'damage': ['가', '나', '다', '라']}, 'many_lines'),
                           ({'대상': ['가상은행']}, 'unknown_slot')):
      self.assertEqual(ex.slot_rows(slots, rules), ([], problem), slots)
    rules.blocked = ['denied.example']  # 차단 도메인은 금지 문자열 목록에 없는 것도 본다
    self.assertEqual(ex.slot_rows({'damage': ['Denied.Example 정리']}, rules), ([], 'forbidden_line'))
    self.assertEqual(list(ex.SUMMARY_SLOTS.values()), ['대상', '규모', '피해 내용', '경로·주체', '당국 조치'])
    # 뺀 칸(대응·확인 한계)은 모르는 칸이 아니라 읽고 버린다. 싣지 않으므로 줄 검사도 하지 않는다
    self.assertEqual(ex.slot_rows({'damage': ['이름'], 'response': ['기록 없음'], 'limits': ['가' * 81]}, rules),
                     ([{'label': '피해 내용', 'text': '이름'}], ''))
    self.assertEqual(ex.slot_rows({'response': ['차단']}, rules), ([], 'no_slots'))
    self.assertEqual(ex.slot_rows({'damage': ['이름'], 'response': '문자열', 'limits': ['']}, rules),
                     ([{'label': '피해 내용', 'text': '이름'}], ''))  # 뺀 칸은 형식이 틀려도 버린다
    # 기준 데이터: 칸 없이 summary만 있으면 알린다(말없이 지금 문장이 되지 않게). 둘 다 없으면 옮기기 전이라 조용하다
    plain = {'facts': [{'type': 'impact', 'value': '1명'}]}
    self.assertEqual(ex.registry_slot_rows(plain | {'summary': '가상은행 1명 유출'}, rules), ([], '', 'no_slots'))
    self.assertEqual(ex.registry_slot_rows(plain, rules), ([], '', ''))


class RegistryMergeTest(ExportTestCase):
  def test_merges_with_monitor_entry_by_event_key(self):
    self.fx.incident_report('2026-11-24_1400', report_md('2026.11.24. 14:03', [
      '1. [중요] XY 테스트은행 고객 정보 유출\n핵심 요약: 회사 발표 384명.\n'
      '출처: [테스트은행 공지](https://bank-notice.example/notice/1) · [가상경제신문](https://www.news-e.example/a)',
    ]), events=[
      {'domain': 'incident', 'subject': 'XY 테스트은행', 'event_type': 'data_leak', 'period': '2026-11',
       'title': 't', 'facts': [], 'urls': ['https://bank-notice.example/notice/1']},
    ])
    self.fx.registry([reg_event('XY 테스트은행', verification='공식', title='XY 테스트은행 384명 유출',
                                urls=('https://bank-notice.example/notice/1', 'https://www.news-f.example/x'),
                                dates={'occurred': '2026-11-20~21', 'detected': '2026-11', 'disclosed': '2026-11-22'})])
    outputs, report = self.fx.run()
    cases = outputs['incidents.json']['cases']
    self.assertEqual(len(cases), 1)
    case = cases[0]
    self.assertEqual([e['origin'] for e in case['entries']], ['registry', 'monitor'])
    self.assertEqual({e['event_key'] for e in case['entries']}, {'incident|xy-테스트은행|data_leak|2026-11'})
    lead = case['entries'][0]
    self.assertEqual(case['title'], 'XY 테스트은행 384명 유출')
    self.assertEqual(case['scope'], '국내 금융')
    self.assertEqual((case['first_date'], case['last_date']), ('2026-11-22', '2026-11-24'))
    # 날짜는 데이터 값 그대로(범위·월 단위를 날짜로 바꾸지 않는다)
    self.assertEqual((lead['occurred_at'], lead['recognized_at'], lead['announced_at']),
                     ('2026-11-20~21', '2026-11', '2026-11-22'))
    # 모니터 보고 시각·기준 데이터 정리일은 싣지 않는다. 기준 데이터 정리일은 registry.updated에만 있다
    self.assertFalse({'reported_at', 'generated_at'} & set(lead))
    # 모니터 보고의 링크 이름을 기준 데이터 출처에 다시 쓰고, 없으면 rules.json 이름 → 도메인
    self.assertEqual([s['name'] for s in lead['sources']], ['테스트은행 공지', '가상금융신문'])
    self.assertEqual(lead['basis'], 'institution')
    self.assertEqual(outputs['incidents.json']['registry'], {'updated': '2026-11-25',
                                                             'coverage': '2026-01-01 ~ 2026-11-25 공개 건'})
    self.assertEqual(report.counts['registry_entries_merged_with_monitor'], 1)
    self.assertEqual(report.counts['incident_cases_mixed'], 1)

  def test_related_keys_join_followup_sanctions_with_official_urls_only(self):
    incident = reg_event('테스트카드', event_type='breach', period='2025-09', verification='공식',
                         urls=('https://www.fsc.example/a', 'https://www.wire-a.example/a'),
                         dates={'occurred': '2025-08', 'detected': '', 'disclosed': '2025-09'},
                         related_keys=['regulation|테스트카드|sanction|2026-07'])
    sanction = reg_event('테스트카드', domain='regulation', event_type='sanction', period='2026-07',
                         verification='공식', title='금융위, 테스트카드에 과징금',
                         urls=('https://www.fsc.example/b', 'https://www.wire-a.example/b', 'https://card-notice.example/notice/9'),
                         dates={'occurred': '', 'detected': '', 'disclosed': '2026-07-31'},
                         related_keys=['incident|테스트카드|breach|2025-09'])
    self.fx.registry([sanction, incident])
    outputs, _ = self.fx.run()
    cases = outputs['incidents.json']['cases']
    self.assertEqual(len(cases), 1)
    entries = cases[0]['entries']
    self.assertEqual([e['event_key'] for e in entries],
                     ['incident|테스트카드|breach|2025-09', 'regulation|테스트카드|sanction|2026-07'])
    self.assertEqual([e['follow_up'] for e in entries], [False, True])
    # 제재(regulation)는 정책기관 공식 원문만 싣는다. 보도·회사 공지 링크는 빠진다.
    self.assertEqual([s['url'] for s in entries[1]['sources']], ['https://www.fsc.example/b'])
    self.assertEqual(entries[0]['basis'], 'authority')
    self.assertEqual(len(entries[0]['sources']), 2)  # 사고(incident)는 보도 링크도 둔다
    self.assertEqual(cases[0]['last_date'], '2026-07-31')

  def test_monitor_reports_link_keyless_monitor_entry(self):
    # manifest가 없던 보고의 항목은 key가 없고 출처도 달라 URL로 잇지 못한다. monitor_reports로만 잇는다.
    self.fx.incident_report('2026-11-22_2000', report_md('2026.11.22. 20:01', [
      '1. [중요] 테스트손보 수탁사 해킹\n핵심 요약: 41명.\n'
      '출처: [가상아침](https://www.news-o.example/a) · [가상일간](https://www.news-c.example/a)',
    ]))
    self.fx.registry([reg_event('테스트손해보험', urls=('https://www.news-p.example/a', 'https://www.news-q.example/a'),
                                monitor_reports=['output/2026-11-22_2000.md', 'history/2026-11-15_08-05-16.md'])])
    outputs, _ = self.fx.run()
    cases = outputs['incidents.json']['cases']
    self.assertEqual(len(cases), 1)
    self.assertEqual([e['origin'] for e in cases[0]['entries']], ['registry', 'monitor'])
    self.assertNotIn('monitor_reports', json.dumps(outputs, ensure_ascii=False))
    self.assertNotIn('2026-11-15_08-05-16', json.dumps(outputs, ensure_ascii=False))

  def test_shared_url_does_not_join_different_subjects(self):
    # 여러 회사를 다룬 당국 자료 한 건이 다른 회사 사건을 잇지 않는다.
    self.fx.incident_report('2026-11-24_1400', report_md('2026.11.24. 14:03', [
      '1. [중요] 갑은행 유출\n핵심 요약: A.\n출처: [가상금융위](https://www.fsc.example/multi) · [가상통신](https://www.wire-a.example/z)',
    ]), events=[
      {'domain': 'incident', 'subject': '갑은행', 'event_type': 'data_leak', 'period': '2026-11', 'title': 't',
       'facts': [], 'urls': ['https://www.fsc.example/multi']},
    ])
    self.fx.registry([reg_event('을은행', verification='공식', urls=('https://www.fsc.example/multi',))])
    outputs, _ = self.fx.run()
    self.assertEqual(len(outputs['incidents.json']['cases']), 2)


class RegistryRuleTest(ExportTestCase):
  def test_publication_rules(self):
    two_outlets = ('https://www.wire-a.example/1', 'https://www.news-c.example/1')
    events = [
      reg_event('공개복수', urls=two_outlets),
      reg_event('공개공식', verification='공식', urls=('https://company-notice.example/notice/1',
                                                     'https://www.news-g.example/1')),
      # '공식'이라도 목록·단서로 기관 도메인임을 확인하지 못한 출처는 기관 공지로 올리지 않는다
      reg_event('공식블로그', verification='공식', urls=('https://unknown-blog.example/blog/a',)),
      reg_event('단일보도', verification='단일 보도', urls=('https://www.wire-a.example/2',)),
      reg_event('정리글', verification='정리글', urls=('https://wiki-a.example/w/a', 'https://blog-a.example/blog/a')),
      reg_event('같은매체', urls=('https://www.news-g.example/a', 'https://www.news-g.example/b')),
      reg_event('정책기관보도만', domain='regulation', event_type='sanction', verification='공식',
                urls=('https://www.wire-a.example/3', 'https://regulator.example.org/press/1')),
      reg_event('비공식제재', domain='regulation', event_type='sanction', urls=two_outlets),
      reg_event('법제도', domain='regulation', event_type='policy', verification='공식', urls=('https://www.fsc.example/p',)),
      reg_event('제외목록', urls=two_outlets),
      reg_event('사고아님', urls=two_outlets),
      reg_event('모르는값', verification='확인 필요', urls=two_outlets),
      reg_event('링크없음', urls=('기사 제목만',)),
      reg_event('차단', urls=('https://www.wire-a.example/4', 'https://blocked.example/x')),
      reg_event('공식주장보도만', verification='공식', urls=two_outlets),
    ]
    key_of = {e['subject_label']: e['event_key'] for e in events}
    excluded = [
      {'item': '제외목록 과징금(보도)', 'key': key_of['제외목록'], 'reason': '원문 없음', 'urls': list(two_outlets)},
      {'item': '키 없는 항목', 'key': '', 'reason': '원문 없음', 'urls': ['https://www.news-b.example/1']},
    ]
    not_incidents = ['갑은행: 접근 시도만, 유출 확인 안 됨', {'item': '사고 아님', 'key': key_of['사고아님']}]
    self.fx.registry(events, excluded=excluded, not_incidents=not_incidents)
    outputs, report = self.fx.run()
    got = {e['title']: e['basis'] for c in outputs['incidents.json']['cases'] for e in c['entries']}
    # 단일 보도·정리글은 '단일 보도'로 싣는다. 정리글의 위키·블로그 두 곳은 독립 보도 2건으로 올리지 않는다
    self.assertEqual(got, {'공개복수 사건': 'media_multi', '공개공식 사건': 'institution',
                           '공식주장보도만 사건': 'media_multi', '단일보도 사건': 'media_single', '정리글 사건': 'media_single'})
    for reason, count in (('single_outlet', 2),
                          ('regulation_no_official', 2), ('policy_item_later_phase', 1),
                          ('excluded_non_official', 1), ('not_incident', 1), ('unknown_verification', 1),
                          ('no_source_url', 1), ('blocked_domain', 1)):
      self.assertEqual(report.excluded[f'registry:{reason}'], count, reason)
    self.assertNotIn('registry:single_source', report.excluded)
    self.assertNotIn('registry:summary_only', report.excluded)
    self.assertEqual(report.counts['registry_events'], len(events))
    self.assertEqual(report.counts['registry_excluded_non_official_listed'], 2)
    self.assertEqual(report.counts['registry_not_incidents_listed'], 2)
    # key가 없는 제외 항목은 자동 대조하지 못한다는 사실을 보고에 남긴다
    self.assertEqual(report.counts['registry_exclusions_without_key'], 2)
    self.assertEqual(report.unmatched_exclusions, ['excluded_non_official: 키 없는 항목',
                                                   'not_incidents: 갑은행: 접근 시도만, 유출 확인 안 됨'])
    self.assertEqual(report.counts['registry_official_without_official_url'], 1)
    warnings = ' '.join(report.warnings)
    for needle in ('차단 도메인', 'verification', '제외 목록', '공식이지만'):
      self.assertIn(needle, warnings)
    self.assertNotIn('blocked.example', json.dumps(outputs))

  def test_monitor_entries_follow_registry_exclusions_and_regulation_rule(self):
    self.fx.incident_report('2026-11-23_2000', report_md('2026.11.23. 20:03', [
      '1. [중요] 금융위, 테스트카드에 과징금\n핵심 요약: 보도.\n'
      '출처: [가상디지털](https://news-l.example/1) · [가상금융위 이전 제재](https://www.fsc.example/old)',
      '2. [중요] 금감원, 테스트사 제재\n핵심 요약: B.\n'
      '출처: [가상감독원](https://www.fsa.example/s) · [가상통신](https://www.wire-a.example/s)',
      '3. [중요] 개인정보위, 테스트사 과징금 보도\n핵심 요약: C.\n'
      '출처: [가상통신](https://www.wire-a.example/t) · [가상일간](https://www.news-c.example/t)',
    ]), events=[
      {'domain': 'regulation', 'subject': '테스트카드', 'event_type': 'sanction', 'period': '2026-11', 'title': 'a',
       'facts': [], 'urls': ['https://news-l.example/1']},
      {'domain': 'regulation', 'subject': '테스트사', 'event_type': 'sanction', 'period': '2026-11', 'title': 'b',
       'facts': [], 'urls': ['https://www.fsa.example/s']},
      {'domain': 'regulation', 'subject': '테스트사2', 'event_type': 'sanction', 'period': '2026-11', 'title': 'c',
       'facts': [], 'urls': ['https://www.wire-a.example/t']},
    ])
    self.fx.registry([], excluded=[{'item': 'x', 'key': 'regulation|테스트카드|sanction|2026-11', 'urls': []}])
    outputs, report = self.fx.run()
    entries = self.entries(outputs)
    self.assertEqual([e['title'] for e in entries], ['금감원, 테스트사 제재'])
    self.assertEqual([s['url'] for s in entries[0]['sources']], ['https://www.fsa.example/s'])
    self.assertEqual(report.excluded['incident:excluded_non_official'], 1)
    self.assertEqual(report.excluded['incident:regulation_no_official'], 1)
    # 제외 목록으로 빠진 모니터 항목은 보고 요약에 이름·key까지 보인다
    summary = ex.summary_text(report)
    self.assertIn('incident:excluded_non_official · 금융위, 테스트카드에 과징금 '
                  '(2026-11-23_2000 · regulation|테스트카드|sanction|2026-11)', summary)

  def test_internal_memo_fields_and_wording_are_kept_out_or_verbatim(self):
    self.fx.registry([reg_event(
      '테스트생명', title='테스트생명 예시 시스템 해킹, 1000명 유출', urls=('https://www.wire-a.example/l', 'https://www.news-g.example/l'),
      facts=[{'type': 'count', 'value': '당국 자료 기준 1000명(초기 약 500명 보도)'},
             {'type': 'regulator_action', 'value': '가상 당국 현장점검(보도)'},
             {'type': 'status', 'value': '  '}],
      dates={'occurred': '2026-10-01', 'detected': '', 'disclosed': '2026-10-03'},
    )])
    outputs, _ = self.fx.run()
    dumped = json.dumps(outputs, ensure_ascii=False)
    for needle in ('내부 메모', '내부 상태 메모', 'internal-model-name', '내부 주의 메모', '내부 규칙 메모', '내부 집계',
                   'fsc.example/agg', 'subject_label', 'monitor_reports', '"notes"', '"agent"'):
      self.assertNotIn(needle, dumped, needle)
    entry = self.entries(outputs)[0]
    # 규모·조사 단계 사실의 '(보도)' 표시는 원문 그대로. 빈 값은 싣지 않는다.
    self.assertEqual(entry['facts'], [
      {'label': '규모', 'text': '당국 자료 기준 1000명(초기 약 500명 보도)'},
      {'label': '당국 조치', 'text': '가상 당국 현장점검(보도)'},
    ])
    self.assertEqual(entry['recognized_at'], None)  # 빈 값은 추정하지 않고 비워 둔다
    self.assertEqual(entry['verification'], '복수 보도')
    for data in outputs.values():
      ex.validate_public(data)

  def test_internal_trace_in_registry_value_fails_validation(self):
    self.fx.registry([reg_event('흔적', title='경로 /Users/someone/x 포함', urls=('https://www.wire-a.example/q',
                                                                              'https://www.news-g.example/q'))])
    with self.assertRaises(ValueError):
      self.fx.run()

  def test_scope_is_reported_and_can_be_changed_by_rules(self):
    two = ('https://www.wire-a.example/1', 'https://www.news-c.example/1')
    events = [reg_event('국내사', urls=two), reg_event('해외사', scope='해외 금융', urls=two),
              reg_event('관련사', scope='국내 관련', urls=two)]
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상은행 모니터만 있는 사고\n핵심 요약: A.\n출처: [가상감독원](https://www.fsa.example/x)',
    ]), events=manifest(('가상은행', 'https://www.fsa.example/x')))
    self.fx.registry(events)
    outputs, report = self.fx.run()
    scopes = sorted(c['scope'] for c in outputs['incidents.json']['cases'])
    self.assertEqual(scopes, ['국내 금융', '미분류', '해외 금융'])
    self.assertEqual(report.counts['incident_cases_scope:해외 금융'], 1)
    self.assertEqual(report.counts['incident_cases_scope:미분류'], 1)
    self.assertEqual(report.counts['registry_events_scope:국내 관련'], 1)
    # 공개 범위는 설정 한 줄로 바꿀 수 있다(국내외 금융)
    rules = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    self.assertEqual(rules['incident_scope']['publish'], ['국내 금융', '해외 금융'])
    self.assertNotIn('exclude', rules['incident_scope'])
    rules['incident_scope']['publish'] = ['국내 금융']
    custom = self.fx.root / 'rules.json'
    custom.write_text(json.dumps(rules, ensure_ascii=False), encoding='utf-8')
    outputs, report = ex.run(self.fx.args('--rules', str(custom)))
    self.assertEqual(sorted(c['scope'] for c in outputs['incidents.json']['cases']), ['국내 금융', '미분류'])
    self.assertEqual(report.excluded['incident:non_financial_scope'], 2)


class ScopePolicyTest(ExportTestCase):
  """금융권 사고 공개 범위: 국내외 금융회사로 한정."""

  TWO = ('https://www.wire-a.example/1', 'https://www.news-c.example/1')

  def item(self, n: int, title: str, url_id: str) -> str:
    return (f'{n}. [중요] {title}\n핵심 요약: 요약.\n'
            f'출처: [가상통신](https://www.wire-a.example/{url_id}) · [가상일간](https://www.news-c.example/{url_id})')

  def test_registry_non_financial_scope_is_dropped_with_linked_monitor_entries(self):
    # 기준 데이터 '국내 관련'(비금융)은 빼고, 그 사건에 이어진 모니터 보고도 같은 줄기로 함께 빠진다.
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      self.item(1, '가상공사 해킹으로 고객 카드번호 유출', 'gongsa'),
    ]), events=[{'domain': 'incident', 'subject': '가상공사', 'event_type': 'breach', 'period': '2026-11',
                 'title': 't', 'facts': [], 'urls': ['https://www.wire-a.example/gongsa']}])
    self.fx.registry([
      reg_event('가상공사', event_type='breach', scope='국내 관련', sector='비금융(공기업)', title='가상공사 해킹(비금융)',
                urls=self.TWO),
      reg_event('가상은행', title='가상은행 유출', urls=('https://www.wire-a.example/2', 'https://www.news-c.example/2')),
    ])
    outputs, report = self.fx.run()
    self.assertEqual([c['title'] for c in outputs['incidents.json']['cases']], ['가상은행 유출'])
    self.assertNotIn('가상공사', json.dumps(outputs, ensure_ascii=False))
    # 항목마다 센다: 기준 데이터 사건 1 + 같은 사건으로 확정된(같은 key) 모니터 항목 1
    self.assertEqual(report.excluded['incident:non_financial_scope'], 2)
    self.assertEqual(report.counts['incident_entries_non_financial'], 2)
    self.assertEqual(report.counts['incident_cases_non_financial:국내 관련'], 1)
    self.assertEqual(outputs['meta.json']['counts']['incident_cases'], 1)
    items = [(x['title'], x['detail'], x['case']) for x in report.excluded_items if x['reason'] == 'non_financial_scope']
    self.assertEqual(items, [('가상공사 해킹(비금융)', '범위 국내 관련', '가상공사 해킹(비금융)'),
                             ('가상공사 해킹으로 고객 카드번호 유출', '범위 국내 관련', '가상공사 해킹(비금융)')])
    summary = ex.summary_text(report)
    self.assertIn('incident:non_financial_scope: 2 (비금융 범위 제외)', summary)
    self.assertIn('[비금융 범위 제외] 항목 2건(사건 줄기 1개)', summary)
    self.assertIn('  줄기: 가상공사 해킹(비금융)\n'
                  '    - 가상공사 해킹(비금융) (범위 국내 관련)\n'
                  '    - 가상공사 해킹으로 고객 카드번호 유출 (범위 국내 관련)', summary)

  def test_omission_review_splits_suspected_from_intended(self):
    # 낱말 규칙(미분류)으로 빠진 항목은 누락 의심, 사람이 정한 명시 규칙으로 뺀 것은 의도한 제외.
    # 발송되지 않은 보고의 항목은 세지 않는다. 항목 key는 보고 회차+제목이라 실행마다 같다.
    self.fx.incident_report('2026-11-21_0800', report_md('2026.11.21. 08:02', [
      self.item(1, '가상쇼핑몰에서 은행 계좌정보 유출', 'a'),                       # 기관(subject) 없음 → 누락 의심
      '2. [확인 중] 가상증권 유출 의혹\n핵심 요약: D.\n출처: [가상전자신문](https://www.news-b.example/u)',  # 의도한 제외
    ]))
    self.fx.incident_report('2026-11-22_0800', report_md('2026.11.22. 08:02', [self.item(1, '가상공사 해킹으로 카드번호 유출', 'b')]),
                            events=[{'domain': 'incident', 'subject': '가상공사', 'event_type': 'breach', 'period': '2026-11',
                                     'title': 't', 'facts': [], 'urls': ['https://www.wire-a.example/b']}])
    self.fx.incident_report('2026-11-23_0800', report_md('2026.11.23. 08:02', [self.item(1, '가상미발송 해킹', 'c')]), receipt=None)
    self.fx.registry([reg_event('가상공사', event_type='breach', scope='국내 관련', sector='비금융(공기업)',
                                title='가상공사 해킹(비금융)', urls=self.TWO)])
    outputs, report = self.fx.run()
    review = ex.omission_review(report)
    key = hashlib.sha256('2026-11-21_0800|가상쇼핑몰에서 은행 계좌정보 유출'.encode()).hexdigest()[:16]
    self.assertEqual(review['suspected'], [{'key': key, 'title': '가상쇼핑몰에서 은행 계좌정보 유출', 'report': '2026-11-21_0800',
                                            'reason': NO_SUBJECT.removeprefix('미분류 · ')}])
    # 확인 중 보도 1 + 기준 데이터 범위 '국내 관련'(기준 데이터 사건·같은 사건의 모니터 항목) 2. 미발송 보고는 세지 않는다
    self.assertEqual(review['intended'], {'unconfirmed_report': 1, 'non_financial_scope': 2})
    self.assertEqual(ex.omission_review(report), review)  # 같은 입력이면 같은 key
    self.assertIn('[누락 의심] 1건 · 의도한 제외 3건 · 판정 파일 이상 0회차', ex.summary_text(report))
    self.assertNotIn('omission', json.dumps(outputs, ensure_ascii=False))  # 공개 데이터에는 들어가지 않는다

  def test_unclassified_monitor_cases_are_judged_by_sector(self):
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      self.item(1, '가상저축은행 고객 정보 유출', 'a'),
      self.item(2, '가상캐피탈 대출 모집인 정보 유출', 'b'),
      self.item(3, '가상페이먼츠 PG 결제 정보 유출', 'c'),
      self.item(4, '가상온투 온투업체 침해', 'd'),
      # 당국 조치(다른 업권 낱말 없음). 제재·조치는 공식 원문이 있어야 한다는 기존 규칙은 그대로다.
      '5. [중요] 금감원, 가상업권 전체에 원격 접속 점검 요구\n핵심 요약: 요약.\n출처: [가상감독원](https://www.fsa.example/e)',
      self.item(6, '가상쇼핑몰 해킹으로 회원 금융정보 유출', 'f'),    # 비금융 회사: '금융정보'는 금융 판정 근거가 아니다
      self.item(7, '가상공사 고객 주민번호 유출', 'g'),               # 업권 판정 불가
      self.item(8, '해오름공제 홈페이지 비인가 접근', 'h'),         # 비금융 표지('공제'가 있어도 뺀다)
      self.item(9, '가상전력 해킹으로 고객 카드번호 유출', 'i'),
    ]), events=manifest(
      ('가상저축은행', 'https://www.wire-a.example/a'), ('가상캐피탈', 'https://www.wire-a.example/b'),
      ('가상페이먼츠', 'https://www.wire-a.example/c'), ('가상온투', 'https://www.wire-a.example/d'),
      # 금융당국 조치의 subject는 조치 대상·주제라 금융회사 표지가 없을 수 있다(금융당국 주어 제목이면 면제)
      ('전 업권 원격 접속 점검', 'https://www.fsa.example/e', 'regulation', 'guidance'),
      ('가상쇼핑몰', 'https://www.wire-a.example/f'), ('가상공사', 'https://www.wire-a.example/g'),
      ('해오름공제', 'https://www.wire-a.example/h'), ('가상전력', 'https://www.wire-a.example/i')))
    outputs, report = self.fx.run()
    got = {c['title']: (c['scope'], c['sector']) for c in outputs['incidents.json']['cases']}
    self.assertEqual(got, {
      '가상저축은행 고객 정보 유출': ('미분류', '저축은행'),
      '가상캐피탈 대출 모집인 정보 유출': ('미분류', '기타 금융'),
      '가상페이먼츠 PG 결제 정보 유출': ('미분류', '전자금융·결제'),
      '가상온투 온투업체 침해': ('미분류', '전자금융·결제'),
      '금감원, 가상업권 전체에 원격 접속 점검 요구': ('미분류', '기타 금융'),
    })
    self.assertEqual(report.excluded['incident:non_financial_scope'], 4)
    self.assertEqual(report.counts['incident_cases_non_financial:미분류'], 4)
    details = {x['title']: x['detail'] for x in report.excluded_items if x['reason'] == 'non_financial_scope'}
    self.assertEqual(details, {
      '가상쇼핑몰 해킹으로 회원 금융정보 유출': '미분류 · 업권 기타(금융권 판정 불가)',
      '가상공사 고객 주민번호 유출': '미분류 · 업권 기타(금융권 판정 불가)',
      '해오름공제 홈페이지 비인가 접근': '미분류 · 비금융 표지 해오름공제',
      '가상전력 해킹으로 고객 카드번호 유출': '미분류 · 비금융 표지 가상전력',
    })
    self.assertEqual(len(report.unclassified_published), 5)
    summary = ex.summary_text(report)
    self.assertIn('[미분류 사건 금융권 판정으로 공개] 5건', summary)
    self.assertIn('기타 금융 · 가상캐피탈 대출 모집인 정보 유출', summary)
    self.assertIn('가상공사 고객 주민번호 유출 (미분류 · 업권 기타(금융권 판정 불가))', summary)

  def test_regulator_actions_stay_published(self):
    # 금융당국 조치(기준 데이터 업권 '당국')는 금융권 대상이라 싣는다. 공식 원문이 있는 조치만이라는 기존 규칙은 그대로.
    self.fx.registry([reg_event('금융권 긴급 회의', domain='regulation', event_type='guidance', period='2026-10',
                                verification='공식', sector='당국', title='금융위 가상 사고 대응회의',
                                urls=('https://www.fsc.example/g', 'https://www.wire-a.example/g'))])
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 금감원, 가상업권 취약점 개선 당부\n핵심 요약: A.\n출처: [가상감독원](https://www.fsa.example/d)',
    ]), events=manifest(('가상업권 취약점 개선', 'https://www.fsa.example/d', 'regulation', 'guidance')))
    outputs, report = self.fx.run()
    got = {c['title']: (c['scope'], c['sector']) for c in outputs['incidents.json']['cases']}
    self.assertEqual(got, {'금융위 가상 사고 대응회의': ('국내 금융', '기타 금융'),
                           '금감원, 가상업권 취약점 개선 당부': ('미분류', '기타 금융')})
    self.assertNotIn('incident:non_financial_scope', report.excluded)

  def test_mixed_scope_stem_publishes_only_items_in_scope(self):
    # 항목별 판정: 범위가 섞인 줄기는 공개 범위 안 항목만 싣는다. 순서와 관계없이 '국내 관련'
    # 항목은 실리지 않고(첫 값으로 대표하지 않는다), 보고에는 줄기 대표 제목과 함께 남는다.
    bank_urls = ('https://www.wire-a.example/b', 'https://www.news-c.example/b')
    corp_urls = ('https://www.wire-a.example/c', 'https://www.news-c.example/c')
    bank_key = f'incident|{ex.event_slug("가상은행")}|data_leak|'
    corp_key = f'incident|{ex.event_slug("가상공사")}|breach|'
    for bank_period, corp_period in (('2026-01', '2026-11'), ('2026-11', '2026-01')):
      with self.subTest(bank=bank_period, corp=corp_period):
        self.fx.registry([
          reg_event('가상은행', period=bank_period, title='가상은행 유출', urls=bank_urls),
          reg_event('가상공사', event_type='breach', period=corp_period, scope='국내 관련', sector='비금융(공기업)',
                    title='가상공사 해킹(비금융)', urls=corp_urls, related_keys=[bank_key + bank_period]),
          reg_event('다른은행', period='2026-10', title='다른은행 유출',
                    urls=('https://www.wire-a.example/o', 'https://www.news-c.example/o')),
        ])
        outputs, report = self.fx.run()
        cases = {c['title']: (c['scope'], [e['title'] for e in c['entries']]) for c in outputs['incidents.json']['cases']}
        self.assertEqual(cases, {'가상은행 유출': ('국내 금융', ['가상은행 유출']),
                                 '다른은행 유출': ('국내 금융', ['다른은행 유출'])})
        dumped = json.dumps(outputs, ensure_ascii=False)
        self.assertNotIn('가상공사', dumped)
        self.assertNotIn(corp_key, dumped)
        self.assertEqual(report.excluded['incident:non_financial_scope'], 1)
        self.assertEqual(report.counts['incident_cases_partly_non_financial'], 1)
        self.assertNotIn('incident_cases_non_financial:국내 관련', report.counts)
        lead = '가상은행 유출' if bank_period < corp_period else '가상공사 해킹(비금융)'
        item = next(x for x in report.excluded_items if x['reason'] == 'non_financial_scope')
        self.assertEqual({k: v for k, v in item.items() if k != 'case_id'},
                         {'section': 'incident', 'reason': 'non_financial_scope', 'title': '가상공사 해킹(비금융)',
                          'detail': '범위 국내 관련', 'case': lead, 'case_kept': 1})
        self.assertTrue(item['case_id'].startswith('reg-'))  # 로컬 보고에서 줄기를 가르는 값(공개하지 않음)
        summary = ex.summary_text(report)
        self.assertIn(f'  줄기: {lead} (나머지 1건은 공개)\n    - 가상공사 해킹(비금융) (범위 국내 관련)', summary)
        self.assertTrue(any('공개 범위 밖 항목 1건을 빼고 싣는다' in w for w in report.warnings))

  def test_unclassified_needs_financial_institution_marker(self):
    # 업권 규칙의 '결제'·'정보통신'·'은행 계좌' 같은 피해 정보·서비스 낱말만으로는
    # 비금융 회사 사건을 금융으로 싣지 않는다. 사건 key의 기관(subject)이 있으면 거기에도 금융회사 표지가 있어야 한다.
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      self.item(1, '가상쇼핑몰 결제 시스템 해킹', 'a'),
      self.item(2, '가상정보통신 고객 정보 유출', 'b'),
    ]), events=manifest(('가상쇼핑몰', 'https://www.wire-a.example/a', 'incident', 'breach'),
                        ('가상정보통신', 'https://www.wire-a.example/b')))
    self.fx.incident_report('2026-11-21_0800', report_md('2026.11.21. 08:02', [
      self.item(1, '가상쇼핑몰에서 은행 계좌정보 유출', 'c'),
      self.item(2, '가상저축은행 고객 정보 유출', 'd'),
      # 금융당국이 아닌 기관의 조치는 subject 검사를 면제하지 않는다(금융당국 조치만 면제)
      '3. [중요] 개인정보위, 가상쇼핑몰 은행 계좌정보 유출 과징금\n핵심 요약: 요약.\n'
      '출처: [가상개인정보위원회](https://www.pipa.example/e)',
      '4. [중요] 금감원, 가상대행사 제재\n핵심 요약: 요약.\n출처: [가상감독원](https://www.fsa.example/f)',
    ]), events=[
      {'domain': 'incident', 'subject': '가상쇼핑몰', 'event_type': 'data_leak', 'period': '2026-11', 'title': 't',
       'facts': [], 'urls': ['https://www.wire-a.example/c']},
      {'domain': 'incident', 'subject': '가상저축은행', 'event_type': 'data_leak', 'period': '2026-11', 'title': 't',
       'facts': [], 'urls': ['https://www.wire-a.example/d']},
      {'domain': 'regulation', 'subject': '가상쇼핑몰', 'event_type': 'sanction', 'period': '2026-11', 'title': 't',
       'facts': [], 'urls': ['https://www.pipa.example/e']},
      {'domain': 'regulation', 'subject': '가상대행사', 'event_type': 'sanction', 'period': '2026-11', 'title': 't',
       'facts': [], 'urls': ['https://www.fsa.example/f']},
    ])
    outputs, report = self.fx.run()
    got = {c['title']: (c['scope'], c['sector']) for c in outputs['incidents.json']['cases']}
    self.assertEqual(got, {'가상저축은행 고객 정보 유출': ('미분류', '저축은행'),
                           '금감원, 가상대행사 제재': ('미분류', '기타 금융')})
    details = {x['title']: x['detail'] for x in report.excluded_items if x['reason'] == 'non_financial_scope'}
    self.assertEqual(details, {
      '가상쇼핑몰 결제 시스템 해킹': '미분류 · 업권 전자금융·결제이나 제목에 금융회사·당국 표지 없음',
      '가상정보통신 고객 정보 유출': '미분류 · 업권 전자금융·결제이나 제목에 금융회사·당국 표지 없음',
      '가상쇼핑몰에서 은행 계좌정보 유출': '미분류 · 업권 은행이나 사건 기관(subject)에 금융회사·당국 표지 없음',
      '개인정보위, 가상쇼핑몰 은행 계좌정보 유출 과징금': '미분류 · 업권 은행이나 사건 기관(subject)에 금융회사·당국 표지 없음',
    })
    self.assertEqual(report.counts['incident_cases_non_financial:미분류'], 4)
    self.assertEqual(sorted(x['title'] for x in report.unclassified_published),
                     ['가상저축은행 고객 정보 유출', '금감원, 가상대행사 제재'])

  def scope_items(self, report) -> list[tuple]:
    return [(x['title'], x['detail'], x.get('case'), x.get('case_kept'))
            for x in report.excluded_items if x['reason'] == 'non_financial_scope']

  def test_subjectless_items_need_financial_regulator_as_title_subject(self):
    # manifest가 없던 보고(subject 없음)는 제목 낱말만으로 싣지 않는다.
    # 예외는 제목 맨 앞 주어가 금융당국인 조치뿐이다(금융당국 조치는 유지).
    self.fx.incident_report('2026-11-21_0800', report_md('2026.11.21. 08:02', [
      self.item(1, '가상쇼핑몰에서 은행 계좌정보 유출', 'a'),           # 옛 규칙에서는 제목의 '은행'으로 공개됐다
      '2. [중요] 금감원, 가상업권에 보안 점검 요구\n핵심 요약: 요약.\n출처: [가상감독원](https://www.fsa.example/b)',
      # 금융당국이 제목 중간에만 나온다
      '3. [중요] 가상쇼핑몰 해킹 정황, 금감원 검사 착수\n핵심 요약: 요약.\n출처: [가상감독원](https://www.fsa.example/c)',
      # 금융당국이 아닌 기관이 주어인 조치(제목에 '은행'이 있어도)
      '4. [중요] 개인정보위, 가상은행 고객정보 유출 과징금\n핵심 요약: 요약.\n'
      '출처: [가상개인정보위원회](https://www.pipa.example/d)',
      # 예외도 비금융 표지는 넘지 않는다
      '5. [중요] 금감원, 가상전력 카드정보 유출 점검\n핵심 요약: 요약.\n출처: [가상감독원](https://www.fsa.example/e)',
      '6. [중요] [속보] 금감원, 가상업권 점검\n핵심 요약: 요약.\n출처: [가상감독원](https://www.fsa.example/f)',
    ]))
    outputs, report = self.fx.run()
    got = {c['title']: (c['scope'], c['sector']) for c in outputs['incidents.json']['cases']}
    self.assertEqual(got, {'금감원, 가상업권에 보안 점검 요구': ('미분류', '기타 금융')})
    # 감시 목록이 없으면 국내 금융 근거가 없어 미분류로 둔다(금융당국 주어 정규식만으로 넘겨짚지 않는다)
    self.assertEqual(report.unclassified_published,
                     [{'title': '금감원, 가상업권에 보안 점검 요구', 'sector': '기타 금융', 'scope': '미분류'}])
    self.assertEqual({t: d for t, d, _, _ in self.scope_items(report)}, {
      '가상쇼핑몰에서 은행 계좌정보 유출': NO_SUBJECT,
      '가상쇼핑몰 해킹 정황, 금감원 검사 착수': NO_SUBJECT,
      '개인정보위, 가상은행 고객정보 유출 과징금': NO_SUBJECT,
      '금감원, 가상전력 카드정보 유출 점검': '미분류 · 비금융 표지 가상전력',
      '[속보] 금감원, 가상업권 점검': NO_SUBJECT,
    })
    self.assertIn('  가상쇼핑몰에서 은행 계좌정보 유출 (미분류 · 사건 기관(subject) 없음(금융당국·유관기관 주어 제목 아님))',
                  ex.summary_text(report))

  def test_regulator_title_matches_only_at_title_start(self):
    # 설정 식에서 '^'가 빠져도 제목 처음에서만 맞춘다(제목 중간의 '…, 금감원, …'은 주어가 아니다)
    rules = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    for regex in (rules['incident_scope']['financial_regulator_title_regex'], '(금감원|금융위)\\s*[,·]'):
      with self.subTest(regex=regex):
        rules['incident_scope']['financial_regulator_title_regex'] = regex
        loaded = ex.Rules(rules)
        self.assertTrue(loaded.is_regulator_title('금감원, 가상업권 점검'))
        self.assertFalse(loaded.is_regulator_title('가상쇼핑몰 해킹, 금감원, 검사 착수'))
        self.assertIsNone(loaded.scope_exclusion([], '기타 금융', None, '금융위, 가상업권 점검'))
        self.assertEqual(loaded.scope_exclusion([], '기타 금융', None, '가상쇼핑몰 해킹, 금감원, 검사'), NO_SUBJECT)

  def test_institution_markers_respect_korean_word_boundaries(self):
    # '생명'이 '생명과학'에, '대부'가 '대부분'에 맞지 않는다
    rx = ex.Rules.load(TEST_RULES).financial_institution
    for text in ('가상생명 청약 해킹', '가상생명, 유출', '가상생명은 밝혔다', '가상생명보험사', '생명과 손보', '가상대부 유출',
                 '대부업체 해킹', '가상카드 해킹', '카드사 유출', '가상손해보험'):
      with self.subTest(match=text):
        self.assertIsNotNone(rx.search(text))
    for text in ('가상생명과학 연구원', '생명공학 기업', '고객 대부분 정보', '카드 번호 유출', '카드 정보 유출', '카드번호',
                 '가상건강보험공단', '고용보험 전산', '산재보험', '사회보험 정보'):
      with self.subTest(no_match=text):
        self.assertIsNone(rx.search(text))
    self.fx.incident_report('2026-11-25_0800', report_md('2026.11.25. 08:02', [
      self.item(1, '가상생명과학 연구원 정보 유출', 'a'),
      self.item(2, '가상생명 청약 시스템 해킹', 'b'),
      self.item(3, '가상몰 고객 대부분 정보 유출', 'c'),
      self.item(4, '가상건강보험공단 전산망 해킹', 'd'),
      self.item(5, '가상쇼핑몰 카드 번호 유출', 'e'),
    ]), events=manifest(('가상생명과학', 'https://www.wire-a.example/a'), ('가상생명', 'https://www.wire-a.example/b'),
                        ('가상몰', 'https://www.wire-a.example/c'), ('가상건강보험공단', 'https://www.wire-a.example/d'),
                        ('가상쇼핑몰', 'https://www.wire-a.example/e')))
    outputs, report = self.fx.run()
    self.assertEqual({c['title']: c['sector'] for c in outputs['incidents.json']['cases']}, {'가상생명 청약 시스템 해킹': '보험'})
    self.assertEqual({t: d for t, d, _, _ in self.scope_items(report)}, {
      '가상생명과학 연구원 정보 유출': '미분류 · 업권 보험이나 제목에 금융회사·당국 표지 없음',
      '가상몰 고객 대부분 정보 유출': '미분류 · 업권 기타 금융이나 제목에 금융회사·당국 표지 없음',
      '가상건강보험공단 전산망 해킹': '미분류 · 업권 보험이나 제목에 금융회사·당국 표지 없음',
      '가상쇼핑몰 카드 번호 유출': '미분류 · 업권 카드이나 제목에 금융회사·당국 표지 없음',
    })


  def test_registry_non_financial_events_stay_excluded_with_new_markers(self):
    # 회사명 표지(financial_institution_regex)가 넓어져도 비금융 기관(공제 단체·공기업·상품권 플랫폼)은 미분류로
    # 들어와도 비금융 표지로 빠진다(공제·상품권 플랫폼은 금융 범위가 아니다). 표지는 시험 설정(SYNTH_SCOPE)의 가상 이름이다.
    rules = ex.Rules.load(Path(rules_file(self.fx.root)))
    for subject, title, marker in (
        ('해오름공제', '가상공제중앙회 해오름공제 관련 정보 유출 보도(가상 예시)', '해오름공제'),
        ('가상전력', '가상전력 관련 정보 유출 보도(가상 예시, 비금융)', '가상전력'),
        ('누리상품권-앱', '가상조폐공사 누리상품권 관련 정보 유출 보도(가상 예시)', '누리상품권')):
      with self.subTest(subject=subject):
        sector = rules.sector(subject, title)
        self.assertEqual(rules.scope_exclusion([], sector, subject, title), f'미분류 · 비금융 표지 {marker}')

  def test_order_matched_manifest_event_is_not_scope_basis(self):
    # URL이 겹치지 않아 순서로 붙인 manifest 사건은 다른 사건일 수 있다.
    # 그 subject·domain·key를 공개 범위와 제재·조치 판정의 근거로 쓰지 않는다.
    body = report_md('2026.11.24. 08:02', [
      self.item(1, '가상쇼핑몰에서 은행 계좌정보 유출', 'f1'),
      self.item(2, '금감원, 가상은행 과징금 부과', 'f2'),        # 보도만 있는 제재
    ])
    events = manifest(('가상저축은행', 'https://other.example/1'), ('가상은행', 'https://other.example/2'))
    _, entries = ex.parse_report('2026-11-24_0800', body)
    ex.match_events(entries, events)
    self.assertEqual([(e.event['subject'], e.event_confirmed) for e in entries], [('가상저축은행', False), ('가상은행', False)])
    self.fx.incident_report('2026-11-24_0800', body, events=events)
    # 순서로 붙은 사건의 key가 기준 데이터 사건 key와 같아 한 줄기로 묶여도 그 범위를 물려받지 않는다
    self.fx.incident_report('2026-11-24_1400', report_md('2026.11.24. 14:02', [
      self.item(1, '가상쇼핑몰 회원 정보 유출', 'f3'),
    ]), events=manifest(('갑은행', 'https://other.example/3')))
    self.fx.registry([reg_event('갑은행', urls=('https://www.news-g.example/g', 'https://www.news-d.example/g'))])
    outputs, report = self.fx.run()
    cases = {c['title']: [e['title'] for e in c['entries']] for c in outputs['incidents.json']['cases']}
    self.assertEqual(cases, {'갑은행 사건': ['갑은행 사건']})
    self.assertEqual(self.scope_items(report), [
      ('가상쇼핑몰에서 은행 계좌정보 유출', NO_SUBJECT, None, None),
      ('가상쇼핑몰 회원 정보 유출', NO_SUBJECT, '갑은행 사건', 1),
    ])
    self.assertEqual(report.excluded['incident:regulation_no_official'], 1)  # 붙은 domain(incident) 대신 제목 규칙

  def test_items_are_judged_one_by_one(self):
    # 같은 줄기의 금융 항목·금융당국 조치·기준 데이터 범위가 묶인 다른 항목을 통과시키지 않는다.
    shared = 'https://www.wire-a.example/s1'
    # 확정 key가 다른 기록은 공유 URL로 묶이지 않으므로 key 매핑으로 묶는다
    # 1. 한 줄기로 묶인 미분류 항목: 저축은행 항목의 subject가 쇼핑몰 항목을 통과시키지 않는다
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      f'1. [중요] 가상저축은행 고객 정보 유출\n핵심 요약: 요약.\n출처: [가상통신]({shared}) · [가상일간](https://www.news-c.example/x)',
    ]), events=manifest(('가상저축은행', 'https://www.news-c.example/x')))
    self.fx.incident_report('2026-11-20_1400', report_md('2026.11.20. 14:02', [
      f'1. [중요] 가상쇼핑몰에서 은행 계좌정보 유출\n핵심 요약: 요약.\n출처: [가상통신]({shared}) · [가상속보](https://www.news-d.example/y)',
    ]), events=manifest(('가상쇼핑몰', 'https://www.news-d.example/y')))
    # 2. 금융당국 조치의 subject 면제가 같은 원문으로 묶인 다른 항목에 넘어가지 않는다
    self.fx.incident_report('2026-11-21_0800', report_md('2026.11.21. 08:02', [
      '1. [중요] 금감원, 가상업권 원격 접속 점검 요구\n핵심 요약: 요약.\n'
      '출처: [가상감독원](https://www.fsa.example/r) · [가상금융위원회](https://www.fsc.example/r2)',
      '2. [중요] 가상몰에서 은행 계좌정보 유출\n핵심 요약: 요약.\n'
      '출처: [가상감독원](https://www.fsa.example/r) · [가상통신](https://www.wire-a.example/z)',
    ]), events=manifest(('가상업권 점검', 'https://www.fsc.example/r2', 'regulation', 'guidance'),
                        ('가상몰', 'https://www.wire-a.example/z')))
    # 3. 기준 데이터 '국내 금융' 사건에 모니터끼리 공유 URL로 붙은 다른 기관 항목은 그 범위를 물려받지 않는다
    self.fx.incident_report('2026-11-22_0800', report_md('2026.11.22. 08:02', [
      self.item(1, '갑은행 유출 후속', 'm1'),
      '2. [중요] 가상가게에서 은행 계좌정보 유출\n핵심 요약: 요약.\n'
      '출처: [가상통신](https://www.wire-a.example/m1) · [가상머니](https://www.news-h.example/m2)',
    ]), events=manifest(('갑은행', 'https://www.news-c.example/m1'), ('가상가게', 'https://www.news-h.example/m2')))
    self.fx.registry([reg_event('갑은행', urls=('https://www.news-g.example/g', 'https://www.news-d.example/g'))])
    links = key_links(('가상저축은행', '가상쇼핑몰'), ('regulation|가상업권-점검|guidance|2026-11', '가상몰'), ('갑은행', '가상가게'))
    outputs, report = ex.run(self.fx.args('--rules', rules_file(self.fx.root, incident_key_links=links)))
    cases = {c['title']: [e['title'] for e in c['entries']] for c in outputs['incidents.json']['cases']}
    self.assertEqual(cases, {
      '가상저축은행 고객 정보 유출': ['가상저축은행 고객 정보 유출'],
      '금감원, 가상업권 원격 접속 점검 요구': ['금감원, 가상업권 원격 접속 점검 요구'],
      '갑은행 사건': ['갑은행 사건', '갑은행 유출 후속'],
    })
    subject_miss = '미분류 · 업권 은행이나 사건 기관(subject)에 금융회사·당국 표지 없음'
    self.assertEqual(sorted(self.scope_items(report)), sorted([
      ('가상쇼핑몰에서 은행 계좌정보 유출', subject_miss, '가상저축은행 고객 정보 유출', 1),
      ('가상몰에서 은행 계좌정보 유출', subject_miss, '금감원, 가상업권 원격 접속 점검 요구', 1),
      ('가상가게에서 은행 계좌정보 유출', subject_miss, '갑은행 사건', 2),
    ]))
    self.assertEqual(report.counts['incident_cases_partly_non_financial'], 3)
    self.assertEqual(sorted(x['title'] for x in report.unclassified_published),
                     ['가상저축은행 고객 정보 유출', '금감원, 가상업권 원격 접속 점검 요구'])

  def test_known_registry_scope_applies_even_when_case_link_is_ambiguous(self):
    # 범위 물려받기는 화면용 줄기 연결과 따로, 기준 데이터 전체에서 찾는다.
    # 모니터 두 항목이 한 줄기로 묶여(key 매핑) 기준 데이터 후보가 둘이라 줄기를 잇지 않아도, 확정 key의 '국내 관련' 범위를 놓치지 않는다.
    roundup = 'https://www.wire-a.example/roundup'
    self.fx.incident_report('2026-11-24_1400', report_md('2026.11.24. 14:03', [
      f'1. [중요] 가상카드제조사 해킹\n핵심 요약: A.\n출처: [가상통신]({roundup}) · [가상일간](https://www.news-c.example/a)',
      f'2. [중요] 갑은행 유출\n핵심 요약: B.\n출처: [가상통신]({roundup}) · [가상속보](https://www.news-d.example/b)',
    ]), events=manifest(('가상카드제조사', 'https://www.news-c.example/a'), ('갑은행', 'https://www.news-d.example/b')))
    self.fx.registry([
      reg_event('가상카드제조사', scope='국내 관련', sector='비금융(공기업)', title='가상카드제조사 해킹(비금융)',
                urls=('https://www.news-g.example/a', 'https://www.news-h.example/a')),
      reg_event('갑은행', urls=('https://www.news-g.example/b', 'https://www.news-h.example/b')),
    ])
    rules = rules_file(self.fx.root, incident_key_links=key_links(('가상카드제조사', '갑은행')))
    outputs, report = ex.run(self.fx.args('--rules', rules))
    self.assertEqual(report.counts['incident_links_ambiguous'], 1)
    cases = {c['title']: [e['title'] for e in c['entries']] for c in outputs['incidents.json']['cases']}
    self.assertEqual(cases, {'갑은행 사건': ['갑은행 사건'], '갑은행 유출': ['갑은행 유출']})  # 줄기 제목은 실린 항목에서
    self.assertNotIn('가상카드제조사 해킹(비금융)', json.dumps(outputs, ensure_ascii=False))
    self.assertEqual(sorted((t, d) for t, d, _, _ in self.scope_items(report)), [
      ('가상카드제조사 해킹', '범위 국내 관련'), ('가상카드제조사 해킹(비금융)', '범위 국내 관련')])
    self.assertEqual(report.unclassified_published, [])  # 갑은행 유출은 미분류 판정이 아니라 기준 데이터 범위로 실림
    # 줄기 범위는 실린 항목을 판정한 범위다(줄기 밖 기준 데이터 사건에서 물려받은 것 포함)
    self.assertEqual({c['title']: c['scope'] for c in outputs['incidents.json']['cases']},
                     {'갑은행 사건': '국내 금융', '갑은행 유출': '국내 금융'})

  def test_monitor_reports_scope_link_survives_unconfirmed_manifest_event(self):
    # 기준 데이터 monitor_reports가 가리키는 항목 하나뿐인 보고는, URL이 안 겹치는 다른 기관 manifest 사건이 순서로
    # 붙어도(줄기는 잇지 않음) 그 기준 데이터 사건의 범위를 따른다
    self.fx.incident_report('2026-11-24_2000', report_md('2026.11.24. 20:03', [
      self.item(1, '갑은행 유출 집계', 'q'),
    ]), events=manifest(('다른회사', 'https://other.example/q')))
    self.fx.registry([reg_event('갑은행', urls=('https://www.news-g.example/q', 'https://www.news-h.example/q'),
                                monitor_reports=['output/2026-11-24_2000.md'])])
    outputs, report = self.fx.run()
    self.assertEqual({c['title']: c['scope'] for c in outputs['incidents.json']['cases']},
                     {'갑은행 사건': '국내 금융', '갑은행 유출 집계': '국내 금융'})
    self.assertEqual(self.scope_items(report), [])
    self.assertEqual(report.unclassified_published, [])

  def test_report_level_scope_link_needs_url_cited_by_that_item_only(self):
    # monitor_reports가 보고를 가리켜도, 보고 안 여러 항목이 함께 인용한 URL(종합 기사)이
    # 기준 데이터 사건과 겹치는 것만으로는 범위를 물려받지 않는다(출처 기준으로 빠진 기준 데이터 사건도 같다).
    roundup = 'https://www.wire-a.example/roundup'
    self.fx.incident_report('2026-11-24_1400', report_md('2026.11.24. 14:03', [
      f'1. [중요] 쇼핑몰 고객정보 유출\n핵심 요약: A.\n출처: [가상통신]({roundup}) · [가상일간](https://www.news-c.example/shop)',
      f'2. [중요] 은행 정보 유출\n핵심 요약: B.\n출처: [가상통신]({roundup}) · [가상속보](https://www.news-d.example/bank)',
    ]), events=manifest(('갑은행', roundup), ('가상쇼핑몰', 'https://www.news-c.example/shop')))  # 둘 다 미확정(제목에 기관 이름 없음)
    for urls, published in (((roundup,), []), ((roundup, 'https://www.news-d.example/bank'), ['은행 정보 유출'])):
      with self.subTest(registry_urls=urls):
        self.fx.registry([reg_event('갑은행', verification='확인 필요', urls=urls,
                                    monitor_reports=['output/2026-11-24_1400.md'])])
        outputs, report = self.fx.run()
        self.assertEqual(report.excluded['registry:unknown_verification'], 1)  # 기준 데이터 사건 자체는 공개되지 않는다
        self.assertEqual([e['title'] for e in self.entries(outputs)], published)
        self.assertIn(('쇼핑몰 고객정보 유출', NO_SUBJECT), [(t, d) for t, d, _, _ in self.scope_items(report)])

  def test_shared_url_manifest_match_is_not_confirmed(self):
    # 여러 항목·사건이 같은 URL을 공유하면 처음 겹친 사건을 확정하지 않는다.
    roundup = 'https://www.wire-a.example/roundup'
    body = report_md('2026.11.24. 14:03', [
      f'1. [중요] 쇼핑몰에서 은행 계좌정보 유출\n핵심 요약: A.\n출처: [가상통신]({roundup}) · [가상일간](https://www.news-c.example/shop)',
      f'2. [중요] 은행 정보 유출\n핵심 요약: B.\n출처: [가상통신]({roundup}) · [가상속보](https://www.news-d.example/bank)',
    ])
    for events in (manifest(('갑은행', roundup), ('가상쇼핑몰', 'https://www.news-c.example/shop')),
                   manifest(('가상쇼핑몰', 'https://www.news-c.example/shop'), ('갑은행', roundup))):
      with self.subTest(order=[e['subject'] for e in events]):
        _, entries = ex.parse_report('2026-11-24_1400', body)
        ex.match_events(entries, events)
        self.assertEqual([e.event_confirmed for e in entries], [False, False])
        self.fx.incident_report('2026-11-24_1400', body, events=events)
        outputs, report = self.fx.run()
        self.assertEqual(outputs['incidents.json']['cases'], [])  # 쇼핑몰 항목이 은행 subject로 실리지 않는다
        self.assertEqual(sorted(t for t, *_ in self.scope_items(report)),
                         ['쇼핑몰에서 은행 계좌정보 유출', '은행 정보 유출'])
    # 항목과 사건이 서로 하나씩만 겹치면 확정한다(제목에 기관 이름이 없어도)
    _, entries = ex.parse_report('2026-11-24_1400', body)
    ex.match_events(entries, manifest(('가상쇼핑몰', 'https://www.news-c.example/shop'), ('갑은행', 'https://www.news-d.example/bank')))
    self.assertEqual([(e.event['subject'], e.event_confirmed) for e in entries], [('가상쇼핑몰', True), ('갑은행', True)])

  SHARED3 = ['https://www.wire-a.example/s3a', 'https://www.news-c.example/s3b', 'https://www.news-d.example/s3c']

  def shared_round(self, titles, subjects=('갑은행', '을은행')):
    """같은 원문 URL 3개를 두 항목이 함께 인용하고 사건 둘이 모두 그 URL을 가진 보고."""
    src = ' · '.join(f'[매체{n}]({u})' for n, u in enumerate(self.SHARED3))
    body = report_md('2026.11.24. 14:03', [f'{n}. [중요] {t}\n핵심 요약: 문장{n}.\n출처: {src}' for n, t in enumerate(titles, 1)])
    events = [{**manifest((sub, 'x'))[0], 'urls': list(self.SHARED3)} for sub in subjects]
    return body, events

  def test_shared_url_events_confirmed_by_title_name(self):
    # 같은 URL을 공유해 URL로 하나로 맞지 않아도 제목에 사건 기관 이름이 하나씩 있으면 확정한다.
    body, events = self.shared_round(['갑은행 해킹으로 고객정보 유출', '을은행 해킹으로 계좌번호 유출'])
    for order in (events, events[::-1]):  # 사건 순서와 상관없이 제목 이름으로 맞춘다
      _, entries = ex.parse_report('2026-11-24_1400', body)
      ex.match_events(entries, order)
      self.assertEqual([(e.event['subject'], e.event_confirmed) for e in entries], [('갑은행', True), ('을은행', True)])
    self.fx.incident_report('2026-11-24_1400', body, events=events)
    self.fx.dates('2026-11-24_1400', [{**{k: e[k] for k in ('domain', 'subject', 'event_type', 'period')}, 'occurred': day}
                                      for e, day in zip(events, ('2026-11-20', '2026-11-21'))])
    outputs, report = self.fx.run()
    got = {e['title']: (e['event_key'], e['occurred_at']) for e in self.entries(outputs)}
    self.assertEqual(got, {'갑은행 해킹으로 고객정보 유출': ('incident|갑은행|data_leak|2026-11', '2026-11-20'),
                           '을은행 해킹으로 계좌번호 유출': ('incident|을은행|data_leak|2026-11', '2026-11-21')})
    self.assertEqual(report.dates_review, [])
    # 요약 7칸 파일도 확정된 사건에 붙고, 같은 URL을 공유해도 줄기는 기관마다 따로다
    (self.fx.incident / 'output' / '2026-11-24_1400.summary.json').write_text(json.dumps({'schema': 1, 'stem': '2026-11-24_1400', 'events': [
      {**{k: e[k] for k in ('domain', 'subject', 'event_type', 'period')}, 'slots': {'target': [e['subject']], 'path': ['해킹(보도)']},
       'summary': f'{e["subject"]} 해킹이 보도됨'} for e in events]}, ensure_ascii=False), encoding='utf-8')
    outputs, report = self.fx.run()
    self.assertEqual({e['title']: [f['text'] for f in e['facts']] for e in self.entries(outputs)},
                     {'갑은행 해킹으로 고객정보 유출': ['갑은행', '해킹(보도)'], '을은행 해킹으로 계좌번호 유출': ['을은행', '해킹(보도)']})
    self.assertEqual(len(outputs['incidents.json']['cases']), 2)

  def test_shared_url_events_stay_unconfirmed_when_title_names_are_ambiguous(self):
    # 제목에 기관 이름이 둘 다 있거나 둘 다 없으면, 한 사건이 두 항목 제목에 나오면 확정하지 않는다(보수 원칙 유지).
    for titles in (['갑은행·을은행 해킹 유출', '갑은행·을은행 해킹 후속'],  # 둘 다 있음
                   ['은행 해킹으로 고객정보 유출', '은행 해킹으로 계좌번호 유출'],  # 둘 다 없음
                   ['갑은행 해킹으로 고객정보 유출', '갑은행 해킹 후속 조치'],  # 한 사건이 두 항목에 나옴
                   ['갑은행·을은행 해킹으로 유출', '은행 해킹 후속 조치']):  # 한 항목이 두 사건에 나옴
      with self.subTest(titles=titles):
        body, events = self.shared_round(titles)
        _, entries = ex.parse_report('2026-11-24_1400', body)
        ex.match_events(entries, events)
        self.assertEqual([e.event_confirmed for e in entries], [False, False])


  def test_title_name_in_non_overlapping_event_makes_block_ambiguous(self):
    # 항목과 URL이 직접 겹치지 않는 같은 덩어리 사건의 이름이 제목에 있어도 확정하지 않는다.
    a, b = 'https://www.wire-a.example/a', 'https://www.news-c.example/b'
    _, entries = ex.parse_report('2026-11-24_1400', report_md('2026.11.24. 14:03', [
      f'1. [중요] 갑은행 해킹 유출\n핵심 요약: A.\n출처: [가상통신]({a}) · [가상일간]({b})',
      f'2. [중요] 갑은행·을은행 해킹 유출\n핵심 요약: B.\n출처: [가상일간]({b})',
    ]))
    ex.match_events(entries, manifest(('갑은행', a), ('을은행', b)))
    self.assertEqual([e.event_confirmed for e in entries], [False, False])

  def test_title_name_confirmation_needs_the_whole_block_to_resolve(self):
    # 항목 수와 사건 수가 다르거나 한 항목이라도 이름으로 하나로 정해지지 않으면 덩어리 전체를 확정하지 않는다.
    # 순서로 맞추던 다른 항목의 연결은 그대로다(재배정이 free 계산을 깨지 않는다).
    body, events = self.shared_round(['기관 사고 후속', '을은행 해킹으로 계좌번호 유출'])
    _, entries = ex.parse_report('2026-11-24_1400', body)
    ex.match_events(entries, events)
    self.assertEqual([(e.event['subject'], e.event_confirmed) for e in entries], [('갑은행', False), ('을은행', False)])
    body, events = self.shared_round(['기관 사고 후속', '을은행 해킹으로 계좌번호 유출', '별도 사고'])
    events.append({**manifest(('병은행', 'https://other.example/p'))[0]})
    _, entries = ex.parse_report('2026-11-24_1400', body)
    ex.match_events(entries, events)
    self.assertEqual([(e.event['subject'] if e.event else None, e.event_confirmed) for e in entries],
                     [('갑은행', False), ('을은행', False), ('병은행', False)])

  def test_title_confirmed_items_keep_own_urls_for_grouping(self):
    # 제목으로 확정한 항목은 같은 보고의 다른 항목과 공유한 URL로만 줄기를 안 묶는다. 그 항목만 인용한 URL로는 key 없는 기록과 기존처럼
    # 묶는다. 확정 key가 다르면 그 URL로도 묶지 않는다.
    def kept(key, own, shared, by_title, event_key=True):
      return ex.Kept(origin='monitor', when='2026-11-24T14:03:00+09:00', order=(1, key), out={'title': key},
                     event_key=f'incident|{key}|data_leak|2026-11' if event_key else None, subject=key, domain='incident',
                     event_type='data_leak', url_keys={own, shared}, own_url_keys={own}, by_title=by_title)
    items = [kept('a', 'u-a', 'shared', True), kept('b', 'u-b', 'shared', True), kept('c', 'u-a', 'shared', False, False),
             kept('d', 'u-a', 'shared2', False)]
    groups = ex.group_kept(items, {}, ex.Report())
    self.assertEqual(sorted(map(sorted, groups)), [[0, 2], [1], [3]])

  def test_title_name_confirmation_leaves_url_confirmed_and_joint_paths_alone(self):
    # URL이 하나씩만 겹쳐 확정되던 항목은 제목 이름이 사건과 달라도 그대로, 여러 기관 사건 항목(joint)은 건드리지 않는다.
    _, entries = ex.parse_report('2026-11-24_1400', report_md('2026.11.24. 14:03', [
      '1. [중요] 병 소식\n핵심 요약: A.\n출처: [가상통신](https://www.wire-a.example/p)',
      '2. [중요] 갑은행·을은행 내사 착수\n핵심 요약: B.\n출처: [가상속보](https://www.news-d.example/a) · [가상일간](https://www.news-c.example/b)',
    ]))
    ex.match_events(entries, manifest(('정은행', 'https://www.wire-a.example/p'), ('갑은행', 'https://www.news-d.example/a'),
                                      ('을은행', 'https://www.news-c.example/b')))
    self.assertEqual([(e.event['subject'], e.event_confirmed, len(e.joint_events)) for e in entries],
                     [('정은행', True, 0), ('갑은행', False, 2)])

  def test_title_name_uses_watchlist_alias_but_not_context_names(self):
    rules = types.SimpleNamespace(watch_index={'갑뱅크': ('갑은행', '은행', False), '병': ('갑은행', '은행', True)})
    self.assertEqual(ex.title_names({'subject': '갑은행'}, rules), ['갑뱅크', '갑은행'])
    self.assertEqual(ex.title_names({'subject': '갑은행'}, None), ['갑은행'])
    body, events = self.shared_round(['갑뱅크 해킹으로 고객정보 유출', '을은행 해킹으로 계좌번호 유출'])
    _, entries = ex.parse_report('2026-11-24_1400', body)
    ex.match_events(entries, events, rules)
    self.assertEqual([e.event_confirmed for e in entries], [True, True])

  def test_financial_regulator_titles_keep_official_sources_only(self):
    # 금융당국이 주어인 제목은 금융당국 조치라 공식 원문만 싣는다
    # ('금융당국, …'은 regulation_title에 없어 보도만으로 실릴 수 있었다). 확정된 manifest domain이 incident여도 같다.
    rules = ex.Rules.load(TEST_RULES)
    media = [('가상통신', 'https://www.wire-a.example/r'), ('가상일간', 'https://www.news-c.example/r')]
    for name in ('금융위원회', '금융위', '금융감독원', '금감원', '증권선물위원회', '증선위', '금융당국'):
      for event in (None, {'domain': 'incident', 'subject': '가상은행', 'event_type': 'data_leak', 'period': '2026-11'}):
        with self.subTest(name=name, manifest=bool(event)):
          entry = ex.Entry('2026-11-24_1400', 1, '2026-11-24T14:03:00+09:00', '중요', f'{name}, 가상업권 보안 검사 착수',
                           sources=list(media), event=event, event_confirmed=bool(event))
          self.assertEqual(ex.judge_entry(entry, rules)[:2], (None, 'regulation_no_official'))
          entry.sources.append(('가상감독원', 'https://www.fsa.example/r'))
          basis, _, public = ex.judge_entry(entry, rules)
          self.assertEqual((basis, [s['url'] for s in public]), ('authority', ['https://www.fsa.example/r']))

  def test_cases_with_the_same_lead_title_stay_apart_in_summary(self):
    # 요약은 대표 제목이 아니라 줄기 id로 묶는다(로컬 보고만)
    events = []
    for bank, corp in (('갑은행', '갑공사'), ('을은행', '을공사')):
      events += [reg_event(bank, period='2026-01', title='공사 해킹', urls=(f'https://www.wire-a.example/{bank}',
                                                                          f'https://www.news-c.example/{bank}')),
                 reg_event(corp, event_type='breach', scope='국내 관련', title=f'{corp} 해킹(비금융)',
                           urls=(f'https://www.wire-a.example/{corp}', f'https://www.news-c.example/{corp}'),
                           related_keys=[f'incident|{ex.event_slug(bank)}|data_leak|2026-01'])]
    self.fx.registry(events)
    outputs, report = self.fx.run()
    self.assertEqual(len(outputs['incidents.json']['cases']), 2)
    self.assertEqual(report.counts['incident_cases_partly_non_financial'], 2)
    summary = ex.summary_text(report)
    self.assertIn('[비금융 범위 제외] 항목 2건(사건 줄기 2개)', summary)
    self.assertEqual(summary.count('  줄기: 공사 해킹 (나머지 1건은 공개)'), 2)

  def test_every_dropped_item_of_a_case_is_reported(self):
    # 줄기를 뺄 때 대표 제목만이 아니라 함께 빠진 모니터 항목 제목도 모두 남긴다.
    self.fx.registry([reg_event('가상공사', event_type='breach', scope='국내 관련', sector='비금융(공기업)',
                                title='가상공사 해킹(비금융)', urls=self.TWO, monitor_reports=['output/2026-11-19_1400.md'])])
    self.fx.incident_report('2026-11-19_1400', report_md('2026.11.19. 14:02', [   # key 없음 · monitor_reports로 확정
      self.item(1, '가상공사 고객정보 유출 집계', 'k'),
    ]))
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      self.item(1, '가상공사 카드번호 유출', 'p'),
    ]), events=manifest(('가상공사', 'https://www.wire-a.example/p', 'incident', 'breach')))
    outputs, report = self.fx.run()
    self.assertEqual(outputs['incidents.json']['cases'], [])
    self.assertNotIn('가상공사', json.dumps(outputs, ensure_ascii=False))
    case = '가상공사 해킹(비금융)'
    self.assertEqual(self.scope_items(report), [
      (case, '범위 국내 관련', case, 0),
      ('가상공사 고객정보 유출 집계', '범위 국내 관련', case, 0),
      ('가상공사 카드번호 유출', '범위 국내 관련', case, 0),
    ])
    self.assertEqual(report.counts['incident_cases_non_financial:국내 관련'], 1)
    self.assertEqual(report.counts['incident_entries_non_financial'], 3)
    self.assertIn('[비금융 범위 제외] 항목 3건(사건 줄기 1개)\n'
                  f'  줄기: {case}\n'
                  f'    - {case} (범위 국내 관련)\n'
                  '    - 가상공사 고객정보 유출 집계 (범위 국내 관련)\n'
                  '    - 가상공사 카드번호 유출 (범위 국내 관련)', ex.summary_text(report))

  def test_missing_institution_regex_publishes_no_unclassified_case(self):
    # 설정이 없으면 아무것도 맞지 않는 식이라 미분류 사건은 모두 빠진다(공개 범위를 넓히지 않는 쪽).
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      self.item(1, '가상저축은행 고객 정보 유출', 'a'),
    ]))
    rules = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    del rules['incident_scope']['financial_institution_regex']
    custom = self.fx.root / 'rules.json'
    custom.write_text(json.dumps(rules, ensure_ascii=False), encoding='utf-8')
    outputs, report = ex.run(self.fx.args('--rules', str(custom)))
    self.assertEqual(outputs['incidents.json']['cases'], [])
    self.assertEqual(report.excluded['incident:non_financial_scope'], 1)

  def test_bad_scope_config_fails_without_writing(self):
    base = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    bad_values = [('publish', '국내 금융'), ('publish', ['']), ('publish', [1]),
                  ('non_financial_regex', '가상전력('), ('non_financial_regex', ['가상전력']),
                  ('financial_institution_regex', '은행['), ('financial_institution_regex', 1)]
    for name, bad in bad_values:
      rules = json.loads(json.dumps(base))
      rules['incident_scope'][name] = bad
      custom = self.fx.root / 'rules.json'
      custom.write_text(json.dumps(rules, ensure_ascii=False), encoding='utf-8')
      with self.subTest(name=name, bad=bad):
        argv = RegistryFileTest._argv(self) + ['--rules', custom]
        self.assertEqual(ex.main([str(a) for a in argv]), 2)
        self.assertFalse((self.fx.site / 'data').exists())

  def test_payment_infra_and_credit_bureau_names_are_markers(self):
    # 업권 낱말 없이 회사명만 있는 VAN사(전자금융보조업자)·결제·시장 기반 기관·신용정보회사도 금융 표지다. '정보통신'·
    # '신용정보'·'부가통신사업자'만으로는 맞지 않는다. 사전(rules.json)의 회사 이름은 이름·조사 꼴로만 확인하고(사건 문장 없이),
    # 내보내기 전체 흐름은 사전 밖 일반 꼴(○○신용정보·VAN 등)을 쓰는 가상 회사로 본다.
    rules = ex.Rules.load(TEST_RULES)
    rx = rules.financial_institution
    for text in ('한국정보통신은', '한국정보통신도', '한국정보통신(KICC)은 밝혔다', '한국정보통신-kicc', 'KICC 가맹점', 'KICC가 밝혔다',
                 'kicc', 'KIS정보통신은', 'kis정보통신', '나이스정보통신 안내', 'NICE정보통신', 'KSNET 결제', '케이에스넷은',
                 '스마트로 결제', '스마트로는 밝혔다', 'KOCES 안내', '한국신용카드결제', '다우데이타는', '코밴은', 'KOVAN',
                 '한국결제네트웍스', 'VAN업체 점검', '신용카드 부가통신사업자(VAN)', '부가통신업자 점검', '전자금융보조업자 점검',
                 '금융결제원 안내', '코스콤 시세', '한국거래소 매매', '한국예탁결제원 안내', 'KCB 조회', 'KCB서', 'kcb',
                 '코리아크레딧뷰로', 'NICE평가정보 안내', 'nice평가정보', '나이스평가정보', 'SCI평가정보', '신용정보회사 점검',
                 '신용정보업계', '엔에이치엔케이씨피는', '코스콤은 밝혔다', '다우데이타·KICC'):
      with self.subTest(match=text):
        self.assertIsNotNone(rx.search(text))
    for text in ('과기정통부, 가상통신망 점검', '과학기술정보통신부 산하기관', '한국정보통신진흥협회 회원', '한국정보통신기술협회',
                 '가상정보통신 고객 정보 유출', '정보통신망 장애', '스마트로봇 제조사 해킹', '고객 신용정보 유출', '개인신용정보 대량 유출',
                 '신용정보법 위반 과징금', '인사평가정보 유출', '부가통신사업자 서비스 안정성 점검', 'AKCB', 'KICCS',
                 # 한글 회사명은 모두 낱말 끝에서만 맞는다(붙여 쓴 다른 업체 이름)
                 '코스콤협력업체', 'NICE평가정보협력업체', '케이에스넷플러스몰', '다우데이타센터',
                 # 영문 회사 약칭도 뒤에 한글이 붙으면 조사일 때만 맞는다. 일반 낱말 VAN은 'VAN업체'처럼 맞는다
                 'KICC협력업체', 'KCB협력사', 'KSNET몰'):
      with self.subTest(no_match=text):
        self.assertIsNone(rx.search(text))
    # 업권 칩: 시장 기반 기관 이름은 맨 앞 행에서 먼저 본다. 약칭 '거래소'·일반 낱말 '결제'가 제목에 함께 있어도
    # 가상자산·전자금융·결제로 가지 않는다
    for subject, title, sector in (
        ('한국거래소', '거래소, 매매체결 시스템 안내', '기타 금융'),
        ('한국거래소', '한국거래소, 거래소 시스템 안내', '기타 금융'),
        ('한국예탁결제원', '한국예탁결제원 결제 시스템 안내', '기타 금융'),
        ('코스콤협력업체', '코스콤협력업체 고객 안내', '기타'), ('kicc협력업체', 'KICC협력업체 고객 안내', '기타'),
        ('kicc', 'KICC가 밝혔다', '전자금융·결제'), ('가상몰', '가상몰 VAN업체 연동 장애', '전자금융·결제'),
        ('엔에이치엔케이씨피', '엔에이치엔케이씨피 서버 안내', '전자금융·결제'),
        ('한국정보통신-kicc', '한국정보통신 가맹점 안내', '전자금융·결제'), ('kicc', 'KICC 서버 안내', '전자금융·결제'),
        ('스마트로', '스마트로 결제 안내', '전자금융·결제'), ('한국거래소', '한국거래소 매매체결 시스템 안내', '기타 금융'),
        ('코스콤', '코스콤 시세 서비스 안내', '기타 금융'),
        ('kcb', 'KCB 조회 안내', '기타 금융'), ('nice평가정보', 'NICE평가정보 시스템 안내', '기타 금융'),
        ('가상자산거래소', '가상자산거래소 해킹', '가상자산'), ('스마트로봇', '스마트로봇 해킹', '기타')):
      with self.subTest(sector=title):
        self.assertEqual(rules.sector(subject, title), sector)
    self.fx.incident_report('2026-11-26_0800', report_md('2026.11.26. 08:02', [
      self.item(1, '가상몰 VAN업체 가맹점 정보 유출', 'a'),                  # 일반 낱말 VAN
      self.item(2, '가람신용정보 개인정보 유출', 'b'),                        # '○○신용정보' 회사명 꼴
      self.item(3, '나래평가정보 시스템 침해', 'c'),                          # '○○평가정보' 회사명 꼴
      self.item(4, '가상정보통신 산하기관 해킹', 'd'),                        # '정보통신'만 있는 비금융 기관
      self.item(5, '가상정보통신진흥협회 회원 정보 유출', 'e'),
      self.item(6, '가상쇼핑몰 개인신용정보 유출', 'f'),                      # 피해 정보로서의 '신용정보'
      self.item(7, '가상포털 부가통신사업자 서비스 장애', 'g'),                # 전기통신사업법의 부가통신사업자
      self.item(8, '가람신용정보협력업체 고객정보 유출', 'h'),                  # 회사명에 붙여 쓴 다른 업체
    ]), events=manifest(
      ('가상몰', 'https://www.wire-a.example/a'), ('가람신용정보', 'https://www.wire-a.example/b'),
      ('나래평가정보', 'https://www.wire-a.example/c', 'incident', 'breach'), ('가상정보통신', 'https://www.wire-a.example/d'),
      ('가상정보통신진흥협회', 'https://www.wire-a.example/e'), ('가상쇼핑몰', 'https://www.wire-a.example/f'),
      ('가상포털', 'https://www.wire-a.example/g', 'incident', 'outage'), ('가람신용정보협력업체', 'https://www.wire-a.example/h')))
    outputs, report = self.fx.run()
    self.assertEqual({c['title']: (c['scope'], c['sector']) for c in outputs['incidents.json']['cases']}, {
      '가람신용정보 개인정보 유출': ('미분류', '기타 금융'),
      '나래평가정보 시스템 침해': ('미분류', '기타 금융'),
    })
    self.assertEqual({t: d for t, d, _, _ in self.scope_items(report)}, {
      '가상몰 VAN업체 가맹점 정보 유출': '미분류 · 업권 전자금융·결제이나 사건 기관(subject)에 금융회사·당국 표지 없음',
      '가상정보통신 산하기관 해킹': '미분류 · 업권 전자금융·결제이나 제목에 금융회사·당국 표지 없음',
      '가상정보통신진흥협회 회원 정보 유출': '미분류 · 업권 전자금융·결제이나 제목에 금융회사·당국 표지 없음',
      '가상쇼핑몰 개인신용정보 유출': '미분류 · 업권 기타(금융권 판정 불가)',
      '가상포털 부가통신사업자 서비스 장애': '미분류 · 업권 기타(금융권 판정 불가)',
      '가람신용정보협력업체 고객정보 유출': '미분류 · 업권 기타(금융권 판정 불가)',
    })

  def test_credit_info_company_name_forms_are_markers(self):
    # 이름이 '○○신용정보'·'○○평가정보'로 끝나는 회사와 한국신용정보원은 금융 유관기관이다. 접두어가 붙은 꼴만 잡고, 정보 종류
    # (개인·금융·기업·법인·일반 신용정보 등, 단독 '신용정보'), 비금융 평가(인사·강의·성과평가정보 등)와 법 이름
    # ('신용정보법')은 맞지 않는다. 조사는 '로'·'에는'·'에서만'처럼 정한 겹친 꼴만 맞는다. 회사 이름은 가상이다.
    rules = ex.Rules.load(TEST_RULES)
    rx = rules.financial_institution
    for text in ('XY평가정보', '가람신용평가정보', '나래신용정보', '다온신용정보', 'XY신용정보', 'AB신용정보',
                 'CD신용정보', 'EF신용정보', 'xy신용정보', 'GH신용정보', '나래신용정보가 밝혔다', 'XY신용정보도 유출',
                 'EF신용정보(주)', 'IJ신용정보·CD신용정보', '한국신용정보원', '한국신용정보원은 밝혔다', '신용정보원 시스템',
                 '가람평가정보', '새봄평가정보 고객정보 유출', 'KL평가정보', '나래신용정보로 침해 사실 통보',
                 '나래신용정보에는 유출 사실 통보', 'XY신용정보에서만 고객정보 유출', '다온신용정보에서도', 'CD신용정보에게',
                 'AB신용정보와의 계약', '한국신용정보원으로부터', '가람평가정보로',
                 # 정한 겹친 조사, 회사 이름 끝의 '금융' 뒤 띄어 쓴 '신용정보'
                 '나래신용정보에게서는 고객정보 유출', '나래신용정보로부터는 고객정보 유출', 'XY금융 신용정보 유출',
                 'AB금융 신용평가정보 유출'):
      with self.subTest(match=text):
        self.assertIsNotNone(rx.search(text))
    for text in ('개인신용정보 유출', '가상몰 개인신용정보 대량', '금융신용정보 유출', '금융 신용정보 유출', '신용정보 유출',
                 '고객 신용정보 유출', '(개인)신용정보 유출', '기업신용정보 조회', '고객신용정보 유출', '본인신용정보 전송',
                 '본인신용정보관리업', '개인신용평가정보', '신용평가정보 유출', '인사평가정보 유출', '강의평가정보 공개',
                 '신용정보법 위반', '개정신용정보법 시행', '신용정보보호법', '신용정보주체', '신용정보집중기관', '개인신용정보원본',
                 '나래신용정보협력업체', '신정원',
                 # 정보 종류 표현과 '금융신용평가정보', 비금융 평가 정보
                 '법인신용정보 유출', '일반신용정보', '비공개신용정보', '개인별신용정보', '상거래신용정보', '금융신용평가정보 유출',
                 '성과평가정보', '근무평가정보', '환경영향평가정보', '기업평가정보', '감정평가정보', 'ESG평가정보', '한국평가정보원',
                 '나래신용정보도서관', '나래신용정보로봇',
                 # 조사 임의 조합('도'+'서'), 다른 이름 안의 '신용정보원', 정보 종류 표현
                 '새봄평가정보도서 고객정보 유출', '나래신용정보도서', 'XY신용정보원 고객정보 유출', 'ABC한국신용정보원',
                 '가상대학교 학생평가정보 유출', '가상몰 가명신용정보 유출', '익명신용정보', '교수평가정보'):
      with self.subTest(no_match=text):
        self.assertIsNone(rx.search(text))
    for subject, title, sector in (
        ('나래신용정보', '나래신용정보 채권추심 고객정보 유출', '기타 금융'), ('xy신용정보', 'XY신용정보 서버 침해', '기타 금융'),
        ('가람신용평가정보', '가람신용평가정보 시스템 침해', '기타 금융'), ('한국신용정보원', '한국신용정보원 시스템 안내', '기타 금융'),
        ('가람평가정보', '가람평가정보 고객정보 유출', '기타 금융'), ('가상대학', '가상대학 강의평가정보 유출', '기타'),
        ('가상쇼핑몰', '가상쇼핑몰 개인신용정보 유출', '기타'), ('가상포털', '가상포털 고객신용정보 유출', '기타'),
        ('가상앱', '가상앱 신용정보법 위반 정황', '기타')):
      with self.subTest(sector=title):
        self.assertEqual(rules.sector(subject, title), sector)
    # 금융회사 이름 뒤에 띄어 쓴 정보 종류는 그대로 통과하고, 정보 종류 표현이 subject에 들어가도 빠진다
    for subject, title, expected in (
        ('xy금융', 'XY금융 신용정보 유출', None), ('ab금융', 'AB금융 신용평가정보 유출', None),
        ('가상대학교(학생평가정보 서비스)', '가상대학교 학생평가정보 유출', '미분류 · 업권 기타(금융권 판정 불가)'),
        ('가상몰(가명신용정보 서비스)', '가상몰 가명신용정보 유출', '미분류 · 업권 기타(금융권 판정 불가)'),
        ('새봄평가정보도서', '새봄평가정보도서 고객정보 유출', '미분류 · 업권 기타(금융권 판정 불가)'),
        ('xy신용정보원', 'XY신용정보원 고객정보 유출', '미분류 · 업권 기타(금융권 판정 불가)')):
      with self.subTest(scope=title):
        self.assertEqual(rules.scope_exclusion([], rules.sector(subject, title), subject, title), expected)
    self.fx.incident_report('2026-11-26_0800', report_md('2026.11.26. 08:02', [
      self.item(1, '나래신용정보 채권추심 고객정보 유출', 'a'),               # 채권추심 신용정보회사
      self.item(2, 'XY신용정보 서버 해킹', 'b'),
      self.item(3, '다온신용정보 시스템 장애', 'c'),
      self.item(4, '가람신용평가정보 시스템 침해', 'd'),
      self.item(5, '가상쇼핑몰 개인신용정보 유출', 'e'),                       # 정보 종류로서의 '신용정보'
      self.item(6, '가상몰 금융신용정보 유출', 'f'),
      self.item(7, '가상포털 고객신용정보 유출', 'g'),
      self.item(8, '가상앱 신용정보법 위반 정황', 'h'),                         # 법 이름
      self.item(9, '나래신용정보협력업체 고객정보 유출', 'i'),                  # 회사명에 붙여 쓴 다른 업체
      self.item(10, '나래신용정보로 침해 사실 통보', 'j'),                       # 겹친 조사
      self.item(11, '가람평가정보 고객정보 유출', 'k'),                          # '○○평가정보' 회사명 꼴
      self.item(12, '가상몰 법인신용정보 유출', 'l'),                            # 정보 종류 표현이 제목·subject에 함께
    ]), events=manifest(
      ('나래신용정보', 'https://www.wire-a.example/a'), ('XY신용정보', 'https://www.wire-a.example/b'),
      ('다온신용정보', 'https://www.wire-a.example/c', 'incident', 'outage'), ('가람신용평가정보', 'https://www.wire-a.example/d'),
      ('가상쇼핑몰', 'https://www.wire-a.example/e'), ('가상몰', 'https://www.wire-a.example/f'), ('가상포털', 'https://www.wire-a.example/g'),
      ('가상앱', 'https://www.wire-a.example/h'), ('나래신용정보협력업체', 'https://www.wire-a.example/i'),
      ('나래신용정보', 'https://www.wire-a.example/j', 'incident', 'other'), ('가람평가정보', 'https://www.wire-a.example/k'),
      ('가상몰(법인신용정보 서비스)', 'https://www.wire-a.example/l')))
    outputs, report = self.fx.run()
    self.assertEqual({c['title']: (c['scope'], c['sector']) for c in outputs['incidents.json']['cases']}, {
      '나래신용정보 채권추심 고객정보 유출': ('미분류', '기타 금융'),
      'XY신용정보 서버 해킹': ('미분류', '기타 금융'),
      '다온신용정보 시스템 장애': ('미분류', '기타 금융'),
      '가람신용평가정보 시스템 침해': ('미분류', '기타 금융'),
      '나래신용정보로 침해 사실 통보': ('미분류', '기타 금융'),
      '가람평가정보 고객정보 유출': ('미분류', '기타 금융'),
    })
    self.assertEqual({t: d for t, d, _, _ in self.scope_items(report)}, {
      '가상쇼핑몰 개인신용정보 유출': '미분류 · 업권 기타(금융권 판정 불가)',
      # 업권 규칙의 '금융'은 그대로라 칩은 기타 금융이 되지만 금융회사 표지에서 빠진다
      '가상몰 금융신용정보 유출': '미분류 · 업권 기타 금융이나 제목에 금융회사·당국 표지 없음',
      '가상포털 고객신용정보 유출': '미분류 · 업권 기타(금융권 판정 불가)',
      '가상앱 신용정보법 위반 정황': '미분류 · 업권 기타(금융권 판정 불가)',
      '나래신용정보협력업체 고객정보 유출': '미분류 · 업권 기타(금융권 판정 불가)',
      '가상몰 법인신용정보 유출': '미분류 · 업권 기타(금융권 판정 불가)',
    })

  def test_title_name_confirmation_needs_a_clean_name_in_the_lead_clause(self):
    # 이름 앞에 글자가 붙은 다른 기관('갑을은행'의 '을은행')이나 첫 구절 밖 언급은 근거가 아니다.
    cases = [(['갑을은행 고객정보 유출', '병은행 해킹 유출'], ('을은행', '병은행')),
             (['가상쇼핑몰 유출, 갑은행은 피해 없음', '을은행 해킹 유출'], ('갑은행', '을은행'))]
    for titles, subjects in cases:
      with self.subTest(titles=titles):
        body, events = self.shared_round(titles, subjects)
        _, entries = ex.parse_report('2026-11-24_1400', body)
        ex.match_events(entries, events)
        self.assertEqual([e.event_confirmed for e in entries], [False, False])
    # 이름 앞이 공백·기호면 된다
    body, events = self.shared_round(["[속보] 갑은행 'AI' 해킹 유출", '을 은행 아닌 을은행 유출'])
    _, entries = ex.parse_report('2026-11-24_1400', body)
    ex.match_events(entries, events)
    self.assertEqual([e.event_confirmed for e in entries], [True, True])


# 감시 목록 시험용 가상 회사
SYNTH_WATCH = [
  {'name': '누리결제', 'aliases': ['NURIPAY'], 'sector': '전자금융·결제·VAN'},
  {'name': '소라핀', 'aliases': [], 'sector': 'PG·VAN·선불·금융 IT'},
]

# 판정 시험용 가상 감시 목록. 운영 목록에 있는 꼴(일반 낱말과 같은 짧은 이름·별칭, 맥락 필요 상위 회사와 계열사,
# 중앙은행·정책금융기관, 보험대리점, 가상자산사업자)을 가상 이름으로 만든 것이다.
WATCH = [
  *SYNTH_WATCH,
  {'name': '날개', 'aliases': [], 'sector': '금융지주·저축은행·협회·정책금융·외국은행 지점'},   # 일반 낱말과 같은 이름
  {'name': '바람리퍼블릭', 'aliases': ['바람'], 'sector': '전자금융·결제·VAN'},                  # 일반 낱말과 같은 별칭
  {'name': '바람뱅크', 'aliases': [], 'sector': '은행'},
  {'name': '해담', 'aliases': [], 'sector': '전자금융·결제·VAN', 'note': '본사 이름이라 비금융 서비스 사고도 맞을 수 있음',
   'match': 'context'},
  {'name': '해담페이', 'aliases': [], 'sector': '전자금융·결제·VAN'},
  {'name': '해담뱅크', 'aliases': [], 'sector': '은행'},
  {'name': '가람중앙은행', 'aliases': [], 'sector': '금융당국·중앙은행·정책금융기관'},
  {'name': '가상우정본부', 'aliases': ['가상우정금융', '가상우정예금', '가상우정보험'], 'sector': '금융당국·중앙은행·정책금융기관',
   'match': 'context'},
  {'name': '가온리치', 'aliases': [], 'sector': '보험대리점(GA)'},
  {'name': '한올', 'aliases': ['한올빗'], 'sector': '가상자산'},
  {'name': '가상보증기금', 'aliases': [], 'sector': '카드·캐피탈·상호금융·신용정보·보증'},
  {'name': '가람저축은행', 'aliases': [], 'sector': '금융지주·저축은행·협회·정책금융·외국은행 지점'},
  {'name': '갑카드', 'aliases': [], 'sector': '카드·캐피탈·상호금융·신용정보·보증'},
]

# 이름 꼴 시험용 가상 목록: 공백 있는 영문 별칭(구분자·붙여 씀), 공백 있는 복합 이름과 영문 별칭
NAME_FORMS = [
  {'name': '에이비씨페이', 'aliases': ['ABC PAY'], 'sector': 'PG·VAN·선불·금융 IT'},
  {'name': '가상외국은행 서울지점', 'aliases': ['XYBC'], 'sector': '금융지주·저축은행·협회·정책금융·외국은행 지점'},
]

# 유관기관 주어 시험용 가상 기관(rules.json의 운영 이름 대신)
AGENCY_SCOPE = {
  'agency_title_watchlist_names': ['가상예금보험공사', '나라자산관리공사', '가상보증기금', '가상신용회복위원회', '전국가상은행연합회',
                                   '가상금융투자협회', '가상생명보험협회', '가상손해보험협회', '가상여신금융협회', '가상저축은행중앙회'],
  'agency_title_aliases': {'가상신용회복위원회': ['가복위'], '가상금융투자협회': ['한국가상금융투자협회', '가금투협'],
                           '가상생명보험협회': ['가생보협회'], '가상손해보험협회': ['가손보협회'], '가상여신금융협회': ['가여신협회']},
}


def synth_scope(names: list[str], **scope) -> dict:
  """가상 기관용 incident_scope 값: 국내로 확인한 이름(names)·국내 법인 이름 없음·가상 유관기관."""
  return {**AGENCY_SCOPE, 'domestic_watchlist_names': names, 'domestic_when_named': [], 'domestic_name_aliases': {}, **scope}


class WatchlistTest(ExportTestCase):
  """금융회사 감시 목록(financial-watchlist/1)."""

  def item(self, n: int, title: str, url_id: str) -> str:
    return ScopePolicyTest.item(self, n, title, url_id)


  def hits(self, rules: ex.Rules, title: str, subject: str | None = None) -> list[str]:
    found = rules.watch_hits(subject, title)
    return [n for n, _ in found[0] + found[1]]

  def loaded(self, entries: list[dict] = WATCH, report: ex.Report | None = None) -> ex.Rules:
    rules = ex.Rules.load(TEST_RULES)
    rules.set_watchlist(ex.parse_watchlist({'schema': 'financial-watchlist/1', 'entries': entries}), report or ex.Report())
    return rules

  def test_names_and_aliases_match_on_word_boundaries(self):
    rules = self.loaded([*WATCH, *NAME_FORMS])
    for text, names in (
        ('누리결제 결제 정보 유출', ['누리결제']), ('누리결제는 밝혔다', ['누리결제']), ('(주)누리결제 서버 침해', ['누리결제']),
        ('누리결제에서도 유출', ['누리결제']), ('NURIPAY 서버 침해', ['누리결제']), ('nuripay', ['누리결제']),
        ('ＮＵＲＩＰＡＹ 장애', ['누리결제']), ('소라핀 앱 장애', ['소라핀']),
        ('바람 앱 접속 장애', ['바람리퍼블릭']), ('바람이 밝혔다', ['바람리퍼블릭']), ('바람뱅크 전산 장애', ['바람뱅크']),
        ('ABC PAY 서버 침해', ['에이비씨페이']), ('abc-pay', ['에이비씨페이']), ('ABCPAY', ['에이비씨페이']),
        ('가상외국은행 서울지점 전산 장애', ['가상외국은행 서울지점']), ('가상외국은행-서울지점', ['가상외국은행 서울지점']),
        ('xybc', ['가상외국은행 서울지점']), ('ＸＹＢＣ 서울지점', ['가상외국은행 서울지점']),
        ('가상우정예금 인터넷뱅킹 장애', ['가상우정본부']), ('한올빗 해킹', ['한올']),
        ('해담페이·해담뱅크 동시 장애', ['해담페이', '해담뱅크'])):
      with self.subTest(match=text):
        self.assertEqual(self.hits(rules, text), names)
    # 낱말 경계: 다른 낱말 안이나 다른 이름에 붙은 꼴에는 맞지 않는다
    for text in ('누리결제원 회원 정보 유출', '가누리결제 해킹', '소라핀트 가게 장애', 'NURIPAYS', '바람개비 가게 회원 정보 유출',
                 '산바람이 분다', '바람플레이스 단말기 장애', '해담톡 메시지 전송 장애', 'ABC PAYS', 'XYBCX',
                 '가상우정 택배 운송장 정보 유출'):
      with self.subTest(no_match=text):
        self.assertEqual(self.hits(rules, text), [])
    # 목록 쪽 이름도 NFKC로 맞춘다(독립 검토 1회차: 전각 별칭이 맞지 않았다)
    wide = self.loaded([{'name': '가상외국은행 서울지점', 'aliases': ['ＸＹＢＣ'], 'sector': '은행'}])
    for text in ('XYBC 서버 침해', 'ＸＹＢＣ 서버 침해', 'xybc'):
      with self.subTest(wide=text):
        self.assertEqual(self.hits(wide, text), ['가상외국은행 서울지점'])

  def test_missing_or_malformed_file_warns_and_keeps_existing_rules(self):
    self.fx.incident_report('2026-11-27_0800', report_md('2026.11.27. 08:02', [
      self.item(1, '누리결제 결제 정보 유출', 'a'),                     # 목록으로만 싣는 항목
      self.item(2, '가상은행 고객 정보 유출', 'b'),                     # 기존 규칙으로 싣는 항목
    ]), events=manifest(('누리결제', 'https://www.wire-a.example/a'), ('가상은행', 'https://www.wire-a.example/b')))
    good = {'name': '누리결제', 'aliases': [], 'sector': '전자금융·결제·VAN'}
    broken = {
      'json': '{"schema": ',
      'schema': {'schema': 'financial-watchlist/2', 'entries': [good]},
      'top': [good],
      'entries': {'schema': 'financial-watchlist/1', 'entries': {'누리결제': good}},
      'entry': {'schema': 'financial-watchlist/1', 'entries': ['누리결제']},
      'one_char_name': {'schema': 'financial-watchlist/1', 'entries': [good, {**good, 'name': '농'}]},
      'one_char_alias': {'schema': 'financial-watchlist/1', 'entries': [{**good, 'aliases': ['누 ']}]},
      'aliases': {'schema': 'financial-watchlist/1', 'entries': [{**good, 'aliases': '누리결제페이'}]},
      'sector': {'schema': 'financial-watchlist/1', 'entries': [{'name': '누리결제', 'aliases': []}]},
      'name': {'schema': 'financial-watchlist/1', 'entries': [{**good, 'name': None}]},
      'deep': '[' * 100000,
      'big_int': '{"schema": "financial-watchlist/1", "entries": [], "count": 1' + '0' * 5000 + '}',
    }
    for case, data in [('missing', None), *broken.items()]:
      with self.subTest(case=case):
        if data is None:
          self.fx.watchlist_path.unlink(missing_ok=True)
        else:
          self.fx.watchlist([], raw=data if isinstance(data, str) else json.dumps(data, ensure_ascii=False))
        outputs, report = self.fx.run()
        self.assertEqual([c['title'] for c in outputs['incidents.json']['cases']], ['가상은행 고객 정보 유출'])
        self.assertEqual(len(report.warnings), 1)
        self.assertIn('목록이 없어' if data is None else '목록 형식 오류', report.warnings[0])
        self.assertNotIn('watchlist_entries', report.counts)
        argv = RegistryFileTest._argv(self)
        self.assertEqual(ex.main([str(a) for a in argv]), 0)  # 내보내기를 멈추지 않는다
    self.fx.watchlist([good])
    outputs, report = self.fx.run()
    self.assertEqual(len(outputs['incidents.json']['cases']), 2)
    self.assertEqual(report.counts['watchlist_entries'], 1)

  def test_bad_watchlist_config_fails_without_writing(self):
    base = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    for bad in ([], {'path': 1}, {'sector_map': []},
                {'sector_map': {'은행': ''}}, {'sector_map': {'은행': 1}}):
      rules = json.loads(json.dumps(base))
      rules['financial_watchlist'] = bad if isinstance(bad, list) else {**base['financial_watchlist'], **bad}
      custom = self.fx.root / 'rules.json'
      custom.write_text(json.dumps(rules, ensure_ascii=False), encoding='utf-8')
      with self.subTest(bad=bad):
        argv = RegistryFileTest._argv(self) + ['--rules', custom]
        self.assertEqual(ex.main([str(a) for a in argv]), 2)
        self.assertFalse((self.fx.site / 'data').exists())

  def test_context_names_count_only_with_their_own_financial_affiliates(self):
    # 맥락 필요 이름(match "context": 해담·가상우정본부)은 같은 칸(subject 또는 제목)에 그 회사의 금융 계열 이름(그 이름으로
    # 시작하는 목록 이름, 같은 항목 별칭)이 함께 있을 때만 센다. 다른 칸의 계열 이름, 다른 금융회사 이름, 일반 표지는 부수
    # 언급일 수 있어 맥락이 아니다. subject '해담' 하나만으로는 제목과 관계없이 표지가 되지 않는다.
    rules = self.loaded()
    for subject, title, expected in (
        ('해담-해담페이', '해담페이 결제 오류', (['해담', '해담페이'], ['해담페이'])),
        ('해담', '해담 자회사 해담뱅크 앱 장애', ([], ['해담', '해담뱅크'])),
        ('가상우정본부-가상우정예금', '가상우정 전산 장애', (['가상우정본부', '가상우정본부'], [])),
        ('해담', '해담페이 결제 오류', ([], ['해담페이'])),
        ('가상우정본부', '가상우정예금 인터넷뱅킹 장애', ([], ['가상우정본부'])),
        ('해담', '해담톡 계정 정보 유출, 해담페이는 영향 없음', ([], ['해담페이'])),
        ('해담', '해담톡 메시지 전송 장애, 바람 로그인에도 영향', ([], ['바람리퍼블릭'])),
        ('해담', '해담 장애로 은행 앱 로그인 영향', ([], [])),
        ('해담', '해담 금융 서비스 장애', ([], [])),
        ('가상우정본부', '가상우정 택배 장애, 갑카드 결제도 지연', ([], ['갑카드'])),
        ('해담', '해담 계정 정보 유출', ([], []))):
      with self.subTest(subject=subject, title=title):
        found = rules.watch_hits(subject, title)
        self.assertEqual(([n for n, _ in found[0]], [n for n, _ in found[1]]), expected)

  def test_short_names_that_are_common_words_need_a_financial_subject(self):
    # 짧은 이름이 일반 낱말과 같은 꼴(날개, 바람)은 낱말 경계로 가를 수 없다(제목 일치는 난다).
    # 제목에만 있는 목록 이름은 제목 표지일 뿐이라, subject가 금융이 아니거나 없으면 싣지 않는다.
    rules = self.loaded()
    self.assertEqual(self.hits(rules, '새의 날개 깃털'), ['날개'])
    self.assertEqual(self.hits(rules, '오늘 바람 세기'), ['바람리퍼블릭'])
    for subject, title, why in (
        ('가상공원', '새의 날개 깃털', '미분류 · 업권 기타 금융이나 사건 기관(subject)에 금융회사·당국 표지 없음'),
        ('가상기상대', '오늘 바람 세기', '미분류 · 업권 전자금융·결제이나 사건 기관(subject)에 금융회사·당국 표지 없음'),
        (None, '새의 날개 깃털', NO_SUBJECT)):
      with self.subTest(title=title, subject=subject):
        self.assertEqual(rules.scope_exclusion([], rules.sector(subject or '', title), subject, title), why)

  def test_watchlist_names_publish_unclassified_items_and_context_rules(self):
    self.fx.watchlist(WATCH)
    self.fx.rules_path = rules_file(self.fx.root, synth_scope([e['name'] for e in WATCH]))
    self.fx.incident_report('2026-11-27_0800', report_md('2026.11.27. 08:02', [
      self.item(1, '누리결제 결제 정보 유출', 'a'),                       # 업권 낱말·표지 없이 목록 이름만
      self.item(2, '가람 전산망 장애', 'b'),                             # 제목에 표지 없음, subject가 목록 이름
      self.item(3, '가온리치 설계사 정보 유출', 'c'),                    # 보험대리점(GA) → 보험
      self.item(4, '한올 내부 시스템 침해', 'd'),
      self.item(5, '가상보증기금 보증 시스템 장애', 'e'),
      self.item(6, '해담톡 메시지 전송 장애', 'f'),                      # 상위 회사 이름만: 비금융 서비스
      self.item(7, '해담 계정 정보 유출', 'g'),
      self.item(8, '해담페이 결제 오류', 'h'),                           # subject '해담'은 제목의 계열 이름으로 세지 않는다
      self.item(9, '가상우정 택배 운송장 정보 유출', 'i'),               # 우편 사업
      self.item(10, '가상우정예금 인터넷뱅킹 장애', 'j'),
      self.item(11, '가상텔레콤 유심 해킹, 바람·해담뱅크 인증 우려', 'k'),  # 비금융 기관 사건에 금융회사 언급
      self.item(12, '갑카드 누리상품권 결제 장애', 'l'),                 # 비금융 표지는 목록보다 먼저
      # 다른 금융회사 이름·일반 표지의 부수 언급은 상위 회사 이름의 맥락이 아니다
      self.item(13, '해담톡 메시지 전송 장애, 바람 로그인에도 영향', 'n'),
      self.item(14, '해담톡 장애, 은행 앱 로그인도 영향', 'o'),
      # 계열 이름도 제목의 부수 언급일 수 있다
      self.item(15, '해담톡 계정 정보 유출, 해담페이는 영향 없음', 'p'),
      self.item(16, '해담톡 장애, 해담페이 로그인에도 영향', 'q'),
      self.item(17, '해담페이 해외결제 장애', 'r'),                      # subject가 계열사 이름이면 싣는다
    ]), events=manifest(
      ('누리결제', 'https://www.wire-a.example/a'), ('가람중앙은행', 'https://www.wire-a.example/b', 'incident', 'outage'),
      ('가온리치', 'https://www.wire-a.example/c'), ('한올', 'https://www.wire-a.example/d', 'incident', 'breach'),
      ('가상보증기금', 'https://www.wire-a.example/e', 'incident', 'outage'),
      ('해담', 'https://www.wire-a.example/f', 'incident', 'outage'), ('해담', 'https://www.wire-a.example/g'),
      ('해담', 'https://www.wire-a.example/h', 'incident', 'other'), ('가상우정본부', 'https://www.wire-a.example/i'),
      ('가상우정본부', 'https://www.wire-a.example/j', 'incident', 'outage'), ('가상텔레콤', 'https://www.wire-a.example/k'),
      ('갑카드', 'https://www.wire-a.example/l', 'incident', 'outage'),
      ('해담', 'https://www.wire-a.example/n', 'incident', 'breach'), ('해담', 'https://www.wire-a.example/o', 'incident', 'fraud'),
      ('해담', 'https://www.wire-a.example/p', 'incident', 'account_takeover'),
      ('해담', 'https://www.wire-a.example/q', 'incident', 'supply_chain'), ('해담페이', 'https://www.wire-a.example/r', 'incident', 'outage')))
    self.fx.incident_report('2026-11-21_0800', report_md('2026.11.21. 08:02', [
      self.item(1, '누리결제 가맹점 정보 유출', 'm'),                    # manifest 없음(subject 없음): 제목만으로는 싣지 않는다
    ]))
    # 사건 기관이 국내 기관으로 확인한 목록 이름(시험 설정의 domestic_watchlist_names)이라 모두 국내 금융
    published = {
      '누리결제 결제 정보 유출': ('국내 금융', '전자금융·결제'),
      '가람 전산망 장애': ('국내 금융', '은행'),
      '가온리치 설계사 정보 유출': ('국내 금융', '보험'),
      '한올 내부 시스템 침해': ('국내 금융', '가상자산'),
      '가상보증기금 보증 시스템 장애': ('국내 금융', '기타 금융'),
      '해담페이 해외결제 장애': ('국내 금융', '전자금융·결제'),
    }
    outputs, report = self.fx.run()
    self.assertEqual({c['title']: (c['scope'], c['sector']) for c in outputs['incidents.json']['cases']}, published)
    no_sector = '미분류 · 업권 기타(금융권 판정 불가)'

    def no_subject_marker(sector: str) -> str:
      return f'미분류 · 업권 {sector}이나 사건 기관(subject)에 금융회사·당국 표지 없음'

    self.assertEqual({t: d for t, d, _, _ in ScopePolicyTest.scope_items(self, report)}, {
      '해담톡 메시지 전송 장애': no_sector,
      '해담 계정 정보 유출': no_sector,
      '가상우정 택배 운송장 정보 유출': no_sector,
      '가상텔레콤 유심 해킹, 바람·해담뱅크 인증 우려': no_subject_marker('전자금융·결제'),
      '갑카드 누리상품권 결제 장애': '미분류 · 비금융 표지 누리상품권',
      '해담톡 메시지 전송 장애, 바람 로그인에도 영향': no_subject_marker('전자금융·결제'),
      '해담톡 장애, 은행 앱 로그인도 영향': no_subject_marker('은행'),
      '해담톡 계정 정보 유출, 해담페이는 영향 없음': no_subject_marker('전자금융·결제'),
      '해담톡 장애, 해담페이 로그인에도 영향': no_subject_marker('전자금융·결제'),
      '해담페이 결제 오류': no_subject_marker('전자금융·결제'),
      '가상우정예금 인터넷뱅킹 장애': no_subject_marker('기타 금융'),
      '누리결제 가맹점 정보 유출': NO_SUBJECT,
    })
    self.assertEqual(report.counts['watchlist_entries'], len(WATCH))
    self.assertEqual(report.warnings, [])
    watched = {x['title']: x.get('watchlist') for x in report.unclassified_published}
    self.assertEqual(watched['해담페이 해외결제 장애'], '해담페이')
    self.assertEqual(watched['가람 전산망 장애'], '가람중앙은행')
    self.assertIn('전자금융·결제 · 누리결제 결제 정보 유출 (감시 목록: 누리결제) → 국내 금융', ex.summary_text(report))
    # 목록 없이(기존 규칙만) 같은 보고를 판정하면 하나도 싣지 않는다: 위 6건은 목록으로 새로 실린 것이다
    self.fx.watchlist([])
    outputs, _ = self.fx.run()
    self.assertEqual(outputs['incidents.json']['cases'], [])

  def test_sector_chip_prefers_sector_rules_then_maps_list_sector(self):
    rules = self.loaded()
    for subject, title, sector in (
        ('누리결제', '누리결제 서버 침해', '전자금융·결제'),          # 목록 업권
        ('가온리치', '가온리치 설계사 정보 유출', '보험'),            # 보험대리점(GA)
        ('한올', '한올 내부 시스템 침해', '가상자산'),
        ('가상보증기금', '가상보증기금 장애', '기타 금융'),
        ('가람중앙은행', '가람중앙은행 전산 장애', '은행'),          # 업권 규칙('은행')이 먼저(목록은 금융당국·중앙은행 → 기타 금융)
        ('가람저축은행', '가람저축은행 유출', '저축은행'),            # '은행' 행보다 앞의 '저축은행' 행
        ('가상저축은행중앙회', '가상저축은행 교육 사이트(가상에듀 운영) 해킹', '저축은행'),
        ('나래저축은행', 'XY저축은행 웹페이지 공격', '저축은행'),
        ('가람은행', '가람은행 영업지원시스템 비정상 접근', '은행'),
        ('가람은행', '가람은행 자회사 가람저축은행 유출', '저축은행'),  # 둘 다 나오면 앞 행인 저축은행(첫 일치)
        ('수협', '수협 전산 안내', '은행'),                          # 상호금융은 은행
        ('가온리치', '소라핀 제휴 설계사 정보 유출', '보험'),        # subject 쪽 일치가 먼저
        ('가상텔레콤', '가상텔레콤 해킹, 바람 인증 우려', '전자금융·결제'),
        ('해담', '해담톡 장애', '기타'), ('', '', '기타')):
      with self.subTest(subject=subject, title=title):
        self.assertEqual(rules.sector(subject, title), sector)
    # rules.json 매핑표는 목록 업권 11개를 모두 금융 업권으로 옮긴다
    mapped = ex.Rules.load(TEST_RULES)
    self.assertEqual(set(mapped.watch_sector_map), {
      '은행', '증권·선물·자산운용·거래소', '보험', '보험대리점(GA)', '카드·캐피탈·상호금융·신용정보·보증', '전자금융·결제·VAN',
      'PG·VAN·선불·금융 IT', '가상자산', '금융지주·저축은행·협회·정책금융·외국은행 지점', '금융당국·중앙은행·정책금융기관', '금융 인프라'})
    self.assertTrue(set(mapped.watch_sector_map.values()) <= mapped.financial_sectors)
    # 기준 데이터 업권 표기: 저축은행은 저축은행 칩, 은행·상호금융은 은행 칩
    self.assertEqual([mapped.registry_sector(s) for s in ('저축은행', '은행', '상호금융')], ['저축은행', '은행', '은행'])
    self.assertTrue(set(mapped.registry_sector_map.values()) - {'기타'} <= mapped.financial_sectors)
    # 매핑에 없는 목록 업권은 경고하고 기타 금융으로 본다
    report = ex.Report()
    odd = self.loaded([{'name': '가상신탁', 'aliases': [], 'sector': '신탁'}], report)
    self.assertEqual(odd.sector('가상신탁', '가상신탁 장애'), '기타 금융')
    self.assertEqual(len(report.warnings), 1)
    self.assertIn('sector_map에 없어 기타 금융으로 본다: 신탁', report.warnings[0])


# 가상자산 거래소·수탁사 사고·유관기관 주어 시험 목록(가상 기관): WATCH + 유관기관·가상자산 거래소
DECISION_WATCH = [
  *WATCH,
  {'name': '별빛원', 'aliases': [], 'sector': '가상자산'},
  {'name': '가상시장원', 'aliases': [], 'sector': '금융 인프라'},
  {'name': '가상보안원', 'aliases': [], 'sector': '금융당국·중앙은행·정책금융기관'},
  {'name': '가상예금보험공사', 'aliases': [], 'sector': '금융지주·저축은행·협회·정책금융·외국은행 지점'},
  {'name': '나라자산관리공사', 'aliases': ['나캠코'], 'sector': '금융지주·저축은행·협회·정책금융·외국은행 지점'},
  {'name': '가상금융투자협회', 'aliases': [], 'sector': '금융지주·저축은행·협회·정책금융·외국은행 지점'},
  {'name': '가상신용회복위원회', 'aliases': [], 'sector': '금융지주·저축은행·협회·정책금융·외국은행 지점'},
  {'name': '전국가상은행연합회', 'aliases': ['가상은행연합회'], 'sector': '금융지주·저축은행·협회·정책금융·외국은행 지점'},
  {'name': '가상생명보험협회', 'aliases': [], 'sector': '금융지주·저축은행·협회·정책금융·외국은행 지점'},
  {'name': '가상여신금융협회', 'aliases': [], 'sector': '금융지주·저축은행·협회·정책금융·외국은행 지점'},
  {'name': '가상저축은행중앙회', 'aliases': [], 'sector': '카드·캐피탈·상호금융·신용정보·보증'},
]


class ScopeDecisionTest(ExportTestCase):
  """공개 범위 규칙: 가상자산 거래소 사건·수탁사 사고·유관기관 주어 제목과 감시 목록 match 필드(가상 기관)."""

  def setUp(self):
    super().setUp()
    self.fx.watchlist(DECISION_WATCH)
    self.fx.rules_path = rules_file(self.fx.root, synth_scope([e['name'] for e in DECISION_WATCH]))

  def item(self, n: int, title: str, url_id: str) -> str:
    return ScopePolicyTest.item(self, n, title, url_id)

  def judged(self, outputs, report) -> tuple[dict, dict]:
    published = {c['title']: (c['scope'], c['sector']) for c in outputs['incidents.json']['cases']}
    return published, {t: d for t, d, _, _ in ScopePolicyTest.scope_items(self, report)}

  def test_virtual_asset_exchange_events_are_published(self):
    # 가상자산 거래소 사건을 싣고 업권 칩 '가상자산'으로 따로 보인다. 공제·공기업·상품권 비금융 표지는 그대로다.
    self.fx.registry([reg_event('가상토큰', event_type='other', sector='가상자산', verification='공식',
                                title='가상토큰(VTK) 보안사고 정황에 별빛원 VTK 입출금 일시 중단·재개',
                                urls=('https://exchange.example/info/notice/1', 'https://www.wire-a.example/vtk'))])
    self.fx.incident_report('2026-11-27_0800', report_md('2026.11.27. 08:02', [
      self.item(1, '가상토큰(VTK) 해킹 정황에 별빛원 VTK 입출금 중단', 'a'),
      self.item(2, 'VTK 해킹 정황에 거래소 입출금 중단', 'b'),            # subject가 토큰이면 거래소 사건이 아니다
      self.item(3, '해오름공제 홈페이지 비인가 접근', 'c'),
      self.item(4, '가상전력 해킹으로 고객 카드번호 유출', 'd'),
      # 사건 기관이 목록의 가상자산사업자면 제목의 '결제'가 있어도 업권은 가상자산
      self.item(5, '한올, 고객 결제정보 유출', 'e'),
    ]), events=manifest(('별빛원', 'https://www.wire-a.example/a', 'incident', 'outage'), ('가상토큰', 'https://www.wire-a.example/b'),
                        ('해오름공제', 'https://www.wire-a.example/c'), ('가상전력', 'https://www.wire-a.example/d'),
                        ('한올', 'https://www.wire-a.example/e')))
    published, dropped = self.judged(*self.fx.run())
    self.assertEqual(published, {
      '가상토큰(VTK) 보안사고 정황에 별빛원 VTK 입출금 일시 중단·재개': ('국내 금융', '가상자산'),
      # 모니터 단독 사건도 사건 기관이 국내 기관으로 확인한 목록 이름이면 국내 금융
      '가상토큰(VTK) 해킹 정황에 별빛원 VTK 입출금 중단': ('국내 금융', '가상자산'),
      '한올, 고객 결제정보 유출': ('국내 금융', '가상자산'),
    })
    self.assertEqual(dropped, {
      'VTK 해킹 정황에 거래소 입출금 중단': '미분류 · 업권 가상자산이나 사건 기관(subject)에 금융회사·당국 표지 없음',
      '해오름공제 홈페이지 비인가 접근': '미분류 · 비금융 표지 해오름공제',
      '가상전력 해킹으로 고객 카드번호 유출': '미분류 · 비금융 표지 가상전력',
    })

  def test_entrusted_party_incidents_are_published(self):
    # 사건 기관(subject)이 수탁사이고 금융회사는 제목에만 있어도, 금융회사가 수탁 낱말과 위탁 관계로 붙어 나오면
    # (같은 구절 안 앞 세 낱말, 'X, 수탁 …'의 X, '위탁사 X') 싣는다. 수탁사가 비금융 회사여도 금융회사 고객 정보 사고면
    # 싣는다. 다른 구절·멀리 떨어진 금융회사, 부수 언급은 싣지 않고, subject 필수·비금융 표지·맥락 필요 이름 규칙은 그대로다.
    self.fx.incident_report('2026-11-27_0800', report_md('2026.11.27. 08:02', [
      self.item(1, '별빛원 고객상담 수탁사 가상엠 해킹, 상담 정보 유출', 'a'),
      self.item(2, '가상손보, 수탁 보험중개사 해킹으로 과거 피보험자 41명 정보 유출', 'b'),
      self.item(3, '갑카드 위탁 콜센터 해킹, 고객 정보 유출', 'c'),
      self.item(4, '가상쇼핑몰 개인정보 수탁사 해킹, 바람 간편결제 이용자도 영향', 'd'),
      self.item(5, '가상콜센터 해킹, 위탁 고객사에 가상은행 포함', 'e'),
      self.item(6, '해오름공제 수탁사 해킹, 가상은행 연계 정보 유출', 'f'),
      self.item(7, '해담 위탁 대행사 해킹', 'g'),                        # 맥락 필요 이름은 맡긴 쪽으로 세지 않는다
      self.item(8, '가상물류 위탁 배송 정보 유출', 'h'),
      # 위탁 관계가 뒤에 붙은 제목은 싣고, 결제 수단으로 멀리 언급된 금융회사는 맡긴 쪽이 아니다
      self.item(9, '수탁사 가상엠 해킹으로 위탁사 별빛원 고객정보 유출', 'j'),
      self.item(10, '갑카드 결제 도입한 가상쇼핑몰 위탁 배송업체 해킹', 'k'),
      # 뒤쪽 부수 언급·다른 구절의 금융회사는 빼고, 개인정보 처리 위탁은 싣는다
      self.item(11, '가상쇼핑몰 수탁사, 갑카드는 피해 없어', 'l'),
      self.item(12, '갑카드 결제지원, 수탁 배송사 해킹', 'm'),
      self.item(13, '갑카드 개인정보 처리 위탁업체 해킹, 고객정보 유출', 'n'),
    ]), events=manifest(
      ('가상엠', 'https://www.wire-a.example/a', 'incident', 'supply_chain'), ('가상중개', 'https://www.wire-a.example/b'),
      ('가상콜센터', 'https://www.wire-a.example/c'), ('가상쇼핑몰', 'https://www.wire-a.example/d'),
      ('가상콜센터', 'https://www.wire-a.example/e'), ('가상수탁사', 'https://www.wire-a.example/f'),
      ('가상대행사', 'https://www.wire-a.example/g'), ('가상물류', 'https://www.wire-a.example/h'),
      ('가상엠', 'https://www.wire-a.example/j'), ('가상배송사', 'https://www.wire-a.example/k'),
      ('가상배송사', 'https://www.wire-a.example/l'), ('가상배송사', 'https://www.wire-a.example/m'), ('가상처리업체', 'https://www.wire-a.example/n')))
    self.fx.incident_report('2026-11-21_0800', report_md('2026.11.21. 08:02', [
      self.item(1, '갑카드 위탁업체 해킹, 고객 정보 유출', 'i'),         # manifest 없음: subject 필수는 그대로
    ]))
    published, dropped = self.judged(*self.fx.run())
    self.assertEqual(published, {
      '별빛원 고객상담 수탁사 가상엠 해킹, 상담 정보 유출': ('미분류', '가상자산'),
      '가상손보, 수탁 보험중개사 해킹으로 과거 피보험자 41명 정보 유출': ('미분류', '보험'),
      '갑카드 위탁 콜센터 해킹, 고객 정보 유출': ('미분류', '카드'),
      '수탁사 가상엠 해킹으로 위탁사 별빛원 고객정보 유출': ('미분류', '가상자산'),
      '갑카드 개인정보 처리 위탁업체 해킹, 고객정보 유출': ('미분류', '카드'),
    })
    self.assertEqual(dropped, {
      '가상쇼핑몰 개인정보 수탁사 해킹, 바람 간편결제 이용자도 영향':
        '미분류 · 업권 전자금융·결제이나 사건 기관(subject)에 금융회사·당국 표지 없음',
      '가상콜센터 해킹, 위탁 고객사에 가상은행 포함': '미분류 · 업권 은행이나 사건 기관(subject)에 금융회사·당국 표지 없음',
      '해오름공제 수탁사 해킹, 가상은행 연계 정보 유출': '미분류 · 비금융 표지 해오름공제',
      '해담 위탁 대행사 해킹': '미분류 · 업권 기타(금융권 판정 불가)',
      '가상물류 위탁 배송 정보 유출': '미분류 · 업권 기타(금융권 판정 불가)',
      '갑카드 결제 도입한 가상쇼핑몰 위탁 배송업체 해킹':
        '미분류 · 업권 전자금융·결제이나 사건 기관(subject)에 금융회사·당국 표지 없음',
      '가상쇼핑몰 수탁사, 갑카드는 피해 없어': '미분류 · 업권 카드이나 사건 기관(subject)에 금융회사·당국 표지 없음',
      '갑카드 결제지원, 수탁 배송사 해킹': '미분류 · 업권 전자금융·결제이나 사건 기관(subject)에 금융회사·당국 표지 없음',
      '갑카드 위탁업체 해킹, 고객 정보 유출': NO_SUBJECT,
    })
    rules = ex.Rules.load(TEST_RULES)  # 감시 목록 없이도 표지 정규식으로 맡긴 쪽을 본다
    for title in ('가상카드 위탁업체 해킹', '가상카드위탁업체 해킹', '가상카드 상담 위탁', '위탁사 가상카드 고객 정보',
                  '가상카드 개인정보 처리 위탁업체 해킹', '가상카드, 수탁사 해킹', '수탁사 해킹, 위탁사 가상은행 고객 영향'):
      with self.subTest(title=title):
        self.assertTrue(rules.is_entrusted_title(title))
    # 같은 구절 앞 세 낱말 밖, 다른 구절, '위탁사'가 아닌 낱말 뒤는 세지 않는다. 'X, 수탁 …'의 X는 한 낱말일 때만
    # (말머리 '[단독]'이 붙어도 아니다: 금융당국 주어 제목과 같은 엄격함)
    for title in ('[단독] 가상카드, 수탁사 해킹', '가상쇼핑몰 위탁업체 해킹, 가상카드 영향', '가상카드 해킹', '수탁사 해킹, 가상카드 고객 영향',
                  '수탁사 해킹, 위탁 가상은행 고객 영향', '위탁 고객사 가상은행', '가상카드 고객 상담 콜센터 위탁',
                  '가상카드 결제·수탁 배송사 해킹', '가상카드 결제지원, 수탁 배송사', '위탁사, 가상카드 영향 없어', ''):
      with self.subTest(title=title):
        self.assertFalse(rules.is_entrusted_title(title))

  def test_related_agency_title_subjects_are_published(self):
    # 사건 기관(subject)이 없어도 제목 맨 앞 주어가 금융 유관기관(감시 목록의 금융당국·중앙은행·정책금융기관,
    # 금융 인프라 묶음과 다른 묶음의 정책금융기관 이름·별칭)이면 싣는다. 주어 위치 규칙은 금융당국과 같이 엄격하다.
    # 유관기관 주어는 제재·조치(공식 원문만) 판정을 넓히지 않는다: 보도 2건인 시장 기반 기관 장애도 싣는다.
    titles = [
      '가람중앙은행, 전산망 장애로 업무 지연', '가상시장원, 매매체결 시스템 장애', '가상보안원, 홈페이지 접속 장애',
      '가상예금보험공사, 홈페이지 침해 정황', '나캠코, 온라인 공매 접속 장애', '가상우정예금, 인터넷뱅킹 장애',
      '가상우정본부, 가상우정보험 전산 장애', '가상우정본부, 우편 시스템 장애', '가람저축은행, 고객 정보 유출', '날개, 회원 정보 유출',
      '가상쇼핑몰 해킹, 가람중앙은행 조사', '가람중앙은행이 밝힌 전산 장애', '[속보] 가람중앙은행, 전산 장애',
      '가람중앙은행, 해오름공제 시스템 장애',
    ]
    self.fx.incident_report('2026-11-21_0800', report_md('2026.11.21. 08:02', [
      self.item(n, title, f'u{n}') for n, title in enumerate(titles, 1)]))   # manifest 없는 보고(subject 없음)
    outputs, report = self.fx.run()
    published, dropped = self.judged(outputs, report)
    # 범위: 제목 주어가 국내 기관으로 확인한 목록 이름(domestic_watchlist_names)이면 국내 금융
    self.assertEqual(published, {
      '가람중앙은행, 전산망 장애로 업무 지연': ('국내 금융', '은행'),
      '가상시장원, 매매체결 시스템 장애': ('국내 금융', '기타 금융'),
      '가상보안원, 홈페이지 접속 장애': ('국내 금융', '기타 금융'),
      '가상예금보험공사, 홈페이지 침해 정황': ('국내 금융', '보험'),      # 업권 칩은 기존 규칙 그대로(sector_rules '보험')
      '나캠코, 온라인 공매 접속 장애': ('국내 금융', '기타 금융'),
      '가상우정예금, 인터넷뱅킹 장애': ('국내 금융', '기타 금융'),
      '가상우정본부, 가상우정보험 전산 장애': ('국내 금융', '보험'),   # 맥락 필요 이름은 같은 제목에 별칭이 있을 때만
    })
    self.assertTrue(all(len(e['sources']) == 2 for e in self.entries(outputs)))  # 보도 출처도 그대로
    self.assertEqual(dropped, {**{t: NO_SUBJECT for t in titles[7:13]},
                               '가람중앙은행, 해오름공제 시스템 장애': '미분류 · 비금융 표지 해오름공제'})
    # 목록이 없으면 금융당국 주어만(기존 동작)
    self.fx.watchlist_path.unlink()
    published, _ = self.judged(*self.fx.run())
    self.assertEqual(published, {})

  def test_credit_recovery_and_association_title_subjects_are_published(self):
    # 신용회복위원회·금융협회 꼴의 유관기관도 주어다. 공식 이름·목록 별칭과 agency_title_aliases의 약칭을 쓰고,
    # 주어 위치 규칙은 그대로 엄격하다.
    titles = [
      '가상신용회복위원회, 채무조정 상담 시스템 장애', '가복위, 홈페이지 개인정보 노출', '가금투협, 회원사 정보 유출',
      '가생보협회, 보험 정보 시스템 장애', '가여신협회, 카드 정보 조회 장애', '가상은행연합회, 신용정보 시스템 장애',
      '가상저축은행중앙회, 공동 전산망 장애',
      '가상쇼핑몰 해킹, 가상신용회복위원회 조사', '가복위가 밝힌 홈페이지 장애', '[단독] 가금투협, 회원사 정보 유출',
      '가생보협회장, 업계 정보 유출 사과', '가손보협회, 홈페이지 장애',   # 가상손해보험협회는 시험 목록에 없다: 목록에 없으면 쓰지 않는다
    ]
    self.fx.incident_report('2026-11-21_0800', report_md('2026.11.21. 08:02', [
      self.item(n, title, f'u{n}') for n, title in enumerate(titles, 1)]))   # manifest 없는 보고(subject 없음)
    published, dropped = self.judged(*self.fx.run())
    self.assertEqual(set(published), set(titles[:7]))
    self.assertTrue(all(scope == '국내 금융' for scope, _ in published.values()))
    self.assertEqual(dropped, {t: NO_SUBJECT for t in titles[7:]})
    # 유관기관 주어는 제재·조치 판정을 넓히지 않는다(금융당국만)
    rules = ex.Rules(rules_dict(**AGENCY_SCOPE))
    self.assertFalse(rules.is_regulator_title('가금투협, 회원사 점검'))

  def test_agency_aliases_apply_only_to_listed_agencies(self):
    base = rules_dict(**AGENCY_SCOPE)
    scope = base['incident_scope']
    self.assertTrue({ex.watch_key(n) for n in scope['agency_title_aliases']} <= ex.Rules(base).agency_names)
    # 유관기관이 아닌 목록 항목(날개)에 적은 별칭은 쓰지 않는다
    rules = ex.Rules(dict(base, incident_scope=dict(scope, agency_title_aliases={'날개': ['날개앱'], '가상금융투자협회': ['가금투협']})))
    rules.set_watchlist(ex.parse_watchlist({'schema': 'financial-watchlist/1', 'entries': DECISION_WATCH}), ex.Report())
    self.assertTrue(rules.is_agency_title('가금투협, 장애'))
    self.assertFalse(rules.is_agency_title('날개앱, 장애'))
    # 보충 별칭은 제목 주어 판정에만 쓴다. 목록 맞춤(subject·제목 표지)에는 넣지 않는다
    self.assertEqual(rules.watch_hits('가금투협', '가금투협 장애'), ([], []))
    self.assertEqual(rules.scope_exclusion([], '기타 금융', '가금투협', '[단독] 가금투협 홈페이지 정보 유출'),
                     '미분류 · 업권 기타 금융이나 제목에 금융회사·당국 표지 없음')
    self.assertEqual(rules.sector('', '가금투협, 장애'), '기타 금융')   # 주어일 때만 그 기관의 목록 업권
    self.assertEqual(rules.sector('', '가상몰 해킹, 가금투협 조사'), '기타')
    for bad in ([], {'가상금융투자협회': '가금투협'}, {'가상금융투자협회': ['협']}, {'가상금융투자협회': ['']},
                {'가상금융투자협회': ['가금투협'], '가상금융 투자협회': ['한국가상금융투자협회']}):
      with self.subTest(bad=bad), self.assertRaises(ex.RulesError):
        ex.Rules(dict(base, incident_scope=dict(scope, agency_title_aliases=bad)))

  def test_partner_and_outsourced_incidents_are_published(self):
    # 협력업체·협력사·외주도 수탁 낱말이다. 같은 구절 안 금융회사 조건은 그대로다.
    self.fx.incident_report('2026-11-27_0800', report_md('2026.11.27. 08:02', [
      self.item(1, '갑카드 협력업체 해킹, 고객 정보 유출', 'a'),
      self.item(2, '별빛원 외주 개발사 해킹으로 고객정보 유출', 'b'),
      self.item(3, '가상은행, 협력사 랜섬웨어 감염', 'c'),
      self.item(4, '가상쇼핑몰 협력업체 해킹, 갑카드 결제 이용자도 영향', 'd'),
      self.item(5, '가상쇼핑몰 외주 개발사 해킹', 'e'),
      self.item(6, '가상증권 해외주식 정보 노출', 'f'),
    ]), events=manifest(
      ('가상협력업체', 'https://www.wire-a.example/a', 'incident', 'supply_chain'), ('가상개발사', 'https://www.wire-a.example/b'),
      ('가상협력사', 'https://www.wire-a.example/c'), ('가상협력업체', 'https://www.wire-a.example/d'),
      ('가상개발사', 'https://www.wire-a.example/e'), ('가상정보사', 'https://www.wire-a.example/f')))
    published, dropped = self.judged(*self.fx.run())
    self.assertEqual(published, {
      '갑카드 협력업체 해킹, 고객 정보 유출': ('미분류', '카드'),
      '별빛원 외주 개발사 해킹으로 고객정보 유출': ('미분류', '가상자산'),
      '가상은행, 협력사 랜섬웨어 감염': ('미분류', '은행'),
    })
    self.assertEqual(set(dropped), {'가상쇼핑몰 협력업체 해킹, 갑카드 결제 이용자도 영향', '가상쇼핑몰 외주 개발사 해킹',
                                    '가상증권 해외주식 정보 노출'})
    rules = ex.Rules.load(TEST_RULES)
    for title in ('가상카드 협력업체 해킹', '가상카드 협력 업체 해킹', '가상카드 협력사 해킹', '가상카드 협력사의 실수',
                  '가상은행 외주 직원 정보 유출', '가상은행 외주업체 해킹', '(가상은행) 외주사 해킹', '가상은행 외주인력 정보 유출',
                  '가상카드 협력사들의 정보 유출', '가상카드 외주 업체 해킹', '가상카드 외주로 맡긴 시스템 해킹',
                  # 겹친 조사도 된다
                  '가상카드 협력업체에서도 고객정보 유출', '가상카드 협력사에는 영향', '가상카드 외주업체로부터 유출'):
      with self.subTest(title=title):
        self.assertTrue(rules.is_entrusted_title(title))
    # 금융회사가 없거나 다른 구절·뒤쪽이면 아니다. '협력사업'·'협력사항'·'해외주식'·낱말 중간의 협력·외주는 수탁 낱말이 아니다
    for title in ('가상쇼핑몰 협력업체 해킹', '가상물류 외주 개발사 해킹', '가상몰 협력사, 가상카드 영향 없어',
                  '가상카드 결제지원, 외주 배송사 해킹', '가상은행 협력사업 시스템 장애', '가상은행 협력사항 공지',
                  '가상증권 해외주식 장애', '가상은행 상호협력사 해킹', '가상카드 대외주문 장애', '가상카드 금융 협력 강화',
                  # 뒤에 한글이 더 붙은 낱말도 아니다
                  '가상은행 협력사례 소개한 시민단체 해킹', '가상은행 외주화 반대한 시민단체 해킹', '가상은행 외주사업 공고',
                  '가상카드 협력회사 해킹'):
      with self.subTest(title=title):
        self.assertFalse(rules.is_entrusted_title(title))

  def test_agency_title_config_uses_list_bundles_and_policy_names(self):
    rules = ex.Rules(rules_dict(**AGENCY_SCOPE))
    self.assertFalse(rules.is_agency_title('가람중앙은행, 전산 장애'))  # 목록을 붙이기 전에는 늘 아니다
    self.assertTrue(rules.agency_sectors <= set(rules.watch_sector_map))
    self.assertEqual(rules.agency_sectors, {'금융당국·중앙은행·정책금융기관', '금융 인프라'})
    self.assertIn(ex.watch_key('가상예금보험공사'), rules.agency_names)
    rules.set_watchlist(ex.parse_watchlist({'schema': 'financial-watchlist/1', 'entries': DECISION_WATCH}), ex.Report())
    for title, expected in (('가람중앙은행, 장애', True), (' (가상시장원) , 장애', False), ('(가상시장원, 장애', True),
                            ('가상시장원·가상결제원, 점검', True), ('날개, 장애', False), ('가상보증기금, 장애', True),
                            ('금융위, 점검', False), ('가람 중앙은행, 장애', False), ('가람중앙은행 , 장애', True)):
      with self.subTest(title=title):
        self.assertEqual(rules.is_agency_title(title), expected)

  def test_context_names_come_from_watchlist_match_field(self):
    # 맥락 필요 이름은 목록 항목의 match "context"에서 읽는다(이름만, 별칭은 바로 센다).
    self.assertNotIn('needs_context', json.loads(ex.DEFAULTS['rules'].read_text(encoding='utf-8'))['financial_watchlist'])
    parent = {'name': '해담', 'aliases': [], 'sector': '전자금융·결제·VAN'}
    post = {'name': '가상우정본부', 'aliases': ['가상우정예금'], 'sector': '금융당국·중앙은행·정책금융기관', 'match': 'context'}
    self.assertEqual(ex.parse_watchlist({'schema': 'financial-watchlist/1', 'entries': [parent, post]}),
                     [('해담', [], '전자금융·결제·VAN', False), ('가상우정본부', ['가상우정예금'], '금융당국·중앙은행·정책금융기관', True)])
    for entries, counted in (([parent], ['해담']), ([{**parent, 'match': 'context'}], [])):
      with self.subTest(match=entries[0].get('match')):
        rules = WatchlistTest.loaded(self, entries)
        self.assertEqual([n for n, _ in rules.watch_hits('해담', '해담 계정 정보 유출')[0]], counted)
    rules = WatchlistTest.loaded(self, [post])
    self.assertEqual(rules.watch_hits('가상우정예금', '가상우정본부 장애'), ([('가상우정본부', '기타 금융')], []))
    # 모르는 match 값은 뜻을 몰라 형식 오류: 경고 하나만 남기고 목록 없이(기존 규칙만) 판정한다
    with self.assertRaisesRegex(ValueError, 'match'):
      ex.parse_watchlist({'schema': 'financial-watchlist/1', 'entries': [{**parent, 'match': 'exact'}]})
    self.fx.watchlist([{**parent, 'match': 'exact'}])
    _, report = self.fx.run()
    self.assertEqual(len(report.warnings), 1)
    self.assertIn('목록 형식 오류', report.warnings[0])


class AnalysisPolicyTest(ExportTestCase):
  """공개 파일에 레코드가 없는 AI 분석은 공개 JSON에 넣지 않는다. 공개 파일에는
  검토 통과·검토 전·검토 불가 분석이 들어오고, 수정 필요(revise·fail) 판정 분석은 들어오지 않는다."""

  def setUp(self):
    super().setUp()
    self.fx.alert('kev', 'CVE-2099-0001', 'Test Product Auth Bypass', 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001',
                  ['CVE-2099-0001'])
    self.fx.alert('kisa', '7', '같은 CVE 다른 공지', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=7', ['CVE-2099-0001'])
    self.fx.request(1, 'CVE-2099-0001', ANALYSIS_NEW)

  def test_analysis_without_public_record_is_absent_from_public_json(self):
    rules = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    self.assertEqual(rules['ai_analysis']['publish'], 'with_unreviewed')
    self.assertEqual(rules['ai_analysis']['reviewed_path'], '~/newsletter/vuln-monitor/state/public/vuln-analyses.json')
    outputs, report = self.fx.run()
    self.assertEqual([i['analysis'] for i in self.vulns(outputs)], [None, None])
    self.assertEqual(outputs['meta.json']['counts']['analyses'], 0)
    dumped = json.dumps(outputs, ensure_ascii=False)
    for needle in ('한눈에 보기', '1.2.3', 'vendor.example.com', 'unreviewed', 'example-claude-model', 'Codex'):  # 분석 본문·출처·모델
      self.assertNotIn(needle, dumped, needle)
    self.assertEqual(report.excluded['analysis:not_reviewed'], 1)
    self.assertEqual(report.counts['vuln_items_with_analysis'], 0)
    self.assertEqual(report.settings['ai_analysis_publish'], 'with_unreviewed')
    self.assertIn('analysis:not_reviewed: 1 (공개 파일에 기록 없는 AI 분석 비공개(검토 수정 필요 판정 포함))',
                  ex.summary_text(report))
    for data in outputs.values():
      ex.validate_public(data)

  def test_reviewed_analysis_is_published_and_none_policy_publishes_nothing(self):
    self.fx.review('CVE-2099-0001', ANALYSIS_NEW)
    outputs, _ = self.fx.run()
    self.assertEqual([i['analysis']['verification'] for i in self.vulns(outputs)], ['reviewed', 'reviewed'])
    self.assertEqual(outputs['meta.json']['counts']['analyses'], 2)
    rules = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    rules['ai_analysis']['publish'] = 'none'
    custom = self.fx.root / 'rules.json'
    custom.write_text(json.dumps(rules, ensure_ascii=False), encoding='utf-8')
    self.fx.reviewed(raw='{깨진 파일')  # none이면 공개 파일을 읽지 않는다(형식 오류로 실패하지 않음)
    outputs, report = ex.run(self.fx.args('--rules', str(custom)))
    self.assertEqual([i['analysis'] for i in self.vulns(outputs)], [None, None])
    self.assertEqual(report.excluded['analysis:policy_none'], 1)
    self.assertNotIn('analysis_reviewed_records', report.counts)

  def test_unknown_policy_value_fails(self):
    rules = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    for bad in ('all', 'unreviewed', None):
      rules['ai_analysis']['publish'] = bad
      with self.subTest(bad=bad), self.assertRaises(ex.RulesError):
        ex.Rules(rules)
    rules['ai_analysis']['publish'] = 'reviewed_only'
    rules['ai_analysis']['reviewed_path'] = ['a.json']
    with self.assertRaises(ex.RulesError):
      ex.Rules(rules)

  def test_validator_rejects_unreviewed_analysis(self):
    ok = {'verification': 'reviewed', 'reviewer': 'Codex', 'reviewed_at': REVIEWED_AT}
    ex.validate_public({'items': [{'analysis': None}, {'analysis': ok}]})
    for bad in ({'verification': 'unreviewed'}, {'title': 'x'}, 'text', {'verification': 'reviewed'},
                dict(ok, verification='unreviewed'), dict(ok, verification='unable'),
                dict(ok, verification='revise'), dict(ok, verification='fail'), dict(ok, verification=None),
                {'verification': 'unreviewed', 'reviewer': None},  # 검토 전도 두 키를 null로 가져야 한다
                {'verification': 'unable', 'reviewer': None, 'reviewed_at': REVIEWED_AT},
                {k: v for k, v in ok.items() if k != 'reviewer'},
                {k: v for k, v in ok.items() if k != 'reviewed_at'},
                dict(ok, reviewer='Gemini'), dict(ok, reviewer='claude'), dict(ok, reviewer=None),
                dict(ok, reviewed_at='2026.11.20.'), dict(ok, reviewed_at='2026-11-20T10:44:00')):  # 시간대 없음
      with self.subTest(bad=bad), self.assertRaises(ValueError):
        ex.validate_public({'items': [{'analysis': bad}]})

  def test_validator_rejects_internal_fields_in_analysis(self):
    # 내부 정보(경로·요청 번호·해시·Telegram 식별자·판정 원장 필드)가 analysis에 들어오면 거부한다.
    ok = {'target': 'CVE-2099-0001', 'generated_at': FINISHED, 'model': None, 'verification': 'reviewed',
          'reviewer': 'Codex', 'reviewed_at': REVIEWED_AT, 'headline': ['CVE-2099-0001'],
          'sections': [{'title': '대응', 'lines': [{'text': '업데이트', 'level': 0}]}],
          'sources': [{'name': '벤더', 'url': 'https://vendor.example.com/a'}]}
    ex.validate_public({'items': [{'analysis': ok}]})
    section = lambda text: [{'title': '대응', 'lines': [{'text': text, 'level': 0}]}]  # noqa: E731
    for bad in (dict(ok, result_sha256='ab' * 32), dict(ok, request_id=22), dict(ok, request=22),
                dict(ok, result_file='req-22.md'), dict(ok, note='x'), dict(ok, message_id=5),
                dict(ok, risk={'cvss': 9.8}), dict(ok, product='x'), dict(ok, flaw_type='x'), dict(ok, advisory='x'),
                dict(ok, analyzed_at=FINISHED), dict(ok, schema='vuln-analysis-public/1'), dict(ok, reviews=[]),
                dict(ok, sections=section('노트: /Users/someone/AI/vault/CVE.md')),
                dict(ok, sections=section('결과 파일 req-22.md 참고')),
                dict(ok, sections=section('요청 #22 처리')),
                dict(ok, headline=['chat_id 확인']),
                dict(ok, sources=[{'name': '로컬', 'url': 'file:///Users/someone/a.md'}])):
      with self.subTest(bad={k: v for k, v in bad.items() if bad.get(k) != ok.get(k)}), self.assertRaises(ValueError):
        ex.validate_public({'items': [{'analysis': bad}]})
    for bad in ({'items': [{'reviewer': 'Codex'}]}, {'reviewed_at': REVIEWED_AT}, {'cases': [{'reviewer': 'Codex'}]}):
      with self.subTest(scoped=bad), self.assertRaises(ValueError):  # 검토자·검토 일시는 analysis 밖에서 허용하지 않는다
        ex.validate_public(bad)


class ReviewedAnalysisTest(ExportTestCase):
  """vuln-monitor 공개 파일(vuln-analysis-public/1)로 검토 통과를 판정한다.

  같은 대상·같은 분석 완료 시각의 레코드가 있고, result_sha256이 analysis_file()이 고른(발송된) 결과문 strip()의
  SHA-256과 같을 때만 공개한다."""

  def setUp(self):
    super().setUp()
    self.fx.alert('kev', 'CVE-2099-0001', 'Test Product Auth Bypass', 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001',
                  ['CVE-2099-0001', 'CVE-2099-0002'])
    self.fx.request(1, 'CVE-2099-0001', ANALYSIS_NEW + '\n\n')  # 앞뒤 공백은 해시에서 뺀다(strip())

  def analysis(self, outputs):
    return self.vulns(outputs)[0]['analysis']

  def test_hash_match_publishes_reviewed_analysis(self):
    self.fx.review('CVE-2099-0001', ANALYSIS_NEW)
    outputs, report = self.fx.run()
    analysis = self.analysis(outputs)
    self.assertEqual({k: analysis[k] for k in ('target', 'generated_at', 'verification', 'reviewer', 'reviewed_at')},
                     {'target': 'CVE-2099-0001', 'generated_at': FINISHED, 'verification': 'reviewed',
                      'reviewer': 'Codex', 'reviewed_at': REVIEWED_AT})
    self.assertEqual(analysis['sections'][-1], {'title': '확인 필요', 'lines': [
      {'text': '재시작 없이 적용되는지', 'level': 0}, {'text': '벤더 문서에 언급 없음', 'level': 1}]})
    self.assertEqual(analysis['sections'][1]['lines'][1], {'text': '해결: 1.2.3', 'level': 1})
    self.assertEqual(report.counts['analysis_reviewed_records'], 2)
    self.assertEqual(report.counts['analysis_reviewed_unused'], 1)  # 기본 레코드(붙을 공지 없음)
    self.assertEqual(report.counts['analyses_attached'], 1)
    self.assertEqual(report.warnings, [])
    for data in outputs.values():
      ex.validate_public(data)

  def test_hash_mismatch_is_withheld_and_reported(self):
    self.fx.review('CVE-2099-0001', ANALYSIS_NEW.replace('1.2.3 이상', '1.2.4 이상'))  # 검토받은 본문과 발송 본문이 다름
    outputs, report = self.fx.run()
    self.assertIsNone(self.analysis(outputs))
    self.assertEqual(report.excluded['analysis:review_hash_mismatch'], 1)
    self.assertEqual([(x['reason'], x['title'], x['detail']) for x in report.excluded_items],
                     [('review_hash_mismatch', 'CVE-2099-0001', '검토 판정 해시가 발송 결과문·수정본 어느 것과도 다름')])
    self.assertTrue(any('해시가 발송 결과문·수정본과 달라' in w for w in report.warnings))
    self.assertIn('analysis:review_hash_mismatch: 1 (공개 파일 레코드(검토 판정) 해시와 발송 결과문·수정본 불일치)',
                  ex.summary_text(report))
    self.assertEqual(report.counts['analysis_reviewed_unused'], 2)
    self.assertNotIn('1.2.4', json.dumps(outputs, ensure_ascii=False))

  def test_target_or_analyzed_at_mismatch_is_not_reviewed(self):
    other_time = '같은 대상의 검토 기록은 있으나 분석 완료 시각이 다름'
    cases = {  # 해시는 모두 발송 본문과 같다. 대상·분석 시각만 다르다.
      '다른 대상': ('CVE-2099-0002', FINISHED, 'Codex 검토 통과 기록 없음'),
      '다른 분석 시각': ('CVE-2099-0001', '2026-11-20T10:21:00+09:00', other_time),
      '같은 순간 다른 표기': ('CVE-2099-0001', '2026-11-20T01:20:00+00:00', other_time),
    }
    for name, (target, analyzed_at, detail) in cases.items():
      with self.subTest(name):
        self.fx.reviewed([review_record('CVE-2099-9001', 'x'), review_record(target, ANALYSIS_NEW, analyzed_at=analyzed_at)])
        outputs, report = self.fx.run()
        self.assertIsNone(self.analysis(outputs))
        self.assertEqual(report.excluded['analysis:not_reviewed'], 1)
        self.assertEqual([x['detail'] for x in report.excluded_items], [detail])

  def test_unused_counts_only_records_in_final_output(self):
    # 미사용 레코드 수는 최종 공개 JSON 기준이다: 차단 도메인으로 뺀 레코드, 같은 공지의 더 새 분석에 밀린 레코드도 센다.
    self.fx.review('CVE-2099-0001', ANALYSIS_NEW)
    newer = ANALYSIS_NEW.replace('1.2.3 이상', '1.2.6 이상')
    self.fx.request(2, 'CVE-2099-0002', newer)
    self.fx.con.execute("UPDATE requests SET finished_at = '2026-11-21T10:20:00+09:00' WHERE id = 2")
    self.fx.review('CVE-2099-0002', newer, analyzed_at='2026-11-21T10:20:00+09:00')
    self.fx.alert('kisa', '3', '다른 공지', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=3', ['CVE-2099-0003'])
    self.fx.request(3, 'CVE-2099-0003', ANALYSIS_BLOCKED)
    self.fx.review('CVE-2099-0003', ANALYSIS_BLOCKED, sources=[{'name': '참고', 'url': 'https://blocked.example/a'}])
    outputs, report = self.fx.run()
    self.assertEqual(self.analysis(outputs)['target'], 'CVE-2099-0002')  # 같은 공지에는 더 새 분석
    self.assertEqual(report.counts['analyses_attached'], 2)
    self.assertEqual(report.excluded['analysis:blocked_domain'], 1)
    # 기본 레코드(붙을 공지 없음) + CVE-2099-0001(밀림) + CVE-2099-0003(차단) = 3
    self.assertEqual((report.counts['analysis_reviewed_records'], report.counts['analysis_reviewed_unused']), (4, 3))

  def test_lowercase_cve_target_matches(self):
    self.fx.review('cve-2099-0001', ANALYSIS_NEW)
    outputs, _ = self.fx.run()
    self.assertEqual(self.analysis(outputs)['target'], 'CVE-2099-0001')

  def test_hash_is_checked_against_sent_latest_version(self):
    # 다시 보낸 결과문(req-1-v2.md, sent)이 있으면 그 본문의 해시와 맞아야 한다. 첫 판의 판정은 쓰지 않는다.
    resent = ANALYSIS_NEW.replace('1.2.3 이상', '1.2.5 이상')
    (self.fx.output / 'req-1-v2.md').write_text(resent, encoding='utf-8')
    (self.fx.receipts / 'req-1-v2.json').write_text(json.dumps({'status': 'sent'}), encoding='utf-8')
    self.fx.review('CVE-2099-0001', ANALYSIS_NEW)
    outputs, report = self.fx.run()
    self.assertIsNone(self.analysis(outputs))
    self.assertEqual(report.excluded['analysis:review_hash_mismatch'], 1)
    self.fx.reviewed([review_record('CVE-2099-0001', resent)])
    outputs, _ = self.fx.run()
    self.assertEqual(self.analysis(outputs)['verification'], 'reviewed')
    # 다시 보낸 판의 영수증이 sent가 아니면 첫 판(sent)이 기준이다
    (self.fx.receipts / 'req-1-v2.json').write_text(json.dumps({'status': 'needs_review'}), encoding='utf-8')
    outputs, report = self.fx.run()
    self.assertIsNone(self.analysis(outputs))
    self.assertEqual(report.excluded['analysis:review_hash_mismatch'], 1)

  def test_url_target_matches_notice_by_url(self):
    url = 'https://www.boho.or.kr/kr/bbs/view.do?nttId=9'
    self.fx.alert('kisa', '9', 'URL 대상 공지', url, [])
    self.fx.con.execute('INSERT INTO requests VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                        (2, url, 'done', FINISHED, FINISHED, FINISHED, None, None))
    (self.fx.output / 'req-2.md').write_text(ANALYSIS_NEW, encoding='utf-8')
    (self.fx.receipts / 'req-2.json').write_text(json.dumps({'status': 'sent'}), encoding='utf-8')
    self.fx.review(url, ANALYSIS_NEW)
    outputs, _ = self.fx.run()
    by_title = {v['title']: v['analysis'] for v in self.vulns(outputs)}
    self.assertEqual(by_title['URL 대상 공지']['target'], url)
    self.assertEqual(by_title['URL 대상 공지']['headline'][0], 'ADV-2026-01')

  def test_missing_file_warns_and_publishes_nothing(self):
    self.fx.reviewed_path.unlink()
    outputs, report = self.fx.run()
    self.assertIsNone(self.analysis(outputs))
    self.assertEqual(report.counts['analysis_reviewed_file_missing'], 1)
    self.assertEqual(report.excluded['analysis:not_reviewed'], 1)
    self.assertEqual(report.warnings, ['Codex 검토 통과 AI 분석 파일이 없어 AI 분석을 싣지 않는다: vuln-analyses.json'])
    self.assertEqual(ex.main([str(a) for a in self._argv()]), 0)

  def test_empty_items_warns_and_publishes_nothing(self):
    self.fx.reviewed([])
    outputs, report = self.fx.run()
    self.assertIsNone(self.analysis(outputs))
    self.assertEqual(report.counts['analysis_reviewed_records'], 0)
    self.assertEqual(report.warnings, ['Codex 검토 통과 AI 분석 파일에 항목이 없어 AI 분석을 싣지 않는다: vuln-analyses.json'])
    self.assertEqual(ex.main([str(a) for a in self._argv()]), 0)

  def test_file_is_checked_even_without_requests_table(self):
    # 검토 통과 분석 파일은 취약점 DB 구조와 관계없이 검사한다(요청 표가 없어도 형식 오류는 실패).
    self.fx.con.execute('DROP TABLE requests')
    self.fx.reviewed(raw=json.dumps({'schema': 'vuln-analysis-public/9', 'generated_at': FINISHED, 'items': []}))
    self.assertEqual(ex.main([str(a) for a in self._argv()]), 2)
    self.fx.reviewed_path.unlink()
    outputs, report = self.fx.run()
    self.assertEqual(report.counts['analysis_reviewed_file_missing'], 1)
    self.assertEqual(outputs['meta.json']['counts']['analyses'], 0)

  def test_configured_path_is_used_without_option(self):
    rules = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    rules['ai_analysis']['reviewed_path'] = str(self.fx.reviewed_path)
    custom = self.fx.root / 'rules.json'
    custom.write_text(json.dumps(rules, ensure_ascii=False), encoding='utf-8')
    self.fx.review('CVE-2099-0001', ANALYSIS_NEW)
    argv = [a for a in self._argv() if a not in ('--reviewed-analyses', self.fx.reviewed_path)]
    outputs, _ = ex.run(ex.parse_args([str(a) for a in argv] + ['--rules', str(custom)]))
    self.assertEqual(self.analysis(outputs)['verification'], 'reviewed')

  def test_malformed_file_fails_without_writing(self):
    good = review_record('CVE-2099-0001', ANALYSIS_NEW)
    top = {'schema': 'vuln-analysis-public/1', 'generated_at': '2026-11-20T10:45:00+09:00', 'items': [good]}
    self.assertEqual(ex.parse_reviewed(top), [good])  # 아래 사례는 이 정상 파일에서 한 군데만 바꾼 것이다
    risk = good['risk']
    broken = {
      'JSON 아님': '{"schema": ',
      '최상위 목록': json.dumps([good]),
      '모르는 schema': json.dumps(dict(top, schema='vuln-analysis-public/2')),
      'schema 없음': json.dumps({k: v for k, v in top.items() if k != 'schema'}),
      'items 없음': json.dumps({'schema': 'vuln-analysis-public/1'}),
      'items 객체': json.dumps(dict(top, items={'a': good})),
      '최상위 키 추가': json.dumps(dict(top, owner='x')),
      'generated_at 없음': json.dumps({k: v for k, v in top.items() if k != 'generated_at'}),
      'generated_at null': json.dumps(dict(top, generated_at=None)),
      'generated_at 형식': json.dumps(dict(top, generated_at='2026.11.20.')),
      'risk null': json.dumps(dict(top, items=[dict(good, risk=None)])),
      'risk 키 빠짐': json.dumps(dict(top, items=[dict(good, risk={k: v for k, v in risk.items() if k != 'epss'})])),
      'risk cvss 목록': json.dumps(dict(top, items=[dict(good, risk=dict(risk, cvss=[]))])),
      'risk cvss 범위': json.dumps(dict(top, items=[dict(good, risk=dict(risk, cvss=11.0))])),
      'risk epss 퍼센트': json.dumps(dict(top, items=[dict(good, risk=dict(risk, epss=45.2))])),
      'risk kev 문자열': json.dumps(dict(top, items=[dict(good, risk=dict(risk, kev='등재'))])),
      'risk 조치기한 형식': json.dumps(dict(top, items=[dict(good, risk=dict(risk, kev_due_date='12월 11일'))]),
                                 ensure_ascii=False),
      'risk 기관 등급 문자열': json.dumps(dict(top, items=[dict(good, risk=dict(risk, agency_ratings='Critical'))])),
      'risk 기관 등급 null': json.dumps(dict(top, items=[dict(good, risk=dict(risk, agency_ratings=None))])),
      'risk cvss 큰 정수': json.dumps(dict(top, items=[dict(good, risk=dict(risk, cvss=10 ** 400))])),  # float 변환 넘침
      'risk epss NaN': json.dumps(dict(top, items=[dict(good, risk=dict(risk, epss=float('nan')))])),
      '깊은 중첩': '[' * 100000 + ']' * 100000,
      '레코드 schema': json.dumps(dict(top, items=[dict(good, schema='vuln-analysis-public/0')])),
      '빠진 키': json.dumps(dict(top, items=[{k: v for k, v in good.items() if k != 'result_sha256'}])),
      '요청 번호 키': json.dumps(dict(top, items=[dict(good, request_id=22)])),
      '결과 파일 키': json.dumps(dict(top, items=[dict(good, result_file='req-22.md')])),
      '수정본 파일 키': json.dumps(dict(top, items=[dict(good, revision_file='x.md')])),  # 선택 키는 revised_at·changes_since만
      '변경 안 내부 경로': json.dumps(dict(top, items=[dict(good, changes_since=[dict(CHANGE_KEV, before='/Users/a/x')])])),
      '변경 안 요청 번호': json.dumps(dict(top, items=[dict(good, changes_since=[dict(CHANGE_EPSS, after='req-23 참고')])]),
                                ensure_ascii=False),
      '해시 형식': json.dumps(dict(top, items=[dict(good, result_sha256='AB' * 32)])),
      '검토자': json.dumps(dict(top, items=[dict(good, reviewer='codex')])),
      '검토 일시': json.dumps(dict(top, items=[dict(good, reviewed_at='2026-11-20 10:44')])),
      '분석 시각 시간대 없음': json.dumps(dict(top, items=[dict(good, analyzed_at='2026-11-20T10:20:00')])),
      '대상 공백': json.dumps(dict(top, items=[dict(good, target=' CVE-2099-0001')])),
      '제목 4줄': json.dumps(dict(top, items=[dict(good, headline=['a', 'b', 'c', 'd'])])),
      '수준 2': json.dumps(dict(top, items=[dict(good, open_questions=[{'text': 'x', 'level': 2}])])),
      '수준 bool': json.dumps(dict(top, items=[dict(good, response=[{'text': 'x', 'level': True}])])),
      '줄 키 추가': json.dumps(dict(top, items=[dict(good, cause=[{'text': 'x', 'level': 0, 'note': 'y'}])])),
      '출처 http 아님': json.dumps(dict(top, items=[dict(good, sources=[{'name': 'x', 'url': 'ftp://a.example/x'}])])),
      'risk 키 추가': json.dumps(dict(top, items=[dict(good, risk=dict(good['risk'], telegram=1))])),
      '내부 경로': json.dumps(dict(top, items=[dict(good, cause=lines('/Users/someone/AI/newsletter/x.md'))]),
                          ensure_ascii=False),
      '요청 번호 값': json.dumps(dict(top, items=[dict(good, impact=lines('req-22 결과 참고'))]), ensure_ascii=False),
      '봇 토큰': json.dumps(dict(top, items=[dict(good, summary=lines('1234567890:' + 'A' * 35))])),
    }
    for name, raw in broken.items():
      with self.subTest(name):
        self.fx.reviewed(raw=raw)
        with self.assertRaises(ex.ReviewedFormatError):
          self.fx.run()
        self.assertEqual(ex.main([str(a) for a in self._argv()]), 2)
        self.assertFalse((self.fx.site / 'data').exists())

  def _argv(self):
    fx = self.fx
    fx.con.commit()
    return ['--vuln-db', fx.db, '--vuln-output', fx.output, '--vuln-receipts', fx.receipts,
            '--incident-dir', fx.incident, '--note-root', fx.note_root, '--out-dir', fx.site / 'data',
            '--report', fx.site / 'reports' / 'r.json', '--protected', fx.root / 'newsletter',
            '--registry', fx.registry_path, '--reviewed-analyses', fx.reviewed_path,
            '--watchlist', fx.watchlist_path]


class UnreviewedAnalysisTest(ExportTestCase):
  """검토 전·검토 불가 분석 공개.

  공개 파일 레코드의 선택 키 review_status(passed·unreviewed·unable, 없으면 passed)를 공개 analysis verification
  (reviewed·unreviewed·unable)으로 옮긴다. 검토 전·검토 불가는 검토자·검토 일시를 싣지 않는다(null). 대상·분석 시각·
  결과문 해시 대조는 검토 상태와 관계없이 같다. 검토 정보가 없는 것은 정상 상태라 경고를 내지 않는다."""

  def setUp(self):
    super().setUp()
    self.fx.alert('kev', 'CVE-2099-0001', 'Test Product Auth Bypass', 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001',
                  ['CVE-2099-0001'])
    self.fx.request(1, 'CVE-2099-0001', ANALYSIS_NEW)

  def analysis(self, outputs):
    return self.vulns(outputs)[0]['analysis']

  def custom_rules(self, policy: str) -> str:
    rules = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    rules['ai_analysis']['publish'] = policy
    path = self.fx.root / f'rules-{policy}.json'
    path.write_text(json.dumps(rules, ensure_ascii=False), encoding='utf-8')
    return str(path)

  def test_missing_status_key_is_passed(self):
    record = self.fx.review('CVE-2099-0001', ANALYSIS_NEW)
    self.assertNotIn('review_status', record)
    outputs, report = self.fx.run()
    self.assertEqual({k: self.analysis(outputs)[k] for k in ('verification', 'reviewer', 'reviewed_at')},
                     {'verification': 'reviewed', 'reviewer': 'Codex', 'reviewed_at': REVIEWED_AT})
    self.assertEqual(report.counts['analyses_attached_unreviewed'], 0)
    self.fx.reviewed([review_record('CVE-2099-0001', ANALYSIS_NEW, review_status='passed')])  # 명시해도 같다
    outputs, _ = self.fx.run()
    self.assertEqual(self.analysis(outputs)['verification'], 'reviewed')

  def test_unreviewed_and_unable_are_published_without_reviewer_or_warning(self):
    # vuln-monitor가 검토자·검토 일시를 null로 주든(검토 기록 없음) 값으로 주든 공개 analysis에는 null로 싣는다
    for status in ('unreviewed', 'unable'):
      for reviewer, reviewed_at in ((None, None), ('Codex', REVIEWED_AT)):
        with self.subTest(status=status, reviewer=reviewer):
          self.fx.reviewed([review_record('CVE-2099-0001', ANALYSIS_NEW, review_status=status, reviewer=reviewer,
                                          reviewed_at=reviewed_at)])
          outputs, report = self.fx.run()
          analysis = self.analysis(outputs)
          self.assertEqual({k: analysis[k] for k in ('verification', 'reviewer', 'reviewed_at')},
                           {'verification': status, 'reviewer': None, 'reviewed_at': None})
          self.assertEqual(analysis['sections'][0]['title'], '한눈에 보기')
          self.assertEqual(outputs['meta.json']['counts']['analyses'], 1)
          self.assertEqual((report.counts['analyses_attached'], report.counts['analyses_attached_unreviewed']), (1, 1))
          self.assertEqual(report.warnings, [])  # 경고가 없다
          self.assertEqual(dict(report.excluded), {})
          self.assertNotIn('Codex', json.dumps(outputs['vulns.json'], ensure_ascii=False))
          for data in outputs.values():
            ex.validate_public(data)

  def test_reviewed_only_policy_withholds_unreviewed_without_warning(self):
    # reviewed_only면 통과가 아닌 레코드를 읽을 때 뺀다. 실리지 않을 레코드의 해시 불일치도 경고(live 차단)를 내지 않는다
    rules = self.custom_rules('reviewed_only')
    other = ANALYSIS_NEW.replace('1.2.3 이상', '1.2.4 이상')
    for body in (ANALYSIS_NEW, other):
      with self.subTest(hash_matches=body == ANALYSIS_NEW):
        self.fx.reviewed([review_record('CVE-2099-0001', body, review_status='unable', reviewer=None, reviewed_at=None)])
        outputs, report = ex.run(self.fx.args('--rules', rules))
        self.assertIsNone(self.analysis(outputs))
        self.assertEqual(dict(report.excluded), {'analysis:not_reviewed': 1})
        self.assertEqual((report.counts['analysis_reviewed_records'],
                          report.counts['analysis_reviewed_withheld_by_policy']), (1, 1))
        self.assertEqual(report.warnings, [])
    self.fx.reviewed([review_record('CVE-2099-0001', ANALYSIS_NEW)])  # 통과분은 reviewed_only에서도 싣는다
    outputs, report = ex.run(self.fx.args('--rules', rules))
    self.assertEqual(self.analysis(outputs)['verification'], 'reviewed')
    self.assertEqual(report.counts['analysis_reviewed_withheld_by_policy'], 0)

  def test_passed_record_wins_over_same_hash_unreviewed_record(self):
    # 같은 분석(대상·분석 시각·해시)의 레코드가 검토 전·통과로 둘 다 있으면 파일 순서와 관계없이 통과를 쓴다
    unreviewed = review_record('CVE-2099-0001', ANALYSIS_NEW, review_status='unreviewed', reviewer=None, reviewed_at=None)
    passed = review_record('CVE-2099-0001', ANALYSIS_NEW)
    for items in ([unreviewed, passed], [passed, unreviewed]):
      with self.subTest(first=items[0].get('review_status', 'passed')):
        self.fx.reviewed(items)
        outputs, _ = self.fx.run()
        self.assertEqual(self.analysis(outputs)['verification'], 'reviewed')

  def test_hash_and_time_checks_apply_to_unreviewed(self):
    other = ANALYSIS_NEW.replace('1.2.3 이상', '1.2.4 이상')
    self.fx.reviewed([review_record('CVE-2099-0001', other, review_status='unreviewed', reviewer=None, reviewed_at=None)])
    outputs, report = self.fx.run()
    self.assertIsNone(self.analysis(outputs))
    self.assertEqual(report.excluded['analysis:review_hash_mismatch'], 1)
    self.assertNotIn('1.2.4', json.dumps(outputs, ensure_ascii=False))
    self.fx.reviewed([review_record('CVE-2099-0001', ANALYSIS_NEW, analyzed_at='2026-11-20T10:21:00+09:00',
                                    review_status='unreviewed', reviewer=None, reviewed_at=None)])
    outputs, report = self.fx.run()
    self.assertIsNone(self.analysis(outputs))
    self.assertEqual(report.excluded['analysis:not_reviewed'], 1)

  def test_bad_status_or_review_fields_fail_without_writing(self):
    good = review_record('CVE-2099-0001', ANALYSIS_NEW)
    top = {'schema': 'vuln-analysis-public/1', 'generated_at': '2026-11-20T10:45:00+09:00'}
    broken = {
      '수정 필요 판정 revise': dict(good, review_status='revise'),  # vuln-monitor가 걸러야 하는 판정이 들어오면 실패
      '불합격 fail': dict(good, review_status='fail'),
      '대기 pending': dict(good, review_status='pending'),
      '대문자': dict(good, review_status='Unreviewed'),
      'null': dict(good, review_status=None),
      '불리언': dict(good, review_status=True),
      '통과인데 검토자 null': dict(good, review_status='passed', reviewer=None),
      '키 없음(통과)인데 검토 일시 null': dict(good, reviewed_at=None),
      '검토 전 검토자 다른 값': dict(good, review_status='unreviewed', reviewer='Gemini', reviewed_at=None),
      '검토 불가 검토 일시 형식': dict(good, review_status='unable', reviewer=None, reviewed_at='2026.11.20.'),
      '검토 전 검토자 키 없음': {k: v for k, v in dict(good, review_status='unreviewed').items() if k != 'reviewer'},
      # 결과문 해시는 검토 여부와 관계없이 '레코드 문장 = 보낸 결과문·수정본' 결속이다
      '검토 전 해시 null': dict(good, review_status='unreviewed', reviewer=None, reviewed_at=None, result_sha256=None),
      '검토 불가 해시 없음': {k: v for k, v in dict(good, review_status='unable').items() if k != 'result_sha256'},
    }
    for name, record in broken.items():
      with self.subTest(name):
        self.fx.reviewed(raw=json.dumps(dict(top, items=[record]), ensure_ascii=False))
        with self.assertRaises(ex.ReviewedFormatError):
          self.fx.run()
        self.assertFalse((self.fx.site / 'data').exists())


class ReviewModelTest(ExportTestCase):
  """Claude 독립 검토 통과 공개와 실제 판정 모델(review_model) 표시.

  passed 레코드의 검토자는 Codex·Claude, review_model은 실제 판정 모델 1~80자(이전 Codex 통과는 없거나 null 허용).
  passed가 아니면 review_model은 없거나 null이고 공개 analysis에는 null로 싣는다. 대상·분석 시각·해시 대조는 그대로다."""

  def setUp(self):
    super().setUp()
    self.fx.alert('kev', 'CVE-2099-0001', 'Test Product Auth Bypass', 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001',
                  ['CVE-2099-0001'])
    self.fx.request(1, 'CVE-2099-0001', ANALYSIS_NEW)

  def review_fields(self, outputs):
    analysis = self.vulns(outputs)[0]['analysis']
    return analysis and {k: analysis[k] for k in ('verification', 'reviewer', 'review_model', 'reviewed_at')}

  def test_passed_records_publish_reviewer_and_model(self):
    cases = {
      '이전 Codex(키 없음)': ({}, ('Codex', None)),
      '이전 Codex(null)': ({'review_model': None}, ('Codex', None)),
      'Codex + 모델': ({'review_model': 'example-codex-model'}, ('Codex', 'example-codex-model')),
      'Claude + 모델': ({'reviewer': 'Claude', 'review_model': 'example-claude-model'}, ('Claude', 'example-claude-model')),
      'Claude + 앞뒤 공백 모델': ({'reviewer': 'Claude', 'review_model': ' example-claude-model '}, ('Claude', 'example-claude-model')),
      'DeepSeek + 모델': ({'reviewer': 'DeepSeek', 'review_model': 'example/deepseek-model'},
                          ('DeepSeek', 'example/deepseek-model')),
      'Claude + 80자 모델': ({'reviewer': 'Claude', 'review_model': 'm' * 80}, ('Claude', 'm' * 80)),
    }
    for name, (overrides, (reviewer, model)) in cases.items():
      with self.subTest(name):
        self.fx.reviewed([review_record('CVE-2099-0001', ANALYSIS_NEW, **overrides)])
        outputs, report = self.fx.run()
        self.assertEqual(self.review_fields(outputs), {'verification': 'reviewed', 'reviewer': reviewer,
                                                       'review_model': model, 'reviewed_at': REVIEWED_AT})
        self.assertEqual(report.warnings, [])
        for data in outputs.values():
          ex.validate_public(data)

  def test_non_passed_records_publish_without_review_model(self):
    for status in ('unreviewed', 'unable'):
      for overrides in ({}, {'review_model': None}):
        with self.subTest(status=status, key=bool(overrides)):
          self.fx.reviewed([review_record('CVE-2099-0001', ANALYSIS_NEW, review_status=status, reviewer=None,
                                          reviewed_at=None, **overrides)])
          outputs, report = self.fx.run()
          self.assertEqual(self.review_fields(outputs), {'verification': status, 'reviewer': None,
                                                         'review_model': None, 'reviewed_at': None})
          self.assertEqual(report.warnings, [])
          for data in outputs.values():
            ex.validate_public(data)

  def test_claude_passed_keeps_hash_and_selection_rules(self):
    claude = {'reviewer': 'Claude', 'review_model': 'example-claude-model'}
    other = ANALYSIS_NEW.replace('1.2.3 이상', '1.2.4 이상')
    self.fx.reviewed([review_record('CVE-2099-0001', other, **claude)])  # 다른 판의 해시
    outputs, report = self.fx.run()
    self.assertIsNone(self.vulns(outputs)[0]['analysis'])
    self.assertEqual(report.excluded['analysis:review_hash_mismatch'], 1)
    self.assertIn('해시가 발송 결과문·수정본과 달라 AI 분석 제외', ' '.join(report.warnings))
    unreviewed = review_record('CVE-2099-0001', ANALYSIS_NEW, review_status='unreviewed', reviewer=None,
                               reviewed_at=None, review_model=None)
    for items in ([unreviewed, review_record('CVE-2099-0001', ANALYSIS_NEW, **claude)],
                  [review_record('CVE-2099-0001', ANALYSIS_NEW, **claude), unreviewed]):
      with self.subTest(first=items[0].get('review_status', 'passed')):
        self.fx.reviewed(items)
        outputs, _ = self.fx.run()
        self.assertEqual(self.review_fields(outputs)['reviewer'], 'Claude')

  def test_bad_reviewer_or_review_model_fail_without_writing(self):
    good = review_record('CVE-2099-0001', ANALYSIS_NEW)
    claude = dict(good, reviewer='Claude', review_model='example-claude-model')
    top = {'schema': 'vuln-analysis-public/1', 'generated_at': '2026-11-20T10:45:00+09:00'}
    broken = {
      '모르는 검토자': dict(good, reviewer='Gemini', review_model='gemini-x'),
      '소문자 검토자': dict(claude, reviewer='claude'),
      'Claude 모델 키 없음': {k: v for k, v in claude.items() if k != 'review_model'},
      'Claude 모델 null': dict(claude, review_model=None),
      '빈 모델': dict(claude, review_model=''),
      '공백만 모델': dict(claude, review_model='   '),
      '81자 모델': dict(claude, review_model='m' * 81),
      '줄바꿈 모델': dict(claude, review_model='claude\nopus'),
      '숫자 모델': dict(good, review_model=5),
      '목록 모델': dict(good, review_model=['example-codex-model']),
      '검토 전 모델': dict(good, review_status='unreviewed', reviewer=None, reviewed_at=None, review_model='example-codex-model'),
      '검토 불가 모델': dict(good, review_status='unable', reviewer=None, reviewed_at=None, review_model='example-claude-model'),
      '검토 전 빈 모델': dict(good, review_status='unreviewed', reviewer=None, reviewed_at=None, review_model=''),
      'Claude 통과 검토 일시 null': dict(claude, reviewed_at=None),
      '모델 안 내부 흔적': dict(claude, review_model='req-22 판정 모델'),
    }
    for name, record in broken.items():
      with self.subTest(name):
        self.fx.reviewed(raw=json.dumps(dict(top, items=[record]), ensure_ascii=False))
        with self.assertRaises(ex.ReviewedFormatError):
          self.fx.run()
        self.assertFalse((self.fx.site / 'data').exists())

  def test_validator_checks_review_model(self):
    ok = {'verification': 'reviewed', 'reviewer': 'Codex', 'reviewed_at': REVIEWED_AT}
    for good in (ok, dict(ok, review_model=None), dict(ok, review_model='example-codex-model'),
                 dict(ok, reviewer='Claude', review_model='example-claude-model'),
                 dict(ok, reviewer='DeepSeek', review_model='example/deepseek-model'),
                 {'verification': 'unreviewed', 'reviewer': None, 'reviewed_at': None},
                 {'verification': 'unable', 'reviewer': None, 'reviewed_at': None, 'review_model': None}):
      with self.subTest(good=good):
        ex.validate_public({'items': [{'analysis': good}]})
    for bad in (dict(ok, reviewer='Claude'), dict(ok, reviewer='Claude', review_model=None), dict(ok, reviewer='DeepSeek'),
                dict(ok, review_model=''), dict(ok, review_model=' example-codex-model'), dict(ok, review_model='m' * 81),
                dict(ok, review_model='a\tb'), dict(ok, review_model=1),
                {'verification': 'unreviewed', 'reviewer': None, 'reviewed_at': None, 'review_model': 'example-codex-model'},
                {'verification': 'unable', 'reviewer': None, 'reviewed_at': None, 'review_model': ''}):
      with self.subTest(bad=bad), self.assertRaises(ValueError):
        ex.validate_public({'items': [{'analysis': bad}]})
    for bad in ({'items': [{'review_model': 'example-codex-model'}]}, {'review_model': 'x'}):
      with self.subTest(scoped=bad), self.assertRaises(ValueError):  # analysis 밖에서는 허용하지 않는다
        ex.validate_public(bad)


class RevisedAnalysisTest(ExportTestCase):
  """수정본 공개와 선택 키 revised_at·changes_since.

  vuln-monitor는 검토 불합격·중대 변경 뒤 고친 판을 output/req-<id>-r<n>.md로 남기고(보내지 않음), 통과하면 공개 레코드의
  result_sha256을 그 수정본 본문 해시로 바꾼다(analyzed_at은 원래 분석 완료 시각 그대로)."""

  def setUp(self):
    super().setUp()
    self.fx.alert('kev', 'CVE-2099-0001', 'Test Product Auth Bypass', 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001',
                  ['CVE-2099-0001'])
    self.fx.request(1, 'CVE-2099-0001', ANALYSIS_NEW)

  def revision(self, name: str = 'req-1-r1.md', body: str = ANALYSIS_REVISED) -> Path:
    path = self.fx.output / name
    path.write_text(body, encoding='utf-8')
    return path

  def analysis(self, outputs):
    return self.vulns(outputs)[0]['analysis']

  def test_revision_record_is_published_with_change_notice(self):
    self.revision()
    self.fx.review('CVE-2099-0001', ANALYSIS_REVISED, revised_at=REVISED_AT,
                   changes_since=[CHANGE_KEV, CHANGE_BAND, CHANGE_SCORE, dict(CHANGE_EPSS, before=' 45.20% ')],
                   summary=lines('조치: 1.2.3 이상 (1.2.2-hotfix 포함 여부는 벤더 확인)'))
    outputs, report = self.fx.run()
    analysis = self.analysis(outputs)
    self.assertEqual((analysis['generated_at'], analysis['revised_at']), (FINISHED, REVISED_AT))
    self.assertEqual(analysis['changes_since'], [CHANGE_KEV, CHANGE_BAND, CHANGE_SCORE, CHANGE_EPSS])  # 앞뒤 공백만 정리
    self.assertIn('1.2.2-hotfix', analysis['sections'][0]['lines'][0]['text'])
    self.assertEqual(set(analysis), ex.ANALYSIS_KEYS)
    self.assertEqual((report.counts['analyses_attached'], report.counts['analyses_attached_revised']), (1, 1))
    self.assertEqual(report.warnings, [])
    for data in outputs.values():
      ex.validate_public(data)
    self.assertEqual(ex.main([str(a) for a in self._argv()]), 0)
    saved = json.loads((self.fx.site / 'data' / 'vulns.json').read_text(encoding='utf-8'))
    self.assertEqual(saved['items'][0]['analysis']['changes_since'][0]['kind'], 'kev_added')

  def test_sent_version_still_matches_when_revision_exists(self):
    # 수정본이 있어도 레코드가 보낸 판 해시면 보낸 판으로 본다(수정 시각 없음). 같은 본문의 수정본도 보낸 판으로 본다.
    self.revision()
    self.revision('req-1-r2.md', ANALYSIS_NEW + '\n')
    self.fx.review('CVE-2099-0001', ANALYSIS_NEW, revised_at=None, changes_since=[])
    outputs, report = self.fx.run()
    self.assertEqual((self.analysis(outputs)['revised_at'], self.analysis(outputs)['changes_since']), (None, []))
    self.assertEqual(report.counts['analyses_attached_revised'], 0)

  def test_revision_hash_mismatch_is_withheld(self):
    self.revision()  # 파일은 있지만 검토받은 수정본과 본문이 다르다(검토 뒤 고침)
    self.fx.review('CVE-2099-0001', ANALYSIS_REVISED.replace('벤더 확인', '벤더 문의'), revised_at=REVISED_AT)
    outputs, report = self.fx.run()
    self.assertIsNone(self.analysis(outputs))
    self.assertEqual(report.excluded['analysis:review_hash_mismatch'], 1)
    self.assertNotIn('벤더 문의', json.dumps(outputs, ensure_ascii=False))

  def test_revision_requires_sent_original(self):
    # 보낸 판(영수증 sent)이 없으면 수정본만으로는 싣지 않는다(지금처럼 output_missing_or_unsent).
    self.revision()
    (self.fx.receipts / 'req-1.json').write_text(json.dumps({'status': 'needs_review'}), encoding='utf-8')
    self.fx.review('CVE-2099-0001', ANALYSIS_REVISED, revised_at=REVISED_AT)
    outputs, report = self.fx.run()
    self.assertIsNone(self.analysis(outputs))
    self.assertEqual(report.excluded['analysis:output_missing_or_unsent'], 1)

  def test_only_revision_file_names_of_the_request_are_used(self):
    # 이름 꼴이 다르거나(0으로 시작·다른 접미사·다른 요청), 하위 폴더, 심볼릭 링크는 수정본으로 보지 않는다.
    outside = self.fx.root / 'outside.md'
    outside.write_text(ANALYSIS_REVISED, encoding='utf-8')
    for name in ('req-1-r01.md', 'req-1-rev1.md', 'req-1-r1.md.bak', 'req-1-r1.txt', 'req-11-r1.md', 'req-1-r1-x.md',
                 'req-1-v1.md', 'req-01-r1.md', 'xreq-1-r1.md'):
      self.revision(name)
    (self.fx.output / 'sub').mkdir()
    (self.fx.output / 'sub' / 'req-1-r1.md').write_text(ANALYSIS_REVISED, encoding='utf-8')
    (self.fx.output / 'req-1-r3.md').symlink_to(outside)
    (self.fx.output / 'req-1-r4.md').mkdir()  # 폴더
    self.assertEqual(ex.revision_files(self.fx.output, 1), [])
    self.fx.review('CVE-2099-0001', ANALYSIS_REVISED, revised_at=REVISED_AT)
    outputs, report = self.fx.run()
    self.assertIsNone(self.analysis(outputs))
    self.assertEqual(report.excluded['analysis:review_hash_mismatch'], 1)
    good = self.revision('req-1-r12.md')
    self.assertEqual(ex.revision_files(self.fx.output, 1), [good])
    self.assertEqual(self.analysis(self.fx.run()[0])['revised_at'], REVISED_AT)

  def test_optional_keys_absent_or_present_both_publish(self):
    for name, extra in {'없음': {}, 'revised_at만': {'revised_at': None}, 'changes_since만': {'changes_since': [CHANGE_EPSS]},
                        'KEV 등재일 미수신': {'changes_since': [dict(CHANGE_KEV, at=None)]},
                        'EPSS 기준일 없어 확인 일시': {'changes_since': [dict(CHANGE_EPSS, at='2026-11-28T09:33:24+09:00')]},
                        '빈 변경': {'revised_at': None, 'changes_since': []}}.items():
      with self.subTest(name):
        self.fx.reviewed([review_record('CVE-2099-0001', ANALYSIS_NEW, **extra)])
        outputs, report = self.fx.run()
        analysis = self.analysis(outputs)
        self.assertEqual(analysis['revised_at'], None)
        self.assertEqual(analysis['changes_since'], extra.get('changes_since', []))
        self.assertEqual(report.warnings, [])
    self.assertEqual(report.counts['analysis_reviewed_with_change_fields'], 1)
    # 선택 키 없는 수정본 레코드(vuln-monitor PUBLIC_CHANGE_FIELDS 꺼짐)는 해시가 맞아도 싣지 않는다(원래 분석처럼 보이지 않게)
    self.revision()
    self.fx.reviewed([review_record('CVE-2099-0001', ANALYSIS_REVISED)])
    outputs, report = self.fx.run()
    self.assertIsNone(self.analysis(outputs))
    self.assertEqual(report.excluded['analysis:invalid_change_fields'], 1)
    self.assertEqual(report.counts['analysis_reviewed_with_change_fields'], 0)
    self.assertTrue(any('PUBLIC_CHANGE_FIELDS' in w for w in report.warnings))

  def test_invalid_change_fields_withhold_only_that_record(self):
    # 선택 키 값 형식이 틀리면 그 레코드만 빼고 사유·경고를 남긴다. 내보내기는 실패하지 않고 다른 분석은 실린다.
    self.fx.alert('kisa', '2', '다른 공지', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=2', ['CVE-2099-0002'])
    self.fx.request(2, 'CVE-2099-0002', ANALYSIS_LEGACY)
    other = review_record('CVE-2099-0002', ANALYSIS_LEGACY, changes_since=[CHANGE_KEV])
    self.revision()
    bad = {
      '모르는 kind': dict(changes_since=[dict(CHANGE_KEV, kind='fix_released')]),
      'kind 목록': dict(changes_since=[dict(CHANGE_KEV, kind=['kev_added'])]),  # 해시 불가 값도 예외 없이 그 레코드만 뺀다
      'kind 객체': dict(changes_since=[dict(CHANGE_KEV, kind={'a': 1})]),
      '중대 여부 다름': dict(changes_since=[dict(CHANGE_EPSS, material=True)]),
      '중대 여부 문자열': dict(changes_since=[dict(CHANGE_KEV, material='true')]),
      '키 빠짐': dict(changes_since=[{k: v for k, v in CHANGE_KEV.items() if k != 'source'}]),
      '키 더함': dict(changes_since=[dict(CHANGE_KEV, cause='change:kev')]),
      '항목 문자열': dict(changes_since=['KEV 등재']),
      '목록 아님': dict(changes_since={'kind': 'kev_added'}),
      'null 목록': dict(changes_since=None),
      '날짜 형식': dict(changes_since=[dict(CHANGE_KEV, at='2026.11.27.')]),
      '없는 날짜': dict(changes_since=[dict(CHANGE_KEV, at='2026-02-30')]),
      '시간대 없는 일시': dict(changes_since=[dict(CHANGE_BAND, at='2026-11-27T19:30:00')]),
      'EPSS 날짜 null': dict(changes_since=[dict(CHANGE_EPSS, at=None)]),  # 날짜 미수신 null은 KEV 등재일만
      'CVSS 확인 시각 null': dict(changes_since=[dict(CHANGE_SCORE, at=None)]),
      'CVSS 확인 시각 날짜만': dict(changes_since=[dict(CHANGE_BAND, at='2026-11-27')]),
      'KEV 등재일 일시': dict(changes_since=[dict(CHANGE_KEV, at='2026-11-27T19:30:00+09:00')]),
      '빈 이전 값': dict(changes_since=[dict(CHANGE_BAND, before=' ')]),
      '긴 이후 값': dict(changes_since=[dict(CHANGE_BAND, after='x' * 81)]),
      '이후 값 숫자': dict(changes_since=[dict(CHANGE_SCORE, after=9.6)]),
      '출처 http 아님': dict(changes_since=[dict(CHANGE_KEV, source={'name': 'CISA', 'url': 'javascript:alert(1)'})]),
      '출처 이름 빈': dict(changes_since=[dict(CHANGE_KEV, source={'name': '', 'url': CHANGE_KEV['source']['url']})]),
      '출처 키 더함': dict(changes_since=[dict(CHANGE_KEV, source=dict(CHANGE_KEV['source'], id=1))]),
      '수정 시각 시간대 없음': dict(revised_at='2026-11-28T09:52:00', body=ANALYSIS_REVISED),
      '수정 시각 숫자': dict(revised_at=20261128, body=ANALYSIS_REVISED),
      '수정본인데 수정 시각 null': dict(revised_at=None, body=ANALYSIS_REVISED),
      '수정본인데 수정 시각 키 없음': dict(body=ANALYSIS_REVISED),
      '보낸 판인데 수정 시각 있음': dict(revised_at=REVISED_AT),
    }
    for name, extra in bad.items():
      with self.subTest(name):
        body = extra.pop('body', ANALYSIS_NEW)
        self.fx.reviewed([review_record('CVE-2099-0001', body, **extra), other])
        outputs, report = self.fx.run()
        by_title = {v['title']: v['analysis'] for v in self.vulns(outputs)}
        self.assertIsNone(by_title['Test Product Auth Bypass'])
        self.assertEqual(by_title['다른 공지']['changes_since'], [CHANGE_KEV])
        self.assertEqual(report.excluded['analysis:invalid_change_fields'], 1)
        self.assertEqual([x['title'] for x in report.excluded_items if x['reason'] == 'invalid_change_fields'],
                         ['CVE-2099-0001'])
        self.assertTrue(any('작성 이후 변경·수정 시각 형식 오류로 AI 분석 제외: CVE-2099-0001' in w for w in report.warnings))
        self.assertIn('analysis:invalid_change_fields: 1 (작성 이후 변경·수정 시각 형식 오류로 그 분석만 비공개)',
                      ex.summary_text(report))
        self.assertEqual(ex.main([str(a) for a in self._argv()]), 0)

  def test_change_source_on_blocked_domain_excludes_analysis(self):
    blocked = dict(CHANGE_SCORE, source={'name': '참고', 'url': 'https://www.blocked.example/cve/1'})
    for change in (blocked, dict(CHANGE_SCORE, after='9.6 https://blocked.example/x')):
      with self.subTest(change['after']):
        self.fx.reviewed([review_record('CVE-2099-0001', ANALYSIS_NEW, changes_since=[change])])
        outputs, report = self.fx.run()
        self.assertIsNone(self.analysis(outputs))
        self.assertEqual(report.excluded['analysis:blocked_domain'], 1)
        self.assertNotIn('blocked.example', json.dumps(outputs, ensure_ascii=False))

  def test_report_mock_records_revision_and_legacy_are_published(self):
    # vuln-monitor 연동 계약의 모의: 수정본(req-<id>-r1, 작성 이후 변경 포함)과 위험도 줄 없는 과거분(risk 모두 null)
    self.revision()
    self.fx.alert('kisa', '3', '과거분 공지', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=3', ['CVE-2099-0003'])
    self.fx.request(3, 'CVE-2099-0003', ANALYSIS_LEGACY)
    self.fx.con.execute("UPDATE requests SET finished_at = '2026-11-18T21:10:00+09:00' WHERE id = 3")
    self.fx.reviewed([
      review_record('CVE-2099-0001', ANALYSIS_REVISED, revised_at=REVISED_AT, changes_since=[CHANGE_KEV, CHANGE_EPSS]),
      review_record('CVE-2099-0003', ANALYSIS_LEGACY, analyzed_at='2026-11-18T21:10:00+09:00', risk=RISK_NULL,
                    headline=['CVE-2099-0003', '테스트 제품 · 인증 우회'], revised_at=None, changes_since=[]),
    ])
    self.assertFalse(any(line.startswith('위험도:') for line in ANALYSIS_LEGACY.splitlines()))  # header 줄 없음
    outputs, report = self.fx.run()
    by_title = {v['title']: v['analysis'] for v in self.vulns(outputs)}
    revised, legacy = by_title['Test Product Auth Bypass'], by_title['과거분 공지']
    self.assertEqual((revised['revised_at'], [c['kind'] for c in revised['changes_since']]),
                     (REVISED_AT, ['kev_added', 'epss']))
    self.assertEqual((legacy['generated_at'], legacy['revised_at'], legacy['changes_since']),
                     ('2026-11-18T21:10:00+09:00', None, []))
    self.assertNotIn('risk', legacy)  # risk는 판정에만 쓰고 싣지 않는다(이전 형식이라도 같음)
    self.assertEqual((report.counts['analyses_attached'], report.counts['analyses_attached_revised']), (2, 1))
    self.assertEqual(outputs['meta.json']['counts']['analyses'], 2)
    self.assertEqual(report.warnings, [])

  def test_validator_checks_change_fields_and_scope(self):
    ok = {'verification': 'reviewed', 'reviewer': 'Codex', 'reviewed_at': REVIEWED_AT, 'revised_at': REVISED_AT,
          'changes_since': [CHANGE_KEV, CHANGE_EPSS]}
    ex.validate_public({'items': [{'analysis': ok}]})
    for bad in (dict(ok, revised_at='2026-11-28'), dict(ok, changes_since=[dict(CHANGE_KEV, material=False)]),
                dict(ok, changes_since=[dict(CHANGE_KEV, kind=[])]),
                dict(ok, changes_since=[dict(CHANGE_KEV, extra=1)]), dict(ok, changes_since='x'),
                dict(ok, changes_since=[dict(CHANGE_KEV, before='/Users/someone/x')])):
      with self.subTest(bad=bad), self.assertRaises(ValueError):
        ex.validate_public({'items': [{'analysis': bad}]})
    # 변경 항목 키(material·at·before·after)는 changes_since 안, revised_at·changes_since는 analysis 안에서만 허용
    for bad in ({'items': [{'material': True}]}, {'items': [{'analysis': None, 'before': 'x'}]},
                {'cases': [{'entries': [{'at': '2026-11-27'}]}]}, {'items': [{'revised_at': REVISED_AT}]},
                {'items': [{'changes_since': []}]}, {'items': [{'analysis': dict(ok, after='x')}]}):
      with self.subTest(scoped=bad), self.assertRaises(ValueError):
        ex.validate_public(bad)

  def _argv(self):
    return ReviewedAnalysisTest._argv(self)


class SourceCheckTest(ExportTestCase):
  """기준 데이터 원문 재대조: 사건의 source_check에서 대조일·결과만 공개한다.
  대조 작업 메모(opened·failed·changes)는 싣지 않는다. source_check가 없으면 원문 재대조 전(null)."""

  CHECK = {'checked_at': '2026-11-26', 'result': '수정', 'opened': ['https://opened.example/only-in-memo'],
           'failed': ['https://failed.example/blocked'], 'changes': ['내부 대조 메모: 사실 하나 뺌']}

  def test_checked_date_and_result_are_published_without_work_notes(self):
    checked = reg_event('대조은행', urls=('https://www.wire-a.example/c1', 'https://www.news-g.example/c1'))
    checked['source_check'] = dict(self.CHECK)
    unchecked = reg_event('미대조은행', urls=('https://www.wire-a.example/c2', 'https://www.news-g.example/c2'))
    self.fx.registry([checked, unchecked])
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 모니터은행 정보 유출\n핵심 요약: A.\n출처: [가상감독원](https://www.fsa.example/m)',
    ]), events=manifest(('모니터은행', 'https://www.fsa.example/m')))
    outputs, report = self.fx.run()
    by_title = {e['title']: e for e in self.entries(outputs)}
    self.assertEqual(sorted(by_title), ['대조은행 사건', '모니터은행 정보 유출', '미대조은행 사건'])
    pick = lambda e: tuple(e[k] for k in ex.SOURCE_CHECK_KEYS)  # noqa: E731
    self.assertEqual(pick(by_title['대조은행 사건']), ('2026-11-26', '수정'))
    self.assertEqual(pick(by_title['미대조은행 사건']), (None, None))
    self.assertEqual(pick(by_title['모니터은행 정보 유출']), (None, None))
    dumped = json.dumps(outputs, ensure_ascii=False)
    for needle in ('"opened"', '"failed"', '"changes"', 'opened.example', 'failed.example', '내부 대조 메모',
                   '"source_check"', '"checked_at"', '"result"'):
      self.assertNotIn(needle, dumped, needle)
    # 기준 데이터 판정 전 수(공개 후보) · 공개한 카드의 검증 상태별 수
    self.assertEqual(report.counts['registry_entries_source_check:수정'], 1)
    self.assertEqual(report.counts['registry_entries_source_check:없음'], 1)
    self.assertEqual(report.counts['incident_entries_check:원문 대조 2026-11-26 수정'], 1)
    self.assertEqual(report.counts['incident_entries_check:원문 재대조 전'], 1)
    self.assertEqual(report.counts['incident_entries_check:보고 당시 출처 열람'], 1)
    for data in outputs.values():
      ex.validate_public(data)

  def test_every_result_value_is_published_as_is(self):
    events = []
    for i, result in enumerate(ex.SOURCE_CHECK_RESULTS):
      event = reg_event(f'결과{i}은행', urls=(f'https://www.wire-a.example/r{i}', f'https://www.news-g.example/r{i}'))
      event['source_check'] = dict(self.CHECK, result=result)
      events.append(event)
    self.fx.registry(events)
    outputs, _ = self.fx.run()
    self.assertEqual(sorted(e['source_check_result'] for e in self.entries(outputs)), sorted(ex.SOURCE_CHECK_RESULTS))


class RegistryReviewFixTest(ExportTestCase):
  """검토에서 나온 실패 조건."""

  def test_keyless_regulator_action_keeps_official_urls_only(self):
    # manifest가 없던 보고: 제목 분류가 당국 조치·제재면 공식 원문만 싣고, 없으면 뺀다.
    # 이런 보고의 미분류 항목은 subject가 없어 금융당국 주어 제목만 공개되므로 출처 판정(judge_entry)도 직접 본다.
    self.fx.incident_report('2026-11-17_1400', report_md('2026.11.17. 14:02', [
      '1. [후속] 금감원, 테스트업권 원격 접속 점검·개선 요청\n핵심 요약: A.\n'
      '출처: [가상감독원](https://www.fsa.example/a) · [가상매일](https://stock.news-m.example/a)',
      '2. [후속] 금감원, 테스트업권에 보안 당부\n핵심 요약: B.\n'
      '출처: [가상통신](https://www.wire-a.example/b) · [가상일간](https://www.news-c.example/b)',
      '3. [중요] 테스트은행 정보 유출\n핵심 요약: C.\n'
      '출처: [가상통신](https://www.wire-a.example/c) · [가상일간](https://www.news-c.example/c)',
      # 제목에 '유출'이 함께 있어도 제재(과징금)면 공식 원문만
      '4. [중요] 금감원, 개인정보 유출 관련 테스트사 과징금 부과\n핵심 요약: D.\n'
      '출처: [가상통신](https://www.wire-a.example/d) · [가상일간](https://www.news-c.example/d)',
      '5. [중요] 금융위, 테스트은행 유출 검사 결과 발표\n핵심 요약: E.\n'
      '출처: [가상금융위원회](https://www.fsc.example/e) · [가상일간](https://www.news-c.example/e)',
    ]))
    rules = ex.Rules.load(TEST_RULES)
    _, entries = ex.parse_report('2026-11-17_1400', (self.fx.incident / 'output' / '2026-11-17_1400.md').read_text())
    got = {}
    for entry in entries:
      basis, reason, public = ex.judge_entry(entry, rules)
      got[entry.title] = [s['url'] for s in public] if basis else reason
    self.assertEqual(got, {
      '금감원, 테스트업권 원격 접속 점검·개선 요청': ['https://www.fsa.example/a'],
      '금감원, 테스트업권에 보안 당부': 'regulation_no_official',
      '테스트은행 정보 유출': ['https://www.wire-a.example/c', 'https://www.news-c.example/c'],
      '금감원, 개인정보 유출 관련 테스트사 과징금 부과': 'regulation_no_official',
      '금융위, 테스트은행 유출 검사 결과 발표': ['https://www.fsc.example/e'],
    })
    outputs, report = self.fx.run()
    self.assertEqual(report.excluded['incident:regulation_no_official'], 2)
    got = {e['title']: [s['url'] for s in e['sources']] for e in self.entries(outputs)}
    self.assertEqual(got, {  # subject가 없어도 금융당국이 주어인 조치는 싣는다(공식 원문만)
      '금감원, 테스트업권 원격 접속 점검·개선 요청': ['https://www.fsa.example/a'],
      '금융위, 테스트은행 유출 검사 결과 발표': ['https://www.fsc.example/e'],
    })
    self.assertEqual([(x['title'], x['detail']) for x in report.excluded_items if x['reason'] == 'non_financial_scope'],
                     [('테스트은행 정보 유출', NO_SUBJECT)])

  def test_keyless_monitor_entry_does_not_bridge_two_registry_events(self):
    shared = 'https://www.wire-a.example/roundup'
    self.fx.incident_report('2026-11-18_2000', report_md('2026.11.18. 20:04', [
      '1. [중요] 은행권 해킹 종합\n핵심 요약: A.\n'
      f'출처: [가상통신]({shared}) · [가상일간](https://www.news-c.example/r)',
    ]))
    self.fx.registry([reg_event('갑은행', urls=(shared, 'https://www.news-g.example/g')),
                      reg_event('을은행', urls=(shared, 'https://www.news-d.example/e'))])
    outputs, report = self.fx.run()
    cases = outputs['incidents.json']['cases']
    # 갑·을이 따로 남고, 어느 쪽에도 붙지 않은 모니터 종합 기사는 subject가 없는 미분류라 빠진다
    self.assertEqual(sorted(c['title'] for c in cases), ['갑은행 사건', '을은행 사건'])
    self.assertTrue(all({e['origin'] for e in c['entries']} == {'registry'} for c in cases))
    self.assertEqual([(x['title'], x['detail']) for x in report.excluded_items if x['reason'] == 'non_financial_scope'],
                     [('은행권 해킹 종합', NO_SUBJECT)])

  def test_shared_url_alone_does_not_link_keyless_entry(self):
    # key 없는 모니터 항목은 공유 URL만으로 다른 기관 사건에 붙지 않는다(monitor_reports 근거도 필요)
    self.fx.incident_report('2026-11-18_2000', report_md('2026.11.18. 20:04', [
      '1. [중요] 을은행 유출\n핵심 요약: A.\n'
      '출처: [가상통신](https://www.wire-a.example/roundup) · [가상일간](https://www.news-c.example/r)',
    ]))
    self.fx.registry([reg_event('갑은행', urls=('https://www.wire-a.example/roundup', 'https://www.news-g.example/g'))])
    outputs, report = self.fx.run()
    cases = outputs['incidents.json']['cases']
    self.assertEqual([(c['title'], [e['origin'] for e in c['entries']]) for c in cases], [('갑은행 사건', ['registry'])])
    self.assertEqual([(x['title'], x['detail']) for x in report.excluded_items if x['reason'] == 'non_financial_scope'],
                     [('을은행 유출', NO_SUBJECT)])

  def test_listed_report_with_several_items_links_only_the_url_match(self):
    self.fx.incident_report('2026-11-18_2000', report_md('2026.11.18. 20:04', [
      '1. [후속] 갑은행 유출 집계\n핵심 요약: A.\n'
      '출처: [가상통신](https://www.wire-a.example/g) · [가상일간](https://www.news-c.example/g)',
      '2. [후속] 을은행 유출 집계\n핵심 요약: B.\n'
      '출처: [가상속보](https://www.news-d.example/e) · [가상일간](https://www.news-c.example/e)',
    ]))
    self.fx.registry([reg_event('갑은행', urls=('https://www.wire-a.example/g', 'https://www.news-g.example/g'),
                                monitor_reports=['output/2026-11-18_2000.md'])])
    outputs, _ = self.fx.run()
    merged = [c for c in outputs['incidents.json']['cases'] if len(c['entries']) > 1]
    self.assertEqual([[e['title'] for e in c['entries']] for c in merged], [['갑은행 사건', '갑은행 유출 집계']])

  def test_exact_key_wins_over_weaker_candidates(self):
    # 같은 기관의 다른 달 사건이 URL을 공유해도 정확히 같은 key의 사건과 묶는다
    self.fx.incident_report('2026-11-24_1400', report_md('2026.11.24. 14:03', [
      '1. [중요] 갑은행 11월 유출\n핵심 요약: A.\n'
      '출처: [가상통신](https://www.wire-a.example/shared) · [가상일간](https://www.news-c.example/n)',
    ]), events=[{'domain': 'incident', 'subject': '갑은행', 'event_type': 'data_leak', 'period': '2026-11',
                 'title': 't', 'facts': [], 'urls': ['https://www.wire-a.example/shared']}])
    self.fx.registry([
      reg_event('갑은행', period='2026-11', title='갑은행 11월', urls=('https://www.news-g.example/n', 'https://www.news-d.example/n')),
      reg_event('갑은행', period='2026-10', title='갑은행 10월', urls=('https://www.wire-a.example/shared', 'https://www.news-d.example/o')),
    ])
    outputs, report = self.fx.run()
    cases = {c['title']: [e['origin'] for e in c['entries']] for c in outputs['incidents.json']['cases']}
    self.assertEqual(cases, {'갑은행 11월': ['registry', 'monitor'], '갑은행 10월': ['registry']})
    self.assertEqual(report.counts['incident_links_ambiguous'], 0)

  def test_related_keys_reach_monitor_only_incident(self):
    self.fx.incident_report('2026-11-24_1400', report_md('2026.11.24. 14:03', [
      '1. [중요] 병은행 유출\n핵심 요약: A.\n'
      '출처: [가상통신](https://www.wire-a.example/b) · [가상일간](https://www.news-c.example/b)',
    ]), events=[{'domain': 'incident', 'subject': '병은행', 'event_type': 'data_leak', 'period': '2026-11',
                 'title': 't', 'facts': [], 'urls': ['https://www.wire-a.example/b']}])
    self.fx.registry([reg_event('병은행', domain='regulation', event_type='sanction', period='2026-12',
                                verification='공식', title='금감원, 병은행 제재', urls=('https://www.fsa.example/s',),
                                dates={'occurred': '', 'detected': '', 'disclosed': '2026-12-20'},
                                related_keys=['incident|병은행|data_leak|2026-11'])])
    outputs, _ = self.fx.run()
    cases = outputs['incidents.json']['cases']
    self.assertEqual(len(cases), 1)
    self.assertEqual([(e['origin'], e['follow_up']) for e in cases[0]['entries']],
                     [('monitor', False), ('registry', True)])

  def test_monitor_group_with_two_registry_keys_is_not_linked(self):
    # 모니터끼리 묶인 줄기(key 매핑)가 서로 다른 기준 데이터 사건 둘을 가리키면 잇지 않고 경고
    shared = 'https://www.wire-a.example/roundup'
    self.fx.incident_report('2026-11-24_1400', report_md('2026.11.24. 14:03', [
      f'1. [중요] 갑은행 유출\n핵심 요약: A.\n출처: [가상통신]({shared}) · [가상일간](https://www.news-c.example/g)',
      f'2. [중요] 을은행 유출\n핵심 요약: B.\n출처: [가상통신]({shared}) · [가상속보](https://www.news-d.example/e)',
    ]), events=[  # manifest URL은 항목마다 하나뿐이라 확정 매칭이다(공유 URL은 본문 출처에만 있다)
      {'domain': 'incident', 'subject': '갑은행', 'event_type': 'data_leak', 'period': '2026-11', 'title': 'g',
       'facts': [], 'urls': ['https://www.news-c.example/g']},
      {'domain': 'incident', 'subject': '을은행', 'event_type': 'data_leak', 'period': '2026-11', 'title': 'e',
       'facts': [], 'urls': ['https://www.news-d.example/e']},
    ])
    self.fx.registry([reg_event('갑은행', urls=('https://www.news-g.example/g', 'https://www.news-h.example/g')),
                      reg_event('을은행', urls=('https://www.news-g.example/e', 'https://www.news-h.example/e'))])
    rules = rules_file(self.fx.root, incident_key_links=key_links(('갑은행', '을은행')))
    outputs, report = ex.run(self.fx.args('--rules', rules))
    self.assertEqual(len(outputs['incidents.json']['cases']), 3)
    self.assertEqual(report.counts['incident_links_ambiguous'], 1)
    self.assertTrue(any('묶지 않음' in w for w in report.warnings))

  def test_monitor_reports_link_needs_single_item_report(self):
    # 항목이 둘인 보고: 기준 데이터 monitor_reports가 이 보고를 가리켜도 URL이 겹치지 않으면 갑은행 항목(단일 보도)을
    # 갑은행 기준 데이터와 잇지 않는다. 이어지지 않은 두 항목은 사건 기관이 없어 범위 판정에서 빠진다
    self.fx.incident_report('2026-11-19_1400', report_md('2026.11.19. 14:02', [
      '1. [중요] 갑은행 유출\n핵심 요약: A.\n출처: [가상전자신문](https://www.news-b.example/g)',
      '2. [중요] 을은행 유출\n핵심 요약: B.\n'
      '출처: [가상통신](https://www.wire-a.example/e) · [가상일간](https://www.news-c.example/e)',
    ]))
    self.fx.registry([reg_event('갑은행', urls=('https://www.news-g.example/g', 'https://www.news-d.example/g'),
                                monitor_reports=['output/2026-11-19_1400.md'])])
    outputs, report = self.fx.run()
    cases = outputs['incidents.json']['cases']
    self.assertEqual([(c['title'], [e['origin'] for e in c['entries']]) for c in cases], [('갑은행 사건', ['registry'])])
    self.assertEqual([(x['title'], x['detail']) for x in report.excluded_items if x['reason'] == 'non_financial_scope'],
                     [('갑은행 유출', NO_SUBJECT), ('을은행 유출', NO_SUBJECT)])

  def test_site_article_and_portal_reprint_are_one_outlet(self):
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상카드 원사이트와 포털 전재\n핵심 요약: A.\n'
      '출처: [가상통신](https://www.wire-a.example/a) · [가상통신](https://m.portal-a.example/view/1)',
      '2. [중요] 가상은행 서로 다른 두 매체(포털)\n핵심 요약: B.\n'
      '출처: [가상통신](https://www.wire-a.example/b) · [가상일간](https://m.portal-a.example/view/2)',
    ]), events=manifest(('가상은행', 'https://www.wire-a.example/b'), ('가상카드', 'https://www.wire-a.example/a')))
    # 기준 데이터: 링크 이름이 없는 포털 링크는 원매체를 몰라 독립 출처로 세지 않는다
    self.fx.registry([reg_event('포털뿐', urls=('https://www.news-n.example/a', 'https://m.portal-a.example/view/9'))])
    outputs, report = self.fx.run()
    self.assertEqual({e['title']: e['basis'] for e in self.entries(outputs)},
                     {'가상은행 서로 다른 두 매체(포털)': 'media_multi', '가상카드 원사이트와 포털 전재': 'media_single'})
    self.assertEqual(report.excluded['registry:single_outlet'], 1)
    rules = ex.Rules.load(TEST_RULES)
    self.assertEqual(rules.count_outlets([
      {'name': '가상금융신문', 'url': 'https://www.news-f.example/x'},
      {'name': 'news-f.example', 'url': 'https://www.news-f.example/y'},
      {'name': '가상금융신문', 'url': 'https://n.portal-c.example/z'},
    ]), 1)


class SourceNamesTest(unittest.TestCase):
  """rules.json source_names는 출처 칩 이름이면서 독립 보도 수 계산(같은 이름 = 같은 매체)에도 쓰인다.
  이름을 더해도 근거 배지 판정이 바뀌지 않도록 지켜야 할 조건을 실제 설정 파일로 확인한다."""

  def setUp(self):
    self.rules = ex.Rules.load(ex.DEFAULTS['rules'])

  def test_portal_domains_have_no_display_name(self):
    # 포털 링크에 이름이 붙으면 원매체를 모르는 링크가 독립 출처로 세어진다.
    named = [d for d in self.rules.source_names if ex.host_matches(d, self.rules.aggregator)]
    self.assertEqual(named, [])

  def test_different_domains_do_not_share_an_outlet_name(self):
    # Rules.outlet_tokens의 이름 정규화와 같은 규칙으로 비교한다.
    seen: dict[str, str] = {}
    for domain, name in self.rules.source_names.items():
      token = ex.outlet_label(name)
      other = seen.setdefault(token, ex.registrable(domain))
      self.assertEqual(other, ex.registrable(domain), f'{name}: {domain}와 다른 도메인이 같은 이름')


  def test_grouped_and_republisher_domains_are_media(self):
    # 같은 매체 묶음·옮겨 싣는 사이트·자체 기사도 싣는 언론사는 보도로만 본다(경로·이름의 공지 단서로 기관 공지가 되지 않게).
    for domain in [*self.rules.outlet_groups, *self.rules.republisher, *self.rules.republisher_mixed]:
      self.assertEqual(self.rules.source_kind('보도자료', f'https://{domain}/notice/1'), 'media', domain)

  def test_registry_domains_added_for_cards_show_names(self):
    expected = {
      'https://supple.kr/news/abc': '서플',
      'https://www.koreancenter.or.kr/news/articleView.html?idxno=1': '연합뉴스 한민족센터',
    }
    for url, name in expected.items():
      self.assertEqual(self.rules.source_name(url), name)
    # 포털 링크는 이름을 정할 수 없어 도메인 그대로 둔다.
    self.assertEqual(self.rules.source_name('https://v.daum.net/v/1'), 'v.daum.net')
    self.assertEqual(self.rules.source_name('https://n.news.naver.com/article/001/1'), 'n.news.naver.com')


# 출처 분류 시험(OutletCountTest)용 확인 기록. 운영 도메인 그대로 쓴다
GOOD_ATTRIBUTION = {'url': 'https://supple.kr/news/1', 'outlet': '연합뉴스', 'checked': '2026.11.26.', 'evidence': '표기'}


class OutletCountTest(ExportTestCase):
  """독립 보도 수 보강: 한 언론사의 여러 누리집은 한 매체, 옮겨 싣는 사이트는 원매체로 센다."""

  def outlets(self, *sources: tuple[str, str]) -> int:
    rules = ex.Rules.load(ex.DEFAULTS['rules'])
    return rules.count_outlets({'name': n, 'url': u} for n, u in sources)


  def test_republished_link_counts_only_as_named_original_outlet(self):
    fn = ('파이낸셜뉴스', 'https://www.fnnews.com/news/1')
    # 링크 이름이 없거나 사이트 자체 이름·도메인뿐이면 원매체를 모르므로 세지 않는다
    for unknown in ('', '서플', 'supple.kr', ' 서 플 '):
      with self.subTest(name=unknown):
        self.assertEqual(self.outlets(fn, (unknown, 'https://supple.kr/news/a')), 1)
    # 링크 이름이 원매체를 밝히면 그 매체로 센다(같은 매체면 1곳, 다른 매체면 2곳)
    self.assertEqual(self.outlets(fn, ('머니투데이', 'https://supple.kr/news/a')), 2)
    self.assertEqual(self.outlets(fn, ('파이낸셜뉴스', 'https://supple.kr/news/a')), 1)
    self.assertEqual(self.outlets(('연합뉴스·서플', 'https://supple.kr/news/a'), ('연합뉴스', 'https://www.yna.co.kr/a')), 1)

  def test_domain_only_link_names_do_not_name_an_outlet(self):
    # 포털·옮겨 싣는 사이트 링크 이름이 도메인뿐이면 원매체를 모른다
    fn = ('파이낸셜뉴스', 'https://www.fnnews.com/news/1')
    for unknown in (('supple.kr', 'https://m.news.nate.com/view/1'),       # 포털에 옮겨 싣는 사이트 도메인
                    ('supple.kr', 'https://news.supple.kr/news/new'),       # 하위 도메인 링크에 상위 도메인 이름
                    ('www.supple.kr', 'https://supple.kr/news/new'),
                    ('m.news.nate.com', 'https://m.news.nate.com/view/2'),  # 포털 자기 도메인
                    ('unknown-news.example', 'https://v.daum.net/v/1')):    # 모르는 도메인
      with self.subTest(link=unknown):
        self.assertEqual(self.outlets(fn, unknown), 1)
    # 알려진 매체 도메인이면 그 매체 이름으로 센다(같은 매체와는 1곳)
    self.assertEqual(self.outlets(('yna.co.kr', 'https://v.daum.net/v/2'), ('연합뉴스', 'https://www.yna.co.kr/a')), 1)
    self.assertEqual(self.outlets(fn, ('yna.co.kr', 'https://v.daum.net/v/2')), 2)

  def test_trailing_dot_hosts_follow_domain_rules(self):
    # 끝 점 호스트(supple.kr.)도 같은 도메인 규칙을 받는다
    fn = ('파이낸셜뉴스', 'https://www.fnnews.com/news/1')
    self.assertEqual(self.outlets(fn, ('서플', 'https://supple.kr./news/new')), 1)
    rules = ex.Rules.load(ex.DEFAULTS['rules'])
    self.assertTrue(rules.unattributed_republished('서플', 'https://supple.kr./news/new'))
    self.assertEqual(rules.source_kind('', 'https://www.fss.or.kr./x'), 'authority')
    self.assertEqual(ex.url_key('https://supple.kr./a/'), ex.url_key('https://www.supple.kr/a'))

  def test_trailing_dot_host_uses_recorded_attribution(self):
    # 확인 기록(attributions) 대조도 끝 점 호스트를 같은 호스트로 본다. 기록은 가상 기사 주소다
    base = json.loads(ex.DEFAULTS['rules'].read_text(encoding='utf-8'))
    base['republisher_domains']['attributions'] = [
      {'url': 'https://supple.kr/news/dot-example', 'outlet': '머니투데이', 'checked': '2000.01.01.', 'evidence': "기사 머리 '머니투데이'"}]
    rules = ex.Rules(base)
    self.assertEqual(rules.source_name('https://supple.kr./news/dot-example'), '머니투데이·서플')
    self.assertFalse(rules.unattributed_republished('', 'https://supple.kr./news/dot-example'))
    fn = ('파이낸셜뉴스', 'https://www.fnnews.com/news/1')
    self.assertEqual(rules.count_outlets({'name': n, 'url': u} for n, u in (fn, ('', 'https://supple.kr./news/dot-example'))), 2)

  def test_domain_only_republished_link_is_not_counted_and_reported(self):
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상은행 하위 도메인 전재\n핵심 요약: A.\n'
      '출처: [가상금융신문](https://www.news-f.example/a) · [repost.example](https://news.repost.example/news/new)',
      '2. [중요] 가상카드 끝 점 전재\n핵심 요약: B.\n'
      '출처: [가상금융신문](https://www.news-f.example/b) · [가상전재](https://repost.example./news/x)',
    ]), events=manifest(('가상은행', 'https://www.news-f.example/a'), ('가상카드', 'https://www.news-f.example/b')))
    outputs, report = self.fx.run()
    # 원매체를 모르는 전재 링크는 세지 않아 가상금융신문 1곳: 단일 보도
    self.assertEqual({e['title']: e['basis'] for e in self.entries(outputs)},
                     {'가상은행 하위 도메인 전재': 'media_single', '가상카드 끝 점 전재': 'media_single'})
    self.assertEqual(sorted(x['url'] for x in report.unattributed_republished),
                     ['https://news.repost.example/news/new', 'https://repost.example./news/x'])

  def test_url_shaped_link_names_follow_domain_rule(self):
    # URL·끝 슬래시 모양 링크 이름도 도메인으로 읽는다
    yna = ('연합뉴스', 'https://www.yna.co.kr/a')
    for unknown in (('https://supple.kr', 'https://supple.kr/news/new'),
                    ('supple.kr/', 'https://supple.kr/news/new'),
                    ('http://www.supple.kr./news', 'https://m.news.nate.com/view/1'),
                    ('https://m.news.nate.com/view/1', 'https://m.news.nate.com/view/1')):
      with self.subTest(link=unknown):
        self.assertEqual(self.outlets(yna, unknown), 1)
    # 알려진 매체 주소면 그 매체로 센다
    self.assertEqual(self.outlets(yna, ('https://www.yna.co.kr/view/1', 'https://v.daum.net/v/3')), 1)
    self.assertEqual(self.outlets(('파이낸셜뉴스', 'https://www.fnnews.com/1'),
                                  ('https://www.yna.co.kr/view/1', 'https://v.daum.net/v/3')), 2)
    self.assertEqual(ex.label_domain('연합뉴스/서플'), None)


  def test_url_named_republished_link_is_not_counted_and_reported(self):
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상은행 주소 이름 전재\n핵심 요약: A.\n'
      '출처: [가상통신](https://www.wire-a.example/a) · [https://repost.example](https://repost.example/news/new)',
      '2. [중요] 가상카드 별칭 이름 전재\n핵심 요약: B.\n'
      '출처: [가상통신](https://www.wire-a.example/b) · [가상통신 센터](https://repost.example/news/y)',
    ]), events=manifest(('가상은행', 'https://www.wire-a.example/a'), ('가상카드', 'https://www.wire-a.example/b')))
    outputs, report = self.fx.run()
    # 두 항목 모두 가상통신 1곳으로 센다(재게시 매체 귀속): 단일 보도
    self.assertEqual({e['title']: e['basis'] for e in self.entries(outputs)},
                     {'가상은행 주소 이름 전재': 'media_single', '가상카드 별칭 이름 전재': 'media_single'})
    # 주소 이름은 원매체 미확인으로 보고, 별칭 이름은 가상통신로 귀속돼 보고하지 않는다
    self.assertEqual([x['url'] for x in report.unattributed_republished], ['https://repost.example/news/new'])


  def test_bad_outlet_config_fails_without_writing(self):
    base = json.loads(ex.DEFAULTS['rules'].read_text(encoding='utf-8'))
    bad_configs = [
      ('outlet_groups', {'groups': ['yna.co.kr']}),
      ('outlet_groups', {'groups': {'연합뉴스': 'yna.co.kr'}}),
      ('outlet_groups', {'groups': {'연합뉴스': ['yna.co.kr'], '다른매체': ['yna.co.kr']}}),
      ('outlet_groups', {'groups': {' ': ['a.example']}}),
      ('republisher_domains', {'suffixes': 'supple.kr'}),
      ('republisher_domains', ['supple.kr']),
      ('republisher_domains', {'suffixes': ['supple.kr'], 'attributions': {'url': 'x'}}),
      # 확인일·근거가 빠진 기록
      ('republisher_domains', {'suffixes': ['supple.kr'], 'attributions': [
        {'url': 'https://supple.kr/news/1', 'outlet': '연합뉴스', 'checked': '2026.11.26.'}]}),
      # 옮겨 싣는 사이트 밖 URL
      ('republisher_domains', {'suffixes': ['supple.kr'], 'attributions': [
        {'url': 'https://www.yna.co.kr/1', 'outlet': '연합뉴스', 'checked': '2026.11.26.', 'evidence': '표기'}]}),
      # 같은 URL 중복(정규화 뒤)
      ('republisher_domains', {'suffixes': ['supple.kr'], 'attributions': [
        {'url': 'https://supple.kr/news/1', 'outlet': '연합뉴스', 'checked': '2026.11.26.', 'evidence': '표기'},
        {'url': 'https://www.supple.kr/news/1/', 'outlet': '머니투데이', 'checked': '2026.11.26.', 'evidence': '표기'}]}),
      # 도메인 형식 오류(조용히 고치지 않고 실패): 스킴, 대문자, 공백, 끝 점
      ('republisher_domains', {'suffixes': ['https://supple.kr']}),
      ('republisher_domains', {'suffixes': ['SUPPLE.KR']}),
      ('republisher_domains', {'suffixes': [' supple.kr ']}),
      ('republisher_domains', {'suffixes': ['supple.kr.']}),
      ('outlet_groups', {'groups': {'연합뉴스': ['YNA.CO.KR']}}),
      # 확인일 형식·날짜 오류
      ('republisher_domains', {'suffixes': ['supple.kr'], 'attributions': [dict(GOOD_ATTRIBUTION, checked='not-a-date')]}),
      ('republisher_domains', {'suffixes': ['supple.kr'], 'attributions': [dict(GOOD_ATTRIBUTION, checked='2026.02.30.')]}),
      ('republisher_domains', {'suffixes': ['supple.kr'], 'attributions': [dict(GOOD_ATTRIBUTION, checked='2026-11-26')]}),
      # 원매체 이름: 옮겨 싣는 사이트 자체 이름, 정규화하면 빈 이름, 목록에 없는 이름
      ('republisher_domains', {'suffixes': ['supple.kr'], 'attributions': [dict(GOOD_ATTRIBUTION, outlet='서플')]}),
      ('republisher_domains', {'suffixes': ['supple.kr'], 'attributions': [dict(GOOD_ATTRIBUTION, outlet='·서플')]}),
      ('republisher_domains', {'suffixes': ['supple.kr'], 'attributions': [dict(GOOD_ATTRIBUTION, outlet='모르는매체')]}),
      # 자체 기사도 싣는 언론사(mixed_suffixes): 형식 오류, 옮겨 싣는 사이트와 겹침, 확인 기록 URL이 두 목록 밖
      ('republisher_domains', {'suffixes': ['supple.kr'], 'mixed_suffixes': ['WBTV.COM']}),
      ('republisher_domains', {'suffixes': ['supple.kr'], 'mixed_suffixes': 'wbtv.com'}),
      ('republisher_domains', {'suffixes': ['supple.kr'], 'mixed_suffixes': ['supple.kr']}),
      ('republisher_domains', {'suffixes': ['supple.kr'], 'mixed_suffixes': ['news.supple.kr']}),
      ('republisher_domains', {'suffixes': ['supple.kr'], 'mixed_suffixes': ['wbtv.com'], 'attributions': [
        dict(GOOD_ATTRIBUTION, url='https://www.reuters.com/x')]}),
    ]
    for key, value in bad_configs:
      rules = dict(base, **{key: value})
      custom = self.fx.root / 'rules.json'
      custom.write_text(json.dumps(rules, ensure_ascii=False), encoding='utf-8')
      with self.subTest(key=key, value=value):
        argv = RegistryFileTest._argv(self) + ['--rules', custom]
        self.assertEqual(ex.main([str(a) for a in argv]), 2)
        self.assertFalse((self.fx.site / 'data').exists())

  def test_outlet_group_domains_are_one_outlet(self):
    yna_center = 'https://www.koreancenter.or.kr/news/articleView.html?idxno=1'
    self.assertEqual(self.outlets(('연합뉴스 한민족센터', yna_center), ('연합뉴스', 'https://www.yna.co.kr/a')), 1)
    # 포털 전재에 붙은 원매체 이름과도 한 매체가 된다
    self.assertEqual(self.outlets(('연합뉴스 한민족센터', yna_center), ('연합뉴스', 'https://m.news.nate.com/view/1')), 1)
    self.assertEqual(self.outlets(('연합뉴스 한민족센터', yna_center), ('뉴스1', 'https://www.news1.kr/b')), 2)

  def test_outlet_aliases_merge_on_every_path(self):
    # 같은 매체 묶음 도메인의 표시 이름(연합뉴스 한민족센터)은 연합뉴스의 별칭이다
    yna = ('연합뉴스', 'https://www.yna.co.kr/a')
    alias = '연합뉴스 한민족센터'
    self.assertEqual(self.outlets(yna, (alias, 'https://supple.kr/news/new')), 1)      # 옮겨 싣는 사이트 링크 이름
    self.assertEqual(self.outlets(yna, (alias, 'https://m.news.nate.com/view/1')), 1)  # 포털 링크 이름
    self.assertEqual(self.outlets(yna, ('', 'https://www.koreancenter.or.kr/news/articleView.html?idxno=1')), 1)
    self.assertEqual(self.outlets(('파이낸셜뉴스', 'https://www.fnnews.com/1'), (alias, 'https://supple.kr/news/new')), 2)
    base = json.loads(ex.DEFAULTS['rules'].read_text(encoding='utf-8'))
    base['republisher_domains'] = {'suffixes': ['supple.kr'], 'attributions': [dict(GOOD_ATTRIBUTION, outlet=alias)]}
    rules = ex.Rules(base)  # 확인 기록의 원매체에 별칭을 적어도
    self.assertEqual(rules.count_outlets([{'name': '연합뉴스', 'url': 'https://www.yna.co.kr/a'},
                                          {'name': '', 'url': GOOD_ATTRIBUTION['url']}]), 1)

  def test_display_names_never_add_outlets(self):
    # 표시 이름은 매체 판정에도 쓰인다. 이름은 같은 매체 이름을 단 링크와 합칠 뿐 독립 매체를 늘리지 않아야 한다.
    # 포털에 실린 옮겨 싣는 사이트 기사(링크 이름 '서플')는 원매체를 모른다.
    fn = ('파이낸셜뉴스', 'https://www.fnnews.com/news/1')
    portal_supple = ('서플', 'https://m.news.nate.com/view/1')
    self.assertEqual(self.outlets(fn, portal_supple), 1)
    self.assertEqual(self.outlets(fn, portal_supple, ('', 'https://supple.kr/news/a')), 1)
    rules = ex.Rules.load(ex.DEFAULTS['rules'])
    public = [{'name': n, 'url': u, 'kind': 'media'} for n, u in (fn, portal_supple)]
    self.assertIsNone(ex.basis_of(public, rules))
    # 이름을 지운 설정과 비교: 이름이 있는 쪽의 매체 수가 더 많아지는 조합이 없다
    base = json.loads(ex.DEFAULTS['rules'].read_text(encoding='utf-8'))
    # 확인 기록은 매체 이름 목록이 있어야 하므로 이름과 함께 지운다(표본에는 확인 기록 URL이 없다)
    unnamed = ex.Rules(dict(base, source_names={'suffixes': {}},
                            republisher_domains={'suffixes': base['republisher_domains']['suffixes']}))
    samples = [fn, portal_supple, ('', 'https://supple.kr/news/a'), ('연합뉴스', 'https://www.yna.co.kr/a'),
               ('', 'https://www.koreancenter.or.kr/news/articleView.html?idxno=1'), ('가상캐피탈', 'https://www.capital.example/n'),
               ('연합뉴스', 'https://v.daum.net/v/1'), ('', 'https://n.news.naver.com/article/001/1'),
               ('머니투데이', 'https://www.mt.co.kr/a'), ('', 'https://view.asiae.co.kr/1')]
    for i in range(len(samples)):
      for j in range(i + 1, len(samples)):
        pair = [{'name': n, 'url': u} for n, u in (samples[i], samples[j])]
        with self.subTest(pair=pair):
          self.assertLessEqual(rules.count_outlets(pair), unnamed.count_outlets(pair))

  def test_export_applies_republisher_rule_to_monitor_and_registry(self):
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상은행 옮겨 실은 기사뿐\n핵심 요약: A.\n'
      '출처: [가상금융신문](https://www.news-f.example/a) · [가상전재](https://repost.example/news/a)',
      '2. [중요] 가상카드 원매체 이름이 있는 옮겨 실은 기사\n핵심 요약: B.\n'
      '출처: [가상금융신문](https://www.news-f.example/b) · [가상머니](https://repost.example/news/b)',
    ]), events=manifest(('가상은행', 'https://www.news-f.example/a'), ('가상카드', 'https://www.news-f.example/b')))
    self.fx.registry([
      # 모니터 보고에 같은 URL의 링크 이름(가상머니)이 있으면 그 이름으로 원매체를 안다
      reg_event('가상증권', urls=('https://view.news-s.example/article/1', 'https://repost.example/news/b')),
      # 원매체 단서가 없으면 세지 않는다
      reg_event('가상보험', urls=('https://view.news-s.example/article/2', 'https://repost.example/news/c')),
      # 한 언론사의 두 누리집은 1곳
      reg_event('가상캐피탈', urls=('https://www.wire-center.example/news/articleView.html?idxno=3',
                                 'https://www.wire-a.example/view/3')),
    ])
    outputs, report = self.fx.run()
    got = {e['title']: e['basis'] for e in self.entries(outputs)}
    # 모니터는 원매체를 모르는 전재 링크를 빼고 1곳이면 단일 보도로 싣고, 기준 데이터는 2곳 미만이면 뺀다
    self.assertEqual(got, {'가상은행 옮겨 실은 기사뿐': 'media_single', '가상증권 사건': 'media_multi',
                           '가상카드 원매체 이름이 있는 옮겨 실은 기사': 'media_multi'})
    self.assertEqual(report.excluded['registry:single_outlet'], 2)
    kept = next(e for e in self.entries(outputs) if e['title'] == '가상증권 사건')
    self.assertEqual([s['name'] for s in kept['sources']], ['가상아시아', '가상머니'])
    self.assertEqual(kept['basis_label'], '독립 보도 2건 이상')
    # 원매체를 몰라 세지 않은 링크는 보고에 남긴다(확인해 attributions에 더할 후보)
    self.assertEqual(report.counts['republished_links_unattributed'], 2)
    self.assertEqual(sorted((x['section'], x['url']) for x in report.unattributed_republished),
                     [('incident', 'https://repost.example/news/a'), ('registry', 'https://repost.example/news/c')])
    self.assertIn('[원매체 미확인 전재 링크] 2건', ex.summary_text(report))

  def test_verified_attributions_name_the_original_outlet(self):
    base = json.loads(ex.DEFAULTS['rules'].read_text(encoding='utf-8'))
    base['republisher_domains'] = {'suffixes': ['reprint.example'], 'attributions': [
      {'url': 'https://reprint.example/news/yna', 'outlet': '연합뉴스', 'checked': '2000.01.01.',
       'evidence': "기사 머리 '연합뉴스', 본문 '(서울=연합뉴스)'"},
      {'url': 'https://www.reprint.example/news/mt/', 'outlet': '머니투데이', 'checked': '2000.01.01.',
       'evidence': "기사 머리 '머니투데이'"},
    ]}
    rules = ex.Rules(base)
    yna_center = ('연합뉴스 한민족센터', 'https://www.koreancenter.or.kr/news/articleView.html?idxno=1')
    # 확인 기록이 있으면 링크 이름이 없어도 원매체로 센다(정규화 URL로 대조: www·끝 슬래시 무시)
    self.assertEqual(rules.count_outlets([{'name': n, 'url': u} for n, u in
                                          (yna_center, ('', 'https://reprint.example/news/yna'))]), 1)
    self.assertEqual(rules.count_outlets([{'name': n, 'url': u} for n, u in
                                          (('아시아경제', 'https://view.asiae.co.kr/1'),
                                           ('', 'https://reprint.example/news/yna'))]), 2)
    self.assertEqual(rules.count_outlets([{'name': n, 'url': u} for n, u in
                                          (('파이낸셜뉴스', 'https://www.fnnews.com/1'),
                                           ('', 'https://reprint.example/news/mt'))]), 2)
    # 확인 기록이 링크 이름보다 먼저다
    self.assertEqual(rules.count_outlets([{'name': n, 'url': u} for n, u in
                                          (('파이낸셜뉴스', 'https://www.fnnews.com/1'),
                                           ('파이낸셜뉴스', 'https://reprint.example/news/mt'))]), 2)
    # 칩 이름은 모니터 링크 이름과 같은 '원매체·사이트' 형식, 확인 기록이 없으면 사이트 이름(도메인)
    self.assertEqual(rules.source_name('https://reprint.example/news/mt'), '머니투데이·reprint.example')
    self.assertEqual(rules.source_name('https://reprint.example/news/other'), 'reprint.example')
    self.assertFalse(rules.unattributed_republished('', 'https://reprint.example/news/yna'))
    self.assertTrue(rules.unattributed_republished('', 'https://reprint.example/news/other'))

  def test_mixed_site_attribution_applies_to_one_article(self):
    # 자체 기사도 싣는 언론사(mixed_suffixes, rules.json의 WBTV)의 전재 기사: 확인 기록(attributions)은 그 기사 하나에만
    # 적용된다. 확인 기록이 없는 그 언론사 기사·포털의 그 언론사 이름 링크는 그 언론사 한 곳으로 센다. 기사 주소는 가상이다.
    base = json.loads(ex.DEFAULTS['rules'].read_text(encoding='utf-8'))
    reprint = 'https://www.wbtv.com/2026/11/15/reprint-example/'
    base['republisher_domains'] = {**base['republisher_domains'], 'attributions': [
      {'url': reprint, 'outlet': 'AP', 'checked': '2000.01.01.', 'evidence': "기사 표기 'By The Associated Press', '(AP) —'"}]}
    rules = ex.Rules(base)
    self.assertEqual(rules.source_name(reprint), 'AP·WBTV')
    self.assertEqual(rules.source_kind('', reprint), 'media')
    self.assertFalse(rules.unattributed_republished('', reprint))
    count = lambda *pairs: rules.count_outlets({'name': n, 'url': u} for n, u in pairs)  # noqa: E731
    self.assertEqual(count(('코리아타임스·연합', 'https://www.koreatimes.co.kr/x'), ('', reprint)), 2)
    self.assertEqual(count(('', 'https://apnews.com/article/x'), ('', reprint)), 1)   # AP 원사이트 기사와 전재는 한 매체
    own = 'https://www.wbtv.com/2026/11/20/other-story/'
    self.assertEqual(rules.source_name(own), 'WBTV')
    self.assertFalse(rules.unattributed_republished('', own))
    self.assertEqual(count(('', own), ('로이터', 'https://www.reuters.com/x')), 2)
    self.assertEqual(count(('WBTV', 'https://finance.yahoo.com/news/x'), ('로이터', 'https://www.reuters.com/x')), 2)
    self.assertEqual(count(('wbtv.com', 'https://finance.yahoo.com/news/x'), ('로이터', 'https://www.reuters.com/x')), 2)
    self.assertEqual(count(('', own), ('', reprint)), 2)                       # 자체 기사 + AP 전재 = 2곳
    self.assertEqual(count(('', own), ('WBTV', 'https://finance.yahoo.com/news/x')), 1)  # 같은 WBTV
    self.assertNotIn('wbtv', rules.republisher_labels)


class RegistryFileTest(ExportTestCase):
  def test_missing_file_warns_and_keeps_monitor_cases(self):
    self.fx.registry_path.unlink()
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상은행 모니터 사고\n핵심 요약: A.\n출처: [가상감독원](https://www.fsa.example/x)',
    ]), events=manifest(('가상은행', 'https://www.fsa.example/x')))
    outputs, report = self.fx.run()
    self.assertEqual(len(outputs['incidents.json']['cases']), 1)
    self.assertIsNone(outputs['incidents.json']['registry'])
    self.assertTrue(any('기준 데이터가 없어' in w for w in report.warnings))
    self.assertEqual(ex.main([str(a) for a in self._argv()]), 0)

  def _argv(self):
    fx = self.fx
    return ['--vuln-db', fx.db, '--vuln-output', fx.output, '--vuln-receipts', fx.receipts,
            '--incident-dir', fx.incident, '--note-root', fx.note_root, '--out-dir', fx.site / 'data',
            '--report', fx.site / 'reports' / 'r.json', '--protected', fx.root / 'newsletter',
            '--registry', fx.registry_path, '--reviewed-analyses', fx.reviewed_path,
            '--watchlist', fx.watchlist_path, '--rules', fx.rules_path]

  def test_single_configured_path_without_fallback(self):
    # 기본 경로는 rules.json의 한 곳뿐이다. 예비 경로를 찾아다니지 않는다.
    rules = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    self.assertEqual(rules['incident_registry']['path'],
                     '~/newsletter/financial-incident-monitor/reference/financial-incidents-2026.json')
    self.assertNotIn('paths', rules['incident_registry'])
    configured = self.fx.registry_path
    self.assertEqual(ex.resolve_registry_path(None, str(configured)), configured)
    explicit = self.fx.root / 'x.json'
    self.assertEqual(ex.resolve_registry_path(explicit, str(configured)), explicit)
    self.assertIsNone(ex.resolve_registry_path(None, ''))
    self.assertEqual(ex.resolve_registry_path(None, '~/a.json'), Path.home() / 'a.json')
    # 설정 경로에 파일이 없으면 다른 곳의 같은 이름 파일이 있어도 읽지 않고 경고만 남긴다
    rules['incident_registry']['path'] = str(self.fx.root / 'missing' / 'financial-incidents-2026.json')
    custom = self.fx.root / 'rules.json'
    custom.write_text(json.dumps(rules, ensure_ascii=False), encoding='utf-8')
    argv = [a for a in self._argv() if a not in ('--registry', self.fx.registry_path)]
    args = ex.parse_args([str(a) for a in argv] + ['--rules', str(custom)])
    outputs, report = ex.run(args)
    self.assertIsNone(outputs['incidents.json']['registry'])
    self.assertTrue(any('기준 데이터가 없어' in w for w in report.warnings))

  def test_malformed_registry_fails_without_writing(self):
    good = reg_event('정상', urls=('https://www.wire-a.example/1', 'https://www.news-c.example/1'))
    broken_cases = {
      'json': '{"schema": ',
      'schema': {'schema': 'financial-incident-registry/2', 'events': []},
      'events': {'schema': 'financial-incident-registry/1', 'events': {}},
      'urls': {'schema': 'financial-incident-registry/1', 'events': [{**good, 'urls': 'https://www.wire-a.example/1'}]},
      'missing': {'schema': 'financial-incident-registry/1',
                  'events': [{k: v for k, v in good.items() if k != 'verification'}]},
      'key': {'schema': 'financial-incident-registry/1', 'events': [{**good, 'event_key': 'incident|다른|data_leak|2026-11'}]},
      'period': {'schema': 'financial-incident-registry/1',
                 'events': [{**good, 'period': '2026-13', 'event_key': 'incident|정상|data_leak|2026-13'}]},
      'duplicate': {'schema': 'financial-incident-registry/1', 'events': [good, dict(good)]},
      'facts': {'schema': 'financial-incident-registry/1', 'events': [{**good, 'facts': [{'type': 'count'}]}]},
      'excluded': {'schema': 'financial-incident-registry/1', 'events': [], 'excluded_non_official': [{'key': 3}]},
      'not_incidents': {'schema': 'financial-incident-registry/1', 'events': [], 'not_incidents': [3]},
      'empty_title': {'schema': 'financial-incident-registry/1', 'events': [{**good, 'title': '  '}]},
      'empty_subject': {'schema': 'financial-incident-registry/1',
                        'events': [{**good, 'subject': '', 'event_key': 'incident||data_leak|2026-11'}]},
      'symbol_subject': {'schema': 'financial-incident-registry/1',
                         'events': [{**good, 'subject': '··', 'event_key': 'incident||data_leak|2026-11'}]},
      # 원문 대조: 객체, 실제 날짜의 YYYY-MM-DD, 정해진 결과 값만
      'source_check_type': {'schema': 'financial-incident-registry/1', 'events': [{**good, 'source_check': '2026-11-26'}]},
      'source_check_date': {'schema': 'financial-incident-registry/1',
                            'events': [{**good, 'source_check': {'checked_at': '2026.11.26.', 'result': '일치'}}]},
      'source_check_day': {'schema': 'financial-incident-registry/1',
                           'events': [{**good, 'source_check': {'checked_at': '2026-02-30', 'result': '일치'}}]},
      'source_check_result': {'schema': 'financial-incident-registry/1',
                              'events': [{**good, 'source_check': {'checked_at': '2026-11-26', 'result': '부분 일치'}}]},
      'source_check_missing': {'schema': 'financial-incident-registry/1',
                               'events': [{**good, 'source_check': {'checked_at': '2026-11-26'}}]},
    }
    for label, content in broken_cases.items():
      with self.subTest(label):
        text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
        self.fx.registry_path.write_text(text, encoding='utf-8')
        with self.assertRaises(ex.RegistryFormatError):
          self.fx.run()
        self.assertEqual(ex.main([str(a) for a in self._argv()]), 2)
        self.assertFalse((self.fx.site / 'data').exists())

  def test_registry_file_is_only_read(self):
    self.fx.registry([reg_event('정상', urls=('https://www.wire-a.example/1', 'https://www.news-c.example/1'))])
    before = (self.fx.registry_path.stat().st_mtime_ns, self.fx.registry_path.read_bytes())
    self.assertEqual(ex.main([str(a) for a in self._argv()]), 0)
    self.assertEqual(before, (self.fx.registry_path.stat().st_mtime_ns, self.fx.registry_path.read_bytes()))
    self.assertEqual(sorted(p.name for p in self.fx.registry_path.parent.iterdir()), ['financial-incidents-2026.json'])


class SeverityTest(ExportTestCase):
  def test_first_bands_and_unknown(self):
    self.assertEqual(ex.severity_of(None), '미확인')
    self.assertEqual(ex.severity_of(10.0), '심각')
    self.assertEqual(ex.severity_of(9.0), '심각')
    self.assertEqual(ex.severity_of(8.9), '높음')
    self.assertEqual(ex.severity_of(7.0), '높음')
    self.assertEqual(ex.severity_of(6.9), '보통')
    self.assertEqual(ex.severity_of(4.0), '보통')
    self.assertEqual(ex.severity_of(3.9), '낮음')
    self.assertEqual(ex.severity_of(0.1), '낮음')
    self.assertEqual(ex.severity_of(0.0), '없음')
    self.assertEqual(ex.parse_score('9.8 (v3.1)'), (9.8, '3.1'))
    self.assertEqual(ex.parse_score('미확인'), (None, None))
    self.assertEqual(ex.parse_score(None), (None, None))

  def test_item_without_score_is_marked_unknown(self):
    self.fx.alert('kisa', '1', '점수 없는 공지', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=1', ['CVE-2099-0100'])
    self.fx.alert('msrc', 'CVE-2099-0200', 'MSRC 공지', 'https://msrc.microsoft.com/update-guide/vulnerability',
                  ['CVE-2099-0200'])
    self.fx.alert('cisco', 'https://sec.example.com/a', '예시 제품 공지', 'https://sec.example.com/a',
                  ['CVE-2099-0200'])
    self.fx.con.execute("INSERT INTO msrc VALUES ('CVE-2099-0200', 't', 'Critical', 0, '9.1')")
    outputs, _ = self.fx.run()
    items = {v['title']: v for v in self.vulns(outputs)}
    unknown = items['점수 없는 공지']
    self.assertEqual(unknown['severity'], '미확인')
    self.assertIsNone(unknown['max_cvss'])
    self.assertEqual(unknown['cves'][0]['severity'], '미확인')
    self.assertIsNone(unknown['cves'][0]['epss'])
    self.assertIsNone(unknown['cves'][0]['epss_date'])
    self.assertEqual(items['MSRC 공지']['severity'], '심각')
    self.assertEqual(items['MSRC 공지']['cves'][0]['cvss_source'], 'MSRC CVRF')
    self.assertEqual(items['MSRC 공지']['vendor_rating'], {'label': '심각', 'by': 'Microsoft'})
    # MSRC 점수는 Microsoft가 CNA가 아닐 수 있으므로 다른 기관 공지에 옮기지 않는다
    self.assertEqual(items['예시 제품 공지']['severity'], '미확인')

  def test_nvidia_source_is_published_as_vendor_psirt(self):
    base = 'https://github.com/NVIDIA/product-security/tree/main/2026/'
    self.fx.alert('nvidia', '0001', 'Example Display Driver Update', base + '0001', ['CVE-2099-0101'])
    self.fx.alert('nvidia', '0002', '공지 0002', base + '0002', [f'CVE-2099-{n}' for n in range(10000, 10114)])
    outputs, _ = self.fx.run()
    items = {v['id']: v for v in self.vulns(outputs)}
    self.assertEqual({i: v['cve_total'] for i, v in items.items()}, {'nvidia-0001': 1, 'nvidia-0002': 114})
    for item in items.values():
      self.assertEqual((item['source_name'], item['source_group']), ('NVIDIA PSIRT', '벤더 PSIRT'))

  def test_auto_scores_table_is_used_when_present(self):
    self.fx.con.executescript('''
      CREATE TABLE auto_scores (cve TEXT PRIMARY KEY, score TEXT, checked_at TEXT NOT NULL, attempted_at TEXT, source TEXT);
      CREATE TABLE kev_info (cve TEXT PRIMARY KEY, due_date TEXT);
    ''')
    self.fx.con.execute("INSERT INTO auto_scores VALUES ('CVE-2099-0300', '9.8 (v3.1)', '2026-11-20T09:00:00+09:00', NULL, 'lookup')")
    self.fx.con.execute("INSERT INTO kev_info VALUES ('CVE-2099-0300', '2026-12-11')")
    self.fx.alert('kisa', '1', '점수 있는 공지', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=1', ['CVE-2099-0300'])
    outputs, _ = self.fx.run()
    item = self.vulns(outputs)[0]
    self.assertEqual((item['severity'], item['max_cvss'], item['kev']), ('심각', 9.8, True))
    self.assertEqual(item['cves'][0]['kev_due_date'], '2026-12-11')
    self.assertEqual(item['cves'][0]['cvss_source'], 'CVE.org·NVD')


EPSS_TABLE = '''
  CREATE TABLE epss_scores (cve TEXT PRIMARY KEY, epss REAL NOT NULL, percentile REAL, score_date TEXT,
    checked_at TEXT NOT NULL, source TEXT);
'''


class EpssTest(ExportTestCase):
  """epss_scores(vuln-monitor가 FIRST EPSS를 기록하는 표)를 읽어 CVE별 epss·epss_date를 채운다."""

  def epss(self, cve: str, value, score_date: str | None = '2026-11-24', source: str = 'backfill') -> None:
    self.fx.con.execute('INSERT INTO epss_scores VALUES (?, ?, ?, ?, ?, ?)',
                        (cve, value, 0.5, score_date, '2026-11-25T09:00:00+09:00', source))

  def cves(self, outputs) -> dict[str, dict]:
    return {c['id']: c for item in self.vulns(outputs) for c in item['cves']}

  def test_without_table_epss_stays_empty(self):
    self.fx.alert('kisa', '1', '표 없음', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=1', ['CVE-2099-0400'])
    outputs, report = self.fx.run()
    cve = self.cves(outputs)['CVE-2099-0400']
    self.assertIsNone(cve['epss'])
    self.assertIsNone(cve['epss_date'])
    self.assertEqual(report.counts['epss_table_missing'], 1)
    self.assertEqual(report.counts['vuln_cves_with_epss'], 0)
    ex.validate_public(outputs['vulns.json'])

  def test_values_are_first_probabilities_with_score_date(self):
    self.fx.con.executescript(EPSS_TABLE)
    self.epss('CVE-2099-0401', 0.94372, '2026-11-24', 'alert')
    self.epss('cve-2099-0402', 0.00043, '2026-11-23')  # 소문자로 기록돼도 맞춘다
    self.epss('CVE-2099-0403', 0.0)  # 0도 FIRST가 준 값이면 그대로 싣는다
    self.fx.alert('kisa', '1', '여러 CVE', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=1',
                  ['CVE-2099-0401', 'CVE-2099-0402', 'CVE-2099-0403', 'CVE-2099-0404'])
    outputs, report = self.fx.run()
    cves = self.cves(outputs)
    self.assertEqual((cves['CVE-2099-0401']['epss'], cves['CVE-2099-0401']['epss_date']), (0.94372, '2026-11-24'))
    self.assertEqual((cves['CVE-2099-0402']['epss'], cves['CVE-2099-0402']['epss_date']), (0.00043, '2026-11-23'))
    self.assertEqual(cves['CVE-2099-0403']['epss'], 0.0)
    self.assertIsInstance(cves['CVE-2099-0401']['epss'], float)
    # 표에 없는 CVE는 비워 둔다(FIRST 점수 없음·아직 조회 안 함을 구분하지 않고 추정하지 않음)
    self.assertIsNone(cves['CVE-2099-0404']['epss'])
    self.assertIsNone(cves['CVE-2099-0404']['epss_date'])
    self.assertEqual(report.counts['epss_rows_loaded'], 3)
    self.assertEqual(report.counts['vuln_cves_with_epss'], 3)
    self.assertNotIn('epss_table_missing', report.counts)
    # percentile·checked_at·source는 공개하지 않는다
    text = json.dumps(outputs['vulns.json'], ensure_ascii=False)
    for internal in ('percentile', '2026-11-25T09:00:00', 'backfill'):  # 조회 시각·기록 경로
      self.assertNotIn(internal, text)
    ex.validate_public(outputs['vulns.json'])
    # 위험도(CVSS 등급)는 EPSS로 바뀌지 않는다
    self.assertEqual(self.vulns(outputs)[0]['severity'], '미확인')

  def test_same_cve_gets_epss_in_every_notice(self):
    self.fx.con.executescript(EPSS_TABLE)
    self.epss('CVE-2099-0410', 0.12)
    self.fx.alert('msrc', 'CVE-2099-0410', 'MSRC 공지', 'https://msrc.microsoft.com/update-guide/vulnerability',
                  ['CVE-2099-0410'])
    self.fx.alert('cisco', 'https://sec.example.com/b', '벤더 공지', 'https://sec.example.com/b', ['CVE-2099-0410'])
    outputs, _ = self.fx.run()
    self.assertEqual([i['cves'][0]['epss'] for i in self.vulns(outputs)], [0.12, 0.12])

  def test_invalid_rows_are_dropped_not_corrected(self):
    self.fx.con.executescript(EPSS_TABLE)
    self.epss('CVE-2099-0420', 1.5)        # 범위 밖
    self.epss('CVE-2099-0421', -0.01)      # 범위 밖
    self.epss('CVE-2099-0422', '45.20%')   # 퍼센트 문자열(REAL 열에도 문자열로 남는다)
    self.epss('CVE-2099-0423', 'abc')
    self.epss('NOT-A-CVE', 0.3)
    self.epss('CVE-2099-0424', 0.25, '2026-13-40')  # 없는 날짜 → 기준일만 비운다
    self.epss('CVE-2099-0425', 0.25, '2026.11.24.')
    self.epss('CVE-2099-0426', 0.25, None)
    ids = ['CVE-2099-0420', 'CVE-2099-0421', 'CVE-2099-0422', 'CVE-2099-0423', 'CVE-2099-0424',
           'CVE-2099-0425', 'CVE-2099-0426']
    self.fx.alert('kisa', '1', '이상한 값', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=1', ids)
    outputs, report = self.fx.run()
    cves = self.cves(outputs)
    for cve in ids[:4]:
      self.assertIsNone(cves[cve]['epss'], cve)
      self.assertIsNone(cves[cve]['epss_date'], cve)
    for cve in ids[4:]:
      self.assertEqual((cves[cve]['epss'], cves[cve]['epss_date']), (0.25, None), cve)
    self.assertEqual(report.counts['epss_rows_invalid'], 5)
    self.assertEqual(report.counts['epss_rows_loaded'], 3)

  def test_case_variant_duplicates_resolve_the_same_regardless_of_row_order(self):
    # 표 계약(대문자 PK) 밖의 경우: 기준일이 늦은 값, 같으면 대문자 행. 행 저장 순서에 기대지 않는다.
    cases = [
      ('CVE-2099-0450', 0.9, '2026-11-25', 'cve-2099-0450', 0.1, '2026-11-01', (0.9, '2026-11-25')),
      ('CVE-2099-0451', 0.1, '2026-11-01', 'cve-2099-0451', 0.9, '2026-11-25', (0.9, '2026-11-25')),
      ('CVE-2099-0452', 0.2, '2026-11-24', 'Cve-2099-0452', 0.8, '2026-11-24', (0.2, '2026-11-24')),
      ('CVE-2099-0453', 0.3, None, 'cve-2099-0453', 0.7, '2026-11-24', (0.7, '2026-11-24')),
    ]
    for reverse in (False, True):
      with self.subTest(reverse=reverse):
        self.tearDown()
        self.setUp()
        self.fx.con.executescript(EPSS_TABLE)
        for upper, u_value, u_date, other, o_value, o_date, _ in cases:
          rows = [(upper, u_value, u_date), (other, o_value, o_date)]
          for cve, value, date in (reversed(rows) if reverse else rows):
            self.epss(cve, value, date)
        self.fx.alert('kisa', '1', '중복', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=1', [c[0] for c in cases])
        outputs, report = self.fx.run()
        cves = self.cves(outputs)
        for upper, *_, expected in cases:
          self.assertEqual((cves[upper]['epss'], cves[upper]['epss_date']), expected, upper)
        self.assertEqual(report.counts['epss_rows_duplicate'], 4)
        self.assertEqual(report.counts['epss_rows_loaded'], 4)

  def test_table_without_score_date_column_still_reads_probability(self):
    self.fx.con.execute('CREATE TABLE epss_scores (cve TEXT PRIMARY KEY, epss REAL NOT NULL, checked_at TEXT)')
    self.fx.con.execute("INSERT INTO epss_scores VALUES ('CVE-2099-0430', 0.5, '2026-11-25T09:00:00+09:00')")
    self.fx.alert('kisa', '1', '기준일 열 없음', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=1', ['CVE-2099-0430'])
    outputs, _ = self.fx.run()
    self.assertEqual((self.cves(outputs)['CVE-2099-0430']['epss'], self.cves(outputs)['CVE-2099-0430']['epss_date']),
                     (0.5, None))

  def test_epss_table_is_only_read(self):
    self.fx.con.executescript(EPSS_TABLE)
    self.epss('CVE-2099-0440', 0.3)
    self.fx.alert('kisa', '1', '읽기 전용', 'https://www.boho.or.kr/kr/bbs/view.do?nttId=1', ['CVE-2099-0440'])
    self.fx.con.commit()
    before = self.fx.db.read_bytes()
    self.assertEqual(ex.main([str(a) for a in self._argv()]), 0)
    self.assertEqual(before, self.fx.db.read_bytes())

  def _argv(self):
    fx = self.fx
    return ['--vuln-db', fx.db, '--vuln-output', fx.output, '--vuln-receipts', fx.receipts,
            '--incident-dir', fx.incident, '--note-root', fx.note_root, '--out-dir', fx.site / 'data',
            '--report', fx.site / 'reports' / 'r.json', '--protected', fx.root / 'newsletter',
            '--registry', fx.registry_path, '--reviewed-analyses', fx.reviewed_path,
            '--watchlist', fx.watchlist_path]


class EmptyInputTest(unittest.TestCase):
  def test_missing_inputs_give_empty_but_valid_outputs(self):
    with tempfile.TemporaryDirectory() as tmp:
      root = Path(tmp)
      args = ex.parse_args(['--vuln-db', str(root / 'no.db'), '--vuln-output', str(root / 'o'),
                            '--vuln-receipts', str(root / 'r'), '--incident-dir', str(root / 'i'),
                            '--note-root', str(root / 'n'), '--out-dir', str(root / 'data'),
                            '--report', str(root / 'rep.json'), '--protected', str(root / 'newsletter'),
                            '--registry', str(root / 'none' / 'financial-incidents-2026.json'),
                            '--reviewed-analyses', str(root / 'none' / 'vuln-analyses.json'),
                            '--watchlist', str(root / 'none' / 'financial-watchlist.json')])
      outputs, report = ex.run(args)
      self.assertEqual(outputs['vulns.json']['items'], [])
      self.assertEqual(outputs['incidents.json']['cases'], [])
      self.assertIsNone(outputs['incidents.json']['registry'])
      self.assertEqual(outputs['meta.json']['counts']['vulns'], 0)
      self.assertEqual(len(report.warnings), 5)  # 검토 통과 분석 파일·취약점 DB·사고 출력 폴더·기준 데이터·감시 목록 없음


class ReportExclusionTest(ExportTestCase):
  """보고 단위 제외 목록: 보고 파일 + 항목 번호 + 제목 앞부분으로 모니터 항목만 뺀다."""

  def custom_rules(self, items: list[dict]) -> Path:
    rules = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    rules['report_exclusions']['items'] = items
    path = self.fx.root / 'rules.json'
    path.write_text(json.dumps(rules, ensure_ascii=False), encoding='utf-8')
    return path

  def rule(self, report: str, index: int, title: str) -> dict:
    return {'report': report, 'index': index, 'title_prefix': title, 'reason': '시험 사유',
            'decided': '2000.01.01.', 'basis': '시험 근거'}

  def test_title_mismatch_warns_and_keeps_item(self):
    # 보고가 바뀌어 번호 자리에 다른 항목이 오면 빼지 않고 경고한다. 목록 제목이 다른 번호에 있어도 빼지 않는다.
    moved = '가상카드 가맹점 정보 유출'
    custom = self.custom_rules([self.rule('2026-11-20_0800', 1, moved)])
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상은행 고객 정보 유출\n핵심 요약: A.\n'
      '출처: [가상경제신문](https://www.news-e.example/m1) · [가상통신](https://www.wire-a.example/m1)',
      f'2. [중요] {moved}\n핵심 요약: B.\n'
      '출처: [가상전자신문](https://www.news-b.example/m2) · [가상보안신문](https://www.news-j.example/m2)',
    ]), events=manifest(('가상은행', 'https://www.news-e.example/m1'), ('가상카드', 'https://www.news-b.example/m2')))
    outputs, report = ex.run(self.fx.args('--rules', str(custom)))
    self.assertEqual(sorted(e['title'] for e in self.entries(outputs)), sorted(['가상은행 고객 정보 유출', moved]))
    self.assertEqual(report.excluded['incident:report_exclusion'], 0)
    self.assertEqual([x['status'] for x in report.report_exclusions], ['title_mismatch'])
    self.assertEqual(len(report.warnings), 1)
    self.assertIn('제목이 달라 빼지 않음: 2026-11-20_0800 1번', report.warnings[0])
    self.assertIn('2번 항목과 맞음', report.warnings[0])
    self.assertIn('제목이 달라 빼지 않음(경고)', ex.summary_text(report))

  def test_missing_index_warns(self):
    custom = self.custom_rules([self.rule('2026-11-20_0800', 3, '가상은행 고객 정보 유출')])
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상은행 고객 정보 유출\n핵심 요약: A.\n'
      '출처: [가상경제신문](https://www.news-e.example/m1) · [가상통신](https://www.wire-a.example/m1)',
    ]), events=manifest(('가상은행', 'https://www.news-e.example/m1')))
    outputs, report = ex.run(self.fx.args('--rules', str(custom)))
    self.assertEqual([e['title'] for e in self.entries(outputs)], ['가상은행 고객 정보 유출'])
    self.assertEqual([x['status'] for x in report.report_exclusions], ['index_not_found'])
    self.assertEqual(len(report.warnings), 1)
    self.assertIn('번호가 보고에 없어 빼지 않음: 2026-11-20_0800 3번', report.warnings[0])
    self.assertIn('1번 항목과 맞음', report.warnings[0])

  def test_title_prefix_and_spacing(self):
    # 제목 앞부분만 적어도 맞고, 공백 차이는 무시한다
    custom = self.custom_rules([self.rule('2026-11-20_0800', 1, '가상은행  고객 정보')])
    self.fx.incident_report('2026-11-20_0800', report_md('2026.11.20. 08:02', [
      '1. [중요] 가상은행 고객 정보 유출…당국 점검\n핵심 요약: A.\n'
      '출처: [가상경제신문](https://www.news-e.example/m1) · [가상통신](https://www.wire-a.example/m1)',
      '2. [중요] 가상카드 고객 정보 유출\n핵심 요약: B.\n'
      '출처: [가상경제신문](https://www.news-e.example/m2) · [가상통신](https://www.wire-a.example/m2)',
    ]), events=manifest(('가상은행', 'https://www.news-e.example/m1'), ('가상카드', 'https://www.news-e.example/m2')))
    outputs, report = ex.run(self.fx.args('--rules', str(custom)))
    self.assertEqual([e['title'] for e in self.entries(outputs)], ['가상카드 고객 정보 유출'])
    self.assertEqual(report.excluded['incident:report_exclusion'], 1)
    self.assertEqual(report.warnings, [])

  WIRE = '미 가상부처, 가상거래소 해킹 자금 몰수 소송 제기'
  PG = '가상PG사 3곳 정보 유출…가상당국, 주요 PG사 소집'
  REASON = '정책기관 조치를 보도로만 다룬 규칙 시행 전 보고'
  PG_SUBJECT = 'PG사-가상페이먼츠-XY정보통신-AB결제'

  def sample_reports(self) -> None:
    """두 회차 보고(제목·번호·원문 URL·manifest)와 같은 사건의 기준 데이터 카드(가상 사건)."""
    wire_urls = ['https://www.news-k.example/world/x1', 'https://news.example/crypto/x1']
    pg_urls = ['https://www.news-b.example/x2', 'https://www.news-j.example/news/articleView.html?idxno=1']
    self.fx.incident_report('2026-11-24_0800', report_md('2026.11.24. 08:04', [
      f'1. [중요] {self.WIRE}\n핵심 요약: 민사 몰수 소송.\n'
      f'출처: [가상타임스·가상통신]({wire_urls[0]}) · [가상코인뉴스]({wire_urls[1]})',
    ]), events=[{'domain': 'incident', 'subject': '가상거래소', 'event_type': 'breach', 'period': '2026-10',
                 'title': 't', 'facts': [], 'urls': wire_urls}])
    self.fx.incident_report('2026-11-24_1400', report_md('2026.11.24. 14:03', [
      f'1. [중요] {self.PG}\n핵심 요약: 3곳 유출.\n출처: [가상전자신문]({pg_urls[0]}) · [가상보안신문]({pg_urls[1]})',
      '2. [중요] 가상저축은행 고객 418명 정보 유출\n핵심 요약: 418명.\n'
      '출처: [가상경제신문](https://www.news-e.example/s1) · [가상통신](https://www.wire-a.example/s1)',
    ]), events=[
      {'domain': 'incident', 'subject': self.PG_SUBJECT, 'event_type': 'data_leak',
       'period': '2026-11', 'title': 't', 'facts': [], 'urls': pg_urls},
      {'domain': 'incident', 'subject': '가상저축은행', 'event_type': 'data_leak', 'period': '2026-11',
       'title': 't', 'facts': [], 'urls': ['https://www.news-e.example/s1']},
    ])
    self.fx.registry([
      reg_event('가상거래소', event_type='breach', period='2026-10', scope='해외 금융', sector='가상자산(해외)',
                title='가상거래소 대규모 해킹(기준 데이터)', monitor_reports=['output/2026-11-24_0800.md'],
                urls=(wire_urls[0], 'https://www.wire-tv.example/2026/11/15/x1')),
      reg_event(self.PG_SUBJECT, sector='PG·VAN', title='PG·VAN 3곳 정보 유출(기준 데이터)',
                monitor_reports=['output/2026-11-24_1400.md'], urls=tuple(pg_urls)),
    ])

  def listed(self, report: str, title: str) -> dict:
    return {**self.rule(report, 1, title), 'reason': self.REASON}

  def cases_by_title(self, outputs) -> dict[str, list[str]]:
    return {c['title']: [f'{e["origin"]}:{e["title"]}' for e in c['entries']] for c in outputs['incidents.json']['cases']}

  def test_listed_monitor_items_drop_and_registry_cards_stay(self):
    self.sample_reports()
    wire, pg, sav = '가상거래소 대규모 해킹(기준 데이터)', 'PG·VAN 3곳 정보 유출(기준 데이터)', '가상저축은행 고객 418명 정보 유출'
    # 목록이 없으면 두 모니터 항목이 같은 사건의 기준 데이터 카드와 한 줄기로 묶여 실린다
    before, _ = ex.run(self.fx.args('--rules', str(self.custom_rules([]))))
    self.assertEqual(self.cases_by_title(before), {
      wire: [f'registry:{wire}', f'monitor:{self.WIRE}'], pg: [f'registry:{pg}', f'monitor:{self.PG}'], sav: [f'monitor:{sav}']})
    # 한 항목 목록: 그 항목만 빠진다
    one, _ = ex.run(self.fx.args('--rules', str(self.custom_rules([self.listed('2026-11-24_1400', self.PG)]))))
    self.assertEqual(self.cases_by_title(one), {
      wire: [f'registry:{wire}', f'monitor:{self.WIRE}'], pg: [f'registry:{pg}'], sav: [f'monitor:{sav}']})
    # 두 항목 목록: 그 줄기에서 모니터 항목만 빠지고 기준 데이터 카드와 같은 보고의 다른 항목은 남는다
    both = self.custom_rules([self.listed('2026-11-24_0800', self.WIRE), self.listed('2026-11-24_1400', self.PG)])
    outputs, report = ex.run(self.fx.args('--rules', str(both)))
    self.assertEqual(self.cases_by_title(outputs), {wire: [f'registry:{wire}'], pg: [f'registry:{pg}'], sav: [f'monitor:{sav}']})
    cases = {c['title']: c for c in outputs['incidents.json']['cases']}
    self.assertEqual(cases[wire]['scope'], '해외 금융')
    self.assertEqual(cases[pg]['scope'], '국내 금융')
    self.assertEqual({e['origin'] for e in cases[pg]['entries']}, {'registry'})
    public = json.dumps(outputs, ensure_ascii=False)
    for text in (self.WIRE, self.PG, '2026-11-24_0800-1', '2026-11-24_1400-1', self.REASON):
      self.assertNotIn(text, public)
    self.assertEqual(outputs['meta.json']['counts']['incident_cases'], 3)
    self.assertEqual(outputs['meta.json']['counts']['incident_entries'], 3)
    # 보고·요약에 사유를 항목 이름과 함께 남긴다
    self.assertEqual(report.excluded['incident:report_exclusion'], 2)
    items = [x for x in report.excluded_items if x['reason'] == 'report_exclusion']
    self.assertEqual([(x['title'], x['detail']) for x in items], [
      (self.WIRE, f'2026-11-24_0800 1번 · {self.REASON} (2000.01.01. 시험 근거)'),
      (self.PG, f'2026-11-24_1400 1번 · {self.REASON} (2000.01.01. 시험 근거)'),
    ])
    self.assertEqual([x['status'] for x in report.report_exclusions], ['excluded', 'excluded'])
    self.assertEqual(report.warnings, [])
    summary = ex.summary_text(report)
    self.assertIn('incident:report_exclusion: 2 (보고 단위 제외 목록)', summary)
    self.assertIn('[보고 단위 제외 목록] 2건 중 2건 뺌', summary)
    self.assertIn(f'2026-11-24_1400 1번 · {self.PG} · {self.REASON} (2000.01.01. 시험 근거) · 뺌', summary)
    # 빠진 항목의 링크 이름은 기준 데이터 출처 이름에 쓰지 않는다(공개된 항목만). 출처 이름표로 돌아간다
    first = cases[wire]['entries'][0]
    self.assertEqual(first['sources'][0]['name'], '가상타임스')
    self.assertEqual(first['basis'], 'media_multi')

  def test_same_item_in_other_report_is_not_dropped(self):
    # 보고 단위다. 같은 제목·번호라도 목록에 없는 보고의 항목은 그대로 싣는다.
    custom = self.custom_rules([self.listed('2026-11-24_0800', self.WIRE)])
    self.fx.incident_report('2026-11-25_0800', report_md('2026.11.25. 08:02', [
      f'1. [후속] {self.WIRE}\n핵심 요약: 후속.\n'
      '출처: [가상와이어](https://www.wire-r.example/b1) · [가상통신](https://www.wire-a.example/b1)',
    ]), events=manifest(('가상거래소', 'https://www.wire-r.example/b1', 'incident', 'breach'), period='2026-10'))
    outputs, report = ex.run(self.fx.args('--rules', str(custom)))
    self.assertEqual([e['title'] for e in self.entries(outputs)], [self.WIRE])
    self.assertEqual(report.excluded['incident:report_exclusion'], 0)
    self.assertEqual([x['status'] for x in report.report_exclusions], ['report_not_found'])
    self.assertEqual(report.warnings, [])  # 목록의 보고가 없으면 공개될 것도 없어 경고하지 않는다
    self.assertIn('발송된 보고에 없음(공개되지 않음)', ex.summary_text(report))

  def test_unsent_report_keeps_its_reason(self):
    # 미발송 보고는 원래대로 report_not_sent로 빠진다(목록 상태는 '발송된 보고에 없음')
    custom = self.custom_rules([self.listed('2026-11-24_0800', self.WIRE)])
    self.fx.incident_report('2026-11-24_0800', report_md('2026.11.24. 08:04', [
      f'1. [중요] {self.WIRE}\n핵심 요약: A.\n'
      '출처: [가상와이어](https://www.wire-r.example/b1) · [가상통신](https://www.wire-a.example/b1)',
    ]), receipt='failed')
    outputs, report = ex.run(self.fx.args('--rules', str(custom)))
    self.assertEqual(self.entries(outputs), [])
    self.assertEqual(report.excluded['incident:report_not_sent'], 1)
    self.assertEqual(report.excluded['incident:report_exclusion'], 0)
    self.assertEqual(report.report_exclusions[0]['status'], 'report_not_found')

  def test_report_file_records_statuses_and_public_files_do_not(self):
    self.sample_reports()
    custom = self.custom_rules([self.listed('2026-11-24_1400', self.PG)])
    argv = RegistryFileTest._argv(self) + ['--rules', custom]
    self.assertEqual(ex.main([str(a) for a in argv]), 0)
    saved = json.loads((self.fx.site / 'reports' / 'r.json').read_text(encoding='utf-8'))
    self.assertEqual([(x['report'], x['index'], x['status']) for x in saved['report_exclusions']],
                     [('2026-11-24_1400', 1, 'excluded')])
    self.assertEqual(saved['excluded']['incident:report_exclusion'], 1)
    # 검토 보고 파일에는 누락 점검이 남는다. 보고 단위 제외는 의도한 제외다
    self.assertEqual(saved['omission_review']['intended'].get('report_exclusion'), 1)
    self.assertEqual(saved['omission_review']['suspected'], [])
    for name in ('vulns.json', 'incidents.json', 'meta.json'):
      text = (self.fx.site / 'data' / name).read_text(encoding='utf-8')
      self.assertNotIn(self.REASON, text)
      self.assertNotIn('report_exclusion', text)

  def test_bad_config_fails(self):
    good = self.rule('2026-11-24_0800', 1, self.WIRE)
    bad = {
      'section': [],
      'items': {'items': {}},
      'not_object': {'items': ['2026-11-24_0800']},
      'missing_reason': {'items': [{k: v for k, v in good.items() if k != 'reason'}]},
      'empty_basis': {'items': [{**good, 'basis': ' '}]},
      'index_zero': {'items': [{**good, 'index': 0}]},
      'index_bool': {'items': [{**good, 'index': True}]},
      'index_text': {'items': [{**good, 'index': '1'}]},
      'report_ext': {'items': [{**good, 'report': '2026-11-24_0800.md'}]},
      'report_path': {'items': [{**good, 'report': 'output/2026-11-24_0800'}]},
      'report_date': {'items': [{**good, 'report': '2026-02-30_0800'}]},
      'report_hour': {'items': [{**good, 'report': '2026-11-24_9900'}]},
      # 키 오타로 목록 전체가 조용히 꺼지지 않는다
      'items_typo': {'itmes': [good]},
      'comment_only': {'_comment': '목록'},
      'empty_section': {},
      'null_items': {'items': None},
      'section_extra': {'items': [good], 'item': []},
      'item_extra': {'items': [{**good, 'titel_prefix': self.WIRE}]},
      'short_title': {'items': [{**good, 'title_prefix': '미 가상'}]},
      'decided': {'items': [{**good, 'decided': '2000-01-01'}]},
      'decided_date': {'items': [{**good, 'decided': '2026.02.30.'}]},
      'duplicate': {'items': [good, {**good, 'title_prefix': self.WIRE + ' 2'}]},
    }
    base = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    for label, section in bad.items():
      with self.subTest(label), self.assertRaises(ex.RulesError):
        ex.Rules(dict(base, report_exclusions=section))
    self.assertEqual(ex.Rules({k: v for k, v in base.items() if k != 'report_exclusions'}).report_exclusions, {})
    # 키가 없을 때만 빈 목록이다. 비우려면 items를 []로 적는다(빈 객체는 실패)
    self.assertEqual(ex.Rules(dict(base, report_exclusions={'_comment': 'x', 'items': []})).report_exclusions, {})
    self.assertEqual(len(ex.Rules(dict(base, report_exclusions={'items': [{**good, 'report': '2026-11-24_2300'}]}))
                         .report_exclusions), 1)
    # 설정 오류면 아무 파일도 쓰지 않는다
    custom = self.custom_rules([{**good, 'index': 0}])
    self.assertEqual(ex.main([str(a) for a in RegistryFileTest._argv(self)] + ['--rules', str(custom)]), 2)
    self.assertFalse((self.fx.site / 'data').exists())


# 국내 금융 판정 시험 목록(가상 기관): 국내로 확인한 이름(바다은행·금융감독원·가람저축은행·가상예금보험공사), 외국은행
# 서울지점(XYBC), 해외 본사 이름 별칭(누리차타드)을 단 국내 법인, 약칭(가온은행)이 있는 국내 법인, 국내 묶음(가상자산)에 있지만
# 국내로 확인하지 않은 이름(업권 묶음만으로 넘겨짚지 않는다)
FILTER_WATCH = [
  {'name': '바다은행', 'aliases': ['Sh바다은행'], 'sector': '은행'},
  {'name': '금융감독원', 'aliases': ['금감원'], 'sector': '금융당국·중앙은행·정책금융기관'},
  {'name': '가람저축은행', 'aliases': [], 'sector': '금융지주·저축은행·협회·정책금융·외국은행 지점'},
  {'name': '가상외국은행 서울지점', 'aliases': ['XYBC'], 'sector': '금융지주·저축은행·협회·정책금융·외국은행 지점'},
  {'name': '누리제일은행', 'aliases': ['누리차타드'], 'sector': '은행'},
  {'name': '한국가온은행', 'aliases': ['가온은행'], 'sector': '은행'},
  {'name': '가상예금보험공사', 'aliases': [], 'sector': '금융지주·저축은행·협회·정책금융·외국은행 지점'},
  {'name': '가상해외거래소', 'aliases': [], 'sector': '가상자산'},
]
# 해외 표지: rules.json과 같은 꼴에 가상 해외 본사 이름(가온그룹)을 넣은 것
FILTER_FOREIGN = ('미국|美|북미|남미|(?<![가-힣])미\\s*가온|가온\\s*그룹|Gaon\\s*group|Gaon\\s*bank|본사|뉴욕|런던|홍콩|싱가포르|'
                  '도쿄|영국|유럽|일본|중국|해외')
FILTER_SCOPE = {**AGENCY_SCOPE, 'domestic_watchlist_names': ['바다은행', '금융감독원', '가람저축은행', '가상예금보험공사'],
                'domestic_when_named': ['누리제일은행', '한국가온은행'], 'domestic_name_aliases': {'한국가온은행': ['가온은행']},
                'foreign_title_regex': FILTER_FOREIGN}


def filter_rules(entries: list[dict] = FILTER_WATCH, **scope) -> ex.Rules:
  rules = ex.Rules(rules_dict(**{**FILTER_SCOPE, **scope}))
  rules.set_watchlist(ex.parse_watchlist({'schema': 'financial-watchlist/1', 'entries': entries}), ex.Report())
  return rules


def rules_dict(**scope) -> dict:
  """rules.json에 시험용 incident_scope 값(SYNTH_SCOPE + scope)을 넣은 설정."""
  base = json.loads(TEST_RULES.read_text(encoding='utf-8'))
  base['incident_scope'].update({**SYNTH_SCOPE, **scope})
  return base


class IncidentFilterTest(ExportTestCase):
  """사고 화면 필터(업권·유형·범위): 후속 제재도 유형 필터에 걸려야 한다. 칩 건수 연동은 src/lib/incidentFilter.test.mjs와 scripts/tests/test_built_out.py가 본다."""

  def item(self, n: int, title: str, url_id: str) -> str:
    return ScopePolicyTest.item(self, n, title, url_id)

  def test_follow_up_sanctions_are_in_types_and_lead_type_stays(self):
    # 회귀: 유형 필터가 사건마다 맨 위 기록 유형(type) 하나만 봐서, 사고 뒤 제재 2건이 유형 '제재'에 걸리지 않았다.
    keys = ['regulation|테스트카드|sanction|2026-03', 'regulation|테스트카드|sanction|2026-07']
    incident = reg_event('테스트카드', period='2025-09', verification='공식', title='테스트카드 해킹으로 12만명 정보 유출',
                         urls=('https://www.fsc.example/a', 'https://www.wire-a.example/a'), related_keys=keys,
                         dates={'occurred': '2025-08', 'detected': '', 'disclosed': '2025-09'})
    sanctions = [reg_event('테스트카드', domain='regulation', event_type='sanction', period=key.split('|')[3], verification='공식',
                           title=title, urls=(url,), related_keys=['incident|테스트카드|data_leak|2025-09'],
                           dates={'occurred': '', 'detected': '', 'disclosed': f'{key.split("|")[3]}-30'})
                 for key, title, url in zip(keys, ('개인정보위, 테스트카드에 과징금', '금융위, 테스트카드 업무정지·과징금'),
                                            ('https://www.pipa.example/b', 'https://www.fsc.example/c'))]
    self.fx.registry([incident, *sanctions])
    outputs, report = self.fx.run()
    cases = outputs['incidents.json']['cases']
    self.assertEqual(len(cases), 1)
    case = cases[0]
    self.assertEqual(case['type'], '정보 유출')                       # 맨 위 기록 유형은 그대로
    self.assertEqual(case['types'], ['정보 유출', '제재'])             # 후속 제재도 유형 필터 태그에 들어간다
    self.assertEqual([e['type'] for e in case['entries']], ['정보 유출', '제재', '제재'])
    self.assertEqual(ex.incident_tag_problems(cases), [])
    self.assertFalse([w for w in report.warnings if '유형 필터 태그' in w])

  def test_tag_problems_catch_types_that_miss_entry_types(self):
    # 내보내기 보고의 점검. 맨 위 유형만 담은 types(이번 문제의 꼴)도 잡는다.
    ok = {'title': '가', 'type': '정보 유출', 'types': ['정보 유출', '제재'],
          'entries': [{'type': '정보 유출'}, {'type': '제재'}, {'type': '제재'}]}
    self.assertEqual(ex.incident_tag_problems([ok]), [])
    bad_cases = {
      'lead_only': dict(ok, types=['정보 유출']),
      'order': dict(ok, types=['제재', '정보 유출']),
      'duplicate': dict(ok, types=['정보 유출', '제재', '제재']),
      'extra': dict(ok, types=['정보 유출', '제재', '침해']),
      'missing': {k: v for k, v in ok.items() if k != 'types'},
      'empty': dict(ok, types=[]),
    }
    for name, bad in bad_cases.items():
      with self.subTest(name):
        self.assertEqual(len(ex.incident_tag_problems([ok, bad])), 1)

  def test_monitor_only_domestic_cases_get_domestic_scope(self):
    # 회귀: 기준 데이터 범위가 없는 모니터 단독 국내 사건(은행 유출, 금감원 조치)이 '미분류'로 남아 범위 '국내 금융' 필터에서
    # 빠졌다. 공개 판정과 같은 근거(사건 기관·제목 주어의 감시 목록 이름)만 쓰고, 국내 기관으로 확인한
    # 이름(domestic_watchlist_names)만 국내로 본다. 외국은행 지점·해외 본사 별칭·국내로 확인하지 않은 이름은 넘겨짚지 않는다.
    self.fx.watchlist(FILTER_WATCH)
    self.fx.incident_report('2026-11-27_0800', report_md('2026.11.27. 08:02', [
      self.item(1, '바다은행도 해킹으로 고객 12명 정보 유출', 'a'),
      self.item(2, '가람저축은행 고객 정보 유출', 'b'),                 # 외국은행 지점이 섞인 묶음이지만 국내로 확인한 이름
      self.item(3, 'XYBC 서울지점 전산 장애', 'c'),                     # 외국은행 지점
      self.item(4, '누리제일은행 고객 정보 유출', 'd'),                 # 국내 법인 이름(domestic_when_named)
      self.item(5, '가상저축은행 고객 정보 유출', 'e'),                 # 목록 밖(표지로만 공개): 근거 없음
      self.item(6, '가상해외거래소 해킹으로 코인 탈취', 'i'),           # 국내 묶음이지만 국내로 확인하지 않은 이름
      self.item(7, '누리차타드, 아시아·아프리카 고객 정보 유출', 'j'),  # 해외 본사 이름 별칭: 국내로 보지 않는다
      self.item(8, '한국가온은행 고객 정보 유출', 'k'),                  # 국내 법인 이름
      self.item(9, '가온은행, 고객 정보 유출', 'l'),                      # 약칭: 국내 법인
      self.item(10, '미 가온그룹 해킹, 가온은행 영향 조사', 'm'),        # 약칭이지만 해외 표지가 있다
    ]), events=manifest(('바다은행', 'https://www.wire-a.example/a'), ('가람저축은행', 'https://www.wire-a.example/b'),
                        ('XYBC', 'https://www.wire-a.example/c', 'incident', 'outage'), ('누리제일은행', 'https://www.wire-a.example/d'),
                        ('가상저축은행', 'https://www.wire-a.example/e'), ('가상해외거래소', 'https://www.wire-a.example/i', 'incident', 'breach'),
                        ('누리차타드', 'https://www.wire-a.example/j'), ('한국가온은행', 'https://www.wire-a.example/k'),
                        ('가온은행', 'https://www.wire-a.example/l'), ('가온은행', 'https://www.wire-a.example/m', 'incident', 'breach')))
    official = lambda n, title, u: f'{n}. [중요] {title}\n핵심 요약: 요약.\n출처: [가상감독원](https://www.fsa.example/{u})'  # noqa: E731
    self.fx.incident_report('2026-11-21_0800', report_md('2026.11.21. 08:02', [   # manifest 없는 보고(subject 없음)
      official(1, '금감원, 가상자산사업자에 보안 점검 요구', 'f'),       # 국내 금융당국 주어
      self.item(2, '가상예금보험공사, 홈페이지 장애', 'g'),             # 설정에 적은 유관기관(묶음과 관계없이)
      official(3, '증선위, 가상증권 점검 착수', 'h'),                   # 목록에 없는 금융당국 주어: 넘겨짚지 않는다
    ]))
    # 바다은행 사건과 한 줄기에 묶이지만(key 매핑) 사건 기관이 목록 밖인 항목(근거 없음)
    self.fx.incident_report('2026-11-28_0800', report_md('2026.11.28. 08:02', [self.item(1, '가상신협도 고객 정보 유출', 'a')]),
                            events=manifest(('가상신협', 'https://www.wire-a.example/a')))
    rules = rules_file(self.fx.root, FILTER_SCOPE, incident_key_links=key_links(('바다은행', '가상신협')))
    outputs, report = ex.run(self.fx.args('--rules', rules))
    got = {c['title']: c['scope'] for c in outputs['incidents.json']['cases']}
    self.assertEqual(got, {
      '가상신협도 고객 정보 유출': '미분류',                            # 바다은행 사건 줄기(메인은 가장 최근 보고). 근거 없는 항목이 함께 실려 미분류
      '가람저축은행 고객 정보 유출': '국내 금융',
      'XYBC 서울지점 전산 장애': '미분류',
      '누리제일은행 고객 정보 유출': '국내 금융',
      '누리차타드, 아시아·아프리카 고객 정보 유출': '미분류',
      '한국가온은행 고객 정보 유출': '국내 금융',
      '가온은행, 고객 정보 유출': '국내 금융',
      '미 가온그룹 해킹, 가온은행 영향 조사': '미분류',
      '가상저축은행 고객 정보 유출': '미분류',
      '가상해외거래소 해킹으로 코인 탈취': '미분류',
      '금감원, 가상자산사업자에 보안 점검 요구': '국내 금융',
      '가상예금보험공사, 홈페이지 장애': '국내 금융',
      '증선위, 가상증권 점검 착수': '미분류',
    })
    joined = next(c for c in outputs['incidents.json']['cases'] if c['title'] == '가상신협도 고객 정보 유출')
    self.assertEqual([e['title'] for e in joined['entries']], ['가상신협도 고객 정보 유출', '바다은행도 해킹으로 고객 12명 정보 유출'])
    review = {x['title']: x['why'] for x in report.scope_review}   # 검토 목록 제목은 화면 카드 제목
    self.assertEqual(review, {
      '가상신협도 고객 정보 유출': '근거 없는 항목이 함께 실림',
      'XYBC 서울지점 전산 장애': '국내로 보지 않는 목록 이름',
      '누리차타드, 아시아·아프리카 고객 정보 유출': '국내로 보지 않는 목록 이름',
      '미 가온그룹 해킹, 가온은행 영향 조사': '국내로 보지 않는 목록 이름',
      '가상해외거래소 해킹으로 코인 탈취': '국내로 보지 않는 목록 이름',
    })
    summary = ex.summary_text(report)
    self.assertIn('[국내 금융 근거 후보가 있으나 미분류로 둔 사건] 5건', summary)
    self.assertIn('가상예금보험공사, 홈페이지 장애 (감시 목록: 가상예금보험공사) → 국내 금융', summary)
    # 근거 없는 항목이 없으면 바다은행 사건은 국내 금융이다(모니터 단독 국내 사건 정탐)
    (self.fx.incident / 'output' / '2026-11-28_0800.md').unlink()
    self.fx.rules_path = rules_file(self.fx.root, FILTER_SCOPE)
    outputs, _ = self.fx.run()
    self.assertEqual({c['title']: c['scope'] for c in outputs['incidents.json']['cases']}['바다은행도 해킹으로 고객 12명 정보 유출'],
                     '국내 금융')
    # 감시 목록이 없으면 국내 금융 근거도 없다
    self.fx.watchlist([])
    outputs, _ = self.fx.run()
    self.assertEqual({c['scope'] for c in outputs['incidents.json']['cases']}, {'미분류'})

  def test_item_with_several_institution_events_is_judged_per_institution(self):
    # 회귀: 한 항목이 원문 URL로 manifest 사건 둘 이상(기관마다 하나)과 이어지면 어느 하나로 확정되지 않아 사건 기관(subject)이
    # 비고 '미분류 · 사건 기관 없음'으로 빠졌다. 그 사건들이 이 항목만 인용한 URL로 이어졌으면 기관마다 판정하고, 모두 국내 금융
    # 감시 목록 이름일 때만 싣는다.
    self.fx.watchlist([*FILTER_WATCH,
                       {'name': '가람증권', 'aliases': [], 'sector': '증권·선물·자산운용·거래소'},
                       {'name': '나래투자증권', 'aliases': [], 'sector': '증권·선물·자산운용·거래소'},
                       {'name': '하늘은행', 'aliases': [], 'sector': '은행'},
                       {'name': '다온카드', 'aliases': [], 'sector': '카드·캐피탈·상호금융·신용정보·보증'},
                       {'name': '해담', 'aliases': [], 'sector': '은행', 'match': 'context'},
                       {'name': '해담뱅크', 'aliases': [], 'sector': '은행'}])
    domestic = [*FILTER_SCOPE['domestic_watchlist_names'], '가람증권', '나래투자증권', '하늘은행', '다온카드', '해담뱅크']
    self.fx.rules_path = rules_file(self.fx.root, {**FILTER_SCOPE, 'domestic_watchlist_names': domestic})
    cases = [  # (제목, 사건 기관들, 실림)
      ('경찰, 가람증권·나래투자증권 해킹 유출 내사 착수', ('가람증권', '나래투자증권'), True),
      ('금감원, 하늘은행·다온카드 현장검사', ('하늘은행', '다온카드'), True),               # 조치라 공식 원문 출처
      ('하늘은행·다온카드·가람증권 고객 정보 유출', ('하늘은행', '다온카드', '가람증권'), True),
      ('가람증권 해킹, 가람증권 고객 정보 유출', ('가람증권', '가람증권'), True),           # 같은 회사가 두 번
      ('가람증권·누리상품권 해킹 정보 유출', ('가람증권', '누리상품권'), False),             # 금융+비금융
      ('가람증권·가상몰 해킹 정보 유출', ('가람증권', '가상몰'), False),                     # 목록 밖 이름이 섞임
      ('가상증권·가상카드 해킹 유출', ('가상증권', '가상카드'), False),                      # 목록 밖 이름 둘
      ('누리제일은행·하늘은행 고객 정보 유출', ('누리제일은행', '하늘은행'), True),          # 국내 법인 이름
      ('누리차타드·하늘은행 고객 정보 유출', ('누리차타드', '하늘은행'), False),            # 해외 본사 이름 별칭
      ('한국가온은행·하늘은행 고객 정보 유출', ('한국가온은행', '하늘은행'), True),
      ('가온은행·하늘은행 고객 정보 유출', ('가온은행', '하늘은행'), True),                  # 약칭
      ('미 가온은행·하늘은행 고객 정보 유출', ('가온은행', '하늘은행'), False),              # 약칭이지만 해외 표지
      ('나래투자증권·가람증권 해킹 정보 유출', ('나래투자증권', '가람증권 가상몰'), False),  # 한 subject에 목록 밖 이름이 섞임
      ('해담·하늘은행 고객 정보 유출', ('해담', '하늘은행'), False),                         # 맥락 필요 이름 단독
    ]
    events, items = [], []
    for n, (title, subjects, _) in enumerate(cases, 1):
      official = title.startswith('금감원')
      url = f'https://www.fsa.example/m{n}' if official else f'https://www.wire-a.example/m{n}'
      for k, subject in enumerate(subjects):
        events += manifest((subject, url, 'incident', ('data_leak', 'breach')[k % 2]))
      items.append(f'{n}. [중요] {title}\n핵심 요약: 요약.\n출처: [가상감독원]({url})' if official else self.item(n, title, f'm{n}'))
    self.fx.incident_report('2026-12-09_1800', report_md('2026.12.09. 18:04', items), events=events)
    outputs, report = self.fx.run()
    # 같은 기관 사건 key를 나눈 항목끼리는 한 줄기로 묶이므로 기록 단위로 본다
    got = {e['title']: c['scope'] for c in outputs['incidents.json']['cases'] for e in c['entries']}
    self.assertEqual(got, {title: '국내 금융' for title, _, shown in cases if shown})
    dropped = {x['title']: x['detail'] for x in report.excluded_items if x['reason'] == 'non_financial_scope'}
    self.assertEqual(dropped, {
      '가람증권·누리상품권 해킹 정보 유출': '미분류 · 비금융 표지 누리상품권',
      '가람증권·가상몰 해킹 정보 유출': '미분류 · 여러 기관 항목에 국내 금융 감시 목록 밖 기관(가상몰)',
      '가상증권·가상카드 해킹 유출': '미분류 · 여러 기관 항목에 국내 금융 감시 목록 밖 기관(가상증권)',
      '누리차타드·하늘은행 고객 정보 유출': '미분류 · 여러 기관 항목에 국내 금융 감시 목록 밖 기관(누리차타드)',
      '미 가온은행·하늘은행 고객 정보 유출': '미분류 · 여러 기관 항목에 국내 금융 감시 목록 밖 기관(가온은행)',
      '나래투자증권·가람증권 해킹 정보 유출': '미분류 · 여러 기관 항목에 국내 금융 감시 목록 밖 기관(가람증권-가상몰)',
      '해담·하늘은행 고객 정보 유출': '미분류 · 여러 기관 항목에 국내 금융 감시 목록 밖 기관(해담)',
    })
    published = {x['title'] for x in report.unclassified_published}   # 범위 대조에 쓰는 판정 기록
    self.assertEqual(published, set(got))
    # 같은 URL을 다른 항목도 인용하면(종합 기사) 어느 기관 사건인지 확정할 수 없어 지금처럼 뺀다
    self.fx.incident_report('2026-12-09_1800', report_md('2026.12.09. 18:04', [
      self.item(1, cases[0][0], 'm1'), self.item(2, '가상몰 해킹 정보 유출', 'm1')]),
      events=manifest(('가람증권', 'https://www.wire-a.example/m1'), ('나래투자증권', 'https://www.wire-a.example/m1', 'incident', 'breach')))
    outputs, _ = self.fx.run()
    self.assertEqual(outputs['incidents.json']['cases'], [])

  def test_remittance_firms_are_domestic_and_keep_list_sector(self):
    # 회귀: 감시 목록에 더한 송금업체가 domestic_watchlist_names에 없으면 미분류였고, 제목의 '금감원'(sector_rules 기타 금융 행)이
    # 목록 업권(전자금융·결제·VAN)보다 먼저 쓰여 기타 금융이었다.
    remit = [*FILTER_WATCH,
             {'name': '가람송금', 'aliases': ['GRpay'], 'sector': '전자금융·결제·VAN'},
             {'name': '나래머니익스프레스', 'aliases': ['NME', 'Narae Money Express'], 'sector': '전자금융·결제·VAN'},
             {'name': '금융위원회', 'aliases': ['금융위'], 'sector': '금융당국·중앙은행·정책금융기관'},
             {'name': '가상중앙은행', 'aliases': [], 'sector': '금융당국·중앙은행·정책금융기관'}]
    domestic = [*FILTER_SCOPE['domestic_watchlist_names'], '가람송금', '나래머니익스프레스']
    rules = filter_rules(remit, domestic_watchlist_names=domestic)
    self.assertEqual(rules.domestic_evidence('가람송금', '가람송금 해킹'), (['가람송금'], []))
    self.assertEqual(rules.domestic_evidence('나래머니익스프레스', 'NME 해킹'), (['나래머니익스프레스'], []))
    for subject, title, sector in (
        ('가람송금', '해외송금업체 가람송금, 해킹으로 약 1억원 탈취 보도…금감원 현장점검', '전자금융·결제'),
        ('가람송금', '가람송금 해킹, 금융위·금융감독원이 점검', '전자금융·결제'),
        ('가람송금', '가람송금 해킹, 가상중앙은행 외환 신고 점검', '전자금융·결제'),   # 같은 묶음의 중앙은행·정책금융기관 이름도 뺀다
        ('바다은행', '바다은행 해킹, 금감원 검사', '은행'),
        ('가람저축은행', '금감원, 가람저축은행 현장점검 착수', '저축은행'),        # 회사 쪽 업권 규칙('저축은행')은 그대로
        ('금융감독원', '금감원, 가상업권 점검', '기타 금융'),                     # subject가 금융당국이면 그대로
        ('', '금감원, 가상업권 점검', '기타 금융'),                               # subject가 없으면 그대로
        ('가상몰', '가상몰 해킹…금감원 점검', '기타 금융'),                       # 목록 밖 subject는 그대로
        ('가람송금 금융감독원', '가람송금 해킹…금감원 현장점검', '기타 금융'),    # subject에 금융당국이 섞이면 그대로
        ('가상중앙은행', '가상중앙은행 전산 장애', '은행')):
      with self.subTest(subject=subject, title=title):
        self.assertEqual(rules.sector(subject, title), sector)
    # 내보내기 전체: 사건 카드 업권과 범위(시험 설정의 domestic_watchlist_names)
    self.fx.watchlist(remit)
    self.fx.rules_path = rules_file(self.fx.root, {**FILTER_SCOPE, 'domestic_watchlist_names': domestic})
    self.fx.incident_report('2026-11-28_0800', report_md('2026.11.28. 08:02', [
      self.item(1, '해외송금업체 가람송금, 해킹으로 약 1억원 탈취 보도…금감원 현장점검', 'a'),
      self.item(2, '해외송금 핀테크 NME, 해킹으로 법인 자금 약 2억원 탈취 보도', 'b'),
    ]), events=manifest(('가람송금', 'https://www.wire-a.example/a', 'incident', 'breach'),
                        ('나래머니익스프레스', 'https://www.wire-a.example/b', 'incident', 'breach')))
    outputs, report = self.fx.run()
    got = {c['title']: (c['sector'], c['scope']) for c in outputs['incidents.json']['cases']}
    self.assertEqual(got, {
      '해외송금업체 가람송금, 해킹으로 약 1억원 탈취 보도…금감원 현장점검': ('전자금융·결제', '국내 금융'),
      '해외송금 핀테크 NME, 해킹으로 법인 자금 약 2억원 탈취 보도': ('전자금융·결제', '국내 금융'),
    })
    self.assertEqual(report.scope_review, [])

  def test_payment_app_is_domestic_payment(self):
    # 회귀: 감시 목록에 결제 앱 회사가 있어도 domestic_watchlist_names에 없으면 미분류였다. 같은 회사 계열 PG사(이름 앞부분이
    # 같다)와 섞이지 않고, 제목의 금감원·경찰 언급으로 업권이 바뀌지 않아야 한다.
    pay_watch = [*FILTER_WATCH,
             {'name': 'XYZ머니', 'aliases': ['엑스와이지머니', 'XYZ MONEY'], 'sector': '전자금융·결제·VAN'},
             {'name': '엑스와이지피지', 'aliases': ['XYZ PG'], 'sector': 'PG·VAN·선불·금융 IT'}]
    domestic = [*FILTER_SCOPE['domestic_watchlist_names'], 'XYZ머니', '엑스와이지피지']
    rules = filter_rules(pay_watch, domestic_watchlist_names=domestic)
    self.assertEqual(rules.domestic_evidence('xyz머니', 'XYZ머니 해킹'), (['XYZ머니'], []))
    self.assertEqual(rules.domestic_evidence('XYZ PG', 'XYZ PG 서버 침해'), (['엑스와이지피지'], []))
    self.assertEqual(rules.sector('XYZ머니', 'XYZ머니 해킹, 금감원 현장점검 착수'), '전자금융·결제')
    self.fx.watchlist(pay_watch)
    self.fx.rules_path = rules_file(self.fx.root, {**FILTER_SCOPE, 'domestic_watchlist_names': domestic})
    self.fx.incident_report('2026-12-08_1800', report_md('2026.12.08. 18:02', [
      self.item(1, 'XYZ머니 해킹, 개인회원 약 1만·가맹점회원 약 2천 명 정보 유출', 'a'),
    ]), events=manifest(('xyz머니', 'https://www.wire-a.example/a', 'incident', 'data_leak')))
    self.fx.incident_report('2026-12-09_1200', report_md('2026.12.09. 12:02', [
      self.item(1, '경찰, XYZ머니 개인정보 유출 사건 수사 착수', 'b'),
    ]), events=manifest(('XYZ머니', 'https://www.wire-a.example/b', 'incident', 'data_leak')))
    outputs, report = self.fx.run()
    got = {(e['title'], c['sector'], c['scope']) for c in outputs['incidents.json']['cases'] for e in c['entries']}
    self.assertEqual(got, {
      ('XYZ머니 해킹, 개인회원 약 1만·가맹점회원 약 2천 명 정보 유출', '전자금융·결제', '국내 금융'),
      ('경찰, XYZ머니 개인정보 유출 사건 수사 착수', '전자금융·결제', '국내 금융'),
    })
    self.assertEqual(report.scope_review, [])

  def test_domestic_evidence_uses_only_publication_grounds(self):
    rules = filter_rules()
    foreign = ([], ['한국가온은행'])
    for subject, title, expected in (
        ('바다은행', '바다은행 고객 정보 유출', (['바다은행'], [])),
        ('sh바다은행', '고객 정보 유출', (['바다은행'], [])),
        (None, '금감원, 가상업권 점검', (['금융감독원'], [])),
        (None, '가상예금보험공사, 홈페이지 장애', (['가상예금보험공사'], [])),
        ('가람저축은행', '가람저축은행 유출', (['가람저축은행'], [])),
        ('xybc', 'XYBC 전산 장애', ([], ['가상외국은행 서울지점'])),
        ('누리차타드', '누리차타드 해킹', ([], ['누리제일은행'])),        # 해외 본사 이름 별칭은 국내 아님
        ('누리제일은행', '누리제일은행 해킹', (['누리제일은행'], [])),    # 국내 법인 이름으로 맞음
        ('한국가온은행', '한국가온은행 해킹', (['한국가온은행'], [])),
        ('가온은행', '가온은행 해킹', (['한국가온은행'], [])),            # 약칭도 국내 법인(domestic_name_aliases)
        ('가온은행', '가온은행, 고객 정보 유출', (['한국가온은행'], [])),
        ('가온은행', '미 가온그룹 해킹', foreign),                         # 명백한 해외 표지가 있으면 국내가 아니다
        ('가온은행', '가온은행 미국 본사 해킹', foreign),
        ('가온은행', '미국 가온은행 해킹', foreign),
        ('가온은행', '美 가온은행 해킹', foreign),
        ('가온은행', 'Gaongroup 해킹 가온은행', foreign),
        ('가온은행', '가온은행 Gaonbank 해킹', foreign),
        ('가온은행', '런던 가온은행 해외 해킹', foreign),
        ('누리차타드', '누리차타드 해킹, 가온은행도 피해', ([], ['누리제일은행'])),   # 해외 본사 별칭은 약칭이 아니다
        ('가온은행', '미 가온은행 해킹', foreign),                         # '미\\s*가온' 분기 단독
        ('가온은행', '미  가온은행 해킹', foreign),                        # 공백 변형
        ('가온은행', 'gaongroup 해킹, 가온은행', foreign),                 # 소문자
        ('가온은행', 'GAONBANK 가온은행 해킹', foreign),
        ('가온은행', 'Ｇａｏｎｇｒｏｕｐ 가온은행 해킹', foreign),       # 전각(NFKC)
        ('가온은행', '가온은행 런던 지점 해킹', foreign),
        ('가온은행', '북미 가온은행 해킹', foreign),
        ('가온은행', '가온은행 홍콩 지점 해킹', foreign),
        ('가온은행', '한미 가온은행 협력 해킹', (['한국가온은행'], [])),   # '한미'의 '미'는 해외 표지가 아니다
        ('한국가온은행', '한국가온은행 미국 본사 해킹', (['한국가온은행'], [])),   # 이름 자체 맞춤에는 표지를 걸지 않는다
        ('가온그룹', '가온그룹 해킹', ([], [])),                          # 목록에 없는 해외 본사 이름
        ('누리차타드', '누리제일은행, 누리차타드 해킹', ([], ['누리제일은행'])),   # 제목 언급은 근거가 아니다(사건 기관은 별칭)
        ('누리차타드', '누리차타드 해킹, 누리제일은행도 피해 조사', ([], ['누리제일은행'])),
        ('가상해외거래소', '가상해외거래소 해킹', ([], ['가상해외거래소'])),     # 업권 묶음(가상자산)으로 넘겨짚지 않는다
        ('가상해외거래소', '금감원, 가상해외거래소 검사', (['금융감독원'], ['가상해외거래소'])),   # 섞이면 국내로 보지 않는다
        ('가상몰', '가상몰 해킹, 바다은행 고객 영향', ([], [])),        # 제목 중간 언급은 근거가 아니다
        (None, '증선위, 가상증권 점검', ([], [])),                      # 목록에 없는 금융당국 주어
        (None, '[속보] 금감원, 가상업권 점검', ([], []))):              # 제목 맨 앞 주어만
      with self.subTest(subject=subject, title=title):
        self.assertEqual(rules.domestic_evidence(subject, title), expected)
    # 배포한 rules.json의 국내 이름 사전: 중복이 없고 두 목록이 겹치지 않는다(어떤 이름이 들었는지는 시험하지 않는다)
    shipped = json.loads(ex.DEFAULTS['rules'].read_text(encoding='utf-8'))['incident_scope']
    names = shipped['domestic_watchlist_names']
    self.assertEqual(len(names), len(set(names)))
    self.assertFalse(set(names) & set(shipped['domestic_when_named']))
    base = rules_dict(**FILTER_SCOPE)
    scope = base['incident_scope']

    def with_scope(**values) -> dict:
      return dict(base, incident_scope=dict(scope, **values))

    # 설정이 없으면 아무 이름도 국내로 보지 않는다
    bare = ex.Rules(dict(base, incident_scope={k: v for k, v in scope.items() if not k.startswith('domestic_')}))
    bare.set_watchlist(ex.parse_watchlist({'schema': 'financial-watchlist/1', 'entries': FILTER_WATCH}), ex.Report())
    self.assertEqual(bare.domestic_evidence('바다은행', '바다은행 유출'), ([], ['바다은행']))
    self.assertEqual(bare.domestic_evidence(None, '가상예금보험공사, 장애'), ([], ['가상예금보험공사']))
    for bad in ('은행', ['은행', ''], [1]):
      with self.subTest(bad=bad), self.assertRaises(ex.RulesError):
        ex.Rules(with_scope(domestic_watchlist_names=bad))
      with self.subTest(named=bad), self.assertRaises(ex.RulesError):
        ex.Rules(with_scope(domestic_when_named=bad))
    for bad in ('가온은행', {'바다은행': ['바다']}, {'한국가온은행': ['은']}, {'한국가온은행': '가온은행'}):  # 형식·목록 밖 이름·짧은 약칭
      with self.subTest(aliases=bad), self.assertRaises(ex.RulesError):
        ex.Rules(with_scope(domestic_name_aliases=bad))
    # 해외 표지 식이 없으면 약칭은 늘 국내로 본다(설정으로 보호를 끈 경우), 약칭 설정이 없으면 약칭은 국내가 아니다
    no_marker = ex.Rules(dict(base, incident_scope={k: v for k, v in scope.items() if k != 'foreign_title_regex'}))
    no_alias = ex.Rules(dict(base, incident_scope={k: v for k, v in scope.items() if k != 'domestic_name_aliases'}))
    for rules_, expected in ((no_marker, (['한국가온은행'], [])), (no_alias, foreign)):
      rules_.set_watchlist(ex.parse_watchlist({'schema': 'financial-watchlist/1', 'entries': FILTER_WATCH}), ex.Report())
      self.assertEqual(rules_.domestic_evidence('가온은행', '미 가온그룹 해킹'), expected)
    for bad in ('(', 7):  # 해외 표지 식이 깨졌거나 문자열이 아님
      with self.subTest(foreign=bad), self.assertRaises(ex.RulesError):
        ex.Rules(with_scope(foreign_title_regex=bad))
    with self.assertRaises(ex.RulesError):  # 약칭이 국내 이름과 같음
      ex.Rules(with_scope(domestic_name_aliases={'한국가온은행': ['바다은행']}))
    with self.assertRaises(ex.RulesError):  # 두 목록에 같은 이름
      ex.Rules(with_scope(domestic_when_named=['바다은행']))

  def test_confirmed_leak_checks_each_mention(self):
    # 부정·미확인 표현은 그 유출 언급에만 붙여 본다(제목 전체에 걸면 확정 유출까지 막는다)
    rules = ex.Rules.load(TEST_RULES)
    for title, expected in (
        ('가상은행 고객 1만명 정보 유출', True), ('가상은행 해킹, 개인정보 유출되지 않았다', False),
        ('개인정보 유출이 확인되지 않았다', False), ('고객 1만명 정보 유출 확인, 추가 유출 여부 조사 중', True),
        ('해킹 시도 차단, 개인정보 유출 없음', False), ('정보 유출 여부 조사 중', False), ('민감정보 유출 가능', False),
        ('유출 가능성 제기', False), ('정보 유출 사실 없어', False), ('유출 피해 없음', False), ('미유출', False),
        ('유출 의심', False), ('유출 정황 포착', False), ('유출됐을 가능성', False), ('유출 안 돼', False),
        ('임직원 35명 유출 추정', True), ('랜섬웨어 공격으로 고객 1만명 정보 유출', True), ('고객 정보 노출', True),
        ('정보유출 1800명 집계', True), ('유출 안내 문자 발송', True), ('해킹 시도 차단', False)):
      with self.subTest(title=title):
        self.assertEqual(rules.confirmed_leak(title), expected)

  def test_monitor_types_follow_leak_standard_and_awkward_ones_are_listed(self):
    # 판단 기준: 유출 인원·정보가 나온 기록은 정보 유출. 모니터 기록만 rules.json
    # monitor_leak_type으로 고치고, 기준 데이터는 고치지 않고 '유형 규칙과 맞지 않는 분류 후보'로 보고한다.
    self.fx.incident_report('2026-11-27_0800', report_md('2026.11.27. 08:02', [
      self.item(1, '가상은행 해킹으로 고객 1만명 정보 유출', 'a'),       # manifest breach → 정보 유출
      self.item(2, '가상증권 협력업체 해킹으로 고객 정보 유출', 'b'),    # manifest supply_chain → 정보 유출
      self.item(3, '가상카드 해킹 시도 차단', 'c'),                       # 유출이 없으면 침해 그대로
      self.item(4, '가상캐피탈 계정 도용으로 고객 2천명 정보 유출', 'd'),  # manifest account_takeover → 정보 유출
      # 유출을 부정하거나 확인하지 않은 언급은 바꾸지 않는다
      self.item(5, '가상신협 해킹 시도 차단, 개인정보 유출 없음', 'e'),
      self.item(6, '가상페이먼츠 서버 침해, 정보 유출 여부 조사 중', 'f'),
      self.item(7, '가상금고 해킹, 개인정보 유출되지 않았다', 'g'),
      # 확정 유출과 추가 조사 표현이 함께 있으면 유출
      self.item(8, '가상저축은행 고객 1만명 정보 유출 확인, 추가 유출 여부 조사 중', 'h'),
      # 규칙 순서가 정보 유출보다 앞선 랜섬웨어 제목도 확정 유출이면 정보 유출
      self.item(9, '가상보험 랜섬웨어 공격으로 고객 1만명 정보 유출', 'i'),
    ]), events=manifest(('가상은행', 'https://www.wire-a.example/a', 'incident', 'breach'),
                        ('가상증권', 'https://www.wire-a.example/b', 'incident', 'supply_chain'),
                        ('가상카드', 'https://www.wire-a.example/c', 'incident', 'breach'),
                        ('가상캐피탈', 'https://www.wire-a.example/d', 'incident', 'account_takeover'),
                        ('가상신협', 'https://www.wire-a.example/e', 'incident', 'breach'),
                        ('가상페이먼츠', 'https://www.wire-a.example/f', 'incident', 'breach'),
                        ('가상금고', 'https://www.wire-a.example/g', 'incident', 'breach'),
                        ('가상저축은행', 'https://www.wire-a.example/h', 'incident', 'breach'),
                        ('가상보험', 'https://www.wire-a.example/i', 'incident', 'ransomware')))
    # manifest가 없는 기록의 제목 분류에도 같은 유출 판단을 쓴다
    official = lambda n, title, u: f'{n}. [중요] {title}\n핵심 요약: 요약.\n출처: [가상감독원](https://www.fsa.example/{u})'  # noqa: E731
    self.fx.incident_report('2026-11-21_0800', report_md('2026.11.21. 08:02', [
      official(1, '금감원, 가상은행 서버 해킹 관련 개인정보 유출 여부 조사', 'j'),
      official(2, '금감원, 가상카드 해킹으로 고객 3천명 정보 유출 확인', 'k'),
    ]))
    self.fx.registry([
      reg_event('가상상호저축은행', event_type='breach', verification='공식', title='가상상호저축은행 해킹으로 5만명 정보 유출',
                urls=('https://www.fsa.example/x',)),
      # 제목 규칙은 제재인데 유형이 침해인 기준 데이터 기록도 후보로 보고한다
      reg_event('가상리스', event_type='breach', verification='공식', title='금융위, 가상리스에 과징금', urls=('https://www.fsc.example/y',)),
      # 랜섬웨어 유형이지만 확정 유출이 나온 기준 데이터 기록도 후보로 보고한다
      reg_event('가상생명', event_type='ransomware', verification='공식', title='가상생명 랜섬웨어 감염, 고객 2만명 정보 유출',
                urls=('https://www.fsa.example/z',)),
    ])
    outputs, report = self.fx.run()
    got = {c['title']: c['type'] for c in outputs['incidents.json']['cases']}
    self.assertEqual(got, {
      '가상은행 해킹으로 고객 1만명 정보 유출': '정보 유출',
      '가상증권 협력업체 해킹으로 고객 정보 유출': '정보 유출',
      '가상카드 해킹 시도 차단': '침해',
      '가상캐피탈 계정 도용으로 고객 2천명 정보 유출': '정보 유출',
      '가상신협 해킹 시도 차단, 개인정보 유출 없음': '침해',
      '가상페이먼츠 서버 침해, 정보 유출 여부 조사 중': '침해',
      '가상금고 해킹, 개인정보 유출되지 않았다': '침해',
      '가상저축은행 고객 1만명 정보 유출 확인, 추가 유출 여부 조사 중': '정보 유출',
      '가상보험 랜섬웨어 공격으로 고객 1만명 정보 유출': '정보 유출',
      '금감원, 가상은행 서버 해킹 관련 개인정보 유출 여부 조사': '침해',   # 전에는 제목 규칙으로 정보 유출이었다
      '금감원, 가상카드 해킹으로 고객 3천명 정보 유출 확인': '정보 유출',
      '가상상호저축은행 해킹으로 5만명 정보 유출': '침해',                  # 기준 데이터 유형은 고치지 않는다
      '금융위, 가상리스에 과징금': '침해',
      '가상생명 랜섬웨어 감염, 고객 2만명 정보 유출': '랜섬웨어',
    })
    self.assertTrue(all(c['types'] == [c['type']] for c in outputs['incidents.json']['cases']))
    self.assertEqual({(x['origin'], x['title'], x['type'], x['title_type']) for x in report.type_review}, {
      ('registry', '가상상호저축은행 해킹으로 5만명 정보 유출', '침해', '정보 유출'),
      ('registry', '금융위, 가상리스에 과징금', '침해', '제재'),
      ('registry', '가상생명 랜섬웨어 감염, 고객 2만명 정보 유출', '랜섬웨어', '정보 유출'),
    })
    self.assertIn('[유형 규칙과 맞지 않는 분류 후보] 3건', ex.summary_text(report))
    base = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    self.assertEqual(base['monitor_leak_type']['from'], ['침해', '계정 탈취', '기타', '공급망', '부정 거래', '랜섬웨어', '서비스 장애'])
    for bad in ([], {'from': '침해'}, {'from': ['']}, {'from': ['침해'], 'negation_after_regex': '('}, {'from': ['침해'], 'negation_before_regex': 1}):
      with self.subTest(bad=bad), self.assertRaises(ex.RulesError):
        ex.Rules(dict(base, monitor_leak_type=bad))


def digest_md(day: str, *lines: str) -> str:
  return '\n'.join([f'🗞️ 보안 데일리 다이제스트 · {day} (수집 260건 → 선정 21건)', '', *lines]) + '\n'


CORE = '1. 가상 제품 원격 코드 실행(CVE-2099-0001, 9.8). 초기 침투 경로는 미확인이다. — ' \
       '[가상뉴스](https://news.example/a?idxno=1) · [Example (KR)](https://blog.example/post_(1)/)'
FIELD = '· 가상사 유출 공지 — 조사 중 — [가상뉴스](https://news.example/b)'


class DigestTest(unittest.TestCase):
  """보안 데일리 다이제스트. 운영 파일은 읽지 않는다."""

  TODAY = '2026-11-30'

  def setUp(self):
    self.tmp = tempfile.TemporaryDirectory()
    self.dir = Path(self.tmp.name)
    for name in ('output', 'receipts'):
      (self.dir / name).mkdir()
    self.report = ex.Report()

  def tearDown(self):
    self.tmp.cleanup()

  def digest(self, day: str, *lines: str, status: str | None = 'sent', raw: str | None = None) -> None:
    (self.dir / 'output' / f'{day}.md').write_text(digest_md(day, *lines) if raw is None else raw, encoding='utf-8')
    if status:
      (self.dir / 'receipts' / f'{day}.json').write_text(
        json.dumps({'status': status, 'sha256': 'ab' * 32, 'message_ids': [1]}), encoding='utf-8')

  def export(self, publish: bool = True, **rules):
    config = {'security_digest': {'publish': publish}, 'blocked_domains': ['blocked.example'], **rules}
    self.report = ex.Report()
    days = ex.export_digests(self.dir, ex.Rules(config), self.report, self.TODAY)
    ex.validate_public({'schema': 1, 'generated_at': f'{self.TODAY}T08:30:00+09:00', 'days': days})
    return days

  def texts(self, days) -> list[str]:
    return [i['text'] for d in days for s in d['sections'] for i in s['items']]

  def test_off_by_default_reads_nothing(self):
    self.digest(self.TODAY, '■ 오늘의 핵심', CORE)
    self.assertIs(ex.Rules({}).digests['security_digest'][0], False)
    with mock.patch.object(Path, 'read_text', side_effect=AssertionError('꺼져 있으면 읽지 않는다')):
      self.assertIsNone(self.export(publish=False))
    self.assertEqual((self.report.warnings, dict(self.report.counts)), ([], {}))
    for bad in ('true', 1, None):
      with self.subTest(bad=bad), self.assertRaises(ex.RulesError):
        ex.Rules({'security_digest': {'publish': bad}})
    with self.assertRaises(ex.RulesError):
      ex.Rules({'security_digest': True})
    for bad in ('2026-11-31', '11-30', 20261130, None):
      with self.subTest(publish_from=bad), self.assertRaises(ex.RulesError):
        ex.Rules({'security_digest': {'publish': False, 'publish_from': bad}})

  def test_items_and_sources_are_split_and_kept_as_sent(self):
    self.digest(self.TODAY, '■ 오늘의 핵심', CORE, '', '■ 국내', FIELD, '■ 취약점·패치',
                '· 여러 줄 항목의 첫 줄', '  이어 쓴 줄', '— [가상뉴스](https://news.example/c)')
    self.assertEqual(self.export(), [{'date': self.TODAY, 'sections': [
      {'title': '오늘의 핵심', 'items': [{
        'text': '가상 제품 원격 코드 실행(CVE-2099-0001, 9.8). 초기 침투 경로는 미확인이다.',
        'sources': [{'name': '가상뉴스', 'url': 'https://news.example/a?idxno=1'},
                    {'name': 'Example (KR)', 'url': 'https://blog.example/post_(1)/'}]}]},
      {'title': '국내', 'items': [{'text': '가상사 유출 공지 — 조사 중',
                                 'sources': [{'name': '가상뉴스', 'url': 'https://news.example/b'}]}]},
      {'title': '취약점·패치', 'items': [{'text': '여러 줄 항목의 첫 줄 이어 쓴 줄',
                                      'sources': [{'name': '가상뉴스', 'url': 'https://news.example/c'}]}]},
    ]}])
    self.assertEqual(self.report.warnings, [])

  def test_header_counts_are_not_published(self):
    self.digest(self.TODAY, '■ 오늘의 핵심', CORE)
    self.assertNotRegex(json.dumps(self.export(), ensure_ascii=False), '260|21건|수집|선정')

  def test_unverified_items_are_excluded(self):
    src = '— [가상뉴스](https://news.example/u)'
    for n, text in enumerate(('가상 매체 보도(원문 미확인, 피드 요약 기준).', '가상 취약점 4건 추가(원문 미확인)',
                              '가상 유출(피드 요약 기준)', '가상 공지(제목·요약 기준)', '원문을 확인하지 못했다',
                              '원문 열람 불가', '원문 접근 불가', '원문 확인 전', '원문을 열어 확인하지 못했다', '본문 미확인',
                              'RSS 요약 기준', '원문 확인이 어렵다', '원문 직접 확인 불가',
                              '원문을 직접 열어 확인하지 못했다', '원문을 열어 보지 못했다', '원문을 열지 못함')):
      self.digest(self.TODAY, '■ 오늘의 핵심', CORE, '■ 국내', f'· {text} {src}')
      with self.subTest(text=text):
        self.assertEqual(len(self.texts(self.export())), 1)
        self.assertEqual(self.report.excluded['digest:unverified_source'], 1)
        self.assertEqual(self.report.warnings, [])  # 정해진 제외라 경고가 아니다
    # 사건 내용의 '미확인'은 원문을 확인하지 못했다는 표시가 아니다(발송 문장에 흔한 꼴)
    for text in ('랜섬웨어 조직의 주장(미확인): 공개 예고', '회사 공식 입장 미확인', '침해 범위 미확인', '악용 미확인',
                 '침입 정황 조사(수사기관 미확인)', '고객 안내문 기준 유출 가능성', '피드백을 반영한 보안 기준 개정', '원문 확인 안내',
                 '피드 구독자 수 기준', '원문 확인 전담팀 신설', '법안 원문 유출 경로 미확인', 'RSS 피드 보안 기준 강화', '제목 변경 이전 기준', '원문을 공개했다. 침해 범위 미확인'):
      self.digest(self.TODAY, '■ 국내', f'· {text} {src}')
      with self.subTest(text=text):
        self.assertEqual(self.texts(self.export()), [text])

  def test_heading_marker_excludes_the_section_and_empty_day_is_dropped(self):
    self.digest(self.TODAY, '■ 국내 (원문 미확인)', FIELD)
    self.digest('2026-11-29', '■ 국내', FIELD)
    self.assertEqual([d['date'] for d in self.export()], ['2026-11-29'])
    self.assertEqual(self.report.warnings, [f'보안 다이제스트 {self.TODAY} 건너뜀: 실을 항목이 없음'])

  def test_window_is_thirty_days_including_today(self):
    for day in ('2026-12-01', '2026-11-30', '2026-11-01', '2026-10-31', '2026-11-31'):
      self.digest(day, '■ 국내', FIELD)
    self.digest('notes', '■ 국내', FIELD)
    self.assertEqual([d['date'] for d in self.export()], ['2026-11-30', '2026-11-01'])  # 새 날짜 먼저
    self.assertEqual(self.report.warnings, [])

  def test_only_sent_days_are_published(self):
    for day, status in (('2026-11-30', 'sent'), ('2026-11-29', 'needs_review'), ('2026-11-28', 'sending'),
                        ('2026-11-27', None), ('2026-11-26', None)):
      self.digest(day, '■ 국내', FIELD, status=status)
    (self.dir / 'receipts' / '2026-11-27.json').write_text('{', encoding='utf-8')
    self.assertEqual([d['date'] for d in self.export()], ['2026-11-30'])
    self.assertEqual(self.report.excluded['digest:report_not_sent'], 4)
    # 보내지 않은 날은 정상 제외, 영수증이 깨진 날만 경고
    self.assertEqual(self.report.warnings, ['보안 다이제스트 2026-11-27 건너뜀: 영수증을 읽지 못함'])

  def test_unparsed_day_is_skipped_alone_with_a_warning(self):
    self.digest('2026-11-29', '■ 국내', FIELD)
    bad = {
      '머리말 없음': '■ 국내\n' + FIELD,
      '머리말 날짜': digest_md('2026-11-28', '■ 국내', FIELD),
      '머리말 꼬리': digest_md(self.TODAY, '■ 국내', FIELD).replace('21건)', '21건) 전 항목 원문 미확인', 1),
      '절 앞의 줄': digest_md(self.TODAY, FIELD),
      '절 종류와 다른 항목': digest_md(self.TODAY, '■ 오늘의 핵심', FIELD),
      '꼬리말': digest_md(self.TODAY, '■ 국내', FIELD, '※ 원문 미확인: 1번'),
      '링크 뒤 글': digest_md(self.TODAY, '■ 국내', FIELD + ' 추가 설명'),
      '글 속 링크': digest_md(self.TODAY, '■ 국내', '· [가상](https://news.example/x) 발표 — [가상뉴스](https://news.example/b)'),
      '깨진 링크': digest_md(self.TODAY, '■ 국내', '· 가상 — [가상뉴스](ftp://news.example/b)'),
      '빈 항목': digest_md(self.TODAY, '■ 국내', FIELD, '· '),
      '항목 없음': digest_md(self.TODAY, '■ 국내'),
      '빈 파일': '',
    }
    for name, raw in bad.items():
      self.digest(self.TODAY, raw=raw)
      with self.subTest(name=name):
        self.assertEqual([d['date'] for d in self.export()], ['2026-11-29'])
        self.assertEqual(self.report.excluded['digest:unparsed_day'], 1)
        self.assertEqual(len(self.report.warnings), 1)
        self.assertTrue(self.report.warnings[0].startswith(f'보안 다이제스트 {self.TODAY} 건너뜀: '))
    (self.dir / 'output' / f'{self.TODAY}.md').write_bytes(b'\xff\xfe')
    self.assertEqual([d['date'] for d in self.export()], ['2026-11-29'])
    self.assertEqual(self.report.warnings, [f'보안 다이제스트 {self.TODAY} 건너뜀: 읽지 못함(UnicodeDecodeError)'])

  def test_unpublishable_item_is_dropped_alone_with_a_warning(self):
    # 게시 전 검사가 걸러 게시 전체를 멈출 항목(금지 문자열·차단 도메인·링크 없음)은 그 항목만 미리 뺀다
    cases = {
      '· 링크 없는 항목': '원문 링크 없음',
      '· 가상 — [가상뉴스](https://[bad)': '원문 링크 없음',
      '· 가상 — [가상뉴스](https://blocked.example/a)': '차단 도메인',
      '· 가상(https://sub.blocked.example/a) — [가상뉴스](https://news.example/a)': '차단 도메인',
      '· 가상 — [가상뉴스](https://news.example/telegram-bot-abuse)': '게시 금지 문자열',
      '· 공개된 .env 파일 유출 — [가상뉴스](https://news.example/a)': '게시 금지 문자열',
      '· 가상 — [가상뉴스](https://news.example/home/a)': '게시 금지 문자열',
      '· SHA256 충돌 — [가상뉴스](https://news.example/a)': '게시 금지 문자열',
      '· 가상 — [ ](https://news.example/a)': '원문 링크 없음',  # 매체 이름이 빈 링크
    }
    for line, reason in cases.items():
      self.digest(self.TODAY, '■ 국내', FIELD, line)
      with self.subTest(line=line):
        self.assertEqual(self.texts(self.export()), ['가상사 유출 공지 — 조사 중'])
        self.assertEqual(self.report.excluded['digest:unpublishable_item'], 1)
        self.assertEqual(len(self.report.warnings), 1)
        self.assertTrue(self.report.warnings[0].startswith(f'보안 다이제스트 {self.TODAY} 항목 제외({reason}): '))

  def test_forbidden_section_title_drops_the_section_only(self):
    # 절 제목도 공개 값 검사 대상이다
    for title in ('telegram 동향', '/Users/x 동향', 'blocked.example 동향'):
      self.digest(self.TODAY, '■ 국내', FIELD, f'■ {title}', FIELD)
      with self.subTest(title=title):
        self.assertEqual([s['title'] for s in self.export()[0]['sections']], ['국내'])
        self.assertEqual(len(self.report.warnings), 1)

  def test_value_missed_by_the_filters_drops_the_day_not_the_export(self):
    self.digest('2026-11-29', '■ 국내', FIELD)
    self.digest(self.TODAY, '■ 국내', '· /Users/x 경로 — [가상뉴스](https://news.example/a)')
    with mock.patch.object(ex, 'digest_item_reason', return_value=''):
      self.assertEqual([d['date'] for d in self.export()], ['2026-11-29'])
    self.assertTrue(self.report.warnings[0].startswith(f'보안 다이제스트 {self.TODAY} 건너뜀: 공개 데이터 검증 실패('))

  def test_no_day_at_all_is_empty_with_a_warning(self):
    # 실을 날짜가 하나도 없으면(미발송만, 폴더 없음) 조용히 빈 메뉴를 내지 않는다
    self.digest(self.TODAY, '■ 국내', FIELD, status=None)
    self.assertEqual((self.export(), self.report.warnings), ([], ['보안 다이제스트 최근 30일에 실을 날짜가 하나도 없음']))
    for name in ('output', 'receipts'):
      (self.dir / name).rename(self.dir / 'moved')
      with self.subTest(name=name):
        self.assertEqual((self.export(), self.report.warnings),
                         ([], ['보안 다이제스트 입력 폴더(output·receipts)가 없어 다이제스트를 비워 둔다']))
      (self.dir / 'moved').rename(self.dir / name)

  def test_validate_public_rejects_other_shapes(self):
    item = {'text': '가상', 'sources': [{'name': '가상뉴스', 'url': 'https://news.example/a'}]}
    section = {'title': '국내', 'items': [item]}
    day = {'date': self.TODAY, 'sections': [section]}
    ex.validate_public({'days': [day]})
    ex.validate_public({'days': None})
    for bad in ({'cases': [{'days': []}]}, {'days': {}}, {'days': [dict(day, date='2026-11-31')]},
                {'days': [dict(day, title='x')]}, {'days': [dict(day, sections=[dict(section, kind='x')])]},
                {'days': [dict(day, sections=[dict(section, items=[dict(item, sources=[])])])]},
                {'days': [dict(day, sections=[dict(section, items=[dict(item, text=' ')])])]},
                {'days': [dict(day, sections=[dict(section, items=[
                  dict(item, sources=[{'name': 'x', 'url': 'javascript:alert(1)'}])])])]},
                {'items': [{'date': self.TODAY}]}):
      with self.subTest(bad=bad), self.assertRaises(ValueError):
        ex.validate_public(bad)


AI_HEADS = ('🤖 AI 보안 주간 다이제스트 · {} (지난 7일, 수집 72건 → 선정 2건)',
            'AI 보안 주간 다이제스트 · {} (수집 구간 11.07~11.22, 수집 1,164건 → 선정 2건)')
AI_DAILY_HEADS = ('🤖 AI 보안 데일리 다이제스트 · {} (수집 14건 → 선정 2건)', 'AI 보안 데일리 다이제스트 · {} (수집 1,014건 → 선정 2건)')
# 매일 형식의 다른 이름('AI·기술 동향 데일리 다이제스트'). 위 두 형식도 함께 받는다
AI_TECH_HEADS = ('🤖 AI·기술 동향 데일리 다이제스트 · {} (수집 14건 → 선정 2건)', 'AI·기술 동향 데일리 다이제스트 · {} (수집 1,014건 → 선정 2건)')


class AiDigestTest(unittest.TestCase):
  """AI·기술 동향 메뉴(AI·기술 동향 데일리 다이제스트): 보안 데일리 다이제스트와 다른 채널 값만 본다. 운영 파일은 읽지 않는다."""

  TODAY = '2026-12-07'
  LINES = ('■ 이번 주 핵심', '1. 가상 기법 공개. — [가상 표준](https://standard.example/a), [가상 매체](https://news.example/b)',
           '', '■ 취약점', '■ 연구·기법', '· 가상 연구 — [가상 블로그](https://blog.example/c) · [가상 매체](https://news.example/d)')

  def setUp(self):
    self.tmp = tempfile.TemporaryDirectory()
    self.addCleanup(self.tmp.cleanup)
    self.dir = Path(self.tmp.name)
    for name in ('output', 'receipts'):
      (self.dir / name).mkdir()

  def digest(self, day: str, *lines: str, status: str = 'sent', head: str = AI_HEADS[0]) -> None:
    (self.dir / 'output' / f'{day}.md').write_text('\n'.join([head.format(day), '', *(lines or self.LINES)]), encoding='utf-8')
    (self.dir / 'receipts' / f'{day}.json').write_text(json.dumps({'status': status, 'message_ids': []}), encoding='utf-8')

  def export(self, channel=ex.AI_DIGEST, **section):
    self.report = ex.Report()
    rules = ex.Rules({channel.rules_key: {'publish': True, **section}})
    days = ex.export_digests(self.dir, rules, self.report, self.TODAY, channel)
    ex.validate_public({'days': days})
    return days

  def test_repository_switch_is_separate_and_has_no_start_by_default(self):
    self.assertEqual(ex.Rules.load(ex.DEFAULTS['rules']).digests['ai_security_digest'][1], '0001-01-01')  # publish_from 없음
    self.digest(self.TODAY)
    rules, report = ex.Rules({'security_digest': {'publish': True}}), ex.Report()  # 보안 데일리만 켠 설정
    with mock.patch.object(Path, 'read_text', side_effect=AssertionError('꺼져 있으면 읽지 않는다')):
      self.assertIsNone(ex.export_digests(self.dir, rules, report, self.TODAY, ex.AI_DIGEST))
    self.assertEqual((report.warnings, dict(report.counts)), ([], {}))

  def test_weekly_and_daily_headers_and_comma_joined_sources(self):
    for head in AI_HEADS + AI_DAILY_HEADS + AI_TECH_HEADS:
      self.digest(self.TODAY, head=head)
      with self.subTest(head=head):
        self.assertEqual(self.export(), [{'date': self.TODAY, 'sections': [
          {'title': '이번 주 핵심', 'items': [{'text': '가상 기법 공개.', 'sources': [
            {'name': '가상 표준', 'url': 'https://standard.example/a'}, {'name': '가상 매체', 'url': 'https://news.example/b'}]}]},
          {'title': '연구·기법', 'items': [{'text': '가상 연구', 'sources': [
            {'name': '가상 블로그', 'url': 'https://blog.example/c'}, {'name': '가상 매체', 'url': 'https://news.example/d'}]}]},
        ]}])
        self.assertEqual(self.report.warnings, [])
        self.assertEqual(dict(self.report.counts), {'ai_digest_items': 2, 'ai_digest_days': 1})

  def test_daily_body_with_policy_section(self):
    # 매일 형식: 절 '정책·규제'도 다른 절과 같다
    self.digest(self.TODAY, '■ 오늘의 핵심', '1. 가상 기법 공개. — [가상 표준](https://standard.example/a)', '', '■ 정책·규제',
                '· 가상 AI 법 시행령 예고 — [가상 기관](https://agency.example/b)',
                '· 가상 지침(원문 미확인, 피드 요약 기준) — [가상 매체](https://news.example/c)',
                status='published', head=AI_DAILY_HEADS[0])
    self.assertEqual(self.export(), [{'date': self.TODAY, 'sections': [
      {'title': '오늘의 핵심', 'items': [{'text': '가상 기법 공개.', 'sources': [
        {'name': '가상 표준', 'url': 'https://standard.example/a'}]}]},
      {'title': '정책·규제', 'items': [{'text': '가상 AI 법 시행령 예고', 'sources': [
        {'name': '가상 기관', 'url': 'https://agency.example/b'}]}]},
    ]}])
    self.assertEqual(self.report.excluded['ai_digest:unverified_source'], 1)
    self.assertEqual(self.report.warnings, [])

  def test_ai_tech_body_with_new_sections(self):
    # 새 머리말: 절 이름은 고정하지 않고 '…핵심'만 번호 항목이다. 원문 미확인 항목은 빼고 숫자로 남긴다
    self.digest(self.TODAY, '■ 오늘의 핵심', '1. 가상 모델 공개 — [가상 회사](https://vendor.example/a)', '',
                '■ 모델·제품', '· 가상 제품 출시 — [가상 매체](https://news.example/b)',
                '■ 연구·기술', '· 가상 논문 — [가상 저장소](https://paper.example/c)',
                '· 가상 벤치마크(원문 미확인) — [가상 매체](https://news.example/d)',
                '■ 산업·인프라', '· 가상 데이터센터 투자 — [가상 매체](https://news.example/e) · [가상 기관](https://agency.example/f)',
                '■ 정책·규제', '· 가상 AI 기본법 고시 — [가상 기관](https://agency.example/g)',
                status='published', head=AI_TECH_HEADS[0])
    days = self.export()
    self.assertEqual([(s['title'], [i['text'] for i in s['items']]) for s in days[0]['sections']], [
      ('오늘의 핵심', ['가상 모델 공개']), ('모델·제품', ['가상 제품 출시']), ('연구·기술', ['가상 논문']),
      ('산업·인프라', ['가상 데이터센터 투자']), ('정책·규제', ['가상 AI 기본법 고시'])])
    self.assertEqual(len(days[0]['sections'][3]['items'][0]['sources']), 2)
    self.assertEqual(self.report.excluded['ai_digest:unverified_source'], 1)
    self.assertEqual(self.report.warnings, [])

  def test_old_and_new_headers_are_published_side_by_side(self):
    # 세 머리말 형식(주간·매일·AI·기술 동향 매일)의 회차가 한 화면에 함께 실린다
    for day, head in (('2026-12-07', AI_TECH_HEADS[0]), ('2026-12-06', AI_DAILY_HEADS[0]), ('2026-11-30', AI_HEADS[0])):
      self.digest(day, head=head)
    self.assertEqual([d['date'] for d in self.export(publish_from='2026-11-30')], ['2026-12-07', '2026-12-06', '2026-11-30'])
    self.assertEqual(self.report.warnings, [])

  def test_daily_body_without_items_is_skipped(self):
    # 소식 없는 날은 파일이 없다(경고 없음). 항목 없는 본문이 오면 그 날짜만 건너뛰고 알린다
    self.digest('2026-12-04', head=AI_DAILY_HEADS[0])
    self.digest(self.TODAY, '■ 오늘의 핵심', head=AI_DAILY_HEADS[0].replace('선정 2건', '선정 0건'))
    self.assertEqual([d['date'] for d in self.export()], ['2026-12-04'])
    self.assertEqual(self.report.warnings, [f'AI 보안 다이제스트 {self.TODAY} 건너뜀: 항목이 없음'])

  def test_unknown_or_mixed_header_skips_the_day(self):
    weekly, interval, daily = AI_HEADS[0], AI_HEADS[1], AI_DAILY_HEADS[0]
    for head in ('🤖 AI 보안 주간 다이제스트 · {} (수집 72건 → 선정 2건)', weekly + ' 원문 미확인 1건',
                 '🤖 AI 보안 주간 다이제스트 · {} (지난 7일, 원문 미확인 1건, 수집 72건 → 선정 2건)',
                 # 섞인 형식: 주간 이름에는 구간이 있어야 하고 매일 이름에는 없어야 한다
                 weekly.replace('주간 ', ''), interval.replace('주간 ', ''), daily.replace('수집 14', '지난 1일, 수집 14'),
                 daily.replace('수집 14', ', 수집 14'), daily + ' 원문 미확인 1건', daily.replace('데일리', '일간'),
                 daily.replace('데일리 ', ''),  # 받지 않는 이름
                 daily.replace('데일리', '주간 데일리'),
                 # 새 이름도 구간 표기·주간·다른 표기는 받지 않는다
                 AI_TECH_HEADS[0].replace('수집 14', '지난 1일, 수집 14'),
                 AI_TECH_HEADS[0].replace('수집 14', '수집 구간 11.07~11.22, 수집 14'), AI_TECH_HEADS[0].replace('데일리', '주간'),
                 AI_TECH_HEADS[0].replace('AI·기술', 'AI 기술'), AI_TECH_HEADS[0].replace('데일리 ', '')):
      self.digest(self.TODAY, head=head)
      with self.subTest(head=head):
        self.assertEqual(self.export(), [])
        self.assertEqual(self.report.warnings[0], f'AI 보안 다이제스트 {self.TODAY} 건너뜀: 머리말 형식이나 날짜가 다름')
        self.assertEqual(self.report.excluded['ai_digest:unparsed_day'], 1)

  def test_sent_and_published_days_only(self):
    for day, status in (('2026-12-07', 'published'), ('2026-12-06', 'sent'), ('2026-12-05', 'sending'), ('2026-12-04', 'skipped')):
      self.digest(day, status=status)
    self.assertEqual([d['date'] for d in self.export()], ['2026-12-07', '2026-12-06'])
    self.assertEqual(self.report.excluded['ai_digest:report_not_sent'], 2)

  def test_days_before_publish_from_are_not_published(self):
    for day in ('2026-12-07', '2026-11-30', '2026-11-29', '2026-11-23', '2026-11-07'):
      self.digest(day)
    self.assertEqual([d['date'] for d in self.export(publish_from='2026-11-30')], ['2026-12-07', '2026-11-30'])
    self.assertEqual(self.report.counts['ai_digest_files_out_of_range'], 3)
    self.assertEqual(len(self.export(publish_from='2026-01-01')), 4)  # 시작 날짜가 오래되면 30일 창이 앞선다

  def test_exclusions_use_the_channel_warning(self):
    self.digest(self.TODAY, *self.LINES, '· 링크 없는 항목', '· 가상(원문 미확인) — [가상 매체](https://news.example/e)',
                '· 가상 — [가상 매체](https://news.example/telegram)')
    self.assertEqual(sum(len(s['items']) for s in self.export()[0]['sections']), 2)
    self.assertEqual(self.report.excluded['ai_digest:unverified_source'], 1)
    self.assertEqual(self.report.warnings, [f'AI 보안 다이제스트 {self.TODAY} 항목 제외(원문 링크 없음): 링크 없는 항목',
                                            f'AI 보안 다이제스트 {self.TODAY} 항목 제외(게시 금지 문자열): 가상'])

  def test_daily_channel_does_not_take_ai_values(self):
    # 보안 데일리 다이제스트는 그대로: published 영수증·쉼표로 이은 출처·AI 머리말을 받지 않는다
    for head, line, status, why in ((digest_md(self.TODAY).splitlines()[0], FIELD, 'published', 'report_not_sent'),
                                    (digest_md(self.TODAY).splitlines()[0], '· 가상 — [가](https://a.example/1), [나](https://b.example/2)',
                                     'sent', 'unparsed_day'),
                                    *((head, FIELD, 'sent', 'unparsed_day') for head in (AI_HEADS[0], AI_DAILY_HEADS[0], AI_TECH_HEADS[0]))):
      self.digest(self.TODAY, '■ 국내', line, status=status, head=head)
      with self.subTest(why=why, head=head):
        self.assertEqual(self.export(ex.DAILY_DIGEST), [])
        self.assertEqual(self.report.excluded[f'digest:{why}'], 1)


OVERSEAS = '해외 금융'


def line(n: int, title: str, *urls: str) -> str:
  """보고 항목 하나. urls의 짧은 이름(a)은 언론사 주소로 바꾸고, http로 시작하면 그대로 쓴다."""
  links = ' · '.join(f'[매체{i}]({link(u)})' for i, u in enumerate(urls))
  return f'{n}. [중요] {title}\n핵심 요약: 요약 {n}.\n출처: {links}'


def link(name: str) -> str:
  return name if name.startswith('http') else f'https://www.wire-a.example/{name}'


def ev(subject: str, urls: str | list[str], items: list[int] | None = None, *args, **kwargs) -> dict:
  return judged_event(subject, [link(u) for u in ([urls] if isinstance(urls, str) else urls)], items or [1], *args, **kwargs)


class JudgmentCase(ExportTestCase):
  """모니터 판정 값(events.json schema 2)·보고 단위 판정 목록·명시 제외 목록 시험의 공통 도구."""

  STEM = '2026-12-20_0800'
  FSS = 'https://www.fsa.example/r'

  def export(self, scope: dict | None = None, **top):
    self.outputs, self.report = ex.run(self.fx.args('--rules', rules_file(self.fx.root, scope, **top)))
    self.review = ex.omission_review(self.report)
    return self.outputs['incidents.json']['cases']

  def titles(self, cases) -> list[list[str]]:
    return sorted(sorted(e['title'] for e in c['entries']) for c in cases)

  def whys(self) -> list[str]:
    return [x['why'] for x in self.report.judgment_review]

  def suspected(self) -> dict[str, str]:
    return {x['title']: x['reason'] for x in self.review['suspected']}


class MonitorJudgmentTest(JudgmentCase):
  """events.json schema 2: 검사, 붙이기, 사건별 판정, 대표 사건."""

  def test_monitor_values_decide_scope_and_sector(self):
    # 낱말 규칙으로는 subject에 금융회사 표지가 없어 빠지던 해외 은행(가상 예시)
    self.fx.judged_report(self.STEM, [line(1, '미 가상은행, 해킹 주장에 조사 착수', 'a')],
                          [ev('가상뱅크셰어스', 'a', None, OVERSEAS, '은행', event_type='breach')])
    (case,) = self.export()
    self.assertEqual((case['scope'], case['sector'], case['entries'][0]['event_key']),
                     (OVERSEAS, '은행', 'incident|가상뱅크셰어스|breach|2026-12'))
    self.assertEqual((self.report.counts['incident_reports_judged'], self.report.warnings), (1, []))
    self.assertEqual(self.report.unclassified_published, [])  # 낱말 규칙 판정이 아니다
    self.assertEqual(self.whys(), ['지금 낱말 규칙이라면 뺐을 항목'])  # 공개는 하고 점검 목록에만 남긴다
    self.assertEqual(self.review, {'suspected': [], 'intended': {}, 'judgment_files': []})
    self.assertIn('[판정 차이] 1건', ex.summary_text(self.report))

  def test_broken_judgment_falls_back_for_the_whole_round(self):
    a, b = ev('갑은행', 'a', [1]), ev('을은행', 'b', [2])
    broken = {
      'swapped': [{**a, 'items': [2]}, {**b, 'items': [1]}],
      'missing_number': [a, {**b, 'items': [1]}],
      'extra_number': [a, {**b, 'items': [2, 3]}],
      'no_items': [a, {k: v for k, v in b.items() if k != 'items'}],
      'empty_items': [a, {**b, 'items': []}],
      'repeated_items': [a, {**b, 'items': [2, 2]}],
      'zero': [a, {**b, 'items': [2, 0]}],
      'bool': [{**a, 'items': [True]}, b],
      'scope': [a, {**b, 'scope': '국내'}],
      'scope_type': [a, {**b, 'scope': ['국내 금융']}],
      'sector': [a, {**b, 'sector': 'PG·VAN'}],
      'no_sector': [a, {k: v for k, v in b.items() if k != 'sector'}],
      'sector_on_non_financial': [a, {**b, 'scope': '비금융'}],
      'unknown_field': [a, {**b, 'note': 'x'}],
      'foreign_url': [a, {**b, 'urls': [link('b'), link('elsewhere')]}],
      'urls_null': [a, {**b, 'urls': None}],
      'subject_list': [a, {**b, 'subject': ['을은행']}],
      'not_object': [a, 'x'],
      'duplicate_key': [a, {**b, 'subject': '갑은행'}],
    }
    body = [line(1, '갑은행 고객 정보 유출', 'a'), line(2, '을은행 고객 정보 유출', 'b')]
    for label, events in broken.items():
      with self.subTest(label):
        self.fx.judged_report(self.STEM, body, events)
        self.export({'monitor_judgment_from': self.STEM})
        self.assertEqual(self.report.counts['incident_reports_judged'], 0)
        self.assertEqual([(x['key'], x['report']) for x in self.review['judgment_files']],
                         [(f'judgment-file|{self.STEM}', self.STEM)])
        self.assertTrue(self.report.warnings[0].startswith('판정 값을 쓰지 않고 지금 방식으로 처리('), self.report.warnings)
    for label, top in {'channel': {'channel': 'security-digest'}, 'stem': {'stem': '2026-12-20_1200'}}.items():
      with self.subTest(label):
        self.fx.judged_report(self.STEM, body, [a, b], **top)
        self.export()
        self.assertEqual(self.report.counts['incident_reports_judged'], 0)
    with self.subTest('duplicate_body_number'):  # 집합 비교만으로는 번호 하나가 두 항목을 가리키는 것을 놓친다
      self.fx.judged_report(self.STEM, [line(1, '갑은행 고객 정보 유출', 'a'), line(1, '을은행 고객 정보 유출', 'b')],
                            [a, {**b, 'items': [1]}])
      self.export()
      self.assertIn('본문 항목 번호 중복', self.report.warnings[0])
    self.fx.judged_report(self.STEM, body, [a, b])
    self.export({'monitor_judgment_from': self.STEM})
    self.assertEqual((self.report.counts['incident_reports_judged'], self.review['judgment_files']), (1, []))

  def test_event_must_share_a_url_with_every_listed_item(self):
    # 반례: 금융 사건 A가 다루지 않는 2번까지 적으면 2번이 금융으로 실린다
    body = [line(1, '갑은행 고객 정보 유출', 'u1'), line(2, '가상몰 회원 정보 유출', 'u2')]
    event_b = ev('가상몰', 'u2', [2], '비금융')
    self.fx.judged_report(self.STEM, body, [ev('갑은행', 'u1', [1, 2]), event_b])
    cases = self.export({'monitor_judgment_from': self.STEM})
    self.assertEqual(self.review['judgment_files'][0]['reason'], '사건 1번째 urls가 2번 항목의 출처와 겹치지 않음')
    self.assertEqual(self.titles(cases), [['갑은행 고객 정보 유출']])
    self.assertIn('판정 값 없음', self.suspected()['가상몰 회원 정보 유출'])
    self.fx.judged_report(self.STEM, body, [ev('갑은행', ['u1', 'u2'], [1, 2]), event_b])
    self.assertEqual(self.titles(self.export({'monitor_judgment_from': self.STEM})), [['가상몰 회원 정보 유출', '갑은행 고객 정보 유출']])
    self.assertEqual(self.review['judgment_files'], [])

  def test_one_event_in_two_items(self):
    self.fx.judged_report(self.STEM, [line(1, '갑은행 해킹', 'a'), line(2, '갑은행 피해 집계', 'b')], [ev('갑은행', ['a', 'b'], [1, 2])])
    self.assertEqual(self.titles(self.export()), [['갑은행 피해 집계', '갑은행 해킹']])

  def test_non_financial_outside_the_list_is_suspected_and_listed_is_intended(self):
    self.fx.judged_report(self.STEM, [line(1, '가상몰 회원 정보 유출', 'a'), line(2, '가상전력 고객 정보 유출', 'b')],
                          [ev('가상몰', 'a', [1], '비금융'), ev('가상전력', 'b', [2], '국내 금융', '기타 금융')])
    self.assertEqual(self.export(), [])
    self.assertEqual(self.suspected(), {'가상몰 회원 정보 유출': '모니터 비금융, 제외 목록 밖(가상몰)'})
    self.assertEqual(self.review['intended'], {'excluded_subject': 1})  # 금융으로 적었어도 제외 목록이 먼저
    self.assertIn('제외 목록 · 가상전력공사', next(x['detail'] for x in self.report.excluded_items if x['reason'] == 'excluded_subject'))

  def test_registry_scope_comes_before_monitor_value(self):
    self.fx.registry([reg_event('갑은행', period='2026-12', urls=(link('r1'), 'https://www.news-d.example/r1')),
                      reg_event('을공사', period='2026-12', scope='국내 관련', sector='비금융(공기업)', urls=(link('r2'), 'https://www.news-d.example/r2')),
                      reg_event('병은행', period='2026-11', urls=(link('c'), 'https://www.news-d.example/r3'))])
    self.fx.judged_report(self.STEM, [line(1, '갑은행 후속', 'a'), line(2, '을공사 후속', 'b'), line(3, '병은행 후속', 'c')],
                          [ev('갑은행', 'a', [1], OVERSEAS, '보험'), ev('을공사', 'b', [2], '국내 금융', '기타 금융'),
                           ev('병은행', 'c', [3], '비금융')])  # 기준 데이터가 국내 금융(같은 기관·같은 URL)이면 모니터 비금융보다 먼저
    cases = self.export()
    self.assertEqual({c['title']: (c['scope'], c['sector']) for c in cases},
                     {'갑은행 사건': ('국내 금융', '은행'), '병은행 사건': ('국내 금융', '은행'), '병은행 후속': ('국내 금융', '은행')})
    # 병은행은 key(달)가 달라 카드는 따로지만 범위는 같은 기관이라 물려받는다
    self.assertEqual(self.titles(cases), [['갑은행 사건', '갑은행 후속'], ['병은행 사건'], ['병은행 후속']])
    self.assertEqual(self.whys().count('기준 데이터와 다름'), 3)
    self.assertEqual((self.review['suspected'], self.review['intended']), ([], {'non_financial_scope': 2}))  # 기준 데이터 카드와 그 후속

  def test_word_rule_differences_are_listed_without_changing_publication(self):
    self.fx.watchlist(FILTER_WATCH)
    self.fx.judged_report(self.STEM, [line(1, '바다은행 해킹', 'a'), line(2, '미국 가상은행 해킹', 'b'), line(3, '가상은행, 가상공제회 공제 시스템 유출', 'c')],
                          [ev('바다은행', 'a', [1], OVERSEAS), ev('가상은행', 'b', [2]),
                           ev('가상은행-가상공제회', 'c', [3], event_type='breach')])
    self.assertEqual(len(self.export(FILTER_SCOPE)), 3)
    self.assertEqual(sorted(self.whys()), sorted(['국내 목록 이름인데 해외', '해외 표지인데 국내', '지금 낱말 규칙이라면 뺐을 항목',
                                                  '제외 목록 이름이 제목·subject에 들어 있음']))

  def test_mixed_items_keep_the_financial_event(self):
    self.fx.registry([reg_event('을공사', period='2026-12', scope='국내 관련', sector='비금융(공기업)', urls=(link('r'), 'https://www.news-d.example/r'))])
    bank = ev('갑은행', 'a')
    others = {'제외 목록': ev('가상전력공사', 'b', None, '국내 금융', '기타 금융'), '국내 관련': ev('을공사', 'b', None, '국내 금융', '기타 금융'),
              '목록 밖': ev('병회사', 'b', None, '비금융')}
    for label, other in others.items():
      for order in ([bank, other], [other, bank]):
        with self.subTest(label, first=order[0]['subject']):
          self.fx.judged_report(self.STEM, [line(1, '갑은행·다른 기관 동시 해킹', 'a', 'b')], order)
          (case,) = self.export()
          self.assertEqual((case['entries'][0]['event_key'], case['scope']), ('incident|갑은행|data_leak|2026-12', '국내 금융'))
          self.assertIn('혼합 항목에서 뺀 사건', self.whys())
          self.assertEqual(self.review['suspected'], [])
          # 뺀 사건은 제외 항목에 넣지 않는다: 같은 제목이 공개돼 있어 제외 항목과 공개 항목이 엇갈린다
          self.assertNotIn('갑은행·다른 기관 동시 해킹', [x['title'] for x in self.report.excluded_items])

  def test_mixed_domestic_and_overseas_item_is_domestic_in_any_order(self):
    # 사고 난 법인이 여럿이고 하나라도 국내면 국내 금융. 업권·key는 대표(국내) 사건을 따른다
    home, away = ev('갑은행', 'a', None, '국내 금융', '은행'), ev('을보험', 'a', None, OVERSEAS, '보험')
    for order in ([home, away], [away, home]):
      with self.subTest(first=order[0]['subject']):
        self.fx.judged_report(self.STEM, [line(1, '갑은행·을보험 동시 해킹', 'a')], order)
        (case,) = self.export()
        self.assertEqual((case['scope'], case['sector'], case['entries'][0]['event_key']), ('국내 금융', '은행', 'incident|갑은행|data_leak|2026-12'))
    # 모니터가 비금융으로 적었어도 기준 데이터가 국내 금융이면 그 범위로 센다
    self.fx.registry([reg_event('갑은행', period='2026-12', urls=(link('r'), 'https://www.news-d.example/r'))])
    home = ev('갑은행', 'a', None, '비금융')
    for order in ([home, away], [away, home]):
      with self.subTest(registry='갑은행', first=order[0]['subject']):
        self.fx.judged_report(self.STEM, [line(1, '갑은행·을보험 동시 해킹', 'a')], order)
        (case,) = self.export()
        self.assertEqual((case['scope'], self.titles([case])), ('국내 금융', [['갑은행 사건', '갑은행·을보험 동시 해킹']]))

  def test_mixed_item_keeps_domestic_scope_and_card_count_with_a_registry_event(self):
    # 대표(첫) 사건이 해외 기준 데이터 사건이면 항목이 그 카드로 들어가 국내 사건이 해외 필터에만 남았다
    home, away = ev('갑은행', 'a', None, '국내 금융', '은행'), ev('을보험', 'a', None, OVERSEAS, '보험')
    title = '을보험·갑은행 동시 해킹'  # 제목에 해외 법인이 먼저 나와도 국내 사건이 대표다
    abroad = reg_event('을보험', period='2026-12', scope=OVERSEAS, sector='보험', urls=(link('r'), 'https://www.news-d.example/r'))
    for order in ([home, away], [away, home]):
      with self.subTest(first=order[0]['subject']):
        self.fx.registry([abroad])
        self.fx.judged_report(self.STEM, [line(1, title, 'a')], order)
        self.assertEqual({c['title']: (c['scope'], c['sector'], len(c['entries'])) for c in self.export()},
                         {title: ('국내 금융', '은행', 1), '을보험 사건': (OVERSEAS, '보험', 1)})
        # 기준 데이터가 두 사건을 related_keys로 이으면 한 카드이고, 그 카드도 국내다(하나라도 국내면 국내)
        self.fx.registry([{**abroad, 'related_keys': ['incident|갑은행|data_leak|2026-12']}])
        (case,) = self.export()
        self.assertEqual((case['scope'], len(case['entries'])), ('국내 금융', 2))

  def test_main_event_does_not_depend_on_event_order(self):
    # 범위가 같은 두 사건도 순서를 바꾸면 이어지는 카드가 달라질 수 있어, 대표는 제목에 먼저 나온 기관으로 정한다
    first, second = ev('병은행', 'a'), ev('갑은행', 'a')
    self.fx.registry([reg_event('병은행', period='2026-12', urls=(link('r'), 'https://www.news-d.example/r'))])
    for title, want in (('병은행·갑은행 동시 해킹', [['병은행 사건', '병은행·갑은행 동시 해킹']]),
                        ('갑은행·병은행 동시 해킹', [['갑은행·병은행 동시 해킹'], ['병은행 사건']]),
                        ('두 은행 동시 해킹', [['두 은행 동시 해킹'], ['병은행 사건']])):  # 제목에 없으면 key 순
      for order in ([first, second], [second, first]):
        with self.subTest(title, first=order[0]['subject']):
          self.fx.judged_report(self.STEM, [line(1, title, 'a')], order)
          self.assertEqual(self.titles(self.export()), want)

  def test_mixed_items_without_a_financial_event(self):
    listed, outside = ev('가상전력공사', 'a', None, '비금융'), ev('병회사', 'b', None, '비금융')
    self.fx.judged_report(self.STEM, [line(1, '가상전력·병회사 해킹', 'a', 'b')], [listed, outside])
    self.assertEqual(self.export(), [])
    self.assertEqual(self.suspected(), {'가상전력·병회사 해킹': '모니터 비금융, 제외 목록 밖(병회사)'})
    self.fx.judged_report(self.STEM, [line(1, '가상전력 해킹', 'a')], [listed])
    self.assertEqual(self.export(), [])
    self.assertEqual((self.review['suspected'], self.review['intended']), ([], {'excluded_subject': 1}))

  def test_excluded_key_and_policy_apply_per_event_in_any_order(self):
    # 대표 사건이 기준 데이터 제외 key·정책이어도 항목 전체가 빠지지 않고, 사건 순서와 관계없이 같은 결과다
    key = 'incident|을은행|data_leak|2026-12'
    self.fx.registry([], excluded=[{'item': '을은행', 'key': key}])
    bank, excluded = ev('갑은행', 'a'), ev('을은행', 'b')
    policy = ev('금융위원회', 'b', None, '국내 금융', '기타 금융', domain='regulation', event_type='policy')
    for label, other in {'excluded_key': excluded, 'policy': policy}.items():
      for order in ([bank, other], [other, bank]):
        with self.subTest(label, first=order[0]['subject']):
          self.fx.judged_report(self.STEM, [line(1, '갑은행 사고와 다른 소식', 'a', 'b')], order)
          (case,) = self.export()
          self.assertEqual(case['entries'][0]['event_key'], 'incident|갑은행|data_leak|2026-12')
    for events, reason, details in (([excluded], 'excluded_non_official', [key]), ([policy], 'policy_item_later_phase', ['금융위원회']),
                                    ([policy, excluded], 'policy_item_later_phase', [key, '금융위원회'])):
      with self.subTest(reason, n=len(events)):
        self.fx.judged_report(self.STEM, [line(1, '다른 소식', 'b')], events)
        self.assertEqual(self.export(), [])
        self.assertEqual((self.review['suspected'], self.review['intended']), ([], {reason: 1}))
        detail = self.report.excluded_items[0]['detail']
        self.assertTrue(all(d in detail for d in details), detail)

  def test_regulation_events_need_an_official_source_per_event(self):
    sanction = ev('금융위원회', 'b', None, '국내 금융', '기타 금융', domain='regulation', event_type='sanction')
    for order in ([sanction, ev('갑은행', 'a')], [ev('갑은행', 'a'), sanction]):
      with self.subTest(first=order[0]['subject']):
        # 공식 원문이 없으면 제재 사건만 빠진다. 제목에 제재 낱말이 있으면 제재를 사고로 적었을 수 있어 싣지 않고 올린다
        self.fx.judged_report(self.STEM, [line(1, '금융위, 갑은행 유출에 과징금', 'a', 'b')], order)
        self.assertEqual(self.export(), [])
        self.assertEqual(self.suspected(), {'금융위, 갑은행 유출에 과징금': '사고로 적었으나 제재 낱말, 공식 원문 없음'})
        self.fx.judged_report(self.STEM, [line(1, '갑은행 유출 후속', 'a', 'b')], order)
        self.assertEqual(self.export()[0]['entries'][0]['event_key'], 'incident|갑은행|data_leak|2026-12')
        # 공식 원문이 있으면 실리고 공개 출처는 공식 원문만
        self.fx.judged_report(self.STEM, [line(1, '금융위, 갑은행 유출에 과징금', 'a', 'b', self.FSS)], order)
        (case,) = self.export()
        self.assertEqual([s['url'] for s in case['entries'][0]['sources']], [self.FSS])
    # 남은 사건이 없으면 싣지 않고 누락 의심으로 알린다. 함께 빠진 사건의 사유·순서와 무관하다
    listed = ev('가상전력공사', 'b', None, '비금융')
    for events in ([sanction], [sanction, listed], [listed, sanction]):
      with self.subTest(events=[e['subject'] for e in events]):
        self.fx.judged_report(self.STEM, [line(1, '금융위 조치', 'b')], events)
        self.assertEqual(self.export(), [])
        self.assertEqual((self.suspected(), self.review['intended']), ({'금융위 조치': '제재·조치로 적혔고 공식 원문 없음(금융위원회)'}, {}))

  def test_regulation_without_official_source_is_suspected_without_judgment_values(self):
    # 판정 값 없는 회차도 같다: 사건 domain이 제재로 확정된 항목, 제목 규칙으로 제재가 된 항목. 기준 데이터 쪽 제외는 세지 않는다
    events = manifest(('금융위원회', link('a'), 'regulation', 'sanction'), ('갑은행', link('b')), period='2026-12')
    self.fx.incident_report(self.STEM, report_md('2026.12.20. 08:02', [line(1, '갑은행 조치', 'a'), line(2, '금감원, 갑은행에 과징금', 'b')]), events=events)
    self.fx.registry([reg_event('을은행', domain='regulation', event_type='sanction', urls=(link('r'), 'https://www.news-d.example/r'))])
    self.assertEqual(self.export(), [])
    self.assertEqual(self.suspected(), {
      '갑은행 조치': '제재·조치로 적혔고 공식 원문 없음',
      '금감원, 갑은행에 과징금': '제목 규칙(금융당국 주어·제재 낱말)으로 제재·조치이고 공식 원문 없음'})
    self.assertEqual((self.review['intended'], self.report.excluded['registry:regulation_no_official']), ({}, 1))

  def test_regulator_title_with_an_incident_event_is_published(self):
    # 현장점검 같은 조사 단계는 금융당국이 주어여도 보도 출처로 싣는다
    self.fx.judged_report(self.STEM, [line(1, '금감원, 갑저축은행 현장점검 착수', 'a')], [ev('갑저축은행', 'a', None, '국내 금융', '저축은행')])
    (case,) = self.export()
    self.assertEqual((case['sector'], case['entries'][0]['basis']), ('저축은행', 'media_single'))

  def test_dates_summary_and_registry_follow_the_main_event_only(self):
    self.fx.registry([reg_event('을은행', period='2026-12', urls=(link('r'), 'https://www.news-d.example/r'), facts=[{'type': 'count', 'value': '10명'}],
                                dates={'occurred': '', 'detected': '', 'disclosed': '2026-12-01'}),
                      reg_event('갑은행', period='2026-12', urls=(link('q'), 'https://www.news-d.example/q'), facts=[{'type': 'count', 'value': '10명'}],
                                dates={'occurred': '', 'detected': '', 'disclosed': '2026-12-01'})])
    cut = ev('가상전력공사', 'c', None, '비금융', facts=[{'type': 'count', 'value': '1만명'}])
    main = ev('갑은행', 'a', facts=[{'type': 'count', 'value': '20명'}])
    other = ev('을은행', 'b', facts=[{'type': 'count', 'value': '30명'}])
    self.fx.judged_report(self.STEM, [line(1, '세 기관 해킹', 'a', 'b', 'c')], [cut, main, other])
    key = lambda e: {k: e[k] for k in ('domain', 'subject', 'event_type', 'period')}  # noqa: E731
    self.fx.dates(self.STEM, [{**key(cut), 'occurred': '2026-12-11'}, {**key(main), 'occurred': '2026-12-12'},
                              {**key(other), 'occurred': '2026-12-13'}])
    cases = {c['title']: c for c in self.export()}
    self.assertEqual(sorted(cases), ['갑은행 사건', '을은행 사건'])
    self.assertEqual([e['title'] for e in cases['을은행 사건']['entries']], ['을은행 사건'])
    entry = cases['갑은행 사건']['entries'][1]
    self.assertEqual((entry['event_key'], entry['occurred_at']), ('incident|갑은행|data_leak|2026-12', '2026-12-12'))
    self.assertEqual([(x['event_key'], [f['value'] for f in x['facts']]) for x in self.report.registry_stale],
                     [('incident|갑은행|data_leak|2026-12', ['20명'])])
    # 요약 행도 대표 사건의 것만: 다른 사건의 행만 있으면 지금 문장이다
    path = self.fx.incident / 'output' / f'{self.STEM}.summary.json'
    self.fx.registry([])
    for subject, want in ((main, '대표 요약'), (other, '요약 1.'), (cut, '요약 1.')):
      with self.subTest(subject['subject']):
        row = {**key(subject), 'slots': {'target': ['갑은행']}, 'summary': '대표 요약'}
        path.write_text(json.dumps({'schema': 1, 'stem': self.STEM, 'events': [row]}, ensure_ascii=False), encoding='utf-8')
        (case,) = self.export()
        self.assertEqual(case['entries'][0]['summary'], want)


  def test_schema1_joint_items_also_drop_excluded_events(self):
    self.fx.watchlist(FILTER_WATCH)
    self.fx.registry([], excluded=[{'item': '가람저축은행', 'key': 'incident|가람저축은행|data_leak|2026-12'}])
    good, excluded = manifest(('바다은행', link('a')), ('가람저축은행', link('b')), period='2026-12')
    policy = manifest(('금융감독원', link('b'), 'regulation', 'policy'), period='2026-12')[0]
    body = report_md('2026.12.20. 08:02', [line(1, '바다은행·가람저축은행 해킹', 'a', 'b')])
    for other in (excluded, policy):
      for order in ([good, other], [other, good]):
        with self.subTest(other['subject'], first=order[0]['subject']):
          self.fx.incident_report(self.STEM, body, events=order)
          (case,) = self.export(FILTER_SCOPE)
          self.assertEqual((case['entries'][0]['event_key'], case['scope']), ('incident|바다은행|data_leak|2026-12', '국내 금융'))
    self.fx.registry([])  # 제외 key가 없으면 지금처럼 기관마다 판정해 싣는다
    self.fx.incident_report(self.STEM, body, events=[good, excluded])
    self.assertEqual((len(self.export(FILTER_SCOPE)), self.whys()), (1, []))


class JudgmentStartTest(JudgmentCase):
  """판정 파일 이상: 시작 회차(incident_scope.monitor_judgment_from)부터 판정 값을 쓰지 못한 발송 회차."""

  def test_only_sent_rounds_with_items_after_the_start(self):
    start = {'monitor_judgment_from': self.STEM}
    body = lambda when: report_md(when, [line(1, '갑은행 고객 정보 유출', 'a')])  # noqa: E731
    schema1 = manifest(('갑은행', link('a')), period='2026-12')
    self.fx.incident_report('2026-12-19_1800', body('2026.12.19. 18:02'), events=schema1)   # 시작 전
    self.fx.incident_report('2026-12-20_1200', report_md('2026.12.20. 12:02', ['새 소식 없음']))  # 항목 없음
    self.fx.incident_report('2026-12-20_1800', body('2026.12.20. 18:02'), receipt=None, events=schema1)  # 발송 안 됨
    self.export(start)
    self.assertEqual(self.review['judgment_files'], [])
    self.fx.incident_report(self.STEM, body('2026.12.20. 08:02'), events=schema1)  # 시작 뒤 첫 회차가 schema 1
    self.export(start)
    self.assertEqual([x['report'] for x in self.review['judgment_files']], [self.STEM])
    self.assertIn('schema 1', self.review['judgment_files'][0]['reason'])
    self.assertEqual(self.report.warnings, [])
    self.assertIn(f'판정 파일 이상: {self.STEM}', ex.summary_text(self.report))
    self.export()  # 시작 회차가 없으면(null) 꺼짐
    self.assertEqual(self.review['judgment_files'], [])
    path = self.fx.incident / 'output' / f'{self.STEM}.events.json'
    for label, raw in (('missing', None), ('broken', '{"schema": 2,'), ('list', '[]'), ('events', '{"schema": 1, "events": 5}')):
      with self.subTest(label):
        path.unlink(missing_ok=True)
        if raw is not None:
          path.write_text(raw, encoding='utf-8')
        self.export(start)
        self.assertEqual([x['report'] for x in self.review['judgment_files']], [self.STEM])

  def test_rounds_whose_report_or_receipt_cannot_be_read(self):
    # 본문·머리줄·영수증을 읽지 못한 회차도 판정 파일 이상으로 센다(항목이 아무 셈에도 들지 않고 사라지지 않게)
    start = {'monitor_judgment_from': self.STEM}
    body, events = [line(1, '갑은행 고객 정보 유출', 'a')], [ev('갑은행', 'a')]
    md, receipt = (self.fx.incident / d / f'{self.STEM}.{x}' for d, x in (('output', 'md'), ('receipts', 'json')))
    good = report_md('2026.12.20. 08:02', body)
    no_text = lambda: (md.unlink(), md.symlink_to('없는-파일.md'))  # noqa: E731
    cases = {
      'unreadable': (no_text, '보고 본문을 읽지 못함'),
      'header': (lambda: md.write_text(good.replace('2026.12.20.', '2026-12-20'), encoding='utf-8'), '보고 본문에서 항목을 읽지 못함'),
      'long_tag': (lambda: md.write_text(good.replace('[중요]', '[아주 길게 적은 중요 표지]'), encoding='utf-8'), '보고 본문에서 항목을 읽지 못함'),
      'receipt': (lambda: receipt.write_text('{', encoding='utf-8'), '영수증을 읽지 못함'),
    }
    for label, (damage, reason) in cases.items():
      with self.subTest(label):
        md.unlink(missing_ok=True)
        self.fx.judged_report(self.STEM, body, events)
        self.export(start)
        self.assertEqual(self.review['judgment_files'], [])
        damage()
        self.assertEqual(self.export(start), [])
        self.assertEqual([(x['report'], x['reason']) for x in self.review['judgment_files']], [(self.STEM, reason)])
        self.export()  # 시작 전이면 지금처럼 알리지 않는다
        self.assertEqual(self.review['judgment_files'], [])
    receipt.unlink()  # 영수증이 없으면 발송되지 않은 회차
    self.export(start)
    self.assertEqual(self.review['judgment_files'], [])

  def test_items_dropped_by_word_or_title_rules_are_suspected_in_a_bad_round(self):
    # 깨진 schema 2와 금융당국 주어 현장점검이 겹쳐도 의도한 제외가 아니라 누락 의심으로 센다
    items = [line(1, '금감원, 갑저축은행 현장점검 착수', 'a'), line(2, '가상몰 회원 정보 유출', 'b'), line(3, '금융위 조치', 'c')]
    events = [ev('갑저축은행', 'a', [1]), ev('가상몰', 'b', [2], '비금융'),
              ev('금융위원회', 'c', [3], '국내 금융', '기타 금융', domain='regulation', event_type='sanction')]
    self.fx.judged_report(self.STEM, items, [{**events[0], 'items': [9]}, *events[1:]])
    self.export({'monitor_judgment_from': self.STEM})
    self.assertEqual(len(self.review['judgment_files']), 1)
    reasons = self.suspected()
    self.assertEqual({t: r.startswith('판정 값 없음, ') for t, r in reasons.items()},
                     {'금감원, 갑저축은행 현장점검 착수': True, '가상몰 회원 정보 유출': True, '금융위 조치': False})
    self.assertEqual(self.review['intended'], {})
    self.export()  # 시작 전에도 제재 공식 원문 없음은 누락 의심이다
    self.assertEqual((set(self.suspected()), self.review['intended']), (set(reasons), {}))


class JudgmentGroupTest(JudgmentCase):
  """확정된 사건 key가 다르면 공유 URL로 묶지 않는다."""

  def test_shared_url_does_not_join_different_confirmed_keys(self):
    self.fx.judged_report(self.STEM, [line(1, '갑은행 해킹', 'a', 'all'), line(2, '을은행 해킹', 'b', 'all')],
                          [ev('갑은행', ['a', 'all'], [1]), ev('을은행', ['b', 'all'], [2])])  # 같은 회차
    self.fx.judged_report('2026-12-21_0800', [line(1, '병은행 해킹', 'all')], [ev('병은행', 'all')])  # 다른 회차, 다른 기관
    self.fx.judged_report('2026-12-21_1200', [line(1, '병은행 해킹 후속', 'd')], [ev('병은행', 'd')])  # 같은 key
    self.assertEqual(self.titles(self.export()), [['갑은행 해킹'], ['병은행 해킹', '병은행 해킹 후속'], ['을은행 해킹']])

  def test_different_organisations_across_rounds_are_noted(self):
    self.fx.judged_report(self.STEM, [line(1, '갑은행 해킹', 'all')], [ev('갑은행', 'all')])
    self.fx.judged_report('2026-12-21_0800', [line(1, '을은행 해킹', 'all')], [ev('을은행', 'all')])
    self.assertEqual(len(self.export()), 2)
    self.assertEqual(self.whys(), ['URL 공유·다른 기관이라 잇지 않음'])

  def test_keyless_record_does_not_bridge_two_confirmed_keys(self):
    # key 없는 옛 기록이 두 줄기에 걸치면 먼저 이어진 줄기(보고 시각 순서)에 남는다
    official = 'https://www.fsc.example/'
    regulator = lambda stem, when, *urls: self.fx.incident_report(stem, report_md(when, [line(1, '금감원, 공통 점검', *urls)]))  # noqa: E731
    def bank(stem, name, url):
      self.fx.judged_report(stem, [line(1, f'{name} 해킹', url)], [ev(name, url)])
    for label, stems in {'bridge_last': ('2026-12-20_0800', '2026-12-20_1200', '2026-12-20_1800'),
                         'bridge_first': ('2026-12-20_1200', '2026-12-20_1800', '2026-12-20_0800')}.items():
      with self.subTest(label):
        for path in (self.fx.incident / 'output').iterdir():
          path.unlink()
        bank(stems[0], '갑은행', official + 'a')
        bank(stems[1], '을은행', official + 'b')
        regulator(stems[2], f'2026.12.20. {stems[2][-4:-2]}:02', official + 'b', official + 'a')
        self.assertEqual(self.titles(self.export()), [['갑은행 해킹', '금감원, 공통 점검'], ['을은행 해킹']])
        self.assertEqual(self.whys(), ['URL 공유·다른 기관이라 잇지 않음'])

  def test_same_organisation_with_another_key_needs_a_link(self):
    self.fx.judged_report(self.STEM, [line(1, '갑은행 해킹', 'all')], [ev('갑은행', 'all', event_type='breach')])
    self.fx.judged_report('2026-12-21_0800', [line(1, '갑은행 유출 확인', 'all')], [ev('갑은행', 'all')])
    self.assertEqual(len(self.export()), 2)
    self.assertEqual(self.whys(), ['URL 공유·같은 기관·다른 key라 잇지 않음'])
    keys = ('incident|갑은행|breach|2026-12', 'incident|갑은행|data_leak|2026-12')
    self.assertEqual(len(self.export(incident_key_links=key_links(keys))), 1)
    self.assertEqual(self.whys(), [])
    self.export(incident_key_links=key_links(keys, ('incident|없는은행|breach|2026-12', 'incident|없는은행|data_leak|2026-12')))
    self.assertEqual(self.whys(), ['key 매핑의 key가 공개 데이터에 없음'] * 2)
    # 기준 데이터가 두 key를 related_keys로 이으면 지금처럼 한 사건이고 매핑 후보로 남기지 않는다
    self.fx.registry([reg_event('갑은행', event_type='outage', period='2026-12', urls=(link('r'), 'https://www.news-d.example/r'), related_keys=list(keys))])
    (case,) = self.export()
    self.assertEqual((len(case['entries']), self.whys()), (3, []))

  def test_registry_does_not_relay_different_confirmed_keys(self):
    # 같은 기관·같은 URL(weak_link)로 두 key가 모두 기준 데이터에 붙어 한 카드가 됐다
    r = (link('all'), 'https://www.news-d.example/r')
    breach, leak, outage = (f'incident|갑은행|{t}|2026-12' for t in ('breach', 'data_leak', 'outage'))
    apart = 'URL 공유·같은 기관·다른 key라 잇지 않음'
    pairs = lambda: sorted(x['detail'].split(' (')[0] for x in self.report.judgment_review)  # noqa: E731
    for order in (('breach', 'data_leak'), ('data_leak', 'breach')):
      with self.subTest(first=order[0]):
        for stem, kind in zip((self.STEM, '2026-12-21_0800'), order):
          self.fx.judged_report(stem, [line(1, f'갑은행 {kind}', 'all')], [ev('갑은행', 'all', event_type=kind)])
        self.fx.registry([reg_event('갑은행', event_type='outage', period='2026-12', urls=r)])
        self.assertEqual(self.titles(self.export()), [['갑은행 breach'], ['갑은행 data_leak'], ['갑은행 사건']])
        self.assertEqual(self.whys(), [apart] * 3)
        self.assertEqual(pairs(), [f'{breach} ↔ {leak}', f'{breach} ↔ {outage}', f'{leak} ↔ {outage}'])
        # 기준 데이터와 key가 같은 쪽만 붙는다
        self.fx.registry([reg_event('갑은행', event_type='breach', period='2026-12', urls=r)])
        self.assertEqual(self.titles(self.export()), [['갑은행 breach', '갑은행 사건'], ['갑은행 data_leak']])
        self.assertEqual(pairs(), [f'{breach} ↔ {leak}'])
        # 승인된 매핑은 그대로 잇는다: 기준 데이터 key와의 매핑은 그 key만, 세 key 매핑·related_keys는 모두
        self.fx.registry([reg_event('갑은행', event_type='outage', period='2026-12', urls=r)])
        self.assertEqual(self.titles(self.export(incident_key_links=key_links((outage, leak)))), [['갑은행 breach'], ['갑은행 data_leak', '갑은행 사건']])
        self.assertEqual(len(self.export(incident_key_links=key_links((outage, leak, breach)))), 1)
        self.assertEqual(self.whys(), [])
        self.fx.registry([reg_event('갑은행', event_type='outage', period='2026-12', urls=r, related_keys=[breach, leak])])
        self.assertEqual((len(self.export()), self.whys()), (1, []))

  def test_unconfirmed_records_keep_their_registry_link(self):
    # key 없는 기록(보고 이름 + URL)과 확정되지 않은 key 기록(같은 기관 + URL)은 지금처럼 기준 데이터에 붙고, 같은 URL을 쓴
    # 다른 확정 key를 기준 데이터로 끌고 가지 않는다
    official = 'https://www.fsc.example/a'
    stems = ('2026-12-20_0800', '2026-12-21_0800')
    for label, events in {'keyless': None, 'unconfirmed': manifest(('갑은행', 'https://www.fsc.example/other'), period='2026-11')}.items():
      for old, new in (stems, stems[::-1]):
        with self.subTest(label, old=old):
          for path in (self.fx.incident / 'output').iterdir():
            path.unlink()
          when = f'2026.12.{old[8:10]}. 08:02'
          self.fx.incident_report(old, report_md(when, [line(1, '금융위, 갑은행 점검', official)]), events=events)
          self.fx.judged_report(new, [line(1, '갑은행 해킹', official)], [ev('갑은행', official)])
          self.fx.registry([reg_event('갑은행', event_type='outage', period='2026-12', urls=(official, 'https://www.news-d.example/r'),
                                      monitor_reports=[f'output/{old}.md'])])
          self.assertEqual(self.titles(self.export()), [['갑은행 사건', '금융위, 갑은행 점검'], ['갑은행 해킹']])
          self.assertEqual(self.whys(), ['URL 공유·같은 기관·다른 key라 잇지 않음'])

  def test_same_round_same_organisation_keys_are_noted(self):
    self.fx.judged_report(self.STEM, [line(1, '갑은행 해킹', 'a', 'all'), line(2, '갑은행 장애', 'b', 'all')],
                          [ev('갑은행', ['a', 'all'], [1]), ev('갑은행', ['b', 'all'], [2], event_type='outage')])
    self.assertEqual(len(self.export()), 2)
    self.assertEqual(self.whys(), ['URL 공유·같은 기관·다른 key라 잇지 않음'])

  def test_case_scope_uses_the_latest_judgment(self):
    self.fx.judged_report(self.STEM, [line(1, '갑은행 해킹', 'a')], [ev('갑은행', 'a', None, '국내 금융', '은행')])
    self.fx.judged_report('2026-12-21_0800', [line(1, '갑은행 해킹 후속', 'b')], [ev('갑은행', 'b', None, OVERSEAS, '보험')])
    (case,) = self.export()
    self.assertEqual((case['scope'], case['sector']), (OVERSEAS, '보험'))
    self.assertIn('한 사건의 판정 범위가 서로 다름', self.whys())

  def test_link_format_errors_stop_the_export(self):
    good = key_links(('갑은행', '을은행'))['items'][0]
    bad = {
      'key_format': [{**good, 'keys': ['갑은행', good['keys'][1]]}], 'period': [{**good, 'keys': [good['keys'][0], 'incident|갑은행|breach|2026']}],
      'empty': [{**good, 'keys': []}], 'single': [{**good, 'keys': good['keys'][:1]}], 'repeated': [{**good, 'keys': [good['keys'][0]] * 2}],
      'two_bundles': [good, {**good, 'keys': [good['keys'][0], 'incident|병은행|data_leak|2026-11']}],
      'decided': [{**good, 'decided': '2000-01-01'}], 'unknown': [{**good, 'note': 'x'}],
    }
    base = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    for label, items in bad.items():
      with self.subTest(label), self.assertRaises(ex.RulesError):
        ex.Rules(dict(base, incident_key_links={'items': items}))


class ReportJudgmentTest(JudgmentCase):
  """보고 단위 판정 목록(rules.json report_judgments)과 명시 제외 목록(incident_scope.excluded_subjects)."""

  def rule(self, index: int, title: str, scope: str = OVERSEAS, sector: str = '은행', **extra) -> dict:
    return {'report': self.STEM, 'index': index, 'title_prefix': title, 'scope': scope, 'sector': sector,
            'decided': '2000.01.01.', 'basis': '시험', **extra}

  def apply(self, *rules: dict):
    return self.export(report_judgments={'items': list(rules)})

  def assert_refused(self, problem: str):
    """적용하지 않고 경고와 판정 차이를 남긴다."""
    (warning,) = self.report.warnings
    self.assertIn(problem, warning)
    self.assertIn('판정 목록 적용 실패', self.whys())
    self.assertEqual([x['status'] for x in self.report.report_judgments], ['mismatch'])

  def test_listed_item_is_published_and_the_rest_is_unchanged(self):
    titles = ('미 가상뱅크, 해킹 주장에 조사 착수', '미 다른뱅크, 해킹 주장에 조사 착수')
    self.fx.incident_report(self.STEM, report_md('2026.12.20. 08:02', [line(1, titles[0], 'a'), line(2, titles[1], 'b')]),
                            events=manifest(('가상뱅크셰어스', link('a')), ('다른뱅크셰어스', link('b')), period='2026-12'))
    self.assertEqual(self.export(), [])
    self.assertEqual(set(self.suspected()), set(titles))
    (case,) = self.apply(self.rule(1, '미 가상뱅크, 해킹 주장에'))
    self.assertEqual((case['title'], case['scope'], case['sector']), (titles[0], OVERSEAS, '은행'))
    self.assertEqual((set(self.suspected()), self.report.warnings, self.whys()), ({titles[1]}, [], []))
    self.assertEqual([x['status'] for x in self.report.report_judgments], ['applied'])
    self.assertIn('[보고 단위 판정 목록] 1건 중 1건 적용', ex.summary_text(self.report))
    self.apply(self.rule(1, '미 다른뱅크, 해킹 주장에'))
    self.assert_refused('제목이 다름 (목록 제목은 2번 항목과 맞음)')
    self.apply(self.rule(3, '미 가상뱅크, 해킹 주장에'))
    self.assert_refused('번호가 보고에 없음')
    self.apply({**self.rule(1, '미 가상뱅크, 해킹 주장에'), 'report': '2026-12-21_0800'})  # 발송된 보고에 없음: 상태로만 남긴다
    self.assertEqual(([x['status'] for x in self.report.report_judgments], self.report.warnings), (['report_not_found'], []))

  def test_unconfirmed_or_joint_items_need_an_event_key(self):
    shared = [line(1, '가상예탁원 해킹, 주주 데이터 유출', 'a', 'all'), line(2, '금감원, 갑카드 현장점검 착수', 'b', 'all')]
    events = [{**e, 'urls': [*e['urls'], link('all')]} for e in
              manifest(('가상예탁원', link('a')), ('갑카드', link('b')), period='2026-12')]
    first, second = 'incident|가상예탁원|data_leak|2026-12', 'incident|갑카드|data_leak|2026-12'
    self.fx.incident_report(self.STEM, report_md('2026.12.20. 08:02', shared), events=events)
    self.apply(self.rule(1, '가상예탁원 해킹, 주주 데이터 유출', '국내 금융', '기타 금융'))
    self.assert_refused('이어진 사건이 하나로 확정되지 않음')
    self.apply(self.rule(1, '가상예탁원 해킹, 주주 데이터 유출', event_key='incident|없는기관|data_leak|2026-12'))
    self.assert_refused('event_key가 manifest에 0개')
    self.apply(self.rule(1, '가상예탁원 해킹, 주주 데이터 유출', event_key=second))  # 바꿔 적은 key는 공유 URL만 겹친다
    self.assert_refused('event_key 사건이 이 항목만 인용한 원문과 겹치지 않음')
    cases = self.apply(self.rule(1, '가상예탁원 해킹, 주주 데이터 유출', '국내 금융', '기타 금융', event_key=first),
                       self.rule(2, '금감원, 갑카드 현장점검 착수', '국내 금융', '카드', event_key=second))
    self.assertEqual({c['title']: (c['sector'], c['entries'][0]['event_key']) for c in cases},
                     {shared[0].split('] ')[1].split('\n')[0]: ('기타 금융', first), shared[1].split('] ')[1].split('\n')[0]: ('카드', second)})
    self.assertEqual(self.report.warnings, [])
    self.fx.incident_report(self.STEM, report_md('2026.12.20. 08:02', [line(1, '갑뱅크·을뱅크 동시 해킹 정황', 'a', 'b')]),
                            events=manifest(('갑뱅크', link('a')), ('을뱅크', link('b')), period='2026-12'))
    self.apply(self.rule(1, '갑뱅크·을뱅크 동시 해킹 정황'))  # 여러 기관 항목(joint)
    self.assert_refused('이어진 사건이 하나로 확정되지 않음')

  def test_round_without_manifest(self):
    self.fx.incident_report(self.STEM, report_md('2026.12.20. 08:02', [line(1, '미 가상뱅크, 해킹 주장에 조사 착수', 'a')]))
    (case,) = self.apply(self.rule(1, '미 가상뱅크, 해킹 주장에'))
    self.assertEqual((case['scope'], case['sector'], case['entries'][0]['event_key']), (OVERSEAS, '은행', None))

  def test_owner_list_overrides_a_monitor_judgment(self):
    # 모니터가 비금융으로 적어 누락 의심으로 올라온 항목을 사람이 금융으로 정하면 판정 목록으로 싣는다
    self.fx.judged_report(self.STEM, [line(1, '금융정보업체 가상가이드 유출', 'a')], [ev('가상가이드', 'a', None, '비금융')])
    self.assertEqual((self.export(), len(self.suspected())), ([], 1))
    (case,) = self.apply(self.rule(1, '금융정보업체 가상가이드 유출', '국내 금융', '기타 금융'))
    self.assertEqual((case['scope'], case['sector'], self.suspected()), ('국내 금융', '기타 금융', {}))

  def test_excluded_subject_matches_whole_slug_only(self):
    # 시험 제외 목록(SYNTH_EXCLUDED): 가상전력공사(별칭 가상전력), 가상조폐공사(별칭 누리상품권-앱)
    rows = {'가상전력공사': True, '가상전력': True, '가상 전력': False, '가상전력KDN': False, '누리상품권(앱)': True, '가상정보통신': False}
    for subject, dropped in rows.items():
      with self.subTest(subject):
        self.fx.judged_report(self.STEM, [line(1, '누리상품권 시스템 침해', 'a')], [ev(subject, 'a', None, '국내 금융', '전자금융·결제')])
        self.assertEqual(len(self.export()), 0 if dropped else 1)
        self.assertEqual(self.review['intended'], {'excluded_subject': 1} if dropped else {})

  def test_excluded_subject_that_names_a_financial_company_warns(self):
    self.fx.watchlist(FILTER_WATCH)
    item = {'name': '가상공사', 'aliases': [], 'reason': '시험', 'decided': '2000.01.01.', 'basis': '시험'}
    def warnings(*items):
      # 국내 목록에만 있는 이름(감시 목록에는 없음)
      self.export({'excluded_subjects': {'items': list(items)}, 'domestic_watchlist_names': ['가상국내은행']})
      return self.report.warnings
    self.assertEqual(warnings(item), [])
    self.assertIn('금융회사 이름과 같음', warnings({**item, 'aliases': ['Sh바다은행']})[0])         # 감시 목록 별칭
    self.assertIn('금융회사 이름과 같음', warnings({**item, 'aliases': ['가상국내은행']})[0])       # 국내 목록
    self.assertIn('같은 이름을 씀', warnings(item, {**item, 'name': '다른공사', 'aliases': ['가상공사']})[0])

  def test_format_errors_stop_the_export(self):
    good = self.rule(1, '미 가상뱅크, 해킹 주장에')
    excluded = {'name': '가상공사', 'aliases': [], 'reason': '시험', 'decided': '2000.01.01.', 'basis': '시험'}
    base = json.loads(TEST_RULES.read_text(encoding='utf-8'))
    def scoped(**values):
      return dict(base, incident_scope={**base['incident_scope'], **values})
    bad = {
      'scope': dict(base, report_judgments={'items': [{**good, 'scope': '비금융'}]}),
      'sector': dict(base, report_judgments={'items': [{**good, 'sector': '기타'}]}),
      'event_key': dict(base, report_judgments={'items': [{**good, 'event_key': '가상뱅크'}]}),
      'short_title': dict(base, report_judgments={'items': [{**good, 'title_prefix': '미 가상'}]}),
      'duplicate': dict(base, report_judgments={'items': [good, good]}),
      'unknown_field': dict(base, report_judgments={'items': [{**good, 'reason': 'x'}]}),
      'no_items': dict(base, report_judgments={}),
      'excluded_decided': scoped(excluded_subjects={'items': [{**excluded, 'decided': ''}]}),
      'excluded_alias': scoped(excluded_subjects={'items': [{**excluded, 'aliases': ['가']}]}),
      'excluded_alias_type': scoped(excluded_subjects={'items': [{**excluded, 'aliases': '가상전력'}]}),
      'start': scoped(monitor_judgment_from='2026-12-20'), 'start_type': scoped(monitor_judgment_from=True),
    }
    for label, data in bad.items():
      with self.subTest(label), self.assertRaises(ex.RulesError):
        ex.Rules(data)

  def test_sanction_words_are_in_regulation_title(self):
    # 제재 낱말(SANCTION_WORDS)은 rules.json regulation_title 식에도 같은 꼴로 있어야 한다(두 곳이 어긋나면 판정이 갈린다)
    rules = ex.Rules.load(ex.DEFAULTS['rules'])
    self.assertIn(ex.SANCTION_WORDS.pattern, rules.regulation_title.pattern)


if __name__ == '__main__':
  unittest.main()
