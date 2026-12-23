"""빌드 결과(out/) 점검. CI가 예시 데이터로 빌드한 뒤에만 돈다(SECURADAR_CHECK_OUT=1).

- 바닥글 데이터 최종 갱신 시각이 meta.json의 생성 시각과 같은지.
- 빌드 결과에 내부 흔적(export_data.GATE_SPECIFIC·GATE_GENERAL)이 없는지.
- 상세 페이지 EPSS 칸이 값·기준일 또는 미확인으로 그려지는지.
- 사고 카드에 내부 작성 표시(모니터 보고 시각·기준 데이터 정리일)와 카드마다 같던 안내 줄이 없고, 독자가 알아야 할
  원문 대조 결과(일부 정보 미확인·원문 확인 불가·원문 대조 전)만 데이터대로 남는지.
- 사고 카드 날짜 줄(발생·인지·공지·최초 보도)과 관련 보도 덱의 날짜가 데이터대로 그려지는지.
- 사고 카드의 메인(최신 사실)과 '관련 보도' 덱(버튼으로 펼침, 구분·새 내용·제재·조치)이 데이터대로 그려지는지.
- 상세 페이지 AI 분석 상자가 검토자·검토 모델·검토 일시·본문 절·확인 필요·근거 출처를 데이터대로 그리는지.
- 미검토·검토 불가 분석에 '미검토'·'검토 불가' 배지·설명 한 줄이 있고 검토 완료 표시가 없는지.
- AI 분석 상자의 분석 기준일·수정일과 '분석 이후 변경 사항' 안내(중대·참고 구분, 이전→이후, 날짜, 출처)가 데이터대로인지.
- 사고 필터 칩(업권·유형·범위) 처음 건수가 데이터대로인지(유형은 사건 types로 센다).
- 주 메뉴가 네 가지(취약점 공지·금융권 사고 이력·보안 데일리·AI·기술 동향)이고 운영 원칙·정정 및 문의 링크가 바닥글에 있는지.
- 취약점 상세의 이전·다음 공지가 목록 순서대로이고 첫·마지막에서 꺼지는지.
- 보안 데일리·AI·기술 동향 달력이 달마다 모든 날을 요일 칸에 맞게 그리고, 다이제스트가 있는 날만 링크인지.
- 운영 원칙의 작성 절차와 다이제스트 날짜 제목 아래 한 줄이 새 절차의 시작 회차와 그 전 회차를 나눠 적는지.
- 다이제스트·AI·기술 동향 메뉴가 켜져 있으면 날짜별 화면에 항목·출처가 데이터대로 있고, 꺼져 있으면 메뉴·페이지가 빌드 결과에 없는지.

실행: SECURADAR_CHECK_OUT=1 SITE_DATA_DIR=fixtures/site-data python3 -m unittest discover -s scripts/tests
"""

from __future__ import annotations

import json
import os
import re
import sys
import unittest
from collections import Counter
from datetime import date, datetime, timedelta
from html import escape
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'exporter'))
import export_data as ex  # noqa: E402

OUT = REPO / 'out'
TEXT_SUFFIXES = frozenset({'.html', '.txt', '.json', '.js', '.mjs', '.css', '.svg', '.xml', '.map', '.webmanifest'})
FOOTER_STAMP_RE = re.compile(r'데이터 (?:최종 )?갱신 (\d{4}\.\d{2}\.\d{2}\. \d{2}:\d{2}) KST')


def kst_minute(value: str) -> str:
  """사이트 바닥글과 같은 형식(YYYY.MM.DD. HH:MM, KST). 시간대가 없으면 KST로 본다."""
  parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
  return (parsed if parsed.tzinfo else parsed.replace(tzinfo=ex.KST)).astimezone(ex.KST).strftime('%Y.%m.%d. %H:%M')


def article_of(html: str, case: dict) -> str:
  """사건 카드 하나의 HTML(제목부터 카드 끝까지)."""
  article = html[html.index(f'id="{case["id"]}-title"'):]
  return article[:article.index('</article>')]


def segment_of(article: str, entry: dict) -> str:
  """사건 카드 안 기록 하나의 HTML(그 기록의 data-entry-id부터 다음 기록 앞까지)."""
  segment = article[article.index(f'data-entry-id="{entry["id"]}"'):]
  return re.split(r'data-entry-id="', segment[1:], maxsplit=1)[0]


def sanction(entry: dict) -> bool:  # 내보내기 is_sanction·화면 isSanction과 같은 기준
  return (entry['event_key'] or '').startswith('regulation|')


def earliest_report(case: dict) -> dict | None:
  """제재·조치를 뺀 가장 이른 모니터 기록(incidentDeck.ts earliest와 같은 규칙, 같은 날이면 데이터 순서의 아래, 메인은 뒤로)."""
  first = None
  for e in case['entries']:
    if e['origin'] == 'monitor' and not sanction(e) and e['reported_on'] \
        and (first is None or e['reported_on'] <= first['reported_on']):
      first = e
  return first


def first_report(case: dict) -> dict | None:
  """덱의 첫 보도 기록(incidentDeck.ts와 같은 규칙): 가장 이른 모니터 기록의 날이 사건 첫 보도일과 같거나 다음 날일 때만."""
  first = earliest_report(case)
  if not first or not case['first_reported']:
    return None
  late = date.fromisoformat(first['reported_on']) - date.fromisoformat(case['first_reported'])
  return first if late in (timedelta(0), timedelta(days=1)) else None


def lead_entry(case: dict) -> dict | None:
  """메인 카드 '요약' 한 줄을 낸 기록(incidentDeck.ts leadEntry): 칸 카드에서 기준 데이터 메인이면 그것,
  아니면 가장 이른 모니터 보도. 그 기록에 요약이 없거나 지금 문장 카드면 없다(메인 카드는 메인 기록의 요약)."""
  main = case['entries'][0]
  if main['news'] is None:
    return None
  lead = main if main['origin'] == 'registry' else earliest_report(case) or main
  return lead if lead['summary'] else None


def deck_cards(case: dict) -> list[tuple[dict, str, list[str] | None]]:
  """관련 보도 덱의 카드 (기록, 구분, 줄)(화면 incidentDeck.ts buildDeck과 같은 규칙). 지금 문장 카드의 줄은 None.
  구분은 첫 보도는 날짜로, 나머지는 쓰는 쪽 데이터(summary·news)로만 가른다. 줄은 요약 한 줄, 없으면 news(제재는 그것도
  없으면 당국 조치 칸). 메인 요약과 겹치는 기록(요약을 낸 기록·첫 보도)은 줄이 없다. 메인 요약이 다른 보도에서 왔으면
  메인 기록도 덱에 든다."""
  main, lead, first = case['entries'][0], lead_entry(case), first_report(case)
  shown = lead is not None
  out = []
  for e in case['entries'] if shown and lead is not main else case['entries'][1:]:
    own = None if e['news'] is None else [e['summary']] if e['summary'] else e['news']
    if sanction(e):
      regulator = [x for f in e['facts'] if f['label'] == '당국 조치' for x in f['text'].split('\n')]
      out.append((e, 'sanction', None if own is None else own or regulator))
      continue
    lines = [] if own is not None and shown and (e is lead or e is first) else own
    out.append((e, 'first' if e is first else 'plain' if own is None else 'follow' if lines else 'same', lines))
  return out


@unittest.skipUnless(os.environ.get('SECURADAR_CHECK_OUT') == '1', '빌드 뒤 CI에서만 실행(SECURADAR_CHECK_OUT=1)')
class BuiltOutTest(unittest.TestCase):
  def setUp(self):
    data = os.environ.get('SITE_DATA_DIR') or str(REPO / 'data')
    self.data_dir = Path(data) if Path(data).is_absolute() else REPO / data
    self.assertTrue((OUT / 'index.html').is_file(), 'out/index.html 없음: 먼저 npm run build')

  def test_footer_stamp_matches_meta(self):
    meta = json.loads((self.data_dir / 'meta.json').read_text(encoding='utf-8'))
    expected = kst_minute(meta['generated_at'])
    for page in ('index.html', 'vulns.html', 'incidents.html', 'about.html', '404.html'):
      html = (OUT / page).read_text(encoding='utf-8')
      found = FOOTER_STAMP_RE.search(html)
      self.assertIsNotNone(found, page)
      self.assertEqual(found.group(1), expected, page)
      # 정규식은 옛 문구도 읽으므로(전환기) 바닥글 글자는 따로 본다
      self.assertIn(f'데이터 최종 갱신 {expected} KST', html, page)

  def test_about_page_shows_correction_contact(self):
    # 정정 요청 연락처를 글자로 보인다.
    html = (OUT / 'about.html').read_text(encoding='utf-8')
    self.assertIn('href="mailto:contact@example.com">contact@example.com</a>', html)
    self.assertNotIn('(준비 중)', html)

  def test_build_output_has_no_forbidden_strings(self):
    # 내부 흔적(경로·식별자·토큰 꼴)이 화면에 섞이지 않았는지. 일반 단어 목록(GATE_GENERAL)은 라이브러리 코드에
    # 우연히 나올 수 있어 프레임워크 JS·CSS(_next/static)에는 적용하지 않는다.
    specific = [(label, re.compile(rx, flags)) for label, rx, flags in ex.GATE_SPECIFIC]
    general = [(label, re.compile(rx, flags)) for label, rx, flags in ex.GATE_GENERAL]
    findings = []
    for path in sorted(OUT.rglob('*')):
      if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES:
        continue
      rel = path.relative_to(OUT).as_posix()
      text = path.read_text(encoding='utf-8', errors='replace')
      for label, rx in specific + ([] if rel.startswith('_next/static/') else general):
        if rx.search(text):
          findings.append(f'out/{rel}: {label}')
    self.assertEqual(findings, [])

  def test_detail_pages_exist_for_every_item(self):
    vulns = json.loads((self.data_dir / 'vulns.json').read_text(encoding='utf-8'))
    for item in vulns['items']:
      self.assertTrue((OUT / 'vulns' / f'{item["id"]}.html').is_file(), item['id'])

  def test_digest_pages_match_data_or_are_absent(self):
    self.check_digest('digests.json', 'digest', '보안 데일리')

  def test_ai_tech_pages_match_data_or_are_absent(self):
    self.check_digest('ai-digests.json', 'ai-tech', 'AI·기술 동향')

  def check_digest(self, file, path, label):
    days = json.loads((self.data_dir / file).read_text(encoding='utf-8'))['days']
    index = (OUT / 'index.html').read_text(encoding='utf-8')
    if days is None:
      self.assertEqual(list(OUT.rglob(f'*{path}*')), [])
      for page in (index, (OUT / 'about.html').read_text(encoding='utf-8')):
        self.assertNotIn(label, page)
      return
    self.assertIn(f'href="/{path}"', index)
    self.assertIn(f'>{label}</a>', index)
    for day, name in [*((d, f'{path}/{d["date"]}.html') for d in days), *((d, f'{path}.html') for d in days[:1])]:
      html = (OUT / name).read_text(encoding='utf-8').replace('<!-- -->', '')
      self.assertIn('>AI 요약</span>', html)
      body = html[html.index('id="digest-date"'):html.index('</article>')]
      items = [i for s in day['sections'] for i in s['items']]
      self.assertEqual(re.findall(r'<p class="break-anywhere">(.*?)</p>', body),
                       [escape(i['text']) for i in items], name)
      self.assertEqual(re.findall(r'<a [^>]*href="([^"]+)" target="_blank" rel="noopener noreferrer">(.*?)</a>', body),
                       [(escape(s['url']), escape(s['name'])) for i in items for s in i['sources']], name)

  def test_main_menu_and_about_in_footer(self):
    # 주 메뉴는 네 가지뿐이다(다이제스트가 꺼진 메뉴는 빠짐). 메뉴 이름은 페이지 제목과 같다. 운영 원칙은 바닥글에 있다.
    expected = [('/vulns', '취약점 공지'), ('/incidents', '금융권 사고 이력')]
    for file, item in (('digests.json', ('/digest', '보안 데일리')), ('ai-digests.json', ('/ai-tech', 'AI·기술 동향'))):
      if json.loads((self.data_dir / file).read_text(encoding='utf-8'))['days'] is not None:
        expected.append(item)
    for page in OUT.rglob('*.html'):
      if page.name.startswith('naver'): continue  # 네이버 소유 확인 파일은 화면이 아니다
      html = page.read_text(encoding='utf-8').replace('<!-- -->', '')
      nav = html[html.index('<nav aria-label="주 메뉴"'):]
      nav = nav[:nav.index('</nav>')]
      self.assertEqual(re.findall(r'<a [^>]*href="([^"]+)"[^>]*>([^<]+)</a>', nav), expected, page.name)
      self.assertNotIn('준비 중', nav, page.name)
      footer = html[html.index('<footer'):]
      footer = footer[:footer.index('</footer>')]
      # 안내 문구와 운영 원칙·정정 및 문의 링크. 정정 및 문의는 운영 원칙의 기존 연락처 절로 간다
      self.assertIn('제공 정보는 참고 자료이며, 최종 판단은 공식 원문을 기준으로 합니다.', footer, page.name)
      self.assertIn('<a href="/about">운영 원칙</a> · <a href="/about#correction">정정 및 문의</a>', footer, page.name)
    self.assertIn('id="correction"', (OUT / 'about.html').read_text(encoding='utf-8'))  # 바닥글 링크가 가리키는 절
    if self.data_dir.resolve() == (REPO / 'fixtures' / 'site-data').resolve():
      self.assertEqual(len(expected), 4)

  def test_home_dashboard_matches_data(self):
    # 홈: 지표 값, 취약점 4줄·사고 2줄의 순서와 이동 주소(사고는 이력 화면의 카드 제목)
    data = {name: json.loads((self.data_dir / f'{name}.json').read_text(encoding='utf-8')) for name in ('meta', 'vulns', 'incidents')}
    html = (OUT / 'index.html').read_text(encoding='utf-8').replace('<!-- -->', '')
    main = html[html.index('<main'):html.index('</main>')]
    self.assertIn('>보안 위협 현황</h1>', main)
    counts = data['meta']['counts']
    expected = [('취약점 공지', counts['vulns']), ('KEV 등재', sum(v['kev'] for v in data['vulns']['items'])),
                *([('AI 분석', counts['analyses'])] if counts['analyses'] else []), ('금융권 사고', counts['incident_cases'])]
    metrics = main[main.index('aria-label="현황 지표"'):]
    metrics = metrics[:metrics.index('</ul>')]
    self.assertEqual(re.findall(r'>([^<>]+)</span> <span [^>]*>(\d+)</span>', metrics), [(k, str(v)) for k, v in expected])
    self.assertEqual(re.findall(r'href="/vulns/([^"]+)"', main), [v['id'] for v in data['vulns']['items'][:4]])
    links = re.findall(r'href="/incidents#([^"]+)"', main)
    self.assertEqual(links, [f'{c["id"]}-title' for c in data['incidents']['cases'][:2]])
    incidents = (OUT / 'incidents.html').read_text(encoding='utf-8')
    for anchor in links:
      self.assertIn(f'id="{anchor}"', incidents)

  def test_vuln_detail_pager_follows_list_order(self):
    items = json.loads((self.data_dir / 'vulns.json').read_text(encoding='utf-8'))['items']
    listed = re.findall(r'href="/vulns/([^"]+)"', (OUT / 'vulns.html').read_text(encoding='utf-8'))
    self.assertEqual(listed, [i['id'] for i in items])  # 목록 화면 순서 = 데이터 순서
    for index, item in enumerate(items):
      html = (OUT / 'vulns' / f'{item["id"]}.html').read_text(encoding='utf-8').replace('<!-- -->', '')
      navs = re.findall(r'<nav aria-label="이전·다음 공지(?:\(본문 끝\))?".*?</nav>', html, re.S)
      self.assertEqual(len(navs), 2, item['id'])  # 위쪽과 본문 끝
      self.assertLess(html.index(navs[0]), html.index('<h1'), item['id'])
      self.assertTrue(html[html.index(navs[1]) + len(navs[1]):].startswith('</article>'), item['id'])
      for nav in navs:
        for rel, other in (('prev', items[index - 1] if index else None),
                           ('next', items[index + 1] if index + 1 < len(items) else None)):
          link = re.search(rf'<a [^>]*rel="{rel}"[^>]*>.*?</a>', nav, re.S)
          if other is None:
            self.assertIsNone(link, item['id'])
            continue
          self.assertIsNotNone(link, item['id'])
          self.assertIn(f'href="/vulns/{other["id"]}"', link.group(0), item['id'])
          self.assertIn(f'>{escape(other["title"])}</span>', link.group(0), item['id'])
        off = re.findall(r'<span role="link" aria-disabled="true"', nav)
        self.assertEqual(len(off), (index == 0) + (index == len(items) - 1), item['id'])

  def test_digest_calendar_links_only_days_with_digest(self):
    months = self.check_calendar('digests.json', 'digest')
    if self.data_dir.resolve() == (REPO / 'fixtures' / 'site-data').resolve():
      self.assertGreater(len(months), 1)  # 두 달에 걸친 예시가 있어야 달 넘김을 본다

  def test_ai_tech_calendar_links_only_days_with_digest(self):
    self.check_calendar('ai-digests.json', 'ai-tech')

  def check_calendar(self, file, path):
    days = json.loads((self.data_dir / file).read_text(encoding='utf-8'))['days']
    if not days:
      self.skipTest('다이제스트 없음')
    dates = [d['date'] for d in days]
    months = sorted({d[:7] for d in dates})
    for selected, name in [*((d, f'{path}/{d}.html') for d in dates), (dates[0], f'{path}.html')]:
      html = (OUT / name).read_text(encoding='utf-8').replace('<!-- -->', '')
      nav = html[html.index('<nav aria-label="날짜 선택"'):]
      nav = nav[:nav.index('</nav>')]
      tables = re.findall(r'<table [^>]*class="([^"]*)".*?</table>', nav, re.S)
      self.assertEqual(sum('hidden' not in c.split() for c in tables), 1, name)  # 고른 날의 달만 보인다
      seen = []
      for row in re.findall(r'<tr>(.*?)</tr>', nav, re.S):
        for column, cell in enumerate(re.findall(r'<td[^>]*>(.*?)</td>', row, re.S)):
          if not cell:
            continue
          value = re.search(r'data-date="([^"]+)"', cell).group(1)
          day = date.fromisoformat(value)
          seen.append(value)
          self.assertEqual(column, day.isoweekday() % 7, value)  # 일요일이 첫 칸
          has = value in dates
          self.assertIn(f'aria-label="{day.year}년 {day.month}월 {day.day}일, 회차 {"있음" if has else "없음"}"', cell)
          self.assertEqual(f'href="/{path}/{value}"' in cell, has, value)
          self.assertEqual('href=' in cell, has, value)  # 없는 날은 링크가 아니다
          self.assertEqual('aria-disabled="true"' in cell, not has, value)
          self.assertEqual('aria-current="page"' in cell, value == selected, value)
      first, last = date.fromisoformat(f'{months[0]}-01'), date.fromisoformat(f'{months[-1]}-01')
      expected = [(first + timedelta(n)).isoformat() for n in range((last - first).days + 31)]
      self.assertEqual(seen, [d for d in expected if d[:7] <= months[-1]], name)  # 달마다 모든 날이 한 번씩
    return months

  def test_digest_basis_separates_old_editions(self):
    # 옛 방식으로 만든 회차를 새 절차로 쓴 것처럼 보이지 않게 시작 회차(src/lib/data.ts NEWSROOM_SINCE, 예시 값)를 밝힌다.
    # 시작 회차 날짜는 소개의 작성 절차 한 곳에만 둔다. 회차 줄은 날짜 비교로만 뜨므로
    # 수행이나 기록을 말하지 않고 적용 대상 구간만 쓴다.
    seen = set()
    for file, path in (('digests.json', 'digest'), ('ai-digests.json', 'ai-tech')):
      days = json.loads((self.data_dir / file).read_text(encoding='utf-8'))['days']
      if days is None:
        continue
      about = (OUT / 'about.html').read_text(encoding='utf-8').replace('<!-- -->', '')
      self.assertIn(f'<li id="{path}">', about, path)  # 메뉴 머리말의 운영 원칙 링크(/about#{path}) 자리
      section = about[about.index('<h3 id="ai-digests"'):]
      section = section[:section.index('</ul>')]
      # 시작 회차 날짜는 이 소절 한 곳에만 둔다
      self.assertEqual(section.count('2026.01.08.'), 1, path)
      self.assertEqual(re.sub(r'<script[\s\S]*?</script>', '', about).count('2026.01.08.'), 1, path)
      self.assertIn('<strong>2026.01.08. 이후 회차</strong>에 적용됩니다', section, path)
      self.assertIn('<strong>이전 회차</strong>', section, path)
      self.assertIn('독립 검증이 아니므로', section, path)
      self.assertIn('회차별 실제 수행 여부는 이 사이트가 확인하지 않습니다', section, path)
      # 표시 문구에 기대는 제외 방식과 뜻 대조를 기계로 못 하는 한계를 공개한다(04 §3.4·§5.4)
      self.assertIn('이 제외는 항목 본문의 표시 문구에 의존하므로 표시가 누락된 항목은 걸러지지 않을 수 있습니다.', about, path)
      self.assertIn('<a href="#digest-policy">공개 기준</a>)와, 문장과 원문의 뜻이 같은지를 기계로 확인하지 못한다는 한계가 있습니다.', section, path)
      self.assertIn('id="digest-policy"', about, path)
      for day in days:
        html = (OUT / path / f'{day["date"]}.html').read_text(encoding='utf-8').replace('<!-- -->', '')
        old = day['date'] < '2026-01-08'
        seen.add(old)
        header = html[html.index('<h1'):]
        header = header[:header.index('</header>')]
        self.assertEqual(header.count('<p'), 2, day['date'])  # 상단 설명과 보조 설명. 작성 절차는 운영 원칙에만 둔다
        self.assertIn('최근 30일 제공 · <a href="/about#', header, day['date'])
        self.assertNotIn('회차', header, day['date'])
        self.assertEqual('피드 제목·요약만 보고 작성한 문장이 포함됨.</p>' in html, old, day['date'])
        self.assertEqual('AI 원문 대조 절차 적용 대상 회차(회차 날짜 기준. 회차별 수행 여부 미확인, 독립 검증 아님).</p>' in html, not old, day['date'])
        start = html.index('</h2>', html.index('id="digest-date"'))
        self.assertNotIn('2026.01.08.', html[start:html.index('</p>', start)], day['date'])  # 회차 줄에는 시작 날짜를 두지 않는다
    if self.data_dir.resolve() == (REPO / 'fixtures' / 'site-data').resolve():
      self.assertEqual(seen, {True, False})  # 예시 데이터에 두 종류가 다 있어야 한다

  def test_about_status_table_has_no_placeholder_braces(self):
    # 상태 표의 표시 칸은 독자가 읽는 글이다. 문서용 자리표시({검토자} 등)가 그대로 보이면 안 된다
    about = (OUT / 'about.html').read_text(encoding='utf-8').replace('<!-- -->', '')
    table = about[about.index('화면에 보이는 검증 상태 표시와 그 뜻'):]
    table = table[:table.index('</table>')]
    self.assertNotRegex(table, r'\{[^}]*\}')
    self.assertIn('검토 완료 · (검토자 이름)', table)
    for mark in ('>미검토<', '>검토 불가<', '>확인 필요<', '>단일 보도<'):
      self.assertIn(mark, table, mark)

  def test_epss_cells_show_value_with_date_or_unknown(self):
    # 예시 데이터: 값과 기준일, 0.01% 미만, 정확히 0.01%(<0.01% 아님), 기준일 없음, 경계값 0·1,
    # 값 없음(미확인, CVSS도 미확인인 행 포함)
    vulns = json.loads((self.data_dir / 'vulns.json').read_text(encoding='utf-8'))
    seen = Counter()
    for item in vulns['items']:
      html = (OUT / 'vulns' / f'{item["id"]}.html').read_text(encoding='utf-8').replace('<!-- -->', '')
      card_html = html
      if item['cves']:
        html = html[html.index('<table'):]  # 모바일 CVE 카드 목록은 표 앞에 있다
      for cve in item['cves']:
        row = html[html.index(f'>{cve["id"]}</a>'):]
        row = row[:row.index('</tr>')]
        cells = re.findall(r'<td\b[^>]*>(.*?)</td>', row, re.S)
        self.assertEqual(len(cells), 3, cve['id'])  # CVSS · EPSS · KEV
        cell = cells[1]  # EPSS 칸만 본다(CVSS 칸의 미확인과 섞이지 않게)
        # 모바일 카드는 같은 CVE의 같은 값을 보인다(EPSS 줄이 표 칸과 같은 글)
        card = card_html[card_html.index(f'>{cve["id"]}</a>'):]
        card = card[:card.index('</li>')]
        self.assertIn(cell, re.findall(r'<dd>(.*?)</dd>', card, re.S), cve['id'])
        if cve['epss'] is None:
          self.assertIn('미확인', cell, cve['id'])
          self.assertNotIn('FIRST', cell, cve['id'])
          seen['none'] += 1
          continue
        percent = cve['epss'] * 100
        text = '&lt;0.01%' if 0 < percent < 0.01 else f'{percent:.2f}%'
        # 값 글자는 칸 맨 앞(기준일 span 앞)에 있다. '0.01%'가 '&lt;0.01%'에 포함되므로 같은지로 본다
        self.assertEqual(cell.split('<span', 1)[0].strip(), text, cve['id'])
        self.assertNotIn('미확인', cell, cve['id'])
        if cve['epss_date']:
          y, m, d = cve['epss_date'].split('-')
          self.assertIn(f'FIRST · {y}.{m}.{d}. 기준', cell, cve['id'])
          seen['dated'] += 1
        else:
          self.assertIn('FIRST · 기준일 미기록', cell, cve['id'])
          seen['undated'] += 1
        seen['tiny' if 0 < percent < 0.01 else f'value:{cve["epss"]}'] += 1
    if self.data_dir.resolve() == (REPO / 'fixtures' / 'site-data').resolve():
      # 예시 데이터가 모든 표시 경우를 담고 있는지(빠지면 이 점검이 아무것도 확인하지 않는다)
      for key in ('none', 'dated', 'undated', 'tiny', 'value:0.0001', 'value:0', 'value:1'):
        self.assertGreater(seen[key], 0, key)

  def test_incident_cards_have_no_internal_marks_and_keep_check_notes(self):
    # 카드에서 뺀 것: '모니터 보고 YYYY.MM.DD. HH:MM'·'기준 데이터 정리 YYYY.MM.DD.' 칩,
    # 카드마다 같던 '작성 … · 검증 상태 · 수치·주장은 원문으로 확인하세요.' 줄. 공개 JSON에도 보고 시각이 없다.
    # 남긴 것: AI 요약 배지, 원문 대조 결과 중 일부 정보 미확인·원문 확인 불가·원문 대조 전(기준 데이터 기록만).
    incidents = json.loads((self.data_dir / 'incidents.json').read_text(encoding='utf-8'))
    html = (OUT / 'incidents.html').read_text(encoding='utf-8').replace('<!-- -->', '')
    for text in ('모니터 보고 ', '기준 데이터 정리', '작성 모니터 자동화', '작성 기준 데이터', '보고 당시 출처 열람',
                 '수치·주장은 원문으로 확인하세요.', 'reported_at'):
      self.assertNotIn(text, html, text)
    notes = {'일부 미확인': '일부 정보 미확인', '확인 불가': '원문 확인 불가'}
    expected = Counter()
    boxes = 0
    for case in incidents['cases']:
      main = case['entries'][0]
      # 덱 머리의 AI 요약 배지: 7칸 카드에 관련 보도가 있을 때(새 내용 줄은 AI 작성)
      boxes += len(case['entries']) > 1 and main['news'] is not None
      for entry in case['entries']:
        if not (entry['summary'] or entry['impact'] or entry['facts']):
          continue
        # 요약 상자: 메인, 그리고 지금 문장 카드의 덱 기록. 7칸 카드의 덱 기록은 상자 없이 줄만
        boxes += entry is main or entry['news'] is None
        if entry['origin'] != 'registry':
          continue
        note = notes.get(entry['source_check_result']) if entry['source_checked_at'] else '원문 대조 전'
        if note:
          expected[note] += 1
    found = Counter(re.findall(r'data-check-note="">([^<]+)</span>', html))
    self.assertEqual(found, expected)
    self.assertEqual(html.count('>AI 요약</span>'), boxes + 1)  # 상자·덱마다 하나 + 머리말 하나
    registry = [e for c in incidents['cases'] for e in c['entries'] if e['origin'] == 'registry']
    # 대조를 마친 기록(원문을 열지 못한 '확인 불가' 제외)이 있을 때만 대조 설명을 둔다. 대조 안 함·확인 불가가 섞이면 한정해 쓴다(과장 방지)
    checked = sorted({e['source_checked_at'] for e in registry
                      if e['source_checked_at'] and e['source_check_result'] != '확인 불가'})
    unchecked = any(not e['source_checked_at'] for e in registry)
    failed = any(e['source_checked_at'] and e['source_check_result'] == '확인 불가' for e in registry)
    about = (OUT / 'about.html').read_text(encoding='utf-8').replace('<!-- -->', '')
    # 기준 데이터 원문 대조 작업일은 화면(머리말·운영 원칙)에 두지 않는다
    header = html[html.index('<h1'):]
    header = header[:header.index('</header>')]
    self.assertNotIn('원문 대조', header)
    incident_ai = about[about.index('<h3 id="ai-incidents"'):]
    incident_ai = incident_ai[:incident_ai.index('<h3', 1)]
    for value in {e['source_checked_at'] for e in registry if e['source_checked_at']}:
      shown = '{}.{}.{}.'.format(*value.split('-'))
      self.assertNotIn(shown, header, value)
      self.assertNotIn(f'원문 대조 {shown}', about, value)
      self.assertNotIn(shown, incident_ai, value)  # 다이제스트 시작 회차 날짜는 다른 절에 있어 이 절만 본다
    # 공개 정책 표시: 기준·예외·제외·제재·조치 네 줄
    for term in ('기준', '예외', '제외', '제재·조치'):
      self.assertIn(f'<dt class="font-semibold">{term}</dt>', header, term)
    if checked:
      subject = '공개 후보 중 대조한 항목은' if unchecked or failed else '공개 후보는'
      self.assertIn(f'{subject} 항목별 원문 대조를 거쳐 원문과 다르거나 원문에 없는 내용을 정정 또는 삭제했습니다.', about)
    self.assertEqual('원문 대조를 거치지 않은 항목은 ‘원문 대조 전’으로 표시합니다.' in about, unchecked)
    self.assertEqual('대조하지 못한 항목은 ‘원문 확인 불가’로 표시합니다.' in about, failed)
    if self.data_dir.resolve() == (REPO / 'fixtures' / 'site-data').resolve():
      # 예시 데이터: 일부 정보 미확인·원문 대조 전 표시와, 표시하지 않는 원문대로 수정 기록이 모두 있다
      self.assertEqual(expected, Counter({'원문 대조 전': 1, '일부 정보 미확인': 1}))
      self.assertTrue(any(e['source_check_result'] == '수정' for e in registry))
      self.assertTrue(unchecked)

  def test_incident_cards_show_date_line(self):
    # 날짜 줄: 메인 기록은 발생·인지·공지 중 있는 것과 사건의 최초 보도(매체)를 한 줄로.
    # 관련 보도 덱의 기록은 날짜 하나: 모니터는 회차의 날(reported_on), 기준 데이터는 공지·발생.
    # 날짜는 YYYY.MM.DD.(월만 있으면 YYYY.MM.), 없는 날짜는 빼고 추정하지 않는다.
    incidents = json.loads((self.data_dir / 'incidents.json').read_text(encoding='utf-8'))
    html = (OUT / 'incidents.html').read_text(encoding='utf-8').replace('<!-- -->', '')

    def loose(value: str) -> str:  # format.ts formatLooseDate와 같은 규칙
      value = re.sub(r'(\d{4})-(\d{2})-(\d{2})', r'\1.\2.\3.', value)
      value = re.sub(r'(\d{4})-(\d{2})(?![\d.])', r'\1.\2.', value)
      return re.sub(r'~(\d{2})-(\d{2})(?!\d)', r'~\1.\2.', value)

    seen = Counter()
    for case in incidents['cases']:
      main, *rest = case['entries']
      article = article_of(html, case)
      parts = [f'{label} {loose(main[key])}' for label, key in
               (('발생', 'occurred_at'), ('인지', 'recognized_at'), ('공지', 'announced_at')) if main[key]]
      if case['first_reported']:
        by = f'({case["first_reported_by"]})' if case['first_reported_by'] else ''
        parts.append(f'최초 보도 {loose(case["first_reported"])}{by}')
        seen['first_by' if by else 'first_no_by'] += 1
      else:
        seen['first_missing'] += 1
      lines = re.findall(r'data-date-line="">([^<]*)</span>', article)
      self.assertEqual(lines, [escape(' · '.join(parts))] if parts else [], case['id'])  # 날짜 줄은 메인에만
      for entry in rest:
        date = entry['reported_on'] or entry['announced_at'] or entry['occurred_at']
        found = re.findall(r'data-deck-date="">([^<]*)</span>', segment_of(article, entry))
        self.assertEqual(found, [escape(loose(date))] if date else [], entry['id'])
        seen['deck_reported_on' if entry['reported_on'] else 'deck_other' if date else 'deck_undated'] += 1
    if self.data_dir.resolve() == (REPO / 'fixtures' / 'site-data').resolve():
      # 예시 데이터: 매체 있는 첫 보도·매체 없는 첫 보도·첫 보도 없음, 덱의 회차 날짜·공지일이 모두 있다
      for key in ('first_by', 'first_no_by', 'first_missing', 'deck_reported_on', 'deck_other'):
        self.assertGreater(seen[key], 0, key)

  def test_single_report_badge_matches_data(self):
    # 단일 보도 배지: 데이터의 단일 보도 항목마다 카드에 하나. 공개 기준 설명은 운영 원칙에만 둔다.
    # 글자 '단일 보도'와 색 밖의 표시('!')가 함께 그려져야 한다(색만으로 구분하지 않음).
    incidents = json.loads((self.data_dir / 'incidents.json').read_text(encoding='utf-8'))
    html = (OUT / 'incidents.html').read_text(encoding='utf-8').replace('<!-- -->', '')
    singles = sum(e['basis'] == 'media_single' for c in incidents['cases'] for e in c['entries'])
    badge = re.compile(r'title="출처가 독립 매체 1곳뿐인 보도"><span aria-hidden="true">!</span>단일 보도</span>')
    self.assertEqual(len(badge.findall(html)), singles)
    if self.data_dir.resolve() == (REPO / 'fixtures' / 'site-data').resolve():
      self.assertEqual(singles, 1)
    self.assertEqual(len(badge.findall((OUT / 'about.html').read_text(encoding='utf-8').replace('<!-- -->', ''))), 1)

  def test_incident_cards_show_main_then_deck(self):
    # 사건 카드: 메인(기준 데이터 사건 기록, 없으면 가장 최근 보고)만 펼쳐 보이고, 나머지
    # 기록(제재·조치 포함)은 '관련 보도 N건' 버튼을 눌러야 보이는 덱에 데이터 순서대로 둔다. 메인은 덱에 다시 넣지 않는다.
    # 구분은 첫 보도(가장 이른 기록이 첫 보도일)를 빼면 쓰는 쪽 데이터로(news 있음 후속 보도·없음 중복 보도·제재·조치, 지금 문장
    # 카드는 보도), 모니터 표지로 가르지 않는다.
    incidents = json.loads((self.data_dir / 'incidents.json').read_text(encoding='utf-8'))
    html = (OUT / 'incidents.html').read_text(encoding='utf-8').replace('<!-- -->', '')
    seen = Counter()
    for case in incidents['cases']:
      main, *rest = case['entries']
      records = [e for e in case['entries'] if not sanction(e)] or case['entries']
      registry = [e for e in records if e['origin'] == 'registry']
      if registry:  # 기준 데이터 사건 기록이 있으면 그것이 메인
        self.assertIn(main, registry, case['id'])
      self.assertEqual(case['title'], main['title'], case['id'])
      article = article_of(html, case)
      for entry in case['entries']:  # 보고 표지([중요]·[후속])는 카드 어디에도 두지 않는다
        if entry['tag']:
          self.assertNotIn(f'[{entry["tag"]}]', article, entry['id'])
      seen['registry_main' if main['origin'] == 'registry' else 'monitor_main'] += 1
      seen['split'] += any(e['case'] for e in case['entries'])
      shown, _, deck = article.partition('<button')
      self.assertEqual(re.findall(r'data-entry-id="([^"]+)"', shown), [main['id']], case['id'])
      cards = deck_cards(case)
      if not cards:
        self.assertEqual(deck, '', case['id'])
        continue
      button, _, deck = deck.partition('</button>')
      controls = re.search(r'aria-controls="([^"]+)"', button).group(1)
      self.assertIn('aria-expanded="false"', button, case['id'])
      self.assertRegex(deck, rf'<div id="{re.escape(controls)}" hidden=""', case['id'])  # 기본은 접힘
      kinds = [k for _, k, _ in cards]
      extra = ' · '.join(f'{label} {kinds.count(k)}건' for label, k in (('후속', 'follow'), ('제재·조치', 'sanction')) if k in kinds)
      self.assertIn(f'관련 보도 {len(cards)}건' + (f'<span class="ml-1 font-normal text-muted">({extra})</span>' if extra else ''),
                    button, case['id'])
      self.assertEqual(re.findall(r'data-entry-id="([^"]+)" data-deck-kind="([^"]+)"', deck),
                       [(e['id'], k) for e, k, _ in cards], case['id'])
      seen['main_in_deck'] += cards[0][0] is main
      for entry, kind, lines in cards:
        segment = segment_of(deck, entry)
        label = {'first': '최초 보도', 'follow': '후속 보도', 'same': '중복 보도', 'sanction': '제재·조치', 'plain': '보도'}[kind]
        self.assertIn(f'>{label}</span>', segment, entry['id'])
        self.assertIn(f'>{escape(entry["title"])}</p>', segment, entry['id'])
        outlets = len({s['name'] for s in entry['sources'] if s['kind'] == 'media'})  # 서로 다른 매체만(기관 공지 제외)
        if kind == 'same' and outlets:
          self.assertIn(f'>매체 {outlets}곳</span>', segment, entry['id'])
        else:
          self.assertNotIn('>매체 ', segment, entry['id'])
        if lines is not None:  # 칸 카드: 요약 한 줄·새 내용 줄(제재는 당국 조치 칸 줄)만, 대상·규모 칸은 없다
          self.assertEqual(re.findall(r'<li class="break-anywhere break-keep">(.*?)</li>', segment), [escape(x) for x in lines],
                           entry['id'])
          self.assertNotIn('<dt', segment, entry['id'])
          seen['deck_summary'] += bool(entry['summary']) and lines == [entry['summary']]
          seen['hidden_summary'] += bool(entry['summary']) and lines == []
        for source in entry['sources']:
          self.assertIn(f'href="{escape(source["url"])}"', segment, entry['id'])
        seen['sanction_plain' if kind == 'sanction' and entry['news'] is None else kind] += 1
    if self.data_dir.resolve() == (REPO / 'fixtures' / 'site-data').resolve():
      # 예시 데이터에 덱의 다섯 구분(지금 문장 카드의 제재 포함), 두 종류 메인, 나뉜 카드가 모두 있어야 이 점검이 무언가를 본다
      for key in ('first', 'follow', 'same', 'sanction', 'sanction_plain', 'plain', 'registry_main', 'monitor_main', 'split',
                  'main_in_deck', 'deck_summary', 'hidden_summary'):
        self.assertGreater(seen[key], 0, key)

  def test_incident_summary_boxes_match_data(self):
    # 요약 칸: 요약 상자는 데이터의 행을 순서대로 그리고(없는 칸은 이름도 없다) 두 줄부터 목록으로 나눈다.
    # 모니터 기록에 facts가 있는 카드는 칸 카드다: 모든 기록이 문장 없이 정해진 이름·순서의 칸만 갖는다(한 카드에서 섞이지 않음).
    # 칸 카드 메인의 맨 위 '요약'은 요약을 낸 기록(기준 데이터, 없으면 가장 이른 보도)의 요약 한 줄이다.
    # 그 행 이름은 '최초 보도 요약'(전에는 '첫 보도 요약')이고, 요약을 낸 기록이 메인 기록과 다르면 칸 위에 칸의 보도 날짜를 한 줄 둔다(Codex 검토 의견)
    incidents = json.loads((self.data_dir / 'incidents.json').read_text(encoding='utf-8'))
    html = (OUT / 'incidents.html').read_text(encoding='utf-8').replace('<!-- -->', '')
    slots = list(ex.SUMMARY_SLOTS.values())
    seen = Counter()
    for case in incidents['cases']:
      # 7칸 카드: 기록마다 news가 배열(내보내기가 카드 단위로 정한다). 지금 문장 카드는 모두 null
      migrated = case['entries'][0]['news'] is not None
      self.assertEqual({e['news'] is not None for e in case['entries']}, {migrated}, case['id'])
      article = article_of(html, case)
      lead = lead_entry(case)
      for entry in case['entries']:
        summary = (lead or entry)['summary'] if entry is case['entries'][0] or not migrated else ''
        main_lead = entry is case['entries'][0] and lead is not None
        rows = [(label, text) for label, text in (('최초 보도 요약' if main_lead else '요약', summary), ('영향·대응', entry['impact'])) if text]
        rows += [(f['label'], f['text']) for f in entry['facts']]
        seen['main_summary'] += migrated and bool(summary)
        if entry is case['entries'][0]:
          note = re.findall(r'<p data-slots-from=""[^>]*>([^<]*)</p>', segment_of(article, entry))
          day = (entry['reported_on'] or '').replace('-', '.') + '.'
          want = [f'아래 칸은 {day} 보도 기준'] if main_lead and lead is not entry and entry['facts'] else []
          self.assertEqual(note, want, entry['id'])
          seen['slots_from'] += bool(want)
        if entry is not case['entries'][0] and migrated:
          rows = []  # 7칸 카드의 덱 기록은 요약 상자 없이 새 내용 줄만(test_incident_cards_show_main_then_deck)
        found = re.findall(r'<dt[^>]*>([^<]*)</dt><dd[^>]*>(.*?)</dd>', segment_of(article, entry))
        expected = []
        for label, text in rows:
          lines = [escape(x) for x in text.split('\n')]
          expected.append((escape(label), lines))
          seen['list'] += len(lines) > 1
        self.assertEqual([(dt, re.findall(r'<li>(.*?)</li>', dd) if '<li>' in dd else [dd]) for dt, dd in found], expected, entry['id'])
        if migrated:
          labels = [f['label'] for f in entry['facts']]
          if case['entries'][0]['origin'] == 'registry' and entry['origin'] == 'monitor':
            self.assertEqual(labels, [], entry['id'])  # 기준 데이터 사건의 후속은 칸 없이 news만
          self.assertEqual(entry['impact'], '', entry['id'])
          self.assertLessEqual(len(entry['summary']), ex.SUMMARY_BRIEF_MAX, entry['id'])  # 요약 한 줄(없으면 빈 값)
          self.assertNotIn('\n', entry['summary'], entry['id'])
          self.assertEqual(labels, [x for x in slots if x in labels], entry['id'])
          seen['all' if labels == slots else 'part'] += 1
        elif rows:
          seen['plain'] += 1
    if self.data_dir.resolve() == (REPO / 'fixtures' / 'site-data').resolve():
      # 예시 데이터: 칸 전부·일부 칸(후속)·여러 줄·아직 옮기지 않은 카드·메인 요약 한 줄이 모두 있다
      for key in ('all', 'part', 'list', 'plain', 'main_summary', 'slots_from'):
        self.assertGreater(seen[key], 0, key)

  def test_incident_filter_chips_match_data(self):
    # 사고 필터 칩: 처음 화면(선택 없음)의 칩 건수가 데이터와 같다. 유형 칩은 사건 types(실린 기록
    # 전체의 유형)로 센다. 맨 위 기록 유형(type)만 세면 후속 제재·조치가 있는 사건이 유형 필터에서 빠졌다.
    incidents = json.loads((self.data_dir / 'incidents.json').read_text(encoding='utf-8'))
    cases = incidents['cases']
    fixture = self.data_dir.resolve() == (REPO / 'fixtures' / 'site-data').resolve()
    html = (OUT / 'incidents.html').read_text(encoding='utf-8').replace('<!-- -->', '')
    expected = {
      '업권': Counter(c['sector'] for c in cases),
      '유형': Counter(t for c in cases for t in c['types']),
      '범위': Counter(c['scope'] for c in cases),
    }
    for label, counts in expected.items():
      block = html[html.index(f'>{label}</legend>'):]
      block = block[:block.index('</fieldset>')]
      chips = {name: int(n) for name, n in re.findall(r'>([^<>]+)<span class="ml-1[^"]*">(\d+)</span>', block)}
      self.assertEqual(chips, dict(counts), label)
      if label == '업권' and (fixture or {'은행', '저축은행'} <= chips.keys()):  # 저축은행 칩은 은행 바로 뒤
        self.assertTrue({'은행', '저축은행'} <= chips.keys(), chips)  # 예시 데이터에는 둘 다 있다
        self.assertEqual(list(chips).index('저축은행'), list(chips).index('은행') + 1)
    if fixture:
      # 예시 데이터: 맨 위 기록은 서비스 장애이고 후속 기록이 제재인 사건이 있어야 이 점검이 types를 실제로 본다
      self.assertTrue(any(len(c['types']) > 1 and c['type'] != '제재' and '제재' in c['types'] for c in cases))

  def test_reviewed_analysis_panel_shows_review_and_sections(self):
    # AI 분석 상자: '검토 완료 · (검토자)' 배지와 검토 상태·검토 모델·
    # 검토 방식·검토 일시, 작성 모델·분석 기준일, 본문 절과 확인 필요(하위 항목 표시 포함), 근거 출처. 분석이 없는 공지에는
    # 검토 표시가 없고 'AI 분석 미제공'이 있다. 검토자 이름은 데이터 값 그대로다(예시 이름을 박지 않는다).
    vulns = json.loads((self.data_dir / 'vulns.json').read_text(encoding='utf-8'))
    analysed = reviewed_models = 0
    for item in vulns['items']:
      html = (OUT / 'vulns' / f'{item["id"]}.html').read_text(encoding='utf-8').replace('<!-- -->', '')
      analysis = item['analysis']
      if analysis is None:
        self.assertNotIn('검토 완료 · ', html, item['id'])
        self.assertIn('AI 분석 미제공', html, item['id'])
        continue
      analysed += 1
      panel = html[html.index('id="ai-analysis-title"'):]
      panel = panel[:panel.index('</section>')]  # HTML 상자만(뒤의 RSC 페이로드에 같은 글자가 또 있다)
      if analysis['verification'] == 'reviewed':
        self.assertIn(f'<dt class="font-bold">검토 상태</dt><dd class="break-anywhere"><span class="text-ok">검토 완료 · {escape(analysis["reviewer"])}</span>', panel, item['id'])
        self.assertIn(f'✓</span>검토 완료 · {escape(analysis["reviewer"])}</span>', html, item['id'])  # 배지
        self.assertIn(f'검토 일시</dt><dd class="break-anywhere">{kst_minute(analysis["reviewed_at"])} KST', panel, item['id'])
        self.assertIn('검토 방식</dt><dd class="break-anywhere">공식 출처 대조(검토 규칙 기준)', panel, item['id'])
      model = analysis['model'] or '미기록'  # 모델을 모르면 추정하지 않고 미기록으로 적는다
      self.assertIn(f'작성 모델</dt><dd class="break-anywhere">{escape(model)}</dd>', panel, item['id'])
      self.assertIn(f'분석 기준일</dt><dd class="break-anywhere"><span class="text-ink">{kst_minute(analysis["generated_at"])} KST', panel, item['id'])
      self.assertIn('AI 분석은 참고 정보이며, 최종 판단은 공식 원문을 기준으로 합니다.', panel, item['id'])
      # 작성 모델과 검토 모델은 이름으로 구분한다. 검토 모델은 검토 완료이고 값이 있을 때만 적는다
      review_model = analysis.get('review_model') if analysis['verification'] == 'reviewed' else None
      if review_model:
        reviewed_models += 1
        self.assertIn(f'검토 모델</dt><dd class="break-anywhere">{escape(review_model)}</dd>', panel, item['id'])
      else:
        self.assertNotIn('검토 모델', panel, item['id'])
      # 작성·검토 모델이 같을 수 있으므로 상자는 '다른 AI·다른 모델'의 검토라고 적지 않는다
      for needle in ('다른 AI', '다른 모델', '따로 실행'):
        self.assertNotIn(needle, panel, item['id'])
      for section in analysis['sections']:
        self.assertIn(f'>{escape(section["title"])}', panel, section['title'])
        for line in section['lines']:
          self.assertIn(f'<span>{escape(line["text"])}</span>', panel, line['text'])
      sub = sum(1 for s in analysis['sections'] for line in s['lines'] if line['level'] > 0)
      self.assertEqual(panel.count('하위 항목: '), sub, item['id'])
      for source in analysis['sources']:
        self.assertIn(f'href="{escape(source["url"])}"', panel, source['url'])
    if self.data_dir.resolve() == (REPO / 'fixtures' / 'site-data').resolve():
      # 예시 데이터에 검토 통과 분석과 확인 필요 절이 있어야 이 점검이 실제로 무언가를 본다
      self.assertGreater(analysed, 0)
      self.assertGreater(reviewed_models, 0)  # 검토 모델 표시도 실제로 본다
      titles = [s['title'] for i in vulns['items'] if i['analysis'] for s in i['analysis']['sections']]
      self.assertIn('확인 필요', titles)

  def test_about_ai_review_policy_names_reviewers_and_models(self):
    # 운영 원칙 AI 절: 검토자 셋(Codex·Claude·DeepSeek)과 AI 검토가 사람의 검증이 아님을 밝히고, 작성 모델·검토 모델을
    # 구분하며, 같은 모델이 작성·검토할 수 있음을 밝힌다. 검토자 배지 견본은 두지 않는다(예시를 실제 결과처럼 보이지 않게).
    # 'Codex만 검토'·'AI(Claude)가 작성' 같은 단정 문구는 없어야 한다.
    # 범위는 AI 절의 표시 원칙·취약점 AI 분석 소절이다(다이제스트 소절의 작성 절차는 따로 적는다).
    about = (OUT / 'about.html').read_text(encoding='utf-8').replace('<!-- -->', '')
    section = about[about.index('<h2 id="ai"'):]
    section = section[:section.index('<h3 id="ai-incidents"')]
    self.assertIn('검토자는 AI(Codex, Claude 또는 DeepSeek)이며, 사람이 수행한 검증이 아닙니다.', section)
    self.assertNotIn('✓</span>', section)
    self.assertIn('두 모델은 같을 수 있습니다', section)
    self.assertIn('분석 상자에는 분석 대상, 작성 모델, 분석 기준일(분석 완료 시각, 수정본이면 수정일), 검토 상태, 검토 모델, 검토 방식,', section)
    self.assertIn('검토 결과가 정보의 정확성을 보증하지는 않습니다.', section)
    # 사이트가 확인하지 않는 검토 실행 방식(별도 실행 등)을 주장하지 않는다
    self.assertIn('검토의 실행 방식이나 근거의 독립성을 직접 확인하지 않습니다', section)
    for needle in ('다른 AI(Codex)', 'AI(Claude)', '따로 실행', '다른 모델의 확인', '독립 검토 통과'):
      self.assertNotIn(needle, section, needle)

  def test_analysis_written_date_revision_and_change_notice(self):
    # 분석 기준일(분석 완료 시각)·수정일(수정본만)과 '분석 이후 변경 사항' 안내. 안내는 분석
    # 본문보다 위에 있고, 중대 변경은 '중대 변경 ·', 나머지는 '참고 ·' 글자로 나뉜다(색만으로 구분하지 않음).
    labels = {'kev_added': 'CISA KEV 등재', 'cvss_band': 'CVSS 위험도 변경', 'cvss_score': 'CVSS 점수 변경',
              'epss': 'EPSS 변경'}

    def day(value):  # 화면 날짜 형식(YYYY.MM.DD.). 날짜만 있는 값은 그대로 바꾼다
      if re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
        return value.replace('-', '.') + '.'
      return kst_minute(value)[:11]

    vulns = json.loads((self.data_dir / 'vulns.json').read_text(encoding='utf-8'))
    seen = Counter()
    for item in vulns['items']:
      analysis = item['analysis']
      if analysis is None:
        continue
      html = (OUT / 'vulns' / f'{item["id"]}.html').read_text(encoding='utf-8').replace('<!-- -->', '')
      panel = html[html.index('id="ai-analysis-title"'):]
      panel = panel[:panel.index('</section>')]
      status = panel[panel.index('>분석 기준일</dt>'):]
      status = status[:status.index('</dd>')]
      self.assertIn(day(analysis['generated_at']), status, item['id'])
      if analysis['verification'] != 'reviewed':
        self.assertNotIn('>검토는 ', panel, item['id'])  # 검토 안내 대신 미검토 설명(test_unreviewed_analysis_badge). 본문(데이터)의 '재검토는'과 구분
      elif analysis.get('revised_at'):
        seen['revised'] += 1
        self.assertIn(f'수정 {day(analysis["revised_at"])}', status, item['id'])
        # 수정본은 발송하지 않으므로 검토 안내도 수정본 문장 기준이다(Codex 2회차 지적)
        self.assertIn('검토는 수정본 문장을 공식 출처와 대조한 기록이며 검토 시점 기준.', panel, item['id'])
        self.assertNotIn('발송된 분석 문장', panel, item['id'])
      else:
        self.assertNotIn('>수정 ', status, item['id'])
        self.assertIn('검토는 발송된 분석 문장을 공식 출처와 대조한 기록이며 검토 시점 기준.', panel, item['id'])
      changes = analysis.get('changes_since') or []
      if not changes:
        self.assertNotIn('분석 이후 변경 사항', panel, item['id'])
        continue
      seen['revised_with_changes' if analysis.get('revised_at') else 'original_with_changes'] += 1
      # 기준은 공개 판: 수정본이면 수정일, 아니면 작성 기준일
      basis = (f'수정본({day(analysis["revised_at"])})' if analysis.get('revised_at')
               else f'분석({day(analysis["generated_at"])})')
      self.assertIn(f'{basis} 작성 때 값과 달라진 공식 데이터. 아래 분석 본문에는 미반영.', panel, item['id'])
      start = panel.index('id="ai-changes-title"')
      self.assertLess(start, panel.index(f'>{escape(analysis["sections"][0]["title"])}'), item['id'])  # 본문보다 위
      notice = panel[start:]
      for change in changes:
        seen['material' if change['material'] else 'minor'] += 1
        marker = ('중대 변경 · ' if change['material'] else '참고 · ') + labels[change['kind']]
        self.assertIn(marker, notice, item['id'])
        self.assertIn(f'이전 {escape(change["before"])} <span aria-hidden="true">→</span> 이후 ', notice, item['id'])
        self.assertIn(escape(change['after']), notice, item['id'])
        self.assertIn(day(change['at']) if change['at'] else '날짜 미기록', notice, item['id'])
        self.assertIn(f'href="{escape(change["source"]["url"])}"', notice, item['id'])
      self.assertEqual(notice.count('중대 변경 · '), sum(1 for c in changes if c['material']), item['id'])
    if self.data_dir.resolve() == (REPO / 'fixtures' / 'site-data').resolve():
      # 예시 데이터에 수정본·중대 변경·참고 변경, 수정본 기준·원 분석 기준 안내가 모두 있어야 이 점검이 무언가를 본다
      self.assertTrue(all(seen[k] for k in ('revised', 'material', 'minor', 'revised_with_changes',
                                            'original_with_changes')), seen)

  def test_unreviewed_analysis_badge(self):
    # 미검토·검토 불가 분석: 상자 머리 배지와 검토 상태에 '미검토'·'검토 불가'를
    # 글자로 쓰고, 상태별 설명 한 줄을 보이며, 검토 완료 표시·검토 모델·검토 방식·검토 일시는 없다.
    notes = {'unreviewed': '독립 검토를 거치지 않은 AI 분석. 원문 출처로 확인 필요.',
             'unable': '검토를 시도했으나 판정하지 못한 AI 분석. 원문 출처로 확인 필요.'}
    vulns = json.loads((self.data_dir / 'vulns.json').read_text(encoding='utf-8'))
    seen = Counter()
    for item in vulns['items']:
      analysis = item['analysis']
      if analysis is None:
        continue
      html = (OUT / 'vulns' / f'{item["id"]}.html').read_text(encoding='utf-8').replace('<!-- -->', '')
      panel = html[html.index('<section aria-labelledby="ai-analysis-title"'):]
      panel = panel[:panel.index('</section>')]
      seen[analysis['verification']] += 1
      if analysis['verification'] == 'reviewed':
        # 상태 표시 자리(배지·검토 상태 칸)만 본다. 본문(데이터)에는 '코드 미검토' 같은 말이 있을 수 있다
        head = panel[:panel.index('>검토 상태</dt>') + 200]
        self.assertNotIn('>미검토<', head, item['id'])
        self.assertNotIn('>검토 불가<', head, item['id'])
        continue
      label = '검토 불가' if analysis['verification'] == 'unable' else '미검토'
      note = notes[analysis['verification']]
      self.assertIn(f'title="{note}">{label}</span>', panel, item['id'])  # 배지(툴팁 포함)
      status = panel[panel.index('>검토 상태</dt>'):]
      self.assertIn(f'>{label}</span>', status[:status.index('</dd>')], item['id'])
      self.assertIn(f'>{note}</span>', panel, item['id'])  # 설명 한 줄
      if analysis['verification'] == 'unreviewed':
        self.assertNotIn('검토 불가', panel, item['id'])
      else:
        self.assertNotIn('>미검토<', panel, item['id'])
      for needle in ('검토 완료', '>검토 모델<', '>검토 방식<', '>검토 일시<', '>검토는 '):
        self.assertNotIn(needle, panel, item['id'])
    if self.data_dir.resolve() == (REPO / 'fixtures' / 'site-data').resolve():
      self.assertTrue(all(seen[k] for k in ('reviewed', 'unreviewed', 'unable')), seen)


if __name__ == '__main__':
  unittest.main()
