// 금융권 사고 '관련 보도' 카드 덱 시험(후속 보도 형식). 실행: npm run test:site
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildDeck, leadEntry } from './incidentDeck.ts';

const entry = (id, { origin = 'monitor', tag = '', news = [], facts = [], event_key = 'incident|가상은행|data_leak|2026-11',
  reported_on = null, announced_at = null, summary = '' } = {}) => ({
  id, origin, tag, news, facts, event_key, reported_on, announced_at, occurred_at: null, follow_up: tag === '후속',
  summary, impact: '', title: id, sources: [],
});
const fact = (label, ...lines) => ({ label, text: lines.join('\n') });
const view = (deck) => deck.map((c) => [c.entry.id, c.kind, c.date, c.lines]);

test('기록이 하나뿐이면 덱이 없다', () => {
  assert.deepEqual(buildDeck([entry('2026-11-06_0800-1')], null), []);
});

test('메인은 기준 데이터든 모니터 보고든 덱에서 빼고, 나머지는 내보내기 순서(최근이 위) 그대로', () => {
  const main = entry('2026-11-18_0800-2', { news: ['사칭 주의 안내'], facts: [fact('대상', '가상은행')] });
  const older = entry('2026-11-16_1800-2', { news: ['12개 영업점 특별 영업'], reported_on: '2026-11-16' });
  assert.deepEqual(view(buildDeck([main, older])), [['2026-11-16_1800-2', 'follow', '2026-11-16', ['12개 영업점 특별 영업']]]);
  const registry = entry('reg-1', { origin: 'registry', facts: [fact('대상', '가상은행')] });
  assert.deepEqual(buildDeck([registry, older]).map((c) => c.entry.id), ['2026-11-16_1800-2']);
});

test('구분은 news로만 정한다: 표지가 [중요]여도 news가 있으면 후속, [후속]이어도 news가 없으면 같은 보도', () => {
  const deck = buildDeck([
    entry('reg-1', { origin: 'registry' }),
    entry('2026-11-12_0800-1', { tag: '중요', news: ['침해 기간 보름 이상으로 늘어(보도)'], reported_on: '2026-11-12' }),
    entry('2026-11-11_2000-1', { tag: '후속', reported_on: '2026-11-11' }),
  ]);
  assert.deepEqual(view(deck), [
    ['2026-11-12_0800-1', 'follow', '2026-11-12', ['침해 기간 보름 이상으로 늘어(보도)']],
    ['2026-11-11_2000-1', 'same', '2026-11-11', []],
  ]);
});

test('제재·조치는 덱 안의 제재 카드: news가 없으면 당국 조치 칸 줄, 날짜는 공지일', () => {
  const sanction = entry('reg-2', { origin: 'registry', event_key: 'regulation|가상은행|sanction|2026-11',
    announced_at: '2026-11-17', facts: [fact('대상', '가상은행'), fact('당국 조치', '과징금 1억원', '기관경고')] });
  const deck = buildDeck([entry('reg-1', { origin: 'registry' }), sanction]);
  assert.deepEqual(view(deck), [['reg-2', 'sanction', '2026-11-17', ['과징금 1억원', '기관경고']]]);
});

test('첫 보도: 가장 이른 모니터 기록의 날이 사건 첫 보도일과 같으면 news가 있어도 첫 보도, 후속 건수에 들지 않는다', () => {
  const entries = [
    entry('reg-1', { origin: 'registry' }),
    entry('2026-11-13_2000-1', { news: ['500명 추가 확인'], reported_on: '2026-11-13' }),
    entry('2026-11-09_1400-1', { news: ['고객 1000명 정보 유출'], reported_on: '2026-11-09' }),
  ];
  assert.deepEqual(buildDeck(entries, '2026-11-09').map((c) => c.kind), ['follow', 'first']);
  // 저녁 첫 보도는 다음 날 아침 회차로 잡히므로 다음 날까지 첫 보도, 이틀 이상 늦으면(기준 데이터가 앞섬) 배지 없음
  assert.deepEqual(buildDeck(entries, '2026-11-08').map((c) => c.kind), ['follow', 'first']);
  assert.deepEqual(buildDeck(entries, '2026-11-07').map((c) => c.kind), ['follow', 'follow']);
  // 지금 문장 카드의 기록도 같은 규칙(줄은 고르지 않는다), 제재·조치는 그대로
  const plain = [entry('reg-1', { origin: 'registry', news: null }), entry('2026-11-09_1400-1', { news: null, reported_on: '2026-11-09' })];
  assert.deepEqual(view(buildDeck(plain, '2026-11-09')), [['2026-11-09_1400-1', 'first', '2026-11-09', []]]);
  const sanction = entry('2026-11-09_1400-2', { event_key: 'regulation|가상은행|sanction|2026-11', news: [], reported_on: '2026-11-09' });
  assert.deepEqual(buildDeck([entries[0], sanction], '2026-11-09').map((c) => c.kind), ['sanction']);
});

test('첫 보도: 같은 날 두 기록이면 회차가 이른 것(내보내기 순서의 아래)만, 메인과 같은 날이면 메인을 뒤로 본다', () => {
  const deck = buildDeck([
    entry('reg-1', { origin: 'registry' }),
    entry('2026-11-09_2000-2', { news: ['조회 메뉴 운영'], reported_on: '2026-11-09' }),
    entry('2026-11-09_1400-1', { news: ['고객 1000명 정보 유출'], reported_on: '2026-11-09' }),
  ], '2026-11-09');
  assert.deepEqual(deck.map((c) => [c.entry.id, c.kind]), [['2026-11-09_2000-2', 'follow'], ['2026-11-09_1400-1', 'first']]);
  // 제재·조치는 보도가 아니라 같은 날 회차가 더 일러도 첫 보도를 가져가지 않는다
  const withSanction = buildDeck([
    entry('reg-1', { origin: 'registry' }),
    entry('2026-11-09_2000-2', { news: ['고객 1000명 정보 유출'], reported_on: '2026-11-09' }),
    entry('2026-11-09_0800-3', { event_key: 'regulation|가상은행|sanction|2026-11', news: [], reported_on: '2026-11-09' }),
  ], '2026-11-09');
  assert.deepEqual(withSanction.map((c) => c.kind), ['first', 'sanction']);
  const monitorMain = buildDeck([
    entry('2026-11-09_2000-1', { news: ['조회 메뉴 운영'], reported_on: '2026-11-09' }),
    entry('2026-11-09_0800-1', { news: [], reported_on: '2026-11-09' }),
  ], '2026-11-09');
  assert.deepEqual(monitorMain.map((c) => [c.entry.id, c.kind]), [['2026-11-09_0800-1', 'first']]);
  // 메인이 가장 이른 보도면 덱에는 첫 보도가 없다. 회차 날이 없는 기록은 고르지 않는다
  const earlyMain = buildDeck([
    entry('2026-11-08_2000-1', { news: ['첫 내용'], reported_on: '2026-11-08' }),
    entry('2026-11-09_0800-1', { news: ['다음 내용'], reported_on: '2026-11-09' }),
    entry('x-1', { news: ['날짜 없음'], reported_on: null }),
  ], '2026-11-08');
  assert.deepEqual(earlyMain.map((c) => c.kind), ['follow', 'follow']);
});

test('지금 문장 카드(news가 null)는 구분 없이 보도로, 줄을 고르지 않는다(기록의 문장을 그대로 보인다)', () => {
  const deck = buildDeck([
    entry('reg-1', { origin: 'registry', news: null }),
    entry('2026-11-13_2000-1', { tag: '후속', news: null, reported_on: '2026-11-13', facts: [fact('규모', '1200명')] }),
    entry('reg-2', { origin: 'registry', news: null, event_key: 'regulation|가상은행|sanction|2026-11' }),
  ]);
  assert.deepEqual(deck.map((c) => [c.entry.id, c.kind, c.lines]), [['2026-11-13_2000-1', 'plain', []], ['reg-2', 'sanction', []]]);
});

test('같은 보도의 매체 수: 서로 다른 매체 이름만 세고 기관·당국 공지는 뺀다(Codex 1회차 P2)', () => {
  const src = (name, i, kind = 'media') => ({ name, url: `https://example.com/${i}`, kind, label: '' });
  const same = { ...entry('2026-11-11_2000-1', { reported_on: '2026-11-11' }),
    sources: [src('가상전자신문', 1), src('가상전자신문', 2), src('가상경제신문', 3), src('가상은행', 4, 'institution')] };
  const notices = { ...entry('2026-11-10_2000-1', { reported_on: '2026-11-10' }),
    sources: [src('가상은행', 5, 'institution'), src('가상감독원', 6, 'authority')] };
  const deck = buildDeck([entry('reg-1', { origin: 'registry' }), same, notices], null);
  assert.deepEqual(deck.map((c) => [c.kind, c.outlets]), [['same', 2], ['same', 0]]);  // 0곳이면 화면은 숫자를 두지 않는다
});

// 요약 한 줄: 메인 카드 맨 위는 첫 보도의 요약, 덱의 후속·제재는 그 보도의 요약 한 줄
test('요약 한 줄: 기준 데이터 메인은 그 요약, 덱의 후속·제재는 news 대신 요약, 첫 보도는 메인과 겹쳐 줄 없이', () => {
  const entries = [
    entry('reg-1', { origin: 'registry', summary: '가상은행은 고객 1000명 정보가 유출됐다고 밝힘' }),
    entry('2026-11-13_2000-1', { news: ['500명 추가 확인', '새 침해 아님'], summary: '500명이 추가 확인돼 1500명으로 늘었다고 밝힘', reported_on: '2026-11-13' }),
    entry('2026-11-11_0800-1', { news: [], reported_on: '2026-11-11' }),
    entry('reg-2', { origin: 'registry', event_key: 'regulation|가상은행|sanction|2026-11', announced_at: '2026-11-17',
      summary: '가상 당국은 과징금 1억원을 부과', facts: [fact('당국 조치', '과징금 1억원')] }),
    entry('2026-11-09_1400-1', { news: ['고객 1000명 정보 유출'], summary: '가상은행은 1000명 정보 유출을 밝힘', reported_on: '2026-11-09' }),
  ];
  assert.equal(leadEntry(entries), entries[0]);
  assert.deepEqual(view(buildDeck(entries, '2026-11-09')), [
    ['2026-11-13_2000-1', 'follow', '2026-11-13', ['500명이 추가 확인돼 1500명으로 늘었다고 밝힘']],
    ['2026-11-11_0800-1', 'same', '2026-11-11', []],
    ['reg-2', 'sanction', '2026-11-17', ['가상 당국은 과징금 1억원을 부과']],
    ['2026-11-09_1400-1', 'first', '2026-11-09', []],
  ]);
  // 메인에 요약이 없으면(아직 쓰지 않음) 첫 보도는 겹치지 않아 그 요약(없으면 news)을 보인다
  const old = [{ ...entries[0], summary: '' }, ...entries.slice(1)];
  assert.equal(leadEntry(old), undefined);
  assert.deepEqual(buildDeck(old, '2026-11-09').at(-1).lines, ['가상은행은 1000명 정보 유출을 밝힘']);
  old[4] = { ...old[4], summary: '' };
  assert.deepEqual(buildDeck(old, '2026-11-09').at(-1).lines, ['고객 1000명 정보 유출']);
});

test('요약 한 줄: 기준 데이터가 없으면 메인 요약은 가장 이른 보도의 것, 메인 기록은 덱에 후속으로 들어간다', () => {
  const entries = [
    entry('2026-11-18_0800-2', { news: ['이체 오류 반복'], summary: '재개 뒤에도 이체 오류가 반복된다고 보도', reported_on: '2026-11-18', facts: [fact('대상', '가상은행')] }),
    entry('2026-11-16_1800-2', { news: ['26일 침입 징후 탐지'], summary: '26일 침입 징후를 탐지해 서비스를 중단', reported_on: '2026-11-16' }),
  ];
  assert.equal(leadEntry(entries), entries[1]);
  assert.deepEqual(view(buildDeck(entries, '2026-11-16')), [
    ['2026-11-18_0800-2', 'follow', '2026-11-18', ['재개 뒤에도 이체 오류가 반복된다고 보도']],
    ['2026-11-16_1800-2', 'first', '2026-11-16', []],
  ]);
  // 요약을 낸 보도가 첫 보도일보다 이틀 넘게 늦어도 메인과 겹치므로 줄 없이 같은 보도로 둔다
  assert.deepEqual(buildDeck(entries, '2026-11-12').map((c) => [c.kind, c.lines.length]), [['follow', 1], ['same', 0]]);
  // 가장 이른 보도에 요약이 없으면(옮기는 중) 요약 전과 같다: 요약을 낸 기록이 없어 메인 카드는 메인 기록의 요약을 쓰고
  // 메인은 덱에 넣지 않으며 덱은 news를 보인다(검토 지적: 최신 기록의 요약이 어디에도 안 보이던 것)
  const old = [entries[0], { ...entries[1], summary: '' }];
  assert.equal(leadEntry(old), undefined);
  assert.deepEqual(view(buildDeck(old, '2026-11-16')), [['2026-11-16_1800-2', 'first', '2026-11-16', ['26일 침입 징후 탐지']]]);
  // 지금 문장 카드는 요약을 낸 기록이 없다(메인 기록의 문장을 그대로 쓴다)
  assert.equal(leadEntry([entry('x', { news: null, summary: '보고 문장' })]), undefined);
});
