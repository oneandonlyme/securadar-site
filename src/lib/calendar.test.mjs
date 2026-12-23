// 다이제스트 달력 시험. 의존성 없이 Node 내장 시험 도구로 돈다. 실행: npm run test:site
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { arrowTarget, dayLabel, monthsOf, monthWeeks } from './calendar.ts';

test('달은 일요일에 시작하는 7칸 주로 나뉘고 날짜가 빠짐없이 한 번씩 있다', () => {
  const weeks = monthWeeks('2026-11'); // 1일이 일요일, 30일까지
  assert.deepEqual(weeks[0], ['2026-11-01', '2026-11-02', '2026-11-03', '2026-11-04', '2026-11-05', '2026-11-06', '2026-11-07']);
  assert.deepEqual(weeks.at(-1), ['2026-11-29', '2026-11-30', null, null, null, null, null]);
  assert.deepEqual(monthWeeks('2026-12')[0].slice(0, 3), [null, null, '2026-12-01']); // 1일이 화요일
  for (const [month, days] of [['2026-12', 31], ['2027-02', 28], ['2028-02', 29]]) {
    assert.ok(monthWeeks(month).every((week) => week.length === 7), month);
    assert.equal(monthWeeks(month).flat().filter(Boolean).length, days, month);
  }
});

test('다이제스트가 걸친 달만 오래된 달부터 빠짐없이 둔다(30일이 세 달에 걸치는 경우 포함)', () => {
  assert.deepEqual(monthsOf(['2026-12-01']), ['2026-12']);
  assert.deepEqual(monthsOf(['2026-12-01', '2026-11-20']), ['2026-11', '2026-12']);
  assert.deepEqual(monthsOf(['2027-03-01', '2027-01-31']), ['2027-01', '2027-02', '2027-03']);
  assert.deepEqual(monthsOf(['2027-01-02', '2026-12-31']), ['2026-12', '2027-01']);
});

test('화살표는 하루·한 주씩 옮기고 달을 넘기되 달력 밖으로는 가지 않는다', () => {
  const months = ['2026-11', '2026-12'];
  assert.equal(arrowTarget('2026-12-01', 'ArrowLeft', months), '2026-11-30');
  assert.equal(arrowTarget('2026-11-30', 'ArrowRight', months), '2026-12-01');
  assert.equal(arrowTarget('2026-12-01', 'ArrowUp', months), '2026-11-24');
  assert.equal(arrowTarget('2026-12-01', 'ArrowDown', months), '2026-12-08');
  assert.equal(arrowTarget('2026-11-01', 'ArrowLeft', months), null);
  assert.equal(arrowTarget('2026-12-28', 'ArrowDown', months), null);
  assert.equal(arrowTarget('2026-12-01', 'Enter', months), null);
});

test('화면 낭독기 이름', () => {
  assert.equal(dayLabel('2026-12-01', true), '2026년 12월 1일, 회차 있음');
  assert.equal(dayLabel('2026-11-09', false), '2026년 11월 9일, 회차 없음');
});
