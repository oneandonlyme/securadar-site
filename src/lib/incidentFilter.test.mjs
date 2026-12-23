// 금융권 사고 필터·칩 건수 시험. 의존성 없이 Node 내장 시험 도구로 돈다(TS 타입 제거는 Node 24 기본).
// 실행: npm run test:site (SITE_DATA_DIR가 있으면 그 incidents.json으로도 건수·목록 일치를 본다)
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { ALL, chipCounts, filterCases } from './incidentFilter.ts';

const NONE = { sector: ALL, type: ALL, scope: ALL };
const kase = (id, sector, types, scope) => ({ id, sector, type: types[0], types, scope });
// 가상 사건: 맨 위 기록은 정보 유출이고 후속 기록이 제재인 사건, 모니터 단독 국내 사건, 해외 사건
const CASES = [
  kase('card-a', '카드', ['정보 유출', '제재'], '국내 금융'),
  kase('pay-b', '전자금융·결제', ['제재'], '국내 금융'),
  kase('bank-c', '은행', ['정보 유출'], '국내 금융'),
  kase('exchange-d', '가상자산', ['침해'], '해외 금융'),
  kase('unknown', '은행', ['정보 유출'], '미분류'),
];
const ids = (cases) => cases.map((c) => c.id);

test('유형 필터는 후속 기록 유형(types)까지 보고 맨 위 유형도 그대로 건다', () => {
  assert.deepEqual(ids(filterCases(CASES, { ...NONE, type: '제재' })), ['card-a', 'pay-b']);
  assert.deepEqual(ids(filterCases(CASES, { ...NONE, type: '정보 유출' })), ['card-a', 'bank-c', 'unknown']);
});

test('칩 건수는 나머지 두 필터 선택을 반영한다', () => {
  const types = ['정보 유출', '제재', '침해'];
  assert.deepEqual(chipCounts(CASES, NONE, 'type', types), { '정보 유출': 3, 제재: 2, 침해: 1 });
  // 범위 국내 금융을 고르면 유형 건수가 그 범위 안에서만 센다(해외 침해 0건, 미분류 정보 유출 제외)
  assert.deepEqual(chipCounts(CASES, { ...NONE, scope: '국내 금융' }, 'type', types), { '정보 유출': 2, 제재: 2, 침해: 0 });
  // 유형 제재를 고르면 업권·범위 건수가 제재 사건만 센다. 자기 칩 묶음(유형)의 선택은 건수에 넣지 않는다
  const sanction = { ...NONE, type: '제재' };
  assert.deepEqual(chipCounts(CASES, sanction, 'sector', ['카드', '전자금융·결제', '은행']), { 카드: 1, '전자금융·결제': 1, 은행: 0 });
  assert.deepEqual(chipCounts(CASES, sanction, 'scope', ['국내 금융', '해외 금융', '미분류']), {
    '국내 금융': 2,
    '해외 금융': 0,
    미분류: 0,
  });
  assert.deepEqual(chipCounts(CASES, sanction, 'type', types), { '정보 유출': 3, 제재: 2, 침해: 1 });
});

// 되돌림 방지: 모든 선택 조합에서 칩 건수 = 그 칩을 눌렀을 때 목록 수. 지금은 건수가 목록과 같은 함수를 써서 구조상
// 어긋날 수 없고, 누가 건수를 따로 세도록 바꾸면 이 시험이 잡는다(전에는 칩 건수를 전체 사건 기준으로 따로 셌다).
function assertCountsMatchList(cases) {
  const values = {
    sector: [...new Set(cases.map((c) => c.sector))],
    type: [...new Set(cases.flatMap((c) => c.types))],
    scope: [...new Set(cases.map((c) => c.scope))],
  };
  for (const sector of [ALL, ...values.sector]) {
    for (const type of [ALL, ...values.type]) {
      for (const scope of [ALL, ...values.scope]) {
        const selected = { sector, type, scope };
        for (const key of ['sector', 'type', 'scope']) {
          const counts = chipCounts(cases, selected, key, values[key]);
          for (const v of values[key]) {
            assert.equal(counts[v], filterCases(cases, { ...selected, [key]: v }).length, `${key}=${v} ${JSON.stringify(selected)}`);
          }
        }
      }
    }
  }
}

test('모든 선택 조합에서 칩 건수와 목록 수가 같다(시험 데이터)', () => assertCountsMatchList(CASES));

const dataDir = process.env.SITE_DATA_DIR;
test('모든 선택 조합에서 칩 건수와 목록 수가 같다(SITE_DATA_DIR 데이터)', { skip: !dataDir && 'SITE_DATA_DIR 없음' }, () => {
  const { cases } = JSON.parse(fs.readFileSync(path.resolve(dataDir, 'incidents.json'), 'utf-8'));
  assert.ok(cases.length > 0);
  for (const c of cases) assert.equal(c.types[0], c.type, c.id); // 맨 위 유형이 types 첫째
  assertCountsMatchList(cases);
});
