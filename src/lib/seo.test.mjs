// 검색 노출 기본 장치 시험. 실행: npm run test:site
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { absoluteUrl, digestDescription, latest, siteEntries, sitemapFiles, sitemapIndex, vulnDescription } from './seo.ts';

test('절대 주소는 경로 조각을 퍼센트 인코딩한다', () => {
  assert.equal(absoluteUrl('/'), 'https://securadar.co.kr/');
  assert.equal(absoluteUrl('/vulns/한글 id'), 'https://securadar.co.kr/vulns/%ED%95%9C%EA%B8%80%20id');
});

const vuln = (over) => ({
  id: 'v1', source_name: 'KISA', products: [], cves: [], cve_total: 0, severity: '미확인', max_cvss: null, kev: false,
  detected_at: null, analysis: null, ...over,
});

test('취약점 설명: 출처 기반 정보 요약, 150자 축약, 그 값이 없으면 기존 문구', () => {
  assert.equal(vulnDescription(vuln({})), 'KISA 공지 · 원문 링크 포함');
  const full = vulnDescription(vuln({
    products: ['A <b>&"제품"', 'B'], cve_total: 3, cves: [{ id: 'CVE-1' }, { id: 'CVE-2' }, { id: 'CVE-3' }],
    severity: '심각', max_cvss: 9.8, kev: true,
  }));
  assert.equal(full, 'KISA 공지: A <b>&"제품" 외 1개 · CVE 3건(CVE-1, CVE-2 등) · 최고 위험도 심각(CVSS 9.8) · CISA KEV 등재 · 원문 링크 포함');
  const long = vulnDescription(vuln({ products: ['가'.repeat(400)] }));
  assert.equal(Array.from(long).length, 150);
  assert.ok(long.endsWith('…'));
});

test('다이제스트 설명: 첫 항목 문장, 없으면 채널 설명', () => {
  assert.equal(digestDescription(undefined, '채널'), '채널');
  assert.equal(digestDescription({ date: '2026-01-01', sections: [{ title: 's', items: [] }] }, '채널'), '채널');
  assert.equal(digestDescription({ date: '2026-01-01', sections: [{ title: 's', items: [{ text: ' 첫\n문장 ', sources: [] }] }] }, '채널'), '첫 문장');
});

test('lastmod: 가장 늦은 값, 날짜만이면 그대로, 없거나 깨지면 생략', () => {
  assert.equal(latest([null, 'bad']), undefined);
  assert.equal(latest(['2026-01-15T08:30:00+09:00', '2026-01-15T08:56:00+09:00']), '2026-01-14T23:56:00.000Z');
  assert.equal(latest(['2026-01-15']), '2026-01-15');
  assert.equal(latest(['2026-02-31']), undefined);
});

test('sitemap: 꺼진 채널은 빼고, 이스케이프하고, 한도를 넘으면 나눈다', () => {
  const entries = siteEntries([vuln({ id: 'a&b' })], [{ path: '/digest', days: [{ date: '2026-01-02', sections: [] }] }, { path: '/ai-tech', days: null }], null);
  assert.deepEqual(entries.map((e) => e.path), ['/', '/vulns', '/incidents', '/about', '/vulns/a&b', '/digest', '/digest/2026-01-02']);
  assert.equal(entries[0].lastmod, undefined);
  const [xml] = sitemapFiles(entries);
  assert.match(xml, /<loc>https:\/\/securadar\.co\.kr\/vulns\/a%26b<\/loc>/);
  assert.match(xml, /<url><loc>https:\/\/securadar\.co\.kr\/digest<\/loc><lastmod>2026-01-02<\/lastmod><\/url>/);
  assert.equal(sitemapFiles(entries, 3).length, 3);
  assert.equal(sitemapFiles(entries, 50_000, 400).length > 1, true);
  for (const file of sitemapFiles(entries, 50_000, 400)) assert.ok(new TextEncoder().encode(file).length <= 400 || file.split('<url>').length === 2);
  assert.match(sitemapIndex(['https://securadar.co.kr/sitemaps/1.xml?a=1&b=2']), /<sitemap><loc>https:\/\/securadar\.co\.kr\/sitemaps\/1\.xml\?a=1&amp;b=2<\/loc><\/sitemap>/);
});
