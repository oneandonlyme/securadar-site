// 검색 노출 기본 장치: 정식 주소·canonical·페이지 설명·sitemap.
// 시험(seo.test.mjs)이 Node로 직접 읽으므로 값 import 없이 타입만 가져온다.
import type { Metadata } from 'next';
import type { DigestDay, VulnItem } from './types';

export const SITE_URL = 'https://securadar.co.kr';
export const SITE_NAME = 'SecuRadar';
const DESCRIPTION_MAX = 150;
// 다이제스트 메뉴는 꺼질 수 있어 그 이름을 넣지 않는다(꺼진 빌드의 첫 화면에 메뉴 이름이 남지 않게)
export const SITE_DESCRIPTION = 'SecuRadar: 보안 위협과 기술 동향을 한눈에. 국내외 취약점과 금융권 사고를 원문 기반으로 제공합니다.';

// 경로 조각마다 퍼센트 인코딩한다(한글·공백 slug).
export function absoluteUrl(path: string): string {
  return SITE_URL + (path === '/' ? '/' : path.split('/').map(encodeURIComponent).join('/'));
}

function clip(text: string): string {
  const chars = Array.from(text.replace(/\s+/g, ' ').trim()); // 글자 단위로 잘라 서로게이트 쌍을 깨지 않는다
  return chars.length <= DESCRIPTION_MAX ? chars.join('') : `${chars.slice(0, DESCRIPTION_MAX - 1).join('').trimEnd()}…`;
}

// 페이지 메타데이터: 설명·canonical·Open Graph 제목/설명을 같은 값으로 둔다. title이 없으면 기본 제목(SecuRadar).
export function pageMeta(title: string | undefined, description: string, path: string): Metadata {
  const url = absoluteUrl(path);
  return {
    ...(title ? { title } : {}),
    description,
    alternates: { canonical: url },
    openGraph: { title: title ? `${title} · ${SITE_NAME}` : SITE_NAME, description, url, siteName: SITE_NAME, locale: 'ko_KR', type: 'website' },
  };
}

// 취약점 상세 설명: 출처·제품·CVE·위험도·KEV 출처 기반 정보만으로 만든다(AI 분석 문장은 넣지 않는다). 그 값이 없으면 기존 문구.
export function vulnDescription(item: VulnItem): string {
  const fallback = `${item.source_name} 공지 · 원문 링크 포함`;
  const ids = item.cves.map((c) => c.id);
  const facts = [
    item.products.length > 0 ? `${item.products[0]}${item.products.length > 1 ? ` 외 ${item.products.length - 1}개` : ''}` : '',
    item.cve_total > 0 ? `CVE ${item.cve_total}건(${ids.slice(0, 2).join(', ')}${item.cve_total > 2 ? ' 등' : ''})` : '',
    item.severity !== '미확인' ? `최고 위험도 ${item.severity}${item.max_cvss !== null ? `(CVSS ${item.max_cvss})` : ''}` : '',
    item.kev ? 'CISA KEV 등재' : '',
  ].filter(Boolean);
  return facts.length > 0 ? clip(`${item.source_name} 공지: ${facts.join(' · ')} · 원문 링크 포함`) : fallback;
}

// 다이제스트 회차 설명: 첫 항목 문장. 없으면 채널 설명.
export function digestDescription(day: DigestDay | undefined, fallback: string): string {
  const first = day?.sections.find((s) => s.items.length > 0)?.items[0]?.text.trim();
  return first ? clip(first) : fallback;
}

export interface SitemapEntry {
  path: string;
  lastmod?: string;
}

// 가장 늦은 시각. 날짜만 있는 값(YYYY-MM-DD)은 그대로, 시각은 UTC ISO로 낸다. 읽을 수 없는 값은 버린다.
export function latest(values: (string | null | undefined)[]): string | undefined {
  let best: { raw: string; time: number } | undefined;
  for (const raw of values) {
    const time = raw ? Date.parse(raw) : NaN;
    if (raw && !Number.isNaN(time) && (!best || time > best.time)) best = { raw, time };
  }
  if (!best) return undefined;
  const iso = new Date(best.time).toISOString();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(best.raw)) return iso;
  return iso.startsWith(best.raw) ? best.raw : undefined; // 2026-02-31처럼 없는 날짜는 Date.parse가 넘겨도 버린다
}

// 공개 렌더되는 페이지 전부. 다이제스트 채널은 켜져 있을 때(days가 null 아님)만 들어간다.
export function siteEntries(
  vulns: VulnItem[],
  channels: { path: string; days: DigestDay[] | null }[],
  generatedAt: string | null,
): SitemapEntry[] {
  const updated = latest([generatedAt]);
  const at = (path: string, lastmod: string | undefined): SitemapEntry => (lastmod ? { path, lastmod } : { path });
  return [
    ...['/', '/vulns', '/incidents', '/about'].map((p) => at(p, updated)),
    ...vulns.map((v) => at(`/vulns/${v.id}`, latest([v.detected_at, v.analysis?.generated_at, v.analysis?.revised_at]))),
    ...channels.flatMap(({ path, days }) =>
      days ? [at(path, days[0]?.date), ...days.map((d) => at(`${path}/${d.date}`, d.date))] : [],
    ),
  ];
}

const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' })[c] as string);
const XML_HEAD = '<?xml version="1.0" encoding="UTF-8"?>\n';
const byteLength = (s: string) => new TextEncoder().encode(s).length;
const NS = 'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"';

// sitemap 한 파일의 한도(sitemaps.org): URL 5만 개, 50MB(비압축). 넘으면 여러 파일로 나눈다.
export function sitemapFiles(entries: SitemapEntry[], maxUrls = 50_000, maxBytes = 50 * 1024 * 1024): string[] {
  const open = `${XML_HEAD}<urlset ${NS}>\n`;
  const close = '</urlset>\n';
  const budget = maxBytes - byteLength(open + close);
  const files: string[][] = [[]];
  let bytes = 0;
  for (const e of entries) {
    const line = `<url><loc>${esc(absoluteUrl(e.path))}</loc>${e.lastmod ? `<lastmod>${esc(e.lastmod)}</lastmod>` : ''}</url>\n`;
    const size = byteLength(line);
    const current = files[files.length - 1];
    if (current.length > 0 && (current.length >= maxUrls || bytes + size > budget)) {
      files.push([]);
      bytes = 0;
    }
    files[files.length - 1].push(line);
    bytes += size;
  }
  return files.map((lines) => open + lines.join('') + close);
}

export function sitemapIndex(locs: string[]): string {
  return `${XML_HEAD}<sitemapindex ${NS}>\n${locs.map((l) => `<sitemap><loc>${esc(l)}</loc></sitemap>\n`).join('')}</sitemapindex>\n`;
}
