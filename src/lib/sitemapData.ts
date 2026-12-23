// 서버(빌드) 전용: sitemap 라우트 두 곳이 같은 파일 목록을 쓴다.
import { getDigestDays, getMeta, getVulns } from './data';
import { SITE_URL, siteEntries, sitemapFiles, sitemapIndex } from './seo';

export function builtSitemapFiles(): string[] {
  const channels = [
    { path: '/digest', days: getDigestDays() },
    { path: '/ai-tech', days: getDigestDays('ai-digests.json') },
  ];
  return sitemapFiles(siteEntries(getVulns(), channels, getMeta().generated_at));
}

// /sitemap.xml은 늘 색인이고 URL은 /sitemaps/<n>.xml에 있다. 정적 내보내기는 빈 동적 경로를 만들지 못해
// '하나일 때만 urlset'으로 두면 나뉜 경로가 평소 빌드에서 검증되지 않는다.
export const sitemapRoot = () => sitemapIndex(builtSitemapFiles().map((_, i) => `${SITE_URL}/sitemaps/${i + 1}.xml`));

export const xmlResponse = (body: string) => new Response(body, { headers: { 'Content-Type': 'application/xml; charset=utf-8' } });
