import { builtSitemapFiles, xmlResponse } from '@/lib/sitemapData';

// URL 목록 파일(/sitemaps/<n>.xml). 5만 URL·50MB를 넘으면 여러 개가 된다.
export const dynamic = 'force-static';
export const dynamicParams = false;

export function generateStaticParams(): { file: string }[] {
  return builtSitemapFiles().map((_, i) => ({ file: `${i + 1}.xml` }));
}

export async function GET(_: Request, { params }: { params: Promise<{ file: string }> }) {
  const { file } = await params;
  return xmlResponse(builtSitemapFiles()[Number.parseInt(file, 10) - 1]);
}
