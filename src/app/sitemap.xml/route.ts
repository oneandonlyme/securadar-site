import { sitemapRoot, xmlResponse } from '@/lib/sitemapData';

export const dynamic = 'force-static';

export function GET() {
  return xmlResponse(sitemapRoot());
}
