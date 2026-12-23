import type { NextConfig } from 'next';
import { getDigestDays } from './src/lib/data';

// 정적 내보내기(out/)만 쓴다. 서버 기능(API·ISR·이미지 최적화)은 쓰지 않는다.
const nextConfig: NextConfig = {
  output: 'export',
  trailingSlash: false,
  images: { unoptimized: true },
  poweredByHeader: false,
  reactStrictMode: true,
  // 다이제스트가 꺼져 있으면 /digest(page.digest.tsx)·/ai-tech(page.ai-tech.tsx) 화면을 빌드에 넣지 않는다(주소가 404).
  pageExtensions: [
    'tsx',
    'ts',
    ...(getDigestDays() ? ['digest.tsx'] : []),
    ...(getDigestDays('ai-digests.json') ? ['ai-tech.tsx'] : []),
  ],
};

export default nextConfig;
