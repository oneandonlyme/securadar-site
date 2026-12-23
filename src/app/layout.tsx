import type { Metadata, Viewport } from 'next';
import Link from 'next/link';
import './globals.css';
import SiteNav from '@/components/SiteNav';
import ThemeToggle from '@/components/ThemeToggle';
import { getDigestDays, getMeta } from '@/lib/data';
import { formatDateTime } from '@/lib/format';
import { SITE_DESCRIPTION } from '@/lib/seo';

export const metadata: Metadata = {
  title: { default: 'SecuRadar', template: '%s · SecuRadar' },
  applicationName: 'SecuRadar',
  description: SITE_DESCRIPTION,
};

export const viewport: Viewport = {
  width: 'device-width',
  initialScale: 1,
  themeColor: [
    { media: '(prefers-color-scheme: light)', color: '#f8fafd' },
    { media: '(prefers-color-scheme: dark)', color: '#0c1423' },
  ],
};

// 저장된 테마를 첫 화면 전에 적용해 깜빡임을 막는다. 저장소 접근 실패는 무시한다.
const THEME_SCRIPT = `try{var t=localStorage.getItem('theme');if(t==='light'||t==='dark'){document.documentElement.dataset.theme=t}}catch(e){}`;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  const meta = getMeta();
  const extra = [
    ...(getDigestDays() ? [{ href: '/digest', label: '보안 데일리' }] : []),
    ...(getDigestDays('ai-digests.json') ? [{ href: '/ai-tech', label: 'AI·기술 동향' }] : []),
  ];
  return (
    <html lang="ko" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_SCRIPT }} />
      </head>
      <body className="min-h-dvh">
        <a
          href="#main"
          className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-surface focus:px-3 focus:py-2"
        >
          본문 바로가기
        </a>
        <header className="site-header border-b border-line bg-surface">
          <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
            {/* 로고는 테마별 두 장(public/brand/). 보이는 한 장만 접근성 트리에 남는다(globals.css의 brand-logo-*). */}
            <Link href="/" className="flex min-h-11 shrink-0 items-center no-underline">
              {/* eslint-disable-next-line @next/next/no-img-element -- 정적 내보내기라 이미지 최적화를 쓰지 않는다 */}
              <img src="/brand/securadar-light.svg" alt="SecuRadar" width={142} height={36} className="brand-logo-light h-9 w-auto" />
              {/* eslint-disable-next-line @next/next/no-img-element -- 위와 같음 */}
              <img src="/brand/securadar-dark.svg" alt="SecuRadar" width={142} height={36} className="brand-logo-dark h-9 w-auto" />
            </Link>
            <SiteNav extra={extra} />
            <div className="ml-auto">
              <ThemeToggle />
            </div>
          </div>
        </header>
        <main id="main" className="mx-auto max-w-6xl px-4 pb-16 pt-8">
          {children}
        </main>
        <footer className="border-t border-line bg-surface">
          <div className="mx-auto flex max-w-6xl flex-col gap-1 px-4 py-6 text-sm text-muted sm:flex-row sm:justify-between">
            <p>
              <span className="font-semibold text-ink">SecuRadar</span> · 제공 정보는 참고 자료이며, 최종 판단은 공식 원문을 기준으로
              합니다.
            </p>
            {/* 안내·링크는 갱신 시각 표식과 다른 줄에 둔다. 정정 및 문의는 운영 원칙의 기존 연락처 절로 잇는다 */}
            <div className="grid gap-1 sm:text-right">
              <p>
                {/* 빌드 결과 시험(scripts/tests/test_built_out.py)이 이 글자를 읽는다. 바꾸면 시험을 함께 고친다 */}
                {meta.generated_at ? `데이터 최종 갱신 ${formatDateTime(meta.generated_at)} KST` : '데이터 없음'}
              </p>
              <p>
                <Link href="/about">운영 원칙</Link> · <Link href="/about#correction">정정 및 문의</Link>
              </p>
            </div>
          </div>
        </footer>
      </body>
    </html>
  );
}
