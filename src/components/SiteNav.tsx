'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';

// 늘 있는 메뉴
const LIVE = [
  { href: '/vulns', label: '취약점 공지' },
  { href: '/incidents', label: '금융권 사고 이력' },
];

// extra: 켜져 있을 때만 서버(layout)가 넘기는 메뉴(보안 데일리·AI·기술 동향). 소개·운영 원칙은 바닥글에 있다
export default function SiteNav({ extra }: { extra: { href: string; label: string }[] }) {
  const pathname = usePathname();
  const items = [...LIVE, ...extra];
  return (
    <nav
      aria-label="주 메뉴"
      // 모바일(md 미만): 보이는 메뉴를 같은 폭 칸으로 나눈 한 줄(auto-fit이라 메뉴가 2~3개여도 칸을 채운다). 긴 라벨은 칸 안에서 줄바꿈한다.
      // 칸 최소 폭이 4rem이라 글자가 커지거나 화면이 아주 좁으면 칸 수가 줄어 여러 줄로 재배치되고, 겹침·잘림은 없다.
      // PC(md 이상): 로고 옆 한 줄. 모든 화면이 같은 머리글.
      className="order-last grid w-full grid-cols-[repeat(auto-fit,minmax(4rem,1fr))] gap-1 md:order-none md:flex md:w-auto md:flex-wrap"
    >
      {items.map((item) => {
        const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
        // 현재 메뉴는 색 말고도 굵은 글자와 아래 줄로 구분한다
        return (
          <Link
            key={item.href}
            href={item.href}
            aria-current={active ? 'page' : undefined}
            className={`flex min-h-11 items-center justify-center rounded-t-md border-b-[3px] px-1 text-center text-[0.8125rem] leading-snug no-underline [overflow-wrap:anywhere] md:px-3 md:text-sm md:whitespace-nowrap ${
              active
                ? 'border-accent bg-accent-soft font-semibold text-accent forced-colors:border-[Highlight]'
                : 'border-transparent text-ink hover:bg-sunken forced-colors:border-[Canvas]'
            }`}
          >
            {item.label}
          </Link>
        );
      })}
    </nav>
  );
}
