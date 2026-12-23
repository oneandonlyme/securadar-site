import type { Metadata } from 'next';
import Link from 'next/link';
import { notFound } from 'next/navigation';
import { AiBadge } from '@/components/Badges';
import DigestCalendar from '@/components/DigestCalendar';
import { NEWSROOM_SINCE } from '@/lib/data';
import { PageHeader, PANEL, SectionHead } from '@/components/ui';
import { formatDate } from '@/lib/format';
import { digestDescription, pageMeta } from '@/lib/seo';
import type { DigestDay } from '@/lib/types';

// 다이제스트 메뉴 화면(보안 데일리·AI·기술 동향). 채널마다 다른 값만 받는다.
export interface DigestChannel {
  path: string; // 최신 날짜 주소. 날짜별 화면은 <path>/<날짜>
  title: string;
  lead: string; // 머리말 첫 줄(무엇을 제공하는지). 메타 설명으로도 쓴다
  about: string; // 운영 원칙 절 id
  days: DigestDay[];
}

export type DigestProps = { params: Promise<{ date?: string[] }> };

export function digestParams({ days }: DigestChannel): { date: string[] }[] {
  return [{ date: [] }, ...days.map((day) => ({ date: [day.date] }))];
}

export async function digestMetadata({ path, title, lead, days }: DigestChannel, { params }: DigestProps): Promise<Metadata> {
  const { date } = await params;
  const day = date ? days.find((d) => d.date === date[0]) : days[0];
  const full = `${title}${date ? ` ${formatDate(date[0])}` : ''}`;
  return pageMeta(full, digestDescription(day, lead), date ? `${path}/${date[0]}` : path);
}

export async function digestPage({ path, title, lead, about, days }: DigestChannel, { params }: DigestProps) {
  const { date } = await params;
  const day = date ? days.find((d) => d.date === date[0]) : days[0];
  if (date && !day) notFound();
  const index = day ? days.findIndex((d) => d.date === day.date) : -1;
  // days는 최신이 앞이다. 이전 회차 = 더 오래된(뒤), 다음 회차 = 더 최근(앞)
  const older = index >= 0 ? days[index + 1] : undefined;
  const newer = index > 0 ? days[index - 1] : undefined;
  const pagerBox = 'flex min-h-14 flex-col justify-center rounded-[10px] border border-line bg-surface px-4 py-2.5 no-underline hover:bg-sunken';
  return (
    <div className="public-page grid gap-5">
      <PageHeader title={title}>
        <p className="text-muted">{lead}</p>
        {/* 보조 설명과 정책 링크. 작성 절차·제공 범위의 자세한 설명은 운영 원칙에 둔다 */}
        <p className="text-[13px] text-muted">
          <AiBadge>AI 요약</AiBadge> · 최근 30일 제공 · <Link href={`/about#${about}`}>운영 원칙</Link>
        </p>
      </PageHeader>

      {day ? (
        <div className="grid grid-cols-1 gap-5 md:grid-cols-[17rem_minmax(0,1fr)]">
          <DigestCalendar path={path} dates={days.map((d) => d.date)} selected={day.date} />

          <article aria-labelledby="digest-date" className="grid min-w-0 gap-4">
            <div className={`${PANEL} grid gap-2 border-l-[3px] border-l-accent px-4 py-3`}>
              <h2 id="digest-date" className="flex flex-wrap items-center gap-2 text-2xl font-bold">
                <time dateTime={day.date}>{formatDate(day.date)}</time>
                <AiBadge>AI 요약</AiBadge>
              </h2>
              {/* 날짜 비교로만 가른다(회차별 수행 기록은 읽지 않는다). 그래서 수행·기록을 말하지 않고 적용 구간만 쓴다.
                  회차별 실제 원문 대조 상태 표시는 내보내기 변경이 필요해 별도 과제다 */}
              <p className="text-[13px] text-muted">
                {day.date < NEWSROOM_SINCE
                  ? '피드 제목·요약만 보고 작성한 문장이 포함됨.'
                  : 'AI 원문 대조 절차 적용 대상 회차(회차 날짜 기준. 회차별 수행 여부 미확인, 독립 검증 아님).'}
              </p>
              {/* 절이 여럿이면 목차로 바로 이동한다 */}
              {day.sections.length > 2 ? (
                <nav aria-label="이 회차의 목차" className="flex flex-wrap gap-x-4 gap-y-1 border-t border-line pt-2 text-sm">
                  {day.sections.map((section, i) => (
                    <a key={section.title} href={`#digest-sec-${i}`} className="inline-flex min-h-9 items-center">
                      {section.title}
                      <span className="ml-1.5 tabular-nums text-muted">{section.items.length}</span>
                    </a>
                  ))}
                </nav>
              ) : null}
            </div>
            {day.sections.map((section, i) => (
              <section key={section.title} aria-labelledby={`digest-sec-${i}`} className={`${PANEL} px-3 pb-1 md:px-4`}>
                <SectionHead id={`digest-sec-${i}`} title={section.title} level={3} />
                <ul className="divide-y divide-line">
                  {section.items.map((item) => (
                    <li key={item.text} className="grid max-w-4xl gap-1 px-1 py-3">
                      <p className="break-anywhere">{item.text}</p>
                      <p className="flex flex-wrap gap-x-4 text-sm">
                        <span className="inline-flex min-h-9 items-center text-muted">출처</span>
                        {item.sources.map((source) => (
                          <a
                            key={source.url}
                            className="break-anywhere inline-flex min-h-9 items-center"
                            href={source.url}
                            target="_blank"
                            rel="noopener noreferrer"
                          >
                            {source.name}
                          </a>
                        ))}
                      </p>
                    </li>
                  ))}
                </ul>
              </section>
            ))}
            {older || newer ? (
              <nav aria-label="이전·다음 회차" className="grid grid-cols-2 gap-3">
                {older ? (
                  <Link href={`${path}/${older.date}`} rel="prev" className={pagerBox}>
                    <span className="text-sm font-semibold">← 이전 회차</span>
                    <span className="text-[13px] text-muted tabular-nums">{formatDate(older.date)}</span>
                  </Link>
                ) : (
                  <span />
                )}
                {newer ? (
                  <Link href={`${path}/${newer.date}`} rel="next" className={`${pagerBox} text-right`}>
                    <span className="text-sm font-semibold">다음 회차 →</span>
                    <span className="text-[13px] text-muted tabular-nums">{formatDate(newer.date)}</span>
                  </Link>
                ) : null}
              </nav>
            ) : null}
          </article>
        </div>
      ) : (
        <p className={`${PANEL} p-6 text-muted`}>게시된 회차 없음.</p>
      )}
    </div>
  );
}
