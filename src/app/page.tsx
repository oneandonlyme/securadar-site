import Link from 'next/link';
import { pageMeta, SITE_DESCRIPTION } from '@/lib/seo';
import { getIncidents, getMeta, getVulns } from '@/lib/data';
import { formatDateTime, formatLooseDate } from '@/lib/format';
import { Chevron, PANEL, SectionHead, VulnRow } from '@/components/ui';

export const metadata = pageMeta(undefined, SITE_DESCRIPTION, '/');

export default function HomePage() {
  const meta = getMeta();
  const vulns = getVulns();
  const latest = vulns.slice(0, 4);
  const recent = getIncidents().slice(0, 2);
  const kevCount = vulns.filter((v) => v.kev).length;
  const metrics = [
    { label: '취약점 공지', value: meta.counts.vulns, href: '/vulns' },
    { label: 'KEV 등재', value: kevCount, href: '/vulns' },
    // AI 분석은 검토 통과분과 검토 전·검토 불가 분석을 공개한다. 공개한 분석이 없으면 건수 칸을 두지 않는다.
    ...(meta.counts.analyses > 0 ? [{ label: 'AI 분석', value: meta.counts.analyses, href: '/vulns' }] : []),
    { label: '금융권 사고', value: meta.counts.incident_cases, href: '/incidents' },
  ];

  return (
    // `home` 클래스가 있는 화면만 globals.css의 홈 색을 쓴다.
    <div className="home grid gap-5">
      <div className="grid gap-1">
        <h1 className="text-3xl font-bold">보안 위협 현황</h1>
        {/* 갱신 시각 표식은 바닥글의 `데이터 최종 갱신`이다(여기는 그 글자를 쓰지 않는다) */}
        {meta.generated_at ? <p className="text-[13px] text-muted">{`최종 갱신 ${formatDateTime(meta.generated_at)} KST`}</p> : null}
      </div>

      <ul
        aria-label="현황 지표"
        className={`grid grid-cols-1 gap-y-2 rounded-[10px] border border-line bg-sunken py-2.5 min-[22rem]:grid-cols-2 ${
          metrics.length === 4 ? 'md:grid-cols-4' : 'md:grid-cols-3'
        }`}
      >
        {metrics.map((metric) => (
          <li key={metric.label} className="border-line px-2.5 min-[22rem]:even:border-l md:border-l md:first:border-l-0">
            <Link href={metric.href} className="grid rounded-md px-3.5 py-1 text-ink no-underline hover:bg-surface">
              <span className="text-sm font-semibold">{metric.label}</span>{' '}
              <span className="text-[2rem] font-bold leading-tight tabular-nums text-[var(--home-number)]">{metric.value}</span>
            </Link>
          </li>
        ))}
      </ul>

      <section aria-labelledby="latest-vulns" className={`${PANEL} px-3 pb-1 md:px-4`}>
        <SectionHead id="latest-vulns" title="최신 취약점 공지" href="/vulns" more="전체 보기" />
        {latest.length === 0 ? (
          <p className="px-1 py-6 text-muted">게시된 공지 없음.</p>
        ) : (
          <ul className="divide-y divide-line">
            {latest.map((item) => (
              <li key={item.id}>
                <VulnRow item={item} ai={Boolean(item.analysis)} />
              </li>
            ))}
          </ul>
        )}
      </section>

      <section aria-labelledby="recent-incidents" className={`${PANEL} px-3 pb-1 md:px-4`}>
        <SectionHead id="recent-incidents" title="최근 금융권 사고" href="/incidents" more="전체 이력 보기" />
        {recent.length === 0 ? (
          <p className="px-1 py-6 text-muted">공개 기준 충족 사건 없음.</p>
        ) : (
          <ul className="divide-y divide-line">
            {recent.map((item) => {
              const last = item.entries[item.entries.length - 1];
              const single = last.basis === 'media_single';
              return (
                <li key={item.id}>
                  {/* 사건별 주소는 없어 이력 화면의 그 카드 제목으로 간다 */}
                  <Link
                    href={`/incidents#${item.id}-title`}
                    className="grid grid-cols-[minmax(0,1fr)_1rem] items-center gap-x-3 rounded-md px-1 py-2.5 text-ink no-underline hover:bg-bg"
                  >
                    <span className="grid min-w-0 border-l-[3px] border-accent pl-3.5">
                      <span className="break-anywhere break-keep text-base font-bold leading-snug">{item.title}</span>{' '}
                      <span className="home-meta flex flex-wrap text-[13px] text-muted">
                        <span>{item.sector}</span> <span>{item.type}</span>{' '}
                        {/* 모니터 보고 시각은 내부 작성 시각이라 보이지 않는다. 날짜는 줄기의 마지막 시점 */}
                        <span>최근 기록 {formatLooseDate(item.last_date)}</span> <span>출처 {last.sources.length}건</span>{' '}
                        {item.entries.length > 1 ? <span>기록 {item.entries.length}건</span> : null}{' '}
                        <span
                          className={single ? 'font-bold text-med' : undefined}
                          title={single ? '출처가 독립 매체 1곳뿐인 보도' : undefined}
                        >
                          {single ? <span aria-hidden="true">! </span> : null}
                          {last.basis_label}
                        </span>
                      </span>
                    </span>
                    <Chevron />
                  </Link>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
