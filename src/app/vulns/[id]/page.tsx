import type { Metadata } from 'next';
import Link from 'next/link';
import AnalysisPanel from '@/components/AnalysisPanel';
import { NeutralBadge, SeverityBadge } from '@/components/Badges';
import { AiTag, KevTag, PANEL, ScoreSeverity, SectionHead } from '@/components/ui';
import { getVuln, getVulns } from '@/lib/data';
import { formatDate, formatDateTime, formatEpss } from '@/lib/format';
import { pageMeta, vulnDescription } from '@/lib/seo';
import type { VulnItem } from '@/lib/types';

// 데이터가 비어도 정적 내보내기가 깨지지 않도록 자리표시 경로 하나를 만든다.
const EMPTY_ID = 'none';

export const dynamicParams = false;

export function generateStaticParams(): { id: string }[] {
  const ids = getVulns().map((item) => ({ id: item.id }));
  return ids.length > 0 ? ids : [{ id: EMPTY_ID }];
}

type Props = { params: Promise<{ id: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { id } = await params;
  const item = getVuln(id);
  // 데이터가 비었을 때의 자리표시 페이지는 색인하지 않는다(sitemap에도 없다)
  return item ? pageMeta(item.title, vulnDescription(item), `/vulns/${item.id}`) : { title: '공지 없음', robots: { index: false } };
}

function Fact({ label, children, wide = false }: { label: string; children: React.ReactNode; wide?: boolean }) {
  return (
    <div className={`grid content-start gap-0.5 ${wide ? 'md:col-span-2' : ''}`}>
      <dt className="text-[13px] font-semibold text-muted">{label}</dt>
      <dd className="break-anywhere text-sm">{children}</dd>
    </div>
  );
}

// CVE 표(sm 이상)와 CVE 카드(모바일)가 같은 값 표시를 쓴다.
function CvssCell({ cve }: { cve: VulnItem['cves'][number] }) {
  return (
    <>
      <SeverityBadge severity={cve.severity} score={cve.cvss} />
      {cve.cvss !== null ? (
        <span className="break-anywhere mt-0.5 block text-xs text-muted sm:ml-2 sm:mt-0 sm:inline">
          {cve.cvss_version ? `v${cve.cvss_version} · ` : ''}
          {cve.cvss_source ?? '출처 미기록'}
        </span>
      ) : null}
    </>
  );
}

function EpssCell({ cve }: { cve: VulnItem['cves'][number] }) {
  return cve.epss !== null ? (
    <>
      {formatEpss(cve.epss)}
      <span className="mt-0.5 block text-xs text-muted">
        FIRST · {cve.epss_date ? `${formatDate(cve.epss_date)} 기준` : '기준일 미기록'}
      </span>
    </>
  ) : (
    <span className="text-muted">미확인</span>
  );
}

function KevCell({ cve }: { cve: VulnItem['cves'][number] }) {
  return cve.kev ? (
    <span className="text-crit">등재{cve.kev_due_date ? ` · CISA 조치기한 ${formatDate(cve.kev_due_date)}` : ''}</span>
  ) : (
    <span className="text-muted">미등재</span>
  );
}

function CveLink({ id }: { id: string }) {
  return (
    <a href={`https://www.cve.org/CVERecord?id=${id}`} target="_blank" rel="noopener noreferrer">
      {id}
    </a>
  );
}

// compact: 위쪽 줄용 작은 링크(제목은 화면 낭독기용으로만 두고 보이지 않는다). 본문 끝은 제목까지 보이는 큰 링크다.
function PagerLink({ item, kind, end, compact }: { item: VulnItem | undefined; kind: 'prev' | 'next'; end: string; compact: boolean }) {
  const size = compact ? 'flex min-h-11 items-center px-3' : 'block min-h-14 px-4 py-2.5';
  const box = `${size} rounded-[10px] border ${kind === 'next' ? 'text-right' : ''}`;
  const label = kind === 'prev' ? '이전 공지' : '다음 공지';
  if (!item) {
    return (
      <span role="link" aria-disabled="true" className={`${box} border-dashed border-line text-muted`}>
        <span className="block text-sm">{label}</span>
        <span className="sr-only">{end}</span>
        {compact ? null : <span className="block text-xs">{end}</span>}
      </span>
    );
  }
  return (
    <Link href={`/vulns/${item.id}`} rel={kind} className={`${box} border-line bg-surface no-underline hover:border-accent`}>
      <span className="block text-sm font-semibold">
        {kind === 'prev' ? <span aria-hidden="true">← </span> : null}
        {label}
        {kind === 'next' ? <span aria-hidden="true"> →</span> : null}
      </span>
      <span className={compact ? 'sr-only' : 'break-anywhere line-clamp-2 text-[13px] text-ink md:line-clamp-1'}>{item.title}</span>
    </Link>
  );
}

// 이전·다음 공지. 순서는 목록 기본 순서(맨 위가 최신)다. 목록 필터는 주소에 담기지 않아 반영하지 않는다.
// 위쪽(compact)은 제목·위험도·원문 보기가 첫 화면에 오도록 작게, 본문 끝은 제목과 함께 크게 둔다.
function Pager({ id, label, compact }: { id: string; label: string; compact: boolean }) {
  const items = getVulns();
  const index = items.findIndex((v) => v.id === id);
  return (
    <nav aria-label={label} className={compact ? 'flex gap-2' : 'grid grid-cols-2 gap-3'}>
      <PagerLink item={items[index - 1]} kind="prev" end="첫 공지(최신)" compact={compact} />
      <PagerLink item={items[index + 1]} kind="next" end="마지막 공지" compact={compact} />
    </nav>
  );
}

export default async function VulnDetailPage({ params }: Props) {
  const { id } = await params;
  const item = getVuln(id);
  if (!item) {
    return (
      <div className="grid gap-4">
        <h1 className="text-2xl font-bold">공지 없음</h1>
        <p className="text-muted">공개되지 않았거나 공개 대상에서 제외된 공지입니다.</p>
        <Link href="/vulns">취약점 공지 목록</Link>
      </div>
    );
  }
  const cveIds = item.cves.map((cve) => cve.id);
  return (
    <article className="public-page grid gap-5">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
        <nav aria-label="이동 경로" className="text-sm">
          <Link href="/vulns" className="inline-flex min-h-11 items-center">
            ← 취약점 공지
          </Link>
        </nav>
        <Pager id={item.id} label="이전·다음 공지" compact />
      </div>

      {/* 제목·위험도·공식 원문이 첫 화면에 오도록 이전·다음 공지는 본문 끝에 둔다 */}
      <header className="grid gap-3">
        <h1 className="break-anywhere break-keep text-2xl font-bold leading-snug sm:text-3xl">{item.title}</h1>
        <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <ScoreSeverity score={item.max_cvss} severity={item.severity} big />
            {item.kev ? <KevTag /> : null}
            {item.analysis ? <AiTag /> : null}
            {item.vendor_rating ? (
              <NeutralBadge>{`출처 기관 등급 ${item.vendor_rating.by} ${item.vendor_rating.label}`}</NeutralBadge>
            ) : null}
          </div>
          <a
            href={item.url}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex min-h-11 items-center gap-1 rounded-md border border-accent px-4 text-sm font-semibold no-underline hover:bg-accent-soft"
          >
            {item.source_name} 원문 보기 <span aria-hidden="true">↗</span>
          </a>
        </div>
      </header>

      <section aria-labelledby="facts-title" className={`${PANEL} px-3 pb-4 md:px-4`}>
        <SectionHead id="facts-title" title="공지 정보" />
        <p className="px-1 pt-3 text-[13px] text-muted">출처 기관 값과 공식 공개 점수만 표시하며 자체 추정·보정값은 포함하지 않음.</p>
        <dl className="mt-3 grid gap-x-8 gap-y-3 px-1 md:grid-cols-2">
          <Fact label="출처 기관">{item.source_name}</Fact>
          <Fact label="게시일">
            {item.published_at ? formatDate(item.published_at) : <span className="text-muted">미수집 · 원문 확인 필요</span>}
          </Fact>
          <Fact label="최초 수집 시각">{item.detected_at ? `${formatDateTime(item.detected_at)} KST` : '—'}</Fact>
          <Fact label="영향 제품·버전">
            {item.products.length > 0 ? item.products.join(', ') : <span className="text-muted">미수집 · 원문 확인 필요</span>}
          </Fact>
          <Fact label="원문 링크" wide>
            <a href={item.url} target="_blank" rel="noopener noreferrer">
              {item.url}
            </a>
          </Fact>
        </dl>

        <div className="mt-5 grid gap-2 px-1">
          <h3 className="text-sm font-bold">CVE {item.cve_total}건</h3>
          {item.cves.length === 0 ? (
            <p className="text-sm text-muted">CVE 미기재</p>
          ) : (
            <>
              {/* 모바일: 4열 표에서는 CVE 번호가 줄마다 쪼개져 CVE별 카드로 바꾼다. 같은 값, 같은 링크. */}
              <ul role="list" aria-label="CVE별 위험도(CVSS)·EPSS·KEV 등재 여부" className="grid rounded border border-line sm:hidden">
                {item.cves.map((cve) => (
                  <li key={cve.id} className="grid gap-1.5 border-t border-line p-3 first:border-t-0">
                    <span className="break-anywhere font-mono text-sm">
                      <CveLink id={cve.id} />
                    </span>
                    <dl className="grid grid-cols-[minmax(5.5rem,auto)_1fr] gap-x-3 gap-y-1 text-sm">
                      <dt className="text-xs text-muted">위험도(CVSS)</dt>
                      <dd>
                        <CvssCell cve={cve} />
                      </dd>
                      <dt className="text-xs text-muted">EPSS</dt>
                      <dd>
                        <EpssCell cve={cve} />
                      </dd>
                      <dt className="text-xs text-muted">KEV</dt>
                      <dd>
                        <KevCell cve={cve} />
                      </dd>
                    </dl>
                  </li>
                ))}
              </ul>
              <div className="hidden overflow-x-auto rounded border border-line sm:block">
                <table className="w-full border-collapse text-sm">
                  <caption className="sr-only">CVE별 위험도(CVSS)·EPSS·KEV 등재 여부</caption>
                  <thead className="bg-sunken text-left text-xs text-muted">
                    <tr>
                      <th scope="col" className="px-3 py-2">CVE</th>
                      <th scope="col" className="px-3 py-2">위험도(CVSS)</th>
                      <th scope="col" className="px-3 py-2">EPSS</th>
                      <th scope="col" className="px-3 py-2">KEV</th>
                    </tr>
                  </thead>
                  <tbody>
                    {item.cves.map((cve) => (
                      <tr key={cve.id} className="border-t border-line align-top">
                        <th scope="row" className="whitespace-nowrap px-3 py-2 text-left font-mono text-sm font-normal">
                          <CveLink id={cve.id} />
                        </th>
                        <td className="px-3 py-2">
                          <CvssCell cve={cve} />
                        </td>
                        <td className="px-3 py-2">
                          <EpssCell cve={cve} />
                        </td>
                        <td className="px-3 py-2">
                          <KevCell cve={cve} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
          <p className="text-xs text-muted">
            CVSS 미기록 CVE는 위험도를 추정하지 않고 미확인으로 표시. EPSS는 FIRST가 매일 재계산하는 30일 내 악용 활동 확률
            추정치(표시된 기준일 값). KEV 조치기한은 미국 연방기관 기준이며 국내 의무 아님.
          </p>
        </div>
      </section>

      {item.analysis ? (
        <AnalysisPanel analysis={item.analysis} itemCves={cveIds} />
      ) : (
        <p className="rounded-[10px] border border-dashed border-line p-4 text-sm text-muted">AI 분석 미제공</p>
      )}

      <Pager id={item.id} label="이전·다음 공지(본문 끝)" compact={false} />
    </article>
  );
}
