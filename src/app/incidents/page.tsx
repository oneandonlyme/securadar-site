import type { Metadata } from 'next';
import Link from 'next/link';
import { AiBadge } from '@/components/Badges';
import IncidentExplorer from '@/components/IncidentExplorer';
import { PageHeader, PANEL } from '@/components/ui';
import { getIncidents } from '@/lib/data';
import { pageMeta } from '@/lib/seo';

const LEAD = '국내외 금융회사 및 금융 유관기관의 보안사고와 금융당국 조치를 사건별로 제공합니다.';

export const metadata: Metadata = pageMeta('금융권 사고 이력', LEAD, '/incidents');

// 공개 정책 표시. 화면용 요약이며 수탁사·기준 데이터 구분·세부 제외 조건은 운영 원칙(/about#principles)에 둔다.
const POLICY: [string, string][] = [
  ['기준', '당국 발표, 기관 공지 또는 독립 보도 2건 이상'],
  ['예외', '단일 보도(독립 매체 1곳 또는 정리글만 출처)는 별도 표시'],
  ['제외', '비금융기관 사고, 미확인 보도'],
  ['제재·조치', '정책기관 공식 발표에 한해 공개'],
];

export default function IncidentsPage() {
  const cases = getIncidents();
  return (
    <div className="public-page grid gap-5">
      {/* 머리말은 설명 한 문장·공개 정책 표·AI 안내만 둔다. 기준 데이터 원문 대조일은 화면에 두지 않는다.
         카드마다 붙던 작성·검증 안내도 여기서 한 번만 말한다. */}
      <PageHeader title="금융권 사고 이력">
        <p className="text-muted">{LEAD}</p>
        <dl className={`${PANEL} grid grid-cols-[5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 px-4 py-3 text-sm`}>
          {POLICY.map(([term, text]) => (
            <div key={term} className="contents">
              <dt className="font-semibold">{term}</dt>
              <dd className="text-muted">{text}</dd>
            </div>
          ))}
        </dl>
        <p className="text-sm text-muted">
          <AiBadge>AI 요약</AiBadge>은 독립 검증을 거치지 않은 참고 정보입니다. · <Link href="/about#incident-policy">운영 원칙</Link>
        </p>
      </PageHeader>
      <IncidentExplorer cases={cases} />
    </div>
  );
}
