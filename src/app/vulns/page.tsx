import type { Metadata } from 'next';
import Link from 'next/link';
import VulnExplorer from '@/components/VulnExplorer';
import { getVulnSummaries } from '@/lib/data';
import { PageHeader } from '@/components/ui';
import { pageMeta } from '@/lib/seo';

const LEAD = '국내외 주요 보안기관 및 벤더의 보안 공지 중 자동 모니터링 알림 발송 내역입니다.';

export const metadata: Metadata = pageMeta('취약점 공지', LEAD, '/vulns');

// 출처 기관 목록·데이터 제공 범위는 운영 원칙(/about#sources)에 둔다
export default function VulnsPage() {
  const items = getVulnSummaries();
  return (
    <div className="public-page grid gap-5">
      <PageHeader title="취약점 공지">
        <p className="text-muted">
          {LEAD} 위험도는 FIRST CVSS 등급을 적용하며, 점수 미확인 시 <strong>미확인</strong>으로 표시합니다.
        </p>
        <p className="text-[13px]">
          <Link href="/about#sources">운영 원칙</Link>
        </p>
      </PageHeader>
      <VulnExplorer items={items} />
    </div>
  );
}
