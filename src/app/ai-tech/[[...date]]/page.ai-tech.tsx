import { digestMetadata, digestPage, digestParams, type DigestChannel, type DigestProps } from '@/components/DigestPage';
import { getDigestDays } from '@/lib/data';

// 켜져 있을 때만 빌드에 들어간다(next.config.ts pageExtensions). /ai-tech는 최신 날짜, /ai-tech/<날짜>는 그 날짜.
// 옛 주소 /ai-security(/<날짜>)는 firebase.json redirects가 301로 옮긴다.
export const dynamicParams = false;

const CHANNEL: DigestChannel = {
  path: '/ai-tech',
  title: 'AI·기술 동향',
  lead: 'AI 모델·제품, 연구·기술, 산업·인프라 및 정책·규제 동향을 제공합니다.',
  about: 'ai-tech',
  days: getDigestDays('ai-digests.json') ?? [],
};

export const generateStaticParams = () => digestParams(CHANNEL);
export const generateMetadata = (props: DigestProps) => digestMetadata(CHANNEL, props);
export default function Page(props: DigestProps) {
  return digestPage(CHANNEL, props);
}
