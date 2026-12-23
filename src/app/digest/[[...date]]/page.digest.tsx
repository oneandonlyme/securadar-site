import { digestMetadata, digestPage, digestParams, type DigestChannel, type DigestProps } from '@/components/DigestPage';
import { getDigestDays } from '@/lib/data';

// 켜져 있을 때만 빌드에 들어간다(next.config.ts pageExtensions). /digest는 최신 날짜, /digest/<날짜>는 그 날짜.
export const dynamicParams = false;

const CHANNEL: DigestChannel = {
  path: '/digest',
  title: '보안 데일리',
  lead: '국내외 주요 보안 이슈 및 위협 동향을 매일 제공합니다.',
  about: 'digest',
  days: getDigestDays() ?? [],
};

export const generateStaticParams = () => digestParams(CHANNEL);
export const generateMetadata = (props: DigestProps) => digestMetadata(CHANNEL, props);
export default function Page(props: DigestProps) {
  return digestPage(CHANNEL, props);
}
