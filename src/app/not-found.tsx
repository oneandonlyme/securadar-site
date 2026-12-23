import Link from 'next/link';

export default function NotFound() {
  return (
    <div className="grid gap-3">
      <h1 className="text-2xl font-bold">페이지 없음</h1>
      <p className="text-muted">주소가 변경되었거나 공개 대상에서 제외된 항목입니다.</p>
      <p className="flex gap-4">
        <Link href="/vulns">취약점 공지</Link>
        <Link href="/incidents">금융권 사고 이력</Link>
      </p>
    </div>
  );
}
