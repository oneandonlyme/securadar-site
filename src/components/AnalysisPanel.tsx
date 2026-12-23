import type { Analysis, AnalysisChange, AnalysisLine, AnalysisSection } from '@/lib/types';
import { formatDate, formatDateTime } from '@/lib/format';
import { ReviewBadge, reviewedLabel, unreviewedLabel, unreviewedNote, UnreviewedBadge } from './Badges';

// '확인 필요' 절은 남은 확인 항목이라 본문 절과 다른 상자에 둔다(내보내기 REVIEWED_SECTIONS의 제목과 같다).
const OPEN_QUESTIONS_TITLE = '확인 필요';

function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return '';
  }
}

function Lines({ lines }: { lines: AnalysisLine[] }) {
  return (
    <ul className="grid gap-1 text-sm">
      {lines.map((line, i) => (
        <li key={i} className={`flex gap-1.5 break-anywhere ${line.level > 0 ? 'ml-5 text-muted' : ''}`}>
          {/^\d+\.\s/.test(line.text) ? null : (
            <span aria-hidden="true" className="shrink-0 text-muted">
              {line.level > 0 ? '–' : '•'}
            </span>
          )}
          {line.level > 0 ? <span className="sr-only">하위 항목: </span> : null}
          <span>{line.text}</span>
        </li>
      ))}
    </ul>
  );
}

// 분석 이후 변경 사항의 종류 이름(내보내기 CHANGE_KINDS와 같은 네 가지)
const CHANGE_LABEL: Record<AnalysisChange['kind'], string> = {
  kev_added: 'CISA KEV 등재',
  cvss_band: 'CVSS 위험도 변경',
  cvss_score: 'CVSS 점수 변경',
  epss: 'EPSS 변경',
};

// 화살표는 보이기만 한다(화면 낭독기는 '이전 … 이후 …'로 읽는다)
function Arrow() {
  return <span aria-hidden="true">→</span>;
}

function ChangeSource({ change }: { change: AnalysisChange }) {
  return (
    <a href={change.source.url} target="_blank" rel="noopener noreferrer">
      {change.source.name}
    </a>
  );
}

// 공개 판(수정본이면 수정본)을 쓸 때의 값과 달라진 공식 값(vuln-monitor changes_since). 변경 시점이 작성일보다 앞설 수도
// 있어(작성 때 위험도 줄이 옛 값이었던 경우) '쓴 뒤'가 아니라 '작성 때 값과 달라진'으로 적는다.
// 중대 변경(KEV 등재·위험 등급)은 굵은 테두리 상자와 '중대 변경' 글자로, 나머지는 작은 글씨의
// '참고' 줄로 둔다. 색만으로 나누지 않도록 글자 표지·크기·테두리를 함께 바꾼다.
function ChangesNotice({ changes, basis }: { changes: AnalysisChange[]; basis: string }) {
  const material = changes.filter((c) => c.material);
  const minor = changes.filter((c) => !c.material);
  return (
    <div role="note" aria-labelledby="ai-changes-title" className="mt-4 grid gap-2">
      <div>
        <h3 id="ai-changes-title" className="text-sm font-bold">
          분석 이후 변경 사항
        </h3>
        <p className="text-sm text-muted">
          {basis} 작성 때 값과 달라진 공식 데이터. 아래 분석 본문에는 미반영.
        </p>
      </div>
      {material.length > 0 ? (
        <ul className="grid gap-2">
          {material.map((change, i) => (
            <li key={`m-${i}`} className="rounded-md border-2 border-crit/60 bg-crit-soft/60 px-3 py-2 text-sm break-anywhere">
              <p className="font-bold">
                <span aria-hidden="true">⚠ </span>중대 변경 · {CHANGE_LABEL[change.kind]}
              </p>
              <p>
                이전 {change.before} <Arrow /> 이후 <span className="font-semibold">{change.after}</span>
              </p>
              <p className="text-xs text-muted">
                {change.at ? formatDate(change.at) : '날짜 미기록'} · 출처 <ChangeSource change={change} />
              </p>
            </li>
          ))}
        </ul>
      ) : null}
      {minor.length > 0 ? (
        <ul className="grid gap-0.5 text-xs text-muted">
          {minor.map((change, i) => (
            <li key={`n-${i}`} className="break-anywhere">
              참고 · {CHANGE_LABEL[change.kind]}: 이전 {change.before} <Arrow /> 이후 {change.after} ·{' '}
              {change.at ? formatDate(change.at) : '날짜 미기록'} · 출처 <ChangeSource change={change} />
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function Section({ section }: { section: AnalysisSection }) {
  return (
    <div className="grid grid-cols-[4.5rem_minmax(0,1fr)] gap-x-2 sm:grid-cols-[7.5rem_minmax(0,1fr)] sm:gap-x-3">
      <h3 className="break-anywhere break-keep text-sm font-bold">{section.title}</h3>
      <Lines lines={section.lines} />
    </div>
  );
}

// AI 분석은 공지 정보 상자와 섞이지 않도록 별도 상자에 둔다. 표시 항목: 작성 모델·분석 기준일·
// 검토 상태·검토 모델·검토 방식·검토 일시·근거 출처. 미검토·검토 불가 분석은 검토 완료 배지 대신
// '미검토'·'검토 불가' 배지와 설명 한 줄을 둔다.
export default function AnalysisPanel({ analysis, itemCves }: { analysis: Analysis; itemCves: string[] }) {
  const isCve = /^CVE-\d{4}-\d+$/i.test(analysis.target);
  const partial = isCve && itemCves.length > 1;
  const body = analysis.sections.filter((s) => s.title !== OPEN_QUESTIONS_TITLE);
  const open = analysis.sections.filter((s) => s.title === OPEN_QUESTIONS_TITLE);
  // 첫 줄이 분석 대상과 같으면(CVE 번호) 위에 이미 보이므로 빼고 제품·결함·맥락 줄만 둔다.
  const headline = analysis.headline.filter((line) => line.toUpperCase() !== analysis.target.toUpperCase());
  const reviewed = analysis.verification === 'reviewed';
  const unable = analysis.verification === 'unable';
  const reviewedAt = reviewed ? formatDateTime(analysis.reviewed_at) : '';
  // 작성 모델(analysis.model)과 독립 검토 모델을 이름으로 구분한다. 검토 모델이 없으면(이전 Codex 통과) 적지 않는다
  const reviewModel = reviewed ? analysis.review_model : null;
  // 분석 기준일: 분석 완료 시각(수정본이어도 원래 분석 시각), 수정본이면 수정일도 함께 보인다
  const writtenOn = formatDate(analysis.generated_at);
  const revisedOn = formatDate(analysis.revised_at);
  const changes = analysis.changes_since ?? [];
  return (
    <section
      aria-labelledby="ai-analysis-title"
      className="rounded-[10px] border-2 border-dashed border-ai/50 bg-ai-soft/40 p-3 md:p-4"
    >
      <div className="flex min-h-11 flex-wrap items-center gap-x-3 gap-y-1 border-b border-ai/30 pb-2">
        <h2 id="ai-analysis-title" className="text-[1.1875rem] font-bold">
          AI 분석
        </h2>
        {reviewed ? <ReviewBadge reviewer={analysis.reviewer} /> : <UnreviewedBadge unable={unable} />}
      </div>
      {/* 모델 이름(최대 80자)은 띄어쓰기 없이 길 수 있어 좁은 화면에서 잘리지 않게 아무 곳에서나 줄을 바꾼다 */}
      <dl className="mt-3 grid grid-cols-[5rem_minmax(0,1fr)] gap-x-2 gap-y-1 text-sm text-muted md:grid-cols-[5rem_minmax(0,1fr)_5rem_minmax(0,1fr)] md:gap-x-3">
        <dt className="font-bold">분석 대상</dt>
        <dd className="break-anywhere font-mono">{analysis.target}</dd>
        <dt className="font-bold">작성 모델</dt>
        <dd className="break-anywhere">{analysis.model ?? '미기록'}</dd>
        <dt className="font-bold">분석 기준일</dt>
        <dd className="break-anywhere">
          <span className="text-ink">{analysis.generated_at ? `${formatDateTime(analysis.generated_at)} KST` : '미기록'}</span>
          {revisedOn ? (
            <>
              {' · '}
              <span className="text-ink">수정 {revisedOn}</span>
            </>
          ) : null}
        </dd>
        <dt className="font-bold">검토 상태</dt>
        <dd className="break-anywhere">
          {reviewed ? (
            <span className="text-ok">{reviewedLabel(analysis.reviewer)}</span>
          ) : (
            <span className="text-ink">{unreviewedLabel(unable)}</span>
          )}
        </dd>
        {/* 검토 모델을 기록하지 않은 이전 Codex 검토는 행을 두지 않는다(추정하지 않음) */}
        {reviewModel ? (
          <>
            <dt className="font-bold">검토 모델</dt>
            <dd className="break-anywhere">{reviewModel}</dd>
          </>
        ) : null}
        {reviewed ? (
          <>
            <dt className="font-bold">검토 방식</dt>
            <dd className="break-anywhere">공식 출처 대조(검토 규칙 기준)</dd>
            <dt className="font-bold">검토 일시</dt>
            <dd className="break-anywhere">{reviewedAt ? `${reviewedAt} KST` : '미기록'}</dd>
          </>
        ) : null}
      </dl>
      {reviewed ? (
        <p className="mt-2 text-xs text-muted">
          검토는 {revisedOn ? '수정본' : '발송된 분석'} 문장을 공식 출처와 대조한 기록이며 검토 시점 기준. 이후 나온 권고는
          미반영일 수 있어 수치·버전은 원문 확인 필요. CVSS·EPSS·KEV 기관 값은 위 공지 정보 기준.
        </p>
      ) : (
        // 주의 글자는 surface 바탕에 둔다(ai-soft 상자 바탕 위 med 글자는 라이트 모드 대비 4.45:1로 4.5:1에 못 미친다)
        <p className="mt-2 rounded-md border border-dashed border-med bg-surface px-3 py-2 text-sm">
          <span className="font-semibold text-med">{unreviewedNote(unable)}</span>{' '}
          <span className="text-xs text-muted">CVSS·EPSS·KEV 기관 값은 위 공지 정보 기준.</span>
        </p>
      )}
      {changes.length > 0 ? (
        <ChangesNotice changes={changes} basis={revisedOn ? `수정본(${revisedOn})` : `분석(${writtenOn || '작성일 미기록'})`} />
      ) : null}
      {partial ? (
        <p className="mt-3 rounded border border-line bg-surface px-3 py-2 text-sm">
          공지 내 CVE {itemCves.length}건 중 <span className="font-mono">{analysis.target}</span> 1건 대상 분석.
        </p>
      ) : null}
      {headline.length > 0 ? (
        <div className="mt-4 grid gap-0.5 break-anywhere text-sm">
          <p className="font-semibold">{headline[0]}</p>
          {headline.slice(1).map((line, i) => (
            <p key={i} className="text-muted">
              {line}
            </p>
          ))}
        </div>
      ) : null}
      <div className="mt-4 grid gap-4 border-t border-ai/30 pt-4">
        {body.map((section, i) => (
          <Section key={`${section.title}-${i}`} section={section} />
        ))}
      </div>
      {open.map((section, i) => (
        <div key={`open-${i}`} className="mt-4 rounded-md border border-med/40 bg-med-soft/60 px-3 py-2">
          <h3 className="text-sm font-bold">
            {section.title} <span className="font-normal text-muted">· 분석 시점에 확인하지 못한 항목</span>
          </h3>
          <div className="mt-1">
            <Lines lines={section.lines} />
          </div>
        </div>
      ))}
      <div className="mt-5 border-t border-ai/30 pt-3">
        <h3 className="text-sm font-bold">근거 출처</h3>
        {analysis.sources.length > 0 ? (
          <ul className="mt-1 grid gap-x-6 text-sm sm:grid-cols-2">
            {analysis.sources.map((source) => (
              <li key={source.url} className="break-anywhere flex min-h-9 flex-wrap items-center">
                <a href={source.url} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-9 items-center">
                  {source.name}
                </a>
                {hostOf(source.url) ? <span className="ml-1.5 text-xs text-muted">{hostOf(source.url)}</span> : null}
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-1 text-sm text-muted">근거 출처 미기록.</p>
        )}
      </div>
      <p className="mt-4 text-xs text-muted">AI 분석은 참고 정보이며, 최종 판단은 공식 원문을 기준으로 합니다.</p>
    </section>
  );
}
