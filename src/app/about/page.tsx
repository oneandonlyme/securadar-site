import type { Metadata } from 'next';
import { AiBadge, BasisBadge, SourceKindBadge } from '@/components/Badges';
import { getDigestDays, getIncidentRegistry, getIncidents, getMeta, NEWSROOM_SINCE, registryCheckState } from '@/lib/data';
import { formatDate } from '@/lib/format';
import type { IncidentCase } from '@/lib/types';
import { Chevron, PageHeader, PANEL } from '@/components/ui';
import { pageMeta } from '@/lib/seo';

export const metadata: Metadata = pageMeta(
  '운영 원칙',
  '서비스 소개, 수집 범위 및 출처, 공개 기준, 분류 및 평가 기준, AI 활용 및 검증, 이용 유의사항, 정정 및 문의',
  '/about',
);

// 운영 원칙 7개 절.

// 자동 모니터링(vuln-monitor)이 실제로 읽는 공식 출처. 주소는 각 기관 공식 페이지다. KISA는 보안공지·취약점 정보 두 게시판을 따로 읽는다.
const VULN_SOURCES = [
  { name: 'KISA 보호나라 보안공지', url: 'https://www.boho.or.kr/kr/bbs/list.do?menuNo=205020&bbsId=B0000133' },
  { name: 'KISA 보호나라 취약점 정보', url: 'https://www.boho.or.kr/kr/bbs/list.do?menuNo=205023&bbsId=B0000302' },
  { name: 'CISA KEV(실제 악용 확인 취약점 목록)', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
  { name: 'CISA 사이버보안 권고(ICS 포함)', url: 'https://www.cisa.gov/news-events/cybersecurity-advisories' },
  { name: 'CERT/CC 취약점 노트', url: 'https://www.kb.cert.org/vuls/' },
  { name: 'Cisco PSIRT', url: 'https://sec.cloudapps.cisco.com/security/center/publicationListing.x' },
  { name: 'Palo Alto Networks 보안 권고', url: 'https://security.paloaltonetworks.com/' },
  { name: 'Fortinet PSIRT', url: 'https://www.fortiguard.com/psirt' },
  { name: 'Oracle 보안 권고', url: 'https://www.oracle.com/security-alerts/' },
  { name: 'Microsoft MSRC 업데이트 가이드', url: 'https://msrc.microsoft.com/update-guide/' },
  { name: 'NVIDIA PSIRT', url: 'https://github.com/NVIDIA/product-security' },
];

// 기준 데이터 원문 대조 설명. 대조일은 화면에 두지 않는다.
// 대조하지 않았거나 원문을 열지 못한 기록이 섞이면 대조한 항목으로 한정해 쓴다(과장 방지).
function registryCheckNote(cases: IncidentCase[]): string {
  const { any, dates, unchecked, failed } = registryCheckState(cases);
  if (!any) return '';
  const subject = unchecked || failed ? '공개 후보 중 대조한 항목은' : '공개 후보는';
  return (
    (dates.length > 0
      ? ` ${subject} 항목별 원문 대조를 거쳐 원문과 다르거나 원문에 없는 내용을 정정 또는 삭제했습니다. 카드에는 일부 정보를` +
        ' 원문으로 확인하지 못한 항목에 ‘일부 정보 미확인’을 표시하고, 원문과 일치하거나 원문대로 정정한 항목에는 따로 표시하지' +
        ' 않습니다.'
      : '') +
    (failed ? ' 원문을 열지 못해 대조하지 못한 항목은 ‘원문 확인 불가’로 표시합니다.' : '') +
    (unchecked ? ' 원문 대조를 거치지 않은 항목은 ‘원문 대조 전’으로 표시합니다.' : '')
  );
}

const SECTIONS = [
  { id: 'intro', title: '1. 서비스 소개' },
  { id: 'sources', title: '2. 수집 범위 및 출처' },
  { id: 'principles', title: '3. 공개 기준' },
  { id: 'classification', title: '4. 분류 및 평가 기준' },
  { id: 'ai', title: '5. AI 활용 및 검증' },
  { id: 'notice', title: '6. 이용 유의사항' },
  { id: 'correction', title: '7. 정정 및 문의' },
] as const;

// 절 제목은 SECTIONS 한 곳에만 둔다(본문 절과 목차가 같은 글자를 쓴다). 절 번호·id·제목은 다른 화면의 /about#… 링크가 기대한다.
function Section({ id, children }: { id: (typeof SECTIONS)[number]['id']; children: React.ReactNode }) {
  const { title } = SECTIONS.find((section) => section.id === id)!;
  return (
    <section aria-labelledby={id} className={`${PANEL} grid gap-3 p-4 md:p-5`}>
      <h2 id={id} className="border-b border-line pb-3 text-[1.1875rem] font-bold">
        {title}
      </h2>
      <div className="grid gap-4 text-[15px]">{children}</div>
    </section>
  );
}

// 목차: 데스크톱은 왼쪽에 고정, 모바일은 본문 위의 접이식(details). 같은 링크 목록을 둘이 함께 쓴다.
function TocLinks() {
  return (
    <ol className="grid">
      {SECTIONS.map((section) => (
        <li key={section.id}>
          <a href={`#${section.id}`} className="flex min-h-11 items-center rounded-md px-2 text-sm text-ink no-underline hover:bg-sunken hover:underline">
            {section.title}
          </a>
        </li>
      ))}
    </ol>
  );
}

function Sub({ id, title, children }: { id?: string; title: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-1.5">
      <h3 id={id} className="font-bold">
        {title}
      </h3>
      {children}
    </div>
  );
}

function List({ children }: { children: React.ReactNode }) {
  return (
    <ul className="grid gap-1 pl-5" style={{ listStyle: 'disc' }}>
      {children}
    </ul>
  );
}

function Table({ caption, head, rows }: { caption: string; head: string[]; rows: string[][] }) {
  return (
    <div className="overflow-x-auto rounded border border-line">
      <table className="w-full border-collapse text-sm">
        <caption className="sr-only">{caption}</caption>
        <thead className="bg-sunken text-left text-xs text-muted">
          <tr>
            {head.map((h) => (
              <th key={h} scope="col" className="px-2 py-2 sm:px-3">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map(([first, ...rest]) => (
            <tr key={first} className="border-t border-line align-top">
              <th scope="row" className="break-anywhere px-2 py-2 text-left font-semibold sm:px-3">
                {first}
              </th>
              {rest.map((cell, i) => (
                <td key={i} className="px-2 py-2 sm:px-3">
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// 상태 표시 정리: 화면 곳곳의 표시가 무엇을 뜻하는지 통합 제공한다. 배지가 아니라 글자로 둔다(배지 개수 시험과 겹치지 않게).
// 검토자 이름은 분석마다 데이터 값이 들어가므로 여기서는 설명형 자리표시로 쓴다(예시 이름을 실제 결과처럼 보이지 않게).
const STATUS_ROWS: string[][] = [
  ['검토 완료 · (검토자 이름)', '취약점 AI 분석', '검토 기록상 통과. 이 사이트가 검토를 직접 수행하거나 확인한 것은 아님'],
  ['미검토', '취약점 AI 분석', '독립 검토를 거치지 않은 AI 분석'],
  ['검토 불가', '취약점 AI 분석', '검토를 시도했으나 판정하지 못한 AI 분석'],
  ['확인 필요', '취약점 AI 분석', '분석 시점에 확인하지 못한 항목'],
  ['단일 보도', '금융권 사고 이력', '독립 매체 1곳만 출처인 보고, 위키·블로그 정리글만 출처인 사건'],
  ['당국 원문 포함·기관 공지 포함·독립 보도 2건 이상', '금융권 사고 이력', '출처의 성격. 문장 단위 검증 표시가 아님'],
  ['일부 정보 미확인·원문 확인 불가·원문 대조 전', '금융권 사고 이력', '기준 데이터의 원문 대조 결과'],
];

const newsroomSince = formatDate(NEWSROOM_SINCE);

export default function AboutPage() {
  const meta = getMeta();
  const cases = getIncidents();
  const registry = getIncidentRegistry();
  const digest = getDigestDays() !== null;
  const aiDigest = getDigestDays('ai-digests.json') !== null;
  const anyDigest = digest || aiDigest;
  // 꺼진 메뉴 이름은 이 페이지에 남기지 않는다(rules.json publish=false)
  const digestNames = [...(digest ? ['보안 데일리'] : []), ...(aiDigest ? ['AI·기술 동향'] : [])].join(' 및 ');
  // 옛 방식 회차에서 원문을 열어 확인하던 핵심 절 이름(채널별)
  const core = digest && aiDigest ? '‘오늘의 핵심’(AI·기술 동향은 ‘이번 주 핵심’)' : digest ? '‘오늘의 핵심’' : '‘이번 주 핵심’';
  const checkNote = registryCheckNote(cases);
  const scopeRows = [
    ['취약점 공지', '보안기관 및 벤더 공식 공지'],
    ['금융권 사고 이력', '금융회사 및 금융 유관기관 사고, 금융당국 조치'],
    ...(digest ? [['보안 데일리', '국내외 보안 이슈 및 위협 동향']] : []),
    ...(aiDigest ? [['AI·기술 동향', 'AI 모델, 연구, 산업 및 정책 동향']] : []),
  ];
  const statusRows = anyDigest
    ? [
        ...STATUS_ROWS,
        [
          '회차 안내 줄(AI 원문 대조 절차 적용 대상 회차 / 피드 제목·요약 포함 회차)',
          digestNames,
          '회차가 어느 작성 절차 구간에 속하는지(회차 날짜 기준. 회차별 수행 여부는 이 사이트가 확인하지 않음)',
        ],
      ]
    : STATUS_ROWS;
  return (
    // 데스크톱: 목차(1열, 고정)와 절(2열). 절은 자동 배치로 2열에 쌓인다. 모바일: 한 열(접이식 목차 → 절).
    <div className="public-page grid gap-5 lg:grid-cols-[15rem_minmax(0,1fr)] lg:[&>section]:col-start-2 lg:[&>section]:max-w-3xl">
      <PageHeader title="운영 원칙" className="lg:col-span-2">
        <p className="text-muted">
          이 공개 사본의 운영 원칙 문구는 예시입니다. 작성 절차·검토자·적용 회차는 실제로 운영하는 곳의 방식에 맞게 고쳐 씁니다.
        </p>
      </PageHeader>
      <details className={`${PANEL} group lg:hidden`}>
        <summary className="flex min-h-12 cursor-pointer items-center justify-between px-4 text-sm font-semibold">
          목차
          <Chevron className="rotate-90 group-open:-rotate-90" />
        </summary>
        <nav aria-label="운영 원칙 목차(모바일)" className="border-t border-line p-2">
          <TocLinks />
        </nav>
      </details>
      <nav aria-label="운영 원칙 목차" className={`${PANEL} sticky top-4 hidden p-2 lg:col-start-1 lg:row-span-8 lg:row-start-2 lg:block lg:self-start`}>
        <p className="px-2 py-2 text-[13px] font-semibold text-muted">목차</p>
        <TocLinks />
      </nav>

      <Section id="intro">
        <p>SecuRadar는 국내외 보안 위협 및 기술 동향을 수집·분석하여 제공하는 개인 운영 보안 정보 플랫폼입니다.</p>
        <p>출처 기반 정보와 AI 생성 콘텐츠를 구분하여 제공하며, 정보의 정확성·투명성·추적성을 지향합니다.</p>
      </Section>

      <Section id="sources">
        <Table caption="서비스별 수집 대상" head={['구분', '수집 대상']} rows={scopeRows} />
        <p>
          취약점 공지는 공식 출처를 기반으로 수집하며,{' '}
          {anyDigest ? '금융권 사고 및 동향 정보는' : '금융권 사고는'} 기관 발표와 언론 보도를 활용합니다.
        </p>
        <Sub title="주요 출처(취약점 공지)">
          <List>
            {VULN_SOURCES.map((s) => (
              <li key={s.url}>
                <a href={s.url} target="_blank" rel="noopener noreferrer">
                  {s.name}
                </a>
              </li>
            ))}
          </List>
          <List>
            <li>위 기관·벤더의 공식 게시물만 1차 출처로 사용하며, 다른 정보 모음 사이트의 데이터는 수집·인용하지 않습니다.</li>
            <li>
              취약점 공지 목록은 위 출처 중 자동 모니터링 알림 발송 내역입니다
              {meta.vuln_since ? `(데이터 제공 범위: ${formatDate(meta.vuln_since)} 이후)` : ''}.
            </li>
          </List>
        </Sub>
        <Sub title="금융권 사고 이력">
          <List>
            <li>
              두 가지 데이터를 사용합니다: ① 금융권 침해사고 자동 모니터링 보고(작성 지침상 기관·당국 원문을 우선 대조) ② 2026년
              공개 사고를 AI가 보도·공식 원문으로 정리한 <strong>기준 데이터</strong>.
            </li>
            {registry ? <li>{`기준 데이터 범위는 ${registry.coverage ?? '2026년 공개 건'}입니다.`}</li> : null}
            <li>
              출처마다 <SourceKindBadge kind="authority" /> <SourceKindBadge kind="institution" /> <SourceKindBadge kind="media" /> 유형을
              구분해 표시합니다.
            </li>
          </List>
        </Sub>
        {anyDigest ? (
          <Sub title={digestNames}>
            <List>
              {digest ? (
                <li id="digest">
                  <strong>보안 데일리</strong>: 국내외 보안 매체·보안 기업·취약점 공개 원천의 피드(뉴스 검색 포함)에서 AI가 선별한
                  소식을 날짜별로 제공합니다.
                </li>
              ) : null}
              {aiDigest ? (
                <li id="ai-tech">
                  <strong>AI·기술 동향</strong>: 피드와 뉴스 검색에서 AI가 선별한 AI 모델·제품, 연구·기술, 산업·인프라, AI
                  정책·규제 소식을 제공합니다. 공개할 소식이 없는 날은 회차가 없습니다. 이전 회차는 AI 보안 주제로 발행되어 절
                  구성이 다릅니다.
                </li>
              ) : null}
            </List>
          </Sub>
        ) : null}
      </Section>

      <Section id="principles">
        <Sub title="공통 기준">
          <List>
            <li>원문 출처 확인이 가능한 정보</li>
            <li>서비스별 수집 범위에 해당하는 정보</li>
            <li>출처 제한 정책을 충족하는 정보</li>
          </List>
          <p>원문 링크가 없는 항목과 차단 목록에 있는 도메인이 출처에 포함된 항목은 공개 대상에서 제외합니다.</p>
        </Sub>
        <Sub title="취약점 공지">
          <List>
            <li>공식 보안기관 및 벤더 공지</li>
            <li>자동 모니터링 알림 발송 내역</li>
            <li>공식 출처 기반의 취약점 평가 지표</li>
          </List>
        </Sub>
        <Sub id="incident-policy" title="금융권 사고 이력">
          <List>
            <li>
              <strong>대상</strong>: 국내외 금융회사, 금융 유관기관 및 수탁사 관련 사고
            </li>
            <li>
              <strong>기준</strong>: 당국 발표, 기관 공지 또는 독립 보도 2건 이상
            </li>
            <li>
              <strong>예외</strong>: 단일 보도(독립 매체 1곳만 출처인 보도, 위키·블로그 정리글만 출처인 사건)는 별도 표시 후 공개
            </li>
            <li>
              <strong>제외</strong>: 비금융기관 사고, 미확인 보도
            </li>
            <li>
              <strong>제재·조치</strong>: 정책기관 공식 발표에 한해 공개
            </li>
          </List>
          <p>동일 사건은 통합 관리하며, 후속 보도 및 추가 조치 사항은 사건별 이력으로 제공합니다.</p>
          <h4 className="font-semibold">세부 기준</h4>
          <List>
            <li>
              대상 금융회사는 은행·저축은행·카드·증권·보험·보험대리점·캐피탈·가상자산사업자·전자금융·결제(PG·VAN)·온투업·
              신용정보회사, 거래소·예탁결제원 같은 금융시장 기반 기관 등이고, 금융 유관기관은 금융당국·중앙은행·정책금융기관·협회·
              중앙회 등입니다. 금융회사가 업무를 맡긴 수탁사의 사고도 공개하며, 가상자산사업자 사고는 업권 ‘가상자산’으로 따로
              표시합니다.
            </li>
            <li>
              공개 근거는 <BasisBadge basis="authority" label="당국 원문 포함" />{' '}
              <BasisBadge basis="institution" label="기관 공지 포함" /> <BasisBadge basis="media_multi" label="독립 보도 2건 이상" />
              으로 표시합니다. 예외인 <BasisBadge basis="media_single" label="단일 보도" />는 독립 매체 1곳만 출처인
              보고와 위키·블로그 정리글만 출처인 사건에 붙이며, 다른 매체가 확인하지 않은 보도이므로 원문 확인이 필요합니다.
            </li>
            <li>이 표시는 붙어 있는 출처의 성격을 뜻하며, 문장 하나하나를 그 출처가 뒷받침한다는 검증 표시가 아닙니다.</li>
            <li>
              같은 사건으로 묶인 다른 보고·기준 데이터의 출처를 합쳐 당국 원문이나 기관 공지가 있거나 서로 다른 매체가 2곳
              이상이면 단일 보도 대신 당국 원문 포함·기관 공지 포함·독립 보도 2건 이상 중 해당 표시를 붙입니다.
            </li>
            <li>
              제재·조치는 공식 원문으로 확인된 것만, 출처도 공식 원문만 공개하므로 공개 근거 표시가 붙지 않습니다. 보도만 있는
              제재는 공개 대상에서 제외합니다.
            </li>
            <li>
              제외 대상: 확인 중인 보도, 미확인 보도, 공기업 등 비금융
              기관의 사고(금융정보가 포함된 경우 포함), 법·제도 변경 항목.
            </li>
            <li>
              업권·범위 판정에서 금융권 사건으로 판정할 수 없는 항목(기준 데이터 사건과 판정이 없고 기관 이름·업권 분류로 판정
              불가)은 공개 대상에서 제외합니다. 한 사건에 묶인 항목도 각각 판정하며, 범위 밖 항목은 공개 대상에서 제외합니다.
            </li>
            <li>
              독립 보도 수: 같은 매체의 기사 두 건, 한 언론사의 여러 누리집은 독립 보도 1건으로 셉니다. 다른 매체 기사를 옮겨
              실은 사이트의 기사는 원래 매체로 세며, 원래 매체를 확인하지 못하면 세지 않습니다.
            </li>
            <li>
              같은 사건은 하나의 카드로 통합합니다. 같은 기관이라도 출처가 다른 사고로 적었거나 침입당한 시스템과 시점이 모두
              다르면 카드를 나누고, 판단이 애매하면 한 카드에 두고 확인 한계에 적습니다.
            </li>
            <li>
              카드에는 최신 사실(기준 데이터가 있으면 기준 데이터, 없으면 가장 최근 보고)을 표시하고, 다른 보도와 제재·조치는
              ‘관련 보도’ 버튼으로 엽니다.
            </li>
            <li>
              <strong>최초 보도</strong>는 사건에 묶인 수집 기록 중 가장 이른 보도입니다. 가장 이른 보도가 사건의 최초 보도일 또는
              그 다음 날 회차이면 ‘최초 보도’로 표시하고, 후속 보도는 추가 확인 사항만, 중복 보도는 매체만 표시합니다.
            </li>
          </List>
        </Sub>
        {anyDigest ? (
          <Sub id="digest-policy" title={digestNames}>
            <List>
              <li>주요 보안 및 기술 동향 선별 제공</li>
              <li>최근 30일간 발행 자료 제공</li>
              <li>AI 요약 및 원문 출처 제공</li>
            </List>
            <List>
              <li>요약 문장과 출처는 발송(발행)본 그대로 공개합니다.</li>
              <li>기사 본문과 이미지는 공개하지 않고 요약, 매체명, 원문 링크만 제공합니다.</li>
              {/* 내보내기는 본문의 표시 문구(DIGEST_UNVERIFIED_RE)만 본다 */}
              <li>
                원문을 확인하지 못했다고 표시된 항목은 공개 대상에서 제외합니다. 이 제외는 항목 본문의 표시 문구에 의존하므로 표시가
                누락된 항목은 걸러지지 않을 수 있습니다.
              </li>
            </List>
          </Sub>
        ) : null}
      </Section>

      <Section id="classification">
        <Sub id="risk" title="위험도(CVSS)">
          <p>
            FIRST CVSS 질적 등급을 적용합니다. 점수가 확인되지 않은 경우 <strong>미확인</strong>으로 표시하며, 자체 산정은 수행하지
            않습니다.
          </p>
          <p>
            표시된 위험도는 취약점의 기술적 심각도를 기준으로 하며, 개별 조직의 환경 및 영향도를 반영한 위험평가 결과와는
            구분됩니다.
          </p>
          <List>
            <li>등급 구간: 심각 9.0–10.0, 높음 7.0–8.9, 보통 4.0–6.9, 낮음 0.1–3.9.</li>
            <li>
              CVSS 점수는 공지를 발표한 기관의 값 또는 CVE.org·NVD 공식 점수만 표시하고, 점수 출처를 함께 표시합니다. Microsoft
              점수(MSRC CVRF)는 Microsoft 공지에만 사용합니다.
            </li>
            <li>자체 추정·보정한 값은 포함하지 않습니다.</li>
          </List>
        </Sub>
        <Sub title="EPSS">
          <p>
            <a href="https://www.first.org/epss/" target="_blank" rel="noopener noreferrer">
              FIRST
            </a>
            에서 제공하는 향후 30일 이내 취약점 악용 확률 예측치를 표시합니다. CVSS와 독립된 지표로 제공합니다.
          </p>
          <List>
            <li>
              FIRST EPSS SIG가 관리하며 무료로 공개하는 값만 사용합니다. 0~1 값을 퍼센트로 변환해 표시하며, 매일 재계산되므로 점수
              기준일을 함께 표시합니다.
            </li>
            <li>
              EPSS는 위험도 등급을 바꾸지 않으며, CVSS와 곱하거나 합쳐 새 점수를 만들지 않습니다. 점수가 기록되지 않았거나 아직
              조회하지 않은 CVE는 <strong>미확인</strong>으로 표시합니다.
            </li>
          </List>
        </Sub>
        <Sub title="KEV">
          <p>CISA KEV 목록을 기준으로 실제 악용이 확인된 취약점의 등재 여부를 표시합니다.</p>
          <List>
            <li>KEV 조치기한은 미국 연방기관 기준이며 국내 의무가 아닙니다.</li>
          </List>
        </Sub>
        <Sub title="사고 분류">
          <p>금융권 사고는 업권, 사고 유형 및 국내외 구분에 따라 분류합니다. 자동 분류 결과에는 오류가 발생할 수 있습니다.</p>
          <List>
            <li>유형은 제목과 사건 기록에 대한 규칙 기반 자동 분류입니다.</li>
            <li>유형 필터는 한 사건에 묶인 모든 기록(예: 사고 뒤 제재)의 유형으로 찾습니다.</li>
            <li>
              기준 데이터에 업권과 범위(국내 금융·해외 금융)가 있는 사건은 그 값을 따릅니다. 그 밖의 사건에는 운영자가 확정한
              판정을 적용하며, 모니터 보고에 AI 판정이 기록되고 형식 검사를 통과한 경우 그 판정을 적용합니다.
            </li>
            <li>
              판정의 범위는 사고가 발생한 법인의 소재지 기준입니다. 국내 금융그룹의 해외 법인은 해외 금융, 해외 금융그룹의 국내
              법인은 국내 금융으로 구분합니다.
            </li>
            <li>
              기준 데이터와 판정이 모두 없는 보고의 업권과 범위에는 규칙 기반 자동 분류를 적용합니다. 범위는 국내
              금융회사·금융당국·유관기관 목록의 이름이 사건 기록의 기관 이름이나 제목 맨 앞 주어일 때만 국내 금융으로, 그
              밖에는 미분류로 둡니다.
            </li>
            <li>
              판정이 없고 기관 이름이 확인되지 않은 보고는 금융당국이 발표한 조치와 금융 유관기관이 제목 맨 앞 주어인 보고만
              공개합니다. 놓치면 안 되는 금융회사·금융 유관기관 목록에 있는 이름이 사건 기록의 기관 이름에 있으면 금융권 사건으로
              봅니다.
            </li>
          </List>
        </Sub>
        <Sub title="표기 기준">
          <List>
            <li>
              기관 게시일과 영향 제품·버전은 현재 수집 데이터에 구조화되어 있지 않아 <strong>미수집</strong>으로 표시하고, 자동
              모니터링의 최초 수집 시각을 함께 표시합니다. 정확한 날짜·버전은 원문으로 확인합니다.
            </li>
            <li>피해 규모는 원문 수치를 그대로 두고 합산하지 않습니다.</li>
            <li>
              사고 카드 맨 위 기록에는 발생·인지·공지일과 최초 보도일(매체)을 데이터에 있는 것만 표시합니다. 기준 데이터가 있는
              사건은 기준 데이터의 날짜를, 모니터 보고만 있는 사건은 가장 최근 보고가 정리한 날짜를 쓰며, 최초 보도일은 사건에
              묶인 기록 중 가장 이른 날짜입니다.
            </li>
            <li>빈 날짜는 추정해 채우지 않습니다. 아래 기록에는 맨 위 기록과 다른 날짜만 표시합니다.</li>
            <li>날짜는 YYYY.MM.DD. 형식이며, 기준 데이터에는 월만 있거나 범위인 날짜가 있어 원문 표기를 유지합니다.</li>
          </List>
          <h4 className="font-semibold">상태 표시 용어</h4>
          <List>
            <li>
              <strong>미확인</strong>: 값이 없고 추정하지 않음
            </li>
            <li>
              <strong>미수집</strong>: 수집 데이터에 구조화되어 있지 않음
            </li>
            <li>
              <strong>미기재</strong>: 원 공지에 해당 정보가 없음(예: CVE 미기재)
            </li>
            <li>
              <strong>미기록</strong>: 기록이 누락됨
            </li>
            <li>
              <strong>미검토</strong>: AI 분석이 독립 검토를 거치지 않음
            </li>
            <li>
              <strong>확인 필요</strong>: 분석 시점에 확인하지 못한 항목
            </li>
            <li>
              <strong>확인 불가</strong>: 원문을 열지 못해 대조하지 못함
            </li>
          </List>
          <p>서로 다른 상태이므로 혼용하지 않습니다.</p>
        </Sub>
      </Section>

      <Section id="ai">
        <p>AI는 정보 수집, 요약, 분석 및 분류에 활용됩니다.</p>
        <p>
          취약점 AI 분석은 작성 모델, 검토 모델, 검토 상태 및 근거 출처를 표시합니다. 원문 대조 및 별도 검토 여부를 구분하여
          제공하며, 검토 결과가 정보의 정확성을 보증하지는 않습니다.
        </p>
        <p>
          {anyDigest ? '금융권 사고 및 데일리 콘텐츠의 AI 요약은' : '금융권 사고의 AI 요약은'} 독립 검증을 거치지 않은 참고
          정보입니다.
        </p>
        <Sub title="표시 원칙">
          <List>
            <li>
              AI 분석 상자와 <AiBadge>AI 요약</AiBadge> 표시 문장은 AI 생성 콘텐츠이며, 원문을 어떻게 읽었는지는 대상별로 아래에
              적습니다.
            </li>
            <li>
              출처 기반 정보(제목, 출처, CVE, 공식 점수, KEV 등재)는 AI 분석 상자 밖에 따로 둡니다. 기관 값(CVSS·EPSS·KEV)은 AI 분석
              상자가 아니라 공지 정보 상자를 기준으로 합니다.
            </li>
          </List>
        </Sub>
        <Sub id="ai-vuln" title="취약점 AI 분석">
          <List>
            <li>
              검토 완료 분석과 미검토·검토 불가 분석을 함께 공개하며 배지로 구분합니다. 검토자는 AI(Codex, Claude 또는
              DeepSeek)이며, 사람이 수행한 검증이 아닙니다.
            </li>
            <li>
              검토 상태: <strong>검토 완료 · (검토자 이름)</strong>(검토 통과), <strong>미검토</strong>(독립 검토 전),{' '}
              <strong>검토 불가</strong>(검토를 시도했으나 공식 출처를 열지 못하는 등으로 판정하지 못함). 미검토·검토 불가 분석은
              AI 생성 문장 그대로이므로 원문 출처로 확인합니다.
            </li>
            <li>검토에서 수정이 필요하다고 판정된 분석은 수정 후 다시 검토를 통과할 때까지 공개 대상에서 제외합니다.</li>
            <li>
              분석 상자에는 분석 대상, 작성 모델, 분석 기준일(분석 완료 시각, 수정본이면 수정일), 검토 상태, 검토 모델, 검토 방식,
              검토 일시, 근거 출처를 표시합니다. 분석 시점에 확인하지 못한 항목은 ‘확인 필요’로 따로 표시합니다.
            </li>
            <li>
              작성 모델과 검토 모델은 따로 표기하며, 두 모델은 같을 수 있습니다(예: 둘 다 같은 Claude 모델). 검토 모델을 기록하지
              않은 이전 Codex 검토는 검토 모델을 표기하지 않습니다.
            </li>
            <li>
              <strong>검토 방식</strong>: 검토 규칙상 검토자는 발송된 분석 문장을 영향 버전·CVSS·대응 방안 중심으로 공식 출처와
              대조하고, 어긋나거나 확인하지 못한 핵심 항목이 있으면 통과시키지 않습니다.
            </li>
            <li>
              <strong>검토 한계</strong>: 이 사이트는 공개 분석 문장과 해시가 일치하는 검토 기록(검토 상태·검토자·검토 모델·검토
              일시)을 옮겨 표시할 뿐, 검토의 실행 방식이나 근거의 독립성을 직접 확인하지 않습니다. 검토를 받은 문장과 공개할
              문장(발송된 분석 또는 수정본)이 본문 앞뒤 공백을 뺀 내용에서 조금이라도 다르면(다시 보낸 경우 포함) 그 검토 결과를
              사용하지 않습니다.
            </li>
            <li>
              검토는 검토 시점의 공식 자료 기준입니다. 검토 뒤 나온 권고는 반영되지 않았을 수 있으므로 수치·버전은 원문으로
              확인합니다.
            </li>
            <li>
              <strong>분석 이후 변경 사항</strong>: 분석(수정본이면 수정본) 작성 때의 값과 공식 데이터가 달라지면(CISA KEV 등재, CVSS
              점수·위험도, EPSS) 분석 위에 무엇이 언제 어떻게 바뀌었는지와 출처를 표시합니다. KEV 등재와 CVSS 위험도 변경은 ‘중대
              변경’으로 눈에 띄게, 나머지는 ‘참고’로 작게 표시합니다. 분석 본문은 그 변경을 반영하지 않은 문장입니다.
            </li>
            <li>여러 CVE가 포함된 공지의 분석은 그중 1건에 대한 것이며, 대상 CVE를 상자 위에 밝힙니다.</li>
            <li>AI 분석에는 공격 코드나 재현 절차를 포함하지 않습니다.</li>
          </List>
        </Sub>
        <Sub id="ai-incidents" title="금융권 사고 AI 요약과 기준 데이터">
          <List>
            <li>
              금융권 사고의 <AiBadge>AI 요약</AiBadge>은 취약점 AI 분석과 구분됩니다. 자동 모니터링이 정기 보고를 작성할 때 출처
              원문을 열람해 작성한 사건 요약 문장이며(작성 지침 기준), 독립 검증을 거치지 않았습니다. 수치·주장은 원문으로
              확인합니다.
            </li>
            <li>기준 데이터의 사실 목록도 AI가 웹 검색·보도·일부 공식 원문으로 정리한 것입니다.</li>
            {checkNote ? (
              <li>
                <strong>원문 대조 결과 표시</strong>:{checkNote}
              </li>
            ) : null}
            <li>
              피해 규모·날짜는 정리한 값을 그대로 두며, 합산하거나 빈 날짜를 채우지 않습니다. 현장점검·검사 착수처럼 보도로만
              확인한 조사 단계 사실에는 ‘(보도)’ 표시가 붙어 있습니다.
            </li>
          </List>
        </Sub>
        {anyDigest ? (
          <Sub id="ai-digests" title={`${digestNames} AI 요약`}>
            <List>
              <li>
                <AiBadge>AI 요약</AiBadge> <strong>작성 절차</strong>: 수집·AI 원문 대조·편집(작성) 3단계로 규정된 절차이며, 세 단계
                모두 같은 AI가 수행합니다. AI 원문 대조 단계에서 공개할 항목의 원문을 열어 대조하고, 원문을 열지 못했다고
                표시된 항목은 공개 대상에서 제외합니다. 독립 검증이 아니므로 수치·주장은 원문으로 확인합니다. 이 절차는{' '}
                <strong>{newsroomSince} 이후 회차</strong>에 적용됩니다.
              </li>
              <li>
                <strong>이전 회차</strong>: 위 절차 적용 전 회차는 {core}만 출처 원문을 열어 확인하고 작성하는 것을 원칙으로 했고, 그
                밖의 항목은 피드의 제목·요약만 보고 작성한 것이 있습니다. 작성할 때 원문을 확인하지 못했다고 표시한 항목은
                제외했습니다. 독립 검토를 거친 문장이 아닙니다.
              </li>
              <li>
                회차 화면의 안내 줄은 회차 날짜로만 위 두 구간을 구분하며, 회차별 실제 수행 여부는 이 사이트가 확인하지 않습니다.
              </li>
              <li>
                이 요약 문장에는 표시 문구에 의존한 제외 방식의 한계(<a href="#digest-policy">공개 기준</a>)와, 문장과 원문의 뜻이
                같은지를 기계로 확인하지 못한다는 한계가 있습니다.
              </li>
            </List>
          </Sub>
        ) : null}
        <Sub id="status" title="상태 표시 정리">
          <Table caption="화면에 보이는 검증 상태 표시와 그 뜻" head={['표시', '위치', '뜻']} rows={statusRows} />
        </Sub>
      </Section>

      <Section id="notice">
        <p>제공 정보는 보안 업무 및 기술 동향 파악을 위한 참고 자료입니다.</p>
        <p>
          수집 범위, 원문 접근 가능 여부 및 갱신 시점에 따라 정보가 누락되거나 변경될 수 있습니다. 최종 판단은 공식 원문을
          기준으로 하시기 바랍니다.
        </p>
        <List>
          <li>
            AI 생성 콘텐츠(미검토 분석, 금융권 AI 요약{anyDigest ? ', 데일리 AI 요약' : ''})는 독립 검토를 거치지 않았거나 같은 AI의
            확인에 그치므로 수치·주장은 원문 출처로 확인하시기 바랍니다.
          </li>
          <li>KEV 조치기한은 미국 연방기관 기준이며 국내 의무가 아닙니다.</li>
          <li>정확한 게시일·영향 제품·버전은 원문에서 확인하시기 바랍니다.</li>
          <li>‘단일 보도’는 다른 매체가 확인하지 않은 보도입니다.</li>
        </List>
      </Section>

      <Section id="correction">
        <p>사실관계 오류, 출처 불일치 또는 삭제가 필요한 정보는 정정을 요청할 수 있습니다.</p>
        <Sub title="요청 정보">
          <List>
            <li>대상 페이지 URL</li>
            <li>정정 요청 내용</li>
            <li>근거 자료</li>
          </List>
        </Sub>
        <p>정정 요청은 원문 확인 후 반영합니다.</p>
        <dl className="grid gap-1 sm:grid-cols-[6rem_1fr]">
          <dt className="font-semibold text-muted">연락처</dt>
          <dd className="break-anywhere">
            <a href="mailto:contact@example.com">contact@example.com</a>
          </dd>
        </dl>
      </Section>
    </div>
  );
}
