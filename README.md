<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="public/brand/securadar-dark.svg">
  <img src="public/brand/securadar-light.svg" width="340" alt="SecuRadar">
</picture>

**국내외 취약점 공지와 금융권 보안 사고를 원문 링크와 함께 한곳에서 확인하는 한국어 보안 정보 사이트**

[사이트 열기](https://securadar.co.kr) · [구성도](#구성도) · [빠른 시작](#빠른-시작) · [운영 원칙](https://securadar.co.kr/about)

[![ci](https://github.com/oneandonlyme/securadar-site/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/oneandonlyme/securadar-site/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/oneandonlyme/securadar-site)](LICENSE)
![Next.js 15](https://img.shields.io/badge/Next.js-15-black?logo=nextdotjs)
![Python 3.14+](https://img.shields.io/badge/Python-3.14%2B-3776AB?logo=python&logoColor=white)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/home-dark.png">
  <img src="docs/images/home-light.png" width="900" alt="SecuRadar 홈 화면. 취약점 공지·KEV 등재·AI 분석·금융권 사고 건수 아래에 최신 취약점 공지와 최근 금융권 사고 목록이 있다.">
</picture>

<sub>저장소에 포함된 가상 예시 데이터로 빌드한 화면입니다.</sub>

</div>

## SecuRadar 소개

취약점 공지는 기관과 벤더마다, 금융권 사고 소식은 당국 발표와 언론 보도에 흩어져 있습니다.
SecuRadar는 이 정보를 모아 위험도, 실제 악용 여부, 출처의 성격을 함께 보여 주는 개인 운영 사이트입니다.

이 저장소는 그중 **공개할 데이터를 골라내는 코드와 웹사이트의 소스**입니다. 수집 파이프라인과 실제 데이터는 들어 있지 않습니다.

## 제공 정보

| 메뉴 | 내용 |
|---|---|
| [취약점 공지](https://securadar.co.kr/vulns) | KISA·CISA·CERT/CC와 주요 벤더의 공식 공지. CVSS 위험도, EPSS, CISA KEV 등재 여부, AI 분석 |
| [금융권 사고 이력](https://securadar.co.kr/incidents) | 국내외 금융회사 사고와 금융당국 조치. 후속 보도와 제재를 사건별로 묶어 표시 |
| [보안 데일리](https://securadar.co.kr/digest) | 국내외 보안 소식을 날짜별로 요약(최근 30일) |
| [AI·기술 동향](https://securadar.co.kr/ai-tech) | AI 모델·연구·산업·정책 소식을 날짜별로 요약(최근 30일) |

## 정보를 다루는 원칙

- **원문 우선**: 원문 링크가 없는 항목은 공개하지 않습니다.
- **추정하지 않음**: 위험도는 FIRST CVSS 질적 등급을 따르고, 점수가 없으면 `미확인`으로 표시합니다.
- **출처의 성격 표시**: 금융권 사고는 당국 원문, 기관 공지, 독립 보도 2건 이상 중 하나를 갖춰야 합니다. 예외로 공개하는 보도 1건짜리 항목에는 `단일 보도`를 붙입니다.
- **AI 생성 콘텐츠 구분**: AI 분석과 요약은 출처 기반 정보와 나누어 표시합니다. 취약점 AI 분석에는 검토 상태도 표시합니다. 검토자 역시 AI이며, 정확성을 보증하지 않습니다.
- **허용한 값만 공개**: 내보내기 코드가 허용 목록에 없는 필드를 막고, 내부 경로와 식별자가 섞였는지 검사합니다.

## 구성도

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <img src="docs/images/architecture-light.svg" width="100%" alt="SecuRadar 구성도. 공식 취약점 공지, 기관 발표와 언론 보도, 보안 매체 피드, AI·기술 피드를 네 갈래로 수집·가공해 내부 저장소에 둔다. 이 저장소의 내보내기 코드가 내부 저장소를 읽기 전용으로 읽어 공개 JSON을 만들고 정적 사이트로 빌드한다. 정기 게시가 검사를 통과한 결과를 securadar.co.kr에 올린다.">
</picture>

보라색 파선 안이 이 저장소의 범위입니다. 나머지는 전체 흐름을 설명하려고 함께 그린 비공개 구성 요소입니다.

1. **수집·가공**: 네 갈래의 자동화가 원천을 모으고, AI가 분석·요약과 원문 대조를 맡습니다.
2. **선별**: `exporter/`가 내부 저장소를 읽기 전용으로 열어 공개 기준에 맞는 항목만 JSON으로 내보냅니다.
3. **빌드**: Next.js가 JSON을 정적 HTML로 만듭니다. 별도 서버 없이 검색과 필터는 브라우저에서 동작합니다.
4. **게시**: 검사를 통과한 결과만 정해진 시각에 사이트에 올립니다.

## 빠른 시작

준비물: Node.js 24([`.nvmrc`](.nvmrc)), Python 3.14 이상

```bash
git clone https://github.com/oneandonlyme/securadar-site.git
cd securadar-site
npm ci
SITE_DATA_DIR="$PWD/fixtures/site-data" npm run build
npm run serve            # http://127.0.0.1:4173
```

가상 예시 데이터로 만든 사이트가 열립니다. 기본 `python3`이 3.14보다 낮으면 `PYTHON=python3.14 npm run serve`처럼 실행 파일을 지정합니다.
`SITE_DATA_DIR`를 지정하지 않으면 `data/`를 읽습니다. `data/`가 비어 있으면 목록이 비고, 보안 데일리와 AI·기술 동향 메뉴는 나타나지 않습니다.

<details>
<summary><b>검사 실행</b></summary>

```bash
npm run test:exporter
SITE_DATA_DIR="$PWD/fixtures/site-data" npm run test:site
npm run lint
npm run typecheck
SITE_DATA_DIR="$PWD/fixtures/site-data" SECURADAR_CHECK_OUT=1 \
  ${PYTHON:-python3} -m unittest discover -s scripts/tests -p 'test_built_out.py'
```

마지막 명령은 예시 데이터로 빌드한 `out/`을 점검하므로 먼저 빌드해야 합니다.

</details>

<details>
<summary><b>내 데이터로 내보내기</b></summary>

`python3 exporter/export_data.py --help`로 입력 경로 인자를 확인합니다. 기본값은 `~/newsletter/...` 예시 경로입니다.
입력이 없으면 경고를 남기고 해당 항목을 비웁니다. `--dry-run`은 파일을 쓰지 않고 건수와 제외 사유만 출력합니다.
입력 형식은 내보내기 코드와 `exporter/tests/`가 설명합니다.

</details>

## 저장소 구조

```text
exporter/     공개 JSON 내보내기(Python 표준 라이브러리만 사용), 공개 기준 rules.json, 테스트
src/          Next.js 화면(App Router, 정적 내보내기)
fixtures/     가상 예시 데이터(가상 기관, .example 도메인, CVE-2099-*)
scripts/      한 번에 빌드, 로컬 미리보기 서버, 빌드 결과 점검
firebase.json 정적 호스팅의 보안 헤더·캐시·주소 이동 설정 예시
```

사이트가 읽는 파일은 다섯 개입니다. 필드 정의는 [`src/lib/types.ts`](src/lib/types.ts), 실제 모양은 [`fixtures/site-data/`](fixtures/site-data)에 있습니다.

| 파일 | 내용 |
|---|---|
| `meta.json` | 생성 시각, 건수, 취약점 출처 목록 |
| `vulns.json` | 취약점 공지, CVSS·EPSS·KEV, AI 분석과 검토 상태 |
| `incidents.json` | 금융권 사고 사건과 사건별 기록 |
| `digests.json` | 보안 데일리 |
| `ai-digests.json` | AI·기술 동향 |

## 운영 사이트와 다른 점

`exporter/rules.json`에서 사람이 확정한 판정 목록과 특정 사건에서 온 값은 비우거나 예시로 바꿨습니다. 코드는 같아도 같은 입력의 결과가 운영 사이트와 다를 수 있습니다.

<details>
<summary><b>항목별 차이</b></summary>

| 항목 | 공개 사본 값 | 달라지는 점 |
|---|---|---|
| `report_judgments`(보고 단위 판정 목록) | 빈 목록 | 사람이 범위·업권을 확정하는 보정이 없다. 낱말 규칙으로 빠진 항목은 내보내기 보고의 `누락 의심`에 남는다 |
| `report_exclusions`(보고 단위 제외 목록) | 빈 목록 | 보고 항목을 골라 빼는 보정이 없다 |
| `incident_key_links`(사건 key 묶음) | 빈 목록 | 다른 key로 기록된 같은 사건을 한 줄기로 묶지 않는다 |
| `republisher_domains.attributions`(전재 기사 원매체 확인 기록) | 빈 목록 | 옮겨 싣는 사이트의 기사는 링크 이름이 없으면 독립 매체로 세지 않고 `원매체 미확인 전재 링크`로 보고에 남는다 |
| `incident_scope.excluded_subjects`(명시 제외 기관) | 가상 기관 3곳(형식 예시) | 실제 제외 기관이 없다. 운영하면 비금융으로 뺄 기관으로 바꾼다 |
| `incident_scope.non_financial_regex`(비금융 표지) | 위 예시 기관 이름만 | 공제·공기업·상품권 같은 비금융 사건이 업권 낱말로 금융 업권에 들 수 있다 |
| `incident_scope.monitor_judgment_from` | `null` | 판정 파일 이상(시작 회차부터 판정 값을 쓰지 못한 회차) 점검이 꺼진다. 판정 값이 있으면 그대로 쓴다 |
| `blocked_domains` | `blocked.example`(예시) | 실제로 막는 도메인이 없다 |
| `ai_security_digest.publish_from` | 없음 | 시작 날짜 제한 없이 최근 30일을 싣는다 |
| 기관 도메인·업권 낱말 | 특정 사건에서 온 값 일부를 뺌 | 해당 출처가 기관 공지로, 해당 낱말이 가상자산 업권으로 잡히지 않는다 |

`incident_scope.domestic_watchlist_names`(271곳)·`domestic_when_named`와 그 밖의 금융회사 이름은 분류용 사전이며 사고 발생 기관 목록이
아니다. 이름이 들어 있거나 빠진 것이 사고 여부를 뜻하지 않는다. 금융회사 감시 목록(`financial-watchlist.json`)은 입력 파일이라 들어 있지
않고, 없으면 기본 규칙만으로 판정한다. 시험은 가상 이름과 시험용 규칙 파일로 같은 동작을 확인한다.

`incident_scope.domestic_watchlist_names`(271곳)·`domestic_when_named`와 그 밖의 금융회사 이름은 분류용 사전이며 **사고 발생 기관 목록이 아닙니다**.
이름이 들어 있거나 빠진 것이 사고 여부를 뜻하지 않습니다. 금융회사 감시 목록(`financial-watchlist.json`)은 입력 파일이라 들어 있지 않고,
없으면 기본 규칙만으로 판정합니다. 시험은 가상 이름과 시험용 규칙 파일로 같은 동작을 확인합니다.

운영 원칙 화면(`src/app/about/page.tsx`)의 작성 절차·검토자·적용 회차 문구와 시작 회차(`src/lib/data.ts`의 `NEWSROOM_SINCE`)도 예시입니다.
실제로 운영하려면 운영 방식에 맞게 고칩니다.

</details>

## 한계

- 수집 파이프라인, 배포·정기 게시·알림 스크립트가 없어 이 저장소만으로 운영 사이트를 재현할 수 없습니다.
- 사이트 주소(`src/lib/seo.ts`의 `SITE_URL`)와 연락처(`src/app/about/page.tsx`)는 코드에 들어 있습니다. 다른 곳에 올리려면 직접 바꿉니다.
- 금융회사 이름 목록과 분류 규칙은 국내 금융권에 맞춰져 있습니다.
- 제공 정보는 참고 자료이며, 최종 판단은 공식 원문을 기준으로 해야 합니다.

## 정정 및 문의

사이트 내용의 오류는 [정정 및 문의](https://securadar.co.kr/about) 절의 안내에 따라, 코드 문제는 [Issues](https://github.com/oneandonlyme/securadar-site/issues)로 알려 주세요.

## 라이선스

코드는 [MIT 라이선스](LICENSE)입니다. SecuRadar 이름과 로고(`public/brand/`, `src/app/icon.svg`, `src/app/favicon.ico`)는 MIT 대상이 아니므로, 코드를 가져다 쓸 때는 자신의 이름과 로고로 바꿔 주세요.
