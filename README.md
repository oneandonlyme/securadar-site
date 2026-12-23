# SecuRadar

취약점 공지·금융권 사고 이력·보안 데일리 다이제스트·AI 보안 다이제스트를 보여 주는 한국어 정적 웹사이트의 소스다.
비공개 수집 파이프라인이 만든 결과에서 공개해도 되는 사실값만 골라 JSON으로 내보내고, 그 JSON으로 Next.js 정적 사이트를 만든다.

이 저장소에는 사이트와 내보내기 코드만 있다. 수집 파이프라인, 실제 데이터, 배포·알림 스크립트는 들어 있지 않다.

## 구성

```text
(비공개 수집 파이프라인 결과)
        │  읽기 전용
        ▼
exporter/export_data.py ── 화이트리스트·검증 ──▶ data/*.json ──▶ next build ──▶ out/ (정적 HTML)
        ▲
exporter/rules.json (공개 기준·분류 규칙)
```

| 경로 | 내용 |
|---|---|
| `exporter/export_data.py` | 공개 JSON 내보내기. Python 표준 라이브러리만 쓴다. SQLite는 `mode=ro`로만 연다. 허용한 키(`ALLOWED_KEYS`)만 내보내고, 저장 전에 `validate_public`으로 내부 경로·식별자 같은 값을 걸러 낸다 |
| `exporter/rules.json` | 차단 도메인, 출처 구분, 금융권 사고 공개 범위, 다이제스트 켜기·끄기 같은 규칙 |
| `exporter/tests/` | 내보내기 테스트 |
| `src/` | Next.js(App Router, 정적 내보내기) 화면. 데이터 형식은 `src/lib/types.ts`에 있다 |
| `fixtures/site-data/` | 화면 빌드용 가상 예시 데이터(가상 기관·`.example` 도메인·`CVE-2099-*`) |
| `fixtures/incident-summary/` | 사고 요약 7칸 입력 형식 예시 |
| `scripts/build-site.sh` | 내보내기 테스트 → 내보내기 → 빌드를 한 번에 실행 |
| `scripts/serve_out.py` | `out/`을 로컬에서 보는 작은 서버(127.0.0.1) |
| `scripts/tests/test_built_out.py` | 예시 데이터로 빌드한 `out/`의 화면 내용 점검 |
| `firebase.json` | 정적 호스팅의 보안 헤더·캐시·주소 변경 설정 예시. 배포 스크립트는 들어 있지 않다 |

## 로컬 실행

필요한 것: Node.js 24(`.nvmrc`), Python 3.14 이상(확인한 버전. CI도 3.14로 시험한다).
내보내기는 그보다 낮은 버전에서 필요한 버전을 알리고 바로 멈춘다. 기본 `python3`이 낮으면 `PYTHON=python3.14 npm run test:exporter`처럼
`PYTHON`으로 실행 파일을 지정한다(`npm run export:*`·`test:exporter`·`serve`·`site`가 이 값을 따른다).

```bash
npm ci

# 예시 데이터로 빌드하고 보기
SITE_DATA_DIR="$PWD/fixtures/site-data" npm run build
npm run serve            # http://127.0.0.1:4173

# 검사
npm run test:exporter
SITE_DATA_DIR="$PWD/fixtures/site-data" npm run test:site
npm run lint
npm run typecheck
SITE_DATA_DIR="$PWD/fixtures/site-data" SECURADAR_CHECK_OUT=1 \
  ${PYTHON:-python3} -m unittest discover -s scripts/tests -p 'test_built_out.py'
```

`SITE_DATA_DIR`가 없으면 `data/`를 읽는다. `data/`가 비어 있으면 빈 목록으로 빌드되고, 다이제스트 메뉴는 나타나지 않는다.

내보내기는 입력 경로를 명령행 인자로 받는다(`python3 exporter/export_data.py --help`). 기본값은 `~/newsletter/...` 예시 경로다.
입력이 없으면 경고만 남기고 해당 항목을 비운다. `--dry-run`은 파일을 쓰지 않고 건수와 제외 사유만 출력한다.

## 데이터 형식

사이트는 `SITE_DATA_DIR`의 JSON 파일 다섯 개를 읽는다. 필드 정의는 `src/lib/types.ts`에, 실제 모양은 `fixtures/site-data/`에 있다.

| 파일 | 내용 |
|---|---|
| `meta.json` | 생성 시각, 메뉴별 건수, 취약점 출처 목록 |
| `vulns.json` | 취약점 공지(CVE, CVSS 질적 등급, KEV·EPSS, 원문 링크, AI 분석과 검토 상태) |
| `incidents.json` | 금융권 사고 사건과 사건별 기록(날짜, 출처, 출처 구분, 요약) |
| `digests.json` | 보안 데일리 다이제스트(날짜별 항목, 매체, 원문 링크) |
| `ai-digests.json` | AI 보안 다이제스트(형식은 위와 같다) |

공개 기준:

- 위험도는 FIRST CVSS 질적 등급을 쓰고, 점수가 없으면 `미확인`으로 둔다.
- 원문 링크가 없는 항목은 싣지 않는다.
- 차단 도메인이 섞인 항목은 뺀다.
- 금융권 사고는 당국 원문, 기관 공지, 독립 보도 2건 이상 중 하나가 있어야 싣는다. 보도가 1건뿐이면 `단일 보도` 표시를 붙인다.

## 공개 사본의 규칙 값

`exporter/rules.json`은 운영 규칙에서 사람이 하나씩 확정해 넣는 목록과 특정 사건에서 온 값을 비우거나 예시로 바꾼 것이다.
코드는 같으므로 같은 입력이라도 결과가 다음처럼 달라진다.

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

화면의 운영 원칙(`src/app/about/page.tsx`)에 있는 작성 절차·검토자·적용 회차 문구와 그 시작 회차(`src/lib/data.ts`의 `NEWSROOM_SINCE`)는
예시다. 화면에도 예시라고 적었다. 실제로 운영하면 운영 방식에 맞게 고친다.

## 한계

- 수집 파이프라인이 없어서 이 저장소만으로는 실제 데이터를 만들 수 없다. 입력 형식은 내보내기 코드와 테스트가 설명한다.
- 사이트 주소(`src/lib/seo.ts`의 `SITE_URL`)와 연락처(`src/app/about/page.tsx`)는 코드에 들어 있다. 다른 곳에 올리려면 직접 바꿔야 한다.
- `exporter/rules.json`의 금융회사 이름 목록과 분류 규칙은 국내 금융권에 맞춰져 있다.
- AI 분석과 AI 작성 요약은 사실값과 구분해 표시하지만, 정확성을 보장하지 않는다.
- 배포, 정기 게시, 알림 기능은 들어 있지 않다.

## 라이선스

코드는 MIT 라이선스다([LICENSE](LICENSE)). SecuRadar 이름과 로고(`public/brand/securadar-light.svg`, `public/brand/securadar-dark.svg`,
`src/app/icon.svg`, `src/app/favicon.ico`)는 MIT 대상이 아니다. 이 코드를 가져다 쓸 때는 자신의 이름과 로고로 바꾼다.
