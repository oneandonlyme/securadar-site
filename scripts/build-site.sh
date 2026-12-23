#!/usr/bin/env bash
# SecuRadar: 내보내기 테스트 → 공개 JSON 내보내기 → 정적 빌드(out/)를 한 번에 실행한다.
# 배포는 하지 않는다.
set -euo pipefail

cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"

echo "[1/3] 내보내기 테스트"
"$PY" -m unittest discover -s exporter/tests -q -b

echo "[2/3] 공개 JSON 내보내기 (파이프라인 데이터 읽기 전용)"
"$PY" exporter/export_data.py

echo "[3/3] 정적 빌드 (타입 검사·lint 포함)"
npm run build

echo "완료: out/ 생성. 로컬 확인은 'npm run serve' 후 http://127.0.0.1:4173"
