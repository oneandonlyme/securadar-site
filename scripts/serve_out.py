#!/usr/bin/env python3
"""out/ 로컬 미리보기 서버. Firebase Hosting의 cleanUrls처럼 /vulns 요청에 vulns.html을 돌려준다.

127.0.0.1에만 묶는다(외부 공개 없음). 사용: python3 scripts/serve_out.py [포트]
"""

from __future__ import annotations

import functools
import http.server
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / 'out'


class CleanUrlHandler(http.server.SimpleHTTPRequestHandler):
  def translate_path(self, path: str) -> str:
    resolved = Path(super().translate_path(path))
    page = resolved.with_name(resolved.name + '.html')
    # /vulns 처럼 같은 이름의 폴더(vulns/)와 파일(vulns.html)이 함께 있으면 파일을 먼저 쓴다.
    if (not resolved.exists() or resolved.is_dir()) and page.is_file():
      return str(page)
    return str(resolved)

  def send_error(self, code, message=None, explain=None):  # 404는 Next가 만든 404.html로 응답
    page = ROOT / '404.html'
    if code == 404 and page.is_file():
      body = page.read_bytes()
      self.send_response(404)
      self.send_header('Content-Type', 'text/html; charset=utf-8')
      self.send_header('Content-Length', str(len(body)))
      self.end_headers()
      self.wfile.write(body)
      return
    super().send_error(code, message, explain)


def main() -> None:
  if not ROOT.is_dir():
    sys.exit('out/ 이 없습니다. 먼저 npm run build 또는 npm run site 를 실행하세요.')
  port = int(sys.argv[1]) if len(sys.argv) > 1 else 4173
  handler = functools.partial(CleanUrlHandler, directory=str(ROOT))
  with http.server.ThreadingHTTPServer(('127.0.0.1', port), handler) as server:
    print(f'http://127.0.0.1:{port} (Ctrl+C로 종료)')
    server.serve_forever()


if __name__ == '__main__':
  main()
