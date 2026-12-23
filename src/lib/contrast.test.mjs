// 위험도 배지 글자색 대비 시험: globals.css 토큰의 글자색이 배지 바탕(-soft) 위에서 WCAG 일반 글자 4.5:1 이상인지 본다.
// 밝은 테마는 `:root {…}`, 어두운 테마는 `:root[data-theme="dark"] {…}`(미디어 쿼리 안 값과 같다) 블록을 읽는다.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

const css = fs.readFileSync(new URL('../app/globals.css', import.meta.url), 'utf-8');

function tokens(selector) {
  const start = css.indexOf(`${selector} {`);
  assert.notEqual(start, -1, `${selector} 블록 없음`);
  const block = css.slice(start, css.indexOf('}', start));
  return Object.fromEntries([...block.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6});/gi)].map((m) => [m[1], m[2]]));
}

const channel = (hex, i) => {
  const c = parseInt(hex.slice(1 + i * 2, 3 + i * 2), 16) / 255;
  return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
};
const luminance = (hex) => 0.2126 * channel(hex, 0) + 0.7152 * channel(hex, 1) + 0.0722 * channel(hex, 2);
const ratio = (a, b) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};

for (const [theme, selector] of [
  ['밝은', ':root'],
  ['어두운', ':root[data-theme="dark"]'],
]) {
  const t = tokens(selector);
  for (const level of ['crit', 'high', 'med', 'low']) {
    test(`${theme} 테마 위험도 ${level} 배지 대비 4.5:1 이상`, () => {
      assert.ok(t[level] && t[`${level}-soft`], `${level} 토큰은 6자리 hex여야 함`);
      const value = ratio(t[level], t[`${level}-soft`]);
      assert.ok(value >= 4.5, `${level} ${t[level]} on ${t[`${level}-soft`]} = ${value.toFixed(2)}`);
    });
  }
}

// 본문 바탕·카드·경계: 모든 화면의 `body` 토큰(--bg·--surface·--sunken·--line)을 :root 값 위에 덮어 읽는다.
function blockTokens(selector) {
  const start = css.search(new RegExp(`^${selector.replace(/[[\]().*"]/g, '\\$&')} \\{`, 'm'));
  assert.notEqual(start, -1, `${selector} 블록 없음`);
  const block = css.slice(start, css.indexOf('}', start));
  return Object.fromEntries([...block.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6});/gi)].map((m) => [m[1], m[2]]));
}
const bodyTheme = (base, selector) => ({ ...tokens(base), ...blockTokens(selector) });

for (const [theme, base, selector] of [
  ['밝은', ':root', 'body'],
  ['어두운', ':root[data-theme="dark"]', ':root[data-theme="dark"] body'],
]) {
  const t = bodyTheme(base, selector);
  test(`${theme} 테마 본문 글자·위험도·AI 색이 캔버스·카드·강조 표면 위에서 4.5:1 이상`, () => {
    for (const fg of ['ink', 'muted', 'accent', 'crit', 'high', 'med', 'low', 'ok', 'ai']) {
      for (const bg of ['bg', 'surface', 'sunken']) {
        const value = ratio(t[fg], t[bg]);
        assert.ok(value >= 4.5, `${fg} ${t[fg]} on ${bg} ${t[bg]} = ${value.toFixed(2)}`);
      }
    }
  });
}

// 공통 머리글(.site-header)은 홈 색을 모든 화면에 쓴다. 메뉴 글자(평상시·hover·현재 메뉴)와 포커스 윤곽 대비를 본다.
function headerTokens(base, headerSelector) {
  const start = css.search(new RegExp(`^\\s*${headerSelector.replace(/[[\]().*"]/g, '\\$&')} \\{`, 'm'));
  assert.notEqual(start, -1, `${headerSelector} 블록 없음`);
  const block = css.slice(start, css.indexOf('}', start));
  return { ...bodyTheme(base, base === ':root' ? 'body' : ':root[data-theme="dark"] body'), ...Object.fromEntries([...block.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6});/gi)].map((m) => [m[1], m[2]])) };
}

for (const [theme, base, selector] of [
  ['밝은', ':root', '.site-header'],
  ['어두운', ':root[data-theme="dark"]', ':root[data-theme="dark"] .site-header'],
]) {
  const t = headerTokens(base, selector);
  test(`${theme} 테마 머리글 글자·hover·현재 메뉴 4.5:1, 포커스 윤곽 3:1 이상`, () => {
    for (const [name, fg, bg, min] of [
      ['메뉴 글자', 'ink', 'surface', 4.5],
      ['hover 메뉴', 'ink', 'sunken', 4.5],
      ['현재 메뉴', 'accent', 'accent-soft', 4.5],
      ['포커스 윤곽', 'accent', 'surface', 3],
      ['hover 위 포커스 윤곽', 'accent', 'sunken', 3],
    ]) {
      const value = ratio(t[fg], t[bg]);
      assert.ok(value >= min, `${name} ${t[fg]} on ${t[bg]} = ${value.toFixed(2)} (< ${min})`);
    }
  });
}

function blockAt(selector) {
  const start = css.search(new RegExp(`^\\s*${selector.replace(/[[\]().*"]/g, '\\$&')} \\{`, 'm'));
  assert.notEqual(start, -1, `${selector} 블록 없음`);
  const block = css.slice(start, css.indexOf('}', start));
  return Object.fromEntries([...block.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6}|transparent);/gi)].map((m) => [m[1], m[2]]));
}

// 하위 공개 화면(.public-page)은 홈 블록의 글자·강조·태그 값을 그대로 공유한다(선택자 목록에 들어 있어야 함).
// 실제 화면 값(본문 body 토큰 + 홈 블록) 위에서 글자·링크·태그 대비를 본다.
const sharedBlocks = {
  '밝은': ['body', 'body:has(.home),\nbody:has(.public-page),\n.site-header', ':root'],
  '어두운': [':root[data-theme="dark"] body', ':root[data-theme="dark"] body:has(.home),\n:root[data-theme="dark"] body:has(.public-page),\n:root[data-theme="dark"] .site-header', ':root[data-theme="dark"]'],
};
for (const [theme, [bodySel, pageSel, base]] of Object.entries(sharedBlocks)) {
  const t = { ...tokens(base), ...blockTokens(bodySel), ...blockAt(pageSel) };
  test(`${theme} 테마 하위 화면 글자·링크·태그 대비 4.5:1 이상`, () => {
    for (const bg of ['bg', 'surface', 'sunken']) {
      for (const fg of ['ink', 'muted', 'accent']) {
        const value = ratio(t[fg], t[bg]);
        assert.ok(value >= 4.5, `${fg} ${t[fg]} on ${bg} ${t[bg]} = ${value.toFixed(2)}`);
      }
    }
    for (const [fg, bg] of [['home-tag-ink', 'home-tag-bg'], ['home-kev-ink', t['home-kev-bg'] === 'transparent' ? 'surface' : 'home-kev-bg'], ['accent', 'accent-soft']]) {
      const value = ratio(t[fg], t[bg]);
      assert.ok(value >= 4.5, `${fg} ${t[fg]} on ${bg} ${t[bg]} = ${value.toFixed(2)}`);
    }
  });
}

// 위험도 채움 배지(--fill-*, 목록 줄)와 심각 배지(--crit-chip-*, 상세 CVE 카드): 글자 4.5:1, 어두운 테마 테두리는 배경(surface)과 구분되는 3:1 이상.
// 어두운 테마 검색 입력 테두리(--field-line)도 카드(surface)·캔버스(bg) 위에서 3:1 이상이어야 한다.
for (const [theme, base, bodySel] of [
  ['밝은', ':root', 'body'],
  ['어두운', ':root[data-theme="dark"]', ':root[data-theme="dark"] body'],
]) {
  const t = bodyTheme(base, bodySel);
  test(`${theme} 테마 위험도 채움·심각 배지 글자 대비 4.5:1 이상`, () => {
    for (const level of ['crit', 'high', 'med', 'low']) {
      const value = ratio(t[`fill-${level}-ink`], t[`fill-${level}-bg`]);
      assert.ok(value >= 4.5, `fill-${level} ${t[`fill-${level}-ink`]} on ${t[`fill-${level}-bg`]} = ${value.toFixed(2)}`);
    }
    // 밝은 테마의 --crit-chip-*는 var(--crit)·var(--crit-soft)라 hex만 읽는 이 시험에 없다(위 crit/crit-soft 시험이 같은 쌍을 본다). 어두운 테마는 값이 반드시 있어야 한다.
    if (theme === '어두운') {
      assert.ok(t['crit-chip-ink'] && t['crit-chip-bg'], '어두운 --crit-chip-* 토큰 없음');
      const value = ratio(t['crit-chip-ink'], t['crit-chip-bg']);
      assert.ok(value >= 4.5, `crit-chip ${value.toFixed(2)}`);
    }
  });
}

test('어두운 테마 채움 테두리·검색 입력 테두리가 바탕 위에서 구분된다(1.5:1·3:1 이상)', () => {
  const t = bodyTheme(':root[data-theme="dark"]', ':root[data-theme="dark"] body');
  for (const level of ['high', 'med', 'low']) {
    const value = ratio(t[`fill-${level}-line`], t.surface);
    assert.ok(value >= 1.5, `fill-${level}-line ${value.toFixed(2)}`);
  }
  for (const bg of ['surface', 'bg']) {
    const value = ratio(t['field-line'], t[bg]);
    assert.ok(value >= 3, `field-line on ${bg} = ${value.toFixed(2)}`);
  }
  assert.equal(tokens(':root')['field-line'], undefined, '밝은 테마는 --field-line 없이 --line으로 폴백');
});

// 시스템 어둠(@media)과 수동 어둠([data-theme="dark"])은 값이 같아야 한다. 한쪽만 고치면 모드마다 화면이 달라진다.
test('시스템 어둠과 수동 어둠의 토큰 블록이 같다', () => {
  const pairs = [
    [':root:not([data-theme="light"])', ':root[data-theme="dark"]'],
    [':root:not([data-theme="light"]) body', ':root[data-theme="dark"] body'],
    [
      ':root:not([data-theme="light"]) body:has(.home),\n  :root:not([data-theme="light"]) body:has(.public-page),\n  :root:not([data-theme="light"]) .site-header',
      ':root[data-theme="dark"] body:has(.home),\n:root[data-theme="dark"] body:has(.public-page),\n:root[data-theme="dark"] .site-header',
    ],
  ];
  for (const [media, explicit] of pairs) {
    assert.deepEqual(blockAt(media), blockAt(explicit), `${explicit} 블록이 @media 블록과 다름`);
  }
});

// AI 분석 태그: 어두운 화면만 보라(--ai 글자·--ai-soft 바탕·#615389 테두리). 시스템 어둠(미디어 쿼리)과 수동 어둠이 같은 값이고 밝은 화면은 일반 태그 색을 쓴다.
test('어두운 화면 AI 분석 태그 보라색·대비 4.5:1 이상, 밝은 화면은 변경 없음', () => {
  const rawBlock = (selector, from = 0) => {
    const start = css.indexOf(selector, from);
    assert.notEqual(start, -1, `${selector} 블록 없음`);
    return css.slice(css.indexOf('{', start), css.indexOf('}', start)).replace(/\s+/g, '');
  };
  const decl = '--home-ai-bg:var(--ai-soft);--home-ai-ink:var(--ai);--home-ai-line:#615389;';
  const media = css.indexOf('@media (prefers-color-scheme: dark)', css.indexOf('body:has(.home),'));
  assert.ok(rawBlock(':root:not([data-theme="light"]) body:has(.home)', media).includes(decl), '시스템 어둠 블록');
  assert.ok(rawBlock(':root[data-theme="dark"] body:has(.home)').includes(decl), '수동 어둠 블록');
  assert.ok(!rawBlock('body:has(.home),\nbody:has(.public-page)').includes('--home-ai-'), '밝은 홈 블록에 AI 태그 변수가 없어야 함');
  assert.match(css.replace(/\s+/g, ''), /\.home-tag-ai\{border-color:var\(--home-ai-line,var\(--home-tag-bg\)\);background:var\(--home-ai-bg,var\(--home-tag-bg\)\);color:var\(--home-ai-ink,var\(--home-tag-ink\)\);\}/, '밝은 화면 폴백이 일반 태그 색');
  assert.match(fs.readFileSync(new URL('../components/ui.tsx', import.meta.url), 'utf-8'), /className="home-tag home-tag-ai">AI 분석</, 'AiTag가 home-tag-ai를 씀');
  const dark = tokens(':root[data-theme="dark"]');
  assert.deepEqual([dark.ai, dark['ai-soft']], ['#dcc9ff', '#342c53']);
  const value = ratio(dark.ai, dark['ai-soft']);
  assert.ok(value >= 4.5, `ai ${dark.ai} on ai-soft ${dark['ai-soft']} = ${value.toFixed(2)}`);
});
