'use client';

import { useEffect, useState } from 'react';

type Theme = 'system' | 'light' | 'dark';
const NEXT: Record<Theme, Theme> = { system: 'light', light: 'dark', dark: 'system' };
const LABEL: Record<Theme, string> = { system: '시스템', light: '밝게', dark: '어둡게' };

const ICON = 'size-[1.375rem] fill-none stroke-current stroke-[1.8] [stroke-linecap:round] [stroke-linejoin:round]';

function readStored(): Theme {
  try {
    const value = localStorage.getItem('theme');
    return value === 'light' || value === 'dark' ? value : 'system';
  } catch {
    return 'system';
  }
}

// 테마 선택은 이 브라우저에만 남는 편의 설정이다. 저장이 막혀도 화면은 정상 동작한다.
// 시스템 → 밝게 → 어둡게 → 시스템 순환 아이콘 버튼 하나를 모든 화면이 쓴다.
// 아이콘은 <html data-theme>에 따라 CSS가 고른다(globals.css theme-icon-*). 그래서 첫 화면 전에 적용되는 테마와 항상 같고, 시스템 모드의 OS 변화도 CSS가 따른다.
export default function ThemeToggle() {
  const [theme, setTheme] = useState<Theme>('system');

  useEffect(() => {
    setTheme(readStored());
  }, []);

  function apply(next: Theme) {
    setTheme(next);
    const root = document.documentElement;
    if (next === 'system') delete root.dataset.theme;
    else root.dataset.theme = next;
    try {
      if (next === 'system') localStorage.removeItem('theme');
      else localStorage.setItem('theme', next);
    } catch {
      // 저장 실패는 무시한다.
    }
  }

  const label = `화면 테마: ${LABEL[theme]} (선택 시 ${LABEL[NEXT[theme]]})`;
  return (
    <button
      type="button"
      onClick={() => apply(NEXT[theme])}
      className="grid size-11 place-items-center rounded-md text-ink hover:bg-sunken"
      aria-label={label}
      title={label}
    >
      <svg aria-hidden="true" viewBox="0 0 24 24" className={`theme-icon-system ${ICON}`}>
        <rect x="3" y="4" width="18" height="12" rx="2" />
        <path d="M8 20h8M12 16v4" />
      </svg>
      <svg aria-hidden="true" viewBox="0 0 24 24" className={`theme-icon-light ${ICON}`}>
        <circle cx="12" cy="12" r="4" />
        <path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M19.1 4.9l-1.8 1.8M6.7 17.3l-1.8 1.8" />
      </svg>
      <svg aria-hidden="true" viewBox="0 0 24 24" className={`theme-icon-dark ${ICON}`}>
        <path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5Z" />
      </svg>
    </button>
  );
}
