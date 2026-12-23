// 금융권 사고 '관련 보도' 카드 덱(후속 보도 형식). 시험: incidentDeck.test.mjs
// 메인 카드(칸 요약) 아래의 다른 기록을 보도 한 건씩 카드로 만든다. 구분과 줄은 쓰는 쪽 데이터(summary·news)로만 정하고
// 모니터 표지('중요'·'후속')나 다른 기록의 칸에서 고르지 않는다.
// 메인 카드 맨 위에 첫 보도의 요약 한 줄, 덱의 후속·제재는 요약 한 줄(summary, 없으면 news 1~3줄)
import type { IncidentEntry } from './types';

// first: 사건의 첫 보도(가장 이른 모니터 기록이고 그 날이 사건 첫 보도일) · follow: 새로 나온 내용(summary·news)이 있는 보도
// same: 새 내용이 없는 보도(매체만) · sanction: 제재·조치 기록
// plain: 지금 문장 카드(news가 null)의 기록. 쓰는 쪽 구분이 없어 '보도'로만 적고 그 기록의 문장을 그대로 보인다
export type DeckKind = 'first' | 'follow' | 'same' | 'sanction' | 'plain';

export interface DeckCard {
  entry: IncidentEntry;
  kind: DeckKind;
  date: string; // 모니터는 회차의 날(reported_on), 기준 데이터는 공지·발생 값 그대로. 모르면 빈 값
  lines: string[]; // 칸 카드에서 보일 줄: 요약 한 줄, 없으면 news, 제재·조치는 그것도 없으면 당국 조치 칸. 지금 문장 카드는 비어 있다
  outlets: number; // 서로 다른 매체 이름 수(한 매체의 기사 여럿은 1곳, 기관·당국 공지는 세지 않는다)
}

// 제재·조치 기록: 사건 key의 domain이 regulation(내보내기 is_sanction과 같은 기준)
export function isSanction(entry: IncidentEntry): boolean {
  return entry.event_key?.startsWith('regulation|') ?? false;
}

export function deckDate(entry: IncidentEntry): string {
  return entry.reported_on ?? entry.announced_at ?? entry.occurred_at ?? '';
}

// overlap: 메인 카드 요약(첫 보도 사실)과 겹치는 기록(그 요약을 낸 기록이나 첫 보도). 줄을 다시 쓰지 않고 배지·매체만 보인다
function card(entry: IncidentEntry, first: boolean, overlap: boolean): DeckCard {
  const date = deckDate(entry);
  const outlets = new Set(entry.sources.filter((s) => s.kind === 'media').map((s) => s.name)).size;
  // 지금 문장 카드(news가 null)의 summary는 보고 문장이라 줄로 쓰지 않는다
  const own = entry.news === null ? [] : entry.summary ? [entry.summary] : entry.news;
  if (isSanction(entry)) {
    const regulator = entry.facts.find((f) => f.label === '당국 조치')?.text.split('\n') ?? [];
    const lines = entry.news === null ? [] : own.length > 0 ? own : regulator;
    return { entry, kind: 'sanction', date, lines, outlets };
  }
  const lines = overlap ? [] : own;
  const kind = first ? 'first' : entry.news === null ? 'plain' : lines.length > 0 ? 'follow' : 'same';
  return { entry, kind, date, lines, outlets };
}

// 가장 이른 모니터 보도(제재·조치는 사건 보도가 아니라 뺀다): 회차 날(reported_on)이 가장 이르고, 같은 날이면 내보내기
// 순서(나머지는 최근이 위)에서 아래 것. 메인은 사고 기록 중 가장 최근 보고라 같은 날이면 뒤로 본다(앞에서부터 <=로 갈아 끼운다)
function earliest(entries: IncidentEntry[]): IncidentEntry | undefined {
  let first: IncidentEntry | undefined;
  for (const e of entries) {
    if (e.origin !== 'monitor' || isSanction(e) || !e.reported_on) continue;
    if (!first || e.reported_on <= (first.reported_on ?? '')) first = e;
  }
  return first;
}

// 메인 카드 '요약' 한 줄을 낸 기록: 칸 카드에서 메인이 기준 데이터 사건 기록이면 그것(첫 보도 사실),
// 아니면 가장 이른 모니터 보도. 그 기록에 요약이 없으면(옮기는 중) 없다: 메인 카드는 메인 기록의 요약을, 덱은 요약 전처럼 보인다.
// 지금 문장 카드도 없다(메인 기록의 문장을 그대로 쓴다)
export function leadEntry(entries: IncidentEntry[]): IncidentEntry | undefined {
  const [main] = entries;
  if (!main || main.news === null) return undefined;
  const lead = main.origin === 'registry' ? main : (earliest(entries) ?? main);
  return lead.summary ? lead : undefined;
}

// 메인 기록(기준 데이터, 없으면 가장 최근 보고)은 메인 카드가 보이므로 덱에서 뺀다(같은 보도가 두 번 보이지 않게).
// 다만 메인 카드 요약이 다른(더 이른) 보도에서 왔으면 메인 기록의 보도도 덱에 둔다(그 보도의 요약 한 줄은 덱에만 보인다).
// 순서는 내보내기 순서(최근이 위) 그대로. 기록이 하나뿐인 사건은 덱이 없다.
// 첫 보도: 가장 이른 모니터 기록의 날이 사건 첫 보도일과 같거나 다음 날일 때만(저녁 첫 보도는 다음 날 아침 회차로 잡힌다).
// 이틀 이상 늦으면(기준 데이터의 첫 보도일이 앞섬 등) 없다
export function buildDeck(entries: IncidentEntry[], firstReported: string | null): DeckCard[] {
  const first = earliest(entries);
  const late = (day: string) => (Date.parse(day) - Date.parse(firstReported ?? '')) / 86_400_000;
  const isFirst = (e: IncidentEntry) => e === first && [0, 1].includes(late(e.reported_on ?? ''));
  const lead = leadEntry(entries);
  const shown = lead !== undefined; // 메인 카드에 요약을 낸 기록의 한 줄이 보임
  const rest = shown && lead !== entries[0] ? entries : entries.slice(1);
  return rest.map((e) => card(e, isFirst(e), shown && (e === lead || isFirst(e))));
}
