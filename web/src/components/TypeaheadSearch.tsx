import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import type { ComponentChildren } from "preact";
import type { EntrySummary } from "../api";
import { FluentSearchIcon } from "./Icons";

export interface TypeaheadSearchProps {
  query: string;
  onQueryChange: (next: string) => void;
  /** Current ranked results displayed directly in the entry list below */
  results: EntrySummary[];
  catalog: EntrySummary[];
  groupPaths?: string[];
  tags?: string[];
  selectedUuid: string;
  onSelectEntry: (item: EntrySummary) => void;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function highlightMatches(text: string, query: string): ComponentChildren {
  const tokens = query
    .trim()
    .split(/\s+/)
    .map((t) => t.replace(/^#/, ""))
    .filter(Boolean)
    .sort((a, b) => b.length - a.length);
  if (!text || tokens.length === 0) return text;

  const pattern = new RegExp(`(${tokens.map(escapeRegExp).join("|")})`, "gi");
  const parts = text.split(pattern);
  if (parts.length <= 1) return text;

  const lowerTokens = tokens.map((t) => t.toLowerCase());
  return parts.map((part, idx) => {
    const isHit = lowerTokens.some((tok) => tok === part.toLowerCase());
    return isHit ? (
      <mark key={idx} class="f-highlight">
        {part}
      </mark>
    ) : (
      part
    );
  });
}

export function matchesEntryQuery(item: EntrySummary, rawQuery: string): number {
  const trimmed = rawQuery.trim().toLowerCase();
  if (!trimmed) return 1;

  const title = item.title.toLowerCase();
  const path = item.path.toLowerCase();
  const user = (item.username || "").toLowerCase();
  const url = (item.url || "").toLowerCase();
  const itemTags = item.tags || [];
  const tagsJoined = itemTags.join(" ").toLowerCase();
  const customJoined = (item.custom_keys || []).join(" ").toLowerCase();

  const tokens = trimmed.split(/\s+/).filter(Boolean);
  let total = 0;

  for (const rawTok of tokens) {
    const isHashTag = rawTok.startsWith("#") && rawTok.length > 1;
    const tok = isHashTag ? rawTok.slice(1) : rawTok;
    let s = 0;

    if (isHashTag) {
      if (itemTags.some((t) => t.toLowerCase() === tok)) s += 100;
      else if (itemTags.some((t) => t.toLowerCase().startsWith(tok))) s += 70;
    } else {
      if (title === tok) s += 120;
      else if (title.startsWith(tok)) s += 95;
      else if (title.includes(tok)) s += 60;

      if (path.startsWith(tok) || path.includes("/" + tok)) s += 60;
      else if (path.includes(tok)) s += 35;

      if (user.startsWith(tok)) s += 50;
      else if (user.includes(tok)) s += 30;

      if (url.includes(tok)) s += 35;
      if (tagsJoined.includes(tok)) s += 25;
      if (customJoined.includes(tok)) s += 15;
    }

    if (s === 0) return 0;
    total += s;
  }

  return total;
}

export function rankTypeaheadMatches(
  catalog: EntrySummary[],
  rawQuery: string,
  limit = 250
): EntrySummary[] {
  const trimmed = rawQuery.trim();
  if (!trimmed) return [];

  const scored: { item: EntrySummary; score: number }[] = [];
  for (const item of catalog) {
    if (item.in_recycle_bin) continue;
    const score = matchesEntryQuery(item, trimmed);
    if (score > 0) {
      scored.push({ item, score });
    }
  }

  scored.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return a.item.path.localeCompare(b.item.path);
  });

  return scored.slice(0, limit).map((s) => s.item);
}

/**
 * Computes an inline ghost completion suffix for the current search input text
 * (accepted via Tab or ArrowRight), matching titles, paths, folders, domains, usernames, and #tags.
 */
export function computeInlineGhostSuffix(
  rawQuery: string,
  rankedEntries: EntrySummary[],
  groupPaths: string[] = [],
  tags: string[] = []
): string {
  if (!rawQuery || rawQuery.endsWith(" ")) return "";

  const lastSpaceIdx = rawQuery.lastIndexOf(" ");
  const lastToken = lastSpaceIdx >= 0 ? rawQuery.slice(lastSpaceIdx + 1) : rawQuery;
  if (!lastToken) return "";

  const lowerTok = lastToken.toLowerCase();

  if (lowerTok.startsWith("#") && lowerTok.length > 1) {
    const tagPrefix = lowerTok.slice(1);
    for (const t of tags) {
      if (t.toLowerCase().startsWith(tagPrefix) && t.length > tagPrefix.length) {
        return t.slice(tagPrefix.length);
      }
    }
    return "";
  }

  const candidates: string[] = [];
  for (const entry of rankedEntries) {
    candidates.push(entry.title);
    if (entry.path) candidates.push(entry.path);
    if (entry.group_path) {
      candidates.push(entry.group_path);
      for (const seg of entry.group_path.split("/")) {
        if (seg) candidates.push(seg);
      }
    }
    if (entry.username) candidates.push(entry.username);
    if (entry.url) {
      const host = entry.url.replace(/^https?:\/\//i, "").split("/")[0];
      if (host) candidates.push(host);
    }
    for (const t of entry.tags || []) {
      candidates.push(t);
    }
  }
  for (const gp of groupPaths) {
    candidates.push(gp);
  }
  for (const t of tags) {
    candidates.push(t);
  }

  if (lastSpaceIdx < 0) {
    const lowerFull = rawQuery.toLowerCase();
    for (const cand of candidates) {
      if (cand.toLowerCase().startsWith(lowerFull) && cand.length > rawQuery.length) {
        return cand.slice(rawQuery.length);
      }
    }
  }

  for (const cand of candidates) {
    if (cand.toLowerCase().startsWith(lowerTok) && cand.length > lastToken.length) {
      return cand.slice(lastToken.length);
    }
  }

  return "";
}

function isEditableElement(el: Element | null): boolean {
  if (!el) return false;
  const tag = el.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  return (el as HTMLElement).isContentEditable === true;
}

export function TypeaheadSearch({
  query,
  onQueryChange,
  results,
  catalog,
  groupPaths = [],
  tags = [],
  selectedUuid,
  onSelectEntry,
}: TypeaheadSearchProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [caretAtEnd, setCaretAtEnd] = useState(true);
  const [scrollOffset, setScrollOffset] = useState(0);

  const rankedForGhost = useMemo(
    () => (results.length > 0 ? results : rankTypeaheadMatches(catalog, query, 8)),
    [results, catalog, query]
  );

  const ghostSuffix = useMemo(
    () => computeInlineGhostSuffix(query, rankedForGhost, groupPaths, tags),
    [query, rankedForGhost, groupPaths, tags]
  );

  const syncInputCaretState = () => {
    const inp = inputRef.current;
    if (!inp) return;
    const atEnd =
      inp.selectionStart === inp.value.length && inp.selectionEnd === inp.value.length;
    setCaretAtEnd(atEnd);
    setScrollOffset(inp.scrollLeft);
  };

  // Global keyboard shortcuts: '/' (outside inputs) and Ctrl/Cmd+K (anywhere)
  useEffect(() => {
    const onWindowKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
        return;
      }
      if (isEditableElement(document.activeElement)) {
        return;
      }
      if (e.key === "/" && !e.metaKey && !e.ctrlKey && !e.altKey) {
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
      }
    };

    window.addEventListener("keydown", onWindowKeyDown);
    return () => window.removeEventListener("keydown", onWindowKeyDown);
  }, []);

  const acceptInlineGhost = (): boolean => {
    if (!ghostSuffix) return false;
    const completed = query + ghostSuffix;
    onQueryChange(completed);
    requestAnimationFrame(() => {
      const inp = inputRef.current;
      if (inp) {
        inp.setSelectionRange(completed.length, completed.length);
        syncInputCaretState();
      }
    });
    return true;
  };

  const handleKeyDown = (e: KeyboardEvent) => {
    const inp = inputRef.current;
    const isCaretEnd =
      !inp ||
      (inp.selectionStart === inp.value.length && inp.selectionEnd === inp.value.length);

    if (e.key === "Tab" && !e.shiftKey && ghostSuffix && isCaretEnd) {
      e.preventDefault();
      acceptInlineGhost();
      return;
    }

    if (e.key === "ArrowRight" && ghostSuffix && isCaretEnd) {
      e.preventDefault();
      acceptInlineGhost();
      return;
    }

    if (e.key === "ArrowDown") {
      if (results.length > 0) {
        e.preventDefault();
        const curIdx = results.findIndex((r) => r.uuid === selectedUuid);
        const nextIdx = curIdx >= 0 ? (curIdx + 1) % results.length : 0;
        onSelectEntry(results[nextIdx]!);
      }
    } else if (e.key === "ArrowUp") {
      if (results.length > 0) {
        e.preventDefault();
        const curIdx = results.findIndex((r) => r.uuid === selectedUuid);
        const nextIdx =
          curIdx >= 0 ? (curIdx - 1 + results.length) % results.length : results.length - 1;
        onSelectEntry(results[nextIdx]!);
      }
    } else if (e.key === "Enter") {
      if (results.length > 0) {
        e.preventDefault();
        const current = results.find((r) => r.uuid === selectedUuid) || results[0]!;
        onSelectEntry(current);
        inputRef.current?.blur();
      }
    } else if (e.key === "Escape") {
      e.preventDefault();
      if (query) {
        onQueryChange("");
      } else {
        inputRef.current?.blur();
      }
    }
  };

  const showGhost = Boolean(ghostSuffix) && caretAtEnd && scrollOffset === 0;

  return (
    <div class="typeahead-wrap">
      <div class="typeahead-input-box">
        <span class="typeahead-search-icon" aria-hidden="true">
          <FluentSearchIcon size={14} />
        </span>

        {showGhost && (
          <div class="typeahead-ghost-layer" aria-hidden="true">
            <span class="typeahead-ghost-typed">{query}</span>
            <span class="typeahead-ghost-suffix">{ghostSuffix}</span>
          </div>
        )}

        <input
          ref={inputRef}
          class="typeahead-input"
          type="text"
          autocomplete="off"
          autocapitalize="off"
          spellcheck={false}
          aria-label="Typeahead find"
          aria-autocomplete="inline"
          placeholder="Typeahead find… (/ or Ctrl+K)"
          value={query}
          onFocus={syncInputCaretState}
          onClick={syncInputCaretState}
          onKeyUp={syncInputCaretState}
          onScroll={syncInputCaretState}
          onInput={(e) => {
            const val = (e.target as HTMLInputElement).value;
            onQueryChange(val);
            syncInputCaretState();
          }}
          onKeyDown={handleKeyDown}
        />

        {query ? (
          <button
            type="button"
            class="typeahead-clear-btn"
            title="Clear search (Esc)"
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => {
              onQueryChange("");
              inputRef.current?.focus();
            }}
          >
            ✕
          </button>
        ) : (
          <kbd class="typeahead-kbd" title="Press / or Ctrl+K to search">
            /
          </kbd>
        )}
      </div>
    </div>
  );
}
