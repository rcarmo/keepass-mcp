import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import type { ComponentChildren } from "preact";
import type { EntrySummary } from "../api";
import { FluentSearchIcon, KindFluentIcon } from "./Icons";

export interface TypeaheadSearchProps {
  query: string;
  onQueryChange: (next: string) => void;
  catalog: EntrySummary[];
  groupPaths?: string[];
  tags?: string[];
  selectedUuid: string;
  onSelectEntry: (uuid: string) => void;
  enableDirectTypeToFind?: boolean;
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

export function rankTypeaheadMatches(
  catalog: EntrySummary[],
  rawQuery: string,
  limit = 8
): EntrySummary[] {
  const trimmed = rawQuery.trim().toLowerCase();
  if (!trimmed) return [];

  const tokens = trimmed.split(/\s+/).filter(Boolean);
  const scored: { item: EntrySummary; score: number }[] = [];

  for (const item of catalog) {
    if (item.in_recycle_bin) continue;
    const title = item.title.toLowerCase();
    const path = item.path.toLowerCase();
    const user = (item.username || "").toLowerCase();
    const url = (item.url || "").toLowerCase();
    const itemTags = item.tags || [];
    const tagsJoined = itemTags.join(" ").toLowerCase();

    let total = 0;
    let matchedAll = true;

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
      }

      if (s === 0) {
        matchedAll = false;
        break;
      }
      total += s;
    }

    if (matchedAll) {
      scored.push({ item, score: total });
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

  // Extract trailing token being typed so multi-word queries also get inline completion
  const lastSpaceIdx = rawQuery.lastIndexOf(" ");
  const lastToken = lastSpaceIdx >= 0 ? rawQuery.slice(lastSpaceIdx + 1) : rawQuery;
  if (!lastToken) return "";

  const lowerTok = lastToken.toLowerCase();

  // 1. Hashtag completion (#pr -> #prod)
  if (lowerTok.startsWith("#") && lowerTok.length > 1) {
    const tagPrefix = lowerTok.slice(1);
    for (const t of tags) {
      if (t.toLowerCase().startsWith(tagPrefix) && t.length > tagPrefix.length) {
        return t.slice(tagPrefix.length);
      }
    }
    return "";
  }

  // Build ordered candidate terms from ranked matches first, then folders & tags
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

  // Whole-query prefix check first (e.g. typing "logins/git" -> "hub.com/personal")
  if (lastSpaceIdx < 0) {
    const lowerFull = rawQuery.toLowerCase();
    for (const cand of candidates) {
      if (cand.toLowerCase().startsWith(lowerFull) && cand.length > rawQuery.length) {
        return cand.slice(rawQuery.length);
      }
    }
  }

  // Trailing-token prefix check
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
  catalog,
  groupPaths = [],
  tags = [],
  selectedUuid,
  onSelectEntry,
  enableDirectTypeToFind = true,
}: TypeaheadSearchProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [open, setOpen] = useState(false);
  const [focused, setFocused] = useState(false);
  const [caretAtEnd, setCaretAtEnd] = useState(true);
  const [scrollOffset, setScrollOffset] = useState(0);
  const [activeIndex, setActiveIndex] = useState(0);

  const suggestions = useMemo(
    () => rankTypeaheadMatches(catalog, query, 8),
    [catalog, query]
  );

  const ghostSuffix = useMemo(
    () => computeInlineGhostSuffix(query, suggestions, groupPaths, tags),
    [query, suggestions, groupPaths, tags]
  );

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  const syncInputCaretState = () => {
    const inp = inputRef.current;
    if (!inp) return;
    const atEnd =
      inp.selectionStart === inp.value.length && inp.selectionEnd === inp.value.length;
    setCaretAtEnd(atEnd);
    setScrollOffset(inp.scrollLeft);
  };

  // Global typeahead & shortcut listener (Ctrl/Cmd+K, '/', and direct type-to-find)
  useEffect(() => {
    const onWindowKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
        if (query.trim()) setOpen(true);
        return;
      }

      if (!enableDirectTypeToFind || isEditableElement(document.activeElement)) {
        return;
      }

      if (e.key === "/" && !e.metaKey && !e.ctrlKey && !e.altKey) {
        e.preventDefault();
        inputRef.current?.focus();
        inputRef.current?.select();
        if (query.trim()) setOpen(true);
        return;
      }

      // Printable character typeahead: start typing anywhere in view mode to filter & jump
      if (
        e.key.length === 1 &&
        !e.metaKey &&
        !e.ctrlKey &&
        !e.altKey &&
        e.key !== " "
      ) {
        e.preventDefault();
        const next = query + e.key;
        onQueryChange(next);
        setOpen(true);
        requestAnimationFrame(() => {
          const inp = inputRef.current;
          if (inp) {
            inp.focus();
            inp.setSelectionRange(next.length, next.length);
            syncInputCaretState();
          }
        });
      }
    };

    window.addEventListener("keydown", onWindowKeyDown);
    return () => window.removeEventListener("keydown", onWindowKeyDown);
  }, [enableDirectTypeToFind, query, onQueryChange]);

  // Close popover on outside click
  useEffect(() => {
    const onPointerDown = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    return () => document.removeEventListener("mousedown", onPointerDown);
  }, []);

  const commitSelection = (item: EntrySummary | undefined) => {
    if (!item) return;
    onSelectEntry(item.uuid);
    setOpen(false);
  };

  const acceptInlineGhost = (): boolean => {
    if (!ghostSuffix) return false;
    const completed = query + ghostSuffix;
    onQueryChange(completed);
    setOpen(true);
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
      if (suggestions.length > 0) {
        e.preventDefault();
        setOpen(true);
        const nextIdx = (activeIndex + 1) % suggestions.length;
        setActiveIndex(nextIdx);
        onSelectEntry(suggestions[nextIdx]!.uuid);
      }
    } else if (e.key === "ArrowUp") {
      if (suggestions.length > 0) {
        e.preventDefault();
        setOpen(true);
        const nextIdx = (activeIndex - 1 + suggestions.length) % suggestions.length;
        setActiveIndex(nextIdx);
        onSelectEntry(suggestions[nextIdx]!.uuid);
      }
    } else if (e.key === "Enter") {
      if (suggestions.length > 0) {
        e.preventDefault();
        commitSelection(suggestions[activeIndex] || suggestions[0]);
      }
    } else if (e.key === "Escape") {
      e.preventDefault();
      if (open) {
        setOpen(false);
      } else if (query) {
        onQueryChange("");
      } else {
        inputRef.current?.blur();
      }
    }
  };

  const showPopover = open && query.trim().length > 0;
  const showGhost = Boolean(ghostSuffix) && caretAtEnd && scrollOffset === 0;

  return (
    <div ref={containerRef} class="typeahead-wrap">
      <div class={`typeahead-input-box ${focused ? "focused" : ""}`}>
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
          class="f-input typeahead-input"
          type="text"
          autocomplete="off"
          autocapitalize="off"
          spellcheck={false}
          aria-label="Typeahead find"
          aria-expanded={showPopover}
          aria-autocomplete="both"
          placeholder="Typeahead find… (/ or Ctrl+K)"
          value={query}
          onFocus={() => {
            setFocused(true);
            syncInputCaretState();
            if (query.trim()) setOpen(true);
          }}
          onBlur={() => setFocused(false)}
          onClick={syncInputCaretState}
          onKeyUp={syncInputCaretState}
          onScroll={syncInputCaretState}
          onInput={(e) => {
            const val = (e.target as HTMLInputElement).value;
            onQueryChange(val);
            setOpen(Boolean(val.trim()));
            syncInputCaretState();
          }}
          onKeyDown={handleKeyDown}
        />

        {query ? (
          <button
            type="button"
            class="typeahead-clear-btn"
            title="Clear search (Esc)"
            onClick={() => {
              onQueryChange("");
              setOpen(false);
              inputRef.current?.focus();
            }}
          >
            ✕
          </button>
        ) : (
          <kbd class="typeahead-kbd" title="Press / or Ctrl+K to jump to search">
            /
          </kbd>
        )}
      </div>

      {showPopover && (
        <div class="typeahead-popover" role="listbox">
          {suggestions.length === 0 ? (
            <div class="typeahead-empty">No quick matches for “{query.trim()}”</div>
          ) : (
            suggestions.map((item, idx) => {
              const isActive = idx === activeIndex;
              const isCurrent = item.uuid === selectedUuid;
              return (
                <button
                  key={item.uuid}
                  type="button"
                  role="option"
                  aria-selected={isActive}
                  class={`typeahead-option ${isActive ? "active" : ""} ${isCurrent ? "current" : ""}`}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => commitSelection(item)}
                >
                  <div class="typeahead-option-top">
                    <span class="typeahead-option-title">
                      <KindFluentIcon kind={item.kind} size={14} /> {highlightMatches(item.title, query)}
                    </span>
                    {item.has_otp && <span class="f-badge f-badge-brand">2FA</span>}
                  </div>
                  <div class="typeahead-option-sub mono">
                    {item.username ? (
                      <>
                        {highlightMatches(item.username, query)} ·{" "}
                      </>
                    ) : null}
                    {highlightMatches(item.group_path || "(root)", query)}
                  </div>
                </button>
              );
            })
          )}
          <div class="typeahead-footer">
            <span>⇥ tab complete</span>
            <span>↑↓ preview</span>
            <span>↵ open</span>
          </div>
        </div>
      )}
    </div>
  );
}
