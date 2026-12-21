import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import type { ComponentChildren } from "preact";
import type { EntrySummary } from "../api";
import { FluentSearchIcon, KindFluentIcon } from "./Icons";

export interface TypeaheadSearchProps {
  query: string;
  onQueryChange: (next: string) => void;
  catalog: EntrySummary[];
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
    const tags = (item.tags || []).join(" ").toLowerCase();

    let total = 0;
    let matchedAll = true;

    for (const tok of tokens) {
      let s = 0;
      if (title === tok) s += 120;
      else if (title.startsWith(tok)) s += 90;
      else if (title.includes(tok)) s += 60;

      if (path.startsWith(tok) || path.includes("/" + tok)) s += 55;
      else if (path.includes(tok)) s += 35;

      if (user.startsWith(tok)) s += 45;
      else if (user.includes(tok)) s += 30;

      if (url.includes(tok)) s += 30;
      if (tags.includes(tok)) s += 25;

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
  selectedUuid,
  onSelectEntry,
  enableDirectTypeToFind = true,
}: TypeaheadSearchProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(0);

  const suggestions = useMemo(
    () => rankTypeaheadMatches(catalog, query, 8),
    [catalog, query]
  );

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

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

  const handleKeyDown = (e: KeyboardEvent) => {
    if (e.key === "ArrowDown") {
      if (suggestions.length > 0) {
        e.preventDefault();
        setOpen(true);
        setActiveIndex((prev) => (prev + 1) % suggestions.length);
      }
    } else if (e.key === "ArrowUp") {
      if (suggestions.length > 0) {
        e.preventDefault();
        setOpen(true);
        setActiveIndex((prev) => (prev - 1 + suggestions.length) % suggestions.length);
      }
    } else if (e.key === "Enter") {
      if (open && suggestions.length > 0) {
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

  return (
    <div ref={containerRef} class="typeahead-wrap">
      <div class="typeahead-input-box">
        <span class="typeahead-search-icon" aria-hidden="true">
          <FluentSearchIcon size={14} />
        </span>
        <input
          ref={inputRef}
          class="f-input typeahead-input"
          type="search"
          aria-label="Typeahead find"
          aria-expanded={showPopover}
          aria-autocomplete="list"
          placeholder="Typeahead find… (/ or Ctrl+K)"
          value={query}
          onFocus={() => {
            if (query.trim()) setOpen(true);
          }}
          onInput={(e) => {
            const val = (e.target as HTMLInputElement).value;
            onQueryChange(val);
            setOpen(Boolean(val.trim()));
          }}
          onKeyDown={handleKeyDown}
        />
        {!query && (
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
            <span>↑↓ navigate</span>
            <span>↵ open</span>
            <span>esc close</span>
          </div>
        </div>
      )}
    </div>
  );
}
