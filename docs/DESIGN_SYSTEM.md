# KeePass MCP — Fluent 2 Web Design System

This document specifies the visual design system for the embedded `keepass-mcp` Preact Web UI (`web/src/`). It aligns with **[Microsoft Fluent 2 for Web](https://fluent2.microsoft.design/)** and shares the exact token palette, surface discipline, accessibility rules, and anti-clutter principles established in [`rcarmo/ms-durable`](https://github.com/rcarmo/ms-durable).

No CSS framework, web font, external CDN, or icon dependency is used. All rules live in `web/src/styles/fluent.css` and inline `currentColor` SVG symbols/components.

---

## 1. Design Principles & Non-Goals

1. **Single-edge hierarchy (no competing outlines)**: Structural panes are separated by single `1px solid var(--border)` hairlines. Ordinary content inside the inspector sits directly on a single reading column (`max-width: 780px`) with hairline row dividers rather than nested bordered cards inside bordered containers.
2. **Neutral surfaces; reserved brand accent**: Navigation, list rows, hover states, and selected rows use calm neutral fills (`--bg`, `--panel`, `--hover`, `--selected`). Brand blue (`--accent`) is reserved strictly for primary command buttons, links, `:focus-visible` keyboard rings, and active progress meters.
3. **Sentence-case typography**: Headings (`h1`, `h2`, `h3`), navigation group titles (`Views`, `Namespaces`, `Tags`), labels, and buttons use **Sentence case** with semibold (`600`) hierarchy — never ALL-CAPS tracked labels.
4. **Explicit visual exclusions**:
   - **No gradients** (login screen and workspace use flat `--bg` / `--panel` surfaces).
   - **No left accent rails or decorative stripes** on selected rows, callouts, or message bars (`border-left-width: 0` on notices and content blocks).
   - **No pill badges (`999px`) or decorative avatars**; tags and status indicators use `4px` corners or clean inline `12px` muted metadata with status dots that never rely on colour alone.
   - **No decorative drop shadows on ordinary content**; elevation shadows are restricted to floating overlays (the typeahead combobox flyout, `<dialog>`, mobile drawer, and toast).

---

## 2. Colour & Theme Tokens

`:root` defaults to automatic OS `prefers-color-scheme` (`color-scheme: light dark`), with an explicit `System / Light / Dark` override (`:root[data-theme="light" | "dark"]`) in the sidebar footer.

| Token | Dark (`prefers-color-scheme: dark`) | Light (`prefers-color-scheme: light`) | Purpose |
|---|---|---|---|
| `--bg` | `#1f1f1f` | `#ffffff` | Primary canvas, reading pane, and field backgrounds on `--panel` |
| `--panel` | `#292929` | `#f5f5f5` | Navigation sidebar, message bars, code/notes blocks, subtle chips |
| `--raised` | `#333333` | `#ffffff` | Floating overlays (typeahead listbox, `<dialog>`, toast) |
| `--hover` | `#383838` | `#ebebeb` | Hover background for buttons, nav items, and entry rows |
| `--selected` | `#414141` | `#e0e0e0` | Selected `[aria-current="true"]` nav item and entry row |
| `--border` | `#525252` | `#d1d1d1` | `1px` pane dividers, input outlines, `.quiet` buttons, row hairlines |
| `--text` | `#ffffff` | `#242424` | Primary foreground text and active icons |
| `--muted` | `#c2c2c2` | `#616161` | Secondary metadata, labels, placeholders, resting action icons |
| `--accent` | `#75b6e7` | `#0f6cbd` | Primary actions, links, `:focus-visible` outline, TOTP meter |
| `--accent-ink` | `#102331` | `#ffffff` | Accessible foreground ink on `--accent` primary buttons |
| `--danger` | `#ff99a4` | `#b10e1c` | Destructive confirmation text/outline and expired state text |
| `--ok` | `#9ad29a` | `#107c10` | Healthy status dot, active 2FA indicator, clean audit status |
| `--warn` | `#f2c276` | `#835b00` | Expiring-soon TOTP meter (`≤ 5s`) and guideline advisory icon |

---

## 3. Typography & Radii

### 3.1 Font Stacks
- **UI Text**: `14px/20px "Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, BlinkMacSystemFont, sans-serif`
- **Monospace**: `0.84rem/1.5 ui-monospace, "Cascadia Mono", SFMono-Regular, Menlo, Consolas, monospace`

### 3.2 Type Scale
| Element / Role | Size / Line Height | Weight | Notes |
|---|---|---|---|
| Page / Pane Title (`h1`, `h2`) | `16px / 24px` | `600` | Topbar title, sidebar title, sign-in heading |
| Entry Heading (`.entry-heading`) | `20px / 26px` | `600` | Inspector subject title on the reading axis |
| Section Heading (`h3`) | `14px / 20px` | `600` | `Credentials`, `One-time password`, `Custom fields`, `Notes` |
| Body & Controls | `14px / 20px` | `400` (`600` selected) | Inputs, buttons, resting/selected rows, prose |
| Supporting / Metadata | `12px / 16px` | `400` (`600` labels) | Subtitles, paths, counts, section labels, tags |
| TOTP Code (`.otp-digits`) | `24px / 32px` | `600` | Monospace `3+3` grouped token (`551 494`) |

### 3.3 Corner Radii
- **Controls, inputs, buttons, tags, notices**: `4px`
- **Dialogs & floating popovers**: `8px`

---

## 4. Layout & Component Anatomy

### 4.1 Auth Screen (`/login`)
- Full-viewport flat `--bg` container (`display: grid; place-items: center`), zero gradients, zero decorative card frame.
- Compact `360px` form: `<h1>KeePass Vault</h1>`, muted helper sentence, accessible `<label>`, single `1px solid var(--border)` password input (`background: var(--panel)`, `border-radius: 4px`) with `Show/Hide` toggle, and `.primary` submit button.

### 4.2 Workspace Shell
- **Desktop (`> 860px`)**: `grid-template-columns: 240px 300px minmax(0, 1fr)` (`height: 100dvh`).
  - **Sidebar (`aside`, `--panel`)**: Header with vault title + `Lock` icon/text button; scrollable `Views`, `Namespaces` folder tree, and `Tags`; footer with vault format status dot (`KDBX 4.1 · ChaCha20`) and `Appearance` (`System / Light / Dark`) selector.
  - **List Column (`.pane-list`, `--bg`)**: Toolbar (`min-height: 52px` top alignment) housing the **Typeahead Search** field + kind filter + `+ New` button, over a scrollable list of entries.
  - **Main Inspector (`main`, `--bg`)**: `52px` `.topbar` (`border-bottom: 1px solid var(--border)`) displaying the canonical path and contextual `.quiet` / `.primary` actions (`Edit`, `Rotate`, `Delete`), followed by the scrollable `<div class="content">` (`max-width: 780px`) reading column.
- **Mobile (`≤ 860px`)**: Collapses the sidebar into an off-canvas drawer (`aside.open` + `#scrim.open`) toggled from `#menu` in `.topbar`.

### 4.3 Buttons & Inputs
- **Default (`button`)**: Transparent background, `1px solid transparent`, `4px` radius, `--hover` on hover.
- **Quiet (`.quiet`)**: `border-color: var(--border)` for secondary actions (`Reveal`, `Copy`, `Rotate`, `QR code`, `Cancel`).
- **Primary (`.primary`)**: `background: var(--accent); color: var(--accent-ink); border-color: var(--accent)`.
- **Destructive (`.delete-confirm`)**: `color: var(--danger); border-color: currentColor` (clean text + outline, no loud solid red fill).
- **Inputs (`input`, `select`, `textarea`)**: Single `1px solid var(--border)` outline (`4px` radius) with `2px solid var(--accent)` `:focus-visible` / `:focus-within` ring.

### 4.4 Typeahead Search (`<TypeaheadSearch />`)
- Combines **inline ghost completion** (`.typeahead-ghost-layer` rendering the untyped suffix in `--muted` right after the caret, accepted with `Tab` or `→`) directly with the unified middle-column results list (avoiding duplicate stacked popovers).
- Typing searches globally across the vault (boosting matches in the current folder), auto-selects the top match live in the inspector, and supports `/` and `Ctrl/Cmd+K` global focus, `↑`/`↓` row stepping, `Enter`, and `Escape` to clear while keeping the chosen entry open.

### 4.5 Inspector Reading Column & `<OtpQrCode />`
- **Property List (`.prop-list`)**: Grid rows (`150px minmax(0, 1fr) auto`) separated by `1px solid var(--border)` top borders (`first-child` unbordered) — keeping labels, monospace values, and compact `Reveal`/`Copy` actions aligned on one clean axis without nested boxes.
- **TOTP Meter & QR Code**: `8px` `.meter` track (`background: var(--panel); border: 1px solid var(--border); border-radius: 4px`) + `<OtpQrCode />` mounted on a crisp `#ffffff` `4px`-radius pad (`1px solid var(--border)`) so phone cameras scan reliably in both light and dark modes.

---

## 5. Accessibility & System Settings

- **Keyboard Focus**: `:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }` on every interactive element.
- **Forced Colours (`@media (forced-colors: active)`)**: Selected `[aria-current="true"]` items gain `1px solid Highlight`, and `:focus-visible` uses `2px solid Highlight`.
- **Touch Targets (`@media (pointer: coarse)`)**: Interactive controls expand to `min-height: 44px; min-width: 44px`.
- **Reduced Motion (`@media (prefers-reduced-motion: reduce)`)**: Disables drawer and meter transitions.
