# PhishGuard Design System — Master

Source of truth for all UI work. Derived from `ui-ux-pro-max` (pattern: *Real-Time / Operations*,
style: *Dark Mode (OLED)*, typography: *Developer Mono*) and adapted to a dark-first SOC product.

## 1. Principles

1. **Evidence first.** Every conclusion the UI states must sit next to the evidence that produced it.
2. **Color is a signal, not decoration.** Saturated color is reserved for severity, state and focus.
   Chrome is neutral. If a screen has more than ~10% saturated pixels, something is wrong.
3. **Low cognitive load.** One primary action per view. Dense but scannable. Whitespace groups.
4. **Never color-only.** Severity always carries an icon, a label, or a shape as well as a hue.
5. **Truthful states.** Unavailable ≠ empty ≠ error ≠ loading. Each has its own treatment.

## 2. Color System

**The governing rule: saturated colour means severity, and nothing else.** Brand identity is
carried by ground, type and geometry — not by a coloured button. That is why the primary
action is *inverted* (light on dark) rather than filled with a hue, and why the one
interactive accent sits in violet: it is the only hue outside the entire severity ramp, so
brand colour can never be misread as a threat signal.

Tokens are CSS custom properties on `:root` (dark) and `[data-theme="light"]` (light, structured
for later). Components consume Tailwind semantic classes only — never raw hex.

### Surfaces (dark, default)
A warm neutral ground, deliberately not the blue-tinted slate that makes dark dashboards
interchangeable.

| Token | Value | Use |
|---|---|---|
| `--bg` | `#131211` | app canvas |
| `--surface` | `#1B1917` | panels, cards |
| `--surface-2` | `#23201E` | raised: popovers, table header, inputs |
| `--surface-3` | `#2F2B28` | hover / active rows |
| `--border` | `#2E2A27` | hairlines |
| `--border-strong` | `#443E38` | inputs, focused containers |
| `--fg` | `#F5F2EF` | primary text |
| `--fg-muted` | `#A8A098` | secondary text, labels |
| `--fg-subtle` | `#7C746C` | tertiary, placeholders |

### Brand / interactive
| Token | Value | Use |
|---|---|---|
| `--primary` | `#8B7CF6` | links, active nav, focus ring, selection — **interaction only** |
| primary button | `--fg` on `--bg` | inverted, never a filled hue |

Violet was chosen because it is the one hue with no neighbour in the severity ramp; the
dataviz validator confirms it separates cleanly from every severity colour under
deutan/protan/tritan simulation.

### Severity scale (the semantic core)
| Level | Token | Hue | Bg tint | Meaning |
|---|---|---|---|---|
| Critical | `--sev-critical` | `#F0424F` red | `rgba(240,66,79,.12)` | confirmed high-impact |
| High | `--sev-high` | `#F97316` orange | `rgba(249,115,22,.12)` | strong indicator |
| Medium | `--sev-medium` | `#EAB308` amber | `rgba(234,179,8,.12)` | needs review |
| Low | `--sev-low` | `#38BDF8` sky | `rgba(56,189,248,.12)` | weak indicator |
| Info | `--sev-info` | `#8B94A7` slate | `rgba(139,148,167,.12)` | context only |
| Safe | `--sev-safe` | `#22C55E` green | `rgba(34,197,94,.12)` | passed / benign |

All severity foregrounds are verified ≥ 4.5:1 on `--surface`. Never place severity text on its own
tint at < 4.5:1 — the tint is a *background*, the solid hue is the *text*.

### Classification mapping
`safe → sev-safe`, `suspicious → sev-medium`, `phishing → sev-high`, `malicious → sev-critical`.

## 3. Typography

- **UI / body:** Space Grotesk (400/500/600/700). Chosen for actual character — single-storey
  `g`, wide apertures, slightly condensed caps — while staying credible in an enterprise
  console.
- **Technical values:** JetBrains Mono (400/500/600/700) — IPs, domains, URLs, hashes,
  headers, message-IDs, selectors, raw source. Never for prose.
- **Micro-labels:** panel titles, field labels and eyebrows are mono, uppercase, tracked
  +0.11em. This forensic register is what separates chrome from content at a glance.
- Base 14px in dense chrome (tables, sidebar), 15–16px for reading surfaces. Never below 12px.
- Scale: `11 12 13 14 16 18 20 24 30` px. Line-height 1.5 body, 1.25 headings.
- Numeric columns use `font-variant-numeric: tabular-nums`.
- Headings: 600 weight, tight tracking (`-0.01em`). No oversized hero type — max `text-2xl` in-app.

## 4. Spacing & Layout

- 4px base rhythm; use `4 8 12 16 24 32 48`.
- Sidebar 248px fixed (collapsible to 64px icon rail ≥1280px, drawer < 1024px).
- Top bar 56px, sticky. Content max-width 1600px, page gutter 24px (16px < 768px).
- Card padding 20px; section gap 24px; table row height 44px (touch-safe), 36px in compact mode.
- Radius scale: `3px` inputs/badges, `5px` cards/panels, `8px` dialogs. Sharp on purpose — a
  console, not a consumer card UI.
- Elevation: only two levels — `0 1px 2px rgb(0 0 0/.4)` for cards, `0 12px 32px rgb(0 0 0/.55)`
  for overlays. No glow, no neon, no glass.

## 5. Components

- **Panel**: `bg-surface border border-border rounded-lg`, header row with 13px uppercase
  `tracking-wide text-fg-muted` title + optional right-side actions.
- **Severity badge**: dot + label, tint bg, solid hue text, 1px border of hue at 30% alpha.
- **Risk gauge**: radial arc, score in tabular mono, severity-colored, animated 0→score over 600ms
  (skipped under `prefers-reduced-motion`).
- **Tables**: sticky header on `--surface-2`, zebra off, hover `--surface-3`, focus-visible ring,
  `aria-sort` on sortable headers, row click = navigate (also keyboard-activatable), checkbox column
  for bulk actions. Horizontal scroll container; priority columns collapse below 1024px.
- **Charts (Recharts)**: gridlines `--border` at 60% opacity, no gradients under lines, tooltips on
  `--surface-2` with 1px border, legend always visible and interactive, series colors from the
  severity/classification scale so a chart reads the same as a badge.
- **Buttons**: `primary` (solid blue), `secondary` (surface-2 + border), `ghost`, `danger` (red).
  Height 36px default / 32px small / 44px on touch. Loading = spinner + disabled + label retained.
- **Dialogs**: Radix-less custom with focus trap, `Esc` to close, scrim `rgb(0 0 0/.6)`, labelled by
  its title, returns focus to trigger.
- **Toasts**: bottom-right, `aria-live="polite"`, auto-dismiss 5s, never steal focus.

## 6. State treatments

| State | Treatment |
|---|---|
| Loading | Skeleton blocks matching final layout (never a bare spinner on a page). Charts get a shimmering axis-less block. |
| Empty | Icon + one-line headline + one-line explanation + primary action. Never "No data". |
| Unavailable | Distinct from empty: explains the missing configuration and links to Settings → Integrations. |
| Error | Red-bordered inline panel, states cause + recovery action + Retry button. |
| Analyzing | Stepper with the real pipeline stages, current step pulsing, completed steps checked. |

## 7. Motion

150–200ms `ease-out` for enter, 120ms `ease-in` for exit. Only transform/opacity. Risk score counts
up once. No page-level parallax, no decorative motion. Everything wrapped by
`@media (prefers-reduced-motion: reduce) { animation: none; transition-duration: 1ms }`.

## 8. Accessibility contract

- Focus ring: `2px solid var(--primary)` + `2px` offset, never removed.
- Keyboard: full app operable; skip-link to `#main`; dialogs trap focus; tables navigable.
- Semantics: one `h1` per page, landmark regions, `aria-sort`, `aria-live` for analysis progress
  and toasts, `<label>` on every input.
- Severity conveyed by icon + text + color together.
- Contrast: body ≥ 4.5:1, muted ≥ 4.5:1 on its surface, chart marks ≥ 3:1.
- Respect `prefers-reduced-motion` and browser zoom to 200%.

## 9. Anti-patterns (rejected)

Neon everything · glassmorphism panels · gradient-filled KPI cards · oversized headings · emoji as
icons · decorative animation · fake sparkline noise · color-only severity · pill-shaped everything.
