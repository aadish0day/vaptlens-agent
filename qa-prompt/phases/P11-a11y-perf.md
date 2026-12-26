# P11: Accessibility (WCAG 2.2 AA) & performance (T1; CARRY P11 items)
Load: `core.md`. **Cases:** `cases/cli-neo.md` (C-NEO-02/03, C-BRW-07, C-BRW-09), `cases/auth-sessions.md` (C-SES-14/15), `cases/prod-readiness.md` (C-LOAD-04/05), `cases/spec-and-changes.md` §B (C-SPEC-03…08: all 17 themes for contrast, `hc` 7:1, `cvd` + greyscale, focus, 44 px coarse targets, reduced motion), C-CHG-10/13

axe-core can't be injected: CSP blocks it, and it isn't installed. **Don't add dependencies.** Use the toolkit and the accessibility tree instead.

| SC | How to test |
|---|---|
| 1.1.1, 4.1.2 | `__qaControls().unnamed`; icon-only buttons; chart alternatives |
| 1.3.1, 2.4.6 | landmarks (`main`, `nav`); headings `h1` → `h2` → `h3`; form labels (accessibility tree) |
| 1.4.3, 1.4.11 | `__qaContrast()` for every view × theme; borders and focus rings at least 3:1 |
| 1.4.4, 1.4.10 | 200 % zoom; reflow at 320 px (`__qaOverflow`) |
| 1.4.12 | set `lineHeight` 1.5, `letterSpacing` .12em, `wordSpacing` .16em on every element through `el.style` (CSSOM, which CSP allows); nothing may clip |
| 1.4.13 | tooltips and popovers: Esc dismisses them, the pointer can move onto them, and they stay open |
| 2.1.1, 2.1.2, 2.4.3, 2.4.7, 2.4.11 | **CARRY:** a full keyboard-only run of P09 tasks T1–T9: skip links, visible focus, logical order, focus moves to the view's `<h1>` on route change, no traps, focus never hidden behind sticky headers or toasts |
| 2.5.8 | targets at least 24 px (`__qaControls`) |
| 3.3.1, 3.3.2, 3.3.8 | errors are identified; inputs have labels; paste works in password fields |
| 4.1.3 | **CARRY:** `aria-live` on toasts, save status, import progress, and the 409 banner |
| 2.3.3 | `prefers-reduced-motion` on the landing page and the app |
| 1.2.1–1.2.5 | no audio or video in the product: confirm, then mark N/A (the landing WebGL scene isn't media) |
| 1.3.2, 1.3.3 | DOM order = reading order where it matters (the dashboard grid can reorder visually: compare `__qaControls()` order with the screen); no instruction relies on shape, colour or position alone ("the red one", "on the right") |
| 1.3.4 | rotate 390×844 ↔ 844×390 on every view: nothing locked to one orientation |
| 1.3.5 | every name, username, email and password field has the right `autocomplete`. `PasswordInput` defaults to `current-password` (`src/ui/PasswordInput.tsx:49`): check that UsersModal's new/temporary password and MyPasswordModal's new fields say `new-password`, not the default |
| 1.4.1 | C-SPEC-05 (greyscale screenshots); links inside text are distinguishable without colour |
| 1.4.5 | no images of text in the app (charts are SVG/canvas with text alternatives); exported PDFs are covered by N-13 |
| 2.1.4 | single-key shortcuts `1`–`9`, `0`, `/`, `?`: is there a setting to turn them off or remap them, or do they work only when a specific element has focus? If neither: **BUG? (Medium, WCAG A)**: speech-input users trigger them by accident |
| 2.2.1 | idle sign-out has no warning and no way to extend (C-SES-15); toasts with Undo stay long enough or can be paused (sweep card: Toast) |
| 2.2.2 | landing animation (moves > 5 s): a visible pause/stop control, not only `prefers-reduced-motion`; any auto-updating panel (approvals, Monitor) can be paused |
| 2.3.1 | no content flashes more than 3 times a second (landing scene, `matrix`/`neon` themes, loading states) |
| 2.4.1 | skip links ("to main content", "to findings") work and land focus on the target |
| 2.4.2 | `document.title` is `<view> · VAPTLens Agent` on every view (`App.tsx:803`) and unique for pre-auth screens; `PageHead` renders exactly one `h1` per view, matching the title |
| 2.4.4 | link and button text makes sense in context ("Open", "View", "↗" have an accessible name that says what) |
| 2.4.5 | at least two ways to reach each view (rail + palette + shortcut): expected PASS; record |
| 2.5.1, 2.5.2 | attack graph and network topology: any pan/zoom gesture has a single-pointer alternative (buttons); press-and-hold controls (`HoldToConfirm`) cancel when the pointer leaves before release |
| 2.5.3 | label in name: C-CHG-17 (`CopyButton`), C-CHG-18 (`Select`), plus every icon button with visible text |
| 2.5.7 | every drag has a single-pointer, non-drag alternative: Kanban card moves, dashboard widget move **and resize**, Upload drop zone (the picker covers it). Missing alternative: **BUG (Medium, WCAG 2.2 AA)** |
| 3.1.1, 3.1.2 | `<html lang="en">` on `/`, `/app/` (present) and DB Studio's page; text in other languages inside findings is data, N/A |
| 3.2.1, 3.2.2 | focus never changes the view; changing a select (workspace pill, theme, filters) does only what its label says, with no surprise navigation |
| 3.2.3, 3.2.4, 3.2.6 | rail order and labels identical on every view; the same function has the same name and icon everywhere (P09 9.3); help (`?`, Assistant) sits in the same place on every view |
| 3.3.3 | each validation error says how to fix it (P09 9.4 copy rules) |
| 3.3.4 | irreversible actions (delete workspace/user/scan, revoke exception, Clear VEX, Clear feeds, Restore) have a confirmation or Undo |
| 3.3.7 | nothing the user already entered in a flow must be typed again (Engagement modal, Upload presets, Campaign wizard) |

Screen reader: `NOT TESTED` (no screen reader on the host). The accessibility tree is the fallback.

## Performance
- **View switching:** time each switch (N-24 baseline: 675 ms).
- **Page metrics:** `__qaPerf()` for LCP, CLS, long tasks over 50 ms, and JS KB loaded at boot.
- **Lazy loading:** `docx` and `jszip` must load only when exporting. Check the build chunks and the network log.
- **Heap:** before and after a 100k-finding import (N-29).
- **Scrolling:** `VirtualList` with 100k rows.
- **WebGL:** CPU use on `/`.
- **Slow network:** `__qaFault('/', {delayMs: 2000})`.
- **Lighthouse:** `PW-LIMIT`, unless `lighthouse` is installed; then point it at the Chromium Playwright installed (`CHROME_PATH`).

**Exit:** WCAG SC table and perf table written to `phase-11-a11y-perf.md`.
