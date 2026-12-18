# REF: every-control sweep + control test cards

## Sweep (dead-click detector)
Run this for each **role origin × view × state**. States: base, each tab/sub-tab, each drawer/modal open, data vs `r5-ws-empty`, filtered to zero.

1. **Open the state.** Install the toolkit and take a screenshot: `evidence/phase01/<role>-<view>-<state>.png`.
2. **Enumerate.** Run `__qaControls()` and save the result to `controls/<role>-<view>-<state>.json`, then merge it into `inventory.csv`. Two automatic FAILs:
   - `unnamed > 0`: a control has no accessible name.
   - `nonSemanticClickables` is non-empty: keyboard users can't reach those elements.
3. **Classify** every control:
   - SAFE: open, toggle, filter, sort, nav, copy, export
   - MUTATING: save, edit, move, request, approve, assign, import
   - DESTRUCTIVE: delete, clear, remove, revoke, restore, reset, disable, unlock, sign out

   Run them in that order. DESTRUCTIVE controls only in `r5-ws-crawl` or on throwaway entities. Do Sign out last for each origin, because it costs a login.
4. **Click path:** `pre = __qaMark()` → neo `act` by role + name (+ nth) → wait ≤ 3 s to settle → `__qaEffect(pre)`.
5. **Keyboard path:** Tab (or `el.focus()`) to the control, then Enter (buttons, links) or Space (buttons, checkboxes, switches). The effect must match the click path; if it doesn't, FAIL (keyboard).
6. **Effect oracle.** Each of these is a FAIL:
   - **DEAD-CLICK**: `dead === true` on an enabled control.
   - `newErrors` is non-empty.
   - A 4xx/5xx on an action this role is allowed to do.
   - The UI offers an action, but the server answers 403 for this role (UX FAIL; this is run-2's N-22 pattern).
7. **Expected effect** (fill `expected_effect` from the component's code):
   - Export CSV → a download of type `text/csv` whose first line is a header (`await __qaBlobs.at(-1).text()`).
   - Save → `PUT 200`, and the change survives a reload.
   - Copy → `log.clip` holds exactly the text shown on screen.
   - Open modal → `dialog+`, and focus moves inside the modal.
8. **Double-submit.** Click each MUTATING control twice within 100 ms. If that sends more than one mutating request, or creates a duplicate entity or audit entry, FAIL.
9. **Disabled controls** must explain why (title, `aria-describedby`, or visible text). If not, UX FAIL.
10. **Hover** each icon-only control. The tooltip must exist and match its accessible name.
11. **Reset** after each control: Esc → close button → Back → `Ctrl+Z` → otherwise note the leftover state.
12. **Write** the inventory row and the view's file before moving to the next view.

**Gate:**
- Every control needs a verdict in every role column: `PASS | FAIL | HIDDEN | DISABLED-OK | N/A(reason)`.
- End of P01: `NOT REACHED = 0`.

**Static seed:** before you sweep an area, load `ref/controls/<area>.md`. The area files are `dashboard`, `assets`, `sla`, `metrics`, `attack`, `priority`, `remediation`, `network`, `retest`, `report`, `governance`, `findings`, `shell-app` and `shell-components`.
- Use each row's `action` to fill `expected_effect`.
- Use the `gate` column (`restricted=`, `disabled=`, `readOnly=`) for each role's expected verdict:
  - `restricted={!ctx.isAdmin}`: hidden or disabled-with-reason for Lead and Auditor.
  - `restricted={ctx.readOnly}`: hidden or disabled for Auditor.
- Match DOM controls by **label**, not line number.
- **After the sweep:** any seed row never matched in any DOM state is either a crawl state you missed or dead UI. Log which.
- A DOM control with no seed row is fine: the label is dynamic (`{…}`) or the control comes from `src/ui`.

Why this changed: run-2 used a static grep keyed by `file:line`. None of its 371 rows could be matched to the DOM, so all 371 stayed `NOT REACHED`.

`inventory.csv` columns:
`id, view, state, open_steps, control_type, accessible_name, nth, class, expected_effect, expected_api, admin, lead, auditor, temp, evil, anon, bug_id, evidence`

## Control-type test cards
These run on top of the sweep, at least once per distinct component per view.

| Control | Extra checks |
|---|---|
| Button / IconButton | `:focus-visible` ring; hover, active and disabled styles in light **and** dark; a loading state during async work that blocks re-submit; at least 24×24 px (WCAG 2.5.8), at least 44 on touch (N-23) |
| Link | a real `href` (never `#` or `javascript:`); external links use `target=_blank` with `rel` containing `noopener noreferrer`; hash links deep-link and survive F5 |
| Checkbox / Switch / Radio / ToggleButtonGroup | `aria-checked`/`aria-pressed` change; clicking the label toggles; Space toggles; arrow keys work in groups; preferences persist across reload and re-login |
| Select / Combobox | Alt+↓ opens; type-ahead; Esc leaves the value unchanged; the shown value matches the server (B-04: server has 720, UI shows "5 min") |
| Text input / Textarea / SearchInput / PasswordInput | **There is no `maxLength` anywhere in `src/app`**: paste 100 KB, and expect no freeze and a readable 400/413 message. Also check trimming, Enter to submit, emoji and RTL text, the error shown next to the field via `aria-describedby`, input kept after an error, and paste allowed into password fields (3.3.8) |
| NumberInput / Slider | min−1, min, max, max+1, a decimal, a negative, empty, `1e9`, `abc`, pasted text; arrow keys and PageUp step correctly |
| DatePicker / DateRangePicker | Feb 29; end before start; a past `until` date (N-06); far future; typing a date; timezones `America/New_York` vs `Asia/Kolkata` |
| File input / drop zone (Upload, Evidence, Restore, CsvBox) | picker, drag-and-drop and keyboard; wrong type; multiple files; the same file twice; cancel mid-parse; Esc (N-08: native `confirm()`) |
| Tabs (DataDrawer's 6 tabs, sub-tabs) | arrow keys, Home, End; `aria-selected`; each panel labelled by its tab; state kept when switching tabs |
| Accordion | `aria-expanded` toggles; content reachable by keyboard |
| Menu / ContextMenu / SplitButton / Popover | opens with click, Enter and Shift+F10; arrow keys; Esc returns focus to the trigger; clicking outside closes; never clipped by a scroll container |
| Modal / Drawer / BottomSheet | focus trapped inside; Esc closes the top layer only; backdrop click; focus returns to the exact trigger; body scroll locked; `aria-modal`; a labelled title |
| Toast / banner | `aria-live`; never covers the primary action; stays at least 5 s or can be paused; Undo works; never a success toast for an action that failed (N-03) |
| Table / VirtualList | sort every column both ways (CVSS `10.0` must sort above `9.8`; dates sort as dates); filter; select-all and bulk; Show 200 more / Show all; sticky header; 0, 1 and 100k rows; focus kept while scrolling |
| Chart | tooltip values match the oracle; tooltip never clipped; legend toggles; Enter/Space on bars; colour is never the only signal; a text or table alternative exists |
| Drag & drop (Kanban, react-grid-layout) | mouse; a keyboard alternative; drop on an invalid target; Auditor is refused with an explanation; the change persists; exactly one audit entry, and none if the move was refused (N-02) |
| Copy | `log.clip` matches exactly; visible feedback; no hidden data in the copied text |
| Export | blob type, size and filename; open the file; the filename is safe for odd workspace names |
| Destructive confirm (HoldToConfirm, 5 s workspace delete) | a cancel path; Esc cancels; the copy names the object and the consequence; Undo |
| InlineEdit / TagInput / Wizard / QueryBuilder | Enter commits and Esc reverts; blur; duplicate tags; Back/Next keep state; an invalid query is explained |
