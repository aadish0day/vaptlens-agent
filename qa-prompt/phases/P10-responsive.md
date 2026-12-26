# P10: Responsive (T2; run-2 tested only 390 and 768)
Load: `core.md`, `ref/screens.md`. **Cases:** `cases/cli-neo.md` (C-BRW-01 Firefox, C-BRW-02 time zone and locale)

## Matrix
- **Widths:** 320, 375, 390, 768, 1024, 1440, 1920. Test mobile and tablet widths in portrait and landscape.
- **Zoom:** 50 % to 300 %.
- **Pages:** `/`, plus `/app/` with all 11 views, Findings, and every modal and drawer.

## Check at each width
- `__qaOverflow()` returns `overflow:false`.
- No overlapping text; no clipped buttons or charts.
- Touch targets are at least 24 px, or 44 px on coarse pointers (N-23).
- Layout behaviour:
  - rail and drawers collapse
  - the grid layout stacks
  - tables scroll
  - bottom sheets work
- WebGL on the mobile landing page runs smoothly.

Screenshot every failure.

**Exit:** a width × view matrix in `phase-10-responsive.md`.
