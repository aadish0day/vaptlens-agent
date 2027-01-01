# UI and motion: context and library list (30 Dec 2026)

## The project
VAPTLens: a TYBSc IT college project (review January 2027). Self-hosted, multi-user vulnerability analytics workbench. It does not scan; it imports scanner reports (Nessus, OpenVAS, Burp, ZAP, Acunetix and more). Read CLAUDE.md first.
- `/` = landing page (`src/landing/`: Landing.tsx, scene.ts WebGL/scroll engine, landing.css, fonts). `/app/` = the app.
- Plain CSS with design tokens (`src/styles/tokens.css`). No Tailwind, and the user was advised against adding it. `motion` is already a dependency.
- nginx CSP: `connect-src 'self'`; no CDNs, remote fonts, analytics or outside requests.

## What the user wants
- Features that work fully, with no bugs or data loss, come first; looks second.
- "I don't care how much scan data I put, I don't want the website or the database to lag or crash." Effects must never add lag.
- Better UI, UX and motion, like interior, hirael and magicui (cloned to /tmp/ui-repos; read only, never run).
- Writes simple English: answer in short plain sentences.

## Who is doing what (same working tree, much uncommitted work)
- First Claude (tmux pane 1.2): server, app, database: 64 MB limit, slow opening, then the no-lag rebuild and screen problems (docs/all-gaps.md section 8).
- Landing Claude: `src/landing/` only.
- Never reset, restore, checkout or stash. No commit or push (the repo is public; gap docs and qa-report/ stay local).
- Never touch the vaptlens-agent-* containers or their data; test on throwaway Postgres only.
- App animations (value flash, skeleton swap, hold to confirm, sortable table, expanding search, new items pill, task steps) wait until the lag rebuild is done.

## Libraries found (GitHub, via Scrapy; stars rounded; none tried in this project yet)
Check the licence yourself before copying. Adding a dependency needs a reason; copying an idea into our CSS is preferred.

Fit for the app (later):
- formkit/auto-animate 14k MIT: smooth list and table changes
- barvian/number-flow 8k MIT: animated counts
- motiondivision/motion 38k MIT: already installed
- inokawa/virtua 4k MIT: draw only visible rows (helps lag)
- TanStack/table 29k MIT: sortable, paged tables
- radix-ui/primitives 20k MIT: accessible dialogs, menus, tooltips
- ddoemonn/interior 1k MIT: ~60 micro-interactions using motion

For the landing page:
- DavidHDev/react-bits 56k custom licence: animated text and backgrounds
- magicuidesign/magicui 25k MIT: blur fade, number ticker, animated beam, bento grid, border beam (Tailwind: rewrite styles)
- ibelick/motion-primitives 7k MIT
- imskyleen/animate-ui 6k custom licence
- nolly-studio/cult-ui 8k MIT: cards and hero sections
- MohammadShehadeh/hirael (48 stars) MIT: page templates, ideas only
- greensock/GSAP 33k custom licence: scroll animations

Ideas: birobirobiro/awesome-shadcn-ui, satnaing/shadcn-admin.
