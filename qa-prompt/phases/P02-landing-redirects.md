# P02: Landing, links & redirects (T2; CARRY P2-10)
Load: `core.md`, `ref/screens.md` (Landing + Paths sections)

## Links
- Click every nav item, CTA, the `#cover` anchor and every footer link. Record status, target, `target` and `rel`.
- No `href="#"` anywhere.
- External links need `noopener noreferrer`.
- Check the copy for N-21: it says "Sign up", but accounts are created by an admin.

## Manifest
- `/manifest.webmanifest` content type (B-15). `start_url`/`scope` must be `app/`.
- Icons `favicon.svg`, `icon-192.png`, `icon-512.png` and `icon-maskable-512.png`: each 200 with a correct image MIME type.

## Redirects
- `/app` → `/app/` must keep `:8080` (B-05).
- Signed-out `/app/#governance` → sign in → you land back on `#governance`?
- A signed-in user who visits the login or setup screen.
- Back after logout must not show cached data.
- Open-redirect attempts:
  - `?next=https://evil.com`
  - `?redirect=//evil.com`
  - `?return=/\\evil.com`
  - `#//evil.com`

## WebGL scene (CARRY)
- Full scroll; resize mid-scroll; pointer drag/orbit.
- `setPlate` buttons; `setBoard` rows; `copyBtn` (check `log.clip`).
- `prefers-reduced-motion: reduce` must stop the animation.
- Leak check: `/` ↔ `/app/` ×10 with `__qaPerf()` before and after. Canvas count and heap must not grow. 0 console errors.

**Exit:** links/redirects table written to `phase-02-landing.md`.
