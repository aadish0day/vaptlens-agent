# CASES: engine formulas for the oracle and hand checks (P00 oracle, P04, P05)
Source: `src/lib/engine.ts`, and `server/agents/riskcore.mjs` for `DEFAULT_CVSS`, `parseVector`, `ssvcOf`, `riskModel`, `computeExploitable` and `eolText` (moved there in `0fb79ac` and shared with the server's prioritizer). Re-implement these **independently** in `oracle/`; never import the engine. Every app number gets checked against them.

## Constants
- SLA days: critical 14 · high 30 · medium 90 · low 180 · info 360, kept twice: `SLA_DEFAULTS` (`:40`) seeds the app's SLA settings (`App.tsx`, merged with the policy store) and the Defaults button; `SLA_DAYS` (`src/lib/data.ts`) is the engine's fallback when no `sla` is passed. Two copies can drift apart: **BUG? (Low)** if they ever differ
- `MTTR_TARGET`: critical **15** · high 30 · medium 90 · low 180 · info 360 (`:48`)
  - The critical MTTR target (15) is different from the critical SLA (14). UX check: is the difference explained, or is it a bug?
- `DEFAULT_CVSS`: when a finding has no score — critical 9.5 · high 8 · medium 5.5 · low 3 · info 0
- `sevFromScore`: ≥9 critical · ≥7 high · ≥4 medium · >0 low · 0 info (`:446`)
- Server exception `maxDays`: critical 30 · high 90 · medium 180 · low 365 · info 365

## SLA (`enrichWith`, `:930-958`)
```
ageDays   = max(0, days(slaStart || firstSeen, open ? AS_OF : fixedAt))
clock     = max(0, days(slaStart || firstSeen, fixedAt || AS_OF) - pausedDays)
daysLeft  = slaDays(sev, tier) - clock
if KEV due date && open && (discovered <= kevDue): daysLeft = min(daysLeft, days(AS_OF, kevDue))
breached  = open && !exempt && daysLeft < 0
atRisk    = open && !exempt && 0 <= daysLeft <= 7
```
| ID | Case | Expected |
|---|---|---|
| C-ENG-01 | critical, firstSeen = AS_OF−14 | daysLeft 0 → atRisk, not breached |
| C-ENG-02 | critical, AS_OF−15 | daysLeft −1 → breached |
| C-ENG-03 | the same finding, with an SLA pause covering 5 of those days | daysLeft 4 → not breached. The pause must be honoured in rail, SLA view, Metrics and Report |
| C-ENG-04 | a KEV whose kevDue is earlier than the internal SLA | daysLeft = days to kevDue; `slaSource = "KEV due …"` shows in the UI |
| C-ENG-05 | a KEV discovered **after** kevDue | the KEV override does not apply |
| C-ENG-06 | a reopened finding (`slaStart` set) | age counts from the reopen date, not from firstSeen |
| C-ENG-07 | a finding with an approved exception or FP (exempt) | never breached or atRisk |
| C-ENG-08 | tier-specific SLA matrix (Metrics → SLA matrix) | `slaFor(sev, tier)` overrides the base window |
| C-ENG-09 | AS_OF on Feb 29 / month end / DST day, timezones NY vs Kolkata | `localDay()` is the local date, so the same finding can differ by one day between timezones. Record it. A breach must never flip from an hour of DST |

## Risk (`riskModel`, `riskcore.mjs:165`)
```
if Fixed or (sev=info and !cvss): risk 0
S = (cvss || DEFAULT_CVSS[sev]) / 10
L = max(0.05, epss, kev?1, zeroday?0.6, exploitable?0.35, eol?0.3); validation confirmed → 1; not_reproducible → max(0.02, L*0.4)
A = {1:1, 2:0.75, 3:0.5}[tier] || 0.75; internet → min(1, A+0.15)
risk = min(100, round(100*S*(0.35+0.65L)*(0.55+0.45A) + ransomware 6 + eol 4 + breached 5 + (ageDays>180 ? 3 : 0)))
```
| ID | Case | Expected |
|---|---|---|
| C-ENG-20 | cvss 9.8, KEV, tier 1, internet, ransomware | 100*0.98*1*1 + 6 = 104 → capped at **100** |
| C-ENG-21 | cvss 5.0, nothing else, tier 2 | 100*0.5*(0.35+0.0325)*(0.55+0.3375) = **17** |
| C-ENG-22 | the same as 21, `not_reproducible` | L = max(0.02, 0.02) = 0.02 → **16** |
| C-ENG-23 | risk breakdown shown in Detail | `parts` (severity/likelihood/asset/base/bonus) matches these numbers |
| C-ENG-24 | cvss 5.0, EOL, nothing else, tier 2 (`140a9e2`) | L = max(0.05, EOL 0.3) = 0.3 → 100·0.5·0.545·0.8875 = 24.2, + EOL 4 = **28** (21 before that commit). `parts`: likelihood 0.30, base 24, bonus 4. Checked by running `riskModel` on 2026-12-23 |
| C-ENG-25 | the same as 24, `not_reproducible` | L = max(0.02, 0.3·0.4) = 0.12 → base 19, + 4 = **23** |

## SSVC (`ssvcOf`, `riskcore.mjs:102`)
- **exploitation:**
  - KEV → `active`
  - otherwise validation `confirmed` → `poc`
  - otherwise `not_reproducible` → `none`
  - otherwise exploitable, epss ≥ 0.1 or zero-day → `poc`
  - otherwise `none`
- **automatable:** from the vector (AV:N/PR:N/UI:N). With no vector: text heuristics plus internet exposure; since `140a9e2`, RCE / pre-auth / deserialization text is automatable at any exposure unless it says the attacker must log in or be local (C-ENG-35).
- **impact:** from the vector. With no vector: a regex on RCE / SQLi / takeover…
- **mission:** tier 1 or wellbeing irreversible → high; tier 2 or material → medium; otherwise low.
- **decision:** `SSVC_TREE[exploitation|auto|impact][mission]`

| ID | Case | Expected |
|---|---|---|
| C-ENG-30 | KEV, AV:N/PR:N/UI:N, total impact, tier 1 | **Act** |
| C-ENG-31 | none / no / partial, any tier | **Track** |
| C-ENG-32 | poc / no / total, tier 2 | **Track\*** |
| C-ENG-33 | active / yes / partial, tier 3 | **Attend** |
| C-ENG-34 | Priority quadrants, top fixes and attack paths | consistent with the per-finding SSVC values |
| C-ENG-35 | no vector, tier 2, internal, KEV: "Unauthenticated user can achieve remote code execution" vs "Authenticated Remote Code Execution in admin panel" (`140a9e2`) | expected: unauthenticated → automatable `yes` → **Act**; authenticated → `no` → **Attend**. On 2026-12-23 it's the other way round: unauthenticated → `no`, Attend; authenticated → `yes`, Act. **BUG (Med)**: the exclusion pattern `authenticated user` also matches inside "un**authenticated user**". "Post-auth RCE" and "requires valid credentials" (a word between) aren't excluded either. At internet exposure, "Remote code execution, requires authentication" is still `yes` through the older internet rule (not changed by the fix). **Fixed on 2026-12-23, committed in `0fb79ac` (the rule now sits in `server/agents/riskcore.mjs`):** the pattern now skips "un-/non-/pre-authenticated" and "does not require", and excludes "post-auth" and "requires valid credentials". Self-test `SSVC: no vector: unauthenticated RCE is automatable…` locks it. Re-run expects unauthenticated → Act, authenticated → Attend |

## Hosts (`isPrivate`, `:465`)
| ID | Host | Expected |
|---|---|---|
| C-ENG-40 | `10.1.1.1`, `172.16.0.1`, `172.31.255.255`, `192.168.0.1`, `127.0.0.1`, `169.254.1.1` | private |
| C-ENG-41 | `172.32.0.1`, `8.8.8.8` | public |
| C-ENG-42 | `db01`, `x.corp`, `x.home.arpa` | private (a bare name with no dot counts as private) |
| C-ENG-43 | `fd00::1`, `fe80::1`, `::1` | private. `2001:db8::1` → **public**, even though it's documentation space. Record it |
| C-ENG-44 | `api.prod-corp.com` | public |

## Counts & dedupe
| ID | Case | Expected |
|---|---|---|
| C-ENG-50 | the 7 `test-data` files | the oracle reproduces `175 normalized · 170 unique (5 duplicates)` and explains the header `ACTIVE 164` (Fixed? info? VEX?) |
| C-ENG-51 | the same finding as `.nessus` + Nessus CSV (`PLUGIN_NS`), and as IP / FQDN / container (`crossSourceAliases`) | one canonical finding; the higher CVSS is kept |
| C-ENG-52 | the in-app Self-test (`runSelfTests`, `SELF_TESTS` at `:1493`) | every test passes. List the test names in the phase file |

## Money / ALE (`governance/utils.ts:896` `riskMoneyOf`; Governance → RiskMoney, V-GOV-07)
- **Asset value:** `assetValue` (from policy) defaults to `{1: 5,000,000, 2: 1,000,000, 3: 150,000}`. An unknown tier uses tier 2's value.
- **Probability:** `pr = min(0.95, max(BASE[sev], epss, kev?0.9, zeroday?0.6, exploitable?0.3, validation=confirmed?0.7) × (validation=not_reproducible ? 0.3 : 1))`
  - `BASE`: critical .2, high .1, medium .04, low .01, info 0
- **Loss:** `loss = pr × IMP[sev] × EXPO[exposure]`
  - `IMP`: critical .6, high .35, medium .15, low .05, info 0
  - `EXPO`: internet 1, internal .6, isolated .3; unknown or missing → .6
- **Per-finding ALE** = `loss × value`.
- **Per-host ALE** = `value × (1 − Π(1 − loss))`. This compounds the losses, so **a host's total is less than the sum of its findings' ALEs.**
- **Overall total** = the sum of the per-host ALEs.

| ID | Input | Expected |
|---|---|---|
| C-ENG-60 | critical, KEV, tier 1, internet | pr .9 → loss .54 → **2,700,000** |
| C-ENG-61 | + a second finding on the same host: high, EPSS .05, tier 1, internet | finding ALE **175,000**; host ALE = 5M × (1 − .46 × .965) = **2,780,500** (not 2,875,000) |
| C-ENG-62 | medium, `not_reproducible`, tier 3, isolated | pr .012 → loss .00054 → **81** |
| C-ENG-63 | EPSS .99 (cap) / tier missing / exposure missing / info severity | pr capped at .95 / value 1,000,000 / EXPO .6 / ALE 0 |
| C-ENG-64 | the what-if toggle skips a finding (`skip[key]`) | totals recomputed without it; nothing persisted unless saved |

## Dashboard aggregation (`lib/dash.tsx:204-338`; V-DSH-01)
| ID | Input | Expected (code) |
|---|---|---|
| C-ENG-70 | Average CVSS over CVSS values 9.8, 5.0 and `null` | nulls skipped, rounded to 1 decimal → **7.4** |
| C-ENG-71 | Average / max CVSS where **every** CVSS is null | shows **0**. PRODUCT.md principle 3 says unknown ≠ a value: **BUG? (Low)**; expected "n/a" |
| C-ENG-72 | Distinct findings: "SSL Weak Cipher" + "ssl weak cipher" | **1** (case-insensitive by name) |
| C-ENG-73 | group by CVE: one finding with 3 CVEs + one with none | 3 bars + "No CVE". The bars add up to **more** than the finding count (multi-valued): any "total" label must not be that sum |
| C-ENG-74 | Top N = 5 on 12 groups | 5 bars; the other 7 are **dropped with no "Other" bucket or "+7 more" hint** (UX Low/Med). Top N is ignored for severity and time dimensions |
| C-ENG-75 | split by (colour) a field with more than 6 values | only the **top 6 series** are drawn, so a stacked bar adds up to **less** than its group's total, with no notice. **BUG? (Med: misleading chart)** |
