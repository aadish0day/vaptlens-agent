# Attack Paths (C-PATK)

Views: `src/app/views/attack/`. Entry = internet-facing host with an initial-access finding; target = Tier 1 host.

| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PATK-01 | Entry points and jewels | from the register and findings | counts match; "0" explains what is missing to get a path |
| C-PATK-02 | Make a path exist | set one host internet-facing with a remote-code finding, another Tier 1 | a path appears; isolating the host removes it |
| C-PATK-03 | Path steps | each step | a real finding on that host; ATT&CK id right for that finding |
| C-PATK-04 | Choke point and top fixes | counts | fixing those findings removes the paths claimed |
| C-PATK-05 | Campaign from choke point | create twice | one campaign with exactly those findings; duplicate refused |
| C-PATK-06 | Explain with AI | offline | says why it can't; nothing leaves the machine unmasked |
| C-PATK-07 | Go to Asset Inventory and technique links | click | right page; external links `noopener` |
| C-PATK-08 | Graph access | keyboard, 390 px | a list alternative exists |
| C-PATK-09 | Large data **[hand]** | many hosts | capped list says so; no freeze |
