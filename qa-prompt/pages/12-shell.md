# Shell, dialogs and account pages (C-PXT)

| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PXT-01 | Rail and number keys | 1–9, 0; typing in a field | correct page; keys ignored while typing |
| C-PXT-02 | Upload | every format, many files, a broken one, the same file twice, a huge one, cancel midway | per-file result; bad file doesn't sink the others; duplicate warned; nothing half-imported |
| C-PXT-03 | Delete a scan | confirm, Undo, reload | numbers return; decisions survive |
| C-PXT-04 | Workspaces | create (blank, duplicate, 200 chars, `<b>`), switch, delete | isolated data; delete asks and names what goes |
| C-PXT-05 | Backup and restore | export, restore to a fresh workspace, tampered file | identical numbers and decisions; tampered refused |
| C-PXT-06 | Inbox | request, approve, reject, approve all, own request | counts right; own request can't be approved and looks so |
| C-PXT-07 | Command palette and `?` | every command | does what it says |
| C-PXT-08 | Users | create, weak password, temp password, disable, delete self, last admin | rules enforced on the server |
| C-PXT-09 | Sign-in | wrong password ×5, lockout, rate limit, idle timeout, sign out, Back | no user list leak; Back shows nothing |
| C-PXT-10 | Audit log | search, verify, export | every change above is there; chain verifies |
| C-PXT-11 | Assistant | offline | says so |
| C-PXT-12 | Unknown address, 403 | `#nope`, auditor on admin page | a page with a way back |
| C-PXT-13 | Help and first-run | new install | checklist steps lead to the right place and tick off |
| C-PXT-14 | DB Studio | only as P09 9.16 | |
