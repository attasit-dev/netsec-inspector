# Changelog

## 2026-12-18 (2)

- Removed the daily watch (no `alarms` / `notifications` permissions): every check runs only when you click. The old watch list is deleted from storage on update.
- Third-party, SRI and password-form checks now treat Thai second-level domains correctly: `abc.go.th` and `xyz.go.th` are different sites (`regDomain` in `lib.js`).
- Port 80 (NCSA 6.2.8): a failed connection is "unknown", not "pass". With NetSec Host the real TCP result is used.
- Export JSON hides Set-Cookie values, like the shareable report.
- When NetSec Host answers with an error, the extension no longer runs host checks.

## 2026-12-18

- NIST CSF 2.0: each check shows its CSF subcategory, e.g. [PR.DS-02], in the popup and the report; the Security report has a summary table by the 6 CSF functions (GV, ID, PR, DE, RS, RC) with pass / needs-fix / unknown counts. Governance, response and recovery are pointed to Form ค1 because a scan cannot see them.
- Works with NetSec Host 2.0.0 (Rust, one exe, no PowerShell). The status line shows the host engine; an old 1.x host still works and the install page suggests the update.
- Install page (`native.html`): downloads `NetSecHost-Setup.exe` and `NetSecHost-win.zip` from GitHub Releases. The extension no longer bundles the host zip (`host/` removed), so the package contains no program files.
- Removed the "Windows turns off TLS 1.0/1.1" caveat: the new host tests those versions itself.
- Clearer message when a name has no NS records (DNS server health).
- Repository files: README, SECURITY.md, THIRD-PARTY-NOTICES.md, LICENSE (MIT, public repo only), .gitignore.

## 2026-12-17

- NCSA checklist 6.2.8: port 80 and the TCP port scan are separate evidence, so a failed port 80 is no longer hidden by a passing scan.
- NetSec Host support (optional native messaging), NCSA Website Security Standard 2568 checklist with the official items, internal / shareable report modes, DNS/Whois report, Word export.
