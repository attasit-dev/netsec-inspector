# Changelog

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
