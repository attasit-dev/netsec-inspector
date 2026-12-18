# Security

NetSec Inspector is a self-assessment tool for administrators. Use it only on websites, domains and networks you own or are authorized to test (Thai Computer Crime Act, พ.ร.บ.คอมพิวเตอร์).

## What the extension does

- Reads response headers, cookies and the server IP of pages you open (`webRequest`, `cookies`, `<all_urls>`). Data stays in `chrome.storage` on your computer.
- Sends only the domain or IP you check to these public services: Google DNS-over-HTTPS (`dns.google`), RDAP (`rdap.org`), OSV.dev (library name and version), DNSBL zones via DoH, Team Cymru via DoH. No account, analytics or tracking.
- Active checks (exposed-file probe, `security.txt`, TCP ports through NetSec Host) run only after you tick the consent box.
- `nativeMessaging` is optional. It is requested only when you install NetSec Host.

## Reporting a vulnerability

Please open a private security advisory on GitHub (Security tab > Report a vulnerability). Do not post exploit details in public issues.
