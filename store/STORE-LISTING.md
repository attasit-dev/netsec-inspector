# ขึ้น Chrome Web Store: NetSec Inspector 1.0.0

## สิ่งที่ AP ต้องทำเอง (ตามลำดับ)

1. สมัคร developer ที่ https://chrome.google.com/webstore/devconsole ด้วย Google account ที่จะใช้ขาย จ่ายค่าธรรมเนียม 5 USD ครั้งเดียว และยืนยันอีเมลติดต่อ
2. เปิดลิงก์ privacy policy https://claude.ai/artifact/9KmDaqwSn53hZpjMG2bgiq แล้วกด Share ตั้งเป็น public (ถ้าไม่อยากใช้ลิงก์ claude.ai ให้เอาไฟล์ `store/privacy-policy.html` ไปวางบนเว็บของตัวเอง หรือ GitHub Pages)
3. ใน Developer Dashboard กด **New item** แล้วอัปโหลด `NetSec_Inspector-1.0.0.zip`
4. แท็บ **Store listing**: คัดลอกข้อความจากหัวข้อ "ข้อความหน้า Store" ด้านล่าง ใส่ไอคอน `icons/icon128.png` ภาพหน้าจอ 3 ภาพ และ promo tile ในโฟลเดอร์ `store/`
5. แท็บ **Privacy**: ใส่ข้อความจากหัวข้อ "Privacy practices" ด้านล่าง และ URL privacy policy
6. แท็บ **Distribution**: เลือก Free, Public, ทุกประเทศ (หรือเฉพาะไทยก่อนก็ได้)
7. กด **Submit for review** รีวิวปกติ 1 ถึง 7 วัน อาจนานกว่าเพราะขอสิทธิ์ `<all_urls>` + `webRequest` + `cookies`

อัปเดตครั้งต่อไป: เพิ่ม `version` ใน `manifest.json` (เช่น 1.0.1) zip ใหม่ แล้วอัปโหลดใน Package

## ข้อความหน้า Store

**Name:** NetSec Inspector
**Category:** Developer Tools
**Language:** Thai (เพิ่ม English ได้ในเมนู Localization ภายหลัง)

**Summary (≤132 ตัวอักษร)**
- TH: ตรวจความปลอดภัยเว็บในคลิกเดียว ตามมาตรฐาน สกมช. 2568 รายงาน Audit ภาษาไทย พร้อมเครื่องมือ Subnet, DNS, Whois
- EN: One-click website security grade (HSTS, CSP, cookies, IP/DNS), Thai audit reports, plus subnet, DNS and whois tools.

**Description (TH)**
```
NetSec Inspector ตรวจความปลอดภัยของเว็บที่คุณเปิดอยู่ในคลิกเดียว เหมาะกับผู้ดูแลระบบ นักพัฒนาเว็บ และทีม IT ที่ต้องทำรายงานตรวจสอบ

ตรวจอะไรบ้าง
• HTTPS และ HSTS (max-age)
• Content-Security-Policy (จับ unsafe-inline, unsafe-eval, wildcard)
• ป้องกัน Clickjacking (X-Frame-Options / frame-ancestors)
• X-Content-Type-Options, Referrer-Policy, Permissions-Policy
• การเปิดเผยเวอร์ชันของ Web server
• Cookie flags: Secure, HttpOnly, SameSite
• IP ที่เชื่อมต่อจริง และ DNS A/AAAA

ตรวจตามมาตรฐานเว็บไซต์ สกมช. พ.ศ. 2568 (ผู้พัฒนาไม่ได้เกี่ยวข้องหรือได้รับการรับรองจาก สกมช.)
• DNSSEC, ปิด port 80 / redirect ไป HTTPS
• ตรวจ CMS (WordPress, Joomla, Drupal) การเปิดเผยเวอร์ชัน และหน้า login ผู้ดูแลที่เปิดสาธารณะ
• ตรวจหา WAF (Cloudflare, Akamai, Imperva, F5, FortiWeb ฯลฯ)
• แบบประเมินตนเอง ค1 ครบหมวด 5-6 (ข้อมูลหน่วยงาน, ระดับผลกระทบ, ข้อกำหนดขั้นต่ำตามระดับ) พร้อม % ความสอดคล้อง
• สร้างแผนปรับปรุงแบบ ค2 จากข้อที่ต้องปรับปรุงให้อัตโนมัติ

รายงาน Audit ภาษาไทย
• สรุปเกรดและคะแนน พร้อมคำแนะนำวิธีแก้ทุกข้อ
• มีช่องลงชื่อผู้ตรวจสอบและผู้รับรอง
• พิมพ์หรือบันทึกเป็น PDF ขนาด A4 ส่งออก Word (.docx) และ export JSON ได้

เครื่องมือ Network
• Subnet calculator (network, mask, wildcard, broadcast, จำนวน host)
• ค้นครั้งเดียวได้ทั้ง DNS record 13 ประเภท, SPF/DMARC/DKIM/BIMI/MTA-STS/TLSRPT, ASN, Blacklist, HTTP/HTTPS และ Whois ผ่าน RDAP
• รายงาน DNS / Whois ภาษาไทย เป็น PDF (A4) หรือ Word ได้
• ตรวจหน้าเว็บเพิ่ม: CSP ละเอียด, mixed content, SRI, third-party/tracker, ฟอร์มไม่ปลอดภัย, CORS และช่องโหว่ library (OSV.dev)
• ตรวจไฟล์ที่ไม่ควรเปิด (.env, .git) และ security.txt สำหรับเว็บที่ดูแล
• หาโดเมนคล้าย (เฝ้าระวัง phishing), ติดตามเว็บรายวันพร้อมแจ้งเตือน และเปรียบเทียบผลก่อน/หลังแก้

ความเป็นส่วนตัว
ประมวลผลในเครื่องของคุณ ไม่มี tracking ไม่เก็บค่า cookie และไม่ส่งข้อมูลไปเซิร์ฟเวอร์ของเรา

ใช้ฟรีทุกฟีเจอร์ สนับสนุนผู้พัฒนาได้ผ่านพร้อมเพย์ในแท็บ "สนับสนุน"

วิธีใช้: เปิดเว็บที่ต้องการตรวจ (ถ้าเปิดไว้ก่อนติดตั้งให้กด reload 1 ครั้ง) แล้วกดไอคอน NetSec Inspector
```

**Description (EN)**
```
NetSec Inspector grades the security of the website you have open in one click. Built for system administrators, web developers and IT teams who need audit reports.

Checks
• HTTPS and HSTS (max-age)
• Content-Security-Policy (flags unsafe-inline, unsafe-eval, wildcards)
• Clickjacking protection (X-Frame-Options / frame-ancestors)
• X-Content-Type-Options, Referrer-Policy, Permissions-Policy
• Web server version disclosure
• Cookie flags: Secure, HttpOnly, SameSite
• Connected server IP and DNS A/AAAA

Thai NCSA Website Security Standard 2025 (B.E. 2568) (not affiliated with or endorsed by NCSA)
• DNSSEC, port 80 closed or redirected to HTTPS
• CMS detection (WordPress, Joomla, Drupal), version disclosure and exposed admin login page
• WAF detection (Cloudflare, Akamai, Imperva, F5, FortiWeb and more)
• Full Form C1 self-assessment (sections 5-6, impact level, minimum requirements) with conformance %
• Form C2 remediation plan generated from items that need improvement

Thai-language audit report
• Grade, score and a fix for every failed check
• Signature lines for auditor and approver
• Print or save as A4 PDF, export to Word (.docx) or JSON

Network tools
• Subnet calculator
• One search returns 13 DNS record types, SPF/DMARC/DKIM/BIMI/MTA-STS/TLSRPT, ASN, blacklist, HTTP/HTTPS and Whois via RDAP
• Thai DNS / Whois report as A4 PDF or Word
• Page checks: detailed CSP, mixed content, SRI, third-party/trackers, insecure forms, CORS and library vulnerabilities (OSV.dev)
• Exposed-file check (.env, .git) and security.txt for sites you manage
• Lookalike-domain search, daily watch with notifications, and before/after comparison
• Optional NetSec Host for Windows (no admin): ping, traceroute, TLS/certificate, SMTP STARTTLS, risky TCP ports, DNS server health

All features are free. You can support the developer by PromptPay from the "สนับสนุน" (Support) tab.

Privacy: everything runs on your device. No tracking, cookie values are never read, nothing is sent to our servers.
```

**Graphics (โฟลเดอร์ `store/`)**
- Icon 128x128: `icons/icon128.png`
- Screenshots 1280x800: `screenshot-1-security.png`, `screenshot-2-report.png`, `screenshot-3-tools.png`
- Small promo tile 440x280: `promo-small-440x280.png`

หมายเหตุ: DNS ในภาพหน้าจอเป็นค่าตัวอย่าง (IP จริงของ github.com) เพราะเครื่องที่ถ่ายภาพเข้าถึง dns.google ไม่ได้

## Privacy practices (แท็บ Privacy)

**Single purpose**
```
Inspect the security configuration (HTTP security headers, cookie flags, server IP and DNS) of the website open in the current tab, produce a report, and provide basic network lookup tools (subnet, DNS, whois).
```

**Permission justification**
| Permission | Justification |
|---|---|
| `webRequest` | Read the HTTP response headers and server IP of the main page in each tab to grade its security headers. Requests are observed only, never blocked or modified. |
| `cookies` | Read cookie flags (Secure, HttpOnly, SameSite) of the inspected site to report insecure cookies. Cookie values are not read or stored. |
| `storage` | Keep the latest inspection result per tab in session storage so the popup and report page can show it (cleared when the browser closes), and remember the user's self-assessment checklist answers per domain in local storage. |
| `alarms` | Run the optional daily re-check of sites the user explicitly chose to watch. |
| `notifications` | Tell the user when a watched site's security grade changes or its domain is about to expire. |
| `nativeMessaging` (optional, requested only when the user clicks "Allow" on the NetSec Host page) | Talk to the optional NetSec Host program that the user installs on Windows, to run ping, traceroute, TLS, SMTP, TCP port and DNS server checks that an extension cannot do. Nothing is sent to any server. |
| Host permission `<all_urls>` | The user can inspect any website they visit, so headers and cookies must be readable on any host. When the user opens the popup, the extension also requests the inspected site's own home page, its http:// address and, if a CMS is detected, its standard admin login path, to check the items of the Thai NCSA website security standard.  Only when the user confirms the site is theirs and clicks "check files", it also requests a fixed list of files that must never be public (e.g. /.env, /.git/HEAD) and /.well-known/security.txt. |

**Remote code:** No, I am not using remote code.

**Data usage** (ติ๊ก):
- Web history: **ติ๊ก** (extension อ่าน URL ของหน้าที่เปิด แม้จะไม่ส่งออก Google แนะนำให้ประกาศ)
- อื่น ๆ: ไม่ติ๊ก
- ติ๊กยืนยันทั้ง 3 ข้อ: ไม่ขายข้อมูล, ไม่ใช้นอกเหนือ single purpose, ไม่ใช้เพื่อประเมินเครดิต

**Privacy policy URL:** https://claude.ai/artifact/9KmDaqwSn53hZpjMG2bgiq (ต้องตั้ง Share เป็น public ก่อน)
