# NetSec Inspector (Chrome Extension, Manifest V3)

เครื่องมือให้ผู้ดูแลระบบประเมินความปลอดภัยเว็บไซต์และระบบเครือข่ายของบริษัทหรือหน่วยงานตัวเอง ทำงานใน Chrome / Edge ทุกฟีเจอร์ใช้ฟรี

## ทำอะไรได้

### 1. แท็บ Security (ตรวจเว็บที่เปิดอยู่)

- **เกรด A–F** จาก header: HTTPS, HSTS (max-age ≥ 180 วัน), CSP (unsafe-inline / unsafe-eval / wildcard), Clickjacking (X-Frame-Options / frame-ancestors), X-Content-Type-Options, Referrer-Policy, Permissions-Policy, การเปิดเผยเวอร์ชัน Server
- **IP / DNS**: IP ที่ browser เชื่อมต่อจริง + A/AAAA, DNSSEC, port 80 redirect, ตรวจจับ CMS / หน้า login / WAF
- **Cookie**: Secure ทุกตัว, HttpOnly เฉพาะ cookie ที่เป็น session/token, SameSite เตือนเฉพาะ None
- **ตรวจในหน้าเว็บ** (`page.js`): CSP ละเอียด, mixed content, SRI, third-party / tracker, ฟอร์มที่ส่งไป http หรือส่งรหัสผ่านไปโดเมนอื่น, CORS
- **CVE ของ JS library** ผ่าน OSV.dev
- **ไฟล์ที่ไม่ควรเปิด + security.txt**: กดเอง และต้องติ๊กยืนยันว่าได้รับอนุญาตก่อน
- **NIST CSF 2.0**: ทุกข้อมีรหัสหมวด เช่น `[PR.DS-02]`
- **ติดตามรายวัน**: แจ้งเตือนเมื่อผลเปลี่ยน (alarms + notifications) และเทียบผลกับ Audit ครั้งก่อน
- **Export JSON**

### 2. แท็บ Network Tools

- **Subnet calculator**: คำนวณในเครื่อง
- **DNS / Whois แบบ MXToolbox**: เลือกประเภทเดียวหรือ ALL
  - DNS record: A, AAAA, CAA (อ่านรายละเอียด), CNAME, DNAME, MX, NAPTR, NS, NSEC3PARAM, PTR, SOA, TLSA, TXT, DNSSEC
  - อีเมล: SPF, DMARC, DKIM (ระบุ selector ได้), BIMI, MTA-STS, TLSRPT, DANE (TLSA ของ MX)
  - IP / เว็บ: ASN / IP block (Team Cymru), Blacklist, HTTP / HTTPS, Whois (RDAP), โดเมนคล้าย (Typosquatting)
  - Blacklist ใช้เฉพาะรายการที่เงื่อนไขอนุญาตชัดเจน: DroneBL, s5h.net, 0SPAM, Tor (dan.me.uk), Bogons (Team Cymru)
- **NetSec Host (ไม่บังคับ)**: เพิ่ม Ping, Traceroute, TLS version / cipher / certificate, SMTP port 25, TCP port (ต้องยืนยันสิทธิ์ก่อน) และสุขภาพ DNS server ดูหัวข้อ NetSec Host ด้านล่าง

### 3. รายงานภาษาไทย

มี 2 รายงาน: **Audit (Security)** และ **DNS / Whois** ทั้งคู่พิมพ์หรือบันทึก PDF ได้ (A4, ขึ้นหน้าใหม่ทุกหัวข้อ, ฝังฟอนต์ Sarabun) และส่งออก Word (.docx) ฟอนต์ TH Sarabun New 16pt

แต่ละรายงานมี 2 ฉบับ เลือกที่ด้านบนรายงาน:

| ฉบับ | เนื้อหา |
|---|---|
| ฉบับส่งต่อ (ค่าเริ่มต้น) | ซ่อนค่า cookie ไม่มีแผนแก้ไข สำหรับส่งผู้บริหารหรือหน่วยงานภายนอก |
| ฉบับภายใน | ค่าเต็ม + แผนแก้ไขเรียงตามความสำคัญ (ตัวอย่าง config nginx / Apache / IIS / Laravel หรือตัวอย่าง zone record + คำสั่ง `dig` ตรวจซ้ำ) มีแถบแดง "ห้ามส่งต่อ" ทุกหน้า |

รายงาน Audit มีเพิ่ม:

- คำแนะนำวิธีแก้ทุกข้อ และช่องลงชื่อผู้ตรวจ
- ตารางสรุปตาม **NIST CSF 2.0** แยก 6 function (GV, ID, PR, DE, RS, RC) นับผ่าน / ต้องแก้ / ไม่ทราบ (การ map เป็นการตีความของผู้พัฒนา ไม่ใช่ของ NIST)
- **มาตรฐานความมั่นคงปลอดภัยเว็บไซต์ สกมช. 2568** (ราชกิจจานุเบกษา 16 ก.ย. 2568 มีผล 16 ก.ย. 2569):
  - แบบ ค1: ข้อมูลหน่วยงาน, ระดับผลกระทบ (CIA), ข้อกำหนด 32 ข้อ + ข้อเสนอแนะ 35 ข้อ และตาราง ค6 ตามแบบประเมินออนไลน์ของ สกมช.
  - ผลตรวจอัตโนมัติเป็นหลักฐานประกอบเท่านั้น ข้อที่ไม่ผ่านจะเลือก "ยังต้องปรับปรุง" ให้ ข้อที่ผ่านต้องให้ผู้ดูแลยืนยันเอง
  - % ความสอดคล้อง = ข้อกำหนดที่ทำแล้ว / ข้อกำหนดที่ต้องทำ (ข้อที่ได้รับยกเว้นไม่นับ)
  - แบบ ค2: แผนปรับปรุง
  - คำตอบบันทึกแยกต่อโดเมนในเครื่อง (`chrome.storage.local`)

## ติดตั้งทดลอง

1. เปิด `chrome://extensions` (หรือ `edge://extensions`) แล้วเปิด **Developer mode**
2. กด **Load unpacked** แล้วเลือกโฟลเดอร์นี้
3. เปิดเว็บที่ต้องการตรวจ แล้ว **reload หน้า 1 ครั้ง** (extension เก็บ header ตอนหน้าโหลด) จากนั้นกดไอคอน

ทดสอบ logic: `node tests/lib.test.mjs`

## NetSec Host (ไม่บังคับ)

Chrome ไม่ให้ extension อ่าน TLS / certificate หรือทำ ping / traceroute / port เอง จึงใช้โปรแกรมเสริมบน Windows แทนการมี server กลาง

- NetSec Host 2.0 เขียนด้วย Rust เป็นไฟล์เดียว ไม่ต้องใช้ PowerShell ติดตั้งเฉพาะผู้ใช้ปัจจุบัน ไม่ต้องใช้สิทธิ์ admin
- ติดตั้ง: Network Tools > "ติดตั้ง / เงื่อนไขการใช้" (`native.html`) แล้วดาวน์โหลด `NetSecHost-Setup.exe` หรือ `NetSecHost-win.zip` จาก [Releases ของ netsec-host](https://github.com/attasit-dev/netsec-host/releases/latest)
- Extension ขอสิทธิ์ `nativeMessaging` ตอนกดใช้เท่านั้น (optional permission)
- ถ้าไม่ติดตั้ง ส่วนอื่นใช้งานได้ตามปกติ
- Source: [attasit-dev/netsec-host](https://github.com/attasit-dev/netsec-host)

## สิทธิ์ที่ขอ (manifest.json)

| สิทธิ์ | ใช้ทำอะไร |
|---|---|
| `webRequest` + `<all_urls>` | อ่าน response header และ IP ของหน้าที่เปิด, เรียก DNS-over-HTTPS / RDAP / OSV.dev |
| `cookies` | ตรวจ flag ของ cookie |
| `storage` | เก็บผลตรวจ, รายการติดตาม, ประวัติ, คำตอบแบบ ค1/ค2 ในเครื่อง |
| `alarms`, `notifications` | ติดตามรายวันและแจ้งเตือน |
| `nativeMessaging` (optional) | คุยกับ NetSec Host |

ไม่มี server ของผู้พัฒนา ผลตรวจเก็บอยู่ในเครื่องผู้ใช้

## ไฟล์

| ไฟล์ | หน้าที่ |
|---|---|
| `manifest.json` | ตั้งค่า extension และสิทธิ์ |
| `background.js` | เก็บ header + IP ของหน้าหลักแต่ละ tab (`chrome.storage.session`), ติดตามรายวัน |
| `lib.js` | ให้คะแนน header, cookie, subnet, SPF / DMARC / CAA, DNSBL, typosquat, NIST CSF mapping (pure function, test ได้) |
| `page.js` | ตรวจในหน้าเว็บ: CSP, mixed content, SRI, third-party, ฟอร์ม, CORS |
| `popup.html` / `popup.js` | หน้าจอ 3 แท็บ: Security, Network Tools, สนับสนุน |
| `report.html` / `report.js` | รายงาน Audit ภาษาไทย (PDF / Word) |
| `lookup.html` / `lookup.js` | รายงาน DNS / Whois ภาษาไทย (PDF / Word) |
| `ncsa-form.js` | แบบ ค1 / ค2 ในรายงาน Audit |
| `ncsa-data.js` | ข้อกำหนด / ข้อเสนอแนะ / ตาราง ค6 ตามแบบประเมินของ สกมช. |
| `native.js` | เรียก NetSec Host ผ่าน native messaging |
| `native.html` / `native-page.js` | หน้าติดตั้ง / เงื่อนไขการใช้ NetSec Host |
| `docx.js` | ส่งออก Word (.docx) โดยไม่ใช้ library ภายนอก |
| `fonts/` | ฟอนต์ Sarabun (SIL OFL 1.1) สำหรับ PDF |
| `icons/`, `images/` | ไอคอน และ QR พร้อมเพย์ |
| `tests/lib.test.mjs` | ทดสอบ `lib.js` |

ประวัติการแก้ไข: [CHANGELOG.md](CHANGELOG.md)

## ยังไม่ได้ทำ

- ตรวจหลายโดเมนพร้อมกัน (multi-domain scan)
- Ping / Traceroute ของ NetSec Host รองรับเฉพาะ IPv4

## สนับสนุน

ทุกฟีเจอร์ใช้ฟรี สนับสนุนได้ผ่านพร้อมเพย์จากแท็บ "สนับสนุน" ใน popup

## ความปลอดภัยและไลเซนส์

- โปรแกรมนี้ทำมาให้ผู้ดูแลระบบตรวจระบบของตัวเองหรือระบบที่ได้รับอนุญาตเท่านั้น ดู [SECURITY.md](SECURITY.md)
- ไลเซนส์: MIT ดู [LICENSE](LICENSE) ส่วนของบุคคลที่สาม: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
- ไม่มีความเกี่ยวข้องกับ สกมช. (NCSA), NIST หรือ Google
