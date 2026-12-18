# NetSec Inspector (Chrome Extension, Manifest V3)

Chrome extension 2 ส่วนในตัวเดียว:

1. **Security** — กดไอคอนบนเว็บที่เปิดอยู่ ได้เกรด A–F ทันที
   - HTTPS, HSTS (max-age ≥ 180 วัน), CSP (จับ unsafe-inline / unsafe-eval / wildcard), Clickjacking (X-Frame-Options / frame-ancestors), X-Content-Type-Options, Referrer-Policy, Permissions-Policy, การเปิดเผยเวอร์ชัน Server
   - IP ที่ browser เชื่อมต่อจริง + DNS A/AAAA (ผ่าน Google DNS-over-HTTPS)
   - Cookie flags: Secure, HttpOnly, SameSite
   - รายงาน Audit ภาษาไทย (มีคำแนะนำวิธีแก้แต่ละข้อ, ช่องลงชื่อผู้ตรวจ) กดพิมพ์หรือบันทึกเป็น PDF (A4, ขึ้นหน้าใหม่ทุกหัวข้อ) หรือส่งออก Word (.docx) ได้
   - Export JSON
1.1 **ตรวจเพิ่ม (Security tab)** — CSP ละเอียด, mixed content, SRI, third-party/tracker, ฟอร์ม, CORS (page.js), CVE ของ JS library ผ่าน OSV.dev, ตรวจไฟล์ที่ไม่ควรเปิด + security.txt (กดเอง ต้องติ๊กยืนยัน), ติดตามรายวัน (background.js, alarms + notifications), เปรียบเทียบกับ Audit ครั้งก่อน
2. **Network Tools** — Subnet calculator (คำนวณในเครื่อง), DNS / Whois แบบ MXToolbox: DNS record (A, AAAA, CAA, CNAME, DNAME, MX, NAPTR, NS, NSEC3PARAM, PTR, SOA, TLSA, TXT), อีเมล (SPF, DMARC, DKIM, BIMI, MTA-STS, TLSRPT), ASN/IP block (Team Cymru), Blacklist (DroneBL, s5h.net, 0SPAM, Tor จาก dan.me.uk, Bogons จาก Team Cymru), HTTP/HTTPS, Whois ผ่าน RDAP เลือกประเภทเดียวหรือ ALL ได้ Ping/Traceroute/TLS/SMTP/TCP port/DNS health ใช้ได้เมื่อติดตั้ง NetSec Host (ไม่บังคับ ดู `native.html`) ถ้าไม่ติดตั้ง ส่วนอื่นใช้งานได้ตามปกติ

## ติดตั้งทดลอง

1. เปิด `chrome://extensions` แล้วเปิด **Developer mode**
2. กด **Load unpacked** แล้วเลือกโฟลเดอร์นี้
3. เปิดเว็บที่ต้องการตรวจ แล้ว **reload หน้า 1 ครั้ง** (extension เก็บ header ตอนหน้าโหลด) จากนั้นกดไอคอน

ทดสอบ logic: `node tests/lib.test.mjs`

## ไฟล์

| ไฟล์ | หน้าที่ |
|---|---|
| `manifest.json` | สิทธิ์: webRequest, cookies, storage, `<all_urls>` |
| `background.js` | เก็บ response header + IP ของหน้าหลักแต่ละ tab ไว้ใน `chrome.storage.session` |
| `lib.js` | ให้คะแนน header, ตรวจ cookie, คำนวณ subnet (pure function, test ได้) |
| `popup.html` / `popup.js` | หน้าจอ 2 แท็บ |
| `report.html` / `report.js` | รายงาน Audit ภาษาไทย (พิมพ์/PDF) |
| `lookup.html` / `lookup.js` | รายงาน DNS / Whois ภาษาไทย (พิมพ์/PDF) |
| `ncsa-form.js` | แบบ ค1 (ข้อมูลหน่วยงาน, ระดับผลกระทบ, ข้อกำหนด 32 ข้อ + ข้อเสนอแนะ 35 ข้อ หมวด 5-6 ตามแบบประเมินของ สกมช., ข้อมูลอยู่ใน `ncsa-data.js`) และแบบ ค2 แผนปรับปรุง ในรายงาน Audit |
| `docx.js` | ส่งออกรายงานเป็น Word (.docx) A4 ฟอนต์ TH Sarabun New 16pt ไม่ใช้ library ภายนอก |
| `fonts/` | ฟอนต์ Sarabun (SIL OFL 1.1) ฝังในรายงาน PDF ให้หน้าตาเหมือนกันทุกเครื่อง |

## ขึ้น Chrome Web Store

ดู `store/STORE-LISTING.md` (ขั้นตอน, ข้อความหน้า Store, privacy, ภาพ) และ release zip `store/NetSec_Inspector-1.0.0.zip`

## ข้อจำกัดตอนนี้

- Chrome MV3 ไม่ให้ extension อ่าน certificate/TLS version และทำ ping/traceroute/port เองไม่ได้: ใช้โปรแกรมเสริม NetSec Host (ไม่บังคับ, `native.html`, ต้นฉบับใน `../NetSecHost/`) แทน backend
- `<all_urls>` ทำให้ Chrome Web Store รีวิวนานขึ้น ต้องเขียน privacy policy ว่าไม่ส่งข้อมูลออก (ยกเว้น DNS/RDAP query)

## รายได้: Donate

ทุกฟีเจอร์ใช้ฟรี ไม่มี Pro ผู้ใช้สนับสนุนผ่านพร้อมเพย์ G-Wallet (e-Wallet ID 006990367813416) จากแท็บ "สนับสนุน" ใน popup และท้ายรายงาน Audit (ส่วนนี้ไม่แสดงตอนพิมพ์)

- QR: `images/promptpay.png` เป็น PromptPay static QR (EMVCo, tag 29/03 e-Wallet ID, ไม่ระบุจำนวนเงิน) payload `00020101021129390016A00000067701011103150069903678134165802TH53037646304FE9E`
- เปลี่ยนบัญชีรับเงิน: สร้าง QR ใหม่จาก payload ใหม่ (CRC-16/CCITT-FALSE) แล้วแก้เลข ID ใน `popup.html` และ `report.html`
- ข้อควรรู้: ผู้โอนจะเห็นชื่อเจ้าของ G-Wallet (บางส่วน) ในแอปธนาคาร

## ความปลอดภัยและไลเซนส์

- โปรแกรมนี้ทำมาให้ผู้ดูแลระบบตรวจระบบของตัวเองหรือระบบที่ได้รับอนุญาตเท่านั้น ดู [SECURITY.md](SECURITY.md)
- ไลเซนส์: [LICENSE](LICENSE) ส่วนของบุคคลที่สาม: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
- ไม่มีความเกี่ยวข้องกับ สกมช. (NCSA) หรือ Google
