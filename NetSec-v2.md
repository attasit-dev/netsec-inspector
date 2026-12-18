# NetSec Inspector v2 (เวอร์ชันล่าสุด)

โฟลเดอร์: `C:\Users\attasit\Desktop\code\ChromeExtension\NetSec-v2`
สถานะ: **เวอร์ชันที่ใช้ต่อและส่ง Chrome Web Store** (manifest 1.0.0, zip ใน store/)
วันที่: 17 ธันวาคม 2569

## เปลี่ยนจาก v1
- ตัดแหล่งข้อมูลที่เสี่ยงละเมิดเงื่อนไขการใช้ออก: Blacklist เหลือ DroneBL และ s5h.net (ทั้งสองอนุญาตใช้ฟรี รวมเชิงพาณิชย์)
- เพิ่ม Blacklist ที่เงื่อนไขอนุญาตใช้ฟรี ไม่ต้องมี key: 0SPAM, Tor / Tor exit (dan.me.uk), Bogons (Team Cymru) รวมเป็น 6 แห่ง
- ตัด Spamhaus, Barracuda, UCEPROTECT, SpamCop, PSBL
- Store listing เพิ่มข้อความว่าไม่ได้เกี่ยวข้องหรือได้รับการรับรองจาก สกมช.
- privacy policy อัปเดตรายชื่อบริการภายนอก
- รายงาน Security ซ่อนค่า cookie (session/token) ในภาคผนวก Response Headers
- รายงาน Security มี 2 ฉบับ (เลือกที่หัวรายงาน): ฉบับส่งต่อ ซ่อนค่า cookie/session และไม่มีแผนแก้ไข ส่วนฉบับภายใน แสดงค่าเต็ม มีภาคผนวกแผนการแก้ไขเรียงตามความสำคัญ (สูง/กลาง/ต่ำ) พร้อมตัวอย่าง config nginx/Apache/IIS/Laravel และคำสั่งตรวจหลังแก้ ทุกหน้า PDF มีป้าย "ฉบับภายใน ห้ามส่งต่อ"
- รายงาน DNS / Whois มี 2 ฉบับเช่นกัน ฉบับภายในมีหัวข้อ "สิ่งที่ต้องแก้ไข" เรียงตามความสำคัญ พร้อมตัวอย่าง record (SPF, DMARC, DKIM, CAA, MTA-STS, TLSRPT, DNSSEC, blacklist, อายุโดเมน) และคำสั่ง dig ตรวจหลังแก้
- เพิ่มตรวจ DNSSEC ในการค้น DNS
- ตรวจเพิ่มจากคำแนะนำ (17 ธ.ค. 2569): CSP แบบละเอียด, mixed content, SRI, third-party script/tracker, ฟอร์มที่ส่งไป http หรือส่งรหัสผ่านข้ามโดเมน, CORS, ช่องโหว่ของ JS library (OSV.dev), ตรวจไฟล์ที่ไม่ควรเปิด (.env, .git, phpinfo, backup, directory listing) + security.txt (ต้องติ๊กยืนยันว่าเป็นเว็บที่ดูแล), โดเมนคล้าย (typosquatting), CAA แบบละเอียด, DANE (TLSA ของ MX), ติดตามเว็บรายวันพร้อมแจ้งเตือน (เกรดเปลี่ยน/โดเมนใกล้หมดอายุ), เปรียบเทียบกับการตรวจครั้งก่อนในรายงาน
- รายงาน Security เพิ่มหัวข้อ 6-9 (ตรวจหน้าเว็บ, ช่องโหว่ library, ไฟล์ที่ไม่ควรเปิด, เปรียบเทียบ) ฉบับส่งต่อแสดงเฉพาะสรุปไฟล์ที่เปิดหลุด ฉบับภายในแสดงรายละเอียดและแผนแก้ไข
- ข้ามไว้: NVD (เปิดหน้าเงื่อนไขไม่ได้), TLS version/cipher, cert หมดอายุ, port scan, ping/traceroute (ต้องมี server)
- Subdomain จาก crt.sh: ไม่ใส่ใน v2 เพราะไม่มีเงื่อนไขการใช้ที่ชัด (มีใน Full-person)
- รายงาน DNS / Whois รวมผล Blacklist ที่ไม่พบเป็นแถวเดียวต่อ IP และเตือนเมื่อ IP เป็นของ CDN/WAF

## บริการภายนอกที่ใช้ (ตรวจเงื่อนไขแล้ว 17 ธ.ค. 2569)
| แหล่ง | ใช้ทำอะไร | เงื่อนไข |
|---|---|---|
| Google Public DNS (dns.google) | DNS, DNSSEC | บริการสาธารณะ ตาม Google APIs Terms |
| rdap.org | Whois | ฟรี จำกัด 10 ครั้ง/10 วินาที |
| Team Cymru | ASN / IP block | ฟรี ไม่ต้องลงทะเบียน |
| DroneBL, s5h.net | Blacklist | ฟรี รวมเชิงพาณิชย์ |
| 0SPAM (bl.0spam.org) | Blacklist | ฟรี ไม่ต้องมี key จำกัด 1,000 ครั้ง/วินาที |
| dan.me.uk (Tor) | รายชื่อ Tor node | ฟรี ไม่จำกัดจำนวน |
| Team Cymru Bogons | IP ที่ยังไม่ได้จัดสรร | ฟรี (Team Cymru) |
| OSV.dev | ช่องโหว่ JS library | API ฟรี ไม่จำกัด ข้อมูล GitHub Advisory (CC-BY 4.0) แสดงที่มาในรายงาน |
| ฟอนต์ Sarabun | รายงาน PDF | OFL |

## ฟีเจอร์

**แท็บ Security (เว็บที่เปิดอยู่)**
- เกรดความปลอดภัย A-F จาก HTTP security headers (HSTS, CSP, X-Frame-Options ฯลฯ) พร้อมคำแนะนำแก้ไขภาษาไทย
- ตรวจ Cookie flags (Secure, HttpOnly, SameSite)
- IP ที่เชื่อมต่อจริง และ DNS A/AAAA
- ตรวจตามมาตรฐานเว็บไซต์ สกมช. 2568: HTTPS, port 80, DNSSEC, CMS/เวอร์ชัน, หน้า login ผู้ดูแล, Keep-Alive, WAF
- ปุ่มรายงาน Audit ภาษาไทย และส่งออก JSON

**รายงาน Audit (report.html)**
- A4 แต่ละหัวข้อขึ้นหน้าใหม่ พิมพ์เป็น PDF หรือส่งออก Word (.docx) ฟอนต์ TH Sarabun New 16pt
- แบบฟอร์ม ค1 (ส่วนที่ 1-3) และ ค2 ของ สกมช. กรอกในหน้ารายงานได้ บันทึกแยกตามโดเมน
  - รายการตรวจ = ข้อความทางการ 32 ข้อกำหนด + 35 ข้อเสนอแนะ และข้อยกเว้นตาราง ค6 ตามแบบประเมินออนไลน์ของ สกมช. (`ncsa-data.js`, ประกาศหน่วยงานรัฐไม่มีลิขสิทธิ์ตาม พ.ร.บ.ลิขสิทธิ์ ม.7)
  - ข้อที่ได้รับยกเว้นแสดงพร้อมป้าย "ได้รับการยกเว้น (ค6) · กรอกได้" ไม่นับคะแนน; % ความสอดคล้อง = ข้อกำหนดที่ดำเนินการแล้ว / ข้อกำหนดที่ต้องทำ
  - ส่วนที่ 1 ครบตามแบบ สกมช. (ชื่อเว็บไซต์, ให้บริการด้าน, จังหวัด, ผู้ตอบ/ตำแหน่ง/สังกัด/โทร/อีเมล, วัตถุประสงค์เลือกได้หลายข้อ)
  - แผงสรุป: ประเมินแล้ว X/Y, ยังต้องปรับปรุง, สถานะข้อเสนอแนะ, ข้อยกเว้น และหน้าที่รายงานตามระดับผลกระทบ (จาก FAQ ของ สกมช.)
  - ผลตรวจอัตโนมัติ (รวม TLS และ port จาก NetSec Host) ใส่เป็นหลักฐาน ผลไม่ผ่านเลือก "ยังต้องปรับปรุง" ให้ และเติมวิธีแก้ใน ค2
- อ้างอิงราชกิจจานุเบกษาและเว็บ websitesecurity.ncsa.or.th

**แท็บ Network Tools**
- Subnet calculator (คำนวณในเครื่อง)
- DNS / Whois แบบ MXToolbox เลือก ALL หรือทีละประเภท:
  - DNS: A, AAAA, CAA, CNAME, DNAME, MX, NAPTR, NS, NSEC3PARAM, PTR, SOA, TLSA, TXT
  - อีเมล: SPF, DMARC, DKIM (ใส่ selector ได้), BIMI, MTA-STS, TLSRPT
  - IP: ASN / IP block (Team Cymru), Blacklist 6 แห่ง (DroneBL, s5h.net, 0SPAM, Tor, Tor exit, Bogons)
  - เว็บ: HTTP, HTTPS และ Whois (RDAP)
  - Ping, Traceroute, TLS, SMTP, TCP port, DNS health: ต้องติดตั้ง NetSec Host (ด้านล่าง) ถ้าไม่ติดตั้งจะแสดงว่าต้องติดตั้งก่อน
- รายงาน DNS / Whois (lookup.html) เป็น PDF A4 หรือ Word

**โปรแกรมเสริม NetSec Host (Windows, ไม่บังคับ)**
- ไม่ติดตั้งก็ใช้งานได้เท่าเดิม ถ้าติดตั้ง รายงานจะมีผลตรวจเพิ่ม: Ping, Traceroute, TLS version/cipher/certificate (ทุกเวอร์ชัน 1.0-1.3), SMTP port 25 + STARTTLS ของ MX, ตรวจสุขภาพ DNS server (SOA serial ของ NS ทุกตัว), TCP port เสี่ยง 20 port (ต้องติ๊กยืนยันว่าได้รับอนุญาต)
- รายการที่ไม่ผ่านเข้าแผนแก้ไขในรายงานฉบับภายในอัตโนมัติ ถ้าเครือข่ายบล็อก (ICMP, port 25) จะแสดงสาเหตุจริง
- เป็น PowerShell script ที่มากับ Windows ติดตั้งแบบผู้ใช้ (HKCU, `%LOCALAPPDATA%\NetSecHost`) ไม่ต้องใช้ admin, Chrome เรียกผ่าน Native Messaging เฉพาะตอนกดตรวจ ไม่เปิด port ไม่ส่งข้อมูลออก
- หน้า native.html: เงื่อนไขการใช้, ปุ่มอนุญาต (v2 ใช้ optional permission `nativeMessaging`), ดาวน์โหลด `host/NetSecHost-win.zip`, Extension ID ที่ต้องใส่ตอนติดตั้ง, วิธีถอน
- ไฟล์ติดตั้งยังไม่ลง code signing: SmartScreen จะเตือน ถ้าจะแจกทั่วไปควรซื้อ code signing certificate หรือวางไฟล์บน GitHub Releases ให้คนตรวจ hash ได้
- ต้นฉบับโปรแกรม: `NetSecHost/` (netsec-host.ps1, install.bat, uninstall.bat, README-TH.txt) ส่วนที่ใช้เฉพาะ Windows (Resolve-DnsName, install) ยังไม่ได้ทดสอบบน Windows จริง

**แท็บ สนับสนุน**
- QR พร้อมเพย์ G-Wallet สำหรับ donate (ไม่แสดงตอนพิมพ์รายงาน)

## ไฟล์

| ไฟล์ / โฟลเดอร์ | หน้าที่ |
|---|---|
| manifest.json | ตั้งค่า extension (Manifest V3, เวอร์ชัน 1.0.0) |
| background.js | เก็บ header และ IP ของหน้าเว็บที่เปิด |
| popup.html / popup.js | หน้าต่าง popup 3 แท็บ |
| lib.js | ฟังก์ชันตรวจทั้งหมด (เกรด, cookie, สกมช., SPF/DMARC, blacklist ฯลฯ) |
| report.html / report.js / ncsa-form.js | รายงาน Audit และแบบฟอร์ม ค1/ค2 |
| lookup.html / lookup.js | รายงาน DNS / Whois |
| docx.js | สร้างไฟล์ Word |
| ncsa-data.js | ข้อกำหนด/ข้อเสนอแนะ สกมช. 2568 และตาราง ค6 |
| native.js / native.html / native-page.js | เชื่อม NetSec Host และหน้าเงื่อนไข/ติดตั้ง |
| host/NetSecHost-win.zip | ตัวติดตั้ง NetSec Host (ดาวน์โหลดจากหน้า native.html) |
| fonts/ | ฟอนต์ Sarabun (License OFL ใน OFL.txt) |
| icons/, images/promptpay.png | ไอคอน และ QR donate |
| tests/lib.test.mjs | ทดสอบ: `node tests/lib.test.mjs` |
| store/ | ชุดส่ง Chrome Web Store: zip, ภาพหน้าจอ, promo, STORE-LISTING.md, privacy-policy.html |
| README.md | วิธีติดตั้งและรายละเอียดเทคนิค |

## ติดตั้งทดลอง
เปิด `chrome://extensions` > เปิด Developer mode > Load unpacked > เลือกโฟลเดอร์นี้
