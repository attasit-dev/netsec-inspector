// Optional local helper (Chrome Native Messaging). Without it the extension works as before.
export const HOST = 'com.netsec.host';
export const RISKY_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 1433, 3306, 3389, 5432, 5900, 8080];
const RISKY = { 21: 'FTP', 23: 'Telnet', 445: 'SMB', 1433: 'MS SQL', 3306: 'MySQL', 3389: 'Remote Desktop', 5432: 'PostgreSQL', 5900: 'VNC' };

export async function nativeCall(msg) {
  if (!chrome.runtime.sendNativeMessage) return null; // permission not granted
  try {
    const r = await chrome.runtime.sendNativeMessage(HOST, msg);
    return r?.ok ? r.result : { error: r?.error || 'ไม่มีผล' };
  } catch { return null; } // host not installed
}
export const hostInfo = () => nativeCall({ op: 'hello' });

// host errors (Rust, or the old PowerShell host) in plain Thai, so the report shows the real cause
export function why(e) {
  if (!e) return e;
  if (/refused|actively refused|ปฏิเสธ/i.test(e)) return 'ปลายทางปฏิเสธการเชื่อมต่อ (port ปิดอยู่ หรือ firewall ตอบ reject)';
  if (/timeout|timed out|หมดเวลา/i.test(e)) return 'หมดเวลา ไม่มีการตอบกลับ (firewall ทิ้ง packet หรือ ISP บล็อก)';
  if (/No such host|not known|does not exist|ไม่รู้จัก/i.test(e)) return 'หาชื่อโดเมนไม่เจอ (DNS ไม่มี record)';
  if (/No NS records|no records found/i.test(e)) return 'ไม่พบ NS record ของชื่อนี้ (ตรวจที่โดเมนหลัก หรือโดเมนยังไม่ได้ตั้ง DNS)';
  if (/unreachable/i.test(e)) return 'ไปไม่ถึงเครือข่ายปลายทาง (route หรือ firewall ขาออก)';
  if (/authentication|handshake|SSL|TLS/i.test(e)) return `TLS handshake ไม่สำเร็จ: ${e.split('\n')[0].slice(0, 160)}`;
  return e.split('\n')[0].slice(0, 200);
}

const R = (label, value, ok = null, fix = null) => ({ label, value: value || '-', ok, fix, native: true }); // native: dnsFixPlan picks failed rows up
const days = (d) => Math.round((Date.parse(d) - Date.now()) / 864e5);

// TLS of a site as checks (same shape as page checks so the report and fix plan pick them up)
export function tlsChecks(t, source) {
  if (!t || t.error) return [{ id: 'tls-ver', name: 'TLS', ok: null, note: `ตรวจไม่ได้: ${why(t?.error) || '-'}`, fix: null }];
  const OLD = { Tls: 'TLS 1.0', Tls11: 'TLS 1.1', 'TLS 1.0': 'TLS 1.0', 'TLS 1.1': 'TLS 1.1' };
  const sv = t.supports; // host: true / false / null (this PC cannot test that version); debugger: only the negotiated protocol
  const old = sv ? Object.keys(sv).filter((k) => sv[k] && OLD[k]).map((k) => OLD[k]) : OLD[t.protocol] ? [OLD[t.protocol]] : [];
  const oldUnknown = !!sv && !old.length && (sv.Tls === null || sv.Tls11 === null);
  // Chrome always offers TLS 1.3, so via the debugger a non-1.3 session means the server lacks it
  const tls13 = sv ? sv.Tls13 ?? null : /1\.3|Tls13/.test(t.protocol || '');
  const left = t.cert?.notAfter ? days(t.cert.notAfter) : null;
  const sup = sv ? Object.entries(sv).filter(([, v]) => v).map(([k]) => k).join(', ') : t.protocol;
  const unk = sv ? Object.entries(sv).filter(([, v]) => v === null).map(([k]) => k) : [];
  return [
    { id: 'tls-ver', name: 'TLS version', ok: old.length ? false : oldUnknown ? null : true, tls13,
      note: `ใช้ ${t.protocol} ${t.suite || t.cipher || ''} (รองรับ: ${sup})${unk.length ? ` (ตรวจ ${unk.join(', ')} จากเครื่องนี้ไม่ได้ เพราะ Windows ปิดไว้ฝั่ง client ยืนยันด้วยเครื่องมืออื่น)` : ''} [${source}]`, fix: old.length ? `ปิด ${old.join(', ')} ให้เหลือ TLS 1.2 และ 1.3 เช่น nginx: ssl_protocols TLSv1.2 TLSv1.3; Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3; IIS: ใช้ IIS Crypto ปิด TLS 1.0/1.1` : null },
    { id: 'tls-cert', name: 'Certificate', ok: left === null ? null : left >= 30, note: t.cert ? `${t.cert.subject}\nออกโดย ${t.cert.issuer}\nหมดอายุ ${t.cert.notAfter}${left !== null ? ` (อีก ${left} วัน)` : ''}${t.cert.keySize ? ` · key ${t.cert.keySize} bit` : ''}` : '-',
      fix: left !== null && left < 30 ? 'ต่ออายุ certificate (หรือเปิด auto-renew เช่น certbot renew) ก่อนหมดอายุ' : null },
    { id: 'tls-chain', name: 'Certificate chain', ok: t.cert?.chainError ? t.cert.chainError === 'None' : null, note: t.cert?.chainError === 'None' ? 'ถูกต้อง' : `ผิดพลาด: ${t.cert?.chainError || '-'}`,
      fix: t.cert?.chainError && t.cert.chainError !== 'None' ? 'ติดตั้ง intermediate certificate ให้ครบ (fullchain) และตรวจว่าชื่อตรงกับโดเมน' : null },
  ];
}

// Rows for the DNS / Whois report when the helper is installed
export async function nativeRows(q, isIp, mx, portsOk) {
  const rows = [];
  const ping = await nativeCall({ op: 'ping', host: q, count: 4 });
  const ok = (ping?.replies || []).filter((r) => r.status === 'Success');
  rows.push(R('Ping (ICMP)', why(ping?.error) || (ok.length ? `ตอบ ${ok.length}/4 เฉลี่ย ${Math.round(ok.reduce((s, r) => s + r.ms, 0) / ok.length)} ms (${ok[0].addr})` : 'ไม่ตอบ (อาจปิด ICMP ที่ firewall)')));
  const tr = await nativeCall({ op: 'trace', host: q, max: 30 });
  rows.push(R('Traceroute', why(tr?.error) || (tr?.hops || []).map((h) => `${h.ttl}. ${h.addr || '*'} ${h.addr ? h.ms + ' ms' : ''}`).join('\n')));
  if (!isIp) {
    const t = await nativeCall({ op: 'tls', host: q, port: 443 });
    for (const c of tlsChecks(t, 'โปรแกรมบนเครื่อง')) rows.push(R(c.name, c.note, c.ok, c.fix));
    if (mx) {
      const s = await nativeCall({ op: 'smtp', host: mx, port: 25 });
      rows.push(s?.banner ? R(`SMTP (${mx}:25)`, `${s.banner}\nSTARTTLS: ${s.starttls ? 'มี' : 'ไม่มี'}`, s.starttls, s.starttls ? null : 'เปิด STARTTLS ที่ mail server เพื่อเข้ารหัสอีเมลระหว่าง server')
        : R(`SMTP (${mx}:25)`, `เชื่อมต่อไม่ได้: ${why(s?.error) || '-'} (ISP หลายรายปิด port 25 ขาออก ลองจากเครือข่ายองค์กร)`));
    }
    const h = await nativeCall({ op: 'dnshealth', domain: q.replace(/^www\./, '') });
    const sv = h?.servers || [];
    const serials = [...new Set(sv.map((s) => s.serial).filter(Boolean))];
    rows.push(R('ตรวจสุขภาพ DNS server', why(h?.error) || sv.map((s) => `${s.ns}: ${s.serial ? `serial ${s.serial} (${s.ms} ms)` : `ไม่ตอบ ${why(s.error) || ''}`}`).join('\n') || 'ไม่พบ NS',
      sv.length ? sv.every((s) => s.serial) && serials.length === 1 : null,
      sv.some((s) => !s.serial) ? 'NS บางตัวไม่ตอบ ตรวจ server DNS นั้นหรือเอาออกจาก NS record' : serials.length > 1 ? 'serial ของ NS ไม่ตรงกัน ตรวจการ sync zone (zone transfer) ระหว่าง primary/secondary' : null));
  }
  if (portsOk) {
    const p = await nativeCall({ op: 'tcp', host: q, ports: RISKY_PORTS });
    const open = (p?.ports || []).filter((x) => x.open);
    const risky = open.filter((x) => RISKY[x.port]);
    rows.push(R('TCP port ที่เปิด', why(p?.error) || `${open.map((x) => x.port + (RISKY[x.port] ? ` (${RISKY[x.port]})` : '')).join(', ') || 'ไม่พบ'} จาก ${RISKY_PORTS.length} port ที่ตรวจ`, !risky.length,
      risky.length ? `ปิดหรือจำกัด IP ที่เข้าถึง ${risky.map((x) => RISKY[x.port]).join(', ')} ที่ firewall ให้เข้าได้เฉพาะ VPN/IP ขององค์กร` : null));
  } else rows.push(R('TCP port', 'ไม่ได้ตรวจ (ต้องติ๊กยืนยันว่าได้รับอนุญาตก่อน)'));
  return rows;
}
