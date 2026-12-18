// Minimal .docx writer (no dependency): report DOM -> WordprocessingML in a stored (uncompressed) zip.

const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
// TH Sarabun New at 16pt body, as in Thai government documents
const FONT = '<w:rFonts w:ascii="TH Sarabun New" w:hAnsi="TH Sarabun New" w:eastAsia="TH Sarabun New" w:cs="TH Sarabun New"/>';

function run(text, { bold, size = 32, color, mono } = {}) {
  const rpr = (mono ? '<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/>' : FONT) +
    (bold ? '<w:b/><w:bCs/>' : '') + (color ? `<w:color w:val="${color}"/>` : '') + `<w:sz w:val="${size}"/><w:szCs w:val="${size}"/><w:lang w:bidi="th-TH"/>`; // schema order: lang last
  return String(text).split('\n').map((line, i) => `<w:r><w:rPr>${rpr}</w:rPr>${i ? '<w:br/>' : ''}<w:t xml:space="preserve">${esc(line)}</w:t></w:r>`).join('');
}
const para = (text, opt = {}, ppr = '') => `<w:p><w:pPr>${ppr}<w:spacing w:after="${opt.after ?? 100}"/>${opt.center ? '<w:jc w:val="center"/>' : ''}</w:pPr>${run(text, opt)}</w:p>`;
const COLORS = { ok: '15803D', bad: 'B91C1C', na: '6B7280' };

function table(rows) {
  const border = ['top', 'left', 'bottom', 'right', 'insideH', 'insideV'].map((b) => `<w:${b} w:val="single" w:sz="4" w:color="D0D5DD"/>`).join('');
  const body = rows.map((r) => `<w:tr>${r.header ? '<w:trPr><w:tblHeader/></w:trPr>' : ''}${r.cells.map((c) =>
    `<w:tc><w:tcPr>${r.header ? '<w:shd w:val="clear" w:fill="F2F4F7"/>' : ''}</w:tcPr>${para(c.text || '', { bold: r.header || !!COLORS[c.cls], color: COLORS[c.cls], size: 28, after: 0 })}</w:tc>`).join('')}</w:tr>`).join('');
  return `<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:tblBorders>${border}</w:tblBorders><w:tblCellMar><w:left w:w="80" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar></w:tblPr>${body}</w:tbl>${para('', { after: 0 })}`;
}

const cellText = (td) => {
  const ctl = td.querySelector('select, input:not([type=checkbox])');
  if (ctl) return ctl.tagName === 'SELECT' ? (ctl.value ? ctl.selectedOptions[0].text : '') : ctl.value;
  const boxes = td.querySelectorAll('label > input[type=checkbox]'); // multi-choice cell: one mark per label
  if (boxes.length > 1) return [...boxes].map((b) => (b.checked ? '☑ ' : '☐ ') + b.parentElement.innerText.trim()).join('  ');
  const box = td.querySelector('input[type=checkbox]');
  return (box ? (box.checked ? '☑ ' : '☐ ') : '') + td.innerText.trim();
};

// Walk report DOM. Every h2 after the first starts a new page, like the printed report.
export function domToXml(root) {
  let h2s = 0;
  const out = [];
  const walk = (el) => {
    for (const n of el.childNodes) {
      if (n.nodeType === 3) { if (n.textContent.trim()) out.push(para(n.textContent.trim(), { size: 28 })); continue; }
      if (n.nodeType !== 1) continue;
      if (n.matches('script, style, #print, #word, #donate, .noprint, [hidden]') || getComputedStyle(n).display === 'none') continue;
      const t = n.tagName;
      if (t === 'H1') out.push(para(n.innerText, { bold: true, size: 40, after: 60 }));
      else if (t === 'H2') out.push(para(n.innerText, { bold: true, size: 36, color: '1D4ED8' }, h2s++ ? '<w:pageBreakBefore/>' : ''));
      else if (t === 'H3') out.push(para(n.innerText, { bold: true, size: 32 }));
      else if (t === 'TABLE') out.push(table([...n.rows].map((r) => ({ header: r.parentElement.tagName === 'THEAD', cells: [...r.cells].map((c) => ({ text: cellText(c), cls: c.className })) }))));
      else if (t === 'PRE') out.push(para(n.innerText, { mono: true, size: 16 }));
      else if (n.matches('.sign')) out.push(para([...n.children].map((d) => '……………………………………\n' + d.innerText).join('\n\n'), { after: 0 }, '<w:spacing w:before="600"/>'));
      else if (t === 'OL' || t === 'UL') [...n.children].forEach((li, i) => out.push(para(`${t === 'OL' ? i + 1 + '.' : '•'} ${li.innerText}`, { size: 28 })));
      else if (n.querySelector('h2, h3, table, ol, ul, pre, .sign')) walk(n);
      else if (n.innerText.trim()) out.push(para(n.innerText.trim(), { size: n.style.fontSize === '12px' ? 28 : 32 }));
    }
  };
  walk(root);
  return out.join('');
}

const A4 = '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="567" w:footer="567" w:gutter="0"/></w:sectPr>';

export function buildDocx(bodyXml) {
  const files = {
    '[Content_Types].xml': '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
    '_rels/.rels': '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
    'word/document.xml': `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>${bodyXml}${A4}</w:body></w:document>`,
  };
  return zip(Object.entries(files).map(([name, text]) => [new TextEncoder().encode(name), new TextEncoder().encode(text)]));
}

const CRC = new Uint32Array(256).map((_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c; });
const crc32 = (b) => { let c = ~0; for (const x of b) c = CRC[(c ^ x) & 255] ^ (c >>> 8); return ~c >>> 0; };

function zip(entries) {
  const parts = [], central = [];
  let off = 0;
  for (const [name, data] of entries) {
    const crc = crc32(data);
    const h = new DataView(new ArrayBuffer(30));
    [[0, 0x04034b50, 4], [4, 20, 2], [6, 0x0800, 2], [14, crc, 4], [18, data.length, 4], [22, data.length, 4], [26, name.length, 2]].forEach(([o, v, s]) => (s === 4 ? h.setUint32(o, v, true) : h.setUint16(o, v, true)));
    parts.push(new Uint8Array(h.buffer), name, data);
    const c = new DataView(new ArrayBuffer(46));
    [[0, 0x02014b50, 4], [4, 20, 2], [6, 20, 2], [8, 0x0800, 2], [16, crc, 4], [20, data.length, 4], [24, data.length, 4], [28, name.length, 2], [42, off, 4]].forEach(([o, v, s]) => (s === 4 ? c.setUint32(o, v, true) : c.setUint16(o, v, true)));
    central.push(new Uint8Array(c.buffer), name);
    off += 30 + name.length + data.length;
  }
  const size = central.reduce((s, p) => s + p.length, 0);
  const e = new DataView(new ArrayBuffer(22));
  [[0, 0x06054b50, 4], [8, entries.length, 2], [10, entries.length, 2], [12, size, 4], [16, off, 4]].forEach(([o, v, s]) => (s === 4 ? e.setUint32(o, v, true) : e.setUint16(o, v, true)));
  return new Blob([...parts, ...central, new Uint8Array(e.buffer)], { type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' });
}

export function downloadDocx(root, filename) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(buildDocx(domToXml(root)));
  a.download = filename;
  document.body.append(a); // detached anchors lose the filename in some Chrome builds
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
