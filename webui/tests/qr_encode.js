const QR = require(process.argv[2]);
const out = [];
const texts = ['A', 'hello', 'otpauth://totp/Web%20filter%20box:helpdesk?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Web%20filter%20box&algorithm=SHA1&digits=6&period=30'];
for (let n = 1; n <= 400; n += 13) texts.push('x'.repeat(n).split('').map((c, i) => String.fromCharCode(33 + (i * 7 + n) % 90)).join(''));
texts.push('ünïcödé ✓');
for (const t of texts) out.push({ t, m: QR.encode(t).map(r => r.map(b => b ? 1 : 0).join('')) });
console.log(JSON.stringify(out));
