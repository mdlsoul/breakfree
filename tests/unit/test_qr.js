#!/usr/bin/env node
// Host-side unit tests for breakfree pure-JS inline SVG QR encoder (qr.js).

'use strict';

const fs = require('fs');
const path = require('path');
const assert = require('assert');
const vm = require('vm');

const qrPath = path.resolve(__dirname, '../../luci-app-breakfree/htdocs/luci-static/resources/breakfree/qr.js');
const src = fs.readFileSync(qrPath, 'utf8')
	.replace(/^'require baseclass';\s*/m, '')
	.replace(/return baseclass\.extend\(/, 'return Object.assign({}, ');

const sandbox = { Uint8Array, Array, Math, String, Infinity, TextEncoder };
const qr = vm.runInNewContext(`(function(){\n${src}\n})()`, sandbox);

function verifyFormatCopiesEqual(m) {
	const sz = m.size;
	const c1 = [];
	for (let i = 0; i <= 5; i++) c1.push(m.modules[8][i]);
	c1.push(m.modules[8][7], m.modules[8][8], m.modules[7][8]);
	for (let i = 5; i >= 0; i--) c1.push(m.modules[i][8]);

	const c2 = [];
	for (let i = 0; i <= 6; i++) c2.push(m.modules[sz - 1 - i][8]);
	for (let i = 7; i >= 0; i--) c2.push(m.modules[8][sz - 1 - i]);

	assert.deepStrictEqual(c1, c2, `format copy 1 != copy 2 for size ${sz}`);
}

// 1. Short HY2 URI -> valid finder + identical format copies
const hy2 = 'hysteria2://pass123@vpn.example.org:443?sni=vpn.example.org#Home';
const m1 = qr.encode(hy2);
assert(m1 && m1.size >= 29 && (m1.size - 17) % 4 === 0, 'valid QR matrix dimension');
for (let i = 0; i < 7; i++) {
	assert.strictEqual(m1.modules[0][i], 1, 'top finder top border');
	assert.strictEqual(m1.modules[6][i], 1, 'top finder bottom border');
	assert.strictEqual(m1.modules[i][0], 1, 'top finder left border');
	assert.strictEqual(m1.modules[i][6], 1, 'top finder right border');
}
assert.strictEqual(m1.modules[1][1], 0, 'finder white ring');
assert.strictEqual(m1.modules[3][3], 1, 'finder center dot');
verifyFormatCopiesEqual(m1);

// 2. Long VLESS REALITY URI (Version 7+, tests row/col 6 alignment patterns!)
const vless = 'vless://11111111-2222-3333-4444-555555555555@vpn.example.org:443?encryption=none&security=reality&type=tcp&flow=xtls-rprx-vision&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&fp=chrome&sni=www.apple.com&sid=a1b2c3d4#Home%20VLESS';
const mv = qr.encode(vless);
assert(mv && mv.size >= 45, 'VLESS URI uses V7+');
verifyFormatCopiesEqual(mv);
// Verify row 6 / col 6 alignment pattern center at (6, 22) or (6, 26) etc. has 5x5 dark border + dark center
const ver = (mv.size - 17) / 4;
const centerPos = ver === 7 ? 22 : (ver === 8 ? 24 : (ver === 9 ? 26 : 28));
if (ver >= 7 && ver <= 10) {
	assert.strictEqual(mv.modules[6][centerPos], 1, 'row-6 alignment center dark');
	assert.strictEqual(mv.modules[6][centerPos - 1], 0, 'row-6 alignment inner ring white');
	assert.strictEqual(mv.modules[6][centerPos - 2], 1, 'row-6 alignment outer border dark');
	assert.strictEqual(mv.modules[centerPos][6], 1, 'col-6 alignment center dark');
	assert.strictEqual(mv.modules[centerPos - 1][6], 0, 'col-6 alignment inner ring white');
	assert.strictEqual(mv.modules[centerPos - 2][6], 1, 'col-6 alignment outer border dark');
}

// 3. Test lengths spanning Versions 1 through 14
for (const len of [ 10, 25, 60, 120, 200, 320, 350 ]) {
	const m = qr.encode('A'.repeat(len));
	assert(m, `encode length ${len}`);
	verifyFormatCopiesEqual(m);
}

const svg = qr.toSvgString(vless);
assert(svg && svg.startsWith('<svg ') && svg.endsWith('</svg>'), 'valid inline SVG');
assert(svg.includes('xmlns="http://www.w3.org/2000/svg"'), 'valid W3C SVG XML namespace');
assert(svg.includes('fill="#ffffff"') && svg.includes('fill="#000000"'), 'black on white contrast');
const vb = svg.match(/viewBox="0 0 (\d+) (\d+)"/);
assert(vb && vb[1] === vb[2] && Number(vb[1]) === mv.size + 8, '4-module quiet zone');

console.log('test_qr.js: all assertions passed');
