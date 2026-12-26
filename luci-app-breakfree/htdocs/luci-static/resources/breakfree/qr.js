'use strict';
'require baseclass';

// Pure-JS ISO 18004 QR Code encoder (Byte mode, Versions 1-14, ECC Level M, auto-mask)
// Renders a crisp local inline SVG with a 4-module quiet zone (zero external dependencies).

// Version specs for ECC Level M: [totalCodewords, ecPerBlock, blocksG1, dataG1, blocksG2, dataG2]
const VER_M = [
	null,
	[ 26, 10, 1, 16, 0, 0 ],
	[ 44, 16, 1, 28, 0, 0 ],
	[ 70, 26, 1, 44, 0, 0 ],
	[ 100, 18, 2, 32, 0, 0 ],
	[ 134, 24, 2, 43, 0, 0 ],
	[ 172, 16, 4, 27, 0, 0 ],
	[ 196, 18, 4, 31, 0, 0 ],
	[ 242, 22, 2, 38, 2, 39 ],
	[ 292, 22, 3, 36, 2, 37 ],
	[ 346, 26, 4, 43, 1, 44 ],
	[ 404, 30, 1, 50, 4, 51 ],
	[ 466, 22, 6, 36, 2, 37 ],
	[ 532, 22, 8, 37, 1, 38 ],
	[ 581, 24, 4, 40, 5, 41 ]
];

const ALIGN = [
	null, [], [ 6, 18 ], [ 6, 22 ], [ 6, 26 ], [ 6, 30 ], [ 6, 34 ],
	[ 6, 22, 38 ], [ 6, 24, 42 ], [ 6, 26, 46 ], [ 6, 28, 50 ],
	[ 6, 30, 54 ], [ 6, 32, 58 ], [ 6, 34, 62 ], [ 6, 26, 46, 66 ]
];

// GF(256) log/exp tables with primitive polynomial 0x11d
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(function initGF() {
	let x = 1;
	for (let i = 0; i < 255; i++) {
		EXP[i] = x;
		LOG[x] = i;
		x <<= 1;
		if (x & 0x100) x ^= 0x11d;
	}
	for (let i = 255; i < 512; i++)
		EXP[i] = EXP[i - 255];
})();

function gfMul(a, b) {
	if (a === 0 || b === 0) return 0;
	return EXP[LOG[a] + LOG[b]];
}

function rsPoly(deg) {
	let p = [ 1 ];
	for (let i = 0; i < deg; i++) {
		const next = new Array(p.length + 1).fill(0);
		const root = EXP[i];
		for (let j = 0; j < p.length; j++) {
			next[j] ^= p[j];
			next[j + 1] ^= gfMul(p[j], root);
		}
		p = next;
	}
	return p;
}

function rsEncode(data, ecLen) {
	const gen = rsPoly(ecLen);
	const rem = new Uint8Array(ecLen);
	for (let i = 0; i < data.length; i++) {
		const factor = data[i] ^ rem[0];
		for (let j = 0; j < ecLen - 1; j++)
			rem[j] = rem[j + 1] ^ gfMul(gen[j + 1], factor);
		rem[ecLen - 1] = gfMul(gen[ecLen], factor);
	}
	return rem;
}

function utf8Bytes(str) {
	if (typeof TextEncoder !== 'undefined')
		return Array.from(new TextEncoder().encode(str));
	const out = [];
	for (let i = 0; i < str.length; i++) {
		let c = str.charCodeAt(i);
		if (c < 0x80) out.push(c);
		else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
		else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
	}
	return out;
}

function buildCodewords(bytes) {
	let ver = 0;
	for (let v = 1; v < VER_M.length; v++) {
		const [ , , b1, d1, b2, d2 ] = VER_M[v];
		const cap = b1 * d1 + b2 * d2;
		const hdrBits = 4 + (v < 10 ? 8 : 16);
		if (hdrBits + bytes.length * 8 <= cap * 8) {
			ver = v;
			break;
		}
	}
	if (!ver) return null;

	const [ , ecLen, b1, d1, b2, d2 ] = VER_M[ver];
	const dataCap = b1 * d1 + b2 * d2;
	const bits = [];
	const pushBits = (val, n) => {
		for (let i = n - 1; i >= 0; i--)
			bits.push((val >> i) & 1);
	};

	pushBits(0b0100, 4); // Byte mode
	pushBits(bytes.length, ver < 10 ? 8 : 16);
	for (const b of bytes) pushBits(b, 8);
	// Terminator + byte alignment
	const term = Math.min(4, dataCap * 8 - bits.length);
	for (let i = 0; i < term; i++) bits.push(0);
	while (bits.length % 8 !== 0) bits.push(0);

	const data = [];
	for (let i = 0; i < bits.length; i += 8) {
		let v = 0;
		for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j];
		data.push(v);
	}
	const pad = [ 0xec, 0x11 ];
	for (let pi = 0; data.length < dataCap; pi++)
		data.push(pad[pi & 1]);

	// Split into RS blocks & interleave
	const dBlocks = [];
	const eBlocks = [];
	let off = 0;
	for (let i = 0; i < b1; i++) {
		const blk = data.slice(off, off + d1);
		off += d1;
		dBlocks.push(blk);
		eBlocks.push(rsEncode(blk, ecLen));
	}
	for (let i = 0; i < b2; i++) {
		const blk = data.slice(off, off + d2);
		off += d2;
		dBlocks.push(blk);
		eBlocks.push(rsEncode(blk, ecLen));
	}

	const cw = [];
	const maxD = Math.max(d1, d2);
	for (let i = 0; i < maxD; i++)
		for (const b of dBlocks)
			if (i < b.length) cw.push(b[i]);
	for (let i = 0; i < ecLen; i++)
		for (const e of eBlocks)
			cw.push(e[i]);

	return { ver, cw };
}

function formatBits(mask) {
	// ECC Level M = 00
	const data = (0b00 << 3) | mask;
	let rem = data << 10;
	for (let i = 14; i >= 10; i--)
		if ((rem >> i) & 1) rem ^= 0x537 << (i - 10);
	return ((data << 10) | rem) ^ 0x5412;
}

function versionBits(ver) {
	let rem = ver << 12;
	for (let i = 17; i >= 12; i--)
		if ((rem >> i) & 1) rem ^= 0x1f25 << (i - 12);
	return (ver << 12) | rem;
}

function buildMatrix(ver, cw) {
	const size = ver * 4 + 17;
	const mod = Array.from({ length: size }, () => new Uint8Array(size));
	const func = Array.from({ length: size }, () => new Uint8Array(size));

	const setFunc = (r, c, v) => {
		if (r >= 0 && r < size && c >= 0 && c < size) {
			mod[r][c] = v ? 1 : 0;
			func[r][c] = 1;
		}
	};

	// Finder patterns + separators
	const finder = (tr, tc) => {
		for (let dr = -1; dr <= 7; dr++) {
			for (let dc = -1; dc <= 7; dc++) {
				const r = tr + dr, c = tc + dc;
				if (r < 0 || r >= size || c < 0 || c >= size) continue;
				const in7 = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
				const dark = in7 && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
				setFunc(r, c, dark ? 1 : 0);
			}
		}
	};
	finder(0, 0);
	finder(0, size - 7);
	finder(size - 7, 0);

	// Alignment patterns (MUST be drawn BEFORE timing patterns so row/col 6 centers aren't skipped!)
	const pos = ALIGN[ver];
	for (const r of pos) {
		for (const c of pos) {
			if (func[r][c]) continue;
			for (let dr = -2; dr <= 2; dr++)
				for (let dc = -2; dc <= 2; dc++)
					setFunc(r + dr, c + dc, (Math.max(Math.abs(dr), Math.abs(dc)) !== 1) ? 1 : 0);
		}
	}

	// Timing patterns
	for (let i = 8; i < size - 8; i++) {
		if (!func[6][i]) setFunc(6, i, (i & 1) === 0 ? 1 : 0);
		if (!func[i][6]) setFunc(i, 6, (i & 1) === 0 ? 1 : 0);
	}

	// Dark module + reserve format areas
	setFunc(size - 8, 8, 1);
	for (let i = 0; i < 9; i++) {
		if (i !== 6) { setFunc(8, i, 0); setFunc(i, 8, 0); }
	}
	for (let i = 0; i < 8; i++) {
		setFunc(8, size - 1 - i, 0);
		setFunc(size - 1 - i, 8, 0);
	}

	// Version info for v >= 7
	if (ver >= 7) {
		const vb = versionBits(ver);
		for (let i = 0; i < 18; i++) {
			const b = (vb >> i) & 1;
			const r = Math.floor(i / 3);
			const c = size - 11 + (i % 3);
			setFunc(r, c, b);
			setFunc(c, r, b);
		}
	}

	// Place data bits in zig-zag order
	let bitIdx = 0;
	const totalBits = cw.length * 8;
	let up = true;
	for (let col = size - 1; col > 0; col -= 2) {
		if (col === 6) col--;
		for (let step = 0; step < size; step++) {
			const r = up ? (size - 1 - step) : step;
			for (let dc = 0; dc < 2; dc++) {
				const c = col - dc;
				if (func[r][c]) continue;
				const bit = bitIdx < totalBits ? ((cw[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1) : 0;
				mod[r][c] = bit;
				bitIdx++;
			}
		}
		up = !up;
	}

	const maskFn = [
		(r, c) => ((r + c) % 2) === 0,
		(r) => (r % 2) === 0,
		(r, c) => (c % 3) === 0,
		(r, c) => ((r + c) % 3) === 0,
		(r, c) => ((Math.floor(r / 2) + Math.floor(c / 3)) % 2) === 0,
		(r, c) => (((r * c) % 2) + ((r * c) % 3)) === 0,
		(r, c) => ((((r * c) % 2) + ((r * c) % 3)) % 2) === 0,
		(r, c) => ((((r + c) % 2) + ((r * c) % 3)) % 2) === 0
	];

	const applyFormat = (m, mask) => {
		const fb = formatBits(mask);
		for (let i = 0; i <= 5; i++) m[8][i] = (fb >> (14 - i)) & 1;
		m[8][7] = (fb >> 8) & 1;
		m[8][8] = (fb >> 7) & 1;
		m[7][8] = (fb >> 6) & 1;
		for (let i = 0; i <= 5; i++) m[5 - i][8] = (fb >> (5 - i)) & 1;
		for (let i = 0; i <= 7; i++) m[8][size - 1 - i] = (fb >> i) & 1;
		for (let i = 0; i <= 6; i++) m[size - 1 - i][8] = (fb >> (14 - i)) & 1;
	};

	const penalty = (m) => {
		let score = 0;
		for (let r = 0; r < size; r++) {
			let run = 1;
			for (let c = 1; c < size; c++) {
				if (m[r][c] === m[r][c - 1]) run++;
				else { if (run >= 5) score += run - 2; run = 1; }
			}
			if (run >= 5) score += run - 2;
		}
		for (let c = 0; c < size; c++) {
			let run = 1;
			for (let r = 1; r < size; r++) {
				if (m[r][c] === m[r - 1][c]) run++;
				else { if (run >= 5) score += run - 2; run = 1; }
			}
			if (run >= 5) score += run - 2;
		}
		for (let r = 0; r < size - 1; r++)
			for (let c = 0; c < size - 1; c++)
				if (m[r][c] === m[r][c + 1] && m[r][c] === m[r + 1][c] && m[r][c] === m[r + 1][c + 1])
					score += 3;
		let dark = 0;
		for (let r = 0; r < size; r++)
			for (let c = 0; c < size; c++)
				dark += m[r][c];
		const pct = (dark * 100) / (size * size);
		score += Math.floor(Math.abs(pct - 50) / 5) * 10;
		return score;
	};

	let best = null;
	let bestScore = Infinity;
	for (let mk = 0; mk < 8; mk++) {
		const cand = mod.map((row) => new Uint8Array(row));
		for (let r = 0; r < size; r++)
			for (let c = 0; c < size; c++)
				if (!func[r][c] && maskFn[mk](r, c))
					cand[r][c] ^= 1;
		applyFormat(cand, mk);
		const sc = penalty(cand);
		if (sc < bestScore) {
			bestScore = sc;
			best = cand;
		}
	}
	return { size, modules: best };
}

function encode(text) {
	const bytes = utf8Bytes(String(text || ''));
	const built = buildCodewords(bytes);
	if (!built) return null;
	return buildMatrix(built.ver, built.cw);
}

function toSvgString(text) {
	const qr = encode(text);
	if (!qr) return null;
	const quiet = 4;
	const dim = qr.size + quiet * 2;
	const paths = [];
	for (let r = 0; r < qr.size; r++) {
		for (let c = 0; c < qr.size; c++) {
			if (qr.modules[r][c])
				paths.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
		}
	}
	return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" shape-rendering="crispEdges" role="img" aria-label="QR code"><rect width="${dim}" height="${dim}" fill="#ffffff"/><path d="${paths.join('')}" fill="#000000"/></svg>`;
}

return baseclass.extend({ encode, toSvgString });
