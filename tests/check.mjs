import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const viewDir = path.join(root, 'luci-app-passwall/htdocs/luci-static/resources/view/passwall');
let failed = 0;

function fail(message) {
	failed += 1;
	console.error('FAIL ' + message);
}

function walk(dir, out) {
	for (const name of fs.readdirSync(dir)) {
		const full = path.join(dir, name);
		const stat = fs.statSync(full);
		if (stat.isDirectory())
			walk(full, out);
		else
			out.push(full);
	}
	return out;
}

const jsFiles = walk(viewDir, []).filter((file) => file.endsWith('.js'));
for (const file of jsFiles) {
	const src = fs.readFileSync(file, 'utf8');
	try {
		new Function(src);
	}
	catch (err) {
		fail(path.relative(root, file) + ': ' + err.message);
	}
}

for (const gone of ['Sortable.min.js', 'func.js', 'cbi.js', 'qrcode.min.js']) {
	if (fs.existsSync(path.join(viewDir, gone)))
		fail(gone + ' is still packaged');
}

const ucodeDir = path.join(root, 'luci-app-passwall/root/usr/share/ucode/passwall');
const readUc = (name) => fs.readFileSync(path.join(ucodeDir, name), 'utf8');
const invokes = (text, bin) => text.includes("['" + bin + "'") || text.includes('["' + bin + '"');
const utilsSrc = readUc('utils.uc');
const apiSrc = readUc('api.uc');
const nftSrc = readUc('nftables.uc');
if (/flush\s+ruleset/.test(nftSrc))
	fail('Passwall must never flush the global nftables ruleset');
if (invokes(utilsSrc, 'netstat') || invokes(apiSrc, 'netstat'))
	fail('port checks still call netstat');
if (invokes(utilsSrc, 'route') || invokes(apiSrc, 'route'))
	fail('host routes still call the route command');
if (invokes(nftSrc, 'ubus') || invokes(apiSrc, 'ubus'))
	fail('nftables or api still shells out to the ubus command');
if ((utilsSrc.match(/\[\s*'ubus'/g) || []).length !== 1)
	fail('ubus CLI fallback should stay in ubus_call');
if (invokes(utilsSrc, 'ss') || invokes(apiSrc, 'ss'))
	fail('port checks still call ss');
if (!apiSrc.includes('/proc/net/tcp') || !apiSrc.includes('uci_show'))
	fail('api should read /proc/net and export uci_show');
const showCallers = readUc('helper_dnsmasq.uc') + readUc('util_xray.uc') + readUc('util_singbox.uc');
if (showCallers.includes('uci show'))
	fail('domain lists still shell out to uci show');
if (apiSrc.includes('command -v') || apiSrc.includes('md5sum ') || apiSrc.includes('rm -rf'))
	fail('api still shells out for command lookup, md5, or rm');
for (const name of fs.readdirSync(ucodeDir)) {
	if (!name.endsWith('.uc'))
		continue;
	const text = fs.readFileSync(path.join(ucodeDir, name), 'utf8');
	if (text.includes('busybox pgrep') || text.includes('busybox top'))
		fail(name + ' still shells out to busybox process listing');
}

const toolsSrc = fs.readFileSync(path.join(viewDir, 'tools.js'), 'utf8');
const parseMatch = toolsSrc.match(/function parseRuntime\(text\) \{[\s\S]*?\n\}\n\/\* parseRuntime:end \*\//);
if (!parseMatch)
	fail('parseRuntime was not found in tools.js');
const parseRuntime = parseMatch ? new Function(`${parseMatch[0]}\nreturn parseRuntime;`)() : () => ({});

function same(actual, expected, label) {
	const a = JSON.stringify(actual);
	const b = JSON.stringify(expected);
	if (a !== b)
		fail(label + ' => ' + a + ' expected ' + b);
}

same(parseRuntime(''), {}, 'empty');
same(parseRuntime("FOO='bar'\nBAZ=0\n"), { FOO: 'bar', BAZ: '0' }, 'legacy');
same(parseRuntime("Q='a'\\''b'\n"), { Q: "a'b" }, 'legacy quote');
same(parseRuntime('{"FOO":"bar","N":"0","skip":""}\n'), { FOO: 'bar', N: '0', skip: '' }, 'json');
same(parseRuntime('{not json'), {}, 'broken json');
same(parseRuntime('{"bad-key":"x","OK":"y"}'), { OK: 'y' }, 'json key');
same(parseRuntime('{"FOO":"old"}\nFOO=\'new\'\nBAR=1\n'), { FOO: 'new', BAR: '1' }, 'mixed');
same(parseRuntime("{not json\nMODE='direct'\n"), { MODE: 'direct' }, 'truncated json');

class Node {
	constructor(selector, top) {
		this.nodeType = 1;
		this.parentNode = null;
		this.nextSibling = null;
		this.selector = selector;
		this.top = top;
		this.listeners = {};
		this.classes = new Set();
		this.classList = {
			add: (name) => this.classes.add(name),
			remove: (name) => this.classes.delete(name)
		};
	}
	get firstChild() {
		return this.first || null;
	}
	get firstElementChild() {
		return this.first || null;
	}
	get nextElementSibling() {
		return this.nextSibling;
	}
	matches(selector) {
		return this.selector === selector;
	}
	closest() {
		return null;
	}
	addEventListener(type, fn) {
		this.listeners[type] = fn;
	}
	removeEventListener() {}
	getBoundingClientRect() {
		return { top: this.top, height: 20 };
	}
	insertBefore(node, ref) {
		const kids = this.children();
		const next = kids.filter((child) => child !== node);
		const at = ref == null ? next.length : next.indexOf(ref);
		next.splice(at < 0 ? next.length : at, 0, node);
		this.link(next);
	}
	children() {
		const out = [];
		for (let child = this.first; child; child = child.nextSibling)
			out.push(child);
		return out;
	}
	link(kids) {
		this.first = kids[0] || null;
		kids.forEach((child, index) => {
			child.parentNode = this;
			child.nextSibling = kids[index + 1] || null;
		});
	}
}

const host = new Node(null, 0);
const rows = [0, 1, 2].map((index) => new Node('tr.cbi-section-table-row', index * 20));
host.link(rows);
const calls = [];
globalThis.document = {
	point: null,
	addEventListener(type, fn) { this[type] = fn; },
	removeEventListener() {},
	elementFromPoint() { return this.point; }
};
globalThis.window = globalThis;
new Function(fs.readFileSync(path.join(viewDir, 'sortable.js'), 'utf8'))();
const sortable = window.Sortable.create(host, {
	handle: '.drag-handle',
	draggable: 'tr.cbi-section-table-row',
	onEnd() { calls.push(host.children().map((row) => row.top)); }
});
const handle = { nodeType: 1, parentNode: rows[0], closest: () => handle };
host.listeners.pointerdown({ button: 0, target: handle, cancelable: true, preventDefault() {} });
document.point = rows[2];
document.pointermove({ clientY: 51 });
document.pointerup();
sortable.destroy();
same(calls, [[20, 40, 0]], 'drag first row after the last row');

const api = fs.readFileSync(path.join(root, 'luci-app-passwall/root/usr/share/ucode/passwall/api.uc'), 'utf8');
if (api.includes('echo -n $(cat /proc/sys/kernel/random/uuid)'))
	fail('uuid still shells out to cat');
if (!api.includes('/proc/sys/kernel/random/uuid'))
	fail('uuid reader missing');
if (api.includes('echo -n $(wg genkey)'))
	fail('wireguard key still uses echo substitution');
for (const file of walk(viewDir, [])) {
	if (!file.endsWith('.js'))
		continue;
	const text = fs.readFileSync(file, 'utf8');
	if (text.includes('<font') || text.includes('color: red') || text.includes('color:red'))
		fail(path.relative(root, file) + ' still has a hardcoded red font');
}

// Static check ucode modules: verify cross-module imports/namespace accesses and
// catch undeclared bare function calls that ucode -c does not reject until runtime.
const ucodeExports = new Map();
for (const name of fs.readdirSync(ucodeDir)) {
	if (!name.endsWith('.uc'))
		continue;
	const mod = name.slice(0, -3);
	const text = fs.readFileSync(path.join(ucodeDir, name), 'utf8');
	const syms = new Set();
	for (const m of text.matchAll(/^\s*export\s+(?:function|let|const)\s+([A-Za-z_][A-Za-z0-9_]*)/gm))
		syms.add(m[1]);
	for (const m of text.matchAll(/^\s*export\s*\{([^}]+)\}/gm)) {
		for (const item of m[1].split(',')) {
			const trimmed = item.trim();
			if (!trimmed) continue;
			const parts = trimmed.split(/\s+as\s+/);
			syms.add(parts[parts.length - 1].trim());
		}
	}
	ucodeExports.set(mod, syms);
}

const ucodeBuiltins = new Set([
	'type', 'length', 'index', 'rindex', 'substr', 'split', 'join', 'trim', 'ltrim', 'rtrim',
	'lc', 'uc', 'chr', 'ord', 'hex', 'int', 'double', 'sprintf', 'printf', 'print', 'warn',
	'die', 'exit', 'system', 'sleep', 'time', 'localtime', 'gmtime', 'timelocal', 'timegm',
	'match', 'replace', 'regexp', 'push', 'pop', 'shift', 'unshift', 'splice', 'slice',
	'sort', 'reverse', 'filter', 'map', 'uniq', 'keys', 'values', 'exists', 'delete',
	'json', 'require', 'include', 'loadfile', 'loadstring', 'call', 'render', 'sourcepos',
	'sourcepath', 'wildcard', 'iptoarr', 'arrtoip', 'b64dec', 'b64enc', 'hexdec', 'hexenc',
	'urlencode', 'urldecode', 'min', 'max', 'abs', 'isnan', 'assert', 'gc', 'proto',
	'global', 'ARGV', 'SCRIPT_NAME', 'this', 'null', 'true', 'false', 'Infinity', 'NaN',
	'if', 'else', 'for', 'while', 'do', 'switch', 'case', 'default', 'break', 'continue',
	'return', 'try', 'catch', 'function', 'let', 'const', 'export', 'import', 'from', 'as',
	'in', 'of', 'new', 'typeof', 'void'
]);

function stripUcodeCommentsAndStrings(src) {
	let out = '';
	for (let i = 0; i < src.length; i++) {
		const c = src[i];
		if (c === '/' && src[i + 1] === '/') {
			while (i < src.length && src[i] !== '\n') i++;
			out += '\n';
		} else if (c === '/' && src[i + 1] === '*') {
			i += 2;
			while (i + 1 < src.length && !(src[i] === '*' && src[i + 1] === '/')) i++;
			i++;
		} else if (c === '"' || c === "'") {
			const q = c;
			i++;
			while (i < src.length && src[i] !== q) {
				if (src[i] === '\\') i++;
				i++;
			}
			out += ' "" ';
		} else {
			out += c;
		}
	}
	return out;
}

for (const name of fs.readdirSync(ucodeDir)) {
	if (!name.endsWith('.uc'))
		continue;
	const full = path.join(ucodeDir, name);
	const clean = stripUcodeCommentsAndStrings(fs.readFileSync(full, 'utf8'));
	for (const m of clean.matchAll(/import\s*\{([^}]+)\}\s*from\s*""/g)) {
		// Handled on raw source below for module names.
	}
	const rawNoComments = fs.readFileSync(full, 'utf8').replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');
	for (const m of rawNoComments.matchAll(/import\s*\{([^}]+)\}\s*from\s*['"]passwall\.([A-Za-z0-9_]+)['"]/g)) {
		const mod = m[2];
		const syms = ucodeExports.get(mod);
		if (!syms) {
			fail(`${name}: imports unknown module passwall.${mod}`);
			continue;
		}
		for (const item of m[1].split(',')) {
			const orig = item.trim().split(/\s+as\s+/)[0].trim();
			if (orig && !syms.has(orig))
				fail(`${name}: passwall.${mod} does not export ${orig}`);
		}
	}
	for (const m of rawNoComments.matchAll(/import\s*\*\s*as\s+([A-Za-z_][A-Za-z0-9_]*)\s+from\s*['"]passwall\.([A-Za-z0-9_]+)['"]/g)) {
		const alias = m[1], mod = m[2];
		const syms = ucodeExports.get(mod);
		if (!syms) {
			fail(`${name}: imports unknown module passwall.${mod}`);
			continue;
		}
		const re = new RegExp('\\b' + alias + '\\.([A-Za-z_][A-Za-z0-9_]*)', 'g');
		for (const pm of clean.matchAll(re)) {
			if (!syms.has(pm[1]))
				fail(`${name}: ${alias}.${pm[1]} is not exported by passwall.${mod}`);
		}
	}
	const declared = new Set(ucodeBuiltins);
	for (const m of clean.matchAll(/\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)/g))
		declared.add(m[1]);
	for (const m of clean.matchAll(/\b(?:let|const)\s+([^;=\n]+)/g)) {
		for (const part of m[1].split(',')) {
			const nm = part.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)/);
			if (nm) declared.add(nm[1]);
		}
	}
	for (const m of rawNoComments.matchAll(/\bimport\s*\*\s*as\s+([A-Za-z_][A-Za-z0-9_]*)/g))
		declared.add(m[1]);
	for (const m of rawNoComments.matchAll(/\bimport\s*\{([^}]+)\}/g)) {
		for (const item of m[1].split(',')) {
			const parts = item.trim().split(/\s+as\s+/);
			const local = parts[parts.length - 1].trim();
			if (local) declared.add(local);
		}
	}
	for (const m of clean.matchAll(/function(?:\s+[A-Za-z_][A-Za-z0-9_]*)?\s*\(([^)]*)\)/g)) {
		for (const p of m[1].split(',')) {
			const nm = p.trim().replace(/^\.+/, '');
			if (nm) declared.add(nm);
		}
	}
	for (const m of clean.matchAll(/\(([^)]*)\)\s*=>/g)) {
		for (const p of m[1].split(',')) {
			const nm = p.trim().replace(/^\.+/, '');
			if (nm) declared.add(nm);
		}
	}
	const noRe = clean.replace(/(?<=[=(,\[:!&|?])\s*\/(?:\\.|[^/\n])+\/[a-z]*/g, ' ');
	for (const m of noRe.matchAll(/(?<![.\w])([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)) {
		if (!declared.has(m[1]))
			fail(`${name}: undeclared call ${m[1]}()`);
	}
}

if (failed) {
	console.error(failed + ' check(s) failed');
	process.exit(1);
}
console.log('checked ' + jsFiles.length + ' scripts');
