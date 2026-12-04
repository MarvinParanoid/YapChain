// Disposable static server for the PoC: web/ at /, wasm build at /dist/, reference vectors at /test-vectors/.
// Strict CSP: nothing but same-origin scripts (+ wasm compile), connect only to the given RPC origin.
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path';
const [,, port = '8080', distDir, rpcOrigin = 'http://127.0.0.1:26657'] = process.argv;
const here = path.dirname(new URL(import.meta.url).pathname);
const roots = { '/dist/': distDir, '/test-vectors/': path.join(here, '../../../test-vectors'), '/': path.join(here, '../web') };
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.mjs': 'text/javascript', '.wasm': 'application/wasm', '.json': 'application/json', '.css': 'text/css' };
const csp = `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ${rpcOrigin}; img-src 'self' data:; base-uri 'none'; form-action 'none'`;
http.createServer((req, res) => {
  const u = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  const pre = ['/dist/', '/test-vectors/'].find((p) => u.startsWith(p)) ?? '/';
  const file = path.normalize(path.join(roots[pre], u.slice(pre.length) || 'index.html'));
  if (!file.startsWith(path.normalize(roots[pre]))) { res.writeHead(403).end(); return; }
  fs.readFile(file, (e, buf) => {
    if (e) { res.writeHead(404).end('not found'); return; }
    res.writeHead(200, { 'content-type': types[path.extname(file)] ?? 'application/octet-stream', 'content-security-policy': csp, 'cache-control': 'no-store' });
    res.end(buf);
  });
}).listen(Number(port), '127.0.0.1', () => console.log(`serving on http://127.0.0.1:${port}`));
