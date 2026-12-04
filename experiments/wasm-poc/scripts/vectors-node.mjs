import fs from 'node:fs';
import { load } from '../web/yapwasm.js';
import { runVectors } from '../web/vectors.js';
const dist = process.argv[2];
const Y = await load(new URL('file://' + dist + '/yap_wasm.js'));
const res = await runVectors(Y, (u) => JSON.parse(fs.readFileSync(new URL('../../../' + u.slice(1), import.meta.url))));
for (const r of res) console.log(r.ok ? 'PASS' : 'FAIL', r.name, r.detail);
console.log(Y.info());
process.exit(res.every((r) => r.ok) ? 0 : 1);
