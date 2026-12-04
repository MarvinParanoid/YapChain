import { load } from '/yapwasm.js';
import { runVectors } from '/vectors.js';
try {
  const Y = await load();
  const res = await runVectors(Y, (u) => fetch(u).then((r) => r.json()));
  window.__vectors = { info: Y.info(), results: res };
  document.getElementById('out').textContent = res.map((r) => `${r.ok ? 'PASS' : 'FAIL'} ${r.name} ${r.detail}`).join('\n');
} catch (e) { window.__vectors = { error: String(e && e.stack || e) }; document.getElementById('out').textContent = 'ERROR ' + e; }
