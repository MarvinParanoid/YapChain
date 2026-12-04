import json,glob,sys
rows=[]
for f in sorted(glob.glob('results/measure-*-*.json')):
    d=json.load(open(f))
    for c in d['cases']:
        def g(k): return c.get(k)
        rows.append((d['engine'],d['profile'],c['preset'],c['where'],g('create_ms'),g('unlock_call_ms'),g('create_maxgap_ms'),g('unlock_maxgap_ms'),(g('mem_after_unlock') or 0)/2**20,(c.get('rss') or {}).get('deltaMiB'),g('sign_avg_ms'),c.get('error')))
print('| engine/profile | preset | where | create ms | unlock ms | max UI gap create/unlock ms | wasm mem MiB | browser RSS delta MiB | sign ms | error |')
print('|---|---|---|---|---|---|---|---|---|---|')
f=lambda v: '-' if v is None else (f'{v:.0f}' if v>=10 else f'{v:.2f}')
for r in rows: print(f'| {r[0]}/{r[1]} | {r[2]} | {r[3]} | {f(r[4])} | {f(r[5])} | {f(r[6])} / {f(r[7])} | {r[8]:.0f} | {f(r[9])} | {f(r[10])} | {r[11] or ""} |')
print()
for f_ in sorted(glob.glob('results/measure-*-*.json')):
    d=json.load(open(f_)); i=d['init']
    print(f"{d['engine']}/{d['profile']} instantiate_ms (3 cold pages):", [round(x['instantiate_ms'],1) for x in i])
print(json.dumps(json.load(open(f_))['sizes']))
