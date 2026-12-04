#!/bin/bash
# Keystore interop, native side. usage: interop.sh native-create <yap> | native-verify <yap>
# Spec (fixed): transfer 1.5 YAP to the localnet alice address, nonce 7, fee 1000, expires 1796366999999.
set -euo pipefail
D=${INTEROP_DIR:-/tmp/yapwasm-interop}; YAP=$2; CHAIN=yapchain-localnet-1
TO=tyap1qvs2a6fu5dhnvdun82w427z2e8th73jk4cg4yz0a2h0a9vvsc59tsyy78qu
mkdir -p "$D"; chmod 700 "$D"
spec() { echo "--to $TO --amount 1500000 --nonce 7 --fee 1000 --expires 1796366999999 --chain-id $CHAIN --yes"; }
case $1 in
native-create)   # keystore created by the native CLI (MODERATE), throwaway password
  rm -rf "$D/cli1"; mkdir -p "$D/cli1"; chmod 700 "$D/cli1"
  printf 'throwaway-native-pw-1\n' > "$D/cli1.pw"; chmod 600 "$D/cli1.pw"
  "$YAP" --home "$D/cli1" --password-file "$D/cli1.pw" keys create nat >/dev/null
  "$YAP" --home "$D/cli1" --password-file "$D/cli1.pw" keys show nat | tee "$D/cli1.show"
  "$YAP" --home "$D/cli1" --password-file "$D/cli1.pw" tx transfer --from nat $(spec) --out "$D/cli1.tx" >/dev/null
  python3 -I - "$D" <<PY
import json,sys,glob
d=sys.argv[1]
ks=open(glob.glob(d+'/cli1/keys/nat.json')[0]).read()
tx=open(d+'/cli1.tx').read().strip()
json.dump({'keystore':ks,'password':'throwaway-native-pw-1','expected_tx_hex':tx},open(d+'/native.json','w'))
PY
  ;;
native-verify)   # keystore created in the browser (MODERATE) used by the native CLI
  rm -rf "$D/cli2" "$D/cli2.tx"; mkdir -p "$D/cli2/keys"; chmod 700 "$D/cli2" "$D/cli2/keys"
  python3 -I - "$D" <<PY
import json,sys
d=sys.argv[1]; j=json.load(open(d+'/browser.json'))
open(d+'/cli2/keys/br.json','w').write(j['keystore'])
open(d+'/cli2.pw','w').write(j['password']+'\n')
PY
  chmod 600 "$D/cli2/keys/br.json" "$D/cli2.pw"
  "$YAP" --home "$D/cli2" --password-file "$D/cli2.pw" keys show br | tee "$D/cli2.show"
  "$YAP" --home "$D/cli2" --password-file "$D/cli2.pw" tx transfer --from br $(spec) --out "$D/cli2.tx" >/dev/null
  python3 -I - "$D" <<PY
import json,sys
d=sys.argv[1]; j=json.load(open(d+'/browser.json'))
tx=open(d+'/cli2.tx').read().strip()
print('browser address :', j['address']); print('native signed == browser signed:', tx==j['signed_hex'])
sys.exit(0 if tx==j['signed_hex'] else 1)
PY
  ;;
esac
