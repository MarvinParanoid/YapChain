#!/bin/bash
# Host-side helper for the e2e test: watches $INTEROP_DIR/fund.req (an address), funds it from the localnet's
# prefunded CLI wallet (alice) with the native CLI, writes fund.done. Disposable; localnet only.
# usage: funder.sh <yap> <localnet dir>
YAP=$1; N=$2; D=${INTEROP_DIR:-/tmp/yapwasm-interop}
RPC=$(python3 -I -c "import json;print(json.load(open('$N/localnet.json'))['rpc'])")
GH=$(python3 -I -c "import json;print(json.load(open('$N/localnet.json'))['genesis_hash'])")
while true; do
  if [ -f "$D/fund.req" ]; then
    A=$(cat "$D/fund.req"); rm -f "$D/fund.req" "$D/fund.done"
    "$YAP" --home "$N/wallet" --password-file "$N/wallet.password" network --rpc "$RPC" --chain-id yapchain-localnet-1 --genesis-hash "$GH" \
      transfer --from alice --to "$A" --amount 10YAP --yes --wait > "$D/fund.log" 2>&1; echo "exit $?" >> "$D/fund.log"
    mv "$D/fund.log" "$D/fund.done"
  fi
  sleep 0.5
done
