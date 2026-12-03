#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Entrypoint of the CometBFT container (M2.7, ADR-0031).
#
#   start (default)  check the node home, wait until this node's yapd answers on the ABCI socket
#                    (readiness, no fixed sleep), then exec `cometbft start` (it becomes PID 1 and handles
#                    SIGTERM itself: graceful shutdown, nothing half-written)
#   version | show-node-id | show-validator | inspect | help
#                    read-only commands, passed to cometbft unchanged
#   init             only on a fresh home (no validator key, no signing state): never touches an existing identity
#   <anything else>  refused (M2.8.5 OPS-3): `node` and `run` are CometBFT's aliases of `start` and would skip the
#                    checks below; `unsafe-reset-all` / `reset ...` / `rollback` would zero or rewind the signing
#                    state or delete the RETIRED marker. Maintenance goes through scripts/ops/yapnode.py.
#   A --home other than $CMTHOME is refused for every command.
#
# Environment: CMTHOME (default /var/lib/cometbft), YAP_ABCI_SOCKET (default /run/yap/abci/yapd.sock),
# YAP_ABCI_WAIT_MS (default 120000). It never creates, modifies or deletes keys, genesis or data: an
# uninitialised home is an error (initialise it with scripts/ops/yapnode.py).
set -eu

home="${CMTHOME:-/var/lib/cometbft}"
socket="${YAP_ABCI_SOCKET:-/run/yap/abci/yapd.sock}"
wait_ms="${YAP_ABCI_WAIT_MS:-120000}"

die() {
    echo "cometbft-entrypoint: $*" >&2
    exit 1
}

# Every --home must be this home: the checks below look at $home only.
prev=""
for a in "$@"; do
    case "$a" in
        --home=*) [ "${a#--home=}" = "$home" ] || die "--home ${a#--home=} differs from CMTHOME $home; refused";;
    esac
    if [ "$prev" = "--home" ] && [ "$a" != "$home" ]; then
        die "--home $a differs from CMTHOME $home; refused"
    fi
    prev="$a"
done

cmd="${1:-start}"
case "$cmd" in
    start) ;;
    version|show-node-id|show-validator|inspect|help|--help|-h)
        exec /usr/local/bin/cometbft "$@";;
    init)
        [ ! -e "$home/config/priv_validator_key.json" ] && [ ! -e "$home/data/priv_validator_state.json" ] \
            || die "init refused: $home already has a validator key or signing state (an identity is never re-initialised)"
        exec /usr/local/bin/cometbft "$@";;
    *)
        die "command '$cmd' refused: this image runs only start, init (fresh home), version, show-node-id, show-validator, inspect; node maintenance goes through scripts/ops/yapnode.py (docs/operations.md §18)";;
esac

for f in config/config.toml config/genesis.json config/node_key.json config/priv_validator_key.json; do
    [ -f "$home/$f" ] || die "$home/$f is missing: the node home is not initialised (scripts/ops/yapnode.py init)"
    [ -r "$home/$f" ] || die "$home/$f is not readable by uid $(id -u)"
done
[ -d "$home/data" ] && [ -w "$home/data" ] || die "$home/data is missing or not writable by uid $(id -u)"
# Validator recovery (M2.8.4d, docs/operations.md §18). A retired node (its signing state left with a handover
# archive, or decommissioned) never starts again. The signing state is never recreated: CometBFT would exit on a
# missing file, but only after loading the key; refusing here keeps the reason explicit.
[ ! -e "$home/data/RETIRED" ] || die "this node is RETIRED ($(tr -d '\n' < "$home/data/RETIRED" | cut -c1-200)); it must never start again"
[ -f "$home/data/priv_validator_state.json" ] \
    || die "data/priv_validator_state.json is missing; the signing state is never recreated (docs/operations.md §18)"
# The genesis must be the one the node was configured with (yapnode.py configure records its SHA-256).
# CometBFT alone would keep the genesis stored in its database and silently ignore a replaced file.
if [ -f "$home/config/genesis.json.sha256" ]; then
    want="$(tr -d ' \n' < "$home/config/genesis.json.sha256")"
    got="$(sha256sum "$home/config/genesis.json" | cut -d' ' -f1)"
    [ "$got" = "$want" ] || die "config/genesis.json has SHA-256 $got but this node was configured with $want; refusing to start (restore the original genesis; a genesis is never replaced)"
else
    echo "cometbft-entrypoint: warning: no config/genesis.json.sha256 (node not configured by yapnode.py)" >&2
fi
# The application must be this node's yapd on the shared socket, never a TCP address.
grep -Eq "^proxy_app = \"unix://${socket}\"\$" "$home/config/config.toml" \
    || die "config.toml proxy_app is not unix://${socket}"

# ADR-0033 configuration rules (also checked by yapnode.py configure): C1 mempool recheck on and a flood
# mempool, C2 mempool limits >= the chain's max_tx_bytes, and hybrid block production (a positive heartbeat).
# Values are read per [section] so that equally named keys of other sections do not match.
value() {  # value <section> <key>
    awk -v want="$1" -v key="$2" '
        /^[[:space:]]*\[/ { gsub(/[][[:space:]]/, ""); section = $0; next }
        section == want && $1 == key && $2 == "=" { v = $3; gsub(/"/, "", v); print v; exit }
    ' "$home/config/config.toml"
}
[ "$(value mempool recheck)" = "true" ] || die "mempool.recheck must be true (rule C1, ADR-0033)"
[ "$(value mempool type)" = "flood" ] || die "mempool.type must be \"flood\" (ADR-0033)"
app_max_tx=$(sed -n 's/.*"max_tx_bytes": *\([0-9][0-9]*\).*/\1/p' "$home/config/genesis.json" | head -n 1)
[ -n "$app_max_tx" ] || die "config/genesis.json has no app_state params.max_tx_bytes"
for k in max_tx_bytes max_txs_bytes; do
    v=$(value mempool "$k")
    case "$v" in ''|*[!0-9]*) die "mempool.$k is not an integer";; esac
    [ "$v" -ge "$app_max_tx" ] || die "mempool.$k $v is below the chain's max_tx_bytes $app_max_tx (rule C2, ADR-0033)"
done
case "$(value consensus create_empty_blocks_interval)" in
    ''|0|0s|0ms|-*) die "consensus.create_empty_blocks_interval must be positive (hybrid block production, ADR-0033)";;
esac

# Supported configuration only (M2.9.1, compensating controls for the CometBFT dependency findings): the gRPC
# listener (the only user of golang.org/x/net/http2 and google.golang.org/grpc server code), the experimental go-libp2p
# transport (the only user of pion/dtls, pion/stun) and a remote signer (FilePV only, ADR-0037) are refused. CometBFT
# also reads CMT_* environment overrides (viper): none is accepted, so the file above is the whole configuration.
[ -z "$(value rpc grpc_laddr)" ] || die "rpc.grpc_laddr must be empty: the gRPC listener is not a supported configuration (M2.9.1)"
[ "$(value '' abci)" = "socket" ] || die "abci must be \"socket\": the gRPC ABCI client is not a supported configuration (M2.9.1)"
[ "$(value p2p.libp2p enabled)" != "true" ] || die "p2p.libp2p.enabled must be false: the experimental go-libp2p transport is not supported (M2.9.1)"
[ -z "$(value '' priv_validator_laddr)" ] || die "priv_validator_laddr must be empty: only the file signer is supported (ADR-0037)"
if env | grep -q '^CMT_'; then
    die "CMT_* environment overrides are refused ($(env | sed -n 's/^\(CMT_[A-Za-z0-9_]*\)=.*/\1/p' | tr '\n' ' ')): configuration comes from config.toml only"
fi

echo "cometbft-entrypoint: waiting for yapd on ${socket} (up to ${wait_ms} ms)" >&2
/usr/local/bin/yap-abci-probe --socket "$socket" --wait-ms "$wait_ms" \
    || die "yapd does not answer on ${socket}; not starting CometBFT"
exec /usr/local/bin/cometbft start --home "$home"
