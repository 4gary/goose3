#!/bin/sh
# Starts one Rust node of the public Rust test network. Settings come from the service's variables:
#   NODE_ROLE      seed | node | pool          (required)
#   GENESIS_TIME   the time of the first block, seconds since 1970, the same on every node (required)
#   PEERS          space-separated https://host addresses of other nodes
#   POOL_NAME      the pool's public host name, no scheme or port (pool only)
#   POOL_OPERATOR  the 64-hex address the pool's own share is paid to (pool only)
#   TRUSTED_PROXY  space-separated addresses (IPs, or a range like 100.64.0.0/10) of the hosting platform's
#                  edge, passed as --proxy: only
#                  then is a client's address read from X-Forwarded-For. Without it every client looks
#                  like the edge to the node's limits and bans, so a warning is printed at start.
#   EXTRA_ARGS     anything else for goosenode (e.g. --test-param NAME=N)
# The chain's folder is named after its CHAIN_ID, so a rule change starts a new folder by itself and
# the old chain's files are kept, never opened with the wrong rules.
set -eu
: "${NODE_ROLE:?set NODE_ROLE to seed, node or pool}"
: "${GENESIS_TIME:?set GENESIS_TIME, the same on every node}"
BASE="${DATA_DIR:-/data}"
# shellcheck disable=SC2086
CID="$(goosenode --net goosecoin-3-test --data "$BASE/probe" --genesis-time "$GENESIS_TIME" ${EXTRA_ARGS:-} --chain-id)"
DATA="$BASE/rust-chain-$(echo "$CID" | cut -c1-16)/$NODE_ROLE"
echo "chain $CID, folder $DATA"
set -- --net goosecoin-3-test --data "$DATA" --public --listen "0.0.0.0:${PORT:-8470}" --genesis-time "$GENESIS_TIME"
case "$NODE_ROLE" in
  seed) set -- "$@" --alone ;;
  node) ;;
  pool)
    : "${POOL_NAME:?set POOL_NAME}"; : "${POOL_OPERATOR:?set POOL_OPERATOR}"
    set -- "$@" --pool-name "$POOL_NAME" --pool-operator "$POOL_OPERATOR" ;;
  *) echo "unknown NODE_ROLE $NODE_ROLE" >&2; exit 2 ;;
esac
for p in ${PEERS:-}; do set -- "$@" --peer "$p"; done
for x in ${TRUSTED_PROXY:-}; do set -- "$@" --proxy "$x"; done
case " ${EXTRA_ARGS:-} " in
  *" --proxy "*) ;;
  *) [ -n "${TRUSTED_PROXY:-}" ] || echo "WARNING: no TRUSTED_PROXY and no --proxy: behind a hosting proxy every client looks like one address to the limits and bans" >&2 ;;
esac
# shellcheck disable=SC2086
exec goosenode "$@" ${EXTRA_ARGS:-}
