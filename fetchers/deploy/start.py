"""Starts one test fetcher (fetchers/a, b or c) against the public Rust test network, with the
bridge of rustnode.py in front of its node. Settings come from the service's variables:

  FETCHER        a | b | c                         (which of the three programs)
  POSITION       0 | 1 | 2                         (its place in the oracle list)
  GENESIS_TIME   the test network's first block time
  NODE_URL       the goosenode the blocks come from (https://...)
  SNAPSHOT_URLS  space-separated goosenodes a finished snapshot goes to (default: NODE_URL)
  PEERS          space-separated "position=https://host" of the other two fetchers
  KESSLER        default https://kesslerathome.org (its public statistics files)
  PORT           where wallets and the other fetchers reach it (Railway sets it)
  CLIENT_IP_HEADER  the header Railway's proxy puts the caller's address in (default X-Real-IP)

The oracle keys are the PUBLIC test keys of goosecoin-3-test (goose3.params.ORACLE_SECRETS): anyone
can sign a test snapshot with them, which is fine for a test network and never for goosecoin-3."""

import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "chain3"))
from goose3 import crypto, params as P  # noqa: E402

env = os.environ
which = env.get("FETCHER", "a")
pos = int(env["POSITION"])
order = sorted((crypto.wallet_keys(s)[0], s) for s in P.ORACLE_SECRETS)
secret = order[pos][1]
node = env["NODE_URL"].rstrip("/")
bridge_port = int(env.get("BRIDGE_PORT", "7200"))
peers = {}
for x in env.get("PEERS", "").split():
    k, v = x.split("=", 1)
    peers[k] = v.rstrip("/")
data = os.path.join(env.get("DATA_DIR", "/tmp/fetcher"), which)
now = time.time()
conf = {
    "position": pos,
    "secret_hex": secret.hex(),
    "listen": "0.0.0.0:%s" % env.get("PORT", "7101"),
    "peers": peers,
    "node": "http://127.0.0.1:%d" % bridge_port,
    "view": which,
    "kessler": env.get("KESSLER", "https://kesslerathome.org"),
    "data_dir": data,
    "net": "goosecoin-3-test",
    "genesis_time": int(env["GENESIS_TIME"]),
    "params_overrides": {},
    "clock": {"v0": now, "r0": now, "scale": 1.0, "skew": 0.0},
    "client_ip_header": env.get("CLIENT_IP_HEADER", "X-Real-IP"),
}
os.makedirs(data, exist_ok=True)
path = os.path.join(data, "conf.json")
with open(path, "w") as f:
    json.dump(conf, f)
here = os.path.dirname(os.path.abspath(__file__))
snap = env.get("SNAPSHOT_URLS", node).split()
bridge = subprocess.Popen([sys.executable, os.path.join(here, "rustnode.py"), str(bridge_port), node] + snap)
time.sleep(1)
root = os.path.abspath(os.path.join(here, "..", ".."))
pp = os.pathsep.join([root, os.path.join(root, "chain3")])
fetcher = subprocess.Popen([sys.executable, "-m", "fetchers." + which, path], cwd=root,
                           env=dict(env, PYTHONPATH=pp))
print("fetcher %s at position %d, node %s, peers %s" % (which, pos, node, peers), flush=True)
# one goes, both go: the service restarts as a whole
while bridge.poll() is None and fetcher.poll() is None:
    time.sleep(2)
for p in (bridge, fetcher):
    if p.poll() is None:
        p.terminate()
sys.exit(1)
