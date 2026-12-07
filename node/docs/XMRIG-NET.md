# goosecoin-3-xmrig: a dev wallet and a proof run with stock XMRig

`goosecoin-3-xmrig` is a private network for testing. Its header (format 2, 190 bytes) is the layout stock XMRig mines.
Its coins are play money. Nothing here touches goosecoin-3 or the public test network, and release builds and format 1
do not change.

## The wallet on this network

The wallet app takes a network with `--net`. A build that joins goosecoin-3 by itself refuses any other network unless
`--dev-test-net` is given, so a released wallet cannot land here by a stray flag:

```
goosecoin-wallet --net goosecoin-3-xmrig --dev-test-net --own-node --data <folder> [--peer http://127.0.0.1:8470]
```

- `--own-node` runs the wallet's own node on this network (format 2 is read from the network's constants). Without it
  the wallet is a light wallet and needs `--pool URL`.
- The wallet's data folder defaults to `.../goosecoin-3/goosecoin-3-xmrig`, apart from every other network. A key file
  made here names this network and only opens here.
- A wallet on any network except goosecoin-3 shows the TESTNET tag. The explorer and the light miner read the header
  length from the network (part 4a).

## Proof run on one PC (stock XMRig, node, goosestratum)

Build once: `cargo build --release -p goose-node -p goose-wallet` (gives `goosenode`, `goosestratum`, `goosewallet`).
Everything below listens on this PC only.

1. A key for the miner (any folder, test words only):
   `goosewallet --file miner.key --net goosecoin-3-xmrig new --no-password`, then `... address` for its hex address `ADDR`.
2. The node and its goose pool (the pool is what the shim talks to):
   `goosenode --net goosecoin-3-xmrig --data node-data --alone --pool-name localhost --pool-operator ADDR`
   It listens on `127.0.0.1:8470`.
3. A sign-in for the pool, valid a few hours (`--join-pool` takes the same file):
   `goosewallet --file miner.key --net goosecoin-3-xmrig signin localhost --hours 6 > signin.json`
4. The shim:
   `goosestratum --net goosecoin-3-xmrig --pool http://127.0.0.1:8470 --signin signin.json --listen 127.0.0.1:3333`
5. Stock XMRig, any recent release:
   `xmrig -o 127.0.0.1:3333 -a rx/0 --no-color` (no wallet, no TLS, user and pass can stay blank).
6. Optional: start the dev wallet above with `--peer http://127.0.0.1:8470` to watch the balance and the explorer.

### What to expect

- XMRig logs `new job` lines with height 1 and a difficulty that matches the pool's share target, then `accepted`
  lines at a rate that fits your hash rate.
- goosestratum logs the login, then each submit. A share is a submit that meets the share target; a submit that meets
  the block target is also sent as a block.
- The node's log says when it accepts a block, and the dev wallet shows the height going up and the miner's address
  earning.
- Done when XMRig shows accepted shares and the node accepts at least one block found by XMRig. Blocks come about
  every 30 seconds at the network's hash rate target; at one PC's speed it can take longer, so give it a while.

### If it does not work

- XMRig says `invalid blob` or `unsupported`: the job blob is 190 bytes; check XMRig's version and that `-a rx/0` is set.
- Every share is rejected as low difficulty: the shim sends `(target >> 192) + 1` as 8 little-endian bytes (XMRig's
  check is strict `<`); report the XMRig version and the shim's log lines.
- The shim cannot log in: the sign-in is for the pool name `localhost`; make it again with `goosewallet ... signin`.
