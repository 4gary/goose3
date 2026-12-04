# The release key

Every Goose3 wallet release is signed by one Ed25519 release key. Its public half is

`94568413ce1bc71a8b8aea1915bbc121fc2cb896ce01145a915b13cbf2a6b7ec`

and it is built into the wallet (`node/crates/goose-update/src/lib.rs`, `ROOT_KEY_HEX`) and into
`node/tools/release_log.py` (`ROOT_KEY`). The private half is kept offline by the maintainer and is moving to a
hardware key. No automated tool or CI job ever holds it.

- **Signing:** the maintainer runs `release_log.py sign` (or signs each file listed by `release_log.py targets` on the
  hardware key and adds each signature with `release_log.py attach`). `attach` checks every signature against the key
  in force and refuses one that does not match. The whole flow is in [RELEASES.md](RELEASES.md).
- **A recovery key** (kept offline, apart from the release key) is the only key that can move the release key. A move
  is a `key` line in the public release log, and wallets follow it after a week.
- **After a theft**, moving the key is not enough on its own: a release the old key signed that is still in its day of
  waiting would install after the move, so each of those is withdrawn too (`prepare withdraw`, signed by the new key).
