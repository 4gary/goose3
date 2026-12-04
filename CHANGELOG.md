# Changelog

## 1.0.0 (unreleased)

First version of Goose3 in its own repository.

- The Rust node, miner, goose pool, wallet core and wallet app, the Python reference of the rules, the three science
  fetchers and the rules with their test vectors, copied from their development home with no history.
- Version 1.0.0 for every crate and the wallet app; the app is named "Goose3 wallet" where people see it
  (window, installer, Windows file details, package notes). The program file is still `goosecoin-wallet`.
- The wallet makes no sound: its sound code and setting are gone, and CI checks that none comes back.
- CI: build and tests on Linux and Windows, clippy, the rules vectors through both the rules and the node, the Python
  reference and fetcher tests, a repository policy check, and a reproducible-build check. RandomX for the Python reference is
  built from the pinned source (`chain3/native/build_randomx.sh`) instead of a prebuilt library.
- Mining uses RandomX fast mode (a 2 GiB dataset built once per key and shared by the mining threads), several
  times light mode's hash rate, and falls back to light mode when the memory is not there (or `GOOSE_RANDOMX=light`).
  Same hashes; block and share checks stay in light mode. No chain rule changes.
- The wallet's release log and update manifests are signed with ML-DSA-44 (FIPS 204, context `goosecoin|release`),
  the same quantum-safe scheme the chain uses, instead of Ed25519. The release key and the recovery key are built
  into the wallet from 1.0.0 (node/docs/RELEASE-KEY.md); only the recovery key can move the release key. The release
  tool makes and reads key files (`keygen`, `pubkey`) and signs from a key file anywhere, a USB stick included
  (`sign --key-file`). Update URLs point at this repository.
