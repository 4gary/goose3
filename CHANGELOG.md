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
