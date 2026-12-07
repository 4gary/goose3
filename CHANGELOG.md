# Changelog

## Unreleased

## 1.7.0 (2026-12-07)

Plain update, no chain change.

- Receive shows a QR code of your address.
- An address book: save, name and pick addresses when you send.
- Mine and Science share the same three top panels, each with a big on/off button.
- Mining is labelled RandomX, the Science tab comes after Mine, and the GPU and CPU tabs have their own icons.
- Sign in to Kessler@Home by pasting your account key.
- Linux: the wallet runs your distro's BOINC as its own science client, and the GPU work dial works there too.
- Open the wallet with your 24 words after a forgotten password, and change the password.
- Save a copy of the sealed key file, and open a wallet from one.
- An optional idle lock (off by default, 15 minutes), with a message when it locks.
- Closing the window keeps the wallet running in the tray; Quit stops everything, including science.
- The Pool tab fills in with real numbers: miner speeds, VAULT PAID, luck, recent blocks and payouts.
- The Science tab shows each GPU's speed, and clearer GPU labels, "last seen" and contract wording.
- Science screens say when a stop did not reach BOINC, and a heat pause survives a failed reading.
- One Kessler user per wallet address: a second link is refused, with a plain explanation of moves and the 7-day wait.
- The wallet asks once before using the Kessler account from your own installed BOINC.
- Mining payouts group into one Activity line per block, and mining pop-ups are off by default and smaller.
- A built-in seed list (two seeds), so a fresh wallet finds peers sooner.
- Plainer words in several places, and small fixes: send warnings shown, settings saved all or nothing, Sign out no longer sticks.

## 1.6.0 (2026-12-06)

Plain update, no chain change. (This also carries the changes planned as 1.5.0; there is no separate 1.5.0.)

- The Mine tab is only about mining: tiles for your mining, a strip with the chain, and a goose pool card.
- The Science tab is only about science (Kessler): a setup strip, science tiles and one controls card.
- A sky-watch scene on the Science tab.
- The Science tab counts finished science tasks per hour.
- The Pool miners list fits its card, and the phone's block tape no longer shows the age.
- Sends and receipts in Activity open the Explorer.
- The Pool tab shows the pool address, and a "Mine solo" switch lets you mine on your own instead of through the goose pool.
- A "Report a bug" button sends a note to your goose pool, which forwards it to the team (the pool gets a small report desk for this).

## 1.4.0 (2026-12-06)

Plain update, no chain change.

- A slimmer wallet: a thinner header and tighter spacing on every tab.
- A bar with the mining and science switches sits on every tab, so you can turn either one on or off from anywhere.
- The Wallet home is compact and fits one window.
- Settings opens with backup, sign a message and Kessler setup.
- The "See all" activity sheet has filter buttons: All, Received, Sent, Mined, Pool, Vault.
- The wallet remembers the peers it has learned, ships a seed list, and warns sooner when it has no peers.
  (This is the fix that was planned as 1.3.2; it ships here.)

## 1.3.1 (2026-12-05)

Plain update, no chain change.

- A wallet on goosecoin-3 refuses the test networks unless it is started with `--dev-test-net`, so a mistyped
  network name cannot take a wallet off the main chain by accident.
- A second send made before the first has reached the node is no longer dropped. It stays saved, you are told in
  plain words, and it is offered again every minute right behind the first.
- Coins received while the wallet was closed show as one "Received while the wallet was closed" line in Activity.
  A node that is behind never replaces a later look at your balance.

## 1.2.0 (2026-12-04)

Plain update, no chain change.

- New Explorer tab: the newest blocks and a block list, a block page, a search box (block number, hash or send id)
  with a Back button, and a send page that looks a send up by its id. It only reads the chain; it sends nothing.
- New Pool tab: your goose pool's own numbers (mining side), and the science vault and where Kessler team 79 stands
  (science side). The wallet reads both from its goose pool and never contacts Kessler itself. Numbers the pool does
  not serve yet are marked COMING.
- A new wallet does not start mining until you turn it on (it used to mine from the first launch).
- Blocks found while mining on your own node are counted and listed.
- The team is read from the BOINC client when no join was tried, so the wallet no longer shows you as having no team.
- Error text no longer says goosecoin-3 has not launched.
- Toasts sit above the tab bar on a narrow window, and the window stops asking for a favicon.
- The goose pool and the node answer two new read-only questions (pool stats, chain stats) that the new tabs use.
  The rules, blocks and shares are unchanged.

## 1.1.0 (2026-12-04)

Plain update, no chain change.

- The wallet links your Kessler@Home account by itself: after you sign in to Kessler@Home in the wallet (or once, for a
  wallet already signed in), it reads your Kessler user ID, puts its `[goose:...]` code in your Kessler user name and
  starts the link. No typing. The code stays in the name: it tells your other wallets the account is taken. A name with
  another wallet's code is never changed, and a linked wallet is never switched. Typing the user ID still works.
- The account key goes only to kesslerathome.org and is never stored, logged or shown (unchanged).
- Settings has a "GPU work" dial (30 to 100 percent) for how much of the time Kessler's science program runs on the GPU.
  Windows, for the science client the wallet runs itself. It only slows science that is running: it never turns science
  on or ends a pause, and quitting puts it back to full before BOINC stops.

## 1.0.0 (2026-12-04)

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
