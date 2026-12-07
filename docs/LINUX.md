# Goose3 on Linux

How to build and run the wallet on Linux, with GPU science through the distribution's BOINC client. There is no
Linux download yet: you build it from this repository.

Tested so far on Fedora 42 under WSL2 with an NVIDIA card. Ubuntu 24.04, Debian, Arch Linux and openSUSE
Tumbleweed (also under WSL2) are being tested now, and this page is updated with their results. A PC with Linux
installed directly has not been tried.

## 1. Packages

Ubuntu and Debian:

```sh
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config perl libssl-dev libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev boinc-client git curl
```

Fedora:

```sh
sudo dnf install -y gcc gcc-c++ make cmake pkgconf-pkg-config perl openssl-devel webkit2gtk4.1-devel gtk3-devel libappindicator-gtk3-devel boinc-client git curl
```

Arch Linux:

```sh
sudo pacman -Syu --noconfirm --needed base-devel cmake pkgconf perl openssl webkit2gtk-4.1 gtk3 libayatana-appindicator boinc-nox git curl
```

openSUSE Tumbleweed:

```sh
sudo zypper -n refresh
sudo zypper -n install gcc gcc-c++ make cmake pkg-config perl libopenssl-devel webkit2gtk3-devel gtk3-devel libayatana-appindicator3-devel boinc-client git curl
```

You also need Rust stable (1.100 was used here): see <https://rustup.rs>.

## 2. Build

```sh
git clone --recurse-submodules https://github.com/4gary/goose3.git
cd goose3/node
cargo build --release --locked
cargo test --locked
```

The wallet is `target/release/goosecoin-wallet`.

## 3. Run

```sh
./target/release/goosecoin-wallet
```

Its files are in `~/.local/share/goosecoin-3/` (the key file and settings) and
`~/.local/share/GOOSECOIN-3/science/` (BOINC's own folder). If `XDG_DATA_HOME` is set, both are under it
instead.

## GPU science

The wallet runs `/usr/bin/boinc` as a client of its own, in its own folder and on its own port (31428). You do
not need to enable or start the distribution's BOINC service, and the wallet never touches it. Details are in
[BOINC.md](../node/docs/BOINC.md).

- GPU science starts switched off. You sign in to your Kessler@Home account on the Science screen, then turn it
  on. Off and pause stay until you change them.
- On a PC with Linux installed directly, BOINC needs the NVIDIA driver and its CUDA library from your
  distribution.
- Under WSL2 the card comes from the Windows NVIDIA driver. BOINC started by hand says "No usable GPUs found"
  unless `/usr/lib/wsl/lib` is on its library path; the wallet adds it for its own client.
- `setpriv` (part of util-linux, present on all five) ties the client to the wallet, so the client ends when
  the wallet ends. Without it the wallet does not run a client of its own.
