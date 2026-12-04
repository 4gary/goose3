"""The public release log of the goosecoin-3 wallet: write a line, sign it, check the log, append to it.

g's release key hardening (card 08:46 UTC 12-02): every release goes in a public, append-only log, and
wallets wait one day before installing an update by themselves. The format and the wallet's rules are in
node/docs/RELEASES.md; the wallet's own check is node/crates/goose-update (same rules, in Rust).

One line per entry:   <Ed25519 signature, 128 hex> <entry JSON>
The signature covers b"goosecoin release log v1\\n" + the entry JSON, byte for byte as in the line.

    # with the release files in DIR and the current log (the release-log branch's goosecoin-wallet.log):
    python3 release_log.py manifest --version 3.0.1 --dist DIR                 # goosecoin-wallet-manifest.json + SHA256SUMS.txt
    python3 release_log.py prepare release --version 3.0.1 --dist DIR --log goosecoin-wallet.log
    # then on the signing device, one of:
    python3 release_log.py sign --dist DIR --log goosecoin-wallet.log [--key-file ~/goosecoin-release-key.txt]
    python3 release_log.py targets --dist DIR --log goosecoin-wallet.log       # hardware key: what to sign, then
    python3 release_log.py attach entry --dist DIR --log goosecoin-wallet.log --sig-file entry.sig   # (and the manifest, SHA256SUMS.txt)
    # anyone, anywhere:
    python3 release_log.py verify goosecoin-wallet.log
    python3 release_log.py check --dist DIR --log goosecoin-wallet.log      # a downloaded release, against the log
    # the release-log workflow (CI): checks the new line against the log and every file of the release, then appends it
    python3 release_log.py append goosecoin-wallet.log DIR/release-log-entry.txt --dist DIR --tag TAG

`prepare` also takes `withdraw --version V --why "..."` (pull a release back during the wait) and
`key --new-key HEX --why "..."` (move to a new release key; signed by the old one).

This tool never sees a key except in `sign`, which reads a key file on the signing device and nowhere else.
Run it with python3 -I. It needs only the standard library and wallet/testnet/ed25519.py.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
# pure-Python Ed25519, the same scheme the release key uses today; loaded by its path, so nothing else in
# that folder can stand in for a standard module
_spec = importlib.util.spec_from_file_location("goose_ed25519", os.path.join(REPO, "wallet", "testnet", "ed25519.py"))
ed25519 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ed25519)

DOMAIN = b"goosecoin release log v1\n"
LOG_NAME = "goosecoin-wallet"
ROOT_KEY = "94568413ce1bc71a8b8aea1915bbc121fc2cb896ce01145a915b13cbf2a6b7ec"
# the only key that may sign a `key` line (goose_update::official::RECOVERY_KEY_HEX); empty until g makes one
RECOVERY_KEY = ""
MANIFEST = "goosecoin-wallet-manifest.json"     # not manifest.json: goosecoin-2's wallets read that one
MAX_PACKAGE = 64 << 20
MAX_MANIFEST = 64 << 10                         # goose_update::MAX_MANIFEST_BYTES
RELEASES_URL = "https://github.com/4gary/goosecoin/releases/download/"
MAX_LINE = 2048
MAX_LOG = 4 << 20
MAX_INT = 1 << 53
ZERO = "0" * 64
VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX128 = re.compile(r"^[0-9a-f]{128}$")
TAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
KIND_RE = re.compile(r"^[A-Za-z0-9_]{1,32}$")
ENTRY_JSON = "release-log-entry.json"
TO_SIGN = "release-log-entry.to-sign"
LINE_FILE = "release-log-entry.txt"


class Bad(Exception):
    pass


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def version(s):
    m = VERSION_RE.fullmatch(s or "")
    if not m:
        raise Bad(f"version {s!r} is not like 1.2.3")
    return tuple(int(x) for x in m.groups())


def words_ok(w):
    return isinstance(w, str) and len(w.encode()) <= 300 and not any(ord(c) < 32 or 127 <= ord(c) < 160 for c in w)


def entry_json(e):
    """One spelling: keys sorted, no spaces, ASCII only."""
    return json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _no_constant(c):
    raise ValueError(c)


def _plain(v, depth=0):
    """Only what every JSON reader reads the same way: no deep nesting, no lone surrogates, no floats."""
    if depth > 16:
        raise Bad("the entry is nested too deep")
    if isinstance(v, dict):
        for k, x in v.items():
            _plain(k, depth + 1)
            _plain(x, depth + 1)
    elif isinstance(v, list):
        for x in v:
            _plain(x, depth + 1)
    elif isinstance(v, str):
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:
            raise Bad("the entry has a broken character")
    elif isinstance(v, float):
        raise Bad("the entry has a number with a fraction")
    elif isinstance(v, int) and not isinstance(v, bool) and not 0 <= v <= MAX_INT:
        # the wallet (serde_json) reads numbers past a float's range as no number at all: a line it would
        # refuse must never reach the log, so only whole numbers every JSON reader reads exactly
        raise Bad("the entry has a whole number outside 0 to 2^53")


def loads_entry(body):
    """The entry, strictly: one spelling only (sorted keys, no spaces, ASCII), as entry_json writes it."""
    try:
        e = json.loads(body, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise Bad("the entry is not JSON")
    if not isinstance(e, dict):
        raise Bad("the entry is not a JSON object")
    _plain(e)
    if entry_json(e) != body:
        raise Bad("the entry is not written in its one spelling (sorted keys, no spaces, ASCII)")
    return e


def check_line(line, n, prev, key):
    """One line, as the wallet checks it. Returns (entry dict, key after it)."""
    if len(line.encode()) > MAX_LINE:
        raise Bad("longer than its bound")
    if len(line) < 130 or line[128] != " " or not HEX128.fullmatch(line[:128]):
        raise Bad("not <signature> <entry>")
    body = line[129:]
    e = loads_entry(body)
    # a key move is signed by the recovery key when there is one; everything else by the key in force
    signer = RECOVERY_KEY if (e.get("kind") == "key" and RECOVERY_KEY) else key
    if not ed25519.verify(bytes.fromhex(signer), DOMAIN + body.encode(), bytes.fromhex(line[:128])):
        raise Bad("the signature is not the release key's" if signer == key
                  else "a key move must be signed by the recovery key")
    return check_entry(body, n, prev, key)


def signer_of(body, key):
    """The key that must sign this entry."""
    e = loads_entry(body)
    return RECOVERY_KEY if (e.get("kind") == "key" and RECOVERY_KEY) else key


def check_entry(body, n, prev, key):
    """Everything about a line but its signature. Returns (entry dict, key after it)."""
    e = loads_entry(body)
    if not isinstance(e, dict):
        raise Bad("the entry is not a JSON object")
    if e.get("log") != LOG_NAME:
        raise Bad(f"an entry of another log ({e.get('log')!r})")
    if type(e.get("n")) is not int or e["n"] != n:
        raise Bad(f"numbered {e.get('n')!r}, expected {n}")
    if e.get("prev") != prev:
        raise Bad("prev is not the SHA-256 of the line before")
    t = e.get("time")
    if type(t) is not int or not 0 <= t < 1 << 40:
        raise Bad("no time")
    common = {"log", "n", "prev", "time", "kind"}
    kind = e.get("kind")

    def only(extra):
        unknown = set(e) - common - set(extra)
        if unknown:
            raise Bad(f"unknown field {sorted(unknown)[0]}")
        for k in extra:
            if not isinstance(e.get(k), str):
                raise Bad(f"no text {k}")

    if kind == "release":
        only(["version", "tag", "manifest_sha256", "sums_sha256"])
        version(e["version"])
        if not TAG_RE.fullmatch(e["tag"]):
            raise Bad("the tag has other characters")
        for k in ("manifest_sha256", "sums_sha256"):
            if not HEX64.fullmatch(e[k]):
                raise Bad(f"{k} is not 64 lower-case hex digits")
    elif kind == "withdraw":
        only(["version", "why"])
        version(e["version"])
        if not words_ok(e["why"]):
            raise Bad("why is too long or has control characters")
    elif kind == "key":
        only(["new_key", "why"])
        if not HEX64.fullmatch(e["new_key"]):
            raise Bad("new_key is not 64 lower-case hex digits")
        if e["new_key"] == key:
            raise Bad("the new key is the same key")
        if not words_ok(e["why"]):
            raise Bad("why is too long or has control characters")
        key = e["new_key"]
    elif not (isinstance(kind, str) and KIND_RE.fullmatch(kind)):
        raise Bad("the kind has other characters")
    return e, key


def read_log(path, root=ROOT_KEY):
    """The whole log, checked from line 1. Returns (entries, lines, key in force)."""
    raw = open(path, "rb").read() if os.path.exists(path) else b""
    if len(raw) > MAX_LOG:
        raise Bad("the release log is larger than its bound")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Bad("the release log is not UTF-8 text")
    if text and not text.endswith("\n"):
        raise Bad("the release log does not end with a new line")
    lines = text[:-1].split("\n") if text else []
    entries, prev, key, top = [], ZERO, root, None
    for i, line in enumerate(lines):
        try:
            e, key = check_line(line, i, prev, key)
        except Bad as x:
            raise Bad(f"release log line {i + 1}: {x}")
        if e["kind"] == "release":
            v = version(e["version"])
            if top is not None and v <= top:
                raise Bad(f"release log line {i + 1}: version {e['version']} is not above the last release")
            top = v
        entries.append(e)
        prev = sha256(line.encode())
    return entries, lines, key


PACKAGES = ("goosecoin-wallet-linux-x86_64", "goosecoin-wallet-windows-x86_64")


def read_sums(path):
    """SHA256SUMS.txt exactly as sha256sum writes it: one `<sha256>  <file>` line per file."""
    try:
        text = open(path, "rb").read().decode("ascii")
    except UnicodeDecodeError:
        raise Bad("SHA256SUMS.txt is not plain text")
    if not text.endswith("\n"):
        raise Bad("SHA256SUMS.txt does not end with a new line")
    sums = {}
    for i, line in enumerate(text[:-1].split("\n")):
        # a name starts with a letter or digit: never read as an option by a command it is given to
        m = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]{0,99})", line)
        if not m:
            raise Bad(f"SHA256SUMS.txt line {i + 1} is not `<sha256>  <file>`")
        if m.group(2) in sums:
            raise Bad(f"SHA256SUMS.txt lists {m.group(2)} twice")
        sums[m.group(2)] = m.group(1)
    if not sums:
        raise Bad("SHA256SUMS.txt lists no file")
    return sums


def check_sig(dist, name, key):
    """<name>.sig (hex text) must be the key's signature of <name>'s exact bytes, as wallets check it."""
    p = os.path.join(dist, name + ".sig")
    if not os.path.exists(p):
        raise Bad(f"{name}.sig is missing (wallets would refuse the release)")
    s = open(p, "rb").read().decode("ascii", "replace").strip().lower()
    if not HEX128.fullmatch(s):
        raise Bad(f"{name}.sig is not a signature")
    if not ed25519.verify(bytes.fromhex(key), open(os.path.join(dist, name), "rb").read(), bytes.fromhex(s)):
        raise Bad(f"{name}.sig is not a signature by the release key that signed the line ({key})")


# what may be in a release folder besides the files SHA256SUMS.txt lists: what g uploads after signing
# (and the two files `prepare` leaves in g's own folder, which never go on a release)
SIGNING_FILES = (MANIFEST, MANIFEST + ".sig", "SHA256SUMS.txt", "SHA256SUMS.txt.sig", LINE_FILE, ENTRY_JSON, TO_SIGN)


def check_release(dist, e, key, complete=True):
    """Every file of a release against its checked log entry `e`, signed by `key`: the manifest and
    SHA256SUMS.txt hash to the entry and carry the key's signatures; the manifest names both programs, each
    on the project's release page and within the wallet's bounds; and every file is exactly the one both
    lists name. With complete=False (a person checking the files they downloaded) a listed file that is not
    in the folder is skipped instead of refused. Returns the names of the files checked."""
    man_p, sums_p = os.path.join(dist, MANIFEST), os.path.join(dist, "SHA256SUMS.txt")
    for p in (man_p, sums_p):
        if not os.path.exists(p):
            raise Bad(f"{os.path.basename(p)} is not in {dist}")
    mb = open(man_p, "rb").read()
    if len(mb) > MAX_MANIFEST:
        raise Bad(f"{MANIFEST} is larger than the wallet's bound")
    if sha256(mb) != e["manifest_sha256"]:
        raise Bad(f"the release's {MANIFEST} is not the one in the entry")
    if sha256(open(sums_p, "rb").read()) != e["sums_sha256"]:
        raise Bad("the release's SHA256SUMS.txt is not the one in the entry")
    check_sig(dist, MANIFEST, key)
    check_sig(dist, "SHA256SUMS.txt", key)
    try:
        m = json.loads(mb, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise Bad(f"{MANIFEST} is not JSON")
    if not isinstance(m, dict) or m.get("version") != e["version"] or m.get("tag") != e["tag"]:
        raise Bad(f"{MANIFEST} names another version or tag than the entry")
    pkgs = m.get("packages")
    if not isinstance(pkgs, dict):
        raise Bad(f"{MANIFEST} has no packages")
    for name in PACKAGES:
        # every wallet looks only at the newest release: one without its program would stop its updates
        if name not in pkgs:
            raise Bad(f"the release has no {name} (wallets on that system could not update)")
    sums = read_sums(sums_p)
    checked = []
    for k, p in sorted(pkgs.items()):
        # the wallet's own bounds (goose_update::check_manifest): a line it would refuse is not logged
        f = p.get("file") if isinstance(p, dict) else None
        if not (isinstance(f, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,100}", f) and not f.startswith(".")):
            raise Bad(f"the package {k} has a bad file name")
        if f != k:
            raise Bad(f"the package {k} names another file ({f})")
        if type(p.get("size")) is not int or not 0 < p["size"] <= MAX_PACKAGE:
            raise Bad(f"the package {k} is outside the size bound")
        if not (isinstance(p.get("sha256"), str) and HEX64.fullmatch(p["sha256"])):
            raise Bad(f"the package {k} has no SHA-256")
        if p.get("url") != f"{RELEASES_URL}{e['tag']}/{f}":
            raise Bad(f"the package {k} is not on the project's release page")
        if sums.get(f) != p["sha256"]:
            raise Bad(f"SHA256SUMS.txt does not list {f} with the manifest's SHA-256")
        fp = os.path.join(dist, f)
        if not os.path.exists(fp):
            if complete:
                raise Bad(f"{f} is not in {dist}")
            continue
        if os.path.getsize(fp) != p["size"]:
            raise Bad(f"{f} is not the size the manifest names")
    for f, h in sorted(sums.items()):
        fp = os.path.join(dist, f)
        if not os.path.exists(fp):
            if complete:
                raise Bad(f"{f} (listed in SHA256SUMS.txt) is not in {dist}")
            continue
        if sha256(open(fp, "rb").read()) != h:
            raise Bad(f"{f} is not the file SHA256SUMS.txt names")
        checked.append(f)
    if complete:
        for n in sorted(os.listdir(dist)):
            if n not in sums and n not in SIGNING_FILES:
                raise Bad(f"{n} is on the release but not in SHA256SUMS.txt")
    return checked


def show_programs(dist):
    """What the manifest in DIST will make every wallet install, for g to compare before signing."""
    man = os.path.join(dist, MANIFEST)
    if not os.path.exists(man):
        return
    try:
        m = json.load(open(man))
    except ValueError:
        raise Bad(f"{MANIFEST} is not JSON")
    pkgs = m.get("packages") if isinstance(m, dict) else None
    if not isinstance(pkgs, dict) or not all(isinstance(p, dict) for p in pkgs.values()):
        raise Bad(f"{MANIFEST} has no list of packages")
    print("The programs every wallet will install. Compare each SHA-256 with the draft release's notes,")
    print("read on ANOTHER device (your phone), before you sign:")
    for k, p in sorted(pkgs.items()):
        fp = os.path.join(dist, str(p.get("file", "")))
        here = ""
        if os.path.isfile(fp):
            if sha256(open(fp, "rb").read()) != p.get("sha256"):
                raise Bad(f"{k} in this folder is not the program the manifest names")
            here = "  (the file in this folder matches)"
        print(f"  {p.get('sha256')}  {k}{here}")


def cmd_manifest(a):
    """manifest.json (the format of wallet/wallet/installer/release_sign.py) and SHA256SUMS.txt for a release
    of the Rust wallet: the bare programs wallets update from, and every goosecoin-wallet* file in DIR."""
    version(a.version)
    tag = a.tag or f"goosecoin-wallet-{a.version}"
    pkgs = {}
    for name in PACKAGES:
        p = os.path.join(a.dist, name)
        if os.path.exists(p):
            pkgs[name] = {"file": name, "size": os.path.getsize(p), "sha256": sha256(open(p, "rb").read()),
                          "url": f"{RELEASES_URL}{tag}/{name}"}
    if not pkgs:
        raise Bad(f"none of {', '.join(PACKAGES)} is in {a.dist}")
    man = {"version": a.version, "tag": tag, "published": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "packages": pkgs, "chains": {}}
    with open(os.path.join(a.dist, MANIFEST), "wb") as f:
        f.write(json.dumps(man, indent=1, sort_keys=True).encode())
    files = sorted(n for n in os.listdir(a.dist)
                   if n.startswith("goosecoin-wallet") and n != MANIFEST and not n.endswith((".sig", ".log")))
    with open(os.path.join(a.dist, "SHA256SUMS.txt"), "w", newline="\n") as f:
        f.write("".join(f"{sha256(open(os.path.join(a.dist, n), 'rb').read())}  {n}\n" for n in files))
    print(f"Wrote {MANIFEST} ({', '.join(pkgs)}) and SHA256SUMS.txt ({len(files)} files) for {a.version} / {tag}.")


def cmd_prepare(a):
    entries, lines, key = read_log(a.log, a.root)
    e = {"log": LOG_NAME, "n": len(lines), "prev": sha256(lines[-1].encode()) if lines else ZERO,
         "time": int(a.time if a.time is not None else time.time()), "kind": a.kind}
    if a.kind == "release":
        version(a.version)
        tag = a.tag or f"goosecoin-wallet-{a.version}"
        man = os.path.join(a.dist, MANIFEST)
        sums = os.path.join(a.dist, "SHA256SUMS.txt")
        m = json.load(open(man))
        if m.get("version") != a.version or m.get("tag") != tag:
            raise Bad(f"{man} is for {m.get('version')} / {m.get('tag')}, not {a.version} / {tag}")
        e.update(version=a.version, tag=tag, manifest_sha256=sha256(open(man, "rb").read()),
                 sums_sha256=sha256(open(sums, "rb").read()))
    elif a.kind == "withdraw":
        version(a.version)
        e.update(version=a.version, why=a.why or "")
    else:
        e.update(new_key=(a.new_key or "").lower(), why=a.why or "")
    body = entry_json(e)
    check_entry(body, len(lines), e["prev"], key)            # only the signature is left to make
    os.makedirs(a.dist, exist_ok=True)
    with open(os.path.join(a.dist, ENTRY_JSON), "w", newline="\n") as f:
        f.write(body)
    with open(os.path.join(a.dist, TO_SIGN), "wb") as f:
        f.write(DOMAIN + body.encode())
    print(f"Line {e['n']} of the release log ({a.kind}), to be signed by the key {key}:\n\n  {body}\n")
    print("Sign it with `sign` (a key file on the offline PC) or, with a hardware key, sign the files the")
    print("`targets` command lists and give each signature to `attach` (node/docs/RELEASE-KEY.md).")


# what gets signed, by name: the file whose exact bytes are signed, and where its signature goes
def _targets(dist):
    t = {"entry": (TO_SIGN, None)}
    for name in (MANIFEST, "SHA256SUMS.txt"):
        if os.path.exists(os.path.join(dist, name)):
            t[name] = (name, name + ".sig")
    return t


def _store(a, what, sig_hex, key):
    target, sig_name = _targets(a.dist)[what]
    msg = open(os.path.join(a.dist, target), "rb").read()
    if what == "entry":
        key = signer_of(open(os.path.join(a.dist, ENTRY_JSON)).read(), key)
    if not ed25519.verify(bytes.fromhex(key), msg, bytes.fromhex(sig_hex)):
        raise Bad(f"that signature of {target} is not by the release key in force ({key})")
    if sig_name:
        with open(os.path.join(a.dist, sig_name), "w", newline="\n") as f:
            f.write(sig_hex + "\n")
        print(f"OK: {sig_name} written.")
        return
    entries, lines, key = read_log(a.log, a.root)
    body = open(os.path.join(a.dist, ENTRY_JSON)).read()
    if DOMAIN + body.encode() != msg:
        raise Bad(f"{TO_SIGN} does not match {ENTRY_JSON}: run prepare again")
    line = f"{sig_hex} {body}"
    check_line(line, len(lines), sha256(lines[-1].encode()) if lines else ZERO, key)
    with open(os.path.join(a.dist, LINE_FILE), "w", newline="\n") as f:
        f.write(line + "\n")
    print(f"OK: {LINE_FILE} written (line {len(lines)}). Upload it with the release, or paste the line into the"
          " release-log workflow.")


def cmd_targets(a):
    _, _, key = read_log(a.log, a.root)
    show_programs(a.dist)
    print(f"The key in force: {key}. Sign each file's exact bytes (pure Ed25519, no hashing first):")
    for what, (target, _) in _targets(a.dist).items():
        print(f"  {what:15} {os.path.join(a.dist, target)}")


def confirm(a):
    """A typed "yes" after g has read what is about to be signed (--yes only for tests and scripts)."""
    if a.yes:
        return
    try:
        answer = input("Type yes to sign: ")
    except EOFError:
        answer = ""
    if answer.strip() != "yes":
        raise Bad("nothing was signed")


def cmd_sign(a):
    """Signs everything in DIR that this key file is the signer of: only on the offline PC."""
    _, _, key = read_log(a.log, a.root)
    seed = bytes.fromhex(open(os.path.expanduser(a.key_file)).read().strip())
    mine = ed25519.public_key(seed).hex()
    body = open(os.path.join(a.dist, ENTRY_JSON)).read()
    todo = [(what, target) for what, (target, _) in _targets(a.dist).items()
            if (signer_of(body, key) if what == "entry" else key) == mine]
    if not todo:
        raise Bad(f"that key file is not the key that signs these (the release key in force is {key})")
    print(f"The release log line to sign:\n\n  {body}\n")
    show_programs(a.dist)
    confirm(a)
    for what, target in todo:
        _store(a, what, ed25519.sign(seed, open(os.path.join(a.dist, target), "rb").read()).hex(), key)


def cmd_attach(a):
    """One signature made elsewhere (a hardware key): hex text, or a file of 64 raw bytes."""
    _, _, key = read_log(a.log, a.root)
    if a.sig_file:
        raw = open(a.sig_file, "rb").read()
        s = raw.hex() if len(raw) == 64 else raw.decode("ascii", "replace").strip().lower()
    else:
        s = (a.sig or "").strip().lower()
    if not HEX128.fullmatch(s):
        raise Bad("the signature is not 64 bytes (128 hex digits)")
    if a.what not in _targets(a.dist):
        raise Bad(f"nothing called {a.what} to sign in {a.dist}")
    _store(a, a.what, s, key)


def cmd_pem(a):
    """The key file as a standard PKCS#8 PEM file, for loading into a hardware key (ykman piv keys import).
    Only on the offline PC; the PEM file is as secret as the key file: delete it once it is loaded."""
    seed = bytes.fromhex(open(os.path.expanduser(a.key_file)).read().strip())
    if len(seed) != 32:
        raise Bad("the key file is not a 32-byte key")
    out = os.path.expanduser(a.out)
    d = os.path.dirname(os.path.abspath(out))
    while True:
        if os.path.exists(os.path.join(d, ".git")):
            raise Bad("refusing to write a private key inside a git repository")
        if os.path.dirname(d) == d:
            break
        d = os.path.dirname(d)
    import base64
    der = bytes.fromhex("302e020100300506032b657004220420") + seed
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(der).decode() + "\n-----END PRIVATE KEY-----\n")
    print(f"Wrote {out} (public key {ed25519.public_key(seed).hex()}). Delete it after the import.")


def cmd_verify(a):
    entries, lines, key = read_log(a.log, a.root)
    for e in entries:
        t = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(e["time"]))
        what = {"release": lambda: f"release {e['version']} ({e['tag']})",
                "withdraw": lambda: f"WITHDRAW {e['version']}: {e['why']}",
                "key": lambda: f"KEY moves to {e['new_key']}: {e['why']}"}.get(e["kind"], lambda: e["kind"])()
        print(f"{e['n']:>4}  {t}  {what}")
    head = sha256(lines[-1].encode()) if lines else ZERO
    print(f"OK: {len(lines)} line(s), every signature and link checked; head {head}; key now {key}")


def cmd_check(a):
    """A downloaded release, checked against the log: the line that names it, the key that signed that
    line, both signatures and every file. What the release-log workflow checks before appending."""
    entries, _, _ = read_log(a.log, a.root)
    man = os.path.join(a.dist, MANIFEST)
    tag = a.tag
    if not tag:
        try:
            tag = json.load(open(man)).get("tag")
        except (OSError, ValueError, AttributeError):
            raise Bad(f"give --tag, or put the release's {MANIFEST} in {a.dist}")
    key, found = a.root, None
    for e in entries:
        if e["kind"] == "release" and e["tag"] == tag:
            found = (e, key)
        elif e["kind"] == "key":
            key = e["new_key"]
    if not found:
        raise Bad(f"{tag} is not in the release log: no wallet installs it")
    e, signer = found
    for x in entries:
        if x["kind"] == "withdraw" and x["version"] == e["version"]:
            raise Bad(f"{e['version']} was WITHDRAWN (line {x['n']}): {x['why']}")
    checked = check_release(a.dist, e, signer, complete=not a.partial)
    for f in checked:
        print(f"  ok  {f}")
    print(f"OK: {e['version']} ({tag}) is line {e['n']} of the release log, signed by {signer}; the manifest,"
          f" SHA256SUMS.txt, both signatures and {len(checked)} file(s) check.")


def cmd_append(a):
    entries, lines, key = read_log(a.log, a.root)
    new = open(a.line, "rb").read().decode("utf-8")
    if new.count("\n") != 1 or not new.endswith("\n"):
        raise Bad("the new entry must be exactly one line")
    line = new[:-1]
    e, _ = check_line(line, len(lines), sha256(lines[-1].encode()) if lines else ZERO, key)
    if e["kind"] == "release":
        v = version(e["version"])
        if any(x["kind"] == "release" and version(x["version"]) >= v for x in entries):
            raise Bad(f"version {e['version']} is not above the last release")
        if a.tag and e["tag"] != a.tag:
            raise Bad(f"the entry is for the tag {e['tag']}, this release is {a.tag}")
        if not a.dist:
            raise Bad("a release entry needs --dist: a folder with every file of the release itself")
        check_release(a.dist, e, key)
    with open(a.log, "a", newline="\n") as f:
        f.write(line + "\n")
    read_log(a.log, a.root)                               # the whole log once more, with the new line
    print(f"Appended line {e['n']} ({e['kind']}) to {a.log}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=ROOT_KEY, help="the key the first line must be signed by")
    ap.add_argument("--recovery", default=None, help="the key that signs key moves (empty: none yet)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare", help="write the next entry and the bytes to sign")
    p.add_argument("kind", choices=["release", "withdraw", "key"])
    p.add_argument("--version")
    p.add_argument("--tag")
    p.add_argument("--why")
    p.add_argument("--new-key")
    p.add_argument("--dist", required=True, help="folder with the manifest and SHA256SUMS.txt; the entry is written here")
    p.add_argument("--log", required=True, help="the current log (an empty or missing file for the first line)")
    p.add_argument("--time", type=int)
    p.set_defaults(fn=cmd_prepare)
    p = sub.add_parser("manifest", help="write the manifest and SHA256SUMS.txt for a release (no key)")
    p.add_argument("--version", required=True)
    p.add_argument("--tag")
    p.add_argument("--dist", required=True)
    p.set_defaults(fn=cmd_manifest)
    for name, fn in (("targets", cmd_targets), ("sign", cmd_sign), ("attach", cmd_attach)):
        p = sub.add_parser(name)
        p.add_argument("--dist", required=True)
        p.add_argument("--log", required=True, help="the current log: says which key is in force and where the line goes")
        if name == "sign":
            p.add_argument("--key-file", default="~/goosecoin-release-key.txt")
            p.add_argument("--yes", action="store_true", help="sign without the typed yes (tests only)")
        if name == "attach":
            p.add_argument("what", help=f"entry, {MANIFEST} or SHA256SUMS.txt")
            p.add_argument("--sig")
            p.add_argument("--sig-file")
        p.set_defaults(fn=fn)
    p = sub.add_parser("pem", help="the key file as a PEM file for a hardware key (offline PC only)")
    p.add_argument("--key-file", default="~/goosecoin-release-key.txt")
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_pem)
    p = sub.add_parser("verify")
    p.add_argument("log")
    p.set_defaults(fn=cmd_verify)
    p = sub.add_parser("check", help="check a downloaded release (its files in --dist) against the log")
    p.add_argument("--dist", required=True)
    p.add_argument("--log", required=True)
    p.add_argument("--tag", help="the release's tag (default: the one its manifest names)")
    p.add_argument("--partial", action="store_true", help="skip listed files that are not in the folder")
    p.set_defaults(fn=cmd_check)
    p = sub.add_parser("append")
    p.add_argument("log")
    p.add_argument("line")
    p.add_argument("--dist", help="a release line: the folder with every file of the release")
    p.add_argument("--tag")
    p.set_defaults(fn=cmd_append)
    a = ap.parse_args(argv)
    if a.recovery is not None:
        globals()["RECOVERY_KEY"] = a.recovery.lower()
    try:
        a.fn(a)
    except (Bad, OSError, ValueError) as x:
        sys.exit(f"REFUSED: {x}")


if __name__ == "__main__":
    main()
