# Mirage

A remote shell that feels local, and a replacement for `ssh`. The command is `mrg`. Typing shows up at
once, dropped connections resume by themselves, and it uses a fraction of the bandwidth. It runs in
any terminal, including Rex panes, and works over Tailscale.

## Use

```sh
mrg myserver                      # a shell
mrg myserver claude               # one program
mrg myserver 'tar cf - src' | tar xf -
mrg -L 8080:localhost:80 -A myserver
mrg cp -r src myserver:           # scp and sftp, through mrg
mrg sftp myserver
mrg ls myserver                   # sessions still running there
mrg attach myserver               # pick one up again, with its scrollback
mrg install otherhost             # copy mrg to another machine over ssh
rex run -- mrg myserver           # in a new Rex window
```

It takes ssh's options and means the same by them, and it uses your ssh configuration, keys, agents, known
hosts and jump hosts as they are. For other programs:

```sh
git config --global core.sshCommand mrg
export RSYNC_RSH=mrg
ln -s "$(command -v mrg)" ~/bin/ssh   # under the name ssh it behaves exactly like ssh
```

`~.` after Enter disconnects and `~?` lists the other keys. Closing the window ends an idle shell, but
keeps a session that is still running something.

`mrg install` copies the program you are running if the other machine has the same system and
processor. Otherwise it looks for a build named `mrg-<cpu>-<system>` next to itself or in
`~/.local/share/mirage/`. Copying the files that `./build.sh` puts in `dist/` there covers those systems.

## What works as in ssh

| | |
|---|---|
| Commands | separate output and errors, exit status, pipes of any size, `-t` `-tt` `-T` `-n` `-f` `-N` `-s` |
| Files | `scp`, `sftp`, `rsync`, `git` |
| Forwarding | `-L` `-R` `-D` `-W` for ports and Unix sockets, SOCKS in both directions, `-R 0`, `-g`, `ExitOnForwardFailure` |
| Agent and X11 | `-A` `-X` `-Y` |
| Everything about logging in | done by ssh itself: `-p` `-i` `-J` `-o` `-F`, passwords, hardware keys, certificates |
| Hosts without mrg | plain ssh takes over, so GitHub and routers keep working |

Copies and forwarded connections survive network changes and outages like terminals do, and have a
connection of their own, so a big copy does not slow down typing.

## How it works

1. `ssh` logs in and starts `mrg server`, which replies with UDP ports and one-time keys. The first
   output comes back over that login, so nothing waits for a second connection.
2. As soon as a direct path answers, ssh exits and the rest is encrypted UDP on ports 60001-60999:
   AES-256-GCM if both processors have instructions for it, otherwise ChaCha20-Poly1305. Packets fit inside
   Tailscale's. The server also reports its Tailscale addresses, so the direct path is found even when ssh
   goes to a public address that blocks UDP. If no UDP gets through at all, ssh keeps carrying the traffic.
3. The program's output is sent in full, compressed against everything sent before it. Mosh sends
   pictures of the screen instead, which is why Mosh loses scrollback. Here your terminal's own
   scrollback, images and keyboard protocols keep working.
4. Each key is drawn at the program's insertion point immediately, then checked against the real
   screen when it arrives. This includes programs that draw their own cursor, such as Claude Code and Codex.

Nothing is drawn early until the program has been seen to echo typing, and never at a password prompt.

## What is different

- Only typing is instant. Enter, menus and the program's replies still take a network round trip, and
  so do the first one to three characters in each new program.
- `-w` (network tunnels), `-M`, `-O` and `-Q` are handed to the real ssh. Existing shared connections are used for logging in.
- Sessions do not appear in `who`, because no terminal is registered with the system.
- `-X` needs a display that can hand out restricted access. If it cannot, mrg refuses, and `-Y` still works.
- A key that `authorized_keys` ties to one fixed command runs that command twice on first use: once when mrg
  looks for itself and once through plain ssh. mrg then remembers for a day that the host is plain. Use `ssh` for such keys.
- A forwarded agent is told that requests come from another machine, as ssh does, but not which one. Keys
  added with `ssh-add -h` (limited to certain hosts) are therefore never usable through `mrg -A`. Use `ssh -A` for those.
- With `ExitOnForwardFailure`, a command that has a terminal and needs a `-R` runs through plain ssh.
- ssh hides when you press keys by sending filler packets. Here that is `--hide-typing`, off by default
  because it costs about 50 packets per second while you type.
- Output is compressed before it is encrypted, so packet sizes reveal a little about content, as with `ssh -C`.
- It is new and nobody independent has reviewed its security. Over Tailscale it runs inside a second layer of
  encryption, which is the setup I would recommend.

## Results

Typing in bash from a Mac to a distant server over Tailscale (257 ms round trip): ssh
about 271 ms per key, Mirage 0.1-0.2 ms, apart from the first key of a session at 265 ms. Copying 20 MB of random
data from another machine to the same server: up in 5.3 s (ssh 6.5 s), down in 5.4 s (ssh 11.5 s).

Simulated links:

| | ssh | Mosh 1.4 | Mirage |
|---|---|---|---|
| Claude Code, 200 ms link, typical key | 212 ms | 0.1 ms | under 0.1 ms |
| Typing while output streams, slowest 10% | 218 ms | 273 ms | 0.1 ms |
| Bytes per key in Claude Code | 1,865 | 343 | 226 |
| 10 MB log, 50 ms, 20 Mbit/s | 4.34 s | 0.54 s (skips output) | 0.36 s |
| the same, total CPU | 0.15 s | 0.52 s | 0.13 s |
| 30 MB log, unlimited local link, total CPU | 0.22 s | 1.53 s | 0.27 s |
| Scrollback from 2,000 lines | 2,000 | 0 | 2,000 |
| Connecting, 50 ms link | 691 ms | 905 ms | 707 ms |
| 30 MB log through a pipe, 40 ms, 100 Mbit/s | 3.24 s | | 0.88 s |
| 200 MB of random data through a pipe, unlimited local link | 0.50 s | | 0.40 s |
| 90 MB of source code, the same | 0.32 s | | 0.51 s, a third of the bytes |

Open question: in one of about 50 Claude Code runs, instant echo never started and every key waited
for the network. The text was correct. It has not been reproduced; `bench/keys.py` saves the screen if it is.

## Build

`cd rust && cargo build --release` builds for the machine you are on. `./build.sh` puts release builds in
`dist/`: on Linux for x86_64 and aarch64 (it needs Rust's musl targets), on a Mac for that Mac.

## Tests

These need Linux and Python with `pyte` (set `PYTHON` to choose one). Each case runs in a throwaway network
namespace with a real sshd and an emulated link.

- `bench/functional.sh rust`: the terminal
- `bench/compat.sh`: everything else ssh does, with the results compared to ssh's where that makes sense
- `bench/matrix.sh`, `bench/bulk.py`, `bench/copies.py`, `bench/connect.py`: comparisons with ssh and Mosh
- `cd rust && cargo test --release`: the transport, the compression and the terminal model

`bench/quick.py` times typing over a real connection and needs only Python.
