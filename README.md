# Mirage

A remote shell that feels local. It replaces `ssh host` for interactive work: typing shows up at
once, dropped connections resume by themselves, and it uses a fraction of the bandwidth. It runs in
any terminal, including Rex panes, and works over Tailscale.

## Use

```sh
mirage myserver                   # a shell
mirage myserver -- claude         # one program
mirage ls myserver                # sessions still running there
mirage attach myserver            # pick one up again, with its scrollback
mirage install otherhost          # copy mirage to another machine over ssh
rex run -- mirage myserver        # in a new Rex window
```

Your ssh config, keys and host names are used as they are. `Enter ~ .` disconnects. Closing the window
ends an idle shell, but keeps a session that is still running something.

`mirage install` copies the program you are running if the other machine has the same system and
processor. Otherwise it looks for a build named `mirage-<cpu>-<system>` next to itself or in
`~/.local/share/mirage/`. Copying the files that `./build.sh` puts in `dist/` there covers those systems.

## How it works

1. `ssh` logs in and starts `mirage server`, which replies with a UDP port and a one-time key. ssh then exits.
2. Everything else is ChaCha20-Poly1305 encrypted UDP on ports 60001-60999. Packets are at most 1200
   bytes, which fits inside Tailscale. The server also reports its Tailscale addresses, so the direct path
   is found even when ssh goes to a public address that blocks UDP. If no UDP gets through at all, it
   falls back to an ssh connection after a few seconds.
3. The program's output is sent in full, compressed against everything sent before it. Mosh sends
   pictures of the screen instead, which is why Mosh loses scrollback. Here your terminal's own
   scrollback, images and keyboard protocols keep working.
4. Each key is drawn at the program's insertion point immediately, then checked against the real
   screen when it arrives. This includes programs that draw their own cursor, such as Claude Code and Codex.

Nothing is drawn early until the program has been seen to echo typing, and never at a password prompt.

## What it does not do

- Only typing is instant. Enter, menus and the program's replies still take a network round trip, and
  so do the first one to three characters in each new program.
- No port, agent or X11 forwarding. Use `ssh` or `rex forward` for that, and `scp` or `rex cp` for files.
- Like Mosh, it does not hide the timing of your keystrokes from someone watching the network. Recent
  OpenSSH does, by sending decoy packets, which is most of its extra bandwidth per key.
- Output is compressed before it is encrypted, so packet sizes reveal a little about content, as with `ssh -C`.
- It is new and nobody else has reviewed its security. Over Tailscale it runs inside a second layer of
  encryption, which is the setup I would recommend.

## Results

Typing in bash from a Mac to a distant server over Tailscale (257 ms round trip): ssh
about 271 ms per key, Mirage 0.1-0.2 ms, apart from the first key of a session at 265 ms.

Simulated links:

| | ssh | Mosh 1.4 | Mirage |
|---|---|---|---|
| Claude Code, 200 ms link, typical key | 212 ms | 0.1 ms | under 0.1 ms |
| Typing while output streams, slowest 10% | 218 ms | 273 ms | 0.1 ms |
| Bytes per key in Claude Code | 1,865 | 343 | 223 |
| 10 MB log, 50 ms, 20 Mbit/s | 4.55 s | 0.68 s (skips output) | 0.36 s |
| 30 MB log, unlimited local link, total CPU | 0.22 s | 1.53 s | 0.55 s |
| Scrollback from 2,000 lines | 2,000 | 0 | 2,000 |
| Connecting, 50 ms link | 690 ms | 906 ms | 739 ms |

Open question: in one of about 50 Claude Code runs, instant echo never started and every key waited
for the network. The text was correct. It has not been reproduced; `bench/keys.py` saves the screen if it is.

## Build

`cd rust && cargo build --release` builds for the machine you are on. `./build.sh` puts release builds in
`dist/`: on Linux for x86_64 and aarch64 (it needs Rust's musl targets), on a Mac for that Mac.

## Tests

`bench/functional.sh rust` runs the functional tests in throwaway network namespaces with a real sshd
and an emulated link. It needs Linux and Python with `pyte` (set `PYTHON` to choose one). `bench/matrix.sh` runs the
comparison with ssh and Mosh. `bench/quick.py` times typing over a real connection and needs only Python.
