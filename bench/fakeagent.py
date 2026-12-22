"""Stands in for a coding agent answering while you type: text streams into scrollback, a spinner
runs, and the input box is redrawn in place below with a hidden cursor and a painted one."""
import os, select, sys, termios, time, tty
old = termios.tcgetattr(0); tty.setraw(0); w = sys.stdout.write
text, n, last, frame, drawn = "", 0, 0, 0, 0
w("\x1b[?25l"); t0 = time.monotonic()
def draw(new=None):
    global drawn
    o = "\x1b[?2026h\r" + (f"\x1b[{drawn}A" if drawn else "") + "\x1b[J"
    if new: o += new + "\r\n"
    o += f"\x1b[38;5;174m{'·✢✳✶✻✽'[frame % 6]} Thinking… ({int(time.monotonic() - t0)}s)\x1b[39m\r\n" + "─" * 80 + f"\r\n❯ {text}\x1b[7m \x1b[27m\r\n" + "─" * 80 + f"\x1b[1A\r\x1b[{2 + len(text)}C\x1b[?2026l"
    drawn = 2; w(o); sys.stdout.flush()
draw()
while True:
    if select.select([0], [], [], 0.05)[0]:
        for c in os.read(0, 1024).decode():
            if c == "\x04": w("\x1b[?25h\r\n\n"); sys.stdout.flush(); termios.tcsetattr(0, 0, old); sys.exit()
            text = text[:-1] if c == "\x7f" else text + c
        draw()
    now = time.monotonic()
    if now - last > 0.1:
        last = now; frame += 1; n += frame % 3 == 0
        draw(f"answer line {n}: the parser reads tokens and builds a tree of nodes" if frame % 3 == 0 else None)
