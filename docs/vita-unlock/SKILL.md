---
name: vita-unlock
description: "Unlock a PS Vita that shows its lock screen, by swiping the peel-off corner through vita-agent-use. Use when a command fails with native code -4 or as unconfirmed with no foreground app, the screen is locked, or before a long deploy to a console that locks itself."
---

# vita-unlock

Unlocks the console the way a person does: it swipes the peel-off corner of the
lock screen from the top-right toward the centre. It is one script,
[unlock.py](unlock.py), and it only uses commands this client already has.

```sh
python3 docs/vita-unlock/unlock.py          # turn the screen on and unlock if locked
python3 docs/vita-unlock/unlock.py --check  # report only; touches nothing
```

Needs `serve` or the CLI working, and `ffmpeg` on the PC to read the capture.
Without `ffmpeg` it stops before any touch.

## What it does, in order

1. `screen on`, then `system snapshot`. `system_ui_overlaid` is `false` when the
   console is free and `true` when a system screen covers the game.
2. If it is covered, it captures the screen and checks, in the capture's own
   size, that the corner is there: blue at the top-right and white beside it. If
   the corner is not there, it stops. That is a permission prompt, a dialog or
   another menu, and only the person can answer it.
3. It swipes `front` from (900, 90) to (250, 450) in 600 ms, in screenshot
   coordinates, then checks the snapshot again. At most three swipes.

## Rules (from AGENTS.md)

- **Humans approve.** Never send touch to a dialog that is not the corner. The
  script refuses such screens; do not add a force option.
- **PS+SELECT means stop.** If the person has stopped the agent, do not run this
  until they say so. The script cannot see that stop; check first.
- **Never enter codes.** If the lock asks for a PIN or a password, report it.
- Run it once per need. A repeating unlock loop would fight a person who is
  using the console.

## Measured

Firmware 3.65, PCH-1004 (Vita 1000 series), in a 960x544 capture: the locked
screen was unlocked with one swipe, and with a game open the script refused to
touch. Other models and firmwares are untested.
