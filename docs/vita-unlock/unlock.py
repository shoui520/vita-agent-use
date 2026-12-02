#!/usr/bin/env python3
"""Unlock a PS Vita that shows its lock screen, through vita-agent-use.

Usage: python3 docs/vita-unlock/unlock.py [--check]

Exit codes: 0 unlocked or already unlocked, 1 still locked or refused,
2 the console did not answer or ffmpeg is missing. It swipes only when the
capture shows the lock screen's peel-off corner; see SKILL.md.
"""
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ATTEMPTS = 3


def agent(*args, timeout=40):
    try:
        r = subprocess.run(['./vita-agent', *map(str, args)], cwd=ROOT,
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {'status': 'timeout'}
    for line in reversed(r.stdout.strip().splitlines()):
        try:
            return json.loads(line)
        except ValueError:
            pass
    return {'status': 'error', 'message': (r.stdout + r.stderr)[-300:]}


def overlaid():
    s = agent('system', 'snapshot')
    try:
        return bool(s['result']['system_ui_overlaid']['value'])
    except (KeyError, TypeError):
        print('the console did not answer:', s.get('message', s.get('status')))
        raise SystemExit(2)


def look():
    """The capture as (width, height, rgb bytes), or None if it cannot be read."""
    with tempfile.TemporaryDirectory() as d:
        jpg = Path(d) / 'screen.jpg'
        c = agent('screen', 'capture', '--output', jpg)
        if c.get('status') != 'ok':
            return None
        w, h = c['width'], c['height']
        rgb = subprocess.run(['ffmpeg', '-v', 'error', '-i', jpg, '-f', 'rawvideo', '-pix_fmt', 'rgb24', '-'],
                             capture_output=True).stdout
    return (w, h, rgb) if len(rgb) == w * h * 3 else None


def corner_visible(img):
    """Blue at the top-right and white beside it, at the same spots in any capture size."""
    w, h, rgb = img

    def px(fx, fy):
        o = (int(fy * (h - 1)) * w + int(fx * (w - 1))) * 3
        return rgb[o:o + 3]
    r, g, b = px(910 / 960, 80 / 544)
    r2, g2, b2 = px(850 / 960, 140 / 544)
    return b > 70 and b > 2 * r and b > 1.4 * g and min(r2, g2, b2) > 190


def unlock(check):
    if check:
        locked = overlaid()
        print('locked (or a system screen is on top)' if locked else 'unlocked')
        return 1 if locked else 0
    if not shutil.which('ffmpeg'):
        print('needs ffmpeg on the PC to read the capture; nothing was touched')
        return 2
    agent('screen', 'on')
    time.sleep(1)
    if not overlaid():
        print('already unlocked')
        return 0
    img = look()
    if img is None or not corner_visible(img):
        print('a system screen is up, but not the lock screen corner: not touching it')
        return 1
    w, h = img[0], img[1]
    for _ in range(ATTEMPTS):
        agent('touch', 'swipe', '--panel', 'front', '--from', 900, 90, '--to', 250, 450,
              '--duration-ms', 600, '--coordinate-space', 'screenshot', '--width', w, '--height', h)
        time.sleep(1.5)
        if not overlaid():
            print('unlocked')
            return 0
        img = look()
        if img is None or not corner_visible(img):
            print('the corner came off but the screen is still up: not continuing')
            return 1
    print(f'still locked after {ATTEMPTS} swipes; check the console')
    return 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--check', action='store_true', help='report the state only')
    return unlock(ap.parse_args().check)


if __name__ == '__main__':
    sys.exit(main())
