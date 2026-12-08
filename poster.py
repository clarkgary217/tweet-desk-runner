#!/usr/bin/env python3
"""Always-on poster for Tweet Desk.

A GitHub Actions job runs this in a loop (about 6 hours per run, then it starts the next run itself). Every minute
it pulls the repo, decrypts today's queue, posts any approved tweet whose time has come, and records the result in
state/<date>.json. Queue files and images are encrypted on the Mac with CLOUD_KEY before they're pushed, so this
public repo only holds scrambled data.

  python poster.py --loop 345   run for 345 minutes, then start the next run
  python poster.py --once       one pass
  python poster.py --once --dry-run
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
STATE = ROOT / "state"
TZ = ZoneInfo("America/New_York")
PLAY_DEADLINE = (17, 30)          # plays must post by 5:30pm ET
MAX_LATE = timedelta(hours=3)     # approved tweets more than 3h overdue are skipped, not posted stale
MAX_PHOTOS = 4
DRY = "--dry-run" in sys.argv
posted_this_run: set[str] = set()  # guards against a repost if a state push fails


def now_et() -> datetime:
    return datetime.now(TZ)


def log(msg: str) -> None:
    print(f"[{now_et():%Y-%m-%d %H:%M:%S %Z}] {msg}", flush=True)


def decrypt(path: Path) -> bytes:
    r = subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "100000", "-md", "sha256",
                        "-pass", "env:CLOUD_KEY", "-in", str(path)], capture_output=True)
    if r.returncode:
        raise RuntimeError(f"could not decrypt {path.name}: {r.stderr.decode()[:200]}")
    return r.stdout


# ---------------------------------------------------------------- X API (OAuth 1.0a), same as bot.py

def _pct(s: str) -> str:
    return urllib.parse.quote(s, safe="")


def _oauth_header(method: str, url: str) -> str:
    env = os.environ
    oauth = {
        "oauth_consumer_key": env["X_API_KEY"],
        "oauth_nonce": secrets.token_hex(16),
        "oauth_signature_method": "HMAC-SHA1",
        "oauth_timestamp": str(int(time.time())),
        "oauth_token": env["X_ACCESS_TOKEN"],
        "oauth_version": "1.0",
    }
    params = "&".join(f"{_pct(k)}={_pct(v)}" for k, v in sorted(oauth.items()))
    base = f"{method}&{_pct(url)}&{_pct(params)}"
    key = f"{_pct(env['X_API_SECRET'])}&{_pct(env['X_ACCESS_TOKEN_SECRET'])}"
    oauth["oauth_signature"] = base64.b64encode(hmac.new(key.encode(), base.encode(), hashlib.sha1).digest()).decode()
    return "OAuth " + ", ".join(f'{_pct(k)}="{_pct(v)}"' for k, v in sorted(oauth.items()))


def _x_request(req: urllib.request.Request) -> dict:
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"X API {e.code}: {e.read().decode(errors='replace')}") from None


def upload_image(name: str, data: bytes) -> str:
    url = "https://api.x.com/2/media/upload"
    boundary = secrets.token_hex(16)
    ctype = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}.get(Path(name).suffix.lower(), "image/png")
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"media_category\"\r\n\r\ntweet_image\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"media\"; filename=\"{name}\"\r\n"
        f"Content-Type: {ctype}\r\n\r\n"
    ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Authorization": _oauth_header("POST", url),
        "Content-Type": f"multipart/form-data; boundary={boundary}",
    })
    return _x_request(req)["data"]["id"]


def post_tweet(text: str, images: list[tuple[str, bytes]]) -> str:
    url = "https://api.x.com/2/tweets"
    payload: dict = {"text": text}
    if images:
        payload["media"] = {"media_ids": [upload_image(n, d) for n, d in images[:MAX_PHOTOS]]}
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST", headers={
        "Authorization": _oauth_header("POST", url), "Content-Type": "application/json"})
    return _x_request(req)["data"]["id"]


# ---------------------------------------------------------------- git + state

def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=120)


def pull() -> None:
    git("pull", "--rebase", "-q", "origin", "main")


def push_state(day: str, state: dict, msg: str) -> bool:
    STATE.mkdir(exist_ok=True)
    path = STATE / f"{day}.json"
    path.write_text(json.dumps(state, indent=2, ensure_ascii=False))
    if DRY:
        return True
    git("add", str(path))
    git("commit", "-q", "-m", msg)
    for attempt in range(5):
        if git("push", "-q", "origin", "HEAD:main").returncode == 0:
            return True
        pull()
        time.sleep(3 * (attempt + 1))
    log(f"WARNING: could not push state ({msg}); will retry next minute")
    return False


def images_for(t: dict) -> list[tuple[str, bytes]]:
    paths = ([t["image"]] if t.get("image") else []) + list(t.get("photos") or [])
    out = []
    for p in paths:
        name = Path(p).name
        enc = DATA / "shots" / f"{name}.enc"
        if not enc.exists():
            raise RuntimeError(f"image not synced from the Mac: {name}")
        out.append((name, decrypt(enc)))
    return out


def run_once() -> None:
    now = now_et()
    day = f"{now:%Y-%m-%d}"
    qpath = DATA / "queue" / f"{day}.json.enc"
    if not qpath.exists():
        return
    q = json.loads(decrypt(qpath))
    spath = STATE / f"{day}.json"
    state = json.loads(spath.read_text()) if spath.exists() else {}
    deadline = now.replace(hour=PLAY_DEADLINE[0], minute=PLAY_DEADLINE[1], second=0, microsecond=0)

    due, changed = [], []
    for t in q["tweets"]:
        sid = str(t["id"])
        if sid in state or sid in posted_this_run or t.get("status") != "approved":
            continue
        is_play = t.get("kind") in ("momentum", "ev")
        sched = datetime.fromisoformat(t["scheduled_at"])
        if is_play and now > deadline:
            state[sid] = {"status": "expired", "note": "plays stop at 5:30pm ET", "at": now.isoformat()}
            changed.append(sid)
            log(f"Play #{sid} skipped: plays stop at 5:30pm ET")
        elif now - sched > MAX_LATE:
            state[sid] = {"status": "expired", "note": f"more than {MAX_LATE} overdue", "at": now.isoformat()}
            changed.append(sid)
            log(f"Skipped #{sid}: more than {MAX_LATE} overdue")
        elif sched <= now:
            due.append(t)
    if changed:
        push_state(day, state, f"{day}: expired {', '.join('#' + s for s in changed)}")
    if DRY:
        waiting = sorted((t["scheduled_at"][11:16], t["id"]) for t in q["tweets"]
                         if t.get("status") == "approved" and str(t["id"]) not in state)
        log(f"[dry run] decrypted {len(q['tweets'])} tweets; approved and waiting: {waiting}")
        for t in q["tweets"]:
            if t.get("status") == "approved":
                imgs = images_for(t)
                log(f"[dry run] #{t['id']} images decrypt OK: {[(n, len(d)) for n, d in imgs]}")

    if not due:
        return
    due.sort(key=lambda t: (t.get("kind") not in ("momentum", "ev"), t["scheduled_at"]))
    t = due[0]  # one per minute so tweets that come due together don't fire at once
    sid = str(t["id"])
    if DRY:
        log(f"[dry run] would post #{sid} ({t['scheduled_at']}): {t['text'][:70]!r}")
        return
    try:
        tweet_id = post_tweet(t["text"], images_for(t))
        posted_this_run.add(sid)
        state[sid] = {"status": "posted", "tweet_id": tweet_id, "posted_at": now_et().isoformat()}
        log(f"Posted #{sid}: https://x.com/clarkknowsball/status/{tweet_id}")
    except Exception as e:
        state[sid] = {"status": "failed", "error": str(e)[:500], "at": now_et().isoformat()}
        log(f"FAILED #{sid}: {e}")
    push_state(day, state, f"{day}: #{sid} {state[sid]['status']}")


def heartbeat() -> None:
    """Record that the poster is alive so the Mac can warn Clark if it ever stops."""
    if DRY:
        return
    p = STATE / "heartbeat.txt"
    stamp = now_et()
    old = p.read_text().strip() if p.exists() else ""
    try:
        if old and stamp - datetime.fromisoformat(old) < timedelta(minutes=30):
            return
    except ValueError:
        pass
    STATE.mkdir(exist_ok=True)
    p.write_text(stamp.isoformat() + "\n")
    git("add", str(p))
    git("commit", "-q", "-m", "heartbeat")
    git("push", "-q", "origin", "HEAD:main")


def main() -> None:
    if "--once" in sys.argv:
        pull()
        run_once()
        return
    minutes = int(sys.argv[sys.argv.index("--loop") + 1])
    end = time.time() + minutes * 60
    log(f"Poster running for {minutes} minutes")
    while time.time() < end:
        try:
            pull()
            run_once()
            heartbeat()
        except Exception:
            log("Error (will keep running):\n" + traceback.format_exc())
        time.sleep(60 - time.time() % 60 + 2)  # wake just after each minute
    log("Run finished; starting the next one")


if __name__ == "__main__":
    main()
