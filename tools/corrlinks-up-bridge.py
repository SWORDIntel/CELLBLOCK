#!/usr/bin/env python3
"""
corrlinks-up-bridge.py — "MollySocket for CorrLinks" (Zero-Dependency IMAP-IDLE -> UnifiedPush Bridge)

Why this exists:
  CorrLinks sends a standard email alert whenever a loved one messages you, while its Android apps
  rely on Google FCM (handing Google a real-time metadata ledger of every message you receive).
  Instead of handing your CorrLinks password to a scraper (or burning one of your 3 CorrLinks device slots),
  this tiny stdlib-only daemon watches your own email inbox via IMAP IDLE for incoming CorrLinks alert
  emails and pushes an instant, content-free wake-up ping to your UnifiedPush endpoint (ntfy / NextPush / Sunup).

  On your phone, CorrLinks Guard receives the UnifiedPush wake-up, triggers CorrLinks' local SyncService,
  inspects the local Room SQLite DB, and raises a private notification — with Google FCM completely disabled.

Environment variables:
  IMAP_HOST          IMAP server hostname (e.g. 127.0.0.1 for ProtonMail Bridge, imap.fastmail.com, etc.)
  IMAP_PORT          IMAP port (default: 993 for TLS, or 1143 if IMAP_STARTTLS=1)
  IMAP_USER          Email login username
  IMAP_PASS          Email password / app password
  IMAP_FOLDER        Mailbox folder to watch (default: INBOX)
  IMAP_STARTTLS      Set to "1" for STARTTLS instead of implicit SSL (e.g. local ProtonMail Bridge)
  UP_ENDPOINT        UnifiedPush endpoint URL copied from CorrLinks Guard ("Setup UnifiedPush" button)
  MATCH_SENDER       Sender substring to match (default: corrlinks.com)
"""

import email
import imaplib
import json
import os
import socket
import ssl
import sys
import time
import urllib.request


def env_req(key: str) -> str:
    val = os.environ.get(key, "").strip()
    if not val:
        print(f"[!] Missing required environment variable: {key}", file=sys.stderr)
        sys.exit(2)
    return val


def push_wakeup(endpoint: str) -> None:
    payload = json.dumps({"event": "corrlinks_wakeup", "ts": int(time.time())}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/json", "Title": "CorrLinks Wake"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        print(f"[+] UnifiedPush wake-up sent -> HTTP {resp.status}", flush=True)


def connect_imap(host: str, port: int, use_starttls: bool) -> imaplib.IMAP4:
    ctx = ssl.create_default_context()
    if use_starttls:
        conn = imaplib.IMAP4(host, port)
        conn.starttls(ssl_context=ctx)
        return conn
    return imaplib.IMAP4_SSL(host, port, ssl_context=ctx)


def check_unseen_corrlinks(conn: imaplib.IMAP4, sender_match: str, seen_uids: set) -> int:
    typ, data = conn.uid("SEARCH", None, "UNSEEN")
    if typ != "OK" or not data or not data[0]:
        return 0
    hits = 0
    for uid in data[0].split():
        if uid in seen_uids:
            continue
        seen_uids.add(uid)
        ftyp, fdata = conn.uid("FETCH", uid, "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])")
        if ftyp != "OK" or not fdata or not isinstance(fdata[0], tuple):
            continue
        msg = email.message_from_bytes(fdata[0][1])
        frm = (msg.get("From") or "").lower()
        subj = (msg.get("Subject") or "").lower()
        if sender_match in frm or "corrlinks" in subj:
            hits += 1
    return hits


def idle_once(conn: imaplib.IMAP4, timeout_sec: int = 540) -> None:
    tag = conn._new_tag().decode("ascii")
    conn.send(f"{tag} IDLE\r\n".encode("ascii"))
    line = conn.readline()
    if not line.startswith(b"+"):
        time.sleep(30)
        return
    conn.sock.settimeout(timeout_sec)
    try:
        while True:
            resp = conn.readline()
            if not resp:
                break
            if b"EXISTS" in resp or b"RECENT" in resp or b"BYE" in resp:
                break
    except socket.timeout:
        pass
    finally:
        conn.sock.settimeout(30)
        try:
            conn.send(b"DONE\r\n")
            conn.readline()
        except Exception:
            pass


def main() -> None:
    host = env_req("IMAP_HOST")
    user = env_req("IMAP_USER")
    passwd = env_req("IMAP_PASS")
    endpoint = env_req("UP_ENDPOINT")
    use_starttls = os.environ.get("IMAP_STARTTLS", "0") == "1"
    port = int(os.environ.get("IMAP_PORT", "143" if use_starttls else "993"))
    folder = os.environ.get("IMAP_FOLDER", "INBOX")
    sender_match = os.environ.get("MATCH_SENDER", "corrlinks.com").lower()

    seen_uids: set = set()
    seeded = False

    while True:
        conn = None
        try:
            print(f"[*] Connecting to IMAP {host}:{port} (folder={folder}, match={sender_match})...", flush=True)
            conn = connect_imap(host, port, use_starttls)
            conn.login(user, passwd)
            conn.select(folder, readonly=True)

            if not seeded:
                # Seed existing unseen UIDs on startup so we only push for newly arriving emails
                check_unseen_corrlinks(conn, sender_match, seen_uids)
                seeded = True
                print(f"[ok] Watching {folder} via IMAP IDLE -> UnifiedPush ({len(seen_uids)} existing unseen seeded)", flush=True)

            while True:
                idle_once(conn)
                if check_unseen_corrlinks(conn, sender_match, seen_uids) > 0:
                    push_wakeup(endpoint)
        except KeyboardInterrupt:
            print("\n[*] Exiting.", flush=True)
            break
        except Exception as exc:
            print(f"[!] IMAP loop error ({exc}); reconnecting in 15s...", file=sys.stderr, flush=True)
            time.sleep(15)
        finally:
            if conn is not None:
                try:
                    conn.logout()
                except Exception:
                    pass


if __name__ == "__main__":
    main()
