# Optional FCM-Free Notifications: UnifiedPush & Local Poller Setup (Molly.im Style)

By default, CorrLinks relies on **Google Firebase Cloud Messaging (FCM)** (`mtalk.google.com` / `fcmregistrations.googleapis.com`) to wake the app when a new message arrives — giving Google a permanent, real-time metadata timestamp ledger of every message between you and your loved one.

Inspired by **[Molly.im](https://molly.im) / MollySocket**, **CorrLinks Guard v3.0+** lets you **completely disable Google FCM inside all CorrLinks apps** (while keeping Play Integrity and Firebase App Check intact so CorrLinks' servers still let you log in) and choose between two FOSS notification options.

---

## Option A: Zero-Server Local FOSS Poller (1-Tap, No Extra Apps or Servers)

If you don't want to run a UnifiedPush distributor or bridge server:

1. Open **CorrLinks Guard**.
2. Check **`Kill Google FCM -> Use UnifiedPush (ntfy/Sunup) + Local Poller`**.
3. Tap **`Apply Lockdown`**.

**How it works:**
- Disables all 6 FCM receivers/services inside the CorrLinks apps (`FirebaseInstanceIdReceiver`, `FirebaseMessagingService`, `CloudMessagingService`, `SavePushNotificationPreferencesService`, `FirebaseNotificationService`, `MyFirebaseMessagingService`) and sinkholes `fcmregistrations.googleapis.com`.
- Every 10 minutes, `CorrLinks Guard` triggers CorrLinks' native `SyncService` locally via root and inspects `corrlinks.db` (`messages WHERE isUnread = 1`) and `corrLinks_database` (`contact WHERE unreadCount > 0`) in read-only mode.
- Raises a private local Android notification (*"CorrLinks Message Waiting"*) without leaking sender names or message bodies on your lockscreen.
- You can also tap **`Poll Inbox Now`** at any time for an immediate on-demand check.

---

## Option B: Real-Time (<1s) UnifiedPush (`ntfy` / `Sunup` / `NextPush` + `corrlinks-up-bridge.py`)

For instant (<1 second) push notifications with **zero Google FCM**, pair any UnifiedPush distributor on your phone with [`tools/corrlinks-up-bridge.py`](../tools/corrlinks-up-bridge.py) (*"MollySocket for CorrLinks"*).

### Why IMAP-IDLE -> UnifiedPush Instead of Scraping `corrlinks.com`?
CorrLinks automatically sends an email alert whenever an incarcerated contact messages you. Watching your own email inbox via **IMAP IDLE** and firing a content-free wake-up ping to UnifiedPush has huge OPSEC and reliability advantages:
- **Never requires your CorrLinks password** on a server.
- **Never touches CorrLinks' Cloudflare bot wall** and **never burns one of your 3 CorrLinks device slots**.
- **Zero message content transits UnifiedPush** — the bridge only sends `{"event":"corrlinks_wakeup"}`, which wakes `CorrLinks Guard` on your phone to sync and check its local SQLite DB.

### Step 1: Install a UnifiedPush Distributor on Your Phone
Install any UnifiedPush distributor from F-Droid:
- **[ntfy](https://f-droid.org/packages/io.heckel.ntfy/)** (`ntfy.sh` or your own self-hosted `ntfy` server)
- **[NextPush](https://f-droid.org/packages/org.unifiedpush.distributor.nextpush/)** (if you self-host Nextcloud)
- **[Sunup](https://f-droid.org/packages/org.unifiedpush.distributor.sunup/)** (Mozilla autopush)

### Step 2: Register CorrLinks Guard & Copy Your Endpoint URL
1. Open **CorrLinks Guard**.
2. Check **`Kill Google FCM -> Use UnifiedPush (ntfy/Sunup) + Local Poller`**.
3. Tap **`Apply Lockdown`**.
4. Tap **`Setup UnifiedPush`** — CorrLinks Guard registers with your UnifiedPush distributor, prints the endpoint URL (e.g. `https://ntfy.sh/up...`) in the log, and **automatically copies it to your clipboard**.

### Step 3: Run `corrlinks-up-bridge.py` on Any Home Box / VPS / Workstation
[`tools/corrlinks-up-bridge.py`](../tools/corrlinks-up-bridge.py) uses **100% Python 3 standard library** (`imaplib`, `ssl`, `urllib.request` — zero `pip install` needed) and supports standard IMAPS (`:993`) as well as local **ProtonMail Bridge** (`127.0.0.1:1143` with `IMAP_STARTTLS=1`).

#### Quick Run
```bash
IMAP_HOST="imap.fastmail.com" \
IMAP_USER="you@example.com" \
IMAP_PASS="your-app-password" \
UP_ENDPOINT="https://ntfy.sh/upXXXXXXXXXXXX" \
python3 tools/corrlinks-up-bridge.py
```

*(For ProtonMail Bridge on localhost, add `IMAP_HOST=127.0.0.1 IMAP_PORT=1143 IMAP_STARTTLS=1`.)*

#### Optional: Persistent `systemd --user` Service
Create `~/.config/systemd/user/corrlinks-up-bridge.service`:

```ini
[Unit]
Description=CorrLinks IMAP-IDLE to UnifiedPush Bridge (FCM-Free Push)
After=network-online.target

[Service]
Type=simple
Environment="IMAP_HOST=imap.example.com"
Environment="IMAP_USER=you@example.com"
Environment="IMAP_PASS=your-app-password"
Environment="UP_ENDPOINT=https://ntfy.sh/upXXXXXXXXXXXX"
ExecStart=/usr/bin/python3 %h/corrlinks-guard/tools/corrlinks-up-bridge.py
Restart=always
RestartSec=15

[Install]
WantedBy=default.target
```

Enable and start it:
```bash
systemctl --user daemon-reload
systemctl --user enable --now corrlinks-up-bridge.service
journalctl --user -u corrlinks-up-bridge -f
```

### Reverting Back to Stock FCM
Uncheck **`Kill Google FCM...`** and tap **`Apply Lockdown`** (or tap **`Restore Defaults`**) — CorrLinks Guard automatically unregisters UnifiedPush, removes `fcmregistrations.googleapis.com` from `/etc/hosts`, and re-enables the FCM components.
