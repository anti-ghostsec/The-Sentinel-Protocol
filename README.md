# The Sentinel Protocol

A social network, a messenger and group rooms in one app. Tor is built in, there's no phone number or email, and the network is run by volunteers instead of a company.

## What it is

- **Posts:** profiles, photos and videos, following, and a Discover page
- **Messages:** end-to-end encrypted, with no phone number
- **Rooms:** group chats, free or paid, with moderators and polls

Your account is made on your own device. Everything travels through Tor as onion services, so nothing ever leaves Tor for the open internet, and everything stored on the network is encrypted and padded.

## Privacy

- No computer in the network knows both where you are and who you are
- Servers can't see who messages whom or who is in a group
- Timelines and mailboxes are fetched in shared buckets, so nobody learns what you read
- Messages use a hybrid of X25519 and ML-KEM-1024 against future quantum computers
- Photos and videos are rebuilt before sending, without GPS or device traces
- Paid rooms use anonymous credits that can't be traced
- An emergency passphrase, a calculator disguise, key files and a panic wipe
- Updates are signed with post-quantum keys and must match on at least two Pillars

[How Sentinel works](DESIGN.md) has the full design.

## Run a Pillar

The network runs on Pillars: computers volunteers leave on to carry encrypted posts and messages. A Pillar is reachable only as an onion service, so its address is never published and it never sees what it carries. Turn it on in the app (Settings → Help run Sentinel) or run the Pillar program on any always-on computer, a Raspberry Pi included. Pillars earn credits.

## Get it

Download from Releases and check it against `SHA256SUMS.txt`:

| | |
| --- | --- |
| Windows 10 or 11 | `sentinel-windows-setup.exe` |
| Android 7+ | `sentinel-android.apk` |
| Linux | `sentinel-linux.AppImage` or `sentinel-linux.deb` |
| A Pillar | `sentinel-pillar-windows.exe`, `sentinel-pillar-linux-x86_64` or `sentinel-pillar-linux-arm64` |

The [tester guide](TESTER_GUIDE.md) walks you through the first ten minutes.

## Status

Accounts, posts, messages, rooms, media, credits, several devices per account and signed updates all work over the real Tor network. It hasn't had an independent security audit yet. Reports and code reviews are welcome.

## Build

The code is in [`sentinel-proto/`](sentinel-proto/), and [its README](sentinel-proto/README.md) explains each part. The app needs FFmpeg, which is too big for GitHub; from `sentinel-proto`, run:

```
powershell -ExecutionPolicy Bypass -File scripts\get-ffmpeg.ps1
```
