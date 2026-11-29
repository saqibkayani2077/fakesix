# FakeSix

[![Test](https://github.com/saqibkayani2077/fakesix/actions/workflows/test.yml/badge.svg)](https://github.com/saqibkayani2077/fakesix/actions/workflows/test.yml)

**Ran a "GTA 6 for PC" download? Find out what it could have taken, and what to do in the next 30 minutes.**

There is no GTA 6 for PC. Rockstar has not released one. Every "PC version", "crack", "repack",
"early access" or "60fps patch" is fake, and security firms have found password stealers in many of them.

**No download needed:** answer three questions at [saqibkayani2077.github.io/fakesix](https://saqibkayani2077.github.io/fakesix/)
and get a recovery plan you can print or tick off on your phone.

![FakeSix web check: three questions, then a recovery plan](docs/demo.gif)

Windows Security may have already deleted the file. That does not undo what it took before it was caught.
FakeSix tells you:

- **What Windows Security already caught**, including alerts you may have missed.
- **Which files on your PC look like fake GTA 6 downloads**, and the website each one came from.
- **Whether a file is known malware**, by checking its fingerprint against the public MalwareBazaar database (optional).
- **What was on this PC to steal**: saved browser passwords, Discord, Steam, Epic, the Rockstar launcher, Telegram, crypto wallets.
- **A recovery plan in the right order**, built from what is actually on your PC, with direct links.

## Read it before you run it

Scammers say "just run this". We say the opposite. FakeSix is **one file** you can read in a few minutes:
[`fakesix.ps1`](fakesix.ps1).

- It is **read-only**: it changes nothing, installs nothing and deletes nothing.
- Nothing leaves your PC, unless you turn on the optional lookup. Then it sends only file fingerprints
  (SHA256), never the files themselves, to [abuse.ch MalwareBazaar](https://bazaar.abuse.ch/).
- The only official copy is this repository. Check the SHA256 of what you download against the release notes.

## Run it

1. Download [`fakesix.ps1`](fakesix.ps1) (Code → Download raw file).
2. Open the Start menu, type **PowerShell**, and open **Windows PowerShell**.
   For the full Windows Security history, choose **Run as administrator**.
3. Run:

   ```powershell
   powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\Downloads\fakesix.ps1"
   ```

The report appears on screen and is saved as `FakeSix-report.txt` on your Desktop.

### Optional: check files against known malware

Get a free key at [auth.abuse.ch](https://auth.abuse.ch/), then run:

```powershell
$env:ABUSECH_AUTH_KEY = "your-key"
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\Downloads\fakesix.ps1"
```

### Options

| Option | What it does |
|---|---|
| `-ScanPath "D:\Games"` | Also check other folders (Downloads, Desktop and Temp are always checked) |
| `-Days 365` | Look further back (default 120 days) |
| `-OutFile C:\report.txt` | Save the report somewhere else |

## What FakeSix is not

It is **not an antivirus** and it **cannot prove your PC is clean**. If it finds nothing but you know you ran a
"GTA 6 PC" file, follow the recovery plan anyway. The only sure cure for an infected PC is to back up your files
and reset Windows.

## If you already ran a fake

Do these from **another device**, such as your phone, in this order:

1. Change your email password and sign out of all other sessions.
2. Change your Discord password (this logs out a stolen login token) and turn on two-step login.
3. Steam: change your password and choose "Deauthorize all other devices".
4. Epic Games, Rockstar and any other game accounts: change passwords and turn on two-step login.
5. Crypto: move funds to a new wallet created on a clean device.
6. Change every password saved in your browser, banks and shopping first. Tell your bank about saved cards.
7. Then clean the PC: Microsoft Defender Offline scan, or reset Windows.

## Licence

MIT. Not affiliated with Rockstar Games or Take-Two Interactive. "GTA" is used only to describe the fake downloads
this tool looks for.
