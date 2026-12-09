# netdiag

**What this does:** You give it a website address. It checks, step by step, where the connection breaks, and tells you the first step that fails. It does not need root or admin rights.

**Start here:** Pick your device below, copy the commands, and paste them into your terminal.

Test address used below: `https://example.com/`. Replace it with the site you're having trouble with. Keep the `https://` part.

---

## Pick your device

- [Android (Termux)](#android-termux)
- [Windows 10 or 11](#windows-10-or-11)
- [Mac](#mac)
- [Debian or Ubuntu Linux](#debian-or-ubuntu-linux)

---

## Android (Termux)

Use `netdiag-android-termux.sh`, OR `netdiag.py` after gathering the dependencies

**1. Install the tools once (copy and paste):**

```
pkg update -y && pkg install -y python nodejs-lts dnsutils openssl curl traceroute
```

**2. Go to the folder with the file.** If you saved it in Downloads on android then run:

```
termux-setup-storage
cp ~/storage/emulated/0/Download/netdiag.sh ~
cd ~
chmod +x netdiag-android-termux.sh
```

**3. Run it:**

```
./netdiag-android-termux.sh <insert HTTPS/HTTP url here>
```
OR

```
python3 netdiag.py <insert HTTPS/HTTP url here>
```

If you have a PAC link (an address that tells the phone which proxy to use), add it at the end:

```
./netdiag-android-termux.sh https://example.com/ https://example.org/proxy.pac
```

No PAC? don't worry about it script will still run, a PAC is optional.

---

## Windows 10 or 11

Use `netdiag.ps1`. You don't need to install anything.

**1. Open PowerShell in the folder with the file.** Open File Explorer, go into the folder, click the address bar, type `powershell`, and press Enter.

**2. Run it (copy and paste):**

```
powershell -ExecutionPolicy Bypass -File .\netdiag.ps1 -Target https://example.com/
```

With a PAC link:

```
powershell -ExecutionPolicy Bypass -File .\netdiag.ps1 -Target https://example.com/ -Pac https://example.org/proxy.pac
```

**Using Command Prompt instead?** Use `netdiag.cmd`. It's a simpler, shorter check:

```
netdiag.cmd https://example.com/
```

It prints DNS answers. If you see IP addresses in the output, run it again with them:

```
netdiag.cmd https://example.com/ 93.184.216.34
```

Replace the IP with one from your output.

---

## Mac

Use `netdiag-macos.zsh`. You don't need to install anything.

**1. Open Terminal, go to the folder, and make the file runnable (copy and paste):**

```
cd ~/Downloads
chmod +x netdiag-macos.zsh
```

**2. Run it:**

```
./netdiag-macos.zsh https://example.com/
```

With a PAC link:

```
./netdiag-macos.zsh https://example.com/ https://example.org/proxy.pac
```

If you see "permission denied", run `zsh netdiag-macos.zsh https://example.com/` instead.

---

## Debian or Ubuntu Linux

Use `netdiag-debian.sh`.

**1. Install the tools once:**

```
sudo apt update && sudo apt install -y dnsutils netcat-openbsd openssl curl
```

**2. Run it:**

```
bash netdiag-debian.sh https://example.com/
```

With a PAC link:

```
bash netdiag-debian.sh https://example.com/ https://example.org/proxy.pac
```

---

## Reading the result

The last section of the output is called **VERDICT**. It looks like this:

```
PRIMARY (earliest failing layer): DNS_NO_ANSWERS - no source returned an address
```

That line is the answer. Here's what the common ones mean in plain words:

| What it says | What it means |
|---|---|
| `DNS_NO_ANSWERS` | The address name can't be turned into a number. Check the spelling. |
| `DNS_SINKHOLED_BY_DEVICE` | Your phone or computer is blocking the site itself. Check Private DNS, a VPN, or a blocking app. |
| `IP_UNREACHABLE` | The site's address exists, but nothing answers. The site may be down, or something on the way is blocking it. |
| `PORT443_FILTERED_HOST_UP` | The server answers on port 80 but not 443. Something is blocking secure connections to it. |
| `SNI_BLOCKING` | The network is blocking the site by its name during the secure handshake. |
| `CERT_INVALID` | The site's security certificate isn't trusted. Could be interference or a misconfigured site. |
| `HTTP_STATUS_ERROR` | The connection works. The site itself returned an error. |
| `PROXY_UNREACHABLE` | The proxy from your PAC link can't be reached. |
| `No network-path fault found` | The connection works from this device. The problem may be in the app itself, or on a different network. |

**Important:** This tells you where the problem is on *this* device and *this* network. It cannot tell you whether the carrier, your router, or the site is the cause. To narrow that down, run the same command on a different network, like mobile data versus home Wi-Fi.

---

## Where the results are saved

Every run creates a new folder:

- Termux: `~/network-forensics/<date-time>/`
- Windows: `C:\Users\<you>\network-forensics\<date-time>\`
- Mac and Linux: `~/network-forensics/<date-time>/`

Inside you'll find `report.txt` (the full output) and `evidence.json` (the findings in a structured format).

---

## Something went wrong?

- **"command not found" or "not recognized"**: You're in the wrong folder. Run `ls` (Mac, Linux, Termux) or `dir` (Windows) to check the file is there.
- **"Permission denied"**: Run `chmod +x <filename>` first (Termux, Mac, Linux), or use the `bash` or `zsh` command shown above.
- **Windows says scripts are disabled**: Use the `powershell -ExecutionPolicy Bypass` command shown above, not just the file name.
- **Output stops early**: Press Enter once. It may be waiting on a slow network check. Each check times out after about 10 to 15 seconds.

---

## Good to know

- **Windows and Mac versions are untested** on those systems so far. If one breaks, copy the error text and send it over.
- **Free public PAC links are risky.** The proxy operator can read or change what you send. Use them only to test, never to download anything you plan to trust.
- Don't share your `report.txt` publicly. It contains your IP address and the sites you tested.
