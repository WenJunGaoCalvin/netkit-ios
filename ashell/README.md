# NetKit for a-Shell: a network dashboard that runs on your iPhone

NetKit runs inside the free **a-Shell** app, so there's nothing to sideload, nothing expires, and it works on any network you join. A small Python server listens on `127.0.0.1` (only the phone can reach it), and the dashboard opens in a-Shell's built-in browser.

| Tab | What it does |
|---|---|
| **Home** | Your IP, subnet and router, plus tool buttons and one-tap ping tests (router, 1.1.1.1, 8.8.8.8, TCP 443) |
| **Scan** | Ping sweep and TCP probes of the subnet you're on, with names via mDNS/reverse DNS. Tap a device to ping it, probe 30 ports, save it as an SSH host, or use it as your MQTT broker |
| **Ping** | ICMP ×4, ×20 or continuous; TCP 22, 80, 443, 1883 or a custom port. Shows min, avg, max, jitter and loss |
| **MQTT** | Connect (with TLS and auth), subscribe with wildcards, view the latest value per topic or a live feed, filter, pause and publish |
| **SSH** | Saved hosts with one-tap snippets and a command box. Output **streams live**. Turn on **Live** for long-running commands (`mosquitto_sub`, `tail -f`, `journalctl -f`) and tap **Stop** to end them |

It uses the Python standard library only, with no `pip install` needed.

## Install (once)

1. Install **a-Shell** from the App Store. It's free.
2. Open a-Shell, paste this one command, and press Return:
   ```sh
   curl -L --create-dirs -o ~/Documents/netkit/netkit.py https://raw.githubusercontent.com/WenJunGaoCalvin/netkit-ios/main/ashell/netkit.py -o ~/Documents/netkit/netkit_ui.html https://raw.githubusercontent.com/WenJunGaoCalvin/netkit-ios/main/ashell/netkit_ui.html
   ```
3. Start it:
   ```sh
   python3 ~/Documents/netkit/netkit.py
   ```
4. When iOS asks whether a-Shell can find devices on your local network, tap **Allow**. Scans won't work without it.

**Updating:** tap **⬇︎ Update NetKit** at the bottom of the Home tab, then Quit and reopen. Running the install command again also works.

## Run it

```sh
cd ~/Documents/netkit && python3 netkit.py
```
The dashboard opens inside a-Shell. To stop NetKit, tap **⏻** (top right) or **Quit NetKit** at the bottom of Home, then tap again to confirm. Quitting stops running SSH commands on the servers and disconnects MQTT. Then tap the **terminal icon** at the top left to return to a-Shell.

Starting NetKit while it's already running (for example, from the shortcut) just reopens the dashboard.

**Keep a-Shell in the foreground.** iOS suspends apps in the background, so the dashboard pauses if you switch apps and resumes when you return.

### Home Screen button (optional)

1. In the **Shortcuts** app, create a new shortcut and add the a-Shell action **Execute Command**.
2. Set the command to `cd ~/Documents/netkit; python3 netkit.py`.
3. Turn **on** "Open the app to execute the commands?". The dashboard needs a-Shell open.
4. Name it **NetKit**, then use Share → **Add to Home Screen**.

## SSH setup (once per server)

In the **SSH** tab, add the host, tap **🔑 Set up key login**, type the server password, and tap **Set up**. NetKit:

1. Creates this iPhone's SSH key (ed25519) in `~/Documents/.ssh/`, where a-Shell's `ssh` looks for keys. It does this only if no key exists yet.
2. Logs in once with your password and adds the key to `~/.ssh/authorized_keys`. It skips this if the key is already there.
3. Checks that a-Shell's `ssh` can now log in with the key. When it can, the host shows **🔑 key**.

The password is used only for that one login and is never saved. a-Shell's `ssh` can't take a password from a script, so NetKit includes a small pure-Python SSH client just for this step:

- It uses curve25519 key exchange and chacha20-poly1305 encryption.
- It verifies the server's ed25519 or RSA host key, and saves it to the same `known_hosts` file that a-Shell's `ssh` uses.
- It tries password login, then keyboard-interactive.
- It refuses to send your password if the server's host key has changed.

It needs a server running OpenSSH 6.5 or newer, which covers any current Linux.

NetKit works with both of a-Shell's ssh clients, detecting which one you have with `ssh -V`:

- **OpenSSH** (newer a-Shell): servers you haven't connected to before are trusted on first connect (`StrictHostKeyChecking=accept-new`), and a **changed** host key is still refused. Normal commands use `BatchMode`, so a host without key login fails straight away with a note and a **Set up key login** button, instead of waiting for a hidden password prompt.
- **Older libssh2 client:** host keys are accepted automatically. If a command ends up waiting for a password in the a-Shell terminal, a note says so.

Exit codes shown in the dashboard are the remote command's real exit code. Common failures (permission denied, connection refused, unreachable, changed host key) show a short explanation, and a changed host key gets a **Forget saved host key** button.

**This iPhone's SSH key** (bottom of the SSH tab) shows the key's fingerprint and has a **Copy public key** button, for adding the key elsewhere, such as GitHub or a router.

For an interactive session (vim, htop, tmux), use `ssh user@host` in the a-Shell terminal. **Copy ssh** on each host card puts that command on your clipboard.

## Notes and limits

- **MAC addresses** aren't shown, because iOS doesn't expose the ARP table to apps.
- **The router** is assumed to be at `.1`. Subnets larger than /24 are scanned only within the /24 around the phone.
- **Device names** come from unicast mDNS (most Apple, Linux/avahi and IoT devices) and your router's reverse DNS.
- **Your data** (hosts, snippets and MQTT settings) is stored in `netkit_data.json` next to the script. The MQTT password is stored there in plain text, so use a low-privilege broker account.
- **Security:** the server listens only on 127.0.0.1, and every API call needs a random token generated at each launch, so other apps and websites on the phone can't use it.

## Testing on a computer

```sh
python3 netkit.py            # opens your default browser
python3 netkit.py --no-browser --port 8765
```
