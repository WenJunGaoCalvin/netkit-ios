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
2. Open a-Shell and paste:
   ```sh
   mkdir -p ~/Documents/netkit && cd ~/Documents/netkit
   curl -L -O https://raw.githubusercontent.com/WenJunGaoCalvin/netkit-ios/main/ashell/netkit.py
   curl -L -O https://raw.githubusercontent.com/WenJunGaoCalvin/netkit-ios/main/ashell/netkit_ui.html
   python3 netkit.py
   ```
3. When iOS asks whether a-Shell can find devices on your local network, tap **Allow**. Scans won't work without it.

To update later, run the two `curl` lines again.

## Run it

```sh
cd ~/Documents/netkit && python3 netkit.py
```
The dashboard opens inside a-Shell. To switch back to the terminal, use the browser's close or back control. To stop NetKit, press Ctrl-C in the terminal.

**Keep a-Shell in the foreground.** iOS suspends apps in the background, so the dashboard pauses if you switch apps and resumes when you return.

### Home Screen button (optional)

1. In the **Shortcuts** app, create a new shortcut and add the a-Shell action **Execute Command**.
2. Set the command to `cd ~/Documents/netkit; python3 netkit.py`.
3. Turn **on** "Open the app to execute the commands?". The dashboard needs a-Shell open.
4. Name it **NetKit**, then use Share → **Add to Home Screen**.

## SSH setup (once per server)

In the **SSH** tab, add the host and tap **🔑 Set up key login**, then **Start**. NetKit:

1. Creates this iPhone's SSH key (ed25519) in `~/Documents/.ssh/`, where a-Shell's `ssh` looks for keys. It does this only if no key exists yet.
2. Connects to the server and adds the key to `~/.ssh/authorized_keys`. It skips this if the key is already there.

You type the server password **once**. a-Shell's `ssh` reads passwords from its own terminal, so NetKit can't type it for you. A yellow note on the host card tells you what to do:

- Tap the **terminal icon** at the top left of the dashboard.
- Type the server **password** and press Return. On older a-Shell versions it first asks for a key passphrase: just press **Return** there.
- Tap **🌐** in the keyboard toolbar to return to the dashboard. Running jobs reconnect automatically.
- To cancel, press Return on the empty password prompt. Don't use Ctrl-C: that stops NetKit itself.

NetKit works with both of a-Shell's ssh clients, detecting which one you have with `ssh -V`:

- **OpenSSH** (newer a-Shell): servers you haven't connected to before are trusted on first connect (`StrictHostKeyChecking=accept-new`), and a **changed** host key is still refused. Normal commands use `BatchMode`, so a host without key login fails straight away with a note and a **Set up key login** button, instead of waiting for a hidden password prompt. Keys and `known_hosts` are in `~/Documents/.ssh/`.
- **Older libssh2 client:** host keys are accepted automatically, and NetKit detects its password prompts and shows the same note.

Exit codes shown in the dashboard are the remote command's real exit code. Common failures (permission denied, connection refused, unreachable, changed host key) show a short explanation, and a changed host key gets a **Forget saved host key** button.

When setup finishes, the host shows **🔑 key**, and commands run without prompts. The same yellow note appears whenever a command on a host without key login is waiting for a password, instead of looking frozen.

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
