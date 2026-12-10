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

Dashboard commands can't type a password, so set up key login in the a-Shell terminal:

```sh
ssh-keygen -t ed25519          # once
ssh-copy-id user@192.168.1.20  # once per server
ssh user@192.168.1.20          # connect once to accept the host key, then exit
```

After that, the SSH tab runs commands with no prompts.

**Live mode:**
- A normal **Run** stops after 60 seconds, so a command that never ends can't hang the tab. Turn on **Live** (or use a snippet marked live, such as *MQTT live* or *Follow logs*) to stream for up to 30 minutes. **Stop** kills the remote command and everything it started.
- Output is line-buffered on the server when `stdbuf` is installed (most Linux distributions), so each line appears as it's printed.
- Only one SSH command runs at a time, because a-Shell runs one command at a time. Others wait their turn, shown as *waiting for another SSH job*. For an interactive session (vim, htop, tmux), use `ssh user@host` in the a-Shell terminal. **Copy ssh command** on each host card puts that command on your clipboard.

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
