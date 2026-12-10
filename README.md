# NetKit: network toolkit and SSH terminal for iOS

> **No Mac?** Use the [a-Shell version](ashell/README.md). It's a dashboard that runs on the iPhone itself, with no sideloading and no 7-day expiry.

A SwiftUI app (iOS 17+) that does everything on the phone. There's no bridge server.

| Tab | What it does |
|---|---|
| **Tools** | Big buttons: Scan Network, Ping, Terminal, SSH Command, MQTT Monitor, New Host, plus one-tap ping tests (router, 1.1.1.1, 8.8.8.8, TCP 443 to google.com) |
| **Hosts** | Termius-style saved hosts with groups, search, swipe to edit or delete, duplicate, and tap to connect |
| **Terminal** | Open SSH sessions. Multiple sessions stay alive in the background, and you can switch, duplicate, reconnect or close them |
| **MQTT** | Connect to a broker, see the latest value per topic and a live feed, filter, pause, add or remove subscriptions, and publish |
| **Settings** | Terminal font and theme, snippets, and known host keys |

## Features
- **Network scan:** a single-socket ICMP sweep of your subnet, then TCP connect probes on 14 common ports, all multiplexed with `poll()`. It also uses Bonjour discovery for friendly names and reverse DNS. Tap a device to ping it, open an SSH terminal, run a command, probe 30 ports, or use it as your MQTT broker.
- **Ping tests:** ICMP (unprivileged datagram socket, like Apple's SimplePing) and TCP-connect "ping" on 22, 80, 443, 1883 or a custom port. Choose ×4, ×20 or continuous. Shows min, avg, max, jitter and loss.
- **Terminal emulator:** [SwiftTerm](https://github.com/migueldeicaza/SwiftTerm) (xterm-256color, mouse, colours, selection and copy). Its keyboard accessory bar has Esc, Ctrl, Tab, arrows and function keys. There are also snippets, a paste button, five themes and font size controls.
- **SSH:** [Citadel](https://github.com/orlandos-nl/Citadel), which is built on SwiftNIO SSH. It supports password and OpenSSH ed25519 or RSA keys, with optional passphrases. Host keys are trusted on first use: they're pinned, and connections are refused if the key changes.
- **Secrets:** passwords and keys are stored in the iOS Keychain (this device only). Host settings are stored in Application Support.

## Build
```bash
brew install xcodegen
cd NetKit
xcodegen            # creates NetKit.xcodeproj from project.yml
open NetKit.xcodeproj
```
In Xcode, set your Team under Signing & Capabilities, change the bundle ID if needed, choose your iPhone, then Run. Swift Package Manager fetches SwiftTerm 1.99.6, Citadel 0.12.1, CocoaMQTT 2.4.x and SwiftNIO the first time you build.

On first launch, allow **Local Network** access when iOS asks. Scans and LAN connections fail silently without it. You can change it later in Settings › Privacy & Security › Local Network.

## Limits that come from iOS
- MAC addresses aren't available, because apps can't read the ARP table.
- The router is assumed to be `.1`, because apps can't read the routing table.
- Large subnets are scanned only within the /24 around the phone.
- SSH sessions keep running only while the app is in the foreground. iOS suspends sockets shortly after the app goes to the background, and reconnecting is one tap.

## Layout
```
Sources/
  App/NetKitApp.swift          tabs, full-screen terminal presentation
  Models/                      hosts/snippets/MQTT profile store, Keychain
  Net/                         interface info, ICMP, batched TCP probe, Bonjour, scanner, ping model
  SSH/                         Citadel connect + TOFU, command runner, terminal sessions, themes
  MQTT/MQTTMonitor.swift       CocoaMQTT wrapper
  Views/                       SwiftUI screens
```
