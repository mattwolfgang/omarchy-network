# Network Plus

Built on Omarchy's own Network plugin (`omarchy.network`) and intended as a stand-in for it until mobile broadband support lands in Omarchy itself. It keeps everything the built-in panel does (Wi-Fi, Ethernet, DNS provider switching, Wi-Fi band pinning on Omarchy 4.6+, captive portal detection, throughput/details, and QR/speed-test handoffs) and adds a **Mobile Broadband** section for laptops with a built-in cellular modem (WWAN).

This is a stopgap for [omacom/omarchy#15380](https://github.com/omacom/omarchy/pull/15380). Once an Omarchy release includes mobile broadband support, remove this plugin and switch back to the built-in `omarchy.network` (see [Remove](#remove)).

Based on `shell/plugins/panels/network` from [Omarchy](https://github.com/omacom/omarchy) (MIT licensed; see [LICENSE](LICENSE)).

![The network panel with a connected modem in the Mobile Broadband section](preview.png)

## What it adds

- A **Mobile Broadband** row in the network panel, shown only when NetworkManager sees a cellular modem (`gsm`/`cdma`). It displays the active connection or saved profile name (falling back to the carrier), access technology (`5G`, `LTE`, `3G`, `2G`), signal percentage, and connection state.
- Click the row, or select it with the keyboard and press `Enter`, to connect (turning the WWAN radio on first if needed) or disconnect. Keyboard navigation walks DNS ⇄ Mobile Broadband ⇄ Wi-Fi.
- Cellular signal bars in the bar when the modem carries the active connection, and the profile/carrier with access technology in the panel's heading (for example `Test Carrier (lte)`).
- Event-driven updates via ModemManager's D-Bus signals (`gdbus monitor`) instead of polling, with bounded line reading, `PR_SET_PDEATHSIG` child cleanup, and bounded fallback reconciliation if a probe or monitor fails.
- Works on both Omarchy 4.5 and 4.6+ (uses `omarchy-network-wifi` and `omarchy-network-band` when available, and falls back cleanly to `Quickshell.Networking`'s native NetworkManager D-Bus methods on Omarchy 4.5).
- Bounds nearby Wi-Fi list processing to at most 64 rows (prioritizing connected and saved networks across up to 4,096 entries and scanning up to 256 unknown APs) with 250 ms coalesced UI updates so high-density AP environments cannot stall the shell.

On a machine without a cellular modem, the Mobile Broadband section stays hidden: the plugin probes locally at startup, on connectivity changes, and while the panel is open, and no monitor process stays running.

## Requirements & Dependencies

- **Omarchy shell** (Quattro 4.5 or 4.6+)
- **Standard system tools** already included with Omarchy: `python3` (standard library only), `nmcli` (NetworkManager), `ip` (iproute2), `iw`, `ping` (only if `enablePingProbes` is turned on), `timeout` (coreutils), `wl-paste` and `wl-copy` (wl-clipboard), and `gdbus` (glib2).
- **For cellular modems (optional on non-WWAN machines):**
  - The `modemmanager` package installed and the `ModemManager` system service enabled (ModemManager is not installed by default on Omarchy).
  - A saved NetworkManager mobile broadband profile for your carrier (for example `nmcli connection add type gsm ifname '*' apn <apn>`). Clicking the Mobile Broadband row connects or disconnects that profile; it does not create carrier profiles.

No sudo or pkexec is required or executed by the plugin itself, and it does not manage system services (DNS provider changes delegate to Omarchy's own `omarchy-dns` helper, the same as the built-in network panel).

## Settings

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enablePingProbes` | boolean | `false` | Off by default so loading or opening the panel triggers zero plugin-initiated external probes (connectivity state is consumed passively from NetworkManager's cached notifications). When enabled, pings your local gateway and `1.1.1.1` every 1.5 seconds while the panel is open to show latency and packet loss. |

Explicit user actions (clicking **Open captive portal**, which opens `http://ping.omacom.io/nm-check.txt` in your default browser via `xdg-open` without altering VPN or Tailscale exit-node state, or manually invoking the `checkConnectivity` IPC method) run only on demand.

To enable live ping and packet-loss measurements:

```bash
omarchy bar set io.github.mattwolfgang.network enablePingProbes true
```

## Install

```bash
omarchy plugin add https://github.com/mattwolfgang/omarchy-network --enable
```

Because `manifest.json` declares `"omarchy": { "clonedFrom": "omarchy.network" }`, enabling it takes the built-in network widget's place in the bar and continues answering `omarchy.network` IPC calls and keybindings.

## Remove

```bash
omarchy plugin enable omarchy.network
omarchy plugin remove io.github.mattwolfgang.network
```

The first command restores the built-in `omarchy.network` widget.

## Limits

- **Frozen copy of the built-in panel.** Future changes Omarchy makes to `omarchy.network` won't automatically apply here until this plugin is updated; switch back to `omarchy.network` once upstream mobile broadband support ships.
- **Bundled status helper.** Stock Omarchy's `omarchy-network-status` labels WWAN netdevs as Ethernet, so this plugin reads local interface status through its bundled `scripts/network_helper.py`. Separate built-in panels that call the system `omarchy-network-status` directly (such as the speed test panel when summoned without a connection name) still report Ethernet until PR #15380 lands.
- **Enterprise Wi-Fi (802.1X).** Saved enterprise profiles connect normally from the panel, but unconfigured enterprise networks must be set up in NetworkManager (for example via `nmcli` or `nm-connection-editor`) with CA certificate and server-name verification rather than creating an unverified PEAP profile from a single-line prompt.
- **Translations.** All 50 Omarchy languages are bundled in `i18n/` for the built-in network panel strings. The mobile-broadband and plugin-specific strings fall back to English (`i18n/en.json`).
- **One modem.** On systems with multiple cellular modems, the row tracks the first modem NetworkManager reports, matching its own saved profile and ModemManager object, and only labels the panel hero as that modem when the active WWAN route matches that modem's interface.

## Development & Tests

```bash
node --test tests/model.test.js tests/i18n.test.js
python3 -m unittest discover -s tests -p 'test_*.py'
omarchy plugin validate .
omarchy agent look plugin .
```

## License

[MIT](LICENSE)
