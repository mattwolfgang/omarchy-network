# Network Plus

Built on Omarchy's own Network plugin (`omarchy.network`) and intended as a stand-in for it until mobile broadband support lands in Omarchy itself. It keeps everything the built-in panel does and adds a **Mobile Broadband** section for laptops with a built-in cellular modem (WWAN).

This is a stopgap for [omacom/omarchy#15380](https://github.com/omacom/omarchy/pull/15380). Once a release includes that change, remove this plugin and go back to the built-in (see [Remove](#remove)).

Forked from `shell/plugins/panels/network` in [Omarchy](https://github.com/omacom/omarchy) 4.5.0-3. MIT licensed; see `LICENSE`.

![The network panel with a connected modem in the Mobile Broadband section](preview.png)

## What it adds

- A **Mobile Broadband** row in the network panel, shown only when NetworkManager has a modem. It shows the profile name (or carrier), access technology, signal and state.
- Click the row, or select it and press `Enter`, to connect (the WWAN radio is turned on first) or disconnect. Keyboard navigation goes DNS ⇄ modem ⇄ Wi-Fi.
- Cellular bars in the bar when the modem carries the connection, and the carrier in the panel's heading, for example "Verizon (lte)".
- It follows ModemManager's D-Bus signals instead of polling, and finds a modem that ModemManager detects after the shell has started.

On a machine without a modem, nothing changes: the panel looks once at startup and again only when the connection changes, and no extra process stays running.

## Requirements

- The Omarchy shell (developed against 4.5.0-3)
- ModemManager, which isn't installed by default:

  ```sh
  sudo pacman -S --needed modemmanager
  sudo systemctl enable --now ModemManager
  ```

- A saved NetworkManager mobile broadband profile for your carrier (for example from `nmtui`, or `nmcli connection add type gsm ifname '*' apn <apn>`). The row connects that profile; it doesn't create one.

## Install

```sh
omarchy plugin add https://github.com/mattwolfgang/omarchy-network --enable
```

Enabling it takes the built-in network widget's place in the bar. Enable only one of the two at a time.

## Remove

```sh
omarchy plugin enable omarchy.network
omarchy plugin remove io.github.mattwolfgang.network
```

The first command puts the built-in network widget back.

## Limits

- **It's a frozen copy.** Fixes Omarchy makes to its built-in network panel after 4.5.0-3 won't reach this plugin. That's the main reason to switch back once the PR ships.
- **Its own `network-status`.** Omarchy 4.5's `omarchy-network-status` reads a modem's data link as Ethernet, so the plugin runs a bundled copy that knows about mobile links. Other parts of Omarchy that call the system script, such as the speed test panel, still say "Ethernet" for a mobile connection.
- **English only for the new text.** The strings the plugin adds (for example "MOBILE BROADBAND" and "No service") aren't in Omarchy 4.5's translations, so they always appear in English. Everything else follows your language as usual.
- **One modem.** With more than one modem, the row shows the first one NetworkManager lists.
