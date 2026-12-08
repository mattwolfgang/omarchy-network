// Display numbers go through the shell's I18n.formatNumber when QML passes
// it; Node tests leave it out and get plain English digits.
function formatter(fmt) {
  return typeof fmt === "function" ? fmt : function(v, d) { return d === undefined ? String(v) : Number(v).toFixed(d) }
}

function parseNetworkStatus(raw) {
  var parts = String(raw || "disconnected\t\t\t").replace(/\r?\n+$/, "").split("\t")
  return {
    kind: parts[0] || "disconnected",
    label: parts[1] || "",
    signalStrength: parts[2] ? parseInt(parts[2], 10) : -1,
    frequency: parts[3] || ""
  }
}

// NetworkManager turns dBm into its 0-100 strength with two formulas: scan
// results map -100..-40 dBm linearly onto 0..100, and the connected access
// point's station refresh uses dBm + 120 (floor 30 at -90 dBm). The same link
// reads 83 after a scan and 70 between scans at -50 dBm. The two only meet at
// -70 dBm, so every cut-off leaves a few dB where they disagree; these keep
// those bands to about 4 dB: full from -60 dBm (-64 for scan results), three
// from -70, two from -80 (-76), one down to about -90.
function wifiIconFor(strength) {
  var icons = ["󰤯", "󰤟", "󰤢", "󰤥", "󰤨"]
  var index = strength >= 60 ? 4 : strength >= 50 ? 3 : strength >= 40 ? 2 : strength >= 15 ? 1 : 0
  return icons[index]
}

// The connected network's own strength comes from the access points
// Quickshell grouped under its SSID. When it has none (an OWE transition-mode
// network between scans files the in-use access point under its hidden
// "_owetm_" twin), fall back to the strength NetworkManager reports for the
// access point in use.
function connectedSignalStrength(networkStrength, activeApSignal) {
  var strength = Math.round((networkStrength || 0) * 100)
  if (strength > 0) return strength
  return activeApSignal > 0 ? activeApSignal : strength
}

// Reads `nmcli -t -f IN-USE,SIGNAL device wifi list` output, where the in-use
// access point is the row marked "*".
function parseActiveApSignal(raw) {
  var lines = String(raw || "").split(/\r?\n/)
  for (var i = 0; i < lines.length; i++) {
    var match = /^\*:(\d+)$/.exec(lines[i].trim())
    if (match) return parseInt(match[1], 10)
  }
  return -1
}

// A known plain-HTTP endpoint lets the network redirect the browser to its
// login page. Never execute or automatically open an untrusted Location header.
var captivePortalUrl = "http://ping.omacom.io/nm-check.txt"

function connectivityState(kind, connectivity, states, checksEnabled, limitedSettled) {
  if (kind === "disconnected") return "none"
  // Ignore stale cached results when the operator has disabled probing.
  if (!checksEnabled) return "unknown"
  if (connectivity === states.Portal) return "portal"
  // NetworkManager reports Limited for every fresh link until its first probe
  // answers, so it is only an outage once it has held.
  if (connectivity === states.Limited) return limitedSettled ? "limited" : "unknown"
  if (connectivity === states.Full) return "full"
  if (connectivity === states.None) return "none"
  return "unknown"
}

function connectionIcon(kind, signalStrength, connectivity) {
  var restricted = connectivity === "portal" || connectivity === "limited"
  if (kind === "wifi") return restricted ? "󰤩" : wifiIconFor(signalStrength)
  if (kind === "ethernet") return restricted ? "󰈂" : "󰈀"
  if (kind === "mobile") return mobileIconFor(signalStrength, true)
  return "󰤮"
}

// Cellular bars. A modem that is off or has no service gets the crossed-out
// glyph rather than empty bars, which would read as "connected, no signal".
function mobileIconFor(strength, usable) {
  if (!usable) return "󰞃"
  var icons = ["󰢿", "󰢼", "󰢽", "󰢾"]
  var value = parseInt(strength, 10)
  if (!isFinite(value) || value < 0) value = 0
  var index = Math.max(0, Math.min(3, Math.ceil(value / 25) - 1))
  return icons[index]
}

function sanitizeText(value, maxLen) {
  var cap = typeof maxLen === "number" && maxLen > 0 ? maxLen : 256
  return String(value === undefined || value === null ? "" : value)
    .replace(/[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]+/g, "")
    .trim()
    .slice(0, cap)
}

// Neutralizes Qt AutoText rich-text markup (<img ...>, <a ...>, HTML entities)
// before passing dynamic strings into any host component whose internal Text
// format the plugin cannot force to PlainText.
function neutralizeMarkup(value, maxLen) {
  var text = sanitizeText(value, maxLen)
  return text.replace(/</g, "<\u200B").replace(/&/g, "&\u200B")
}

// The first value of each field wins, so nothing printed later can replace
// the device the row acts on. Prototype-polluting keys and overlong input are
// ignored.
function parseMobileStatus(raw) {
  var next = {}
  var lines = String(raw || "").slice(0, 16384).split("\n")
  var limit = Math.min(lines.length, 256)
  for (var i = 0; i < limit; i++) {
    var idx = lines[i].indexOf("\t")
    if (idx <= 0) continue
    var key = lines[i].substring(0, idx)
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue
    if (!Object.prototype.hasOwnProperty.call(next, key)) {
      next[key] = sanitizeText(lines[i].substring(idx + 1), 256)
    }
  }
  if (!next.device) return { available: false }

  var code = parseInt(next.state, 10)
  var state = "unavailable"
  if (code === 100) state = "connected"
  else if (code > 30 && code < 100) state = "connecting"
  else if (code === 30) state = "disconnected"

  var cleaned = function(value) {
    var v = sanitizeText(value, 256)
    return v === "--" ? "" : v
  }
  var signal = parseInt(next.signal, 10)

  return {
    available: true,
    device: next.device,
    state: state,
    connection: cleaned(next.connection),
    iface: cleaned(next.iface),
    radioEnabled: next.radio === "enabled",
    profileUuid: cleaned(next.profile_uuid),
    profile: cleaned(next.profile),
    operator: cleaned(next.operator),
    tech: cleaned(next.tech),
    signal: isFinite(signal) ? signal : -1,
    modemState: cleaned(next.modem_state)
  }
}

// One line of `gdbus monitor` on ModemManager. Only changes to what the
// modem row shows count; bearer traffic counters change every few seconds
// while connected and would otherwise re-probe constantly. A modem being
// added or removed, and ModemManager starting or stopping, count too.
function isMobileStatusEvent(line) {
  var text = String(line || "")
  if (/ObjectManager\.Interfaces(Added|Removed) \(objectpath '\/org\/freedesktop\/ModemManager1\/Modem\//.test(text)) return true
  if (/^The name org\.freedesktop\.ModemManager1 (is owned by|does not have an owner)/.test(text)) return true
  if (text.indexOf("org.freedesktop.ModemManager1.Modem.StateChanged") !== -1) return true
  if (text.indexOf("PropertiesChanged ('org.freedesktop.ModemManager1.Modem") === -1) return false
  return /'(State|SignalQuality|AccessTechnologies|OperatorName)'/.test(text)
}

function mobileTechLabel(tech) {
  var value = String(tech || "").toLowerCase()
  if (value === "") return ""
  if (value.indexOf("5gnr") === 0) return "5G"
  if (value === "lte") return "LTE"
  if (["umts", "hsdpa", "hsupa", "hspa", "hspa-plus"].indexOf(value) >= 0) return "3G"
  if (["gsm", "gprs", "edge"].indexOf(value) >= 0) return "2G"
  return value.toUpperCase()
}

// The modem row's title: the profile name, falling back to the carrier.
function mobileTitle(status, tr) {
  var t = typeof tr === "function" ? tr : function(key, english) { return english }
  var s = status || {}
  return s.connection || s.profile || s.operator || t("network.mobileBroadband", "Mobile broadband")
}

// True when the probed modem is the one carrying `iface` (the active route's
// WWAN interface), so a second modem's route isn't labeled with the first
// modem's profile or access technology.
function mobileMatchesInterface(status, iface) {
  var s = status || {}
  var active = String(iface || "").trim()
  return !!(s.available && s.state === "connected" && active !== "" && s.iface === active)
}

// Second line of the modem row: "LTE · 54%" plus the connection state.
function mobileDetail(status, tr, fmt) {
  var t = typeof tr === "function" ? tr : function(key, english) { return english }
  var s = status || {}
  if (!s.available) return ""
  if (!s.radioEnabled) return t("network.mobileRadioOff", "Mobile radio off")
  if (s.state === "unavailable") return s.modemState === "locked" ? t("network.simLocked", "SIM locked") : t("network.noService", "No service")

  var parts = []
  var tech = mobileTechLabel(s.tech)
  if (tech) parts.push(tech)
  if (s.signal >= 0) parts.push(formatter(fmt)(s.signal) + "%")
  if (s.state === "connected") parts.push(t("network.connected", "Connected"))
  else if (s.state === "connecting") parts.push(t("network.connecting", "Connecting…"))
  else if (!s.profileUuid) parts.push(t("network.noMobileProfile", "No connection set up"))
  return parts.join(" · ")
}

function formatHeaderSpeed(mbps, fmt) {
  var f = formatter(fmt)
  var v = parseInt(mbps, 10)
  if (!v || v < 0) return ""
  if (v >= 1000) return f(v / 1000, v % 1000 === 0 ? 0 : 1) + "gbit"
  return f(v) + "mbit"
}

function formatHeaderFreq(mhz, fmt) {
  var f = formatter(fmt)
  var v = parseFloat(mhz)
  if (!v) return ""

  if (v >= 2400 && v < 2500) return f(2.4) + "ghz"
  if (v >= 4900 && v < 5925) return f(5) + "ghz"
  if (v >= 5925 && v < 7125) return f(6) + "ghz"
  if (v >= 57000 && v < 71000) return f(60) + "ghz"

  var ghz = v / 1000
  return f(ghz, ghz % 1 === 0 ? 0 : 1) + "ghz"
}

// Wi-Fi band state belongs in the selector section, not beside the hero name.
// Ethernet has no equivalent selector, so keep its negotiated link speed here.
function headerDetail(info, fmt) {
  var value = info || {}
  if (value.type === "ethernet") return formatHeaderSpeed(value.speed || "", fmt)
  return ""
}

function bandLabel(band, tr, fmt) {
  var t = typeof tr === "function" ? tr : function(key, english) { return english }
  if (band === "auto") return t("network.bandAuto", "Auto")
  if (!band) return ""
  // The band stays the script's "2.4" everywhere else; only the label is
  // written in the language's digits.
  var number = Number(band)
  return (isFinite(number) ? formatter(fmt)(number) : band) + "ghz"
}

// Under Automatic the pills are hidden, so the header carries the live band
// instead -- "WI-FI BAND: 2.4GHZ". Once a band is pinned the pills are on
// screen and say it themselves, so the header drops back to a plain label.
function bandSectionTitle(selected, current, tr, fmt) {
  var t = typeof tr === "function" ? tr : function(key, english) { return english }
  if (selected !== "auto") return t("network.wifiBand", "WI-FI BAND")

  var label = bandLabel(current, tr, fmt)
  if (label === "") return t("network.wifiBand", "WI-FI BAND")

  return t("network.wifiBandCurrent", "WI-FI BAND: %1").replace("%1", label.toUpperCase())
}

function bandTooltip(band, tr, fmt) {
  var t = typeof tr === "function" ? tr : function(key, english) { return english }
  if (band === "auto") return t("network.bandAutoTooltip", "Let Wi-Fi pick the band")
  if (!band) return ""
  return t("network.stayOnBand", "Stay on %1").replace("%1", bandLabel(band, tr, fmt))
}

function parseBandStatus(raw) {
  var next = parseKeyValue(raw)
  var tokens = String(next.available || "").split(" ")
  var available = []

  for (var i = 0; i < tokens.length; i++) {
    if (tokens[i] !== "") available.push(tokens[i])
  }

  return {
    band: next.band || "",
    selected: next.selected || "auto",
    available: available,
    iface: next.iface || "",
    profileUuid: next.profile_uuid || ""
  }
}

function parseBandSetResult(raw) {
  var kv = parseKeyValue(raw)
  return {
    status: kv.status || "",
    rollback: kv.rollback || "",
    reconnect: kv.reconnect || "",
    requested: kv.requested || "",
    previous: kv.previous || ""
  }
}

function isBandRestoreFailure(result) {
  var rb = (result && result.rollback) || ""
  return rb !== "restored" && rb !== "unchanged" && rb !== "not_needed" && rb !== "concurrent_change"
}

function bandFailureMessage(result, requested, tr, fmt) {
  var t = typeof tr === "function" ? tr : function(key, english) { return english }
  var res = result || {}
  var target = res.requested || requested || ""
  var label = bandLabel(target, tr, fmt) || target || t("network.bandAuto", "Auto")
  var rb = res.rollback || ""
  var rc = res.reconnect || ""

  if (rb === "unchanged" || rb === "not_needed") {
    return t("network.bandChangeFailed", "Couldn't switch to %1").replace("%1", label)
  }
  if (rb === "concurrent_change") {
    return t("network.bandChangedConcurrently", "Band change interrupted; profile was modified elsewhere")
  }
  if (rb === "restored") {
    if (rc === "failed") {
      return t("network.bandRestoredReconnectFailed", "Couldn't switch to %1; restored previous band, but reconnecting failed").replace("%1", label)
    }
    if (rc === "skipped_query_failed" || rc === "skipped_device_busy" || rc === "skipped_device_unavailable") {
      return t("network.bandRestoredReconnectSkipped", "Couldn't switch to %1; restored previous band (reconnect manually if disconnected)").replace("%1", label)
    }
    return t("network.bandReverted", "Couldn't switch to %1; reverted to previous band").replace("%1", label)
  }
  // restore_failed, unverified, or missing status (e.g. abrupt kill/timeout):
  // fail safe and warn the user that the profile may still be modified.
  return t("network.bandRestoreFailed", "Couldn't switch to %1 and couldn't restore the previous band. Check the Wi-Fi profile.").replace("%1", label)
}

function decodeIwSsid(value) {
  var raw = String(value || "")

  try {
    var encoded = ""

    for (var i = 0; i < raw.length; i++) {
      if (raw[i] === "\\" && raw[i + 1] === "x" && /^[0-9a-f]{2}$/i.test(raw.substring(i + 2, i + 4))) {
        var hex = raw.substring(i + 2, i + 4)
        var byte = parseInt(hex, 16)
        encoded += byte < 32 || byte === 127 ? encodeURIComponent(raw.substring(i, i + 4)) : "%" + hex
        i += 3
      } else {
        encoded += encodeURIComponent(raw[i])
      }
    }

    return decodeURIComponent(encoded)
  } catch (error) {
    return raw
  }
}

function parseKeyValue(raw) {
  var next = {}
  var lines = String(raw || "").slice(0, 16384).split("\n")
  var limit = Math.min(lines.length, 256)
  for (var i = 0; i < limit; i++) {
    var line = lines[i]
    if (!line) continue
    var idx = line.indexOf("\t")
    if (idx <= 0) continue
    var key = line.substring(0, idx)
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue
    if (Object.prototype.hasOwnProperty.call(next, key)) continue
    var value = line.substring(idx + 1)
    next[key] = key === "ssid" ? sanitizeText(decodeIwSsid(value), 256) : sanitizeText(value, 256)
  }
  return next
}

function throughputState(previous, next, now) {
  var prev = previous || {}
  var sample = next || {}
  var iface = sample.iface || ""
  var rx = parseFloat(sample.rx_bytes || "0")
  var tx = parseFloat(sample.tx_bytes || "0")
  var previousTime = Number(prev.prevSampleTime || 0)

  if (iface !== (prev.prevIface || "") || previousTime === 0) {
    return {
      prevIface: iface,
      prevRxBytes: rx,
      prevTxBytes: tx,
      prevSampleTime: now,
      downloadRate: 0,
      uploadRate: 0
    }
  }

  var downloadRate = Number(prev.downloadRate || 0)
  var uploadRate = Number(prev.uploadRate || 0)
  var dt = now - previousTime
  if (dt > 0) {
    downloadRate = Math.max(0, (rx - Number(prev.prevRxBytes || 0)) / dt)
    uploadRate = Math.max(0, (tx - Number(prev.prevTxBytes || 0)) / dt)
  }

  return {
    prevIface: iface,
    prevRxBytes: rx,
    prevTxBytes: tx,
    prevSampleTime: now,
    downloadRate: downloadRate,
    uploadRate: uploadRate
  }
}

function pingSampleValue(raw) {
  var value = parseFloat(raw)
  if (!isFinite(value) || value < 0) return null
  return value
}

function appendPingSample(samples, raw, limit) {
  var values = Array.isArray(samples) ? samples.slice() : []

  values.push(pingSampleValue(raw))
  while (values.length > limit) values.shift()

  return values
}

function averagePingLatency(samples, limit) {
  var values = Array.isArray(samples) ? samples : []
  var sampleLimit = Math.max(1, parseInt(limit, 10) || values.length || 1)
  var total = 0
  var count = 0

  for (var i = Math.max(0, values.length - sampleLimit); i < values.length; i++) {
    var value = values[i]
    if (typeof value !== "number" || !isFinite(value) || value < 0) continue
    total += value
    count++
  }

  return count > 0 ? total / count : -1
}

function pingPacketLossPercent(samples) {
  var values = Array.isArray(samples) ? samples : []
  if (values.length === 0) return 0

  var lost = 0
  for (var i = 0; i < values.length; i++) {
    if (values[i] === null) lost++
  }

  return Math.round((lost / values.length) * 100)
}

// Ping and loss only mean something once the internet is reachable. Behind a
// portal, on a limited link or offline every probe is lost by design, so the
// rows read "--" instead of a "Timeout" and "100%" that just restate that.
function internetPingReadable(samples, connectivity) {
  var values = Array.isArray(samples) ? samples : []
  if (connectivity === "portal" || connectivity === "limited" || connectivity === "none") return false
  return values.length > 0
}

function formatPacketLoss(percent, hasSamples, fmt) {
  var f = formatter(fmt)
  if (hasSamples === false) return "--"

  var value = parseInt(percent, 10)
  if (!value || value < 0) return f(0) + "%"
  return f(value) + "%"
}

function pingLatencyState(previous, next, limit, averageLimit) {
  var prev = previous || {}
  var sample = next || {}
  var iface = sample.iface || ""
  var window = Math.max(1, parseInt(limit, 10) || 5)
  var averageWindow = Math.max(1, parseInt(averageLimit, 10) || window)
  var reset = iface === "" || iface !== (prev.pingIface || "")
  var routerSamples = reset ? [] : prev.routerPingSamples
  var internetSamples = reset ? [] : prev.internetPingSamples

  routerSamples = sample.router_ping_ms === undefined ? [] : appendPingSample(routerSamples, sample.router_ping_ms, window)
  internetSamples = sample.internet_ping_ms === undefined ? [] : appendPingSample(internetSamples, sample.internet_ping_ms, window)

  return {
    pingIface: iface,
    routerPingSamples: routerSamples,
    internetPingSamples: internetSamples,
    routerPingLatency: averagePingLatency(routerSamples, averageWindow),
    internetPingLatency: averagePingLatency(internetSamples, averageWindow),
    internetPingPacketLoss: pingPacketLossPercent(internetSamples)
  }
}

function formatBytes(bytes, fmt) {
  var f = formatter(fmt)
  var n = Number(bytes)
  if (!isFinite(n) || n < 0) n = 0
  if (n < 1024) return f(Math.round(n)) + " B"
  if (n < 1024 * 1024) return f(n / 1024, 1) + " KB"
  if (n < 1024 * 1024 * 1024) return f(n / (1024 * 1024), 1) + " MB"
  return f(n / (1024 * 1024 * 1024), 2) + " GB"
}

function formatRate(bytesPerSec, fmt) {
  return formatBytes(bytesPerSec, fmt) + "/s"
}

// `hasSamples` false means no probe has come back yet, which is different from
// a probe that timed out. The rows stay mounted through that gap and read "--"
// so the grid doesn't reflow a second after the panel opens.
function formatPingLatency(ms, hasSamples, tr, fmt) {
  var t = typeof tr === "function" ? tr : function(key, english) { return english }
  var f = formatter(fmt)
  if (hasSamples === false) return "--"

  var value = parseFloat(ms)
  if (!isFinite(value) || value < 0) return t("network.timeout", "Timeout")
  return f(value, value > 0 && value < 10 ? 1 : 0) + " ms"
}

var MAX_PRIORITY_SCAN = 4096
var MAX_UNKNOWN_SCAN = 256
var MAX_WIFI_ROWS = 64

function wifiRow(network) {
  if (!network) return null
  var rawName = String(network.name || "")
  // Keep `ssid` as the exact immutable NetworkManager identifier for action
  // lookup, separate from `displayName` (control-char stripped & length-capped
  // for UI display), so similar names like " Cafe" and "Cafe" can never collide.
  return {
    connected: !!network.connected,
    known: !!network.known,
    ssid: rawName,
    displayName: sanitizeText(rawName, 128),
    signal: Math.round((network.signalStrength || 0) * 100),
    security: network.security
  }
}

// Selects at most MAX_WIFI_ROWS entries from a potentially huge nearby-AP list.
// Connected and saved/known networks are prioritized across up to
// MAX_PRIORITY_SCAN entries (zero allocation for skipped unknown APs past
// MAX_UNKNOWN_SCAN), so AP flooding cannot hide saved/connected networks.
function selectBoundedWifiRows(networks, held) {
  var list = networks || []
  var priorityCap = Math.min(list.length, MAX_PRIORITY_SCAN)
  var priority = []
  var others = []
  var minOtherIdx = -1
  var minOtherSig = 101

  for (var i = 0; i < priorityCap; i++) {
    var n = list[i]
    if (!n) continue
    if (n.connected || n.known) {
      if (priority.length < MAX_WIFI_ROWS) priority.push(wifiRow(n))
    } else if (i < MAX_UNKNOWN_SCAN) {
      var sig = Math.round((n.signalStrength || 0) * 100)
      if (others.length < MAX_WIFI_ROWS) {
        others.push(wifiRow(n))
        if (sig < minOtherSig) {
          minOtherSig = sig
          minOtherIdx = others.length - 1
        }
      } else if (sig > minOtherSig && minOtherIdx >= 0) {
        others[minOtherIdx] = wifiRow(n)
        minOtherSig = 101
        minOtherIdx = 0
        for (var j = 0; j < others.length; j++) {
          if (others[j].signal < minOtherSig) {
            minOtherSig = others[j].signal
            minOtherIdx = j
          }
        }
      }
    }
  }

  var remaining = Math.max(0, MAX_WIFI_ROWS - priority.length)
  var combined = priority.concat(remaining > 0 ? others.slice(0, remaining) : [])
  return sortWifiRows(combined, held).slice(0, MAX_WIFI_ROWS)
}

function wifiRowsEqual(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false
  for (var i = 0; i < a.length; i++) {
    var x = a[i]
    var y = b[i]
    if (!x || !y) return false
    if (x.ssid !== y.ssid || x.displayName !== y.displayName
        || x.connected !== y.connected || x.known !== y.known
        || x.signal !== y.signal || x.security !== y.security) return false
  }
  return true
}

// Bounded comparable summary of listed network states (connected/saved across
// up to MAX_PRIORITY_SCAN entries, unknown APs capped at MAX_UNKNOWN_SCAN).
function wifiStateKey(networks) {
  var list = networks || []
  var priorityCap = Math.min(list.length, MAX_PRIORITY_SCAN)
  var priority = []
  var others = []
  for (var i = 0; i < priorityCap; i++) {
    var n = list[i]
    if (!n) continue
    if (n.connected || n.known) {
      if (priority.length < MAX_WIFI_ROWS) {
        priority.push([String(n.name || ""), !!n.connected, !!n.known, !!n.stateChanging, n.security].join("\u001f"))
      }
    } else if (i < MAX_UNKNOWN_SCAN && others.length < MAX_WIFI_ROWS) {
      others.push([String(n.name || ""), !!n.connected, !!n.known, !!n.stateChanging, n.security].join("\u001f"))
    }
  }
  var remaining = Math.max(0, MAX_WIFI_ROWS - priority.length)
  var keys = priority.concat(remaining > 0 ? others.slice(0, remaining) : [])
  return keys.sort().join("\u001e")
}

// `held` is the list on screen, passed while a passphrase is being typed: its
// rows keep their place and their last signal reading, so a scan doesn't
// reshuffle the list (or rebuild it over a signal wobble) under the prompt.
// New networks slot in by signal after them; connected and known still lead,
// so the section headers stay right.
function sortWifiRows(rows, held) {
  var nets = Array.isArray(rows) ? rows.slice() : []
  // No prototype, so an SSID like "hasOwnProperty" is just a key.
  var place = Object.create(null)
  var heldList = Array.isArray(held) ? held : []
  for (var i = 0; i < heldList.length; i++) {
    if (heldList[i]) place[heldList[i].ssid] = i
  }
  nets = nets.map(function(row) {
    if (!(row.ssid in place)) return row
    var copy = {}
    for (var key in row) copy[key] = row[key]
    copy.signal = heldList[place[row.ssid]].signal
    return copy
  })
  nets.sort(function(a, b) {
    if (a.connected !== b.connected) return a.connected ? -1 : 1
    if (a.known !== b.known) return a.known ? -1 : 1
    var aHeld = a.ssid in place
    var bHeld = b.ssid in place
    if (aHeld !== bHeld) return aHeld ? -1 : 1
    if (aHeld) return place[a.ssid] - place[b.ssid]
    return b.signal - a.signal
  })
  return nets
}

function wifiSectionTitle(wifiNetworks, index, tr) {
  var t = typeof tr === "function" ? tr : function(key, english) { return english }
  var networks = Array.isArray(wifiNetworks) ? wifiNetworks : []
  if (index < 0 || index >= networks.length) return ""

  var net = networks[index]
  if (!net) return ""

  if (net.known && index === 0) return t("network.knownNetworks", "KNOWN NETWORKS")
  if (!net.known && (index === 0 || (networks[index - 1] && networks[index - 1].known))) return t("network.otherNetworks", "OTHER NETWORKS")
  return ""
}

// OWE (Enhanced Open) encrypts traffic without authenticating the user, so it
// has no credentials to collect. The panel's lock is a credentials-required
// affordance, so OWE should neither show it nor open its attached prompt.
function requiresCredentials(security, openSecurity, oweSecurity) {
  // Only explicit passwordless types bypass the prompt. Unknown security
  // stays credentialed as the conservative fallback.
  return security !== openSecurity && security !== oweSecurity
}

function canForgetNetwork(network) {
  return !!(network && network.known && !network.connected)
}

function networkFailureReason(reason, needsCredentials, reasons, tr) {
  var t = typeof tr === "function" ? tr : function(key, english) { return english }
  var r = reasons || {}
  if (needsCredentials && reason === r.NoSecrets) return t("network.passphraseRequired", "Passphrase required")
  if (needsCredentials && reason === r.WifiAuthTimeout) return t("network.wrongPassword", "Wrong password")
  if (reason === r.WifiNetworkLost) return t("network.networkLost", "Network lost")
  if (reason === r.WifiClientDisconnected) return t("network.disconnected", "Disconnected")
  if (reason === r.WifiClientFailed) return t("network.connectionFailed", "Connection failed")
  return t("network.failedToConnect", "Failed to connect")
}

// Whether a failed connect should reopen the passphrase prompt. NoSecrets
// means credentials are missing only for a network that actually uses them.
// An auth timeout on such a network means the saved passphrase is wrong (the
// same profile a first failed attempt leaves behind as "known"), so the user
// needs a chance to re-enter it -- connectWithPsk overwrites the stored PSK on
// submit.
function shouldRepromptPassphrase(reason, needsCredentials, reasons) {
  var r = reasons || {}
  if (!needsCredentials) return false
  return reason === r.NoSecrets || reason === r.WifiAuthTimeout
}

if (typeof module !== "undefined") {
  module.exports = {
    parseNetworkStatus: parseNetworkStatus,
    wifiIconFor: wifiIconFor,
    connectionIcon: connectionIcon,
    mobileIconFor: mobileIconFor,
    sanitizeText: sanitizeText,
    neutralizeMarkup: neutralizeMarkup,
    parseMobileStatus: parseMobileStatus,
    isMobileStatusEvent: isMobileStatusEvent,
    mobileTechLabel: mobileTechLabel,
    mobileTitle: mobileTitle,
    mobileMatchesInterface: mobileMatchesInterface,
    mobileDetail: mobileDetail,
    connectedSignalStrength: connectedSignalStrength,
    parseActiveApSignal: parseActiveApSignal,
    connectivityState: connectivityState,
    captivePortalUrl: captivePortalUrl,
    formatHeaderSpeed: formatHeaderSpeed,
    formatHeaderFreq: formatHeaderFreq,
    headerDetail: headerDetail,
    bandLabel: bandLabel,
    bandSectionTitle: bandSectionTitle,
    bandTooltip: bandTooltip,
    parseBandStatus: parseBandStatus,
    parseBandSetResult: parseBandSetResult,
    isBandRestoreFailure: isBandRestoreFailure,
    bandFailureMessage: bandFailureMessage,
    decodeIwSsid: decodeIwSsid,
    parseKeyValue: parseKeyValue,
    throughputState: throughputState,
    pingLatencyState: pingLatencyState,
    pingPacketLossPercent: pingPacketLossPercent,
    internetPingReadable: internetPingReadable,
    formatPacketLoss: formatPacketLoss,
    formatBytes: formatBytes,
    formatRate: formatRate,
    formatPingLatency: formatPingLatency,
    MAX_PRIORITY_SCAN: MAX_PRIORITY_SCAN,
    MAX_UNKNOWN_SCAN: MAX_UNKNOWN_SCAN,
    MAX_WIFI_ROWS: MAX_WIFI_ROWS,
    wifiRow: wifiRow,
    selectBoundedWifiRows: selectBoundedWifiRows,
    wifiRowsEqual: wifiRowsEqual,
    wifiStateKey: wifiStateKey,
    sortWifiRows: sortWifiRows,
    wifiSectionTitle: wifiSectionTitle,
    requiresCredentials: requiresCredentials,
    canForgetNetwork: canForgetNetwork,
    networkFailureReason: networkFailureReason,
    shouldRepromptPassphrase: shouldRepromptPassphrase
  }
}
