const test = require("node:test")
const assert = require("node:assert/strict")
const Model = require("../Model.js")

test("parseMobileStatus parses connected LTE modem", () => {
  const raw = [
    "device\tcdc-wdm0",
    "state\t100 (connected)",
    "connection\tVerizon",
    "iface\twwan0",
    "radio\tenabled",
    "profile_uuid\t11111111-2222-3333-4444-555555555555",
    "profile\tVerizon",
    "operator\tVerizon Wireless",
    "signal\t72",
    "tech\tlte",
    "modem_state\tconnected"
  ].join("\n")

  const status = Model.parseMobileStatus(raw)
  assert.equal(status.available, true)
  assert.equal(status.device, "cdc-wdm0")
  assert.equal(status.state, "connected")
  assert.equal(status.connection, "Verizon")
  assert.equal(status.iface, "wwan0")
  assert.equal(status.radioEnabled, true)
  assert.equal(status.signal, 72)
  assert.equal(status.tech, "lte")
  assert.equal(Model.mobileTitle(status), "Verizon")
  assert.equal(Model.mobileDetail(status), "LTE · 72% · Connected")
  assert.equal(Model.mobileMatchesInterface(status, "wwan0"), true)
  assert.equal(Model.mobileMatchesInterface(status, "wwan1"), false)
  assert.equal(Model.connectionIcon("mobile", 72, "full"), Model.mobileIconFor(72, true))
})

test("parseMobileStatus keeps first value and ignores prototype pollution keys", () => {
  const raw = [
    "device\tcdc-wdm0",
    "device\tattacker-dev",
    "__proto__\tpolluted",
    "constructor\tbad",
    "prototype\tbad",
    "state\t30 (disconnected)",
    "radio\tenabled",
    "operator\tAcme\x07\x1b[31mTel"
  ].join("\n")

  const status = Model.parseMobileStatus(raw)
  assert.equal(status.device, "cdc-wdm0")
  assert.equal(status.state, "disconnected")
  assert.equal(({}).polluted, undefined)
  assert.equal(status.operator, "Acme[31mTel")
})

test("parseMobileStatus handles empty, radio off, SIM locked, and no service", () => {
  assert.deepEqual(Model.parseMobileStatus(""), { available: false })

  const off = Model.parseMobileStatus("device\tcdc-wdm0\nstate\t20 (unavailable)\nradio\tdisabled\n")
  assert.equal(off.radioEnabled, false)
  assert.equal(Model.mobileDetail(off), "Mobile radio off")
  assert.equal(Model.mobileIconFor(80, false), "󰞃")

  const locked = Model.parseMobileStatus("device\tcdc-wdm0\nstate\t20 (unavailable)\nradio\tenabled\nmodem_state\tlocked\n")
  assert.equal(Model.mobileDetail(locked), "SIM locked")

  const noSvc = Model.parseMobileStatus("device\tcdc-wdm0\nstate\t20 (unavailable)\nradio\tenabled\nmodem_state\tsearching\n")
  assert.equal(Model.mobileDetail(noSvc), "No service")
})

test("isMobileStatusEvent matches relevant ModemManager events and ignores bearer counters", () => {
  assert.equal(Model.isMobileStatusEvent("/org/freedesktop/ModemManager1: org.freedesktop.DBus.ObjectManager.InterfacesAdded (objectpath '/org/freedesktop/ModemManager1/Modem/0', {})"), true)
  assert.equal(Model.isMobileStatusEvent("/org/freedesktop/ModemManager1: org.freedesktop.DBus.ObjectManager.InterfacesRemoved (objectpath '/org/freedesktop/ModemManager1/Modem/0', ['...'])"), true)
  assert.equal(Model.isMobileStatusEvent("The name org.freedesktop.ModemManager1 does not have an owner"), true)
  assert.equal(Model.isMobileStatusEvent("The name org.freedesktop.ModemManager1 is owned by :1.42"), true)
  assert.equal(Model.isMobileStatusEvent("/org/freedesktop/ModemManager1/Modem/0: org.freedesktop.ModemManager1.Modem.StateChanged (8, 11, 0)"), true)
  assert.equal(Model.isMobileStatusEvent("/org/freedesktop/ModemManager1/Modem/0: org.freedesktop.DBus.Properties.PropertiesChanged ('org.freedesktop.ModemManager1.Modem', {'SignalQuality': <(uint32 60, true)>}, @as [])"), true)
  assert.equal(Model.isMobileStatusEvent("/org/freedesktop/ModemManager1/Bearer/0: org.freedesktop.DBus.Properties.PropertiesChanged ('org.freedesktop.ModemManager1.Bearer', {'Stats': ...}, @as [])"), false)
})

test("parseKeyValue and markup neutralization handle untrusted input safely", () => {
  const parsed = Model.parseKeyValue("type\tmobile\n__proto__\tbad\niface\twwan0\niface\twwan9\nssid\t<img src=https://example.invalid/x>\n")
  assert.equal(parsed.type, "mobile")
  assert.equal(parsed.iface, "wwan0")
  assert.equal(({}).bad, undefined)
  assert.equal(Model.neutralizeMarkup('<img src="https://example.invalid/x">&amp;'), '<\u200Bimg src="https://example.invalid/x">&\u200Bamp;')
})

test("selectBoundedWifiRows and wifiStateKey bound large AP scans while preserving connected and saved networks beyond 512 entries", () => {
  const many = []
  for (let i = 0; i < 700; i++) {
    many.push({ name: `OpenAP-${i}`, connected: false, known: false, signalStrength: (i % 100) / 100, security: 0 })
  }
  many.push({ name: "MyHome", connected: true, known: true, signalStrength: 0.4, security: 2 })
  many.push({ name: "MyOffice", connected: false, known: true, signalStrength: 0.3, security: 2 })
  many.push({ name: " Cafe", connected: false, known: false, signalStrength: 0.99, security: 0 })
  many.push({ name: "Cafe", connected: false, known: true, signalStrength: 0.5, security: 2 })

  const rows = Model.selectBoundedWifiRows(many, null)
  assert.equal(rows.length, Model.MAX_WIFI_ROWS)
  assert.equal(rows[0].ssid, "MyHome")
  assert.equal(rows[1].ssid, "Cafe")
  assert.equal(rows[2].ssid, "MyOffice")
  // Exact ssid stays distinct from sanitized displayName so " Cafe" never collides with "Cafe".
  const padded = Model.wifiRow({ name: " Cafe", connected: false, known: false, signalStrength: 0.8, security: 0 })
  assert.equal(padded.ssid, " Cafe")
  assert.equal(padded.displayName, "Cafe")

  assert.equal(Model.wifiRowsEqual(rows, rows.slice()), true)
  assert.equal(Model.wifiRowsEqual(rows, rows.slice(1)), false)

  const key = Model.wifiStateKey(many)
  assert.ok(key.includes("MyHome"))
  assert.ok(key.includes("MyOffice"))
  assert.ok(key.includes("Cafe"))
  assert.ok(key.split("\u001e").length <= Model.MAX_WIFI_ROWS)
})

test("parseBandSetResult, isBandRestoreFailure, and bandFailureMessage report every rollback outcome clearly", () => {
  const restoreFailed = Model.parseBandSetResult("status\tfailed\nrollback\trestore_failed\nreconnect\tskipped_restore_failed\nrequested\t5\nprevious\tauto\n")
  assert.equal(Model.isBandRestoreFailure(restoreFailed), true)
  assert.match(Model.bandFailureMessage(restoreFailed, "5"), /couldn't restore the previous band/i)

  const unverified = Model.parseBandSetResult("status\tfailed\nrollback\tunverified\nrequested\t6\n")
  assert.equal(Model.isBandRestoreFailure(unverified), true)
  assert.match(Model.bandFailureMessage(unverified, "6"), /couldn't restore the previous band/i)

  // Missing/empty output (e.g. crash/timeout) must fail safe and warn the user.
  const empty = Model.parseBandSetResult("")
  assert.equal(Model.isBandRestoreFailure(empty), true)
  assert.match(Model.bandFailureMessage(empty, "5"), /couldn't restore the previous band/i)

  const reverted = Model.parseBandSetResult("status\tfailed\nrollback\trestored\nreconnect\tok\nrequested\t5\n")
  assert.equal(Model.isBandRestoreFailure(reverted), false)
  assert.match(Model.bandFailureMessage(reverted, "5"), /reverted to previous band/i)

  const reconnectFailed = Model.parseBandSetResult("status\tfailed\nrollback\trestored\nreconnect\tfailed\nrequested\t5\n")
  assert.equal(Model.isBandRestoreFailure(reconnectFailed), false)
  assert.match(Model.bandFailureMessage(reconnectFailed, "5"), /reconnecting failed/i)

  const reconnectSkipped = Model.parseBandSetResult("status\tfailed\nrollback\trestored\nreconnect\tskipped_query_failed\nrequested\t5\n")
  assert.equal(Model.isBandRestoreFailure(reconnectSkipped), false)
  assert.match(Model.bandFailureMessage(reconnectSkipped, "5"), /reconnect manually/i)

  for (const rc of ["skipped_device_busy", "skipped_device_unavailable"]) {
    const skipped = Model.parseBandSetResult(`status\tfailed\nrollback\trestored\nreconnect\t${rc}\nrequested\t5\n`)
    assert.equal(Model.isBandRestoreFailure(skipped), false)
    assert.match(Model.bandFailureMessage(skipped, "5"), /reconnect manually/i)
  }

  const concurrent = Model.parseBandSetResult("status\tfailed\nrollback\tconcurrent_change\nrequested\t5\n")
  assert.equal(Model.isBandRestoreFailure(concurrent), false)
  assert.match(Model.bandFailureMessage(concurrent, "5"), /modified elsewhere/i)

  const unchanged = Model.parseBandSetResult("status\tfailed\nrollback\tunchanged\nrequested\t2.4\n")
  assert.equal(Model.isBandRestoreFailure(unchanged), false)
  assert.equal(Model.bandFailureMessage(unchanged, "2.4"), "Couldn't switch to 2.4ghz")
})
