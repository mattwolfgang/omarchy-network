const test = require("node:test")
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")

const root = path.resolve(__dirname, "..")
const qmlFiles = fs.readdirSync(root).filter((f) => f.endsWith(".qml"))
const jsFiles = fs.readdirSync(root).filter((f) => f.endsWith(".js"))

test("no QML or JS file reads Omarchy's host Commons.I18n.t catalog", () => {
  for (const file of [...qmlFiles, ...jsFiles]) {
    const src = fs.readFileSync(path.join(root, file), "utf8")
    assert.equal(/\bCommons\.I18n\.t\b/.test(src), false, `${file} must use plugin Translations, not Commons.I18n.t`)
  }
})

test("every translation key used in Panel.qml and Model.js exists in i18n/en.json", () => {
  const en = JSON.parse(fs.readFileSync(path.join(root, "i18n", "en.json"), "utf8"))
  const combined = [
    fs.readFileSync(path.join(root, "Panel.qml"), "utf8"),
    fs.readFileSync(path.join(root, "Model.js"), "utf8")
  ].join("\n")

  const keys = new Set()
  for (const m of combined.matchAll(/["']((?:network|common)\.[A-Za-z0-9_]+)["']/g)) {
    keys.add(m[1])
  }
  assert.ok(keys.size >= 75, `expected >= 75 keys, got ${keys.size}`)
  for (const key of keys) {
    assert.equal(typeof en[key], "string", `missing key in i18n/en.json: ${key}`)
    assert.ok(en[key].length > 0, `empty translation for ${key}`)
  }
})

test("all 50 locale catalogs are valid flat JSON string maps", () => {
  const i18nDir = path.join(root, "i18n")
  const files = fs.readdirSync(i18nDir).filter((f) => f.endsWith(".json"))
  assert.equal(files.length, 50)
  for (const file of files) {
    const data = JSON.parse(fs.readFileSync(path.join(i18nDir, file), "utf8"))
    assert.equal(typeof data, "object")
    for (const [k, v] of Object.entries(data)) {
      assert.equal(typeof v, "string", `${file}:${k} must be a string`)
    }
  }
})

test("QML security invariants: no TextField/TextInput anywhere, no bash -c, all Text uses PlainText", () => {
  for (const file of qmlFiles) {
    const src = fs.readFileSync(path.join(root, file), "utf8")
    assert.equal(/\bTextField\s*\{/.test(src), false, `${file} must not use TextField`)
    assert.equal(/\bTextInput\s*\{/.test(src), false, `${file} must not use TextInput`)
    assert.equal(/\bbash\s*["']\s*,\s*["']-c["']/.test(src), false, `${file} must not invoke bash -c`)
  }

  const pwField = fs.readFileSync(path.join(root, "BoundedPasswordField.qml"), "utf8")
  assert.ok(/\bTextEdit\s*\{/.test(pwField), "BoundedPasswordField must be built on TextEdit")
  assert.ok(pwField.includes("DropArea"), "BoundedPasswordField must discard drag-and-drop payloads")

  for (const file of qmlFiles) {
    const lines = fs.readFileSync(path.join(root, file), "utf8").split("\n")
    for (let i = 0; i < lines.length; i++) {
      if (/\bText\s*\{/.test(lines[i])) {
        const block = lines.slice(i, i + 12).join("\n")
        assert.ok(
          block.includes("textFormat: Text.PlainText"),
          `${file}:${i + 1} Text block missing textFormat: Text.PlainText`
        )
      }
    }
  }
})
