import QtQuick
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui as Ui

// Single-line plain-text password field that never lets Qt read the Wayland
// clipboard on its own, never exports masked passwords to the PRIMARY
// selection, and keeps full native input-method (IME) and virtual-keyboard
// support.
//
// Built on TextEdit (whose canPaste checks offered MIME types only, never
// fetching clipboard bytes automatically) rather than TextInput/TextField.
// While masked (`password && !revealed`), native selection is completely
// disabled (`selectByMouse: false`, all selection shortcuts intercepted before
// TextEdit sees them, and `select()`/`selectAll()` guarded) so Qt's
// QQuickTextControl never writes masked characters to the PRIMARY selection.
// Ctrl+A while masked uses a local visual `maskedAllSelected` state instead.
//
// All explicit paste gestures (Ctrl+V, Shift+Insert, Key_Paste, and
// middle-click primary selection) run scripts/paste.py in a bounded child
// process (1024-byte cap, 2 s soft / 3 s SIGKILL hard deadline in its own
// session). Drag-and-drop payloads are discarded unread.
FocusScope {
  id: root

  property bool live: true
  readonly property bool usable: live && visible && enabled
  readonly property int pasteLimit: 1024
  readonly property string pasteScript: decodeURIComponent(String(Qt.resolvedUrl("scripts/paste.py")).replace(/^file:\/\//, ""))

  property bool password: true
  property bool revealed: false
  readonly property bool masked: password && !revealed
  property bool maskedAllSelected: false

  property alias text: edit.text
  property alias font: edit.font
  property alias cursorPosition: edit.cursorPosition
  readonly property alias length: edit.length
  property string placeholderText: ""
  property int maximumLength: 256
  property color foreground: Commons.Color.foreground
  property color accent: Commons.Color.accent
  property real horizontalPadding: Style.spacing.controlPaddingX
  property real verticalPadding: Style.spacing.inputPaddingY

  // Retained for API compatibility with localized callers (TextEdit has no
  // built-in context menu).
  property string cutLabel: "Cut"
  property string copyLabel: "Copy"
  property string pasteLabel: "Paste"
  property string selectAllLabel: "Select all"

  signal accepted()

  function selectAll() {
    if (masked) {
      if (edit.length > 0) maskedAllSelected = true
    } else {
      edit.selectAll()
    }
  }

  function select(start, end) {
    if (!masked) edit.select(start, end)
  }

  property int pasteRequest: 0
  property int pendingRequest: -1
  property int pasteStart: 0
  property int pasteEnd: 0
  property bool applyingPaste: false
  property string pasteOutput: ""
  property bool pasteStreamDone: false
  property int pasteExit: -1

  readonly property var borderSpec: Border.controlSpec(activeFocus ? "focus" : (hover.hovered ? "hover-cursor" : "normal"), foreground, accent)

  activeFocusOnTab: true
  implicitWidth: 200
  implicitHeight: Math.round(edit.implicitHeight + 2 * verticalPadding + Border.top(borderSpec) + Border.bottom(borderSpec))

  onMaskedChanged: {
    maskedAllSelected = false
    if (masked) edit.deselect()
  }
  onUsableChanged: {
    if (!usable) {
      maskedAllSelected = false
      invalidatePaste()
      if (activeFocus) focus = false
    }
  }
  onActiveFocusChanged: {
    if (!activeFocus) {
      maskedAllSelected = false
      invalidatePaste()
    } else if (!usable) {
      focus = false
    }
  }
  Component.onDestruction: invalidatePaste()

  function invalidatePaste() {
    if (applyingPaste) return
    pasteRequest++
    pendingRequest = -1
    if (pasteProc.running) pasteProc.running = false
    pasteWatchdog.stop()
  }

  function requestPaste(primary) {
    if (!usable) return
    forceActiveFocus()
    if (!activeFocus || pasteProc.running) return
    if (masked && maskedAllSelected) {
      pasteStart = 0
      pasteEnd = edit.length
    } else {
      pasteStart = Math.min(edit.selectionStart, edit.selectionEnd)
      pasteEnd = Math.max(edit.selectionStart, edit.selectionEnd)
    }
    pasteRequest++
    pendingRequest = pasteRequest
    pasteOutput = ""
    pasteStreamDone = false
    pasteExit = -1
    pasteProc.command = ["python3", "-I", pasteScript, primary ? "primary" : "clipboard"]
    pasteProc.running = true
    pasteWatchdog.restart()
  }

  function settlePaste() {
    if (!pasteStreamDone || pasteExit < 0) return
    receivePaste(pasteExit === 0 ? pasteOutput : "")
  }

  function receivePaste(reply) {
    var request = pendingRequest
    pendingRequest = -1
    pasteWatchdog.stop()
    if (request < 0 || request !== pasteRequest || !activeFocus || !usable) return
    var value = String(reply || "")
    if (value === "" || unescape(encodeURIComponent(value)).length > pasteLimit) return
    // Strip control characters and line separators without trimming spaces,
    // since Wi-Fi passphrases may legitimately start or end with spaces.
    value = value.replace(/[\x00-\x1f\x7f\u2028\u2029]+/g, "")
    if (value === "") return
    var room = Math.max(0, maximumLength - (edit.length - (pasteEnd - pasteStart)))
    var incoming = value.slice(0, room)
    applyingPaste = true
    maskedAllSelected = false
    edit.remove(pasteStart, pasteEnd)
    edit.insert(pasteStart, incoming)
    edit.cursorPosition = pasteStart + incoming.length
    applyingPaste = false
    pasteRequest++
  }

  // Keeps the field single-line and within maximumLength across typing, IME
  // commits, and programmatic edits in a single bounded pass.
  property bool fixingText: false
  readonly property var disallowedChars: new RegExp("[\\x00-\\x1f\\x7f\\u2028\\u2029]+", "g")
  function fixText() {
    if (fixingText) return
    var raw = edit.text
    var cleaned = raw.replace(disallowedChars, "")
    if (cleaned.length > maximumLength) {
      var excess = cleaned.length - maximumLength
      var end = Math.min(edit.cursorPosition, cleaned.length)
      var start = Math.max(0, end - excess)
      cleaned = cleaned.slice(0, start) + cleaned.slice(end)
      if (cleaned.length > maximumLength) cleaned = cleaned.slice(0, maximumLength)
    }
    if (cleaned === raw) return
    fixingText = true
    var pos = Math.min(edit.cursorPosition, cleaned.length)
    edit.text = cleaned
    edit.cursorPosition = pos
    fixingText = false
  }

  HoverHandler {
    id: hover
    cursorShape: Qt.IBeamCursor
  }

  Ui.BorderSurface {
    anchors.fill: parent
    color: Style.controlFill(root.activeFocus, hover.hovered, root.foreground, root.accent)
    borderSpec: root.borderSpec
    radius: Style.cornerRadius
  }

  TapHandler {
    onTapped: if (root.usable) {
      root.maskedAllSelected = false
      root.forceActiveFocus()
    }
  }

  Item {
    id: viewport
    anchors.fill: parent
    anchors.leftMargin: root.horizontalPadding + Border.left(root.borderSpec)
    anchors.rightMargin: root.horizontalPadding + Border.right(root.borderSpec)
    anchors.topMargin: root.verticalPadding + Border.top(root.borderSpec)
    anchors.bottomMargin: root.verticalPadding + Border.bottom(root.borderSpec)
    clip: true

    property real scroll: 0
    function follow() {
      var x = edit.cursorRectangle.x
      if (edit.contentWidth <= width) scroll = 0
      else if (x - scroll > width - 1) scroll = x - width + 1
      else if (x < scroll) scroll = x
    }
    onWidthChanged: follow()

    Text {
      anchors.fill: parent
      verticalAlignment: Text.AlignVCenter
      text: root.placeholderText
      textFormat: Text.PlainText
      elide: Text.ElideRight
      visible: edit.length === 0 && edit.preeditText === ""
      color: Qt.darker(root.foreground, 1.6)
      font: edit.font
    }

    Rectangle {
      visible: root.masked && root.maskedAllSelected && dotOverlay.implicitWidth > 0
      x: dotOverlay.x
      y: dotOverlay.y
      width: Math.min(viewport.width, dotOverlay.implicitWidth)
      height: dotOverlay.implicitHeight
      color: Style.selectionFillFor(root.foreground, root.accent)
    }

    Text {
      id: dotOverlay
      x: edit.x
      anchors.verticalCenter: parent.verticalCenter
      visible: root.masked && (edit.length > 0 || edit.preeditText.length > 0)
      textFormat: Text.PlainText
      text: "\u2022".repeat(Math.min(root.maximumLength, edit.length + edit.preeditText.length))
      color: root.foreground
      font: edit.font
    }

    TextEdit {
      id: edit
      focus: true
      x: -viewport.scroll
      anchors.verticalCenter: parent.verticalCenter
      width: Math.max(viewport.width, implicitWidth)
      wrapMode: TextEdit.NoWrap
      textFormat: TextEdit.PlainText
      inputMethodHints: (root.masked ? Qt.ImhHiddenText : 0) | Qt.ImhSensitiveData | Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
      // Disable mouse selection while masked so Qt never writes plaintext to PRIMARY.
      selectByMouse: !root.masked
      persistentSelection: false
      color: root.masked ? "transparent" : root.foreground
      selectionColor: Style.selectionFillFor(root.foreground, root.accent)
      selectedTextColor: root.masked ? "transparent" : root.foreground
      font.family: Style.font.family
      font.pixelSize: Style.font.body

      onTextChanged: {
        root.fixText()
        if (!root.applyingPaste) {
          root.maskedAllSelected = false
          root.invalidatePaste()
        }
      }
      onCursorRectangleChanged: viewport.follow()
      onCursorPositionChanged: root.invalidatePaste()
      onSelectionStartChanged: root.invalidatePaste()
      onSelectionEndChanged: root.invalidatePaste()

      Keys.forwardTo: [root]
      Keys.priority: Keys.BeforeItem
      Keys.onPressed: function(event) {
        var ctrl = (event.modifiers & Qt.ControlModifier) !== 0
        var shift = (event.modifiers & Qt.ShiftModifier) !== 0
        if (event.matches(StandardKey.Paste) || event.key === Qt.Key_Paste
            || (ctrl && event.key === Qt.Key_V) || (shift && event.key === Qt.Key_Insert)) {
          event.accepted = true
          root.requestPaste(false)
          return
        }
        if (root.masked) {
          if (event.matches(StandardKey.Copy) || event.matches(StandardKey.Cut)) {
            event.accepted = true
            return
          }
          if (event.matches(StandardKey.SelectAll) || (ctrl && event.key === Qt.Key_A)) {
            event.accepted = true
            if (edit.length > 0) root.maskedAllSelected = true
            return
          }
          // Block every Shift-selection key so TextEdit never creates a native
          // selection that Qt would export to the PRIMARY selection.
          if (shift && (event.key === Qt.Key_Left || event.key === Qt.Key_Right
              || event.key === Qt.Key_Up || event.key === Qt.Key_Down
              || event.key === Qt.Key_Home || event.key === Qt.Key_End
              || event.key === Qt.Key_PageUp || event.key === Qt.Key_PageDown)) {
            event.accepted = true
            return
          }
          if (root.maskedAllSelected) {
            if (event.key === Qt.Key_Backspace || event.key === Qt.Key_Delete) {
              event.accepted = true
              root.maskedAllSelected = false
              edit.remove(0, edit.length)
              return
            }
            if (!ctrl && event.text.length > 0 && event.text.charCodeAt(0) >= 32) {
              root.maskedAllSelected = false
              edit.remove(0, edit.length)
            } else if (event.key === Qt.Key_Left || event.key === Qt.Key_Right
                || event.key === Qt.Key_Home || event.key === Qt.Key_End) {
              root.maskedAllSelected = false
            }
          }
        }
        if (event.text.length > 0 && !ctrl && event.text.charCodeAt(0) >= 32
            && edit.length - Math.abs(edit.selectionEnd - edit.selectionStart) + event.text.length > root.maximumLength) {
          event.accepted = true
        } else if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
          event.accepted = true
          root.accepted()
        } else if (event.key === Qt.Key_Tab || event.key === Qt.Key_Backtab) {
          event.accepted = true
          var next = root.nextItemInFocusChain(event.key === Qt.Key_Tab && !shift)
          if (next && next !== root) next.forceActiveFocus(Qt.TabFocusReason)
        }
      }
    }
  }

  MouseArea {
    anchors.fill: parent
    acceptedButtons: Qt.MiddleButton
    cursorShape: Qt.IBeamCursor
    onPressed: function(mouse) {
      if (!root.usable) return
      root.forceActiveFocus()
      var point = mapToItem(edit, mouse.x, mouse.y)
      edit.cursorPosition = edit.positionAt(point.x, point.y)
      root.requestPaste(true)
    }
  }

  // Accepted so nothing else reads a drag-and-drop payload, and never read here.
  DropArea {
    anchors.fill: parent
    onEntered: function(drag) { drag.accepted = true }
    onDropped: function(drop) { drop.accepted = true }
  }

  Process {
    id: pasteProc
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: {
        root.pasteOutput = text
        root.pasteStreamDone = true
        root.settlePaste()
      }
    }
    onExited: function(code, status) {
      root.pasteExit = status === 0 ? Math.max(0, code) : 255
      root.settlePaste()
    }
    onRunningChanged: if (!running) settle.restart()
  }

  Timer {
    id: settle
    interval: 300
    onTriggered: if (!pasteProc.running) root.pendingRequest = -1
  }

  Timer {
    id: pasteWatchdog
    interval: 4000
    onTriggered: root.invalidatePaste()
  }
}
