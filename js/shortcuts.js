/* BlastRadius Zero - single-key command map.
 *
 * WCAG 2.1.4 (Character Key Shortcuts): bare letter/digit shortcuts only
 * fire when ALL of these hold:
 *   - no Ctrl, Alt or Meta modifier is held;
 *   - focus is not inside a text field, select, or editable region
 *     (isEditableTarget guards that; selects need it so first-letter
 *     option jumping still works);
 *   - the feature is switched on in the header (btnShortcuts toggle,
 *     persisted in localStorage) and no modal is open.
 * The toggle satisfies the "turn off" requirement outright, so users who
 * rely on speech input or a keyboard never hit a surprise command.
 */
(function (root) {
  "use strict";

  // key -> stable action id. app.js maps ids to behavior.
  var KEYMAP = {
    "1": "scenario-1",
    "2": "scenario-2",
    "3": "scenario-3",
    "4": "scenario-4",
    "5": "scenario-custom",
    "c": "contain",
    "r": "replay",
    "e": "export-json"
  };

  function isEditableTarget(el) {
    if (!el) return false;
    if (el.isContentEditable === true) return true;
    var tag = typeof el.tagName === "string" ? el.tagName.toLowerCase() : "";
    if (tag === "textarea" || tag === "select") return true;
    if (tag === "input") {
      var type = String(el.type || "text").toLowerCase();
      // Buttons do not take text input, so a shortcut key is still free
      // to act there. Every other input type is a text field.
      return ["button", "submit", "reset", "checkbox", "radio", "file",
              "image", "range", "color"].indexOf(type) === -1;
    }
    if (typeof el.closest === "function" &&
        el.closest("[contenteditable='true'], [contenteditable='']")) {
      return true;
    }
    return false;
  }

  /*
   * actionForKey(eventLike) -> action id or null.
   * Pass a KeyboardEvent or a stub {key, ctrlKey, altKey, metaKey}.
   * Single-character keys only; Shift is allowed (capital C works) but
   * any command/option modifier suppresses the shortcut.
   */
  function actionForKey(ev) {
    if (!ev || ev.ctrlKey || ev.altKey || ev.metaKey || ev.isComposing) return null;
    var key = ev.key;
    if (typeof key !== "string" || key.length !== 1) return null;
    return KEYMAP[key.toLowerCase()] || null;
  }

  var api = {
    KEYMAP: KEYMAP,
    isEditableTarget: isEditableTarget,
    actionForKey: actionForKey
  };
  root.BlastShortcuts = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window === "undefined" ? globalThis : window);
