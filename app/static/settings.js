/* Live preview of appearance choices on the Settings page. Nothing is saved
   until you press Save. */
(function () {
  var root = document.documentElement;
  var theme = document.getElementById("pref-theme");
  var text = document.getElementById("pref-text");
  var compact = document.getElementById("pref-compact");
  if (!theme || !text || !compact) { return; }

  function apply() {
    if (theme.value === "system") { root.removeAttribute("data-theme"); }
    else { root.setAttribute("data-theme", theme.value); }
    root.setAttribute("data-text", text.value);
    root.setAttribute("data-compact", compact.checked ? "yes" : "no");
  }
  theme.addEventListener("change", apply);
  text.addEventListener("change", apply);
  compact.addEventListener("change", apply);

  /* Remember the theme for the sign-in page on this browser. */
  var form = document.getElementById("appearance-form");
  if (form) {
    form.addEventListener("submit", function () {
      try {
        if (theme.value === "system") { localStorage.removeItem("logsentinel-theme"); }
        else { localStorage.setItem("logsentinel-theme", theme.value); }
      } catch (e) { /* fine */ }
    });
  }
})();
