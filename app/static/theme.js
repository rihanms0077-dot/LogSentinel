/* Dark / light switch. Remembers your choice on this browser. */
(function () {
  var KEY = "logsentinel-theme", root = document.documentElement;
  function stored() { try { return localStorage.getItem(KEY); } catch (e) { return null; } }
  var saved = stored();
  if (saved === "light" || saved === "dark") { root.setAttribute("data-theme", saved); }

  function effective() {
    var attr = root.getAttribute("data-theme");
    if (attr) { return attr; }
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  function label(button) { button.textContent = effective() === "dark" ? "Light mode" : "Dark mode"; }

  document.addEventListener("DOMContentLoaded", function () {
    var button = document.getElementById("theme-toggle");
    if (!button) { return; }
    label(button);
    button.addEventListener("click", function () {
      var next = effective() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem(KEY, next); } catch (e) { /* private window: fine */ }
      label(button);
      document.dispatchEvent(new Event("themechange"));
    });
  });
})();
