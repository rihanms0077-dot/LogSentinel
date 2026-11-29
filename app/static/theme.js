/* Theme for visitors who are not signed in (for example the login page).
   When you are signed in, the server sets your theme from Settings instead. */
(function () {
  var root = document.documentElement;
  if (root.hasAttribute("data-text")) { return; }      // signed in: the server decides
  try {
    var saved = localStorage.getItem("logsentinel-theme");
    if (saved === "light" || saved === "dark") { root.setAttribute("data-theme", saved); }
  } catch (e) { /* storage blocked: follow the device theme */ }
})();
