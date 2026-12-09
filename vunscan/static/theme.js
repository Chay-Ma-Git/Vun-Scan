/* Runs in <head> before first paint: applies the saved appearance (Light / Dark, else the system's)
   and whether the sidebar was hidden, so neither flashes on load. */
(function () {
  try {
    var t = localStorage.getItem('vunscan-theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
    if (localStorage.getItem('vunscan-sidebar') === 'hidden') document.documentElement.setAttribute('data-sidebar', 'hidden');
  } catch (e) { /* storage disabled: follow the system, sidebar shown */ }
})();
