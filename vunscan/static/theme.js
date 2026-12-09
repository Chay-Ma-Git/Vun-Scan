/* Runs in <head> before first paint: applies the saved appearance (Light / Dark), else follows the system. */
(function () {
  try {
    var t = localStorage.getItem('vunscan-theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (e) { /* storage disabled: follow the system */ }
})();
