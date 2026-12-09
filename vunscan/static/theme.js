/* Runs in <head> before first paint: restores whether the sidebar was hidden, so it doesn't flash on load.
   Appearance always follows the system (HIG Dark Mode); an old saved Light/Dark choice is cleared. */
(function () {
  try {
    localStorage.removeItem('vunscan-theme');
    if (localStorage.getItem('vunscan-sidebar') === 'hidden') document.documentElement.setAttribute('data-sidebar', 'hidden');
  } catch (e) { /* storage disabled: sidebar shown */ }
})();
