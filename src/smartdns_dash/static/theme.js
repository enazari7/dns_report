/* Runs in <head>, before anything is painted, on every page including login:
 * the theme this browser chose, or the one its system prefers. */
'use strict';
(() => {
  let theme = null;
  try { theme = localStorage.getItem('sd_theme'); } catch (e) { /* storage is off */ }
  if (theme !== 'light' && theme !== 'dark') {
    theme = matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  document.documentElement.dataset.theme = theme;
})();
