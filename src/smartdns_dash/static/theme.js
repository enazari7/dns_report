/* Runs in <head>, before anything is painted, on every page including login:
 * what this browser chose, so that nothing changes its look after it is seen.
 *
 * The theme, or the one its system prefers; "reduce motion"; and on a page
 * that has both languages (`data-both`) the language and its direction. */
'use strict';
(() => {
  const root = document.documentElement;
  const kept = (key) => {
    try { return localStorage.getItem(key); } catch (e) { return null; /* storage is off */ }
  };
  let theme = kept('sd_theme');
  if (theme !== 'light' && theme !== 'dark') {
    theme = matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  root.dataset.theme = theme;
  if (kept('sd_motion') === 'off') root.dataset.motion = 'off';
  const lang = kept('sd_lang');
  if (root.hasAttribute('data-both') && (lang === 'fa' || lang === 'en')) {
    root.lang = lang;
    root.dir = lang === 'fa' ? 'rtl' : 'ltr';
  }
})();
