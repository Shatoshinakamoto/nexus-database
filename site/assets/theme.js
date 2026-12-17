/*
 * File: site/assets/theme.js
 * Purpose: Choose the colour theme before the first paint, so the page does not
 *          flash from dark to light. Loaded as a classic (blocking) script from
 *          the document head; everything else on the site is a deferred module.
 * Inputs:  the reader's saved choice (localStorage key "nexus.theme") or the
 *          operating system preference.
 * Outputs: the attribute data-theme="dark|light" on <html>.
 * Security: reads one string and accepts only the two known values (allow-list,
 *          CWE-20). Storage can be blocked in private windows, hence the try.
 */
(function () {
  var theme = null;
  try { theme = window.localStorage.getItem('nexus.theme'); } catch (e) { theme = null; }
  // SECURITY: only the two known values are ever applied to the document.
  if (theme !== 'light' && theme !== 'dark') {
    theme = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  document.documentElement.setAttribute('data-theme', theme);
}());
