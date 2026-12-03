// Applied before the page draws, so there is no flash of the wrong theme. dark (default) | light | auto
(function () {
  var t = 'dark';
  try { t = localStorage.getItem('wsa-theme') || 'dark'; } catch (e) { /* storage blocked */ }
  document.documentElement.setAttribute('data-theme', t);
})();
