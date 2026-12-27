(function () {
  var root = document.documentElement;
  var theme = 'dark';
  try {
    theme = localStorage.getItem('theme') || 'dark';
  } catch (e) {}
  root.setAttribute('data-theme', theme === 'light' ? 'light' : 'dark');

  document.addEventListener('DOMContentLoaded', function () {
    var button = document.querySelector('[data-theme-toggle]');
    if (!button) return;
    var sync = function () {
      var light = root.getAttribute('data-theme') === 'light';
      button.setAttribute('aria-label', light ? 'Switch to dark theme' : 'Switch to light theme');
    };
    sync();
    button.addEventListener('click', function () {
      var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      root.setAttribute('data-theme', next);
      try {
        localStorage.setItem('theme', next);
      } catch (e) {}
      sync();
    });
  });
})();
