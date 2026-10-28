// Apply the saved theme before first paint (no flash). A file, not an inline script, so the CSP needs no 'unsafe-inline'.
try {
  var t = localStorage.getItem('tp_theme');
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
} catch (e) {}
