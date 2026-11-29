// Apply the persisted theme before first paint to avoid a flash (external file so a strict CSP can forbid inline scripts).
try {
  var t = localStorage.getItem('tdms-theme')
  if (t === 'dark' || (!t && window.matchMedia('(prefers-color-scheme: dark)').matches)) document.documentElement.classList.add('dark')
} catch (e) {}
