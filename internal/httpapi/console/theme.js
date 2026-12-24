// Runs before the first paint so the page does not flash the wrong theme.
(() => {
  const saved = localStorage.getItem("pacp.theme");
  document.documentElement.dataset.theme = saved || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
})();
