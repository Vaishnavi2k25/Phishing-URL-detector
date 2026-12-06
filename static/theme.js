// Loaded in <head> so the saved theme is applied before the page is drawn.
try {
  document.documentElement.dataset.theme = localStorage.getItem("theme") || "dark";
} catch {
  document.documentElement.dataset.theme = "dark";
}
