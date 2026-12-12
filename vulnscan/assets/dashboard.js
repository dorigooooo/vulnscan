"use strict";

const theme = document.querySelector("[data-theme-control]");
const preference = window.matchMedia("(prefers-color-scheme: dark)");
let selected = null;
try {
  selected = localStorage.getItem("vulnscan-theme");
} catch (error) {
  // Storage may be blocked by the browser.
}

function applyTheme(choice) {
  const dark = choice === "dark" || (choice !== "light" && preference.matches);
  if (choice === "dark" || choice === "light") {
    document.documentElement.dataset.theme = choice;
  } else {
    delete document.documentElement.dataset.theme;
  }
  theme.setAttribute("aria-pressed", String(dark));
  theme.querySelector("[data-theme-sun]").toggleAttribute("hidden", !dark);
  theme.querySelector("[data-theme-moon]").toggleAttribute("hidden", dark);
}

if (theme) {
  theme.hidden = false;
  applyTheme(selected);
  preference.addEventListener("change", () => applyTheme(selected));
  theme.addEventListener("click", () => {
    selected = theme.getAttribute("aria-pressed") === "true" ? "light" : "dark";
    applyTheme(selected);
    try {
      localStorage.setItem("vulnscan-theme", selected);
    } catch (error) {
      // Keep the current session setting.
    }
  });
}

for (const button of document.querySelectorAll("[data-copy]")) {
  button.hidden = !navigator.clipboard;
  button.addEventListener("click", async () => {
    const status = document.getElementById("copy-status");
    const target = document.getElementById(button.dataset.copy);
    try {
      await navigator.clipboard.writeText(target.textContent.trim());
      status.textContent = "Copied.";
    } catch (error) {
      status.textContent = "Clipboard unavailable. Select the text to copy it manually.";
    }
  });
}

for (const row of document.querySelectorAll("[data-row]")) {
  row.addEventListener("click", (event) => {
    if (!event.target.closest("a, button") && !window.getSelection().toString()) {
      row.querySelector("a").click();
    }
  });
}

for (const form of document.querySelectorAll("[data-loading]")) {
  form.addEventListener("submit", () => {
    const status = document.getElementById("loading-status");
    status.textContent = "Loading results…";
  });
}
