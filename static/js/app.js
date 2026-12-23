// Progressive enhancement only: every feature except zoom and the spinner works without it.
"use strict";
const form = document.getElementById("lookup");
const loading = document.getElementById("loading");
let timer;
form.addEventListener("submit", () => {
  const begun = Date.now();
  loading.hidden = false;
  form.querySelector("button[type=submit]").disabled = true;
  timer = setInterval(() => {
    document.getElementById("elapsed").textContent = Math.round((Date.now() - begun) / 1000);
  }, 500);
});
// Restore the form when the browser brings this page back from its cache.
window.addEventListener("pageshow", () => {
  clearInterval(timer);
  loading.hidden = true;
  form.querySelector("button[type=submit]").disabled = false;
});
document.querySelectorAll(".pane").forEach((pane) => {
  const image = pane.querySelector("img");
  let zoom = 1;
  const fit = () => {
    // Fit to width, without enlarging small diagrams or making tall ones unreadable.
    zoom = 1;
    image.style.width = "";
    image.style.maxWidth = image.naturalWidth ? `${image.naturalWidth * 1.35}px` : "";
  };
  image.addEventListener("load", fit);
  if (image.complete) fit();
  image.addEventListener("error", () => {
    const note = document.createElement("p");
    note.className = "failed";
    note.textContent = "The diagram could not be rendered. Check the server log.";
    image.replaceWith(note);
  });
  pane.querySelectorAll("[data-zoom]").forEach((button) => button.addEventListener("click", () => {
    if (button.dataset.zoom === "fit") return fit();
    const base = image.getBoundingClientRect().width / zoom;
    zoom = Math.min(6, Math.max(0.3, zoom * (button.dataset.zoom === "in" ? 1.3 : 1 / 1.3)));
    image.style.maxWidth = "none";
    image.style.width = `${base * zoom}px`;
  }));
});
