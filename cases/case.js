try {
  const savedTheme = localStorage.getItem("mopsus_theme");
  if (savedTheme === "light") document.documentElement.setAttribute("data-theme", "light");
} catch {}

document.getElementById("themeToggle")?.addEventListener("click", () => {
  const light = document.documentElement.getAttribute("data-theme") === "light";
  const next = light ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", next);
  try { localStorage.setItem("mopsus_theme", next); } catch {}
});

document.querySelectorAll("[data-copy-target]").forEach((button) => {
  button.addEventListener("click", async () => {
    const target = document.getElementById(button.dataset.copyTarget);
    if (!target) return;
    await navigator.clipboard.writeText(target.textContent);
    const previous = button.textContent;
    button.textContent = "Copied";
    setTimeout(() => { button.textContent = previous; }, 1600);
  });
});
