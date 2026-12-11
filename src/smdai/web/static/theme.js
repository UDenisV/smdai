// СМДАИ — тема оформления до первой отрисовки (иначе страница мигнёт тёмной темой).
try {
  const saved = localStorage.getItem("smdai-theme");
  if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;
} catch (e) { /* хранилище недоступно — остаётся тёмная тема */ }
