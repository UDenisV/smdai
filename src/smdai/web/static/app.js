// СМДАИ — клиентская логика веб-интерфейса (дополняет HTMX).

// Зона перетаскивания файла: подпись выбранного файла и drag-and-drop.
function initDropzones(root) {
  root.querySelectorAll(".dropzone").forEach((zone) => {
    if (zone.dataset.ready) return;
    zone.dataset.ready = "1";
    const input = zone.querySelector("input[type=file]");
    const label = zone.querySelector(".dz-file");
    const show = () => {
      const f = input.files[0];
      label.textContent = f ? `${f.name} (${(f.size / 1024).toFixed(1)} КБ)` : "";
    };
    input.addEventListener("change", show);
    ["dragenter", "dragover"].forEach((ev) =>
      zone.addEventListener(ev, (e) => { e.preventDefault(); zone.classList.add("drag"); }));
    ["dragleave", "drop"].forEach((ev) =>
      zone.addEventListener(ev, (e) => { e.preventDefault(); zone.classList.remove("drag"); }));
    zone.addEventListener("drop", (e) => {
      if (e.dataTransfer.files.length) {
        input.files = e.dataTransfer.files;
        input.dispatchEvent(new Event("change", { bubbles: true }));
      }
    });
  });
}

// Всплывающие уведомления исчезают сами через 6 секунд.
function initToasts() {
  const toast = document.getElementById("toast");
  if (!toast || !toast.firstElementChild) return;
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => { toast.innerHTML = ""; }, 6000);
}

// Боковое меню на узких экранах: открывается кнопкой, закрывается затемнением, Esc или переходом.
function initMenu() {
  const toggle = document.querySelector(".menu-toggle");
  if (!toggle) return;
  const setOpen = (open) => {
    document.body.classList.toggle("nav-open", open);
    toggle.setAttribute("aria-expanded", String(open));
  };
  toggle.addEventListener("click", () => setOpen(!document.body.classList.contains("nav-open")));
  document.querySelector(".backdrop").addEventListener("click", () => setOpen(false));
  document.querySelectorAll(".sidebar .nav a").forEach((a) => a.addEventListener("click", () => setOpen(false)));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") setOpen(false); });
}

const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

// Тема: переключатель с круговым «проявлением» новой темы от кнопки (View Transitions API).
function setTheme(theme, origin) {
  const apply = () => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("smdai-theme", theme); } catch (e) { /* без сохранения */ }
  };
  if (!document.startViewTransition || reducedMotion) { apply(); return; }
  const root = document.documentElement;
  const r = origin ? origin.getBoundingClientRect() : { left: innerWidth, top: 0, width: 0, height: 0 };
  root.style.setProperty("--tx", `${r.left + r.width / 2}px`);
  root.style.setProperty("--ty", `${r.top + r.height / 2}px`);
  root.classList.add("theme-anim");
  document.startViewTransition(apply).finished.finally(() => root.classList.remove("theme-anim"));
}
function toggleTheme(origin) {
  setTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light", origin);
}
function initTheme() {
  document.querySelectorAll(".theme-toggle").forEach((b) => b.addEventListener("click", () => toggleTheme(b)));
}

// Палитра команд (Ctrl+K): разделы из бокового меню и быстрые действия.
function initCommandPalette() {
  const dialog = document.querySelector("dialog.cmdk");
  if (!dialog) return;
  const input = dialog.querySelector("input");
  const list = dialog.querySelector(".cmdk-list");
  const icons = document.getElementById("cmdk-icons").content;
  const items = [];
  let group = "Разделы";
  document.querySelectorAll(".sidebar .nav > *").forEach((el) => {
    if (el.classList.contains("nav-section")) { group = el.textContent.trim(); return; }
    items.push({ group, title: el.textContent.trim(), href: el.getAttribute("href"), icon: el.querySelector("svg") });
  });
  items.push({ group: "Действия", title: "Сменить тему оформления", run: () => toggleTheme(), icon: icons.querySelector(".sun") });
  const logout = document.querySelector(".userbox [hx-post='/logout']");
  if (logout) {
    items.push({ group: "Действия", title: "Выйти из системы", run: () => logout.click(), icon: icons.querySelector("svg:last-child") });
  }

  let shown = [];
  let index = 0;
  const mark = () => {
    list.querySelectorAll("li[role=option]").forEach((li, i) => li.classList.toggle("selected", i === index));
    const sel = list.querySelector("li.selected");
    if (sel) sel.scrollIntoView({ block: "nearest" });
  };
  const choose = (it) => {
    dialog.close();
    if (it.run) it.run();
    else { document.body.classList.add("loading"); location.href = it.href; }
  };
  const render = () => {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    shown = items.filter((it) => words.every((w) => it.title.toLowerCase().includes(w) || it.group.toLowerCase().includes(w)));
    index = Math.min(index, Math.max(shown.length - 1, 0));
    list.replaceChildren();
    if (!shown.length) {
      const li = document.createElement("li");
      li.className = "cmdk-empty";
      li.textContent = "Ничего не найдено";
      list.append(li);
      return;
    }
    let last = null;
    shown.forEach((it, i) => {
      if (it.group !== last) {
        last = it.group;
        const g = document.createElement("li");
        g.className = "cmdk-group";
        g.textContent = it.group;
        list.append(g);
      }
      const li = document.createElement("li");
      li.setAttribute("role", "option");
      if (i === index) li.className = "selected";
      const a = document.createElement("a");
      a.href = it.href || "#";
      if (it.icon) a.append(it.icon.cloneNode(true));
      a.append(document.createTextNode(it.title));
      a.addEventListener("click", (e) => { e.preventDefault(); choose(it); });
      a.addEventListener("mousemove", () => { if (index !== i) { index = i; mark(); } });
      li.append(a);
      list.append(li);
    });
  };
  const open = () => {
    if (dialog.open) return;
    input.value = "";
    index = 0;
    render();
    dialog.showModal();
    input.focus();
  };
  input.addEventListener("input", () => { index = 0; render(); });
  input.addEventListener("keydown", (e) => {
    const n = Math.max(shown.length, 1);
    if (e.key === "ArrowDown") { e.preventDefault(); index = (index + 1) % n; mark(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); index = (index - 1 + n) % n; mark(); }
    else if (e.key === "Enter" && shown[index]) { e.preventDefault(); choose(shown[index]); }
    // поле type=search по Esc только очищается — закрываем палитру сразу
    else if (e.key === "Escape") { e.preventDefault(); dialog.close(); }
  });
  dialog.addEventListener("click", (e) => { if (e.target === dialog) dialog.close(); });
  document.querySelectorAll("[data-cmdk-open]").forEach((b) => b.addEventListener("click", open));
  document.addEventListener("keydown", (e) => {
    const el = document.activeElement;
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName) || el.isContentEditable;
    if ((e.ctrlKey || e.metaKey) && e.code === "KeyK") { e.preventDefault(); open(); }
    else if (e.key === "/" && !typing) { e.preventDefault(); open(); }
  });
}

// Индикатор загрузки вверху страницы: запросы HTMX и переходы по ссылкам.
function initLoader() {
  let pending = 0;
  const update = () => document.body.classList.toggle("loading", pending > 0);
  document.addEventListener("htmx:beforeRequest", () => { pending++; update(); });
  document.addEventListener("htmx:afterRequest", () => { pending = Math.max(0, pending - 1); update(); });
  window.addEventListener("pageshow", () => { pending = 0; update(); });
}

// Числа в показателях набегают от нуля.
function countUp(el) {
  const text = el.textContent.trim();
  if (reducedMotion || !/^\d[\d\s ]*$/.test(text)) return;
  const target = parseInt(text.replace(/\D/g, ""), 10);
  if (!target) return;
  const format = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, " ");
  const start = performance.now();
  const step = (now) => {
    const t = Math.min(1, (now - start) / 800);
    el.textContent = format(Math.round(target * (1 - Math.pow(1 - t, 3))));
    if (t < 1) requestAnimationFrame(step);
    else el.textContent = text;
  };
  requestAnimationFrame(step);
}

// Справка: поиск по разделам и подсветка текущего раздела в оглавлении.
function initHelp() {
  const input = document.querySelector("[data-help-search]");
  if (!input) return;
  const sections = [...document.querySelectorAll(".help-section")];
  const links = [...document.querySelectorAll("[data-toc]")];
  const current = document.querySelector("[data-toc-current]");
  const dropdown = document.querySelector(".help-toc-mobile");
  links.forEach((a) => a.addEventListener("click", () => { if (dropdown) dropdown.open = false; }));
  const count = document.querySelector("[data-help-count]");
  const empty = document.querySelector("[data-help-empty]");
  const texts = new Map(sections.map((s) => [s, s.textContent.toLowerCase().replace(/\s+/g, " ")]));

  input.addEventListener("input", () => {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    let found = 0;
    sections.forEach((s) => {
      const match = words.every((w) => texts.get(s).includes(w));
      s.hidden = !match;
      found += match;
      links.forEach((a) => { if (a.dataset.toc === s.id) a.classList.toggle("no-match", !match); });
      // совпадение внутри частых вопросов — раскрываем ответ
      if (words.length) s.querySelectorAll("details").forEach((d) => {
        d.open = words.every((w) => d.textContent.toLowerCase().includes(w));
      });
    });
    count.textContent = words.length ? `разделов: ${found}` : "";
    empty.hidden = found > 0;
  });

  // текущий раздел — тот, чей заголовок последним прошёл верхнюю треть экрана
  let shown = null;
  const mark = () => {
    let now = sections[0];
    for (const s of sections) if (!s.hidden && s.getBoundingClientRect().top < innerHeight / 3) now = s;
    // внизу страницы последние короткие разделы не доходят до верхней трети — текущим считаем последний
    if (scrollY + innerHeight >= document.documentElement.scrollHeight - 4) {
      now = sections.filter((s) => !s.hidden).pop() || now;
    }
    if (now === shown) return;
    shown = now;
    links.forEach((a) => a.classList.toggle("active", a.dataset.toc === now.id));
    if (current) current.textContent = now.querySelector("h2").textContent;
  };
  let ticking = false;
  window.addEventListener("scroll", () => {
    if (ticking) return;
    ticking = true;
    requestAnimationFrame(() => { mark(); ticking = false; });
  }, { passive: true });
  mark();
}

document.addEventListener("DOMContentLoaded", () => {
  initHelp();
  initDropzones(document);
  initMenu();
  initTheme();
  initCommandPalette();
  initLoader();
  document.querySelectorAll(".stat .value, .heat-totals b").forEach(countUp);
});
document.addEventListener("htmx:afterSwap", (e) => {
  initDropzones(document);
  if (e.detail.target.id === "toast") initToasts();
});
// Сетевая ошибка (сервер недоступен).
document.addEventListener("htmx:sendError", () => {
  const toast = document.getElementById("toast");
  toast.innerHTML = '<div class="alert error"><strong>Нет связи с сервером</strong>Проверьте подключение и повторите попытку.</div>';
  initToasts();
});
