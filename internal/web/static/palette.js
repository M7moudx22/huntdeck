// Universal search palette: Ctrl/⌘-K opens a quick search over programs,
// reports, mail and pages. Enter opens the highlighted hit; Tab and arrow
// keys move; Esc closes. It only talks to HuntDeck's own API.
(() => {
  let dlg, input, list, status, timer, controller, seq = 0, hits = [], active = -1, opener = null;
  const invalidate = () => { ++seq; clearTimeout(timer); controller?.abort(); controller = null; };

  const build = () => {
    dlg = document.createElement("dialog");
    dlg.className = "palette";
    dlg.setAttribute("aria-label", "Search HuntDeck");
    dlg.innerHTML = `<div class="palette-box">
      <div class="palette-input"><svg class="i" aria-hidden="true"><use href="#i-search"/></svg>
        <input type="search" id="palette-q" autocomplete="off" spellcheck="false" maxlength="200" placeholder="Search programs, reports, mail and pages…" aria-label="Search programs, reports, mail and pages" aria-controls="palette-list" aria-autocomplete="list"></div>
      <ul class="palette-list" id="palette-list" role="listbox" aria-label="Results"></ul>
      <p class="palette-status muted small" role="status" aria-live="polite"></p>
      <p class="palette-foot muted small"><kbd>↑</kbd><kbd>↓</kbd> choose · <kbd>Enter</kbd> open · <kbd>Esc</kbd> close</p>
    </div>`;
    document.body.append(dlg);
    input = dlg.querySelector("input");
    list = dlg.querySelector(".palette-list");
    status = dlg.querySelector(".palette-status");
    input.addEventListener("input", () => {
      invalidate();
      timer = setTimeout(run, 120);
    });
    input.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        if (!hits.length) return;
        e.preventDefault();
        active = (active + (e.key === "ArrowDown" ? 1 : -1) + hits.length) % hits.length;
        draw();
      } else if (e.key === "Enter") {
        e.preventDefault();
        const target = hits[active] || hits[0];
        if (target) { dlg.close(); location.href = target.url; }
        else if (input.value.trim()) { dlg.close(); location.href = "/search?" + new URLSearchParams({ q: input.value.trim() }); }
      }
    });
    dlg.addEventListener("click", (e) => { if (e.target === dlg) dlg.close(); });
    dlg.addEventListener("close", () => {
      invalidate();
      if (opener && opener.isConnected) opener.focus();
      opener = null;
    });
  };

  const draw = () => {
    list.replaceChildren();
    hits.forEach((h, i) => {
      const li = document.createElement("li");
      li.setAttribute("role", "option");
      li.id = "palette-hit-" + i;
      li.setAttribute("aria-selected", i === active ? "true" : "false");
      if (i === active) li.classList.add("on");
      const a = document.createElement("a");
      a.href = h.url;
      a.tabIndex = -1;
      const k = document.createElement("span");
      k.className = "pk";
      k.textContent = h.kind;
      const t = document.createElement("span");
      t.className = "pt";
      t.textContent = h.title || "(no title)";
      const s = document.createElement("span");
      s.className = "ps muted small";
      s.textContent = h.subtitle || "";
      a.append(k, t, s);
      li.append(a);
      li.addEventListener("mousemove", () => { if (active !== i) { active = i; draw(); } });
      li.addEventListener("click", () => { dlg.close(); location.href = h.url; });
      list.append(li);
    });
    if (active >= 0) input.setAttribute("aria-activedescendant", "palette-hit-" + active);
    else input.removeAttribute("aria-activedescendant");
  };

  const run = async () => {
    invalidate();
    const q = input.value.trim();
    if (!q) {
      hits = [];
      active = -1;
      list.replaceChildren();
      status.textContent = "Search programs, your reports, HuntMail mail and pages. Paste a host or URL to check scope.";
      return;
    }
    const mine = ++seq;
    controller = new AbortController();
    status.textContent = "Searching…";
    try {
      const res = await fetch("/api/v1/search?q=" + encodeURIComponent(q), { headers: { Accept: "application/json" }, signal: controller.signal });
      if (!res.ok) throw new Error("Search unavailable");
      const doc = await res.json();
      if (mine !== seq || !dlg.open) return;
      hits = Array.isArray(doc.hits) ? doc.hits.filter((h) => h && typeof h.url === "string" && typeof h.title === "string") : [];
      if (doc.more && typeof doc.more === "string") {
        hits.push({ kind: "all", title: "See all results for “" + q + "”", subtitle: "Full search page", url: doc.more });
      }
      active = hits.length ? 0 : -1;
      draw();
      status.textContent = hits.length ? hits.length + " result" + (hits.length === 1 ? "" : "s") : "No matches. Try a host or URL.";
    } catch {
      if (mine !== seq) return;
      hits = [];
      draw();
      status.textContent = "Search is unavailable right now.";
    }
  };

  const open = (src) => {
    if (!dlg) build();
    invalidate();
    opener = src || null;
    dlg.showModal();
    input.value = "";
    hits = [];
    active = -1;
    list.replaceChildren();
    status.textContent = "Search programs, your reports, HuntMail mail and pages. Paste a host or URL to check scope.";
    input.focus();
  };

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (dlg?.open) dlg.close();
      else open(document.activeElement);
      return;
    }
  });
  for (const b of document.querySelectorAll("[data-palette-open]")) {
    b.addEventListener("click", () => open(b));
  }
})();
