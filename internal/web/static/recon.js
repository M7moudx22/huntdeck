// Recon: keeps queued, running and paused jobs' status fresh while their
// page is open. The worker updates HuntDeck, not the page; this asks the API
// for each unfinished job's state and reloads once it has finished (so the
// results and the runs list appear). Finished rows are never polled, so a
// page with done jobs doesn't reload in a loop. It does nothing on a
// read-only copy or without JS.
(() => {
  "use strict";
  let stopTerminalPolling = null;
  let updateTerminalStatus = null;
  initProbe();
  initTabs();
  initCollapse();
  initControl();
  updateTerminalStatus = initTerminal();

  const unfinished = new Set(["queued", "running", "paused"]);
  const terminal = new Set(["done", "failed", "canceled"]);

  const jobs = new Map();
  for (const row of document.querySelectorAll("[data-recon-job]")) {
    const chip = row.querySelector("[data-recon-status]");
    const status = chip ? chip.textContent.trim() : "";
    if (unfinished.has(status)) jobs.set(row.dataset.reconJob, row);
  }
  const live = document.querySelector("[data-recon-live]");
  const liveID = live && live.dataset.reconLive ? live.dataset.reconLive : "";
  if (liveID && !jobs.has(liveID)) jobs.set(liveID, null);
  if (!jobs.size) return;

  let timer = 0;
  let reloading = false;

  function stop() {
    if (timer) clearInterval(timer);
    timer = 0;
  }

  function reload() {
    if (reloading) return;
    reloading = true;
    stop();
    if (stopTerminalPolling) stopTerminalPolling();
    location.reload();
  }

  async function poll() {
    for (const [id, row] of jobs) {
      let job;
      try {
        const res = await fetch("/api/v1/recon/jobs/" + encodeURIComponent(id), {
          headers: { Accept: "application/json" },
          credentials: "same-origin",
          cache: "no-store",
        });
        if (!res.ok) continue;
        job = (await res.json());
      } catch {
        continue;
      }
      if (job && job.status && updateTerminalStatus) updateTerminalStatus(job.status);
      if (!job || terminal.has(job.status)) {
        // Finished: show the page the server renders now, with its results
        // and without the cancel button. The reloaded page has no
        // unfinished rows, so this happens once.
        reload();
        return;
      }
      if (!row) continue;
      const chip = row.querySelector("[data-recon-status]");
      if (chip && chip.textContent.trim() !== job.status) {
        chip.textContent = job.status;
        chip.className = "chip recon-" + job.status;
      }
      const count = row.querySelector("[data-recon-count]");
      if (count && job.results !== undefined) count.textContent = String(job.results);
      const out = row.querySelector("[data-recon-output]");
      if (out && job.output_path) {
        const span = document.createElement("span");
        span.title = job.output_path;
        span.textContent = job.output_path.length > 48 ? job.output_path.slice(0, 45) + "…" : job.output_path;
        out.replaceChildren(span);
      }
      if (!unfinished.has(job.status)) {
        reload();
        return;
      }
    }
  }

  function start() {
    if (timer || reloading) return;
    poll();
    timer = setInterval(poll, 5000);
  }

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) stop();
    else start();
  });
  start();

  // Terminal: streams the run's stored log lines as the worker reports them,
  // with source filters, follow-scroll, copy, clear, refresh and download. It
  // only polls while the job is unfinished and the tab is visible.
  function initTerminal() {
    const terminal = document.querySelector("[data-recon-terminal]");
    if (!terminal) return null;
    const jobID = terminal.dataset.reconJobLog || "";
    if (!jobID) return null;
    let jobStatus = terminal.dataset.reconJobStatus || "";
    let live = terminal.dataset.reconLogLive === "1";
    const linesEl = terminal.querySelector("[data-term-lines]");
    const scroll = terminal.querySelector("[data-term-scroll]");
    const empty = terminal.querySelector("[data-term-empty]");
    const totalEl = terminal.querySelector("[data-term-total]");
    const copyBtn = terminal.querySelector("[data-term-copy]");
    const copyLabel = copyBtn && copyBtn.querySelector("[data-term-copy-label]");
    const clearBtn = terminal.querySelector("[data-term-clear]");
    const refreshBtn = terminal.querySelector("[data-term-refresh]");
    const autoscroll = terminal.querySelector("[data-term-autoscroll]");
    const filterBtns = Array.from(terminal.querySelectorAll("[data-term-filter]"));
    const statusEl = terminal.querySelector("[data-term-status]");
    const statusLabel = statusEl && statusEl.querySelector("[data-term-status-label]");
    if (!linesEl || !scroll) return null;

    const initialEmpty = empty ? empty.textContent.trim() : "";
    const statusLabels = {
      queued: "Waiting",
      running: "Live",
      paused: "Paused",
      done: "Finished",
      failed: "Failed",
      canceled: "Stopped",
    };
    const nf = new Intl.NumberFormat();
    let entries = [];
    let cursor = 0;
    let sourceFilter = "all";
    let cleared = false;
    let active = false;
    let timer = 0;
    let inFlight = false;

    function formatTime(value) {
      const d = new Date(value);
      if (Number.isNaN(d.getTime())) return String(value || "");
      return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
    }

    function entryFromLine(el) {
      const textEl = el.querySelector(".term-text");
      return {
        id: Number(el.dataset.logId) || 0,
        at: el.dataset.logAt || "",
        source: el.dataset.logSource || "worker",
        kind: el.dataset.logKind || "log",
        text: textEl ? textEl.textContent : "",
      };
    }

    function lineEl(entry) {
      const line = document.createElement("div");
      line.className = "term-line term-" + entry.source + " term-kind-" + entry.kind;
      line.dataset.logId = String(entry.id);
      line.dataset.logAt = entry.at;
      line.dataset.logSource = entry.source;
      line.dataset.logKind = entry.kind;
      if (sourceFilter !== "all" && entry.source !== sourceFilter) line.classList.add("term-hidden");
      const time = document.createElement("span");
      time.className = "term-time";
      time.textContent = formatTime(entry.at);
      time.title = entry.at;
      const source = document.createElement("span");
      source.className = "term-source";
      source.textContent = entry.source;
      line.append(time, source);
      if (entry.kind === "command") {
        const prompt = document.createElement("span");
        prompt.className = "term-prompt";
        prompt.setAttribute("aria-hidden", "true");
        prompt.textContent = "$";
        line.append(prompt);
      }
      const text = document.createElement("span");
      text.className = "term-text";
      text.textContent = entry.text;
      line.append(text);
      return line;
    }

    function updateEmpty() {
      if (!empty) return;
      const visible = entries.some((e) => sourceFilter === "all" || e.source === sourceFilter);
      empty.hidden = visible;
      if (!visible) {
        if (!entries.length) {
          empty.textContent = cleared
            ? "Terminal cleared. New output appears here as it streams; Refresh shows the stored lines again."
            : initialEmpty;
        } else {
          empty.textContent = "No " + sourceFilter + " output yet.";
        }
      }
    }

    function setTotal(total) {
      if (!totalEl || typeof total !== "number") return;
      totalEl.textContent = nf.format(total) + (total === 1 ? " line" : " lines");
    }

    function stick() {
      if (autoscroll && autoscroll.checked) scroll.scrollTop = scroll.scrollHeight;
    }

    function appendEntries(list) {
      const frag = document.createDocumentFragment();
      for (const raw of list) {
        if (!raw || typeof raw.text !== "string") continue;
        const entry = {
          id: Number(raw.id) || 0,
          at: raw.at || "",
          source: raw.source || "worker",
          kind: raw.kind || "log",
          text: raw.text,
        };
        if (!entry.text) continue;
        entries.push(entry);
        if (entry.id > cursor) cursor = entry.id;
        frag.append(lineEl(entry));
      }
      if (frag.childNodes.length) linesEl.append(frag);
      updateEmpty();
      stick();
    }

    function setFilter(source) {
      sourceFilter = source;
      for (const btn of filterBtns) {
        const on = btn.dataset.termFilter === source;
        btn.classList.toggle("on", on);
        btn.setAttribute("aria-pressed", on ? "true" : "false");
      }
      for (const line of linesEl.querySelectorAll(".term-line")) {
        line.classList.toggle("term-hidden", source !== "all" && line.dataset.logSource !== source);
      }
      updateEmpty();
    }

    function formatEntry(entry) {
      const body = entry.kind === "command" ? "$ " + entry.text : entry.text;
      return "[" + formatTime(entry.at) + "] " + entry.source + ": " + body;
    }

    function copyText(text) {
      if (navigator.clipboard && window.isSecureContext) {
        return navigator.clipboard.writeText(text);
      }
      return new Promise((ok, bad) => {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.cssText = "position:fixed;left:-9999px;top:0";
        document.body.append(ta);
        ta.select();
        let fine = false;
        try {
          fine = document.execCommand("copy");
        } catch {
          fine = false;
        }
        ta.remove();
        if (fine) ok();
        else bad(new Error("copy failed"));
      });
    }

    function copied(say) {
      if (copyLabel) copyLabel.textContent = say;
      if (!copyBtn) return;
      copyBtn.classList.add("copied");
      setTimeout(() => {
        copyBtn.classList.remove("copied");
        if (copyLabel) copyLabel.textContent = "Copy";
      }, 1200);
    }

    function setStatus(label) {
      if (!statusLabel) return;
      statusLabel.textContent = label;
      if (statusEl) statusEl.classList.toggle("recon-term-disconnected", label === "Reconnecting");
    }

    function setJobStatus(status) {
      if (!status || !statusLabels[status] || status === jobStatus) return;
      jobStatus = status;
      if (statusEl) statusEl.className = "recon-term-status recon-term-" + status;
      if (statusLabel) statusLabel.textContent = statusLabels[status];
      live = status === "queued" || status === "running" || status === "paused";
    }

    function stopPolling() {
      active = false;
      if (timer) clearTimeout(timer);
      timer = 0;
    }

    async function pollLogs() {
      if (inFlight) return 1500;
      inFlight = true;
      try {
        const res = await fetch(
          "/api/v1/recon/jobs/" + encodeURIComponent(jobID) + "/logs?after=" +
            encodeURIComponent(String(cursor)) + "&limit=500",
          {
            headers: { Accept: "application/json" },
            credentials: "same-origin",
            cache: "no-store",
          },
        );
        if (!res.ok) {
          if (live) setStatus("Reconnecting");
          return 3000;
        }
        const data = await res.json();
        if (live) setStatus(statusLabels[jobStatus] || "Live");
        if (data && Array.isArray(data.logs) && data.logs.length) {
          appendEntries(data.logs);
          if (data.next) cursor = Math.max(cursor, Number(data.next) || 0);
        }
        if (data) setTotal(data.total);
        if (data && data.has_more) return 80;
        return jobStatus === "queued" || jobStatus === "paused" ? 3000 : 1500;
      } catch {
        if (live) setStatus("Reconnecting");
        return 3000;
      } finally {
        inFlight = false;
      }
    }

    async function tick() {
      if (!active) return;
      const delay = await pollLogs();
      if (!active) return;
      timer = setTimeout(tick, delay);
    }

    function startPolling() {
      if (!live || active) return;
      active = true;
      tick();
    }

    for (const line of linesEl.querySelectorAll(".term-line")) {
      const entry = entryFromLine(line);
      entries.push(entry);
      if (entry.id > cursor) cursor = entry.id;
    }
    updateEmpty();
    stick();

    for (const btn of filterBtns) {
      btn.addEventListener("click", () => setFilter(btn.dataset.termFilter || "all"));
    }
    if (autoscroll) autoscroll.addEventListener("change", stick);
    if (copyBtn) {
      copyBtn.addEventListener("click", () => {
        const text = entries.map(formatEntry).join("\n");
        copyText(text).then(() => copied("Copied"), () => copied("Couldn't copy"));
      });
    }
    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        entries = [];
        cleared = true;
        linesEl.replaceChildren();
        updateEmpty();
      });
    }
    if (refreshBtn) refreshBtn.addEventListener("click", () => location.reload());

    if (live) {
      stopTerminalPolling = stopPolling;
      document.addEventListener("visibilitychange", () => {
        if (document.hidden) stopPolling();
        else startPolling();
      });
      if (!document.hidden) startPolling();
    }
    return setJobStatus;
  }

  // Queue control panel: its counts and which buttons apply follow the queue
  // while the page is open, so Stop all greys out once nothing is waiting and
  // Resume all lights up once the queue is stopped, without a reload.
  function initControl() {
    const panel = document.querySelector("[data-recon-control]");
    if (!panel) return;
    const runForm = panel.querySelector('form[action="/recon/start"]');
    const buttons = {};
    for (const b of panel.querySelectorAll("[data-recon-control-button]")) {
      buttons[b.dataset.reconControlButton] = b;
    }
    if (!Object.keys(buttons).length) return; // a read-only copy has no controls
    const stateChip = panel.querySelector("[data-recon-control-state]");
    const purgeChip = panel.querySelector("[data-recon-control-purge]");
    const parallelChip = panel.querySelector("[data-recon-control-parallel]");
    const updated = panel.querySelector("[data-recon-control-updated]");
    const nf = new Intl.NumberFormat();
    let pq = "";
    let platform = "";
    if (runForm) {
      const input = runForm.querySelector('input[name="pq"]');
      if (input) pq = input.value;
      const pf = runForm.querySelector('input[name="platform"]');
      if (pf) platform = pf.value;
    }
    let timer = 0;
    let ticker = 0;
    let updatedAt = 0;
    let failed = false;

    // The counts can sit still for minutes while a batch runs, so show that
    // the panel is live: the dot pulses and the label says when it last read
    // the queue.
    function tick() {
      if (!updated) return;
      if (failed) updated.textContent = "reconnecting…";
      else if (!updatedAt) updated.textContent = "live";
      else {
        const s = Math.round((Date.now() - updatedAt) / 1000);
        updated.textContent = s < 2 ? "updated just now" : "updated " + s + "s ago";
      }
    }

    function apply(q) {
      for (const el of document.querySelectorAll("[data-recon-total]")) {
        const k = el.dataset.reconTotal;
        if (q[k] !== undefined) el.textContent = nf.format(q[k]);
      }
      if (stateChip) {
        stateChip.textContent = q.stopped ? "stopped" : "queue active";
        stateChip.className = "chip " + (q.stopped ? "recon-canceled" : "recon-on");
      }
      if (purgeChip) purgeChip.hidden = !q.purge_pending;
      if (parallelChip) {
        parallelChip.hidden = !q.parallel;
        if (q.parallel) parallelChip.textContent = q.parallel === 1 ? "one at a time" : nf.format(q.parallel) + " at a time";
      }
      if (buttons.pause) buttons.pause.disabled = q.queued + q.running === 0;
      if (buttons.stop) buttons.stop.disabled = q.queued + q.running + q.paused === 0;
      if (buttons.resume) buttons.resume.disabled = !q.stopped && q.canceled === 0 && q.paused === 0;
      if (buttons.run) buttons.run.disabled = q.queueable === 0;
      if (buttons.purge) buttons.purge.disabled = Boolean(q.purge_pending);
      if (buttons.delete) buttons.delete.disabled = q.total === 0;
      if (runForm && q.queueable !== undefined) {
        const pace = !q.parallel ? "25 at a time"
          : q.parallel === 1 ? "one at a time" : nf.format(q.parallel) + " at a time";
        runForm.dataset.confirm = "Queue a whole-program run for all " + nf.format(q.queueable) +
          " programs that have something in scope? The worker runs them " + pace + ".";
      }
    }

    async function poll() {
      let q;
      try {
        const params = new URLSearchParams();
        if (pq) params.set("pq", pq);
        if (platform) params.set("platform", platform);
        const qs = params.toString();
        const res = await fetch("/recon/control.json" + (qs ? "?" + qs : ""), {
          headers: { Accept: "application/json" },
          credentials: "same-origin",
          cache: "no-store",
        });
        if (!res.ok) {
          failed = true;
          tick();
          return;
        }
        q = await res.json();
      } catch {
        failed = true;
        tick();
        return;
      }
      if (!q) return;
      failed = false;
      updatedAt = Date.now();
      apply(q);
      tick();
    }

    function start() {
      if (timer) return;
      tick();
      poll();
      timer = setInterval(poll, 4000);
      ticker = setInterval(tick, 1000);
    }

    function halt() {
      if (timer) clearInterval(timer);
      if (ticker) clearInterval(ticker);
      timer = 0;
      ticker = 0;
    }

    document.addEventListener("visibilitychange", () => {
      if (document.hidden) halt();
      else start();
    });
    start();
  }

  // Probe table: hovering a value (port, status, title, tech, length, server,
  // CNAME or IP) previews the screenshot httpx took of that host; clicking one
  // opens it large, with the page's other screenshots a click or arrow key
  // away. Clicking a host shows the response httpx stored, in a dialog rather
  // than a new page (the link still works without JS), with the page's other
  // responses an arrow key away as well.
  function initProbe() {
    const pop = document.getElementById("probe-shot-pop");
    const popImg = document.getElementById("probe-shot-img");
    const dlg = document.getElementById("probe-response");
    const dlgTitle = document.getElementById("probe-response-title");
    const dlgCount = document.getElementById("probe-response-count");
    const dlgBody = document.getElementById("probe-response-body");
    const dlgCopy = document.getElementById("probe-response-copy");
    const dlgDownload = document.getElementById("probe-response-download");
    const dlgOpen = document.getElementById("probe-response-open");
    const dlgFind = document.getElementById("probe-response-find");
    const dlgFindCount = document.getElementById("probe-response-find-count");
    const dlgFindPrev = document.getElementById("probe-response-find-prev");
    const dlgFindNext = document.getElementById("probe-response-find-next");
    const dlgWrap = document.getElementById("probe-response-wrap");
    const dlgCopyURL = document.getElementById("probe-response-copy-url");
    const dlgJump = document.getElementById("probe-response-jump");
    const slides = document.getElementById("probe-slides");
    const slidesImg = document.getElementById("probe-slides-img");
    const slidesTitle = document.getElementById("probe-slides-title");
    const slidesCount = document.getElementById("probe-slides-count");
    const slidesNote = document.getElementById("probe-slides-note");
    const slidesPrev = document.getElementById("probe-slides-prev");
    const slidesNext = document.getElementById("probe-slides-next");
    const viewport = document.getElementById("probe-slides-viewport");
    const zoomIn = document.getElementById("probe-slides-zoom-in");
    const zoomOut = document.getElementById("probe-slides-zoom-out");
    const zoomReset = document.getElementById("probe-slides-zoom-reset");
    // The run page has all of it; the Results page has the same tables but
    // only the host names open anything. Each part works on its own, so a
    // missing dialog never switches the others off.
    const canPreview = !!(pop && popImg);
    const canSlides = !!(slides && slidesImg);
    const canResponse = !!(dlg && dlgTitle && dlgBody);
    if (!canPreview && !canSlides && !canResponse) return;

    let hideTimer = 0;
    let shots = [];
    let at = 0;
    // Every host with a screenshot in this run, once the page has asked for
    // it: the table shows 100 a page, the slideshow shouldn't.
    let everyShots = null;
    let everyKey = "";
    let slidesHint = "Use ← and → for every screenshot · + and − to zoom · Esc to close";
    let responses = [];
    let responseAt = 0;
    let responseSeq = 0;
    let responseText = "";
    let findMarks = [];
    let findAt = -1;
    let wrapOn = false;
    try {
      wrapOn = localStorage.getItem("huntdeck.responseWrap") === "1";
    } catch {}
    let zoom = 1;
    const ZOOM_STEPS = [1, 1.5, 2, 3, 4, 6];

    function place(cell) {
      const r = cell.getBoundingClientRect();
      const w = pop.offsetWidth || 330;
      const h = pop.offsetHeight || 240;
      let left = r.left;
      if (left + w > window.innerWidth - 8) left = window.innerWidth - w - 8;
      let top = r.bottom + 6;
      if (top + h > window.innerHeight - 8) top = Math.max(8, r.top - h - 6);
      pop.style.left = Math.max(8, left) + "px";
      pop.style.top = top + "px";
    }

    function showShot(cell) {
      const src = cell.dataset.probeShot;
      if (!src) return;
      clearTimeout(hideTimer);
      // The same host has the preview on several cells; moving between them
      // shouldn't reload the picture it already shows.
      if (!pop.hidden && popImg.getAttribute("src") === src) {
        place(cell);
        return;
      }
      popImg.onerror = () => {
        pop.hidden = true;
        popImg.removeAttribute("src");
      };
      popImg.src = src;
      pop.hidden = false;
      place(cell);
    }

    function hideShot() {
      clearTimeout(hideTimer);
      hideTimer = setTimeout(() => {
        pop.hidden = true;
        popImg.removeAttribute("src");
      }, 140);
    }

    if (canPreview) {
      document.addEventListener("mouseover", (e) => {
        const cell = e.target.closest("[data-probe-shot]");
        if (cell) showShot(cell);
      });
      document.addEventListener("mouseout", (e) => {
        const cell = e.target.closest("[data-probe-shot]");
        if (cell && !cell.contains(e.relatedTarget)) hideShot();
      });
      pop.addEventListener("mouseenter", () => clearTimeout(hideTimer));
      pop.addEventListener("mouseleave", hideShot);
    }

    // Zoom the open screenshot in and out; the stage scrolls when it no
    // longer fits, and "Fit" goes back to the whole page.
    function applyZoom() {
      if (!viewport || !slidesImg) return;
      if (zoom <= 1) {
        slidesImg.classList.remove("zoomed");
        slidesImg.style.width = "";
        viewport.classList.remove("zoomed");
        if (zoomReset) zoomReset.textContent = "Fit";
        return;
      }
      if (!slidesImg.naturalWidth) return; // the load handler applies it
      slidesImg.classList.add("zoomed");
      slidesImg.style.width = Math.round(slidesImg.naturalWidth * zoom) + "px";
      viewport.classList.add("zoomed");
      if (zoomReset) zoomReset.textContent = Math.round(zoom * 100) + "%";
    }

    function stepZoom(dir) {
      let i = ZOOM_STEPS.findIndex((z) => z >= zoom - 0.01);
      if (i < 0) i = ZOOM_STEPS.length - 1;
      zoom = ZOOM_STEPS[Math.max(0, Math.min(ZOOM_STEPS.length - 1, i + dir))];
      applyZoom();
    }

    function resetZoom() {
      zoom = 1;
      applyZoom();
    }

    if (canSlides) {
      slidesImg.addEventListener("error", () => {
        if (slidesNote) slidesNote.textContent = "This screenshot couldn't be loaded. Open its link in the table to try the raw image.";
      });
      if (zoomIn) zoomIn.addEventListener("click", () => stepZoom(1));
      if (zoomOut) zoomOut.addEventListener("click", () => stepZoom(-1));
      if (zoomReset) zoomReset.addEventListener("click", resetZoom);
      slidesImg.addEventListener("load", applyZoom);
    }

    function showAt(i) {
      if (!shots.length || !canSlides) return;
      at = (i + shots.length) % shots.length;
      const shot = shots[at];
      if (slidesImg.getAttribute("src") !== shot.src) {
        slidesImg.src = shot.src;
        slidesImg.alt = "Screenshot of " + shot.label;
      }
      if (slidesTitle) slidesTitle.textContent = shot.label;
      if (slidesCount) slidesCount.textContent = at + 1 + " / " + shots.length;
      if (slidesNote) slidesNote.textContent = slidesHint;
      applyZoom();
      // Warm the neighbours so the arrows feel instant.
      for (const d of [-1, 1]) {
        const img = new Image();
        img.src = shots[(at + d + shots.length) % shots.length].src;
      }
    }

    // jobShots asks the server for every host of this run that has a
    // screenshot, in the table's own filter and order, so ← and → walk the
    // whole run instead of stopping at the current page. The Results page
    // has no such list: there the arrows walk the rows on the page.
    async function jobShots() {
      const m = location.pathname.match(/^\/recon\/\d+/);
      if (!m) return null;
      const q = new URLSearchParams(location.search);
      q.delete("hpage");
      const key = q.toString();
      if (everyShots && everyKey === key) return everyShots;
      try {
        const res = await fetch(m[0] + "/shots.json" + (key ? "?" + key : ""), {
          headers: { Accept: "application/json" },
          credentials: "same-origin",
          cache: "no-store",
        });
        if (!res.ok) return null;
        const list = await res.json();
        if (!Array.isArray(list) || !list.length) return null;
        everyShots = list;
        everyKey = key;
        return list;
      } catch {
        return null;
      }
    }

    // shotHost is the host a screenshot's label names, whatever scheme its
    // row showed.
    function shotHost(label) {
      try {
        return new URL(label).hostname.toLowerCase();
      } catch {
        return String(label || "").toLowerCase();
      }
    }

    function openSlides(cell) {
      if (!canSlides) return;
      clearTimeout(hideTimer);
      if (canPreview) {
        pop.hidden = true;
        popImg.removeAttribute("src");
      }
      // Every value in a row carries the row's shot, so one entry per
      // screenshot (keeping the table's order), not one per cell.
      shots = [];
      const seen = new Set();
      for (const c of document.querySelectorAll("[data-probe-shot]")) {
        const src = c.dataset.probeShot;
        if (!src || seen.has(src)) continue;
        seen.add(src);
        const row = c.closest("tr");
        const host = row && row.querySelector(".probe-host");
        shots.push({src, label: (host ? host.textContent : c.title || "").trim()});
      }
      slidesHint = "Use ← and → for the screenshots on this page · + and − to zoom · Esc to close";
      if (slidesNote) slidesNote.textContent = slidesHint;
      resetZoom();
      const first = shots.findIndex((s) => s.src === cell.dataset.probeShot);
      showAt(first < 0 ? 0 : first);
      if (!slides.open) slides.showModal();
      // Swap the page's 100 for the run's whole list once it arrives, staying
      // on the screenshot that is open (the user may have arrowed already).
      jobShots().then((list) => {
        if (!list || !slides.open) return;
        slidesHint = "Use ← and → for every screenshot of this run · + and − to zoom · Esc to close";
        if (slidesNote) slidesNote.textContent = slidesHint;
        const current = shots[at];
        const i = current ? list.findIndex((s) => s.src === current.src) : -1;
        if (i >= 0) {
          shots = list;
          at = i;
        } else if (current) {
          // The same host under another scheme has its own row and its own
          // address, but one capture: stay on the run's entry for that host
          // instead of showing it twice.
          const j = list.findIndex((s) => shotHost(s.label) === shotHost(current.label));
          shots = list;
          at = j < 0 ? 0 : j;
        } else {
          shots = list;
          at = 0;
        }
        showAt(at);
      });
    }

    if (canSlides) {
      if (slidesPrev) slidesPrev.addEventListener("click", () => showAt(at - 1));
      if (slidesNext) slidesNext.addEventListener("click", () => showAt(at + 1));
      slides.addEventListener("close", () => {
        slidesImg.removeAttribute("src");
        resetZoom();
      });
      document.addEventListener("keydown", (e) => {
        if (!slides.open) return;
        if (e.key === "ArrowRight") {
          e.preventDefault();
          showAt(at + 1);
        } else if (e.key === "ArrowLeft") {
          e.preventDefault();
          showAt(at - 1);
        } else if (e.key === "+" || e.key === "=") {
          e.preventDefault();
          stepZoom(1);
        } else if (e.key === "-" || e.key === "_") {
          e.preventDefault();
          stepZoom(-1);
        } else if (e.key === "0") {
          e.preventDefault();
          resetZoom();
        }
      });
    }

    // renderResponse paints the loaded response, wrapping the current find
    // matches in <mark> without interpreting the response as HTML.
    function renderResponse() {
      if (!dlgBody) return;
      const needle = dlgFind ? dlgFind.value : "";
      findMarks = [];
      findAt = -1;
      dlgBody.replaceChildren();
      if (!needle) {
        dlgBody.textContent = responseText;
        if (dlgFindCount) dlgFindCount.textContent = "";
        return;
      }
      const lower = responseText.toLowerCase();
      const want = needle.toLowerCase();
      let from = 0;
      let last = 0;
      while (want && from <= lower.length) {
        const at = lower.indexOf(want, from);
        if (at < 0) break;
        if (at > last) dlgBody.append(document.createTextNode(responseText.slice(last, at)));
        const mark = document.createElement("mark");
        mark.textContent = responseText.slice(at, at + want.length);
        dlgBody.append(mark);
        findMarks.push(mark);
        last = at + want.length;
        from = last;
      }
      if (last < responseText.length) dlgBody.append(document.createTextNode(responseText.slice(last)));
      if (dlgFindCount) dlgFindCount.textContent = findMarks.length ? "0 / " + findMarks.length : "No matches";
      if (findMarks.length) {
        findAt = -1;
        stepFind(1);
      }
    }

    function stepFind(dir) {
      if (!findMarks.length) return;
      if (findAt >= 0 && findMarks[findAt]) findMarks[findAt].classList.remove("current");
      findAt = (findAt + dir + findMarks.length) % findMarks.length;
      const mark = findMarks[findAt];
      mark.classList.add("current");
      mark.scrollIntoView({ block: "nearest", inline: "nearest" });
      if (dlgFindCount) dlgFindCount.textContent = findAt + 1 + " / " + findMarks.length;
    }

    function applyWrap() {
      if (!dlgBody || !dlgWrap) return;
      dlgBody.classList.toggle("wrap", wrapOn);
      dlgWrap.checked = wrapOn;
      try {
        localStorage.setItem("huntdeck.responseWrap", wrapOn ? "1" : "0");
      } catch {}
    }

    function fillJump() {
      if (!dlgJump) return;
      dlgJump.replaceChildren();
      responses.forEach((item, i) => {
        const opt = document.createElement("option");
        opt.value = String(i);
        opt.textContent = item.label || item.url;
        dlgJump.append(opt);
      });
      dlgJump.value = String(responseAt);
    }

    // Every stored response linked from this page, in table order, so the
    // arrows walk them like the screenshot slideshow walks its rows.
    function responseItems() {
      const list = [];
      const seen = new Set();
      for (const a of document.querySelectorAll("a[data-probe-response]")) {
        const url = a.dataset.probeResponse;
        if (!url || seen.has(url)) continue;
        seen.add(url);
        list.push({ url, label: a.textContent.trim() });
      }
      return list;
    }

    async function showResponse(i) {
      if (!canResponse || !responses.length) return;
      responseAt = (i + responses.length) % responses.length;
      const item = responses[responseAt];
      dlgTitle.textContent = item.label;
      dlgBody.textContent = "Loading…";
      dlgBody.scrollTop = 0;
      if (dlgCount) dlgCount.textContent = responseAt + 1 + " / " + responses.length;
      // Copy, save and open all point at this host's response.
      if (dlgCopy) dlgCopy.dataset.copyUrl = item.url;
      if (dlgDownload) {
        dlgDownload.href = item.url;
        dlgDownload.download = item.label.replace(/[^a-z0-9._-]+/gi, "_") + ".txt";
      }
      if (dlgOpen) dlgOpen.href = item.url;
      if (dlgJump) dlgJump.value = String(responseAt);
      if (dlgCopyURL) dlgCopyURL.dataset.copyText = new URL(item.url, location.href).href;
      responseText = "";
      findMarks = [];
      if (dlgFind) dlgFind.value = "";
      if (dlgFindCount) dlgFindCount.textContent = "";
      // An arrow pressed while a response is still loading wins: only the
      // latest request may fill the dialog.
      const seq = ++responseSeq;
      try {
        const res = await fetch(item.url, {
          headers: { Accept: "text/plain" },
          credentials: "same-origin",
          cache: "no-store",
        });
        if (seq !== responseSeq) return;
        if (!res.ok) {
          responseText = "The response couldn't be read (" + res.status + ").";
          dlgBody.textContent = responseText;
          return;
        }
        const text = await res.text();
        if (seq !== responseSeq) return;
        responseText = text;
        renderResponse();
      } catch {
        if (seq !== responseSeq) return;
        responseText = "The response couldn't be read.";
        dlgBody.textContent = responseText;
      }
    }

    function openResponse(a) {
      if (!canResponse) return;
      responses = responseItems();
      const i = responses.findIndex((item) => item.url === a.dataset.probeResponse);
      fillJump();
      applyWrap();
      if (!dlg.open) dlg.showModal();
      showResponse(i < 0 ? 0 : i);
    }

    if (canResponse) {
      if (dlgFind) {
        dlgFind.addEventListener("input", renderResponse);
        dlgFind.addEventListener("keydown", (e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            stepFind(e.shiftKey ? -1 : 1);
          } else if (e.key === "Escape" && dlgFind.value) {
            e.preventDefault();
            e.stopPropagation();
            dlgFind.value = "";
            renderResponse();
          }
        });
      }
      if (dlgFindPrev) dlgFindPrev.addEventListener("click", () => stepFind(-1));
      if (dlgFindNext) dlgFindNext.addEventListener("click", () => stepFind(1));
      if (dlgWrap) dlgWrap.addEventListener("change", () => {
        wrapOn = dlgWrap.checked;
        applyWrap();
      });
      if (dlgJump) dlgJump.addEventListener("change", () => {
        const i = Number(dlgJump.value);
        if (Number.isInteger(i) && i >= 0 && i < responses.length) showResponse(i);
      });
      document.addEventListener("keydown", (e) => {
        if (!dlg.open || !responses.length) return;
        const typing = e.target === dlgFind || (e.target && /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName));
        if (e.key === "ArrowRight" && !typing) {
          e.preventDefault();
          showResponse(responseAt + 1);
        } else if (e.key === "ArrowLeft" && !typing) {
          e.preventDefault();
          showResponse(responseAt - 1);
        } else if (e.key === "/" && !typing) {
          e.preventDefault();
          if (dlgFind) {
            dlgFind.focus();
            dlgFind.select();
          }
        } else if ((e.key === "w" || e.key === "W") && !typing) {
          e.preventDefault();
          wrapOn = !wrapOn;
          applyWrap();
        }
      });
      dlg.addEventListener("close", () => {
        responseSeq++;
        responses = [];
        responseText = "";
        findMarks = [];
        if (dlgFind) dlgFind.value = "";
      });
    }

    document.addEventListener("click", (e) => {
      const shot = e.target.closest("[data-probe-shot]");
      if (shot && canSlides) {
        e.preventDefault();
        openSlides(shot);
        return;
      }
      const a = e.target.closest("a[data-probe-response]");
      if (a && canResponse) {
        e.preventDefault();
        openResponse(a);
        return;
      }
      if (canResponse && e.target === dlg) dlg.close();
      if (canSlides && e.target === slides) slides.close();
    });
  }

  // Results: "Subdomain" and "HTTP probe" are two views of one panel, chosen
  // by the tabs in its header. A probe search reopens the page on the probe
  // view, so following a search result doesn't look like it did nothing.
  function initTabs() {
    const output = document.querySelector("[data-recon-output]");
    if (!output) return;
    const tabs = Array.from(output.querySelectorAll("[data-recon-tab]"));
    if (tabs.length < 2) return;
    const panes = new Map(
      tabs.map((tab) => [tab.dataset.reconTab, document.getElementById(tab.getAttribute("aria-controls"))]),
    );

    function select(name, moveFocus) {
      if (!panes.get(name)) return;
      for (const tab of tabs) {
        const on = tab.dataset.reconTab === name;
        tab.setAttribute("aria-selected", on ? "true" : "false");
        tab.tabIndex = on ? 0 : -1;
        if (on && moveFocus) tab.focus();
        const pane = panes.get(tab.dataset.reconTab);
        if (pane) pane.hidden = !on;
      }
      const url = new URL(location.href);
      if (name === "probe") url.searchParams.set("tab", "probe");
      else url.searchParams.delete("tab");
      history.replaceState(null, "", url);
    }

    const wanted = output.dataset.reconStart === "probe" || new URL(location.href).searchParams.get("tab") === "probe"
      ? "probe"
      : "subdomains";
    select(wanted, false);

    for (const tab of tabs) {
      tab.addEventListener("click", () => select(tab.dataset.reconTab, false));
      tab.addEventListener("keydown", (e) => {
        if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
        e.preventDefault();
        const step = e.key === "ArrowRight" ? 1 : -1;
        const next = tabs[(tabs.indexOf(tab) + step + tabs.length) % tabs.length];
        select(next.dataset.reconTab, true);
      });
    }
  }

  // Long lists (subdomains, probed hosts, the program picker) start as the
  // first few rows; one click on the arrow shows the rest of the page.
  function initCollapse() {
    const PREVIEW = 5;
    for (const wrap of document.querySelectorAll("[data-recon-collapse]")) {
      const table = wrap.querySelector("table");
      const body = table && table.tBodies[0];
      if (!body) continue;
      const rows = Array.from(body.rows);
      if (rows.length <= PREVIEW) continue;

      let open = false;
      const more = document.createElement("button");
      more.type = "button";
      more.className = "button secondary small recon-more";

      function render() {
        more.setAttribute("aria-expanded", open ? "true" : "false");
        const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
        svg.setAttribute("class", "i");
        const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
        use.setAttribute("href", "#i-chev");
        svg.append(use);
        more.replaceChildren(open ? "Show fewer" : "Show all " + rows.length, svg);
      }

      for (const row of rows.slice(PREVIEW)) row.hidden = true;
      render();
      more.addEventListener("click", () => {
        open = !open;
        for (const row of rows.slice(PREVIEW)) row.hidden = !open;
        render();
      });
      wrap.after(more);
    }
  }
})();
