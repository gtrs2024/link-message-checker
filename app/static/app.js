/* Small helpers. The site works without this file; it only makes it smoother.
   Nothing here ever contacts an address that someone pasted. */
"use strict";
(function () {
  const checker = document.getElementById("checker");
  document.documentElement.classList.add("script");

  if (!checker) return;
  const result = document.getElementById("result");
  const status = document.getElementById("status");
  const working = document.getElementById("working");
  const empty = result.querySelector(".empty") ? result.innerHTML : "";
  const forms = [...checker.querySelectorAll("form")];

  /* ---- tabs: links become a keyboard-friendly tab list ---- */
  const list = document.getElementById("tabs");
  list.setAttribute("role", "tablist");
  const tabs = [...list.querySelectorAll("a")].map((link) => {
    const tab = document.createElement("button");
    tab.type = "button";
    tab.id = link.id;
    tab.textContent = link.textContent;
    tab.dataset.for = link.dataset.for;
    tab.setAttribute("role", "tab");
    tab.setAttribute("aria-controls", "form-" + link.dataset.for);
    link.replaceWith(tab);
    return tab;
  });
  function choose(name, focus) {
    tabs.forEach((tab) => {
      const on = tab.dataset.for === name;
      const form = document.getElementById("form-" + tab.dataset.for);
      tab.setAttribute("aria-selected", String(on));
      tab.tabIndex = on ? 0 : -1;
      form.hidden = !on;
      form.setAttribute("role", "tabpanel");
      form.setAttribute("aria-labelledby", tab.id);
      if (on && focus) tab.focus();
    });
  }
  tabs.forEach((tab, i) => {
    tab.addEventListener("click", () => choose(tab.dataset.for));
    tab.addEventListener("keydown", (event) => {
      const move = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
      const to = event.key === "Home" ? 0 : event.key === "End" ? tabs.length - 1 : move ? (i + move + tabs.length) % tabs.length : null;
      if (to !== null) { event.preventDefault(); choose(tabs[to].dataset.for, true); }
    });
  });
  choose(checker.dataset.tab || "text");

  /* ---- clearing: nothing survives leaving, refreshing or "Clear" ---- */
  function wipe() {
    forms.forEach((form) => form.reset());
    result.innerHTML = empty;
    status.textContent = "";
  }
  window.addEventListener("pagehide", wipe);
  window.addEventListener("pageshow", (event) => { if (event.persisted) wipe(); });
  forms.forEach((form) => { if (!result.querySelector(".report")) form.reset(); });

  /* ---- sending a form and showing the answer in place ---- */
  async function send(form, target) {
    const reply = await fetch(form.action, {
      method: "POST", body: form.enctype === "multipart/form-data" ? new FormData(form) : new URLSearchParams(new FormData(form)),
      headers: { "X-Fragment": "1" }, credentials: "same-origin", redirect: "error", cache: "no-store",
    });
    target.innerHTML = await reply.text();          // our own server's escaped HTML
    return reply.ok;
  }
  function problem(target) {
    const note = document.createElement("p");
    note.className = "message problem";
    note.setAttribute("role", "alert");
    note.textContent = checker.dataset.offline;
    target.replaceChildren(note);
  }
  forms.forEach((form) => form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("button[type=submit]");
    if (button.disabled) return;
    button.disabled = true;
    working.hidden = false;
    status.textContent = working.textContent;
    try {
      await send(form, result);
      status.textContent = "";
    } catch (error) {
      problem(result);
    }
    working.hidden = true;
    button.disabled = false;
    result.focus({ preventScroll: true });
    result.scrollIntoView({ block: "start" });
  }));

  /* ---- buttons inside the report ---- */
  result.addEventListener("click", (event) => {
    if (event.target.closest("[data-print]")) window.print();
    const jump = event.target.closest("[data-jump]");
    if (jump) {
      event.preventDefault();
      const place = document.getElementById(jump.hash.slice(1));
      if (place.tagName === "DETAILS") place.open = true;
      (place.querySelector("summary") || place).focus({ preventScroll: true });
      place.scrollIntoView({ block: "start" });
    }
    const filter = event.target.closest("[data-filter]");
    if (filter) {
      const name = filter.dataset.filter;
      result.querySelectorAll("[data-filter]").forEach((b) => b.setAttribute("aria-pressed", String(b === filter)));
      result.querySelectorAll("tr[data-label]").forEach((row) => { row.hidden = name !== "all" && row.dataset.label !== name; });
    }
    if (event.target.closest("[data-clear]")) {
      event.preventDefault();
      wipe();
      choose("text");
      status.textContent = checker.dataset.cleared;
      const box = document.getElementById("text");
      box.focus();
      window.scrollTo(0, 0);
    }
  });
  result.addEventListener("submit", async (event) => {
    const form = event.target;
    event.preventDefault();
    if (form.id === "wrong") {
      const place = form.closest("details");
      try { await send(form, place); } catch (error) { problem(place); }
      return;
    }
    const note = document.getElementById("download-problem");
    note.hidden = true;
    try {
      const reply = await fetch(form.action, { method: "POST", body: new URLSearchParams(new FormData(form)), headers: { "X-Fragment": "1" }, credentials: "same-origin" });
      if (!reply.ok) {
        const page = new DOMParser().parseFromString(await reply.text(), "text/html");
        note.textContent = page.body.textContent.trim();
        note.hidden = false;
        return;
      }
      const name = /filename="([^"]+)"/.exec(reply.headers.get("Content-Disposition") || "");
      const link = document.createElement("a");
      link.href = URL.createObjectURL(await reply.blob());
      link.download = name ? name[1] : "report";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 10000);
    } catch (error) {
      note.textContent = checker.dataset.offline;
      note.hidden = false;
    }
  });

  /* ---- example, and links sent by the browser extension ---- */
  const box = document.getElementById("text");
  document.getElementById("example").addEventListener("click", (event) => {
    event.preventDefault();
    box.value = event.currentTarget.dataset.text;
    box.form.requestSubmit();
  });
  if (checker.dataset.extension && location.hash.length > 1) {
    let link = "";
    try { link = decodeURIComponent(location.hash.slice(1)); } catch (error) { /* not ours */ }
    history.replaceState(null, "", "/");            // take the link out of the address bar and history
    if (link) { box.value = link.slice(0, 2048); box.form.requestSubmit(); }
  }
})();
