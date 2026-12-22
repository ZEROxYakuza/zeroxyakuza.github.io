(() => {
  const dialog = document.getElementById("search-dialog");
  const input = document.getElementById("search-input");
  const results = document.getElementById("search-results");
  const searchUrl = document.body.dataset.searchUrl;
  let index = null;
  let pending = null;
  function message(text) {
    const p = document.createElement("p"); p.className = "empty"; p.textContent = text; results.replaceChildren(p);
  }
  function render() {
    if (!index) return;
    const terms = input.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    let matches = index.map(item => {
      const title = item.title.toLowerCase();
      const text = [item.title,item.description,item.category,...item.tags,item.content].join(" ").toLowerCase();
      return { item, score: terms.reduce((n,t) => n + (title.includes(t) ? 4 : text.includes(t) ? 1 : -100),0) };
    }).filter(row => row.score >= 0);
    if (terms.length) matches.sort((a,b) => b.score - a.score);
    results.replaceChildren();
    if (!matches.length) return message("No articles found.");
    for (const {item} of matches.slice(0, 12)) {
      const a = document.createElement("a"); a.className = "search-result"; a.href = item.url;
      const title = document.createElement("strong"); title.textContent = item.title;
      const meta = document.createElement("small"); meta.textContent = item.category + " · " + item.description;
      a.append(title, meta); results.append(a);
    }
  }
  async function openSearch() {
    if (!dialog.open) dialog.showModal();
    input.focus();
    if (index) { render(); return; }
    message("Loading articles...");
    try {
      pending ||= fetch(searchUrl).then(res => {if (!res.ok) throw Error(); return res.json();});
      index = await pending; render();
    } catch { pending = null; message("Search is temporarily unavailable."); }
  }
  document.getElementById("search-open").addEventListener("click", openSearch);
  document.getElementById("search-close").addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", e => { if (e.target === dialog) { const r = dialog.getBoundingClientRect(); if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) dialog.close(); } });
  input.addEventListener("input", render);
  document.addEventListener("keydown", e => {
    if (e.key === "/" && !dialog.open && !/INPUT|TEXTAREA/.test(document.activeElement.tagName)) { e.preventDefault(); openSearch(); }
  });

  const article = document.querySelector("[data-article]");
  const toc = document.getElementById("article-toc");
  if (article && toc) {
    const headings = article.querySelectorAll("h2[id], h3[id]");
    if (headings.length) {
      const nav = document.createElement("nav");
      nav.setAttribute("aria-label", "Article contents");
      const title = document.createElement("h2");
      title.textContent = "On this page";
      nav.append(title);
      for (const heading of headings) {
        const link = document.createElement("a");
        link.href = "#" + encodeURIComponent(heading.id);
        link.className = heading.tagName === "H3" ? "toc-sub" : "toc-main";
        link.textContent = heading.textContent;
        nav.append(link);
      }
      toc.append(nav);
    }
  }

  document.querySelectorAll(".prose pre").forEach(pre => {
    const code = pre.querySelector("code"); if (!code) return;
    const copy = document.createElement("button"); copy.type = "button"; copy.className = "copy-code"; copy.textContent = "Copy"; copy.setAttribute("aria-label", "Copy code");
    pre.append(copy);
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(code.innerText); copy.textContent = "Copied"; } catch { copy.textContent = "Copy failed"; }
      setTimeout(() => { copy.textContent = "Copy"; }, 1600);
    });
  });
})();
