(function () {
  "use strict";

  const searchInput = document.getElementById("search-input");
  const searchClear = document.getElementById("search-clear");
  const timeline = document.getElementById("timeline");
  const visibleCountEl = document.getElementById("visible-count");
  const emptyFiltered = document.getElementById("empty-filtered");
  const resetFiltersBtn = document.getElementById("reset-filters");
  const emptyResetBtn = document.getElementById("empty-reset-btn");
  const sortToggleBtn = document.getElementById("sort-toggle");
  const expandAllBtn = document.getElementById("expand-all");
  const collapseAllBtn = document.getElementById("collapse-all");
  const reverifyBtn = document.getElementById("reverify-btn");
  const openFolderBtn = document.getElementById("open-folder-btn");
  const quitBtn = document.getElementById("quit-btn");

  const typeButtons = Array.from(document.querySelectorAll("[data-filter-type]"));
  const tagButtons = Array.from(document.querySelectorAll("[data-filter-tag]"));

  let activeType = "all";
  const activeTags = new Set();
  let chronologicalAsc = true;

  // Read initial query parameters if present.
  const params = new URLSearchParams(window.location.search);
  if (params.get("q") && searchInput) {
    searchInput.value = params.get("q");
  }
  if (params.get("tag")) {
    params
      .get("tag")
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean)
      .forEach((t) => activeTags.add(t));
  }
  if (params.get("type")) {
    activeType = params.get("type").toLowerCase();
  }

  function getCards() {
    return timeline ? Array.from(timeline.querySelectorAll(".timeline-card")) : [];
  }

  function normalizeText(value) {
    return (value || "").toLocaleLowerCase().normalize("NFKC");
  }

  function syncUrlState() {
    const next = new URLSearchParams();
    const q = searchInput ? searchInput.value.trim() : "";
    if (q) next.set("q", q);
    if (activeType !== "all") next.set("type", activeType);
    if (activeTags.size > 0) next.set("tag", Array.from(activeTags).join(","));
    const qs = next.toString();
    const newUrl = window.location.pathname + (qs ? "?" + qs : "");
    window.history.replaceState(null, "", newUrl);
  }

  function syncControlHighlights() {
    typeButtons.forEach((btn) => {
      const val = btn.getAttribute("data-filter-type");
      const active = val === activeType;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });

    tagButtons.forEach((btn) => {
      const tag = btn.getAttribute("data-filter-tag");
      const active = tag === "__all__" ? activeTags.size === 0 : activeTags.has(tag);
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });

    const hasQuery = Boolean(searchInput && searchInput.value.length > 0);
    if (searchClear) {
      searchClear.hidden = !hasQuery;
    }
    if (resetFiltersBtn) {
      resetFiltersBtn.hidden = !hasQuery && activeType === "all" && activeTags.size === 0;
    }
  }

  function applyFilters() {
    const cards = getCards();
    const rawQuery = searchInput ? normalizeText(searchInput.value.trim()) : "";
    const terms = rawQuery ? rawQuery.split(/\s+/).filter(Boolean) : [];
    let shown = 0;

    cards.forEach((card) => {
      const cardType = card.getAttribute("data-type") || "";
      const rawTags = card.getAttribute("data-tags") || "";
      const cardTags = rawTags ? rawTags.split("\x1f").filter(Boolean) : [];
      const searchBlob = normalizeText(card.getAttribute("data-search") || "");

      const matchesType = activeType === "all" || cardType === activeType;
      let matchesTags = true;
      if (activeTags.size > 0) {
        for (const wanted of activeTags) {
          if (!cardTags.includes(wanted)) {
            matchesTags = false;
            break;
          }
        }
      }
      let matchesQuery = true;
      if (terms.length > 0) {
        matchesQuery = terms.every((term) => searchBlob.includes(term));
      }

      const visible = matchesType && matchesTags && matchesQuery;
      card.hidden = !visible;
      if (visible) shown += 1;
    });

    if (visibleCountEl) {
      visibleCountEl.textContent = String(shown);
    }
    if (emptyFiltered && cards.length > 0) {
      emptyFiltered.hidden = shown > 0;
    }
    syncControlHighlights();
    syncUrlState();
  }

  function setCardExpanded(card, expanded) {
    const panel = card.querySelector(".detail-panel");
    const toggle = card.querySelector(".expand-toggle");
    const label = card.querySelector(".expand-label");
    if (!panel) return;
    panel.hidden = !expanded;
    card.classList.toggle("is-expanded", expanded);
    if (toggle) {
      toggle.setAttribute("aria-expanded", expanded ? "true" : "false");
    }
    if (label) {
      label.textContent = expanded ? "Hide details" : "Details & hashes";
    }
  }

  function resetAllFilters() {
    if (timeline && timeline.getAttribute("data-server-filtered") === "true") {
      window.location.href = window.location.pathname;
      return;
    }
    if (searchInput) searchInput.value = "";
    activeType = "all";
    activeTags.clear();
    applyFilters();
  }

  // Search box events
  if (searchInput) {
    searchInput.addEventListener("input", applyFilters);
  }
  if (searchClear) {
    searchClear.addEventListener("click", function () {
      if (searchInput) {
        searchInput.value = "";
        searchInput.focus();
      }
      applyFilters();
    });
  }

  // Type filter buttons
  typeButtons.forEach((btn) => {
    btn.addEventListener("click", function () {
      activeType = btn.getAttribute("data-filter-type") || "all";
      applyFilters();
    });
  });

  // Tag filter bar buttons
  tagButtons.forEach((btn) => {
    btn.addEventListener("click", function () {
      const tag = btn.getAttribute("data-filter-tag");
      if (!tag || tag === "__all__") {
        activeTags.clear();
      } else if (activeTags.has(tag)) {
        activeTags.delete(tag);
      } else {
        activeTags.add(tag);
      }
      applyFilters();
    });
  });

  if (resetFiltersBtn) {
    resetFiltersBtn.addEventListener("click", resetAllFilters);
  }
  if (emptyResetBtn) {
    emptyResetBtn.addEventListener("click", resetAllFilters);
  }

  // Chronological sort direction toggle
  if (sortToggleBtn && timeline) {
    sortToggleBtn.addEventListener("click", function () {
      chronologicalAsc = !chronologicalAsc;
      const cards = getCards();
      cards.sort((a, b) => {
        const idxA = Number(a.getAttribute("data-order") || "0");
        const idxB = Number(b.getAttribute("data-order") || "0");
        return chronologicalAsc ? idxA - idxB : idxB - idxA;
      });
      cards.forEach((c) => timeline.appendChild(c));
      sortToggleBtn.textContent = chronologicalAsc ? "Order: Chronological ↑" : "Order: Newest first ↓";
    });
  }

  // Expand / collapse all
  if (expandAllBtn) {
    expandAllBtn.addEventListener("click", function () {
      getCards().forEach((card) => {
        if (!card.hidden) setCardExpanded(card, true);
      });
    });
  }
  if (collapseAllBtn) {
    collapseAllBtn.addEventListener("click", function () {
      getCards().forEach((card) => setCardExpanded(card, false));
    });
  }

  // Live re-verify reload
  if (reverifyBtn) {
    reverifyBtn.addEventListener("click", function () {
      window.location.reload();
    });
  }

  // Controls of evault-verify's own window. The header proves that this script sent the request.
  function tellProgram(path) {
    return fetch(path, { method: "POST", headers: { "X-Evault": "1" } });
  }
  if (openFolderBtn) {
    openFolderBtn.addEventListener("click", function () {
      openFolderBtn.disabled = true;
      function showCase() {
        window.location.replace("/");
      }
      tellProgram("/api/switch-case").then(function (response) {
        openFolderBtn.disabled = false;
        if (response.status === 200) showCase();
      }, showCase);
    });
  }
  if (quitBtn) {
    quitBtn.addEventListener("click", function () {
      function showStopped() {
        window.close();
        document.body.textContent = "evault-verify has stopped. You can close this window.";
      }
      tellProgram("/api/shutdown").then(showStopped, showStopped);
    });
  }

  // Delegated card interactions: expand toggle, inline tag click, copy hash, media fallback
  document.addEventListener("click", function (event) {
    const target = event.target;
    if (!(target instanceof Element)) return;

    // Copy SHA-256 button
    const copyBtn = target.closest(".copy-btn");
    if (copyBtn) {
      event.stopPropagation();
      const hash = copyBtn.getAttribute("data-copy") || "";
      if (hash && navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(hash).then(function () {
          const prev = copyBtn.textContent;
          copyBtn.textContent = "Copied";
          setTimeout(function () {
            copyBtn.textContent = prev;
          }, 1200);
        });
      }
      return;
    }

    // Tag pill inside a timeline card
    const cardTag = target.closest(".tag-pill");
    if (cardTag) {
      event.stopPropagation();
      const tag = cardTag.getAttribute("data-tag");
      if (tag) {
        if (activeTags.size === 1 && activeTags.has(tag)) {
          activeTags.clear();
        } else {
          activeTags.clear();
          activeTags.add(tag);
        }
        applyFilters();
      }
      return;
    }

    // Expand toggle button
    const expandBtn = target.closest(".expand-toggle");
    if (expandBtn) {
      event.stopPropagation();
      const card = expandBtn.closest(".timeline-card");
      if (card) {
        setCardExpanded(card, !card.classList.contains("is-expanded"));
      }
      return;
    }

    // Clicking anywhere on card summary (except links/media controls) toggles detail panel
    const summary = target.closest(".card-summary");
    if (summary && !target.closest("a, button, input, video, audio")) {
      const card = summary.closest(".timeline-card");
      if (card) {
        setCardExpanded(card, !card.classList.contains("is-expanded"));
      }
    }
  });

  // Safe fallback if any thumbnail image or HTML5 video fails to decode
  document.querySelectorAll(".thumb-img, .thumb-video, .thumb-keyframes img").forEach((mediaEl) => {
    mediaEl.addEventListener("error", function () {
      const box = mediaEl.closest(".thumb-box");
      if (!box) return;
      const fallbackLabel = box.getAttribute("data-fallback-label") || "ASSET";
      box.innerHTML =
        '<div class="thumb-placeholder">' +
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">' +
        '<rect x="4" y="3" width="16" height="18" rx="2"/>' +
        '<path d="M8 8h8M8 12h8M8 16h5"/>' +
        "</svg>" +
        '<span class="thumb-ext"></span>' +
        "</div>";
      const extSpan = box.querySelector(".thumb-ext");
      if (extSpan) extSpan.textContent = fallbackLabel;
    });
  });

  applyFilters();
})();
