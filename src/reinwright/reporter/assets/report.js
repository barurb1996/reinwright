(function () {
  var root = document.documentElement;
  var themeBtn = document.getElementById("theme-toggle");
  var prefersDark =
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches;

  function currentTheme() {
    var attr = root.getAttribute("data-theme");
    if (attr === "dark" || attr === "light") return attr;
    return prefersDark ? "dark" : "light";
  }

  if (themeBtn) {
    themeBtn.textContent = currentTheme() === "dark" ? "Light Mode" : "Dark Mode";
    themeBtn.addEventListener("click", function () {
      var next = currentTheme() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      themeBtn.textContent = next === "dark" ? "Light Mode" : "Dark Mode";
    });
  }

  var filterBtns = document.querySelectorAll(".filter-btn");
  var searchInput = document.getElementById("test-search");
  var activeFilter = "all";

  function applyFilters() {
    var q = searchInput ? searchInput.value.trim().toLowerCase() : "";
    var cards = document.querySelectorAll(".test-card");
    cards.forEach(function (card) {
      var status = card.getAttribute("data-status");
      var isZt = card.getAttribute("data-zt") === "true";
      var name = card.getAttribute("data-name") || "";
      var statusOk =
        activeFilter === "all" ||
        (activeFilter === "passed" && status === "passed") ||
        (activeFilter === "failed" && status === "failed") ||
        (activeFilter === "skipped" && status === "skipped") ||
        (activeFilter === "zt" && isZt);
      var queryOk = !q || name.indexOf(q) !== -1;
      card.style.display = statusOk && queryOk ? "" : "none";
    });
  }

  filterBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      filterBtns.forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      activeFilter = btn.getAttribute("data-filter") || "all";
      applyFilters();
    });
  });

  if (searchInput) {
    searchInput.addEventListener("input", applyFilters);
  }

  function syncActionOverlay(wrap, tab) {
    if (!wrap || !tab) return;
    var overlay = wrap.querySelector("svg.action-overlay");
    if (!overlay) return;
    var label = (tab.textContent || "").trim().toLowerCase();
    var showOverlay = label === "annotated" || label === "before";
    overlay.style.display = showOverlay ? "" : "none";
  }

  document.querySelectorAll(".step-shot-wrap").forEach(function (wrap) {
    var activeTab = wrap.querySelector(".shot-tab.active");
    if (activeTab) syncActionOverlay(wrap, activeTab);
  });

  document.querySelectorAll(".shot-tab").forEach(function (tab) {
    tab.addEventListener("click", function () {
      var wrap = tab.closest(".step-shot-wrap");
      if (!wrap) return;
      var img = wrap.querySelector(".step-shot");
      if (img && !img.__rwPrimarySrc) {
        img.__rwPrimarySrc = img.getAttribute("src") || "";
      }
      wrap.querySelectorAll(".shot-tab").forEach(function (t) {
        t.classList.remove("active");
      });
      tab.classList.add("active");
      var src = tab.getAttribute("data-src");
      if (!src && tab.getAttribute("data-primary") === "true" && img) {
        src = img.__rwPrimarySrc;
      }
      if (img && src) img.setAttribute("src", src);
      syncActionOverlay(wrap, tab);
    });
  });

  document.querySelectorAll(".card-tab-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var card = btn.closest(".test-card");
      if (!card) return;
      var targetId = btn.getAttribute("data-tab-target");
      if (!targetId) return;
      card.querySelectorAll(".card-tab-btn").forEach(function (b) {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      card.querySelectorAll(".card-tab-panel").forEach(function (panel) {
        if (panel.getAttribute("data-tab-panel") === targetId) {
          panel.classList.add("active");
          panel.removeAttribute("hidden");
        } else {
          panel.classList.remove("active");
          panel.setAttribute("hidden", "hidden");
        }
      });
    });
  });

  var modal = document.getElementById("zoom-modal");
  var modalStage = document.getElementById("zoom-stage");
  var modalCaption = document.getElementById("zoom-caption");
  var modalClose = document.getElementById("zoom-close");

  function closeModal() {
    if (!modal) return;
    modal.classList.remove("open");
    if (modalStage) {
      while (modalStage.firstChild) modalStage.removeChild(modalStage.firstChild);
    }
  }

  document.querySelectorAll(".shot-stage").forEach(function (stage) {
    stage.addEventListener("click", function () {
      if (!modal || !modalStage) return;
      while (modalStage.firstChild) modalStage.removeChild(modalStage.firstChild);
      var img = stage.querySelector("img");
      if (img) {
        var clonedImg = img.cloneNode(false);
        clonedImg.removeAttribute("loading");
        modalStage.appendChild(clonedImg);
      }
      var overlay = stage.querySelector("svg.action-overlay");
      if (overlay && overlay.style.display !== "none") {
        modalStage.appendChild(overlay.cloneNode(true));
      }
      if (modalCaption) {
        modalCaption.textContent = stage.getAttribute("data-zoom-caption") || "Screenshot";
      }
      modal.classList.add("open");
    });
  });

  if (modalClose) modalClose.addEventListener("click", closeModal);
  if (modal) {
    modal.addEventListener("click", function (e) {
      if (e.target === modal) closeModal();
    });
  }
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") closeModal();
  });
})();
