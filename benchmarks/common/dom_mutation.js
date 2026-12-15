/**
 * Deterministic DOM Mutation Script for Benchmark Scenario S3 (UI Refactor Resilience).
 *
 * Designed to be injected via `page.add_init_script(path=...)` (or `context.add_init_script`)
 * before navigating to https://www.saucedemo.com/.
 *
 * Simulates a realistic frontend UI refactor:
 *   1. Renames all `id` attributes (except `#root`, which hosts the React mount).
 *   2. Replaces all `data-test` attributes with `data-ui-v2` (removing `data-test`).
 *   3. Renames `name` attributes on form controls.
 *   4. Prefixes CSS class names with `v2_` and clones matching stylesheet rules so
 *      visual styling/layout remains intact while original CSS class selectors break.
 *   5. Renames interactive button/submit labels, input placeholders, and sort option labels
 *      while preserving React synthetic event handlers, controlled input values, `<option>`
 *      values, prices, and confirmation text so the app remains 100% functional.
 *
 * Uses an initial pass + MutationObserver (with re-entrancy guard) so mutations persist
 * cleanly across React SPA route transitions and re-renders.
 */
(() => {
  "use strict";

  if (window.__RW_DOM_MUTATION_INSTALLED__) {
    return;
  }
  window.__RW_DOM_MUTATION_INSTALLED__ = true;

  const ID_PREFIX = "rw-v2-";
  const CLASS_PREFIX = "v2_";
  const NAME_PREFIX = "rw_field_";

  const TEXT_MAP = new Map([
    ["Add to cart", "Put in basket"],
    ["Remove", "Drop item"],
    ["Checkout", "Proceed to pay"],
    ["Continue Shopping", "Back to store"],
    ["Finish", "Complete order"],
    ["Back Home", "Return to catalog"],
    ["Cancel", "Abort"],
    ["Open Menu", "Toggle Navigation"],
    ["Close Menu", "Dismiss Navigation"],
  ]);

  const SUBMIT_VALUE_MAP = new Map([
    ["Login", "Sign in"],
    ["Continue", "Next step"],
  ]);

  const PLACEHOLDER_MAP = new Map([
    ["Username", "Account handle"],
    ["Password", "Secret passphrase"],
    ["First Name", "Given name"],
    ["Last Name", "Family name"],
    ["Zip/Postal Code", "Area code"],
  ]);

  const OPTION_TEXT_MAP = new Map([
    ["Name (A to Z)", "Title (A-Z)"],
    ["Name (Z to A)", "Title (Z-A)"],
    ["Price (low to high)", "Cheapest first"],
    ["Price (high to low)", "Most expensive first"],
  ]);

  // Preserve visual styling by cloning class/id selectors in loaded stylesheets
  // to also match the mutated `v2_` classes and `rw-v2-` IDs.
  let styleCloneInjected = false;
  function cloneStylesForMutatedSelectors() {
    if (styleCloneInjected || !document.head) {
      return;
    }
    const rewrittenRules = [];
    for (const sheet of Array.from(document.styleSheets || [])) {
      let rules;
      try {
        rules = sheet.cssRules;
      } catch (_err) {
        continue;
      }
      if (!rules) {
        continue;
      }
      for (const rule of Array.from(rules)) {
        if (rule.type === CSSRule.STYLE_RULE && rule.selectorText) {
          const origSel = rule.selectorText;
          // Rewrite `.foo` -> `.v2_foo` and `#bar` (except `#root`) -> `#rw-v2-bar`
          const mutatedSel = origSel
            .replace(/\.([a-zA-Z_-][a-zA-Z0-9_-]*)/g, (_m, cls) =>
              cls.startsWith(CLASS_PREFIX) ? `.${cls}` : `.${CLASS_PREFIX}${cls}`
            )
            .replace(/#([a-zA-Z_-][a-zA-Z0-9_-]*)/g, (_m, id) =>
              id === "root" || id.startsWith(ID_PREFIX) ? `#${id}` : `#${ID_PREFIX}${id}`
            );
          if (mutatedSel !== origSel) {
            rewrittenRules.push(`${mutatedSel} { ${rule.style.cssText} }`);
          }
        }
      }
    }
    if (rewrittenRules.length > 0) {
      const styleEl = document.createElement("style");
      styleEl.setAttribute("data-rw-mutation-styles", "true");
      styleEl.textContent = rewrittenRules.join("\n");
      document.head.appendChild(styleEl);
      styleCloneInjected = true;
    }
  }

  function mutateElement(el) {
    if (!el || el.nodeType !== Node.ELEMENT_NODE) {
      return;
    }
    const tag = el.tagName;
    if (tag === "STYLE" || tag === "SCRIPT" || tag === "META" || tag === "LINK") {
      return;
    }

    // 1. Mutate `id` (never touch `#root` so React root stays mounted)
    const idVal = el.getAttribute("id");
    if (idVal && idVal !== "root" && !idVal.startsWith(ID_PREFIX)) {
      el.setAttribute("id", `${ID_PREFIX}${idVal}`);
    }

    // 2. Replace `data-test` with `data-ui-v2`
    if (el.hasAttribute("data-test")) {
      const dt = el.getAttribute("data-test") || "";
      el.removeAttribute("data-test");
      el.setAttribute("data-ui-v2", `v2-${dt}`);
    }

    // 3. Mutate `name` on form controls
    if (tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA" || tag === "BUTTON") {
      const nameVal = el.getAttribute("name");
      if (nameVal && !nameVal.startsWith(NAME_PREFIX)) {
        el.setAttribute("name", `${NAME_PREFIX}${nameVal}`);
      }
    }

    // 4. Prefix CSS classes with `v2_`
    const clsAttr = el.getAttribute("class");
    if (clsAttr && clsAttr.trim()) {
      const tokens = clsAttr.trim().split(/\s+/);
      let changed = false;
      const nextTokens = tokens.map((tok) => {
        if (!tok || tok.startsWith(CLASS_PREFIX)) {
          return tok;
        }
        changed = true;
        return `${CLASS_PREFIX}${tok}`;
      });
      if (changed) {
        el.setAttribute("class", nextTokens.join(" "));
      }
    }

    // 5. Mutate submit input labels & placeholders (never touch user-typed text/password values)
    if (tag === "INPUT") {
      const inputType = (el.getAttribute("type") || "text").toLowerCase();
      if (inputType === "submit" || inputType === "button") {
        const mappedVal = SUBMIT_VALUE_MAP.get((el.value || "").trim());
        if (mappedVal && el.value !== mappedVal) {
          el.value = mappedVal;
          el.setAttribute("value", mappedVal);
        }
      }
      const ph = el.getAttribute("placeholder");
      if (ph && PLACEHOLDER_MAP.has(ph)) {
        el.setAttribute("placeholder", PLACEHOLDER_MAP.get(ph));
      }
    }

    // 6. Mutate button labels in-place on TEXT_NODE children only.
    // NEVER replace `el.textContent` on elements with child nodes (e.g. `<img/>` icons),
    // otherwise React's reconciler throws `NotFoundError: removeChild` on re-render.
    if (tag === "BUTTON") {
      for (let i = 0; i < el.childNodes.length; i += 1) {
        const child = el.childNodes[i];
        if (child.nodeType === Node.TEXT_NODE) {
          const trimmed = (child.nodeValue || "").trim();
          if (TEXT_MAP.has(trimmed)) {
            const replacement = TEXT_MAP.get(trimmed);
            if (child.nodeValue !== replacement) {
              child.nodeValue = replacement;
            }
          }
        }
      }
    }

    // 7. Mutate <select> <option> visible labels in-place (keep option.value intact for React onChange)
    if (tag === "OPTION") {
      for (let i = 0; i < el.childNodes.length; i += 1) {
        const child = el.childNodes[i];
        if (child.nodeType === Node.TEXT_NODE) {
          const trimmed = (child.nodeValue || "").trim();
          if (OPTION_TEXT_MAP.has(trimmed)) {
            const replacement = OPTION_TEXT_MAP.get(trimmed);
            if (child.nodeValue !== replacement) {
              child.nodeValue = replacement;
            }
          }
        }
      }
    }

    // 8. Also update active sort label span if SauceDemo renders it alongside <select>
    if (tag === "SPAN" && el.getAttribute("data-ui-v2") === "v2-active-option") {
      for (let i = 0; i < el.childNodes.length; i += 1) {
        const child = el.childNodes[i];
        if (child.nodeType === Node.TEXT_NODE) {
          const trimmed = (child.nodeValue || "").trim();
          if (OPTION_TEXT_MAP.has(trimmed)) {
            const replacement = OPTION_TEXT_MAP.get(trimmed);
            if (child.nodeValue !== replacement) {
              child.nodeValue = replacement;
            }
          }
        }
      }
    }
  }

  let mutating = false;

  function applyAllMutations(root) {
    if (mutating) {
      return;
    }
    mutating = true;
    try {
      cloneStylesForMutatedSelectors();
      const target = root || document.body;
      if (!target) {
        return;
      }
      if (target.nodeType === Node.ELEMENT_NODE) {
        mutateElement(target);
      }
      if (typeof target.querySelectorAll === "function") {
        const all = target.querySelectorAll("*");
        for (let i = 0; i < all.length; i += 1) {
          mutateElement(all[i]);
        }
      }
    } finally {
      mutating = false;
    }
  }

  function startObserver() {
    applyAllMutations(document.documentElement);
    const observer = new MutationObserver((mutations) => {
      if (mutating) {
        return;
      }
      mutating = true;
      try {
        cloneStylesForMutatedSelectors();
        for (const m of mutations) {
          if (m.type === "childList") {
            for (const node of m.addedNodes) {
              if (node.nodeType === Node.ELEMENT_NODE) {
                mutateElement(node);
                const descendants = node.querySelectorAll("*");
                for (let i = 0; i < descendants.length; i += 1) {
                  mutateElement(descendants[i]);
                }
              }
            }
          } else if (m.type === "attributes" && m.target && m.target.nodeType === Node.ELEMENT_NODE) {
            mutateElement(m.target);
          } else if (m.type === "characterData" && m.target && m.target.parentElement) {
            mutateElement(m.target.parentElement);
          }
        }
      } finally {
        mutating = false;
      }
    });

    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["id", "class", "data-test", "name", "placeholder", "value"],
      characterData: true,
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", startObserver, { once: true });
  } else {
    startObserver();
  }
  window.addEventListener("load", () => applyAllMutations(document.documentElement), { once: true });
})();
