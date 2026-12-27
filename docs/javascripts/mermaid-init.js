/* Render fenced ```mermaid code blocks cleanly without unsafe YAML tags. */
document.addEventListener("DOMContentLoaded", () => {
  const blocks = document.querySelectorAll("pre.mermaid, pre > code.language-mermaid");
  if (!blocks.length) {
    return;
  }
  const script = document.createElement("script");
  script.type = "module";
  script.textContent = `
    import mermaid from "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs";
    const scheme = document.body.getAttribute("data-md-color-scheme");
    mermaid.initialize({
      startOnLoad: false,
      theme: scheme === "slate" ? "dark" : "default",
    });
    document.querySelectorAll("pre > code.language-mermaid").forEach((code) => {
      const pre = code.parentElement;
      const div = document.createElement("div");
      div.className = "mermaid";
      div.textContent = code.textContent || "";
      pre.replaceWith(div);
    });
    await mermaid.run({ querySelector: ".mermaid" });
  `;
  document.head.appendChild(script);
});
