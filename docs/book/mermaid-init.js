// Render ```mermaid fences. mdBook has no built-in support, so load Mermaid on demand.
(function () {
    const blocks = document.querySelectorAll("code.language-mermaid");
    if (!blocks.length) return;
    const script = document.createElement("script");
    script.src = "https://cdnjs.cloudflare.com/ajax/libs/mermaid/11.4.0/mermaid.min.js";
    script.onload = function () {
        const dark = ["coal", "navy", "ayu"].some(t => document.documentElement.classList.contains(t));
        blocks.forEach(function (code) {
            const div = document.createElement("div");
            div.className = "mermaid";
            div.textContent = code.textContent;
            code.parentElement.replaceWith(div);
        });
        window.mermaid.initialize({ startOnLoad: false, theme: dark ? "dark" : "neutral" });
        window.mermaid.run({ querySelector: ".mermaid" });
    };
    document.head.appendChild(script);
})();
