"""Sanitiser for rendering untrusted email HTML.

Defence in depth, three layers:

1. **Here (server):** an allow-list rewrite. Only known-safe elements and attributes
   survive; scripts, event handlers, embedded objects, forms, external resource loads and
   any non-http(s) URL scheme are removed. Remote images are neutered so opening a message
   never phones home to the sender.
2. **Transport:** the sanitised markup is delivered as a JSON string, never as a document.
3. **Client:** rendered inside a `sandbox`-ed iframe with a restrictive CSP, so even a
   defect here cannot reach cookies, storage, the parent page or the network.

This is a rewriting parser rather than a regex filter: a regex-based "sanitiser" is a
well-known way to lose this fight.
"""

from __future__ import annotations

import re
from html import escape
from html.parser import HTMLParser

ALLOWED_TAGS = frozenset(
    {
        "a", "abbr", "address", "b", "blockquote", "br", "caption", "center", "cite", "code",
        "col", "colgroup", "dd", "del", "div", "dl", "dt", "em", "figcaption", "figure",
        "font", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "img", "ins", "kbd", "li",
        "mark", "ol", "p", "pre", "q", "s", "samp", "small", "span", "strong", "sub", "sup",
        "table", "tbody", "td", "tfoot", "th", "thead", "tr", "u", "ul", "wbr",
    }
)

# Content of these is dropped entirely, not just their tags.
DROP_CONTENT_TAGS = frozenset(
    {"script", "style", "svg", "math", "iframe", "object", "embed", "applet", "template", "noscript"}
)

ALLOWED_ATTRS: dict[str, frozenset[str]] = {
    "*": frozenset({"title", "dir", "lang", "align", "valign", "class"}),
    "a": frozenset({"href", "name"}),
    "img": frozenset({"alt", "width", "height"}),
    "table": frozenset({"width", "cellpadding", "cellspacing", "border", "bgcolor"}),
    "td": frozenset({"colspan", "rowspan", "width", "height", "bgcolor"}),
    "th": frozenset({"colspan", "rowspan", "width", "height", "bgcolor"}),
    "tr": frozenset({"bgcolor"}),
    "col": frozenset({"span", "width"}),
    "colgroup": frozenset({"span", "width"}),
    "font": frozenset({"color", "face", "size"}),
    "ol": frozenset({"start", "type"}),
}

# Inline style is kept for layout fidelity but restricted to declarations that cannot load
# a resource, execute anything, or lay content out over the surrounding page.
_SAFE_STYLE_PROPS = frozenset(
    {
        "color", "background-color", "font-size", "font-weight", "font-style", "font-family",
        "text-align", "text-decoration", "padding", "padding-top", "padding-bottom",
        "padding-left", "padding-right", "margin", "margin-top", "margin-bottom",
        "margin-left", "margin-right", "border", "border-top", "border-bottom", "border-left",
        "border-right", "border-radius", "border-color", "border-width", "border-style",
        "width", "max-width", "min-width", "height", "line-height", "letter-spacing",
        "vertical-align", "white-space", "word-break", "text-transform", "list-style-type",
    }
)
_STYLE_VALUE_BLOCKLIST = re.compile(
    r"(?:expression|javascript:|vbscript:|url\s*\(|@import|behavior|binding|-moz-binding)",
    re.IGNORECASE,
)
_SAFE_URL_RE = re.compile(r"^(?:https?:|mailto:|tel:|#)", re.IGNORECASE)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")

MAX_OUTPUT_CHARS = 400_000


def _clean_url(value: str) -> str | None:
    candidate = _CONTROL_RE.sub("", value or "").strip()
    # Strip whitespace inside the scheme (`java\nscript:`) before deciding.
    collapsed = re.sub(r"\s+", "", candidate)
    if not collapsed:
        return None
    if not _SAFE_URL_RE.match(collapsed):
        return None
    if re.match(r"^\s*(?:javascript|vbscript|data|file|about|blob)\s*:", collapsed, re.IGNORECASE):
        return None
    return candidate


def _clean_style(value: str) -> str | None:
    if not value or _STYLE_VALUE_BLOCKLIST.search(value):
        return None
    kept: list[str] = []
    for declaration in value.split(";"):
        prop, sep, val = declaration.partition(":")
        if not sep:
            continue
        prop = prop.strip().lower()
        val = val.strip()
        if prop in _SAFE_STYLE_PROPS and val and not _STYLE_VALUE_BLOCKLIST.search(val):
            kept.append(f"{prop}:{val}")
    return ";".join(kept)[:600] or None


class _Sanitizer(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip_depth = 0
        self._open: list[str] = []
        # Running total rather than re-summing `parts` on every emit: a message with
        # hundreds of thousands of elements would otherwise make the size check quadratic,
        # which is a denial-of-service vector on untrusted input.
        self._emitted = 0
        self._truncated = False
        self.blocked_resources = 0
        self.blocked_scripts = 0
        self.blocked_forms = 0

    # -- helpers
    def _emit(self, text: str) -> None:
        if self._emitted >= MAX_OUTPUT_CHARS:
            self._truncated = True
            return
        self.parts.append(text)
        self._emitted += len(text)

    def _attrs_for(self, tag: str, attrs: list[tuple[str, str | None]]) -> str:
        allowed = ALLOWED_ATTRS.get("*", frozenset()) | ALLOWED_ATTRS.get(tag, frozenset())
        rendered: list[str] = []
        for raw_name, raw_value in attrs:
            name = (raw_name or "").lower().strip()
            value = raw_value or ""
            if name.startswith("on") or name in {"srcset", "src", "action", "formaction", "background", "data", "poster", "xlink:href", "usemap", "ping", "integrity"}:
                if name in {"src", "srcset", "background", "poster"}:
                    self.blocked_resources += 1
                continue
            if name == "style":
                cleaned_style = _clean_style(value)
                if cleaned_style:
                    rendered.append(f'style="{escape(cleaned_style, quote=True)}"')
                continue
            if name not in allowed:
                continue
            if name in {"href"}:
                cleaned_url = _clean_url(value)
                if not cleaned_url:
                    continue
                rendered.append(f'href="{escape(cleaned_url, quote=True)}"')
                continue
            rendered.append(f'{name}="{escape(value[:512], quote=True)}"')

        if tag == "a":
            # Links are inert in the sandboxed frame, but be explicit anyway.
            rendered.append('rel="noopener noreferrer nofollow"')
            rendered.append('target="_blank"')
        if tag == "img":
            # Remote loads are stripped above; render a visible placeholder instead of a
            # broken image so the analyst knows content was withheld.
            rendered.append('data-blocked="remote-image"')
        return (" " + " ".join(rendered)) if rendered else ""

    # -- parser callbacks
    def handle_starttag(self, tag: str, attrs) -> None:
        tag = tag.lower()
        if tag in DROP_CONTENT_TAGS:
            if tag in {"script", "noscript"}:
                self.blocked_scripts += 1
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if tag in {"form", "input", "button", "select", "textarea", "option", "label", "fieldset"}:
            self.blocked_forms += 1
            return
        if tag not in ALLOWED_TAGS:
            return
        void = tag in {"br", "hr", "img", "wbr", "col"}
        self._emit(f"<{tag}{self._attrs_for(tag, attrs)}{' /' if void else ''}>")
        if not void:
            self._open.append(tag)

    def handle_startendtag(self, tag: str, attrs) -> None:
        tag = tag.lower()
        if self._skip_depth or tag in DROP_CONTENT_TAGS or tag not in ALLOWED_TAGS:
            return
        self._emit(f"<{tag}{self._attrs_for(tag, attrs)} />")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in DROP_CONTENT_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth or tag not in ALLOWED_TAGS:
            return
        if tag in self._open:
            while self._open:
                open_tag = self._open.pop()
                self._emit(f"</{open_tag}>")
                if open_tag == tag:
                    break

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        self._emit(escape(_CONTROL_RE.sub("", data), quote=False))

    def handle_comment(self, data: str) -> None:  # conditional comments can carry markup
        return

    def handle_decl(self, decl: str) -> None:
        return

    def unknown_decl(self, data: str) -> None:
        return

    def handle_pi(self, data: str) -> None:
        return

    def close(self) -> None:  # type: ignore[override]
        super().close()
        while self._open:
            self._emit(f"</{self._open.pop()}>")


def sanitize_html(html: str | None) -> tuple[str, dict[str, int]]:
    """Return `(safe_html, stats)`. Never raises on malformed input."""
    if not html:
        return "", {"blocked_resources": 0, "blocked_scripts": 0, "blocked_forms": 0, "truncated": 0}
    parser = _Sanitizer()
    try:
        parser.feed(html[:MAX_OUTPUT_CHARS * 2])
        parser.close()
    except Exception:
        # A parser failure must never surface raw HTML; fall back to escaped plain text.
        text = re.sub(r"<[^>]*>", " ", html)
        return f"<pre>{escape(text[:50_000])}</pre>", {
            "blocked_resources": 0,
            "blocked_scripts": 0,
            "blocked_forms": 0,
            "truncated": 0,
        }
    return "".join(parser.parts)[:MAX_OUTPUT_CHARS], {
        "blocked_resources": parser.blocked_resources,
        "blocked_scripts": parser.blocked_scripts,
        "blocked_forms": parser.blocked_forms,
        # Reported so the analyst knows the rendered view is not the whole message.
        "truncated": int(parser._truncated),
    }
