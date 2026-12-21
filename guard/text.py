"""Render text, not a sanitized DOM. No resource, stylesheet or link is fetched."""

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

from .sanitizer import fold, normalize

VOID = set("area base br col embed hr img input link meta param source track wbr".split())
IGNORE = set("head title script style template iframe object audio video canvas svg math form button select textarea noscript".split())
BLOCKS = set("address article dd div dl dt footer h1 h2 h3 h4 h5 h6 header hr li ol p pre section table tr ul".split())
INVISIBLE = re.compile(
    r"(?:^|;)(?:display:none|visibility:(?:hidden|collapse)|mso-hide:all|"
    r"(?:opacity|font-size|max-height|height):0(?:\.0+)?(?:px|pt|em|%)?|color:transparent)(?:!important)?(?:;|$)"
)


@dataclass
class Node:
    tag: str
    attrs: dict = field(default_factory=dict)
    children: list["Node | str"] = field(default_factory=list)


class _Document(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack = [Node("root")]
        self.analysis = []
        self.hidden = set()
        self.nodes = 0

    def handle_starttag(self, tag, attrs):
        self.nodes += 1
        if len(self.stack) > 80 or self.nodes > 100_000:
            raise ValueError("HTML complexity limit")
        node = Node(tag, dict(attrs))
        self.stack[-1].children.append(node)
        if tag not in VOID:
            self.stack.append(node)
        if tag == "a" and node.attrs.get("href"):
            self.analysis.append(node.attrs["href"])

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        self.stack[-1].children.append(data)
        if self.stack[-1].tag == "style":
            for block in data.lower().split("}"):
                selectors, separator, rules = block.partition("{")
                if separator and INVISIBLE.search(re.sub(r"\s+", "", rules)):
                    self.hidden.update(s.strip() for s in selectors.split(","))
        elif self.stack[-1].tag != "script":
            self.analysis.append(data)

    def visible(self, node):
        attrs = node.attrs
        style = re.sub(r"\s+", "", (attrs.get("style") or "").lower())
        classes = (attrs.get("class") or "").lower().split()
        selectors = {node.tag, "#" + (attrs.get("id") or "").lower(), *("." + s for s in classes)}
        return not (
            node.tag in IGNORE or "hidden" in attrs or "inert" in attrs
            or (attrs.get("aria-hidden") or "").lower() == "true" or INVISIBLE.search(style)
            or selectors & self.hidden or set(classes) & {"preheader", "hidden", "preview-text", "sr-only"}
        )

    def table(self, node):
        def header_text(cell):
            if isinstance(cell, str):
                return cell
            if cell.tag == "table" or not self.visible(cell):
                return ""
            return "".join(header_text(child) for child in cell.children)

        def rows(parent):
            for child in parent.children:
                if not isinstance(child, Node) or not self.visible(child):
                    continue
                if child.tag == "tr":
                    yield [c for c in child.children if isinstance(c, Node) and c.tag in ("td", "th") and self.visible(c)]
                elif child.tag in ("thead", "tbody", "tfoot"):
                    yield from rows(child)

        grid = list(rows(node))
        if (len(grid) < 2 or len(grid[0]) < 2 or any(len(row) != len(grid[0]) for row in grid)
                or any({"rowspan", "colspan"} & c.attrs.keys() for row in grid for c in row)):
            return None
        # Some parcel notices use layout cells for headers. Losing column
        # boundaries here would associate the PIN with the tracking column.
        if not any(c.tag == "th" for c in grid[0]) or node.attrs.get("role") in {"presentation", "none"}:
            if not any(re.search(r"\b(?:pin|heslo|vyzved\w*|pickup|locker|qr)\b", fold(header_text(c)))
                       for c in grid[0]):
                return None
        lines = []
        for row in grid:
            values = [" ".join(self.render(c).split()).replace("|", r"\|") for c in row]
            lines.append("| " + " | ".join(values) + " |")
        lines.insert(1, "|" + "---|" * len(grid[0]))
        captions = [self.render(child).strip() for child in node.children
                    if isinstance(child, Node) and child.tag == "caption"]
        return "\n\n" + "\n".join(captions + lines) + "\n\n"

    def render(self, node):
        if isinstance(node, str):
            return re.sub(r"\s+", " ", node)
        if not self.visible(node):
            return ""
        tag = node.tag
        if tag in ("br", "hr"):
            return "\n"
        if tag == "table":
            table = self.table(node)
            if table:
                return table
        children = [self.render(child) for child in node.children]
        if tag in ("ul", "ol"):
            lines = []
            for child, content in zip(node.children, children):
                if not content.strip():
                    continue
                marker = f"{len(lines) + 1}. " if tag == "ol" else "- "
                lines.append((marker if isinstance(child, Node) and child.tag == "li" else "") + content.strip())
            return "\n" + "\n".join(lines) + "\n"
        value = "".join(children)
        if tag == "blockquote" or "gmail_quote" in (node.attrs.get("class") or "").split():
            return "\n" + "\n".join("> " + s for s in value.strip().splitlines()) + "\n"
        if "gmail_signature" in (node.attrs.get("class") or "").split():
            return "\n--\n" + value.strip() + "\n"
        if tag == "p":
            return "\n\n" + value.strip() + "\n\n"
        if tag in BLOCKS:
            return "\n" + value.strip() + "\n"
        if tag in ("td", "th"):
            return " " + value.strip() + " "
        return value


def neutralize_markup(text: str) -> str:
    """Plain MIME parts can contain Markdown or tags too. Preserve contact addresses."""
    text = re.sub(r"!?\[([^\[\]\n]*)\]\([^()\n]*\)", r"\1", text)
    text = re.sub(r"(?m)^([ \t]*)\[([^\]\n]+)\]:[^\n]*", r"\1\2", text)
    text = re.sub(r"!\[([^\]\n]*)\]", r"\1", text)
    text = re.sub(r"(?i)<(?:img|source|embed|input|link)(?=\s|/?>)[^<>]*>", "", text)
    return re.sub(r"<(?=[!/?]|[A-Za-z][\w:-]*(?:\s|/?>))", "&lt;", text)


def html_text(html: str) -> tuple[str, list[str]]:
    parser = _Document()
    parser.feed(html)
    parser.close()
    lines = (" ".join(line.split()) for line in parser.render(parser.stack[0]).splitlines())
    markdown = normalize(re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip())
    # Escape sender-supplied Markdown links, reference definitions and raw tags.
    markdown = neutralize_markup(markdown)
    markdown = markdown.replace("\\", "\\\\").replace("[", r"\[").replace("<", "&lt;").replace("`", r"\`")
    return markdown, parser.analysis


def trim_thread(text: str, quotes: bool, signature: bool) -> str:
    if not quotes and not signature:
        return text
    kept = []
    for line in text.splitlines():
        if signature and line.strip() == "--":
            break
        if quotes:
            if re.fullmatch(r"(?i)\s*(?:On .+ wrote:|Dne .+ napsal[a]?:|-+ ?(?:original message|původní zpráva) ?-+)\s*", line):
                break
            if line.lstrip().startswith(">"):
                continue
        kept.append(line)
    return "\n".join(kept).strip()
