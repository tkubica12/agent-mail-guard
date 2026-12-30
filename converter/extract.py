"""Single-use offline document reader. Input is one bounded file, never a path."""

import csv
import io
import json
import math
import re
import stat
import sys
import unicodedata
import zipfile

from defusedxml.ElementTree import fromstring

MIB = 1024 * 1024
MAX_FILE = 8 * MIB
MAX_CELLS = 10000
MAX_PAGES = 40
MAX_TEXT = 200000
MAX_OUTPUT = 1024 * 1024
WORD = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
SHEET = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
REL = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"


class Refused(Exception):
    pass


def require(test, reason="invalid"):
    if not test:
        raise Refused(reason)


class Budget:
    def __init__(self):
        self.bytes = 32 * MIB
        self.cells = MAX_CELLS
        self.chars = MAX_TEXT

    def text(self, value):
        self.chars -= len(value)
        require(self.chars >= 0, "limit")
        return value

    def cell(self, value):
        self.cells -= 1
        require(self.cells >= 0 and len(value) <= 8192, "limit")
        return self.text(value)

    def unpack(self, raw, office):
        require(raw.startswith(b"PK\x03\x04"))
        entries, names, parents = {}, set(), set()
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            require(len(archive.infolist()) <= (256 if office else 32), "limit")
            for info in archive.infolist():
                name = info.orig_filename
                path = unicodedata.normalize("NFKC", name).casefold().removesuffix("/")
                parts = path.split("/")
                require(name == info.filename and len(name) <= 240 and len(parts) <= 12
                        and not re.search(r'[\\:\x00-\x1f\x7f]', path)
                        and (office and name == "_rels/.rels" or
                             all(part and part == part.strip(" .") for part in parts))
                        and not any(re.match(r"^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)", p) for p in parts)
                        and all(unicodedata.category(c) != "Cf" for c in path))
                dirs = {"/".join(parts[:i]) for i in range(1, len(parts))}
                require(path not in names and (info.is_dir() or path not in parents)
                        and not dirs.intersection(names - parents))
                names.add(path)
                parents.update(dirs)
                require(stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFDIR if info.is_dir() else stat.S_IFREG))
                require(not info.flag_bits & 1, "encrypted")
                require(info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED), "unsupported")
                if info.is_dir():
                    require(not info.file_size)
                    parents.add(path)
                    continue
                cap = min(self.bytes, 16 * MIB if office else MAX_FILE)
                require(info.file_size <= cap and info.file_size <= max(65536, info.compress_size * 200), "limit")
                with archive.open(info) as src:
                    data = src.read(cap + 1)
                require(len(data) == info.file_size and len(data) <= cap)
                self.bytes -= len(data)
                entries[name] = data
        require(entries)
        return entries


def xml(data):
    return fromstring(data, forbid_dtd=True)


def _allowed_external_rel(kind, link):
    if kind != "docx" or link.get("TargetMode") != "External":
        return False
    rel_type = link.get("Type") or ""
    target = (link.get("Target") or "").strip()
    return (rel_type.endswith("/hyperlink")
            and bool(re.match(r"^(?:https?://|mailto:)", target, re.I))
            and not re.search(r"[\x00-\x1f\x7f]", target))


def office_parts(raw, kind, budget):
    files = budget.unpack(raw, True)
    main = "word/document.xml" if kind == "docx" else "xl/workbook.xml"
    types = xml(files["[Content_Types].xml"])
    subtype = "wordprocessingml.document" if kind == "docx" else "spreadsheetml.sheet"
    mime = "application/vnd.openxmlformats-officedocument." + subtype + ".main+xml"
    require(any(t.get("PartName") == "/" + main and t.get("ContentType") == mime for t in types))
    require(not any("macro" in t.get("ContentType", "").lower() for t in types), "unsupported")
    for name, data in files.items():
        lower = name.lower()
        require(lower.endswith((".xml", ".rels", ".png", ".jpeg", ".jpg", ".gif", ".emf", ".wmf"))
                and not data.startswith(b"PK\x03\x04") and not any(
            part in lower for part in ("vbaproject", "/activex/", "/embeddings/", "/externallinks/")), "unsupported")
        if lower.endswith(".rels"):
            for link in xml(data):
                mode = link.get("TargetMode", "Internal")
                target = link.get("Target", "")
                if mode == "Internal":
                    require(not re.search(r"^(?:\w+:|//)", target), "unsupported")
                else:
                    require(_allowed_external_rel(kind, link), "unsupported")
    return files, xml(files[main])


def _toggle_on(node, w):
    value = node.get(w + "val")
    return value is None or value.lower() not in ("0", "false", "off")


def _rpr_hidden(rpr, w):
    if rpr is None:
        return None
    hidden = None
    for tag in (w + "vanish", w + "webHidden", w + "specVanish"):
        node = rpr.find(tag)
        if node is not None:
            if _toggle_on(node, w):
                return True
            hidden = False
    return hidden


def _vanish_styles(styles, w):
    explicit, parents = {}, {}
    for style in styles.findall(w + "style"):
        style_id = style.get(w + "styleId")
        if not style_id:
            continue
        explicit[style_id] = _rpr_hidden(style.find(w + "rPr"), w)
        based = style.find(w + "basedOn")
        if based is not None and based.get(w + "val"):
            parents[style_id] = based.get(w + "val")

    def is_hidden(style_id, seen=None):
        state = explicit.get(style_id)
        if state is not None:
            return state
        parent = parents.get(style_id)
        if not parent:
            return False
        seen = set() if seen is None else seen
        if style_id in seen:
            return False
        seen.add(style_id)
        return is_hidden(parent, seen)

    default_hidden = _rpr_hidden(styles.find(f"{w}docDefaults/{w}rPrDefault/{w}rPr"), w) is True
    return {sid for sid in explicit if is_hidden(sid)}, default_hidden


def word(raw, budget):
    files, doc = office_parts(raw, "docx", budget)
    w = WORD
    require(doc.tag == w + "document")
    vanish_styles, default_hidden = _vanish_styles(xml(files["word/styles.xml"]), w) if "word/styles.xml" in files else (set(), False)

    def hidden_run(run):
        for node in run.iter():
            if node.tag in (w + "vanish", w + "webHidden", w + "specVanish") and _toggle_on(node, w):
                return True
        rstyle = run.find(w + "rPr/" + w + "rStyle")
        if rstyle is not None and rstyle.get(w + "val") in vanish_styles:
            return True
        return False

    def paragraph(node):
        pstyle = node.find(w + "pPr/" + w + "pStyle")
        if default_hidden or (pstyle is not None and pstyle.get(w + "val") in vanish_styles):
            return ""
        parts = []

        def collect(run):
            if hidden_run(run):
                return
            for child in run:
                if child.tag == w + "t":
                    parts.append(child.text or "")
                elif child.tag in (w + "tab", w + "br", w + "cr"):
                    parts.append(" ")

        for child in node:
            if child.tag == w + "r":
                collect(child)
            elif child.tag == w + "hyperlink":
                for sub in child:
                    if sub.tag == w + "r":
                        collect(sub)
        return "".join(parts).strip()

    blocks = []
    for node in doc.find(w+"body"):
        if node.tag == w+"p":
            text = paragraph(node)
            if text:
                style = node.find(w+"pPr/"+w+"pStyle")
                heading = re.fullmatch(r"heading([1-6])", style.get(w+"val", "").lower()) if style is not None else None
                blocks.append(["h"+heading[1] if heading else "p", budget.text(text)])
        elif node.tag == w+"tbl":
            rows = []
            for row in node.findall(w+"tr"):
                if row.find(w+"trPr/"+w+"hidden") is not None:
                    continue
                rows.append([budget.cell(" ".join(paragraph(p) for p in cell.findall(w+"p")))
                             for cell in row.findall(w+"tc")])
            if rows:
                blocks.append(["table", rows])
        require(len(blocks) <= 2000, "limit")
    return blocks


def address(ref):
    match = re.fullmatch(r"([A-Z]{1,3})([1-9]\d{0,6})", ref)
    require(match)
    col = 0
    for c in match[1]:
        col = col * 26 + ord(c) - 64
    row = int(match[2])
    require(row <= 1048576 and col <= 16384)
    return row, col


def workbook(raw, budget):
    files, book = office_parts(raw, "xlsx", budget)
    x = SHEET
    require(book.tag == x+"workbook")
    links = {link.get("Id"): link.get("Target") for link in xml(files["xl/_rels/workbook.xml.rels"])}

    def rich(node):
        return "".join(t.text or "" for t in node.iter(x+"t"))

    strings = [rich(si) for si in xml(files["xl/sharedStrings.xml"])] if "xl/sharedStrings.xml" in files else []
    hidden_formats = set()
    if "xl/styles.xml" in files:
        styles = xml(files["xl/styles.xml"])
        invisible = {s.get("numFmtId") for s in styles.findall(x+"numFmts/"+x+"numFmt")
                     if s.get("formatCode", "").replace(" ", "") == ";;;"}
        hidden_formats = {str(i) for i, s in enumerate(styles.findall(x+"cellXfs/"+x+"xf"))
                          if s.get("numFmtId") in invisible}
    blocks = []
    sheets = book.findall(x+"sheets/"+x+"sheet")
    require(len(sheets) <= 16, "limit")
    scanned = 0
    for sheet in sheets:
        if sheet.get("state", "visible") != "visible":
            continue
        target = links[sheet.attrib[REL]]
        path = target[1:] if target.startswith("/") else "xl/" + target
        require(re.fullmatch(r"xl/worksheets/[\w.-]+\.xml", path))
        doc = xml(files[path])
        require(doc.tag == x+"worksheet")
        defaults = doc.find(x+"sheetFormatPr")
        require(defaults is None or defaults.get("zeroHeight", "0") in ("0", "false"), "unsupported")
        hidden = set()
        for col in doc.findall(x+"cols/"+x+"col"):
            if col.get("hidden", "0") not in ("0", "false") or float(col.get("width", "1")) <= 0:
                start, end = int(col.attrib["min"]), int(col.attrib["max"])
                require(1 <= start <= end <= 16384)
                hidden.update(range(start, end+1))
        cells, merges, regions = [], [], []
        for merge in doc.findall(x+"mergeCells/"+x+"mergeCell"):
            ref = merge.attrib["ref"]
            first, last = ref.split(":")
            top, left = address(first)
            bottom, right = address(last)
            require(top <= bottom and left <= right)
            regions.append((top, left, bottom, right))
            merges.append(ref)
            require(len(merges) <= 500, "limit")
        for row in doc.findall(x+"sheetData/"+x+"row"):
            entries = row.findall(x+"c")
            scanned += len(entries)
            require(scanned <= MAX_CELLS, "limit")
            if row.get("hidden", "0") not in ("0", "false") or float(row.get("ht", "1")) <= 0:
                continue
            for cell in entries:
                r, c = address(cell.attrib["r"])
                require(r == int(row.attrib["r"]))
                if c in hidden or cell.get("s", "0") in hidden_formats:
                    continue
                if any(t <= r <= b and l <= c <= right and (t, l) != (r, c) for t, l, b, right in regions):
                    continue
                value = cell.findtext(x+"v", "")
                if cell.get("t") == "inlineStr":
                    value = rich(cell)
                elif cell.get("t") == "s":
                    require(value.isdecimal())
                    value = strings[int(value)]
                if cell.find(x+"f") is not None:
                    value = "[cached] " + value if value else "[no cached result]"
                if value:
                    cells.append([r, c, budget.cell(value)])
        if cells:
            blocks.append(["sheet", budget.text(sheet.attrib["name"]), cells, merges])
    return blocks


def separated(raw, budget):
    text = raw.decode("utf-8-sig")
    require(not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", text))
    require(not re.match(r"\s*(?:<|%PDF-|PK\x03|(?:From|Subject|MIME-Version):)", text, re.I))
    delim = csv.Sniffer().sniff(text[:8192], delimiters=",;\t").delimiter
    cells = []
    width = 0
    for i, row in enumerate(csv.reader(io.StringIO(text, newline=""), delimiter=delim, strict=True), 1):
        if not row:
            continue
        width = width or len(row)
        require(2 <= width == len(row))
        for j, value in enumerate(row, 1):
            if value.lstrip().startswith(("=", "@", "+", "-")) and not re.fullmatch(r"[+-]?\d+(?:[.,]\d+)?", value):
                value = "[formula omitted]"
            cells.append([i, j, budget.cell(value)])
    return [["sheet", "CSV", cells, []]] if cells else []


_OPEN_ACTION_ARITY = {
    "Fit": 0,
    "FitB": 0,
    "FitH": 1,
    "FitV": 1,
    "FitBH": 1,
    "FitBV": 1,
    "XYZ": 3,
    "FitR": 4,
}


def _is_passive_open_action(value):
    from pdfminer.pdftypes import resolve1
    from pdfminer.psparser import PSLiteral

    items = resolve1(value)
    if not isinstance(items, list) or len(items) < 2:
        return False
    page = resolve1(items[0])
    if not isinstance(page, dict) or "AA" in page:
        return False
    page_type = resolve1(page.get("Type"))
    if not isinstance(page_type, PSLiteral) or page_type.name != "Page":
        return False
    mode = resolve1(items[1])
    if not isinstance(mode, PSLiteral):
        return False
    expected = _OPEN_ACTION_ARITY.get(mode.name)
    if expected is None or len(items) - 2 != expected:
        return False
    for item in items[2:]:
        param = resolve1(item)
        if param is not None and not (type(param) in (int, float) and math.isfinite(param)):
            return False
    return True


def pdf(raw, budget):
    import pdfplumber
    from pdfminer.pdfinterp import PDFPageInterpreter
    from pdfminer.pdftypes import dict_value
    from pdfplumber.page import PDFPageAggregatorWithMarkedContent

    class VisibleText(PDFPageInterpreter):
        def __init__(self, rsrcmgr, device, *, skip_invisible=True):
            super().__init__(rsrcmgr, device)
            self.skip_invisible = skip_invisible
            self.saw_invisible = False

        def do_Tr(self, mode):
            require(type(mode) is int and 0 <= mode <= 7, "unsupported")
            super().do_Tr(mode)

        def do_TJ(self, seq):
            if self.textstate.render in (3, 7):
                self.saw_invisible = True
                if self.skip_invisible:
                    return
            super().do_TJ(seq)

    require(raw.startswith(b"%PDF-") and raw.rstrip().endswith(b"%%EOF"))
    blocks = []
    with pdfplumber.open(io.BytesIO(raw)) as doc:
        require(not doc.doc.encryption, "encrypted")
        require(not {"AA", "Collection", "AF", "EmbeddedFiles", "JavaScript"}.intersection(doc.doc.catalog),
                "unsupported")
        if "OpenAction" in doc.doc.catalog:
            require(_is_passive_open_action(doc.doc.catalog["OpenAction"]), "unsupported")
        require(not zipfile.is_zipfile(io.BytesIO(raw)), "unsupported")
        if "Names" in doc.doc.catalog:
            require(not {"EmbeddedFiles", "JavaScript"}.intersection(dict_value(doc.doc.catalog["Names"])), "unsupported")
        require(len(doc.pages) <= MAX_PAGES, "limit")
        for page in doc.pages:
            require("AA" not in page.page_obj.attrs, "unsupported")
            device = PDFPageAggregatorWithMarkedContent(doc.rsrcmgr, pageno=page.page_number)
            interpreter = VisibleText(doc.rsrcmgr, device, skip_invisible=True)
            interpreter.process_page(page.page_obj)
            page._layout = device.get_result()
            visible = page.filter(lambda obj: obj["object_type"] == "char" and obj["size"] > 0
                                  and obj["non_stroking_color"] not in ((1, 1, 1), (1,), 1)
                                  and 0 <= obj["x0"] < page.width and 0 <= obj["top"] < page.height)
            text = visible.extract_text().strip()
            if not text and interpreter.saw_invisible:
                # Pure OCR scan layer (no visible Tr=0/1/2/4/5/6 text on page); full guard screening still applies.
                page.flush_cache()
                ocr_device = PDFPageAggregatorWithMarkedContent(doc.rsrcmgr, pageno=page.page_number)
                VisibleText(doc.rsrcmgr, ocr_device, skip_invisible=False).process_page(page.page_obj)
                page._layout = ocr_device.get_result()
                ocr = page.filter(lambda obj: obj["object_type"] == "char" and obj["size"] > 0
                                  and 0 <= obj["x0"] < page.width and 0 <= obj["top"] < page.height)
                text = ocr.extract_text().strip()
            require(text and "(cid:" not in text, "no_text")
            blocks.append(["page", budget.text(text)])
            page.close()
    return blocks


READERS = {"pdf": pdf, "docx": word, "xlsx": workbook, "csv": separated}


def convert(raw, kind, member=-1):
    budget = Budget()
    require(0 < len(raw) <= MAX_FILE, "limit")
    result = {}
    if kind == "zip":
        files = budget.unpack(raw, False)
        require("[Content_Types].xml" not in files, "unsupported")
        members = []
        for name, data in files.items():
            ext = name.rpartition(".")[2].lower()
            supported = ext in READERS and not (data.startswith(b"PK") and ext not in ("docx", "xlsx"))
            members.append([name, len(data), ext if supported else "unsupported"])
        if member == -1:
            return dict(status="ok", members=members)
        require(0 <= member < len(members))
        name, size, kind = members[member]
        result["members"] = members
        raw = files[name]
    else:
        require(member == -1)
    require(kind in READERS, "unsupported")
    blocks = READERS[kind](raw, budget)
    require(blocks, "no_text")
    return dict(status="ok", blocks=blocks, **result)


def response(raw, kind, member=-1):
    try:
        data = json.dumps(convert(raw, kind, member), ensure_ascii=False, separators=(",", ":")).encode()
        require(len(data) <= MAX_OUTPUT, "limit")
        return data
    except Refused as exc:
        return json.dumps(dict(status=exc.args[0])).encode()
    except Exception:
        # Parser errors can contain mail content and must stay in this process.
        return b'{"status":"invalid"}'


if __name__ == "__main__":
    sys.stdout.buffer.write(response(sys.stdin.buffer.read(MAX_FILE + 1), sys.argv[1], int(sys.argv[2])))
