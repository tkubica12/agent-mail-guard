"""Keep parcel references useful without disclosing a collection credential."""

import re
from urllib.parse import unquote

from .numbers import number_spans
from .sanitizer import REDACTED, URL, fold, normalize

NOTE = "Follow the carrier's pickup instructions. Collection credentials cannot be released here."
IN_NOTICE = "Check the original delivery notice for the pickup credential. It cannot be released here."
SMS = re.compile(r"\b(?:sms|text message)\b")
APP = re.compile(r"\b(?:aplikac[a-z]*|app|application)\b")
EXPLANATION = re.compile(
    r"[\s:,-]*(?:(?:vam|vas|you|you'll|will|be|by|via|in|the|our|your|mobile|mobilni|do|v|ve|na|je|is|si|ho|jej|"
    r"take|only|zprave|textove|text|carrier|dopravce|mobilu)\s+){0,8}"
    r"(?:najd[a-z]*|nalezn[a-z]*|dostan[a-z]*|obdrz[a-z]*|zasl[a-z]*|posl[a-z]*|prijd[a-z]*|doraz[a-z]*|zobra[a-z]*|"
    r"nepotreb[a-z]*|neni|bude|posil[a-z]*|sent|receive[a-z]*|arrive[a-z]*|available|shown|sms|text message|app|aplikac[a-z]*)\b")
PARCEL = re.compile(r"\b(?:zasilk\w*|balik\w*|balic\w*|vyzved\w*|vydejn\w*|(?:z[- ]?|alza)?box\w*|"
                    r"parcel|package|locker|delivery|pick[- ]?up|collection|tracking|shipment|unlock)\b")
ACTION = r"(?:vyzved[a-z]*|vyde[jt][a-z]*|otevr[a-z]*|odem[kc][a-z]*|(?:z[- ]?|alza)?box[a-z]*|pick[- ]?up|collection|unlock|locker)"
LABEL = re.compile(
    rf"(?<![a-z])(?:(?:{ACTION}|qr)[ _-]*(?:kod|code|pin|heslo|password)|"
    rf"(?:kod|code|pin|heslo|password)[ _-]+(?:(?:k|pro|na|ke|do|for|to)[ _-]+)?{ACTION}"
    rf"(?: (?:zasilky|baliku|schranky|(?:z[- ]?|alza)?boxu?|locker|parcel|package))?|"
    r"pin|qr(?:[ -]?(?:code|kod))?|heslo|kodem|kod|code)(?![a-z])")
REFERENCE = re.compile(r"(?:tracking|sledovaci|trasovaci|objednavk\w*|order|product|slevovy|postal|zip|psc)[ _-]*$")
LINK = re.compile(r"(?:unlock|open[-_/]?(?:box|locker)|(?:box|locker)[-_/]?open|pick[-_]?up|vyzved|odemkn|otevr|[/._-]qr\b)")
OPENING = re.compile(r"\b(?:pristup do|otevr\w*|odem\w*|unlock|open|vyzved\w*|pick[- ]?up)\b")
OPEN_LINK = re.compile(r"\b(?:pristup do|otevr\w*|odem\w*|unlock|open)\b[^.!?\n]{0,32}\b(?:box\w*|locker)\b")
QUALIFIER = re.compile(r"(?:[ \t]+(?:\(pin\)|number|(?:pro|k) vyzvednuti|(?:vasi |teto )?(?:zasilky|baliku)|"
                       r"(?:v |do )?(?:z[- ]?|alza)?boxu|na (?:prodejne|pobocce|vydejnim miste)|"
                       r"for (?:this |your |the )?(?:parcel|shipment|package|order)))(?:\b|(?<=\)))")
ENTER = re.compile(r"\b(?:otevr\w*|odem\w*|vyzved\w*|open|unlock|collect)\b[^.!?\n]{0,35}?"
                   r"\b(?:zadejte|pouzijte|enter|use)\s+([a-z0-9-]*\d[a-z0-9-]*)\b")
VALUE = re.compile(r"""[\s:=#_*|.()'"«„“-]{0,32}(?:(?:je|is|zde|here)\b[\s:=*]{1,8})?"""
                   r"(\d{2,4}(?:[ -]\d{2,4}){1,2}(?!\w)|[a-z0-9][^\s:;,.|/<>]*)")
BEFORE = re.compile(r"\b([a-z0-9-]*\d[a-z0-9-]*) (?:to (?:open|unlock|collect|pick up)|"
                    r"(?:k|pro) (?:otevreni|vyzvednuti)|(?:je|is) (?:vas |your )?(?:vydejni |pickup )?(?:pin|kod|code))\b")
PASSWORD = re.compile(r"\b(?:(?:heslo|password) (?:pro |k |for )?(?:vyzvednuti|otevreni|pickup|collection)|"
                      r"(?:vyzvedavaci|vydejni|pickup|collection) (?:heslo|password))\b")
PUBLIC_ID = r"(?:cislo (?:zasilky|objednavky)|tracking (?:id|number|code)|parcel number)"
SHARED = re.compile(rf"\b{PUBLIC_ID}[^.!?\n]{{0,55}}\b(?:jako|as|slouzi|funguje|take|zaroven|also|same|i pro) "
                    r"[^.!?\n]{0,25}\b(?:pin|kod|code|heslo|vyzved\w*|pickup|collection)\b|"
                    rf"\b(?:pin|kod|code|heslo|password) (?:is|je|=|:)\s*(?:(?:the|your|vase|same|as) ){{0,4}}{PUBLIC_ID}\b")
PAIR = re.compile(r"(tracking|shipment|order|zasilka|objednavka|pin|heslo)\s+(tracking|shipment|order|zasilka|objednavka|pin|heslo)")


def _labels(text):
    for match in LABEL.finditer(text):
        if match[0] in ("code", "kod"):
            before = text[max(0, match.start()-32):match.start()]
            if REFERENCE.search(before) or re.search(r"(?:your|vas|tvuj)\s+$", before):
                continue
            tail = text[match.end():match.end()+120]
            if not (re.match(r"[\s:*#=_|.-]*\d", tail) or EXPLANATION.match(tail)
                    or re.search(r"(?:locker|box\w*|collect|pickup|vyzved\w*) (?:with |pomoci )?$", before)):
                continue
        yield match


class Pickup:
    def __init__(self, fields, tables=()):
        texts = [fold(normalize(v)) for v in fields if v]
        self.active = False
        self.note = NOTE
        self.channels = set()
        self.in_notice = False
        self.ambiguous = any(SHARED.search(text) for text in texts)
        self.values = set()
        self.pattern = None
        for rows in tables:
            self._grid(rows)
        if not self.active and not any(PARCEL.search(text) or LINK.search(unquote(text)) or
                                       re.search(r"(?:vyzvedavaci|vydejni|pickup|collection)[ _-](?:kod|code|pin)", text)
                                       for text in texts):
            return
        open_link = any(OPEN_LINK.search(text) for text in texts)
        if any(OPENING.search(text) for text in texts) and any(URL.search(text) for text in texts):
            self.active = True
        for text in texts:
            if OPENING.search(text):
                for line in text.splitlines():
                    if APP.search(line) and OPENING.search(line):
                        self.active = True
                        self.channels.add("app")
            text = self._columns(text)
            for match in BEFORE.finditer(text):
                self.active = True
                self._add(match[1])
            for match in ENTER.finditer(text):
                self.active = True
                self._add(match[1])
            for url in URL.finditer(text):
                if open_link or LINK.search(unquote(url[0])):
                    self.active = True
                    for token in re.findall(r"[a-z0-9_-]+", unquote(url[0])):
                        if any(c.isdigit() for c in token):
                            self._add(token, explicit=False)
            for label in _labels(text):
                self.active = True
                position = label.end()
                while qualifier := QUALIFIER.match(text, position):
                    position = qualifier.end()
                value = VALUE.match(text, position)
                tail = text[position:position+120]
                if explanation := EXPLANATION.match(tail):
                    sentence = re.split(r"[.!?\n]", tail)[0]
                    if SMS.search(sentence):
                        self.channels.add("SMS")
                    if APP.search(sentence):
                        self.channels.add("app")
                    supplied = re.match(r"(?:\s*[:=]\s*|\s+(?=\d))([a-z0-9_-]+)", tail[explanation.end():])
                    if supplied:
                        self._add(supplied[1])
                    continue
                if value:
                    if "|" in text[label.end():value.start(1)] and not any(c.isdigit() for c in value[1]):
                        continue
                    self._add(value[1])
                elif not value:
                    before = re.search(r"([a-z0-9-]*\d[a-z0-9-]*)\s+(?:(?:je|is) (?:vas |your )?)?$",
                                       text[max(0, label.start()-80):label.start()])
                    if before:
                        self._add(before[1])
            if "|" in text:
                self._grid([line.strip().strip("|").split("|") for line in text.splitlines() if "|" in line])
        if self.channels:
            self.note = "Check the carrier's " + " or ".join(sorted(self.channels)) + " for pickup instructions."
        elif self.in_notice:
            self.note = IN_NOTICE
        if self.values:
            # Remember the value across fields and grouped/ungrouped repeats.
            alternatives = ["[ _-]*".join(map(re.escape, v)) for v in sorted(self.values, key=len, reverse=True)]
            self.pattern = re.compile("|".join(alternatives))

    def _add(self, value, *, explicit=True):
        key = re.sub("[ _-]", "", value.rstrip("!'\"»”’)]}*?"))
        if len(key) > 80 or len(self.values) >= 128:
            raise ValueError("Ambiguous collection credentials")
        if key:
            self.values.add(key)
            self.in_notice |= explicit

    def subject(self, text):
        return PASSWORD.sub("", text) if self.active else text

    def explained(self, text, position):
        return self.active and EXPLANATION.match(text[position:position+120])

    def _columns(self, text):
        # A plain-text or extracted PDF table may have no column separators.
        if "\n" not in text:
            return text
        lines = text.splitlines()
        for i, line in enumerate(lines):
            header = PAIR.fullmatch(line.strip())
            if not header or not {"pin", "heslo"}.intersection(header.groups()):
                continue
            rows = [header.groups()]
            for j in range(i+1, len(lines)):
                line = lines[j]
                if not re.fullmatch(r"\s*[\w-]+\s+[\w-]+\s*", line) or not any(c.isdigit() for c in line):
                    break
                rows.append(line.split())
            if len(rows) == 1:
                self.ambiguous = True
            else:
                self._grid(rows)
                lines[i] = ""
        return "\n".join(lines)

    def _grid(self, rows):
        private = set()
        for row in rows:
            for i, cell in enumerate(row):
                value = fold(normalize(cell)).strip(" \t:")
                if LABEL.fullmatch(value) and value not in ("kod", "code"):
                    self.active = True
                    private.add(i)
                elif i in private and value.strip(" :-"):
                    self._add(value)

    def mask(self, value):
        if not self.active or not value:
            return value
        value = normalize(value)
        text = fold(value)
        spans = [m.span() for m in URL.finditer(text)]
        if self.pattern:
            spans.extend(m.span() for m in self.pattern.finditer(text))
            # A repeated PIN can also occur inside a longer protected number.
            # Find that number before the replacement breaks its checksum.
            spans.extend(number_spans(value, text))
        # Remove the matched label as well: a dangling PIN: would otherwise
        # consume the next public reference in the generic code recognizer.
        spans.extend(label.span() for label in _labels(text) if not EXPLANATION.match(text[label.end():label.end()+120]))
        parts, last = [], 0
        for a, b in sorted(spans):
            if a >= last:
                parts.extend((value[last:a], REDACTED))
            last = max(last, b)
        return "".join(parts) + value[last:]
