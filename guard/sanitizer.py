"""English/Czech security-mail policy. No NLP runtime or network calls."""

import re
import unicodedata
from dataclasses import dataclass
from email.utils import parseaddr
from urllib.parse import unquote, urlsplit

from .numbers import number_spans

REDACTED = "[redacted]"
WITHHELD_NOTE = "Content withheld by mail policy. Open the original directly in your mailbox."


def normalize(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")


def fold(text: str) -> str:
    # Keep offsets into normalized text for masking.
    return "".join(unicodedata.normalize("NFD", c)[0].lower()[0] for c in text)


RESET = re.compile(
    r"\b(?:(?:reset\w*|forgot\w*|new|chang\w*|temporary|update|set) (?:\w+ ){0,3}password|"
    r"password (?:reset|chang\w*|recovery|update|expired)|"
    r"(?:obnov|zapomen|zapomnel|zabudnut|zmen|nastav|reset|nov|docasn)\w* (?:\w+ ){0,3}hesl)"
)
LINK = re.compile(
    r"\b(?:magic link|(?:verification|activation|authentication|sign[ -]?in|log[ -]?in) link|"
    r"link (?:to|for) (?:sign|log)[ -]?in|(?:sign|log)[ -]?in to (?:your |this )?account|"
    r"(?:click|tap|press|use) (?:\w+ ){0,5}to (?:sign|log)[ -]?in|"
    r"(?:verify|activate|confirm) (?:\w+ ){0,2}(?:e-?mail|account|identity|device|registration|sign[ -]?in|login)|"
    r"prihlasovac\w* odkaz|odkaz\w* (?:pro|k|ke) prihlaseni|prihlas\w* se (?:\w+ ){0,2}(?:kliknutim|odkazem|pomoci odkazu|tlacitkem)|"
    r"(?:over|potvr|aktiv)\w* (?:\w+ ){0,2}(?:e-?mail|uct|totoznost|identit|zarizeni|registrac|prihlaseni))"
)
RECOVERY = re.compile(
    r"\b(?:account recovery|recover (?:your )?account|recovery (?:code|key|e-?mail|phone)|backup codes?|"
    r"obnov\w* (?:pristupu|uctu)|zalozn\w* kod)"
)
AUTH = re.compile(
    r"\b(?:(?:log[ -]?in|sign[ -]?in|authentication|verification|prihlasovac\w*|overovac\w*) (?:pin|heslo|password)|"
    r"(?:pin|heslo|password) (?:pro|k|ke|na|for|to) (?:prihlaseni|overeni|log[ -]?in|sign[ -]?in|verification)|"
    r"(?:verification|verify|security|log[ -]?in|sign[ -]?in|device|pairing|activation|authentication|"
    r"account|2fa|mfa) code|one[ -]?time (?:code|password|passcode|pin|key)|otp\b|passcode|"
    r"enter (?:this|the|the following) code|devicelogin|microsoft\.com/link|google\.com/device|"
    r"(?:overovac|bezpecnostn|jednorazov|prihlasovac|potvrzovac|autorizac|aktivac|sms)\w* kod|"
    r"jednorazov\w* heslo|kod zarizeni|zadejte (?:tento |nasledujici )?kod|"
    r"kod (?:pro|k|ke|na) (?:prihlaseni|overeni|potvrzeni|obnoveni|aktivaci|zmenu|dokonceni|pristup|sparovani|autorizaci))"
)
ALERT = re.compile(
    r"\b(?:security (?:alert|notice|notification|warning|key|check|update|info|settings)|"
    r"(?:new|unusual|suspicious|unrecognized|unknown) (?:sign[ -]?in|log[ -]?in|device|activity|access)|"
    r"(?:log|sign)[ -]?in (?:attempt|activity|alert|request|requested|from)|"
    r"(?:review|approve|confirm) (?:\w+ ){0,2}(?:sign|log)[ -]?in|device (?:sign[ -]?in|login|pairing|activation)|"
    r"(?:your )?account (?:has been |was |is )?(?:blocked|locked|suspended|compromised|disabled|activated|deleted|created)|"
    r"account (?:activation|verification|confirmation|security)|authentication (?:request|required)|"
    r"(?:e-?mail address|account e-?mail|recovery phone) (?:has been |was )?changed|"
    r"(?:was|is) this you\b|did you (?:just )?(?:sign|log)|"
    r"two[ -]?(?:factor|step)|[2m]fa\b|passkey|bezpecnostn\w* (?:upozorneni|klic|vystrah|oznameni|kontrol)|"
    r"(?:nove|neobvykl\w*|podezrel\w*|neznam\w*) (?:prihlaseni|zarizeni|aktivit\w*|pristup\w*)|"
    r"pokus\w* o prihlaseni|oznamen\w* (?:\w+ ){0,3}prihlaseni|prihlaseni (?:od\b|do (?:aplikace|uctu))|"
    r"(?:blokov|zablokov|vytvoren|zrusen)\w* (?:\w+ ){0,2}uctu|"
    r"ucet (?:byl |je )?(?:zablokovan|uzamcen|zrusen|aktivovan)|dvou(?:fazov|faktor|krokov)\w*|sparov\w*)"
)
SUBJECT = re.compile(
    r"\b(?:verif(?:y|ication)|password|hesl[oaue]|heslem|prihlaseni|prihlasovac\w*|overovac\w*|"
    r"overeni (?:\w+ ){0,2}(?:adres\w*|udaj\w*)|(?:sign|log)[ -]?in)\b"
)
SENDER = re.compile(
    r"(?:^|[.+_-])(?:security|accountprotection|accountsecurity|verify|verification|otp|2fa|password|"
    r"passwordreset|signin|login|auth|authentication|bezpecnost|overeni)(?:[.+_-]|$)"
)
HOST = re.compile(r"^(?:accounts|accountprotection|login|signin|auth|sso|verify|verification|identity|id|2fa|otp|security|bezpecnost)$")
PROMO = re.compile(r"slev|vyprodej|\bsale\b|discount|promo|kupon|coupon|voucher|akcni|\d ?%|black friday")
ORDINARY = re.compile(
    r"objednav|\border|zasilk|balik|tracking|sledov|produkt|product|zbozi|\bitems?\b|postal|\bzip\b|\bpsc\b|"
    r"variabil|faktur|invoice|smlouv|contract|zakaznick|customer|clensk|member|rezervac|booking|reservation|"
    r"zdarma|free shipping|\bisbn|\bean\b|swift|iban|kod banky|bank code|country code|kod zeme|\bqr\b|"
    r"source code|zdrojov|html|\brfc\b|oauth|\bgrant"
)
VALUABLE = re.compile(r"darkov|gift|vyzvednut|pick[ -]?up|vydejn|box|locker|schrank")
SOFT = re.compile(
    r"\b(?:your (?:\w+ )?code|the code below|access code|confirmation code to|auth(?:entication|orization)? code|"
    r"use (?:this|the|the following) code|pouzijte (?:tento |nasledujici )?kod|vas kod|tvuj kod|nasledujici kod)\b"
)
CODE = re.compile(
    r"\b(?:kod\w*|codes?|pin|token|passcode|otp|(?:license|licence|product|activation) key|"
    r"(?:licencni|aktivacni|produktov\w*) klic\w*)\b"
)
CREDENTIAL = re.compile(r"\b(?:heslo|password|passwort|kennwort|passcode|pin)\s*(?:[:=]|\bis\b|\bje\b)\s*(\S+)")
FILE_CODE = re.compile(r"(?<![a-z])(?:pin|otp|token|passcode|heslo|password|code|kod)[_.-]+([a-z0-9_-]*\d[a-z0-9_-]*)")
CANDIDATE = re.compile(r"(?<![\w@/+])(?:\d{3}[ -]\d{3}(?:[ -]\d{3})?|\d{4}[ -]\d{4}|[\w]+(?:-[\w]+)*)(?![\w@/+])")
URL = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>"']+""")
SENSITIVE_PATH = re.compile(r"reset|verif|confirm|activat|log-?in|sign-?in|auth|magic|token|otp|password|passwd|recover|hesl|overeni|aktivac|prihlas|potvr|unsubscribe")
AUTH_LINK = re.compile(r"(?:^|[./?&=_-])(?:reset(?:password)?|magic[-_]?link|verify|recover|password-reset|activate|devicelogin|overeni|obnoveni-hesla)(?:[./?&=_-]|$)")


@dataclass(frozen=True)
class Verdict:
    withheld: bool
    category: str | None = None
    rule: str | None = None


def _code_spans(text: str, folded: str, promo: bool = False, pickup=None):
    for match in CREDENTIAL.finditer(folded):
        if pickup and pickup.explained(folded, match.start(1)):
            continue
        yield *match.span(1), True
    for match in FILE_CODE.finditer(folded):
        if not ORDINARY.search(folded[max(0, match.start() - 24):match.start()]) or not match[0].startswith(("code", "kod")):
            yield *match.span(1), False
    for pattern in (AUTH, SOFT, CODE):
        for match in pattern.finditer(folded):
            start, end = match.span()
            if pattern is CODE and pickup and pickup.explained(folded, end):
                continue
            if pattern is CODE and match[0] in ("kod", "code") and (
                    re.match(r" (?:zasilky|objednavky|sledovani|zbozi|produktu)\b", folded[end:end+20])
                    or re.search(r"\b(?:tracking|sledovaci|trasovaci)[ -]+$", folded[max(0, start-20):start])):
                continue
            for token in CANDIDATE.finditer(text, max(0, start - 45)):
                a, b = token.span()
                if a > end + 50:
                    break
                if b <= start:
                    if not re.fullmatch(r"[\s:-]*(?:(?:is|are|je|jsou)\s+)?", folded[b:start]):
                        continue
                elif a < end:
                    continue
                value = token[0].replace("-", "").replace(" ", "")
                if len(value) < 4 or not (any(c.isdigit() for c in value) or value.isupper() and len(value) >= 6):
                    continue
                left, right = min(a, start), max(end, b)
                before = re.split(r"[.!?\n]", folded[max(0, left - 60):left])[-1]
                after = re.split(r"[.!?\n]", folded[right:right + 60])[0]
                context = before + folded[left:right] + after
                ordinary = ORDINARY.search(before + folded[left:right]) or PROMO.search(context)
                direct = bool(re.fullmatch(r"\s*(?:is|je|:|=|-)\s*[:=]?\s*", folded[end:a]))
                if pattern is not AUTH and ordinary and not VALUABLE.search(context) and match[0] not in ("pin", "token", "otp"):
                    if a >= end:
                        break
                    continue
                strong = pattern is AUTH or (not promo and not ordinary and (pattern is SOFT or direct))
                while b < len(text) and text[b] not in " \t\r\n)]\"'":
                    b += 1
                yield a, b, strong
                if a >= end:
                    break


def _category(text: str, subject: bool, promo: bool, pickup=None) -> str | None:
    folded = fold(text)
    flat = " ".join(folded.split())
    if RESET.search(flat):
        return "password_reset"
    if RECOVERY.search(flat):
        return "account_recovery"
    if AUTH.search(flat):
        return "sign_in_code"
    if ALERT.search(flat) or (subject and SUBJECT.search(pickup.subject(flat) if pickup else flat)):
        return "security_alert"
    for match in LINK.finditer(flat):
        if not subject and re.search(r"\b(?:nikdy nebude\w*|will never) [^.!?]{0,50}$", flat[max(0, match.start()-75):match.start()]):
            continue
        return "sign_in_link"
    for url in URL.finditer(folded):
        value = unquote(url[0])
        if AUTH_LINK.search(value) or re.search(r"/(?:log-?in|sign-?in|auth)[/?#].*(?:token|code|key|ticket)=", value):
            return "sign_in_link"
    # Only the generic code heuristic can be disambiguated by parcel context.
    # Authentication, sender, link and administrator rules always see the original.
    if pickup and pickup.active:
        text = pickup.mask(text)
        folded = fold(text)
    if any(strong for _, _, strong in _code_spans(text, folded, promo, pickup)):
        return "sign_in_code"
    return None


def assess(*, sender: str = "", subject: str = "", text: str = "", deny: tuple[str, ...] = (), pickup=None) -> Verdict:
    try:
        sender, subject, text = map(normalize, (sender, subject, text))
        if deny and any(word in fold(field) for field in (sender, subject, text) for word in deny):
            return Verdict(True, "restricted", "policy")
        local, _, domain = parseaddr(sender)[1].lower().rpartition("@")
        if SENDER.search(local) or domain == "appleid.apple.com" or any(HOST.fullmatch(part) for part in domain.split(".")[:-2]):
            return Verdict(True, "security_sender", "sender")
        for field, value in (("subject", subject), ("body", text)):
            category = _category(value, field == "subject", field == "body" and bool(PROMO.search(fold(subject))), pickup)
            if category:
                return Verdict(True, category, field)
        if pickup and pickup.ambiguous:
            return Verdict(True, "pickup_credential", "body")
        return Verdict(False)
    except Exception:
        # Never release a message on a parsing or policy failure.
        return Verdict(True, "unprocessable", "policy")


def _clean_url(match: re.Match) -> str:
    url = match[0].rstrip(".,;:!)")
    suffix = match[0][len(url):]
    try:
        parts = urlsplit("//" + url if url.lower().startswith("www.") else url)
        host = parts.hostname
        if not host or "\\" in host or "%" in host:
            return REDACTED
        if ":" in host:
            host = f"[{host}]"
        if parts.port:
            host += f":{parts.port}"
    except ValueError:
        return REDACTED
    output = (parts.scheme + "://" if parts.scheme else "") + host
    sensitive = bool(SENSITIVE_PATH.search(host))
    for segment in parts.path.split("/")[1:]:
        opaque = len(segment) >= 16 and not re.fullmatch(r"[a-z]+(?:-[a-z]+)+(?:-\d{1,4})?", segment)
        hide = segment and (sensitive or opaque or "%" in segment or ";" in segment or "=" in segment)
        output += "/" + (REDACTED if hide else segment)
        sensitive |= bool(SENSITIVE_PATH.search(fold(unquote(segment))))
    return output + ("?" + REDACTED if parts.query or parts.fragment else "") + suffix


def redact(text: str, *, pickup=None) -> tuple[str, int]:
    text = normalize(text)
    folded = fold(text)
    spans = list(number_spans(text, folded))
    spans.extend((a, b) for a, b, _ in _code_spans(text, folded, pickup=pickup))
    # Merge before replacing; overlapping recognizers must never expose a suffix.
    merged: list[tuple[int, int]] = []
    for a, b in sorted(spans):
        if merged and a <= merged[-1][1]:
            merged[-1] = merged[-1][0], max(b, merged[-1][1])
        else:
            merged.append((a, b))
    pieces, last = [], 0
    for a, b in merged:
        pieces.extend((text[last:a], REDACTED))
        last = b
    pieces.append(text[last:])
    count = len(merged)

    def clean(match: re.Match) -> str:
        nonlocal count
        result = _clean_url(match)
        count += int(result != match[0])
        return result

    return URL.sub(clean, "".join(pieces)), count
