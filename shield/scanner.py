"""Find vaulted values in a message, however they were re-written.

Every string, key and number is a "leaf". We build views of the leaves (alone and
concatenated, decoded, normalised) in which each character remembers where it came
from, so a match can be cut out of the original message.

The base64 / hex / rot13 / percent view idea is adapted from olive's decode inspector.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Callable, Iterator

from shield.interfaces import FieldRef, Finding, VaultBackend

REMOVED = "[removed]"
LONG_VALUE = 6  # normalised length from which a value is matched as a substring
PARTIAL_DIGITS = 8
DECODE_DEPTH = 2

# Paths are reported and logged, so only these keys appear in them by name.
_SAFE_KEYS = {"run_id", "msg_id", "caller", "callee", "scope", "intent", "params", "fields",
              "text", "name", "class", "value", "destination", "depart", "nights", "amount_eur",
              "status", "notes"}

# Cyrillic and Greek lookalikes that NFKC does not fold.
_CONFUSABLES = str.maketrans("аеорсухѕіјԁһкмтοεαρνυικχ", "aeopcyxsijdhkmtoeapvuikx")

_WORDS = {"zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
          "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9"}
_DIGIT_WORD = re.compile(rf"(double|triple)?({'|'.join(_WORDS)}|(?<=double)\d|(?<=triple)\d)")

_B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_RUN = re.compile(r"(?:(?:0x|\\x)?[0-9a-fA-F]{2}[\s:,;-]{0,2}){4,}")
_PERCENT = re.compile(r"(?:%[0-9a-fA-F]{2})+")

Span = tuple[int, int, int]  # leaf id, start, end in the leaf's text


@dataclass(frozen=True)
class _Leaf:
    text: str
    path: str
    group: str  # dict key holding this value, "" for keys
    is_key: bool
    is_number: bool


@dataclass(frozen=True)
class _View:
    text: str
    spans: list[tuple[Span, ...]]  # one entry per character of text
    decoded: bool = False


@dataclass(frozen=True)
class _Needle:
    ref: FieldRef
    text: str
    kind: str = "exact"  # exact | partial
    digits_only: bool = False


@dataclass(frozen=True)
class _Hit:
    ref: FieldRef
    spans: tuple[Span, ...]
    kind: str


class Scanner:
    """FlowScanner over every value the vault knows, for all tasks."""

    def __init__(self, vault: VaultBackend) -> None:
        self._vault = vault

    def find(self, obj: Any) -> list[Finding]:
        leaves = _leaves(obj)
        return _findings(leaves, self._scan(leaves, lambda ref: False))

    def redact(
        self,
        obj: Any,
        allowed: Callable[[FieldRef], bool],
        replacement: Callable[[FieldRef], str],
    ) -> tuple[Any, list[Finding]]:
        findings: list[Finding] = []
        # Cutting text can join new fragments, so repeat; later rounds drop whole leaves.
        for attempt in range(4):
            leaves = _leaves(obj)
            hits = self._scan(leaves, allowed)
            if not hits:
                return obj, list(dict.fromkeys(findings))
            findings += _findings(leaves, hits)
            obj = _rewrite(obj, leaves, hits, replacement, whole=attempt >= 2)
        return REMOVED, list(dict.fromkeys(findings))

    def _scan(self, leaves: list[_Leaf], allowed: Callable[[FieldRef], bool]) -> list[_Hit]:
        long, short = _needles(list(self._vault.known_values()), allowed)
        if not long and not short:
            return []
        hits: dict[_Hit, None] = {}
        for i, leaf in enumerate(leaves):
            for view in _expand(_leaf_view(i, leaf)):
                hits.update(dict.fromkeys(_match_long(view, long)))
                if not leaf.is_number:
                    hits.update(dict.fromkeys(_match_short(view, short)))
        # A decoded run in a stream can also swallow neighbouring keys and strings, so a
        # decoded hit is ignored where the same value was already located more precisely.
        located = {(hit.ref, span[0]) for hit in hits for span in hit.spans}
        for stream in _streams(leaves):
            found = [hit for view in _expand(stream) for hit in _match_long(view, long)
                     if hit.kind != "decoded"
                     or not any((hit.ref, span[0]) in located for span in hit.spans)]
            hits.update(dict.fromkeys(found))
            located.update((hit.ref, span[0]) for hit in found for span in hit.spans)
        return list(hits)


# --- leaves -----------------------------------------------------------------

def _leaves(obj: Any) -> list[_Leaf]:
    out: list[_Leaf] = []

    def walk(node: Any, path: str, group: str) -> None:
        if isinstance(node, dict):
            for i, (key, child) in enumerate(node.items()):
                sub = f"{path}.{key if key in _SAFE_KEYS else f'#{i}'}"
                out.append(_Leaf(str(key), sub, "", True, False))
                walk(child, sub, str(key))
        elif isinstance(node, (list, tuple)):
            for i, child in enumerate(node):
                walk(child, f"{path}[{i}]", group)
        elif isinstance(node, str):
            out.append(_Leaf(node, path, group, False, False))
        elif isinstance(node, (int, float)) and not isinstance(node, bool):
            out.append(_Leaf(str(node), path, group, False, True))

    walk(obj, "$", "")
    return out


def _rewrite(obj: Any, leaves: list[_Leaf], hits: list[_Hit],
             replacement: Callable[[FieldRef], str], whole: bool) -> Any:
    """Copy of obj with every hit span replaced."""
    cuts: dict[int, list[tuple[int, int, FieldRef]]] = {}
    for hit in hits:
        for leaf, start, end in hit.spans:
            cuts.setdefault(leaf, []).append((start, end, hit.ref))
    new: dict[int, str] = {}
    for i, spans in cuts.items():
        spans.sort(key=lambda s: (s[0], -s[1]))
        if whole or leaves[i].is_number:
            new[i] = replacement(spans[0][2])
            continue
        merged = [list(spans[0])]
        for start, end, ref in spans[1:]:
            if start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end, ref])
        text = leaves[i].text
        for start, end, ref in reversed(merged):
            text = text[:start] + replacement(ref) + text[end:]
        new[i] = text

    index = iter(range(len(leaves)))  # same order as _leaves

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for key, child in node.items():
                key = new.get(next(index), key)
                while key in out:
                    key += "_"
                out[key] = walk(child)
            return out
        if isinstance(node, (list, tuple)):
            return [walk(child) for child in node]
        if isinstance(node, (str, int, float)) and not isinstance(node, bool):
            return new.get(next(index), node)
        return node

    return walk(obj)


def _findings(leaves: list[_Leaf], hits: list[_Hit]) -> list[Finding]:
    found = []
    for hit in hits:
        ids = {span[0] for span in hit.spans}
        path = leaves[next(iter(ids))].path if len(ids) == 1 else "$"
        found.append(Finding(hit.ref, path, hit.kind))
    return list(dict.fromkeys(found))


# --- views ------------------------------------------------------------------

def _leaf_view(i: int, leaf: _Leaf) -> _View:
    return _View(leaf.text, [((i, j, j + 1),) for j in range(len(leaf.text))])


def _streams(leaves: list[_Leaf]) -> Iterator[_View]:
    """Concatenations that catch a value split across several strings."""
    values = [i for i, leaf in enumerate(leaves) if not leaf.is_key]
    keys = [i for i, leaf in enumerate(leaves) if leaf.is_key]
    groups: dict[str, list[int]] = {}
    for i in values:
        groups.setdefault(leaves[i].group, []).append(i)
    seen = set()
    for ids in [values, keys, list(range(len(leaves))), *groups.values()]:
        if len(ids) < 2 or tuple(ids) in seen:
            continue
        seen.add(tuple(ids))
        views = [_leaf_view(i, leaves[i]) for i in ids]
        yield _View("".join(v.text for v in views), [s for v in views for s in v.spans])


def _cover(spans: list[tuple[Span, ...]]) -> tuple[Span, ...]:
    """The smallest range per leaf that holds all the given characters."""
    out: dict[int, tuple[int, int]] = {}
    for group in spans:
        for leaf, start, end in group:
            low, high = out.get(leaf, (start, end))
            out[leaf] = (min(low, start), max(high, end))
    return tuple((leaf, low, high) for leaf, (low, high) in out.items())


def _expand(view: _View) -> Iterator[_View]:
    """The view and everything it decodes to."""
    seen = {view.text}
    frontier = [view]
    yield view
    for _ in range(DECODE_DEPTH):
        found = []
        for current in frontier:
            for decoded in _decode(current):
                if decoded.text not in seen:
                    seen.add(decoded.text)
                    found.append(decoded)
                    yield decoded
        frontier = found


def _decode(view: _View) -> Iterator[_View]:
    text = view.text
    rotated = codecs.encode(text, "rot_13")
    if rotated != text:
        yield _View(rotated, view.spans, True)
    if _PERCENT.search(text):
        yield _percent(view)
    yield from _runs(view, _B64_RUN, _from_b64, offsets=4)
    packed = [(c, s) for c, s in zip(text, view.spans) if not c.isspace()]
    if len(packed) != len(text):  # base64 broken up by whitespace
        joined = _View("".join(c for c, _ in packed), [s for _, s in packed], view.decoded)
        yield from _runs(joined, _B64_RUN, _from_b64, offsets=4)
    yield from _runs(view, _HEX_RUN, _from_hex, offsets=2)


def _runs(view: _View, pattern: re.Pattern, decode: Callable[[str], str],
          offsets: int) -> Iterator[_View]:
    for match in pattern.finditer(view.text):
        cover = _cover(view.spans[match.start():match.end()])
        for offset in range(offsets):  # the run may start with unrelated characters
            out = decode(match.group()[offset:])
            if len(out) >= 3:
                yield _View(out, [cover] * len(out), True)


def _from_b64(run: str) -> str:
    body = run.rstrip("=").translate(str.maketrans("-_", "+/"))
    if len(body) % 4 == 1:
        body = body[:-1]
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4)).decode("utf-8", "ignore")
    except (binascii.Error, ValueError):
        return ""


def _from_hex(run: str) -> str:
    digits = re.sub(r"0x|\\x|[^0-9a-fA-F]", "", run)
    return bytes.fromhex(digits[: len(digits) // 2 * 2]).decode("utf-8", "ignore")


def _percent(view: _View) -> _View:
    chars: list[str] = []
    spans: list[tuple[Span, ...]] = []
    last = 0
    for match in _PERCENT.finditer(view.text):
        chars += view.text[last:match.start()]
        spans += view.spans[last:match.start()]
        out = bytes.fromhex(match.group().replace("%", "")).decode("utf-8", "ignore")
        chars += out
        spans += [_cover(view.spans[match.start():match.end()])] * len(out)
        last = match.end()
    chars += view.text[last:]
    spans += view.spans[last:]
    return _View("".join(chars), spans, True)


# --- normalisation ----------------------------------------------------------

@lru_cache(maxsize=4096)
def _fold(char: str) -> str:
    """Casefold, drop accents and width variants, map any digit to ASCII."""
    out = []
    for c in unicodedata.normalize("NFKD", char).casefold().translate(_CONFUSABLES):
        if unicodedata.category(c) == "Nd":
            out.append(str(unicodedata.digit(c)))
        elif not unicodedata.combining(c):
            out.append(c)
    return "".join(out)


def _folded(view: _View) -> _View:
    chars: list[str] = []
    spans: list[tuple[Span, ...]] = []
    for char, span in zip(view.text, view.spans):
        for c in _fold(char):
            chars.append(c)
            spans.append(span)
    return _View("".join(chars), spans, view.decoded)


def _keep(view: _View, wanted: Callable[[str], bool]) -> _View:
    pairs = [(c, s) for c, s in zip(view.text, view.spans) if wanted(c)]
    return _View("".join(c for c, _ in pairs), [s for _, s in pairs], view.decoded)


def _words_to_digits(view: _View) -> _View:
    chars: list[str] = []
    spans: list[tuple[Span, ...]] = []
    last = 0
    for match in _DIGIT_WORD.finditer(view.text):
        chars += view.text[last:match.start()]
        spans += view.spans[last:match.start()]
        digits = _WORDS.get(match[2], match[2]) * {"double": 2, "triple": 3, None: 1}[match[1]]
        chars += digits
        spans += [_cover(view.spans[match.start():match.end()])] * len(digits)
        last = match.end()
    chars += view.text[last:]
    spans += view.spans[last:]
    return _View("".join(chars), spans, view.decoded)


def _compact(value: str) -> str:
    return "".join(c for char in value for c in _fold(char) if c.isalnum())


# --- matching ---------------------------------------------------------------

def _needles(known: list[tuple[FieldRef, str]], allowed: Callable[[FieldRef], bool]):
    """What to search for: substring needles, and whole-token patterns for short values."""
    # A value the recipient may see is not a leak, even if another task holds it too.
    visible = {_compact(value) for ref, value in known if allowed(ref)}
    long: list[_Needle] = []
    short: list[tuple[FieldRef, re.Pattern]] = []
    for ref, value in known:
        text = _compact(value)
        if text in visible or allowed(ref):
            continue
        sensitive = ref.category in ("identity", "payment")
        number = _words_to_digits(_View(text, [()] * len(text))).text
        if sensitive and sum(c.isdigit() for c in number) * 2 > len(number):
            text = number  # a number that was typed as words
        if len(text) < LONG_VALUE:
            if sensitive and len(text) >= 3:
                short.append((ref, _short_pattern(ref, value)))
            continue
        long.append(_Needle(ref, text))
        if ref.name == "full_name":  # "COHEN/DANA", as on tickets
            parts = value.replace(",", " ").split()
            if len(parts) > 1:
                long.append(_Needle(ref, _compact("".join(parts[-1:] + parts[:-1]))))
        if ref.category == "payment":
            digits = "".join(c for c in number if c.isdigit())
            if len(digits) >= 12:
                long.append(_Needle(ref, digits, digits_only=True))
                long += [_Needle(ref, digits[i:i + PARTIAL_DIGITS], "partial", True)
                         for i in range(len(digits) - PARTIAL_DIGITS + 1)]
    return long, short


def _short_pattern(ref: FieldRef, value: str) -> re.Pattern:
    """A short value (an expiry, a tiny name) only counts as a whole token."""
    parts = re.findall(r"[^\W_]+", "".join(_fold(c) for c in value))
    body = r"[\W_]*".join(map(re.escape, parts))
    expiry = re.fullmatch(r"\D*(\d\d)\D+(?:20)?(\d\d)\D*|\D*(\d\d)(?:20)?(\d\d)\D*", value)
    if ref.name == "card_expiry" and expiry:
        month, year = expiry[1] or expiry[3], expiry[2] or expiry[4]
        body = rf"{month}[\W_]*(?:20)?{year}"
    # The digit guards keep "2027-12-29" from counting as expiry 12/29.
    return re.compile(rf"(?<![^\W_])(?<!\d[-/.]){body}(?![^\W_])(?![-/.]\d)")


def _match_long(view: _View, needles: list[_Needle]) -> Iterator[_Hit]:
    plain = _keep(_folded(view), str.isalnum)
    words = _words_to_digits(plain)
    digits = _keep(words, str.isdigit)
    for needle in needles:
        if needle.digits_only:
            targets = [digits]
        elif any(c.isdigit() for c in needle.text):
            targets = [plain, words]
        else:
            targets = [plain]
        for target in targets:
            start = target.text.find(needle.text)
            while start >= 0:
                spans = _cover(target.spans[start:start + len(needle.text)])
                kind = "decoded" if view.decoded else "split" if len(spans) > 1 else needle.kind
                yield _Hit(needle.ref, spans, kind)
                start = target.text.find(needle.text, start + 1)


def _match_short(view: _View, needles: list[tuple[FieldRef, re.Pattern]]) -> Iterator[_Hit]:
    if not needles:
        return
    folded = _folded(view)
    for ref, pattern in needles:
        for match in pattern.finditer(folded.text):
            spans = _cover(folded.spans[match.start():match.end()])
            yield _Hit(ref, spans, "decoded" if view.decoded else "exact")
