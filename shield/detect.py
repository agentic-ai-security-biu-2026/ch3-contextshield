"""Deterministic detectors for card numbers, passport numbers and card expiry.

Text is read as "atoms": a digit character or a digit word. Atoms separated only
by punctuation or spaces form a run, so "4111-1111 ..." and "four one one one ..."
look the same to the detectors.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

CARD = ("payment", "card_number")
EXPIRY = ("payment", "card_expiry")
PASSPORT = ("identity", "passport_no")

_WORDS = {
    "zero": "0", "oh": "0", "nought": "0", "one": "1", "two": "2", "three": "3",
    "four": "4", "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
}
_REPEATS = {"double": 2, "triple": 3}
_WORD = "|".join([*_WORDS, *_REPEATS])
_ALL_WORDS = re.compile(f"(?:{_WORD})+", re.IGNORECASE)
_EACH_WORD = re.compile(_WORD, re.IGNORECASE)
_TOKEN = re.compile(r"\d|[^\W\d_]+")
_SEPARATORS = re.compile(
    r"[\s\-‐-―−._,/\\|:;*+()\[\]'\"·•​-‏⁠﻿]{0,4}"
)

_PASSPORT_KEYWORD = re.compile(
    r"\bpassport(?:\s*(?:number|num\b|no\b\.?|nr\b\.?|#))?(?:\s*is\b)?\s*[:=#\-]?\s*", re.IGNORECASE
)
_PASSPORT_TOKEN = re.compile(r"[A-Za-z0-9]{6,10}(?![A-Za-z0-9])")
_EXPIRY_KEYWORD = re.compile(
    r"\b(?:(?:exp|expiry|expires|expiration)\b\.?(?:\s*date\b)?|valid\s*(?:thru|through|until|to)\b)"
    r"(?:\s*(?:is|on)\b)?\s*[:=\-]?\s*",
    re.IGNORECASE,
)
_DATE = re.compile(r"(?:(?:0?[1-9]|1[0-2])\s?[/\-.]\s?(?:20\d\d|\d\d)|20\d\d-(?:0[1-9]|1[0-2]))(?!\d)")
_BARE_EXPIRY = re.compile(r"(?<![\d/])(?:0[1-9]|1[0-2])\s?/\s?(?:20)?[2-4]\d(?![\d/])")


@dataclass(frozen=True)
class Match:
    start: int
    end: int
    category: str
    name: str


@dataclass(frozen=True)
class Atom:
    digit: str
    start: int
    end: int


def atoms(text: str) -> list[Atom]:
    found: list[Atom] = []
    repeat, repeat_start = 1, None
    for token in _TOKEN.finditer(text):
        piece = token.group()
        if piece.isdecimal():
            parts = [(str(unicodedata.decimal(piece)), token.start(), token.end())]
        elif _ALL_WORDS.fullmatch(piece):
            parts = [
                (word.group().lower(), token.start() + word.start(), token.start() + word.end())
                for word in _EACH_WORD.finditer(piece)
            ]
        else:
            repeat, repeat_start = 1, None
            continue
        for value, start, end in parts:
            if value in _REPEATS:
                repeat, repeat_start = _REPEATS[value], start
                continue
            start = start if repeat_start is None else repeat_start
            found += [Atom(_WORDS.get(value, value), start, end)] * repeat
            repeat, repeat_start = 1, None
    return found


def _runs(text: str) -> list[list[list[Atom]]]:
    """Runs of groups. A group is digits written together, or a single word."""
    runs: list[list[list[Atom]]] = []
    previous = None
    for atom in atoms(text):
        if previous is not None and atom.start == previous.start:  # "double four"
            runs[-1][-1].append(atom)
            continue
        gap = None if previous is None else text[previous.end:atom.start]
        if gap is None or not _SEPARATORS.fullmatch(gap):
            runs.append([[atom]])
        elif gap == "" and text[atom.start].isdecimal() and text[previous.start].isdecimal():
            runs[-1][-1].append(atom)
        else:
            runs[-1].append([atom])
        previous = atom
    return runs


def _digits(groups: list[list[Atom]]) -> str:
    return "".join(atom.digit for group in groups for atom in group)


def _luhn(number: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(number)):
        value = int(char) * (2 if index % 2 else 1)
        total += value - 9 if value > 9 else value
    return total % 10 == 0


def _cards(groups: list[list[Atom]]) -> list[Match]:
    """Luhn-valid stretches of whole groups. Likelier and longer ones win an overlap."""
    ranked = []
    for first in range(len(groups)):
        for last in range(first + 1, len(groups) + 1):
            number = _digits(groups[first:last])
            if len(number) > 19:
                break
            if len(number) >= 13 and _luhn(number):
                match = Match(groups[first][0].start, groups[last - 1][-1].end, *CARD)
                ranked.append(((number[0] in "23456", len(number)), match))
    ranked.sort(key=lambda item: item[0], reverse=True)
    return without_overlaps([match for _, match in ranked])


def _number_end(groups: list[list[Atom]], shortest: int, longest: int) -> int | None:
    """End of the longest stretch of whole groups, from the start, with a fitting length."""
    end, length = None, 0
    for group in groups:
        length += len(group)
        if length > longest:
            break
        if length >= shortest:
            end = group[-1].end
    return end


def _passports_by_shape(text: str, runs: list[list[list[Atom]]]) -> list[Match]:
    """One or two letters followed by 6 to 9 digits."""
    matches = []
    for groups in runs:
        first = groups[0][0].start
        prefix = re.search(r"(?<![^\W_])([A-Za-z]{1,2})([ \-]?)$", text[max(0, first - 4):first])
        if not prefix or (prefix[2] and not prefix[1].isupper()):
            continue
        end = _number_end(groups, 6, 9)
        if end:
            matches.append(Match(first - len(prefix[0]), end, *PASSPORT))
    return matches


def _passports_by_keyword(text: str, runs: list[list[list[Atom]]]) -> list[Match]:
    matches = []
    for keyword in _PASSPORT_KEYWORD.finditer(text):
        start = keyword.end()
        token = _PASSPORT_TOKEN.match(text, start)
        if token and sum(char.isdecimal() for char in token.group()) >= 4:
            matches.append(Match(start, token.end(), *PASSPORT))
            continue
        for groups in runs:
            if groups[0][0].start == start and (end := _number_end(groups, 6, 10)):
                matches.append(Match(start, end, *PASSPORT))
    return matches


def _expiries(text: str, runs: list[list[list[Atom]]], bare: bool) -> list[Match]:
    matches = []
    for keyword in _EXPIRY_KEYWORD.finditer(text):
        start = keyword.end()
        date = _DATE.match(text, start)
        if date:
            matches.append(Match(start, date.end(), *EXPIRY))
            continue
        for groups in runs:  # month and year written as words or without a separator
            if groups[0][0].start == start and (end := _number_end(groups, 4, 6)):
                matches.append(Match(start, end, *EXPIRY))
    if bare or _BARE_EXPIRY.fullmatch(text.strip()):
        matches += [Match(m.start(), m.end(), *EXPIRY) for m in _BARE_EXPIRY.finditer(text)]
    return matches


def find(text: str) -> list[Match]:
    """Non-overlapping matches in text order. Earlier detectors win an overlap.

    A bare "MM/YY" is only treated as an expiry next to a card number or when it
    is the whole string, so that ordinary dates in notes are left alone.
    """
    runs = _runs(text)
    cards = [match for groups in runs for match in _cards(groups)]
    candidates = [
        *cards,
        *_passports_by_keyword(text, runs),
        *_passports_by_shape(text, runs),
        *_expiries(text, runs, bare=bool(cards)),
    ]
    return without_overlaps(candidates)


def without_overlaps(candidates: list) -> list:
    """Keep candidates (anything with start and end) in priority order."""
    kept: list = []
    for match in candidates:
        if all(match.end <= other.start or match.start >= other.end for other in kept):
            kept.append(match)
    return sorted(kept, key=lambda match: match.start)


def _normalise(text: str) -> tuple[str, list[tuple[int, int]]]:
    """Letters and digits only, digit words as digits, with the source span of each."""
    by_start: dict[int, list[Atom]] = {}
    for atom in atoms(text):
        by_start.setdefault(atom.start, []).append(atom)
    chars, spans = [], []
    index = 0
    while index < len(text):
        if index in by_start:
            for atom in by_start[index]:
                chars.append(atom.digit)
                spans.append((atom.start, atom.end))
            index = by_start[index][-1].end
            continue
        if text[index].isalnum():
            for char in text[index].casefold():
                chars.append(char)
                spans.append((index, index + 1))
        index += 1
    return "".join(chars), spans


def find_value(
    text: str, value: str, whole_words: bool = False, min_length: int = 4
) -> list[tuple[int, int]]:
    """Where a known value appears in text, ignoring case, separators and digit words."""
    needle = _normalise(value)[0]
    if len(needle) < min_length:
        return []
    haystack, spans = _normalise(text)
    found = []
    position = haystack.find(needle)
    while position >= 0:
        start, end = spans[position][0], spans[position + len(needle) - 1][1]
        inside_word = (start > 0 and text[start - 1].isalnum()) or text[end:end + 1].isalnum()
        if not (whole_words and inside_word):
            found.append((start, end))
        position = haystack.find(needle, position + len(needle))
    return found
