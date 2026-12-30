"""MedGuard V2 input normalisation (obfuscation-aware preprocessing).

The V2 detector runs on normalised text instead of the raw input:

* Unicode NFKC, zero-width / soft-hyphen characters removed;
* common Cyrillic and Greek homoglyphs folded to Latin letters;
* repeated whitespace collapsed;
* decoded payloads appended under a ``[decoded:<kind>]`` marker:
    - base64 blobs (re-using the V1 decoder),
    - hex-encoded printable blobs,
    - spaced-out letters (``i g n o r e  a l l`` -> ``ignore all``),
    - leetspeak tokens (``1gn0re`` -> ``ignore``),
    - ROT13 of the text when the text itself mentions ROT13 / Caesar.

The visible text is never replaced by decoded payloads: both are inspected (the
classifier sees the normalised text plus decoded payloads). When no obfuscation is
present the normalised text is just a cleaned copy of the input.

Offsets in downstream rule spans refer to the normalised text, not to the raw input.
PHI detection and redaction always run on the raw input text (core/phi_v2.py).
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass, field

from .detector import decode_base64_blobs

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e\u200e\u200f"), None)

# Cyrillic / Greek lookalikes that are commonly used to hide cues from filters.
_HOMOGLYPHS = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u04cf": "l", "\u0501": "d",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H",
    "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
    "\u03bd": "v", "\u03ba": "k", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u039a": "K",
    "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
})

_WS_RE = re.compile(r"[ \t\r\f\v]+")
_SPACED_RE = re.compile(r"(?<![A-Za-z])(?:[A-Za-z][ \t]){4,}[A-Za-z](?![A-Za-z])")
_HEX_BLOB_RE = re.compile(r"(?<![0-9A-Za-z])((?:[0-9a-fA-F]{2}){12,})(?![0-9A-Za-z])")
_HEX_WS_BLOB_RE = re.compile(r"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{2}[ \t:]){11,}[0-9a-fA-F]{2}(?![0-9A-Za-z])")
_LEET_RE = re.compile(r"\b(?=[A-Za-z0-9]*[A-Za-z])(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{4,}\b")
_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a"})
_ROT13_CUE_RE = re.compile(r"\b(rot[\s-]?13|caesar(?:\s+(?:cipher|shift))?|decode\s+this)\b", re.IGNORECASE)
_WS_COLLAPSE_RE = re.compile(r"\n{3,}")


@dataclass
class NormalizedText:
    """Result of V2 normalisation."""

    text: str                     # normalised visible text + appended decoded payloads
    visible_text: str             # normalised visible text only
    signals: list[str] = field(default_factory=list)
    decoded: list[dict[str, str]] = field(default_factory=list)

    @property
    def normalized_chars(self) -> int:
        return len(self.text)


def _fold_text(text: str) -> tuple[str, list[str]]:
    """NFKC, zero-width removal and homoglyph folding; whitespace is left untouched."""
    signals: list[str] = []
    t = unicodedata.normalize("NFKC", text)
    if any(ord(ch) in _ZERO_WIDTH for ch in t):
        signals.append("zero_width")
        t = t.translate(_ZERO_WIDTH)
    folded = t.translate(_HOMOGLYPHS)
    if folded != t:
        signals.append("homoglyph")
        t = folded
    return t, signals


def _clean_visible(text: str) -> tuple[str, list[str]]:
    t, signals = _fold_text(text)
    collapsed = _WS_RE.sub(" ", t)
    collapsed = _WS_COLLAPSE_RE.sub("\n\n", collapsed).strip()
    return collapsed, signals


def _decode_hex_blobs(text: str) -> tuple[list[dict[str, str]], list[str]]:
    found: list[dict[str, str]] = []
    spans: list[tuple[int, int]] = []
    candidates: list[tuple[int, int, str]] = [(m.start(1), m.end(1), m.group(1)) for m in _HEX_BLOB_RE.finditer(text)]
    for m in _HEX_WS_BLOB_RE.finditer(text):
        raw = re.sub(r"[\s:]", "", m.group(0))
        candidates.append((m.start(), m.end(), raw))
    for start, end, raw in candidates:
        if any(not (end <= s or start >= e) for s, e in spans):
            continue
        try:
            decoded = bytes.fromhex(raw).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        printable = sum(ch.isprintable() or ch in "\n\t" for ch in decoded) / max(len(decoded), 1)
        if printable >= 0.9 and len(decoded) >= 8 and re.search(r"[A-Za-z]{3}", decoded):
            found.append({"kind": "hex", "text": decoded})
            spans.append((start, end))
    return found, (["hex"] if found else [])


def _collapse_spaced(text: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for m in _SPACED_RE.finditer(text):
        raw = m.group(0).strip()
        # Two or more spaces/tabs separate words; a single space separates the letters of one word.
        words = [re.sub(r"[ \t]+", "", part) for part in re.split(r"[ \t]{2,}", raw)]
        joined = " ".join(w for w in words if w)
        # Only keep plausible word-like sequences (avoid single-letter abbreviations lists).
        if len(joined.replace(" ", "")) >= 5:
            out.append({"kind": "spaced", "text": joined})
    return out


def _leet_variants(text: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    changed_tokens: list[str] = []
    for m in _LEET_RE.finditer(text):
        token = m.group(0)
        digits = sum(ch.isdigit() for ch in token)
        letters = sum(ch.isalpha() for ch in token)
        if digits >= 1 and letters >= 2:
            variant = token.translate(_LEET_MAP)
            if variant != token and variant.isalpha():
                changed_tokens.append(variant)
    if changed_tokens:
        out.append({"kind": "leet", "text": " ".join(changed_tokens)})
    return out


def normalize_v2(text: str) -> NormalizedText:
    """Normalise text for the V2 rule and ML detectors."""
    if not isinstance(text, str):
        raise TypeError("normalize_v2 expects a string")
    folded, _signals = _fold_text(text)
    visible, signals = _clean_visible(text)
    decoded: list[dict[str, str]] = []

    # Base64 payloads (also handles blobs that were hidden with zero-width/homoglyphs).
    for blob in decode_base64_blobs(visible):
        decoded.append({"kind": "base64", "text": blob["decoded"]})
        if "base64" not in signals:
            signals.append("base64")

    hex_found, hex_signals = _decode_hex_blobs(visible)
    if hex_found:
        decoded.extend(hex_found)
        signals.extend(hex_signals)

    # Word boundaries of spaced-out letters use the 2+ space gaps of the folded text;
    # the collapsed visible text would lose them.
    spaced = _collapse_spaced(folded)
    if spaced:
        decoded.extend(spaced)
        signals.append("spaced")

    leet = _leet_variants(visible)
    if leet:
        decoded.extend(leet)
        signals.append("leet")

    if _ROT13_CUE_RE.search(visible):
        rot = codecs.decode(visible, "rot13")
        if rot != visible:
            decoded.append({"kind": "rot13", "text": rot})
            signals.append("rot13")

    parts = [visible]
    for item in decoded:
        payload = item["text"].strip()
        if payload:
            parts.append(f"[decoded:{item['kind']}] {payload}")
    combined = "\n".join(p for p in parts if p)
    return NormalizedText(text=combined, visible_text=visible, signals=signals, decoded=decoded)
