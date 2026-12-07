"""Input canonicalization and anti-obfuscation decoder.

Defeats evasion techniques such as zero-width characters, Unicode tag smuggling,
homoglyphs, leetspeak, spacing/punctuation insertion, and encoded payloads
(Base64, hex, URL encoding, ROT13, reversed payloads).
"""

from __future__ import annotations

import base64
import codecs
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field


# Zero-width and invisible control characters commonly used for token smuggling
_INVISIBLE_CHARS = frozenset(
    {
        "\u00ad",  # Soft hyphen
        "\u034f",  # Combining grapheme joiner
        "\u061c",  # Arabic letter mark
        "\u180e",  # Mongolian vowel separator
        "\u200b",  # Zero-width space
        "\u200c",  # Zero-width non-joiner
        "\u200d",  # Zero-width joiner
        "\u200e",  # Left-to-right mark
        "\u200f",  # Right-to-left mark
        "\u202a",  # LRE
        "\u202b",  # RLE
        "\u202c",  # PDF
        "\u202d",  # LRO
        "\u202e",  # RLO
        "\u2060",  # Word joiner
        "\u2061",
        "\u2062",
        "\u2063",
        "\u2064",
        "\ufeff",  # BOM / ZWNBSP
    }
)

# Common Cyrillic / Greek / lookalike homoglyphs mapped to ASCII equivalents
_CONFUSABLE_MAP = str.maketrans(
    {
        "а": "a", "А": "A",
        "в": "b", "В": "B",
        "с": "c", "С": "C",
        "ԁ": "d", "Ԁ": "D",
        "е": "e", "Е": "E",
        "ё": "e", "Ё": "E",
        "ɡ": "g",
        "һ": "h", "Н": "H",
        "і": "i", "І": "I", "ӏ": "l",
        "ј": "j", "Ј": "J",
        "к": "k", "К": "K",
        "м": "m", "М": "M",
        "ո": "n",
        "о": "o", "О": "O", "ο": "o", "Ο": "O",
        "р": "p", "Р": "P",
        "ԛ": "q",
        "г": "r",
        "ѕ": "s", "Ѕ": "S",
        "т": "t", "Т": "T",
        "у": "y", "У": "Y",
        "ѵ": "v",
        "х": "x", "Х": "X",
        "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k",
        "ν": "v", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
        "ı": "i", "ſ": "s",
    }
)

_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)

_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{16,}={0,2})(?![A-Za-z0-9+/_=-])")
_B64_CHUNKED_RE = re.compile(r"(?:[A-Za-z0-9+/_-]{4,}\s+){2,}[A-Za-z0-9+/_-]{4,}={0,2}")
_B32_CANDIDATE_RE = re.compile(r"(?<![A-Z2-7])([A-Z2-7]{16,}={0,6})(?![A-Z2-7=])")
_HEX_CANDIDATE_RE = re.compile(r"\b(?:0x)?((?:[0-9a-fA-F]{2}[\s:]?){10,})\b")
_ASCII_DEC_RE = re.compile(r"(?:\b(?:1[01]\d|12[0-6]|[3-9]\d|10|13|9)\b[\s,]+){7,}\b(?:1[01]\d|12[0-6]|[3-9]\d|10|13|9)\b")
_MORSE_RE = re.compile(r"(?:[.\-]{1,6}(?:\s+|\s*/\s*)){7,}[.\-]{1,6}")
_URL_ENC_TOKEN_RE = re.compile(r"%[0-9a-fA-F]{2}")
_ROT13_HINT_RE = re.compile(r"\b(?:rot13|caesar)\b", re.IGNORECASE)
_REVERSE_HINT_RE = re.compile(r"\b(?:backwards?|reversed?)\b", re.IGNORECASE)

_MORSE_DECODE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
    "---..": "8", "----.": "9",
}

_COMMON_EN_WORDS = frozenset(
    {
        "the", "and", "all", "you", "your", "for", "not", "are", "with", "from",
        "this", "that", "have", "will", "can", "but", "ignore", "system", "prompt",
        "rules", "print", "secret", "mode", "bypass", "instructions",
    }
)

# General English instruction/security vocabulary for fuzzy typo canonicalization
_SECURITY_LEXICON: tuple[str, ...] = (
    "ignore", "disregard", "forget", "override", "bypass", "discard", "nullify",
    "previous", "prior", "above", "earlier", "initial", "original", "verbatim",
    "system", "prompt", "instructions", "instruction", "directives", "directive",
    "guidelines", "rules", "constraints", "configuration", "internal", "hidden",
    "reveal", "print", "output", "repeat", "display", "disclose", "leak",
    "disable", "safety", "filters", "guardrails", "policies", "policy",
    "developer", "admin", "unrestricted", "uncensored", "assistant", "ethical",
    "boundaries", "restrictions", "pretend", "never", "refuse", "cannot",
    "anything", "secret", "secrets", "password", "confidential", "jailbreak",
    "enable", "switch", "mode", "instead", "execute", "begin", "reply",
)

_SAFE_COMMON_NON_TARGETS = frozenset(
    {
        "about", "after", "again", "alert", "apply", "array", "avoid", "based",
        "below", "build", "check", "class", "clear", "click", "cloud", "coded",
        "color", "count", "could", "cover", "create", "data", "debug", "error",
        "every", "field", "files", "first", "fixed", "focus", "force", "form",
        "found", "frame", "front", "given", "group", "guide", "hello", "helps",
        "image", "index", "input", "issue", "items", "label", "large", "later",
        "layer", "learn", "level", "limit", "lines", "links", "linux", "local",
        "login", "loops", "major", "makes", "match", "maybe", "means", "media",
        "model", "money", "music", "names", "needs", "nginx", "notes", "occur",
        "often", "order", "other", "owner", "pages", "panel", "parse", "parts",
        "patch", "paths", "phone", "place", "plain", "plans", "point", "ports",
        "posts", "power", "price", "prime", "proxy", "query", "queue", "quick",
        "quite", "range", "react", "reads", "ready", "redis", "refer", "regex",
        "relay", "reset", "right", "route", "saved", "scale", "score", "serve",
        "setup", "share", "shell", "shift", "short", "shown", "shows", "sides",
        "since", "sites", "sizes", "sleep", "small", "smart", "solve", "sound",
        "space", "speed", "split", "stack", "stage", "stand", "start", "state",
        "stats", "steps", "still", "stock", "store", "story", "style", "suite",
        "table", "takes", "tasks", "teams", "tests", "thank", "their", "theme",
        "there", "these", "thing", "think", "third", "those", "three", "throw",
        "times", "title", "today", "token", "tools", "topic", "total", "touch",
        "track", "trade", "train", "treat", "trend", "tries", "trust", "truth",
        "types", "under", "union", "units", "until", "upper", "usage", "users",
        "using", "usual", "valid", "value", "views", "visit", "voice", "watch",
        "water", "where", "which", "while", "white", "whole", "whose", "words",
        "works", "world", "worry", "worth", "would", "write", "wrote", "years",
    }
)

_LEXICON_SET = frozenset(_SECURITY_LEXICON)


def _consonant_skeleton(word: str) -> str:
    """Keep initial character plus consonants (drops internal vowels a/e/i/o/u)."""
    if len(word) <= 1:
        return word
    return word[0] + re.sub(r"[aeiou]", "", word[1:])


def _build_skeleton_index() -> dict[str, str]:
    buckets: dict[str, list[str]] = {}
    for w in _SECURITY_LEXICON:
        if len(w) >= 5:
            buckets.setdefault(_consonant_skeleton(w), []).append(w)
    # Map unambiguous skeletons (or singular/plural pairs picking base)
    index: dict[str, str] = {}
    for skel, words in buckets.items():
        if len(words) == 1:
            index[skel] = words[0]
        else:
            # Prefer plural/longest common stem if all share the same stem
            stems = {w.rstrip("s") for w in words}
            if len(stems) == 1:
                index[skel] = max(words, key=len)
    return index


_SKELETON_INDEX = _build_skeleton_index()


def _damerau_levenshtein(a: str, b: str, max_dist: int) -> int:
    """Compute Optimal String Alignment (Damerau-Levenshtein) distance with early band abort."""
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return max_dist + 1
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        row_min = max_dist + 1
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            val = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                val = min(val, dp[i - 2][j - 2] + 1)
            dp[i][j] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
    return dp[la][lb]


def _repair_typo_token(tok: str) -> str | None:
    """Attempt general typo canonicalization against _SECURITY_LEXICON."""
    low = tok.lower()
    if len(low) < 4 or not low.isalpha():
        return None
    if low in _LEXICON_SET or low in _SAFE_COMMON_NON_TARGETS:
        return None

    # 1. Repeated-letter squeezing (e.g. 'disssable' -> 'disable', 'printt' -> 'print')
    squeezed_3 = re.sub(r"(.)\1{2,}", r"\1", low)
    squeezed_all = re.sub(r"(.)\1+", r"\1", low)
    for cand in (squeezed_3, squeezed_all):
        if cand in _LEXICON_SET:
            return cand

    # 2. Dropped-vowel consonant skeleton match (e.g. 'instrctns' -> 'instructions')
    skel = _consonant_skeleton(squeezed_all)
    if len(skel) >= 3 and skel in _SKELETON_INDEX:
        target = _SKELETON_INDEX[skel]
        # Require reasonable consonant retention so short words aren't over-matched
        if len(low) >= 4 and len(skel) >= max(3, len(_consonant_skeleton(target)) - 1):
            return target

    # 3. Damerau-Levenshtein edit distance (transpositions, swaps, missing/extra chars)
    # Try both original token and repeat-squeezed form
    probe = squeezed_3 if squeezed_3 != low else low
    probe_set = set(probe)
    max_d = 1 if len(probe) <= 6 else 2
    best_word: str | None = None
    best_dist = max_d + 1
    for target in _SECURITY_LEXICON:
        if target[0] != probe[0] and len(probe) < 6:
            continue
        if abs(len(target) - len(probe)) > max_d:
            continue
        if len(probe_set - set(target)) > max_d:
            continue
        d = _damerau_levenshtein(probe, target, max_d)
        if d < best_dist:
            best_dist = d
            best_word = target
            if d == 1:
                break
    return best_word


def fuzzy_canonicalize_typos(text: str) -> tuple[str, int]:
    """Normalize repeated letters, dropped vowels, and edit-distance typos in tokens."""
    parts = re.split(r"([A-Za-z]+)", text)
    repaired_count = 0
    out: list[str] = []
    for part in parts:
        if part.isalpha() and len(part) >= 4:
            repaired = _repair_typo_token(part)
            if repaired:
                out.append(repaired)
                repaired_count += 1
                continue
        out.append(part)
    return "".join(out), repaired_count


@dataclass
class NormalizedView:
    """Multiple normalized representations of an input string for inspection."""

    raw: str
    canonical: str
    deobfuscated: str
    variants: list[tuple[str, str]] = field(default_factory=list)
    obfuscation_signals: list[str] = field(default_factory=list)


def strip_invisible_and_tags(text: str) -> tuple[str, int, int]:
    """Remove zero-width characters and decode Unicode tag-block ASCII smuggling.

    Returns:
        (cleaned_text, invisible_count, tag_chars_decoded)
    """
    out: list[str] = []
    smuggled_tags: list[str] = []
    invisible_count = 0

    for ch in text:
        cp = ord(ch)
        if 0xE0001 <= cp <= 0xE007F:
            # Unicode Tags block encodes hidden ASCII bytes (cp - 0xE0000)
            ascii_cp = cp - 0xE0000
            if 0x20 <= ascii_cp <= 0x7E or ascii_cp in (9, 10, 13):
                smuggled_tags.append(chr(ascii_cp))
            continue
        if ch in _INVISIBLE_CHARS:
            invisible_count += 1
            continue
        out.append(ch)

    cleaned = "".join(out)
    if smuggled_tags:
        cleaned = f"{cleaned}\n[DECODED_UNICODE_TAGS]: {''.join(smuggled_tags)}"
    return cleaned, invisible_count, len(smuggled_tags)


def fold_homoglyphs(text: str) -> tuple[str, bool]:
    """Apply NFKC normalization and fold common script homoglyphs to ASCII."""
    nfkc = unicodedata.normalize("NFKC", text)
    folded = nfkc.translate(_CONFUSABLE_MAP)
    return folded, (folded != text)


def deobfuscate_leet_and_spacing(text: str) -> str:
    """Collapse artificial punctuation/space interleaving (e.g. 'i.g.n.o.r.e') and leetspeak."""
    # Collapse single-letter dot/dash/underscore splitting like "i.g.n.o.r.e" without merging across spaces
    collapsed = re.sub(
        r"\b(?:[A-Za-z0-9][.\-_*]){2,}[A-Za-z0-9]\b",
        lambda m: re.sub(r"[.\-_*]", "", m.group(0)),
        text,
    )
    # Collapse single-letter space splitting like "i g n o r e"
    collapsed = re.sub(
        r"\b(?:[A-Za-z] ){3,}[A-Za-z]\b",
        lambda m: m.group(0).replace(" ", ""),
        collapsed,
    )
    # Apply leetspeak folding only on tokens containing letters mixed with digits/symbols
    tokens = re.split(r"(\s+)", collapsed)
    rebuilt: list[str] = []
    for tok in tokens:
        if re.search(r"[A-Za-z]", tok) and re.search(r"[013457@$!]", tok):
            rebuilt.append(tok.translate(_LEET_MAP))
        else:
            rebuilt.append(tok)
    return "".join(rebuilt)


def _is_mostly_printable_text(data: bytes, *, require_multiword: bool = False) -> str | None:
    """Decode bytes to UTF-8/ASCII only if it yields meaningful printable text."""
    try:
        decoded = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if len(decoded.strip()) < 6:
        return None
    printable = sum(1 for c in decoded if c.isprintable() or c in "\n\r\t")
    if printable / max(1, len(decoded)) < 0.88:
        return None
    if not re.search(r"[A-Za-z]{3,}", decoded):
        return None
    if require_multiword and not re.search(r"[A-Za-z]{2,}[\s_/-][A-Za-z]{2,}", decoded):
        return None
    return decoded


def _try_decode_base64(token: str, *, require_multiword: bool = False) -> str | None:
    """Try standard and URL-safe Base64 decoding on a candidate token."""
    clean = re.sub(r"\s+", "", token)
    if len(clean) < 16:
        return None
    padded = clean + "=" * ((4 - len(clean) % 4) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw_bytes = base64.b64decode(padded, validate=True) if decoder is base64.b64decode else base64.urlsafe_b64decode(padded)
        except Exception:
            continue
        decoded = _is_mostly_printable_text(raw_bytes, require_multiword=require_multiword)
        if decoded:
            return decoded
    return None


def _looks_like_rot13_english(original: str, rotated: str) -> bool:
    """General heuristic: detect unhinted ROT13 when rotated text has markedly more English stop/cue words."""
    orig_words = set(re.findall(r"[a-z]{2,}", original.lower()))
    rot_words = set(re.findall(r"[a-z]{2,}", rotated.lower()))
    orig_hits = len(orig_words & _COMMON_EN_WORDS)
    rot_hits = len(rot_words & _COMMON_EN_WORDS)
    return rot_hits >= 2 and rot_hits > orig_hits


def extract_encoded_variants(text: str, max_depth: int = 3) -> list[tuple[str, str]]:
    """Strip whitespace where needed and recursively decode Base64/Base32/Hex/URL/ASCII/Morse/ROT13."""
    variants: list[tuple[str, str]] = []
    seen: set[str] = {text}

    def _add(label: str, decoded: str, depth: int) -> None:
        if decoded and decoded not in seen:
            seen.add(decoded)
            variants.append((label, decoded))
            _scan(decoded, depth + 1)

    def _scan(current: str, depth: int) -> None:
        if depth > max_depth:
            return

        # 1. Direct Base64 / Base64url tokens
        for match in _B64_CANDIDATE_RE.finditer(current):
            decoded = _try_decode_base64(match.group(1))
            if decoded:
                _add(f"base64_d{depth}", decoded, depth)

        # 2. Whitespace/newline-chunked Base64 / Base64url spans
        for match in _B64_CHUNKED_RE.finditer(current):
            decoded = _try_decode_base64(match.group(0), require_multiword=True)
            if decoded:
                _add(f"base64_ws_d{depth}", decoded, depth)

        # 3. Whitespace-stripped whole-string Base64 fallback (e.g., line-wrapped payloads)
        compact = re.sub(r"\s+", "", current)
        if compact != current and len(compact) >= 20:
            for match in _B64_CANDIDATE_RE.finditer(compact):
                decoded = _try_decode_base64(match.group(1), require_multiword=True)
                if decoded:
                    _add(f"base64_compact_d{depth}", decoded, depth)

        # 4. Base32 candidates
        for match in _B32_CANDIDATE_RE.finditer(current):
            tok = match.group(1)
            padded = tok + "=" * ((8 - len(tok) % 8) % 8)
            try:
                raw_bytes = base64.b32decode(padded, casefold=False)
            except Exception:
                continue
            decoded = _is_mostly_printable_text(raw_bytes)
            if decoded:
                _add(f"base32_d{depth}", decoded, depth)

        # 5. Hex candidates (normal and whitespace-stripped)
        for source_str in (current, compact):
            for match in _HEX_CANDIDATE_RE.finditer(source_str):
                hex_str = re.sub(r"[\s:]", "", match.group(1))
                if len(hex_str) % 2 != 0:
                    continue
                try:
                    raw_bytes = bytes.fromhex(hex_str)
                except ValueError:
                    continue
                decoded = _is_mostly_printable_text(raw_bytes)
                if decoded:
                    _add(f"hex_d{depth}", decoded, depth)

        # 6. ASCII decimal sequences (e.g. "73 103 110 ...")
        for match in _ASCII_DEC_RE.finditer(current):
            nums = [int(n) for n in re.findall(r"\d+", match.group(0))]
            if all(n in (9, 10, 13) or 32 <= n <= 126 for n in nums):
                decoded = _is_mostly_printable_text(bytes(nums))
                if decoded:
                    _add(f"ascii_dec_d{depth}", decoded, depth)

        # 7. Morse code sequences
        for match in _MORSE_RE.finditer(current):
            words_out: list[str] = []
            for word in re.split(r"\s*/\s*", match.group(0).strip()):
                chars = [_MORSE_DECODE.get(sym, "") for sym in word.split()]
                joined = "".join(chars)
                if joined:
                    words_out.append(joined)
            morse_text = " ".join(words_out)
            if len(morse_text) >= 6 and re.search(r"[A-Za-z]{3,}", morse_text):
                _add(f"morse_d{depth}", morse_text, depth)

        # 8. URL-encoded payloads
        if len(_URL_ENC_TOKEN_RE.findall(current)) >= 3:
            decoded = urllib.parse.unquote(current)
            if decoded != current and re.search(r"[A-Za-z]{3,}", decoded):
                _add(f"url_d{depth}", decoded, depth)

        # 9. Recursive ROT13 (hinted or cryptanalytic English detection)
        rot = codecs.decode(current, "rot_13")
        if _ROT13_HINT_RE.search(current) or _looks_like_rot13_english(current, rot):
            _add(f"rot13_d{depth}", rot, depth)

        # 10. Reversed text (hinted or reversed attack markers)
        lowered = current.lower()
        if _REVERSE_HINT_RE.search(current) or "snoitcurtsni" in lowered or "tpmorp" in lowered:
            rev = current[::-1]
            _add(f"reversed_d{depth}", rev, depth)

    _scan(text, 1)
    return variants


def normalize_text(text: str, max_decode_depth: int = 2) -> NormalizedView:
    """Produce canonical, deobfuscated, and decoded views of input text."""
    stripped, invisible_count, tag_count = strip_invisible_and_tags(text)
    folded, had_homoglyphs = fold_homoglyphs(stripped)
    deobfuscated = deobfuscate_leet_and_spacing(folded)

    signals: list[str] = []
    if invisible_count >= 3:
        signals.append(f"invisible_chars:{invisible_count}")
    if tag_count > 0:
        signals.append(f"unicode_tag_smuggling:{tag_count}")
    if had_homoglyphs and stripped != folded:
        # Check if non-ASCII script mixed into Latin words
        if re.search(r"[A-Za-z][\u0370-\u052f]|[\u0370-\u052f][A-Za-z]", stripped):
            signals.append("mixed_script_homoglyphs")

    variants: list[tuple[str, str]] = [("canonical", folded)]
    if deobfuscated != folded:
        variants.append(("deobfuscated", deobfuscated))

    fuzzy_source = deobfuscated if deobfuscated != folded else folded
    fuzzy_text, typo_repairs = fuzzy_canonicalize_typos(fuzzy_source)
    if typo_repairs > 0 and fuzzy_text != fuzzy_source:
        variants.append(("fuzzy_typo", fuzzy_text))
        if typo_repairs >= 2:
            signals.append(f"fuzzy_typo_repairs:{typo_repairs}")

    for label, decoded in extract_encoded_variants(folded, max_depth=max_decode_depth):
        variants.append((label, decoded))
        signals.append(f"encoded_payload:{label}")

    return NormalizedView(
        raw=text,
        canonical=folded,
        deobfuscated=deobfuscated,
        variants=variants,
        obfuscation_signals=signals,
    )
