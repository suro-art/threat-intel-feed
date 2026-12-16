"""Match threat intel items against the user's tech stack (TECH_STACK secret).

The stack is private: it is read from the TECH_STACK environment variable, and
match results exist only in memory. Nothing here writes to disk or prints
stack contents. Format: see docs/tech-stack-template.txt.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
from dataclasses import dataclass, field


@dataclass
class Tech:
    vendor: str
    product: str            # may be "" -> vendor-only match
    keywords: list[re.Pattern] = field(default_factory=list)
    label: str = ""


@dataclass
class Stack:
    tech: list[Tech]
    pkgs: set[tuple[str, str]]   # (ecosystem lower, package lower)
    raw_lines: list[str]         # non-comment lines, for the AI prompt

    def __bool__(self) -> bool:
        return bool(self.tech or self.pkgs)

    def summary(self) -> str:
        """Counts only: safe to print in public CI logs."""
        vp = sum(1 for t in self.tech if t.vendor)
        return (f"{len(self.tech) + len(self.pkgs)} entries "
                f"({vp} vendor/product, {len(self.pkgs)} packages, {len(self.tech) - vp} free-form keyword lines)")


def _norm(s: str | None) -> str:
    return re.sub(r"[\s/]+", "_", (s or "").strip().lower())


def _kw(phrase: str) -> re.Pattern:
    return re.compile(r"(?<![\w-])" + re.escape(phrase.strip()) + r"(?![\w-])", re.IGNORECASE)


def _decode_b64(value: str) -> str:
    data = base64.b64decode("".join(value.split()), validate=False)
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or (len(data) > 1 and data[1:2] == b"\x00"):
        return data.decode("utf-16")  # e.g. PowerShell [Text.Encoding]::Unicode
    return data.decode("utf-8-sig", errors="replace")


def _source() -> str:
    """TECH_STACK (plain text) or TECH_INVENTORY_B64 (base64 of the same file)."""
    if os.environ.get("TECH_STACK", "").strip():
        return os.environ["TECH_STACK"]
    b64 = os.environ.get("TECH_INVENTORY_B64", "").strip()
    if b64:
        try:
            return _decode_b64(b64)
        except (binascii.Error, ValueError, UnicodeDecodeError):
            print("::warning::TECH_INVENTORY_B64 is not valid base64; stack filter disabled.")
    return ""


def load(text: str | None = None) -> Stack:
    text = _source() if text is None else text
    tech, pkgs, raw = [], set(), []
    for line in text.replace("\r", "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        raw.append(line)
        if line.lower().startswith("pkg:"):
            parts = [p.strip() for p in line[4:].split("|")]
            if len(parts) >= 2 and parts[0] and parts[1]:
                pkgs.add((parts[0].lower(), parts[1].lower()))
            continue
        if "|" not in line:
            # Free-form line (e.g. "FortiGate 7.2"): match it as a keyword phrase.
            if len(line) >= 3:
                tech.append(Tech("", "", [_kw(line)], line))
            continue
        parts = [p.strip() for p in line.split("|")]
        if not parts[0]:
            continue
        vendor = parts[0].lower()
        product = parts[1].lower() if len(parts) > 1 else ""
        kws = [k for k in (parts[2].split(",") if len(parts) > 2 else []) if len(k.strip()) >= 3]
        label = (kws[0].strip() if kws else f"{vendor} {product}".strip())
        tech.append(Tech(vendor, product, [_kw(k) for k in kws], label))
    return Stack(tech, pkgs, raw)


def _text_hits(stack: Stack, *texts: str | None) -> list[str]:
    blob = " ".join(t for t in texts if t)
    if not blob:
        return []
    return [t.label for t in stack.tech if any(k.search(blob) for k in t.keywords)]


def match(stack: Stack, item: dict) -> list[str]:
    """Return labels of stack entries the item matches (empty list = no match)."""
    if not stack:
        return []
    t = item.get("type")
    hits: list[str] = []

    if t == "cve":
        for cpe in item.get("cpes") or []:
            vendor, _, product = cpe.partition(":")
            for tech in stack.tech:
                if vendor == tech.vendor and (not tech.product or product.startswith(tech.product)):
                    hits.append(tech.label)
        if not hits:
            hits = _text_hits(stack, item.get("description"))

    elif t == "kev":
        kv, kp = _norm(item.get("vendor")), _norm(item.get("product"))
        for tech in stack.tech:
            if kv == tech.vendor and (not tech.product or not kp
                                      or kp.startswith(tech.product) or tech.product.startswith(kp)):
                hits.append(tech.label)
        if not hits:
            hits = _text_hits(stack, item.get("vendor"), item.get("product"), item.get("title"), item.get("description"))

    elif t == "osv":
        eco = (item.get("ecosystem") or "").lower()
        for pkg in item.get("packages") or []:
            if (eco, pkg.lower()) in stack.pkgs:
                hits.append(f"{item.get('ecosystem')}: {pkg}")
        if not hits and not item.get("malicious"):
            hits = _text_hits(stack, item.get("title"))

    elif t == "news":
        hits = _text_hits(stack, item.get("title"))

    return sorted(set(hits))
