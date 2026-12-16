"""Match threat intel items against the user's tech stack (TECH_STACK secret).

The stack is private: it is read from the TECH_STACK environment variable, and
match results exist only in memory. Nothing here writes to disk or prints
stack contents. Format: see docs/tech-stack-template.txt.
"""

from __future__ import annotations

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


def _norm(s: str | None) -> str:
    return re.sub(r"[\s/]+", "_", (s or "").strip().lower())


def _kw(phrase: str) -> re.Pattern:
    return re.compile(r"(?<![\w-])" + re.escape(phrase.strip()) + r"(?![\w-])", re.IGNORECASE)


def load(text: str | None = None) -> Stack:
    text = os.environ.get("TECH_STACK", "") if text is None else text
    tech, pkgs, raw = [], set(), []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        raw.append(line)
        if line.lower().startswith("pkg:"):
            parts = [p.strip() for p in line[4:].split("|")]
            if len(parts) >= 2 and parts[0] and parts[1]:
                pkgs.add((parts[0].lower(), parts[1].lower()))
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
