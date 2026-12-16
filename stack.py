"""Match threat intel items against the user's tech stack (TECH_STACK secret).

The stack is private: it is read from the TECH_STACK environment variable, and
match results exist only in memory. Nothing here writes to disk or prints
stack contents. Format: see docs/tech-stack-template.txt.
"""

from __future__ import annotations

import base64
import binascii
import csv
import io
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
    pkg_any: set[str] = field(default_factory=set)  # package names matched in any ecosystem
    csv_rows: int = 0

    def __bool__(self) -> bool:
        return bool(self.tech or self.pkgs)

    def summary(self) -> str:
        """Counts only: safe to print in public CI logs."""
        vp = sum(1 for t in self.tech if t.vendor)
        kw = sum(len(t.keywords) for t in self.tech)
        if self.csv_rows:
            return (f"CSV inventory: {self.csv_rows} rows -> {vp} vendor/product rules, {kw} keywords, "
                    f"{len(self.pkg_any)} package names")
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


# Keywords too generic to match on their own (would flag hundreds of unrelated CVEs).
STOP_KEYWORDS = {
    "linux", "s3", "float", "tap", "trap", "kind", "go", "node", "python", "java", "isc", "pce", "ven",
    "acr", "rosa", "mfa", "pki", "otp", "ica", "dex", "oidc", "swift", "icu", "deprecated", "end of support",
    "waf", "sftp", "npm", "ldap", "kerberos", "ntlm", "ssl-vpn", "onyx", "thunder", "rook", "flux", "maven",
    "swagger", "edge", "teams", "office", "client connector", "app connector", "remote access vpn", "apk",
    "musl", "mcr", "chronicle", "renovate", "baffle", "polly", "react", "grpc", "protobuf", "s3",
}
_GENERIC_VENDORS = {"various", "internal", "unknown", "cncf", "kubernetes_sigs"}


def _vendor_names(raw: str) -> list[str]:
    out = []
    for part in raw.split("/"):
        part = re.sub(r"\(.*?\)", "", part).strip().lower()
        if not part:
            continue
        joined = re.sub(r"[^a-z0-9_.-]", "", part.replace(" ", ""))
        out += [joined, part.split()[0]]
    return [v for v in dict.fromkeys(out) if len(v) >= 2 and v not in _GENERIC_VENDORS]


def _product_names(raw: str) -> list[str]:
    out = []
    for seg in raw.split("/"):
        seg = re.sub(r"\(.*?\)", "", seg).lower()
        toks = [t for t in seg.split() if not re.search(r"\d", t) and t not in {"-", "&", "+", "and", "incl."}]
        name = "_".join(toks)
        if len(name) >= 3:
            out.append(name)
    return list(dict.fromkeys(out))


def _load_csv(text: str) -> Stack:
    lines = [l for l in text.splitlines() if l.strip()]
    delim = "\t" if lines[0].count("\t") > lines[0].count(",") else ","
    reader = csv.DictReader(io.StringIO("\n".join(lines)), delimiter=delim)
    tech, raw, pkg_any, rows = [], [], set(), 0
    for row in reader:
        r = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        vendor_raw, product_raw = r.get("vendor", ""), r.get("product", "")
        if not (vendor_raw or product_raw):
            continue
        rows += 1
        raw.append(" | ".join(v for v in (r.get("category"), vendor_raw, product_raw, r.get("keywords"),
                                           r.get("confidence")) if v))
        kws = [k.strip() for k in re.split(r"[;,]", r.get("keywords", "")) if k.strip()]
        kws = [k for k in kws if len(k) >= 3 and k.lower() not in STOP_KEYWORDS]
        pkg_any.update(k.lower() for k in kws if " " not in k and len(k) >= 4)
        product_label = re.sub(r"\s*\(.*?\)", "", product_raw).split("/")[0].strip()
        vendor_label = re.sub(r"\s*\(.*?\)", "", vendor_raw).split("/")[0].strip()
        label = f"{vendor_label} {product_label}".strip()[:70]
        if r.get("confidence", "").lower() == "inferred":
            label += " (inferred)"
        tech.append(Tech("", "", [_kw(k) for k in kws], label))          # keyword rule
        for v in _vendor_names(vendor_raw):                                # vendor/product rules
            for p in _product_names(product_raw):
                tech.append(Tech(v, p, [], label))
    return Stack(tech, set(), raw, pkg_any, rows)


def _looks_like_csv(text: str) -> bool:
    first = next((l for l in text.splitlines() if l.strip()), "").lower()
    return "vendor" in first and "product" in first and ("," in first or "\t" in first)


def load(text: str | None = None) -> Stack:
    text = _source() if text is None else text
    if _looks_like_csv(text):
        return _load_csv(text)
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
                if tech.vendor and vendor == tech.vendor and (
                        not tech.product or product.startswith(tech.product)
                        or (len(product) >= 5 and tech.product.startswith(product))):
                    hits.append(tech.label)
        if not hits:
            hits = _text_hits(stack, item.get("description"))

    elif t == "kev":
        kv, kp = _norm(item.get("vendor")), _norm(item.get("product"))
        for tech in stack.tech:
            if tech.vendor and kv == tech.vendor and (not tech.product or not kp
                                      or kp.startswith(tech.product) or tech.product.startswith(kp)):
                hits.append(tech.label)
        if not hits:
            hits = _text_hits(stack, item.get("vendor"), item.get("product"), item.get("title"), item.get("description"))

    elif t == "osv":
        eco = (item.get("ecosystem") or "").lower()
        for pkg in item.get("packages") or []:
            if (eco, pkg.lower()) in stack.pkgs or pkg.lower() in stack.pkg_any:
                hits.append(f"{item.get('ecosystem')}: {pkg}")
        if not hits and not item.get("malicious"):
            hits = _text_hits(stack, item.get("title"))

    elif t == "news":
        hits = _text_hits(stack, item.get("title"))

    return sorted(set(hits))
