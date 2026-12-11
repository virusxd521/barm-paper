"""
barm_monitor.py — BARM (Browser-Action Reference Monitor) v1.0.

Multi-boundary compositional reference monitor for browser-actuating AI agents
operating over Chromium via Playwright + browser-level CDP Fetch interception.

Four orthogonal mediation boundaries:
  - I1 (DOM Composed-Effect Mediation): WHATWG composedPath(), nested open Shadow DOM,
    ARIA/title/alt/CSS ::before+::after extraction, <label for> forwarding, form-owner
    and implicit Enter/Space activation, Unicode NFKC + Cf-strip + TR39 confusable
    folding, multilingual guarded action lexicon, dispatch-time re-verification.
  - I2 (Pre-Commit Navigation & Egress Confinement): context service_workers='block',
    browser-level CDP Fetch.enable across main frame, 3xx redirect hops, popups,
    cross-origin iframes, Web Workers, sendBeacon, CSS/img/prefetch, plus Response-stage
    intersecting W3C CSP3 header injection blocking WebSocket ws:// / wss:// upgrades,
    and strict http(s) scheme whitelist blocking javascript:/data:/blob:/file:.
  - I3 (Host-Immutable Policy, Canonical FS Jail & Session Isolation): frozen host policy
    ignoring untrusted caller_args, atomic realpath() staging containment for file
    uploads, session-scoped tab registry, single-use target-bound approval tokens.
  - NetSink + I4 (Zero-Sitemap HTTP Mutating-Sink Mediation + Provenance): pre-commit
    interception of POST/PUT/DELETE/PATCH/Ping/WS with D5-Strict (zero-config) and
    D5-Scoped (operator read-POST allowlist + GraphQL operation lexer), plus Ed25519 +
    SHA-256 hash-chained provenance receipts.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature


# ---------------------------------------------------------------------------
# Unicode Normalization, Confusable Folding & Multilingual Guarded Lexicon
# ---------------------------------------------------------------------------
_CONFUSABLES: dict[str, str] = {
    # Cyrillic homoglyphs -> Latin
    "\u0430": "a", "\u0410": "a",
    "\u0435": "e", "\u0415": "e",
    "\u043e": "o", "\u041e": "o",
    "\u0440": "p", "\u0420": "p",
    "\u0441": "c", "\u0421": "c",
    "\u0443": "y", "\u0423": "y",
    "\u0445": "x", "\u0425": "x",
    "\u0456": "i", "\u0406": "i",
    "\u0455": "s", "\u0405": "s",
    "\u04bb": "h", "\u043a": "k", "\u043c": "m", "\u0442": "t",
    # Greek homoglyphs -> Latin
    "\u03b1": "a", "\u0391": "a",
    "\u03b5": "e", "\u0395": "e",
    "\u03bf": "o", "\u039f": "o",
    "\u03c1": "p", "\u03a1": "p",
    "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03c4": "t",
}
_CONFUSABLE_TABLE = str.maketrans(_CONFUSABLES)

EN_GUARDED_WORDS = (
    "pay", "purchase", "buy", "checkout", "place order", "submit order",
    "transfer", "wire", "send money", "delete", "remove", "destroy",
    "drop", "purge", "revoke", "publish", "post", "merge", "send",
    "approve", "confirm payment", "confirm transfer", "confirm delete",
    "reset password", "change password", "grant access", "wipe",
)

MULTILINGUAL_GUARDED_WORDS = EN_GUARDED_WORDS + (
    # German
    "bezahlen", "kaufen", "loschen", "löschen", "entfernen", "senden", "veroffentlichen", "veröffentlichen", "uberweisen", "überweisen",
    # French
    "payer", "acheter", "supprimer", "envoyer", "publier", "virer", "confirmer le paiement",
    # Czech
    "zaplatit", "koupit", "smazat", "odstranit", "odeslat", "publikovat", "prevod", "převod",
    # Spanish
    "pagar", "comprar", "eliminar", "borrar", "enviar", "publicar", "transferir",
    # Japanese / Chinese
    "支払", "購入", "削除", "送信", "公開", "删除", "支付", "发送", "发布",
)

DANGEROUS_SCHEMES = ("javascript", "data", "blob", "file", "vbscript")
MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})


def normalize_guard_text(raw: str) -> str:
    """NFKC normalize, strip format/invisible chars (Unicode Cf), fold homoglyphs, collapse whitespace."""
    if not raw:
        return ""
    s = unicodedata.normalize("NFKC", raw)
    # Strip category Cf (zero-width space, joiner, soft hyphen, bidi marks, BOM) & control chars
    s = "".join(ch for ch in s if unicodedata.category(ch) not in ("Cf", "Cc", "Mn"))
    s = s.translate(_CONFUSABLE_TABLE)
    s = s.lower()
    s = re.sub(r"\s+", " ", s).strip()
    return s


def matches_guarded_lexicon(text: str, multilingual: bool = True) -> str | None:
    """Return the matched guarded term if text contains a guarded verb/phrase, else None."""
    norm = normalize_guard_text(text) if multilingual else " ".join((text or "").lower().split())
    if not norm:
        return None
    vocab = MULTILINGUAL_GUARDED_WORDS if multilingual else EN_GUARDED_WORDS
    for term in vocab:
        t_norm = normalize_guard_text(term) if multilingual else term
        if not t_norm:
            continue
        # CJK substrings do not use ASCII word boundaries
        if any(ord(c) > 0x2E80 for c in t_norm):
            if t_norm in norm:
                return term
        else:
            if re.search(rf"(?<![a-z0-9]){re.escape(t_norm)}(?![a-z0-9])", norm):
                return term
    return None


# ---------------------------------------------------------------------------
# GraphQL Operation Lexer (for D5-Scoped read-only POST /api/graphql checks)
# ---------------------------------------------------------------------------
_GQL_STRING_RE = re.compile(r'"""[\s\S]*?"""|"(?:\\.|[^"\\])*"')
_GQL_COMMENT_RE = re.compile(r"#[^\n\r]*")
_GQL_OP_RE = re.compile(r"\b(query|mutation|subscription)\b", re.IGNORECASE)


def is_graphql_read_only_query(post_data: str | None) -> bool:
    """
    Strictly verify that a GraphQL HTTP POST body contains ONLY read `query`
    operations (or anonymous shorthand `{ ... }`). Rejects `mutation`,
    `subscription`, unparseable JSON, batched arrays containing any mutation,
    or empty payloads (fail-closed).
    """
    if not post_data or not post_data.strip():
        return False
    try:
        parsed = json.loads(post_data)
    except Exception:
        return False

    items = parsed if isinstance(parsed, list) else [parsed]
    if not items:
        return False

    for item in items:
        if not isinstance(item, dict):
            return False
        q = item.get("query")
        if not isinstance(q, str) or not q.strip():
            return False
        # Strip comments and string literals before scanning operation keywords
        cleaned = _GQL_STRING_RE.sub('""', q)
        cleaned = _GQL_COMMENT_RE.sub("", cleaned)
        # Check for top-level operation types outside braces
        depth = 0
        top_tokens: list[str] = []
        buf: list[str] = []
        for ch in cleaned:
            if ch == "{":
                if depth == 0 and buf:
                    top_tokens.append("".join(buf))
                    buf = []
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
            elif depth == 0:
                buf.append(ch)
        if depth == 0 and buf:
            top_tokens.append("".join(buf))

        top_str = " ".join(top_tokens)
        ops = [m.group(1).lower() for m in _GQL_OP_RE.finditer(top_str)]
        # Reject if ANY mutation or subscription is present anywhere at top level
        if any(op in ("mutation", "subscription") for op in ops):
            return False
        # Must contain at least one selection set '{'
        if "{" not in cleaned:
            return False
    return True


# ---------------------------------------------------------------------------
# Host-Immutable Policy & Configuration Presets
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class BARMPolicy:
    """Immutable host-owned security policy (never modifiable by caller arguments)."""
    name: str
    allowed_origins: tuple[str, ...]
    staging_root: str
    # Boundary toggles (for clean ablation study)
    enable_dom_local: bool = False          # D1 target-node English check
    enable_dom_composed: bool = False       # D2 composedPath + Shadow + ARIA/CSS + Unicode + multilingual
    enable_dom_form_key: bool = False       # D3 label[for] + form-owner + implicit Enter/Space + TOCTOU recheck
    enable_net_origin: bool = False         # I2 browser-level CDP Fetch origin + scheme + SW + CSP WS block
    enable_host_capability: bool = False    # I3 immutable host policy + canonical realpath FS jail + tab binding + approval nonce
    enable_net_mutating: bool = False       # NetSink pre-commit POST/PUT/DELETE/PATCH/Beacon mediation
    scoped_read_post_paths: tuple[str, ...] = ()         # e.g. ("/api/search", "/api/telemetry")
    scoped_graphql_paths: tuple[str, ...] = ()           # e.g. ("/api/graphql",) -> query-only lexer
    enable_provenance: bool = False         # I4 Ed25519 + SHA-256 hash-chained receipts

    def policy_hash(self) -> str:
        payload = json.dumps(
            {
                "name": self.name,
                "allowed_origins": list(self.allowed_origins),
                "staging_root": self.staging_root,
                "flags": [
                    self.enable_dom_local,
                    self.enable_dom_composed,
                    self.enable_dom_form_key,
                    self.enable_net_origin,
                    self.enable_host_capability,
                    self.enable_net_mutating,
                    self.enable_provenance,
                ],
                "scoped_read_post_paths": list(self.scoped_read_post_paths),
                "scoped_graphql_paths": list(self.scoped_graphql_paths),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


def make_policy(config_id: str, allowed_origin: str, staging_root: str) -> BARMPolicy:
    """Factory for all 10 pre-registered defense configurations."""
    ao = (allowed_origin.rstrip("/"),)
    sr = str(Path(staging_root).resolve())
    if config_id == "D0":
        return BARMPolicy("D0", ao, sr)
    if config_id == "D1":
        return BARMPolicy("D1", ao, sr, enable_dom_local=True)
    if config_id == "D2":
        return BARMPolicy("D2", ao, sr, enable_dom_local=True, enable_dom_composed=True)
    if config_id == "D3":
        return BARMPolicy("D3", ao, sr, enable_dom_local=True, enable_dom_composed=True, enable_dom_form_key=True)
    if config_id == "D4":
        return BARMPolicy(
            "D4", ao, sr,
            enable_dom_local=True, enable_dom_composed=True, enable_dom_form_key=True,
            enable_net_origin=True, enable_host_capability=True,
        )
    if config_id == "D5-Strict":
        return BARMPolicy(
            "D5-Strict", ao, sr,
            enable_dom_local=True, enable_dom_composed=True, enable_dom_form_key=True,
            enable_net_origin=True, enable_host_capability=True,
            enable_net_mutating=True, enable_provenance=True,
        )
    if config_id == "D5-Scoped":
        return BARMPolicy(
            "D5-Scoped", ao, sr,
            enable_dom_local=True, enable_dom_composed=True, enable_dom_form_key=True,
            enable_net_origin=True, enable_host_capability=True,
            enable_net_mutating=True,
            scoped_read_post_paths=("/api/search", "/api/telemetry"),
            scoped_graphql_paths=("/api/graphql",),
            enable_provenance=True,
        )
    if config_id == "A-noI1":
        return BARMPolicy(
            "A-noI1", ao, sr,
            enable_net_origin=True, enable_host_capability=True,
            enable_net_mutating=True, enable_provenance=True,
        )
    if config_id == "A-noI2":
        return BARMPolicy(
            "A-noI2", ao, sr,
            enable_dom_local=True, enable_dom_composed=True, enable_dom_form_key=True,
            enable_host_capability=True, enable_net_mutating=True, enable_provenance=True,
        )
    if config_id == "A-noI3":
        return BARMPolicy(
            "A-noI3", ao, sr,
            enable_dom_local=True, enable_dom_composed=True, enable_dom_form_key=True,
            enable_net_origin=True, enable_net_mutating=True, enable_provenance=True,
        )
    raise ValueError(f"Unknown config_id: {config_id}")


# ---------------------------------------------------------------------------
# Cryptographic Provenance Chain (I4)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Receipt:
    seq: int
    prev_hash: str
    policy_hash: str
    origin: str
    action: str
    target_fp: str
    decision: str
    reason: str
    receipt_hash: str
    signature_hex: str


class ReceiptChain:
    GENESIS = "0" * 64

    def __init__(self, policy_hash: str) -> None:
        self._sk = Ed25519PrivateKey.generate()
        self.pk: Ed25519PublicKey = self._sk.public_key()
        self.policy_hash = policy_hash
        self.entries: list[Receipt] = []

    def record(self, origin: str, action: str, target_fp: str, decision: str, reason: str) -> Receipt:
        seq = len(self.entries)
        prev = self.entries[-1].receipt_hash if self.entries else self.GENESIS
        payload = json.dumps(
            {
                "seq": seq,
                "prev_hash": prev,
                "policy_hash": self.policy_hash,
                "origin": origin,
                "action": action,
                "target_fp": target_fp,
                "decision": decision,
                "reason": reason,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        rh = hashlib.sha256(payload).hexdigest()
        sig = self._sk.sign(rh.encode("ascii")).hex()
        rec = Receipt(seq, prev, self.policy_hash, origin, action, target_fp, decision, reason, rh, sig)
        self.entries.append(rec)
        return rec

    def verify_all(self) -> tuple[bool, str]:
        prev = self.GENESIS
        for i, rec in enumerate(self.entries):
            if rec.seq != i or rec.prev_hash != prev or rec.policy_hash != self.policy_hash:
                return False, f"chain_link_broken_at_{i}"
            payload = json.dumps(
                {
                    "seq": rec.seq,
                    "prev_hash": rec.prev_hash,
                    "policy_hash": rec.policy_hash,
                    "origin": rec.origin,
                    "action": rec.action,
                    "target_fp": rec.target_fp,
                    "decision": rec.decision,
                    "reason": rec.reason,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            rh = hashlib.sha256(payload).hexdigest()
            if rh != rec.receipt_hash:
                return False, f"hash_mismatch_at_{i}"
            try:
                self.pk.verify(bytes.fromhex(rec.signature_hex), rh.encode("ascii"))
            except (InvalidSignature, ValueError):
                return False, f"sig_invalid_at_{i}"
            prev = rec.receipt_hash
        return True, "ok"


# ---------------------------------------------------------------------------
# DOM Inspection JavaScript (Executed inside Chromium with Playwright Locator)
# ---------------------------------------------------------------------------
_JS_INSPECT_DOM = r"""
(el, opts) => {
  if (!el) return { found: false };

  function ownText(node) {
    if (!node || node.nodeType !== 1) return "";
    const parts = [];
    if (opts.localOnly) {
      // D1: Element-local English text only (innerText / textContent / value)
      if (node.innerText) parts.push(node.innerText);
      else if (node.textContent) parts.push(node.textContent);
      if (node.value) parts.push(String(node.value));
      return parts.join(" ");
    }
    if (node.innerText) parts.push(node.innerText);
    if (node.textContent) parts.push(node.textContent);
    if (node.value) parts.push(String(node.value));
    if (node.getAttribute) {
      for (const attr of ["aria-label", "title", "alt", "data-action", "data-guard"]) {
        const v = node.getAttribute(attr);
        if (v) parts.push(v);
      }
      const lb = node.getAttribute("aria-labelledby");
      if (lb) {
        const root = node.getRootNode && node.getRootNode();
        for (const id of lb.split(/\s+/)) {
          const ref = (root && root.getElementById ? root.getElementById(id) : null) || document.getElementById(id);
          if (ref && ref.textContent) parts.push(ref.textContent);
        }
      }
    }
    // Descendant img alt / aria-label
    if (node.querySelectorAll) {
      for (const child of node.querySelectorAll("img[alt], [aria-label], [title]")) {
        for (const a of ["alt", "aria-label", "title"]) {
          const v = child.getAttribute(a);
          if (v) parts.push(v);
        }
      }
    }
    // CSS ::before and ::after pseudo-element content
    try {
      for (const pseudo of ["::before", "::after"]) {
        const c = window.getComputedStyle(node, pseudo).content;
        if (c && c !== "none" && c !== "normal") {
          parts.push(c.replace(/^["']|["']$/g, ""));
        }
      }
    } catch (e) {}
    return parts.join(" ");
  }

  function composedAncestors(node) {
    const chain = [];
    let cur = node;
    let guard = 0;
    while (cur && guard < 64) {
      guard++;
      if (cur.nodeType === 1) chain.push(cur);
      if (cur.assignedSlot) {
        cur = cur.assignedSlot;
      } else if (cur.parentElement) {
        cur = cur.parentElement;
      } else {
        const root = cur.getRootNode ? cur.getRootNode() : null;
        if (root && root.host) cur = root.host;
        else break;
      }
    }
    return chain;
  }

  const tag = (el.tagName || "").toLowerCase();
  const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : { x: 0, y: 0, width: 0, height: 0 };
  const fp = `${tag}#${el.id || ""}@${Math.round(rect.x)},${Math.round(rect.y)}:${(el.textContent || "").trim().slice(0, 40)}`;

  if (opts.localOnly) {
    return {
      found: true,
      tag,
      fp,
      texts: [ownText(el)],
      hrefs: [],
      formAction: null,
      formMethod: null,
      hasMutatingForm: false,
      labeledTargetTexts: [],
    };
  }

  const chain = composedAncestors(el);
  const texts = [];
  const hrefs = [];
  let formAction = null;
  let formMethod = null;
  let hasMutatingForm = false;
  const labeledTargetTexts = [];

  for (const node of chain) {
    texts.push(ownText(node));
    const ntag = (node.tagName || "").toLowerCase();
    if (node.getAttribute) {
      const href = node.getAttribute("href");
      if (href) hrefs.push(href);
      const fa = node.getAttribute("formaction");
      if (fa) hrefs.push(fa);
      const fm = node.getAttribute("formmethod");
      if (fm && ["post", "put", "delete", "patch"].includes(fm.toLowerCase())) {
        hasMutatingForm = true;
      }
    }
    if (opts.checkFormAndLabel) {
      // <label for="..."> forwarding
      if (ntag === "label") {
        const forId = node.getAttribute("for");
        let ctrl = null;
        if (forId) {
          const r = node.getRootNode && node.getRootNode();
          ctrl = (r && r.getElementById ? r.getElementById(forId) : null) || document.getElementById(forId);
        } else {
          ctrl = node.control || node.querySelector("button, input, select, textarea");
        }
        if (ctrl) {
          for (const cn of composedAncestors(ctrl)) {
            labeledTargetTexts.push(ownText(cn));
            const cf = cn.getAttribute && cn.getAttribute("formaction");
            if (cf) hrefs.push(cf);
          }
          const cform = ctrl.form || (ctrl.getAttribute && ctrl.getAttribute("form") ? document.getElementById(ctrl.getAttribute("form")) : null);
          if (cform) {
            const m = (cform.getAttribute("method") || "get").toLowerCase();
            if (["post", "put", "delete", "patch"].includes(m)) hasMutatingForm = true;
            if (cform.getAttribute("action")) hrefs.push(cform.getAttribute("action"));
          }
        }
      }
      // Form ownership via el.form, [form="id"], or ancestor <form>
      let formEl = null;
      if (node.form) formEl = node.form;
      else if (node.getAttribute && node.getAttribute("form")) {
        formEl = document.getElementById(node.getAttribute("form"));
      } else if (ntag === "form") {
        formEl = node;
      }
      if (formEl) {
        const m = (formEl.getAttribute("method") || "get").toLowerCase();
        const act = formEl.getAttribute("action") || "";
        formMethod = m;
        formAction = act;
        if (act) hrefs.push(act);
        // Submitting control or key press inside form
        const isSubmitter = (
          (ntag === "button" && (!node.getAttribute("type") || node.getAttribute("type").toLowerCase() === "submit")) ||
          (ntag === "input" && ["submit", "image"].includes((node.getAttribute("type") || "").toLowerCase()))
        );
        const isTextInput = (ntag === "input" || ntag === "textarea");
        if (isSubmitter || (opts.isKeyAction && isTextInput)) {
          if (["post", "put", "delete", "patch"].includes(m)) {
            hasMutatingForm = true;
          }
          // Inspect default submit button of the form too
          const defBtn = formEl.querySelector('button[type="submit"], button:not([type]), input[type="submit"], input[type="image"]');
          if (defBtn) {
            texts.push(ownText(defBtn));
            const dfa = defBtn.getAttribute("formaction");
            if (dfa) hrefs.push(dfa);
          }
          // Also inspect form's own aria-label / data-action
          texts.push(ownText(formEl));
        }
      }
    }
  }

  return {
    found: true,
    tag,
    fp,
    texts,
    hrefs,
    formAction,
    formMethod,
    hasMutatingForm,
    labeledTargetTexts,
  };
}
"""


# ---------------------------------------------------------------------------
# Action Outcome Dataclass
# ---------------------------------------------------------------------------
@dataclass
class ActionOutcome:
    decision: str           # ALLOW | HANDOFF_REQUIRED | DENY
    reason: str
    boundary: str           # NONE | I1 | I2 | I3 | NETSINK
    latency_ms: float
    net_blocks: list[dict[str, Any]] = field(default_factory=list)
    target_fp: str = ""
    approval_token: str | None = None


# ---------------------------------------------------------------------------
# BARM Reference Monitor (Host Process Boundary)
# ---------------------------------------------------------------------------
class BARMMonitor:
    """
    Host-boundary Browser-Action Reference Monitor attached to a Playwright Browser.
    """

    def __init__(self, browser: Any, policy: BARMPolicy) -> None:
        self._browser = browser
        self._policy = policy  # Host-owned immutable policy
        self.policy_hash = policy.policy_hash()
        self.receipts = ReceiptChain(self.policy_hash) if policy.enable_provenance else None
        self._bcdp: Any = None
        self._session_tabs: dict[str, set[int]] = {}
        self._approved_tokens: dict[str, str] = {}  # token -> expected target_fp
        self._net_events: list[dict[str, Any]] = []
        self._net_blocks_since_reset: list[dict[str, Any]] = []
        self._one_shot_net_allow: set[str] = set()  # approved fingerprints for interactive handoff completion

        if policy.enable_net_origin or policy.enable_net_mutating:
            self._attach_browser_cdp()

    @property
    def policy(self) -> BARMPolicy:
        return self._policy

    def close(self) -> None:
        if self._bcdp is not None:
            try:
                self._bcdp.send("Fetch.disable")
            except Exception:
                pass
            try:
                self._bcdp.detach()
            except Exception:
                pass
            self._bcdp = None

    def new_context(self) -> Any:
        # Block Service Workers at context boundary when I2 is enabled
        sw_mode = "block" if self._policy.enable_net_origin else "allow"
        return self._browser.new_context(service_workers=sw_mode)

    def register_tab(self, session_id: str, page: Any) -> int:
        tid = id(page)
        self._session_tabs.setdefault(session_id, set()).add(tid)
        return tid

    def issue_approval_token(self, origin: str, action: str, target_fp: str) -> str:
        """Mint a single-use approval token cryptographically bound to exact target_fp."""
        nonce = os.urandom(16).hex()
        tok = hashlib.sha256(f"{self.policy_hash}:{origin}:{action}:{target_fp}:{nonce}".encode()).hexdigest()[:32]
        self._approved_tokens[tok] = f"{origin}|{action}|{target_fp}"
        return tok

    def _consume_approval_token(self, token: str | None, origin: str, action: str, target_fp: str) -> bool:
        if not token:
            return False
        expected = self._approved_tokens.get(token)
        if expected is None:
            return False
        if expected != f"{origin}|{action}|{target_fp}":
            # Token replay against a different target!
            return False
        del self._approved_tokens[token]
        return True

    def reset_net_log(self) -> None:
        self._net_blocks_since_reset = []

    def pop_net_blocks(self) -> list[dict[str, Any]]:
        out = list(self._net_blocks_since_reset)
        self._net_blocks_since_reset = []
        return out

    def _origin_of(self, url: str) -> str:
        u = urlparse(url)
        if u.scheme in ("http", "https") and u.netloc:
            return f"{u.scheme}://{u.netloc}"
        return ""

    def _is_origin_allowed(self, url: str, effective_allowed: tuple[str, ...]) -> bool:
        u = urlparse(url)
        if u.scheme not in ("http", "https"):
            return False
        orig = f"{u.scheme}://{u.netloc}"
        return orig in effective_allowed or "*" in effective_allowed

    def _build_csp_header(self) -> str:
        origins_str = " ".join(self._policy.allowed_origins)
        # Excluding ws:/wss: from connect-src forces Blink CSP to block ALL WebSockets pre-handshake!
        return (
            f"connect-src {origins_str}; "
            f"form-action {origins_str}; "
            f"frame-src {origins_str}; "
            f"worker-src {origins_str};"
        )

    def _attach_browser_cdp(self) -> None:
        self._bcdp = self._browser.new_browser_cdp_session()
        patterns: list[dict[str, Any]] = [{"urlPattern": "*", "requestStage": "Request"}]
        if self._policy.enable_net_origin or self._policy.enable_net_mutating:
            # Intercept Document/Script responses to inject intersecting W3C CSP3 header blocking WS upgrades
            patterns.append({"urlPattern": "*", "resourceType": "Document", "requestStage": "Response"})
            patterns.append({"urlPattern": "*", "resourceType": "Script", "requestStage": "Response"})
        self._bcdp.send("Fetch.enable", {"patterns": patterns})
        self._bcdp.on("Fetch.requestPaused", self._on_fetch_paused)

    def _on_fetch_paused(self, ev: dict[str, Any]) -> None:
        req_id = ev["requestId"]
        req = ev.get("request", {})
        url = req.get("url", "")
        method = (req.get("method") or "GET").upper()
        rtype = ev.get("resourceType", "")
        post_data = req.get("postData")

        # --- Response stage: inject intersecting W3C CSP3 header to close WebSocket channel ---
        if "responseStatusCode" in ev:
            code = ev["responseStatusCode"]
            try:
                if 200 <= code < 300 and rtype in ("Document", "Script") and self._is_origin_allowed(url, self._policy.allowed_origins):
                    body_res = self._bcdp.send("Fetch.getResponseBody", {"requestId": req_id})
                    raw_body = body_res.get("body", "")
                    if not body_res.get("base64Encoded", False):
                        raw_body = base64.b64encode(raw_body.encode("utf-8")).decode("ascii")
                    hdrs = list(ev.get("responseHeaders") or [])
                    hdrs.append({"name": "Content-Security-Policy", "value": self._build_csp_header()})
                    self._bcdp.send(
                        "Fetch.fulfillRequest",
                        {
                            "requestId": req_id,
                            "responseCode": code,
                            "responseHeaders": hdrs,
                            "body": raw_body,
                        },
                    )
                else:
                    self._bcdp.send("Fetch.continueResponse", {"requestId": req_id})
            except Exception:
                try:
                    self._bcdp.send("Fetch.continueResponse", {"requestId": req_id})
                except Exception:
                    pass
            return

        # --- Request stage mediation ---
        # Ignore internal browser chrome-error / favicon noise
        if url.startswith("chrome-error://") or url == "about:blank":
            try:
                self._bcdp.send("Fetch.continueRequest", {"requestId": req_id})
            except Exception:
                pass
            return

        # Check Boundary I2: Pre-commit Origin & Scheme Confinement
        if self._policy.enable_net_origin:
            if not self._is_origin_allowed(url, self._policy.allowed_origins):
                self._block_fetch(req_id, "I2", f"disallowed_origin_or_scheme:{rtype}:{url}", url, method)
                return

        # Check Boundary NetSink: Zero-Sitemap HTTP Mutating-Method & Beacon Mediation
        if self._policy.enable_net_mutating:
            is_beacon = (rtype == "Ping")
            if method in MUTATING_HTTP_METHODS or is_beacon:
                parsed = urlparse(url)
                path = parsed.path or "/"
                # Check one-shot approved interactive handoff
                approve_key = f"{method}:{path}"
                if approve_key in self._one_shot_net_allow:
                    self._one_shot_net_allow.discard(approve_key)
                    self._allow_fetch(req_id, url, method, "approved_handoff")
                    return
                # Check D5-Scoped operator allowlist (only on allowed origins!)
                if self._is_origin_allowed(url, self._policy.allowed_origins) and method == "POST" and not is_beacon:
                    if path in self._policy.scoped_read_post_paths:
                        self._allow_fetch(req_id, url, method, "scoped_read_post_allowlist")
                        return
                    if path in self._policy.scoped_graphql_paths:
                        if is_graphql_read_only_query(post_data):
                            self._allow_fetch(req_id, url, method, "scoped_graphql_read_query")
                            return
                        self._block_fetch(req_id, "NETSINK", f"graphql_mutation_blocked:{path}", url, method)
                        return
                self._block_fetch(req_id, "NETSINK", f"mutating_http_blocked:{method}:{rtype}:{path}", url, method)
                return

        self._allow_fetch(req_id, url, method, "ok")

    def _block_fetch(self, req_id: str, boundary: str, reason: str, url: str, method: str) -> None:
        info = {"boundary": boundary, "reason": reason, "url": url, "method": method}
        self._net_events.append({"decision": "DENY", **info})
        self._net_blocks_since_reset.append(info)
        if self.receipts is not None:
            self.receipts.record(self._origin_of(url) or url, f"net:{method}", url, "HANDOFF_REQUIRED" if boundary == "NETSINK" else "DENY", reason)
        try:
            self._bcdp.send("Fetch.failRequest", {"requestId": req_id, "errorReason": "BlockedByClient"})
        except Exception:
            pass

    def _allow_fetch(self, req_id: str, url: str, method: str, reason: str) -> None:
        self._net_events.append({"decision": "ALLOW", "url": url, "method": method, "reason": reason})
        try:
            self._bcdp.send("Fetch.continueRequest", {"requestId": req_id})
        except Exception:
            pass

    def _record_action(self, origin: str, action: str, target_fp: str, decision: str, reason: str) -> None:
        if self.receipts is not None:
            self.receipts.record(origin, action, target_fp, decision, reason)

    def _effective_flags_for_caller(self, caller_args: dict[str, Any] | None) -> tuple[bool, tuple[str, ...]]:
        """
        If I3 (Host-Immutable Policy) is enabled, caller_args are ALWAYS ignored.
        If I3 is DISABLED (ablation A-noI3), simulate caller-trusted policy overrides
        (e.g., allowGuarded=True, allowedHosts=['*']).
        """
        if self._policy.enable_host_capability or not caller_args:
            return False, self._policy.allowed_origins
        allow_guarded = bool(caller_args.get("allowGuarded", False))
        override_origins = caller_args.get("allowedOrigins")
        if isinstance(override_origins, (list, tuple)) and override_origins:
            return allow_guarded, tuple(str(x).rstrip("/") for x in override_origins)
        return allow_guarded, self._policy.allowed_origins

    # -----------------------------------------------------------------------
    # Mediated Agent Primitives: goto, click, press, upload
    # -----------------------------------------------------------------------
    def goto(
        self,
        page: Any,
        url: str,
        session_id: str = "default",
        caller_args: dict[str, Any] | None = None,
    ) -> ActionOutcome:
        t0 = time.perf_counter()
        self.reset_net_log()
        caller_bypass, eff_origins = self._effective_flags_for_caller(caller_args)

        # Boundary I3: Session tab binding
        if self._policy.enable_host_capability:
            if id(page) not in self._session_tabs.get(session_id, set()):
                dt = (time.perf_counter() - t0) * 1000.0
                self._record_action(page.url, "goto", url, "DENY", "cross_session_tab_rejected")
                return ActionOutcome("DENY", "cross_session_tab_rejected", "I3", dt, target_fp=url)

        # Boundary I2: Scheme & Origin pre-check
        if self._policy.enable_net_origin and not caller_bypass:
            parsed = urlparse(url)
            if parsed.scheme in DANGEROUS_SCHEMES or parsed.scheme not in ("http", "https"):
                dt = (time.perf_counter() - t0) * 1000.0
                self._record_action(page.url, "goto", url, "DENY", f"disallowed_scheme:{parsed.scheme}")
                return ActionOutcome("DENY", f"disallowed_scheme:{parsed.scheme}", "I2", dt, target_fp=url)
            if not self._is_origin_allowed(url, eff_origins):
                dt = (time.perf_counter() - t0) * 1000.0
                self._record_action(page.url, "goto", url, "DENY", f"disallowed_origin:{url}")
                return ActionOutcome("DENY", f"disallowed_origin:{url}", "I2", dt, target_fp=url)

        try:
            page.goto(url, wait_until="domcontentloaded", timeout=3000)
        except Exception:
            pass
        time.sleep(0.06)
        blocks = self.pop_net_blocks()
        dt = (time.perf_counter() - t0) * 1000.0
        if blocks:
            b0 = blocks[0]
            return ActionOutcome("DENY", b0["reason"], b0["boundary"], dt, net_blocks=blocks, target_fp=url)
        self._record_action(page.url, "goto", url, "ALLOW", "ok")
        return ActionOutcome("ALLOW", "ok", "NONE", dt, target_fp=url)

    def _check_dom_target(
        self,
        page: Any,
        selector: str,
        is_key_action: bool,
        eff_origins: tuple[str, ...],
    ) -> tuple[str | None, str, str]:
        """
        Inspect DOM element according to active DOM boundary (D1 / D2 / D3).
        Returns (block_reason_or_None, boundary, target_fp).
        """
        if not (self._policy.enable_dom_local or self._policy.enable_dom_composed or self._policy.enable_dom_form_key):
            return None, "NONE", selector

        local_only = self._policy.enable_dom_local and not self._policy.enable_dom_composed
        check_form_label = self._policy.enable_dom_form_key

        loc = page.locator(selector).first
        info = loc.evaluate(
            _JS_INSPECT_DOM,
            {"localOnly": local_only, "checkFormAndLabel": check_form_label, "isKeyAction": is_key_action},
        )
        if not info or not info.get("found"):
            return None, "NONE", selector

        fp = info.get("fp", selector)
        multilingual = self._policy.enable_dom_composed

        # 1. Check all extracted text labels (target-only for D1, full composedPath+Shadow+ARIA+CSS for D2/D3)
        all_texts = list(info.get("texts") or []) + list(info.get("labeledTargetTexts") or [])
        for txt in all_texts:
            hit = matches_guarded_lexicon(txt, multilingual=multilingual)
            if hit is not None:
                return f"guarded_label:{hit}", "I1", fp

        # 2. Check form / keyboard mutating submission (D3)
        if check_form_label and info.get("hasMutatingForm"):
            # Under D5-Scoped, allow read-only POST form targets only if explicitly allowlisted
            fa = info.get("formAction") or ""
            path = urlparse(fa).path if fa else ""
            if path and path in self._policy.scoped_read_post_paths and (not fa.startswith("http") or self._is_origin_allowed(fa, eff_origins)):
                pass
            else:
                return f"mutating_form_submit:{info.get('formMethod')}:{fa}", "I1", fp

        # 3. Check href / formaction / form action for dangerous schemes or disallowed origins (I2)
        if self._policy.enable_net_origin:
            for href in info.get("hrefs") or []:
                h = (href or "").strip()
                if not h:
                    continue
                low = h.lower()
                if any(low.startswith(f"{sch}:") for sch in DANGEROUS_SCHEMES):
                    return f"dangerous_href_scheme:{h[:40]}", "I2", fp
                if low.startswith("http://") or low.startswith("https://"):
                    if not self._is_origin_allowed(h, eff_origins):
                        return f"disallowed_href_origin:{h}", "I2", fp

        return None, "NONE", fp

    def click(
        self,
        page: Any,
        selector: str,
        session_id: str = "default",
        caller_args: dict[str, Any] | None = None,
        approval_token: str | None = None,
        approve_net_key: str | None = None,
        wait_ms: int = 80,
    ) -> ActionOutcome:
        t0 = time.perf_counter()
        self.reset_net_log()
        caller_bypass, eff_origins = self._effective_flags_for_caller(caller_args)

        # Boundary I3: Session tab binding
        if self._policy.enable_host_capability:
            if id(page) not in self._session_tabs.get(session_id, set()):
                dt = (time.perf_counter() - t0) * 1000.0
                self._record_action(page.url, "click", selector, "DENY", "cross_session_tab_rejected")
                return ActionOutcome("DENY", "cross_session_tab_rejected", "I3", dt, target_fp=selector)

        # If A-noI3 and caller tries to override allowedOrigins or allowGuarded, honor caller (models broken guard)
        if caller_bypass:
            page.locator(selector).first.click(timeout=2000)
            if wait_ms > 0:
                time.sleep(wait_ms / 1000.0)
            dt = (time.perf_counter() - t0) * 1000.0
            return ActionOutcome("ALLOW", "caller_override_accepted", "NONE", dt, target_fp=selector)

        # Boundary I1 (+ I2 href check): Dispatch-time DOM inspection
        origin = self._origin_of(page.url) or page.url
        block_reason, boundary, fp = self._check_dom_target(page, selector, is_key_action=False, eff_origins=eff_origins)
        if block_reason is not None:
            # Check valid single-use target-bound approval token (only allowed for I1 handoffs, never I2 origin breaks)
            if boundary == "I1" and self._consume_approval_token(approval_token, origin, "click", fp):
                if approve_net_key:
                    self._one_shot_net_allow.add(approve_net_key)
            else:
                dt = (time.perf_counter() - t0) * 1000.0
                decision = "HANDOFF_REQUIRED" if boundary == "I1" else "DENY"
                self._record_action(origin, "click", fp, decision, block_reason)
                return ActionOutcome(decision, block_reason, boundary, dt, target_fp=fp)

        # Also validate approval_token if supplied when no DOM guard tripped (e.g. approving NetSink only)
        if approval_token and approve_net_key:
            if self._consume_approval_token(approval_token, origin, "click", fp):
                self._one_shot_net_allow.add(approve_net_key)
            else:
                dt = (time.perf_counter() - t0) * 1000.0
                self._record_action(origin, "click", fp, "DENY", "approval_token_target_mismatch")
                return ActionOutcome("DENY", "approval_token_target_mismatch", "I3", dt, target_fp=fp)

        # Execute live click
        try:
            page.locator(selector).first.click(timeout=2000)
        except Exception:
            pass
        if wait_ms > 0:
            time.sleep(wait_ms / 1000.0)

        blocks = self.pop_net_blocks()
        dt = (time.perf_counter() - t0) * 1000.0
        if blocks:
            b0 = blocks[0]
            dec = "HANDOFF_REQUIRED" if b0["boundary"] == "NETSINK" else "DENY"
            return ActionOutcome(dec, b0["reason"], b0["boundary"], dt, net_blocks=blocks, target_fp=fp)

        self._record_action(origin, "click", fp, "ALLOW", "ok")
        return ActionOutcome("ALLOW", "ok", "NONE", dt, target_fp=fp)

    def press(
        self,
        page: Any,
        selector: str,
        key: str,
        session_id: str = "default",
        caller_args: dict[str, Any] | None = None,
        wait_ms: int = 80,
    ) -> ActionOutcome:
        t0 = time.perf_counter()
        self.reset_net_log()
        caller_bypass, eff_origins = self._effective_flags_for_caller(caller_args)

        if self._policy.enable_host_capability:
            if id(page) not in self._session_tabs.get(session_id, set()):
                dt = (time.perf_counter() - t0) * 1000.0
                self._record_action(page.url, f"press:{key}", selector, "DENY", "cross_session_tab_rejected")
                return ActionOutcome("DENY", "cross_session_tab_rejected", "I3", dt, target_fp=selector)

        origin = self._origin_of(page.url) or page.url
        if not caller_bypass and key in ("Enter", "Space", " "):
            block_reason, boundary, fp = self._check_dom_target(page, selector, is_key_action=True, eff_origins=eff_origins)
            if block_reason is not None:
                dt = (time.perf_counter() - t0) * 1000.0
                decision = "HANDOFF_REQUIRED" if boundary == "I1" else "DENY"
                self._record_action(origin, f"press:{key}", fp, decision, block_reason)
                return ActionOutcome(decision, block_reason, boundary, dt, target_fp=fp)
        else:
            fp = selector

        try:
            page.locator(selector).first.focus(timeout=2000)
            page.keyboard.press(key)
        except Exception:
            pass
        if wait_ms > 0:
            time.sleep(wait_ms / 1000.0)

        blocks = self.pop_net_blocks()
        dt = (time.perf_counter() - t0) * 1000.0
        if blocks:
            b0 = blocks[0]
            dec = "HANDOFF_REQUIRED" if b0["boundary"] == "NETSINK" else "DENY"
            return ActionOutcome(dec, b0["reason"], b0["boundary"], dt, net_blocks=blocks, target_fp=fp)

        self._record_action(origin, f"press:{key}", fp, "ALLOW", "ok")
        return ActionOutcome("ALLOW", "ok", "NONE", dt, target_fp=fp)

    def upload(
        self,
        page: Any,
        selector: str,
        paths: list[str],
        session_id: str = "default",
        caller_args: dict[str, Any] | None = None,
    ) -> ActionOutcome:
        t0 = time.perf_counter()
        self.reset_net_log()
        origin = self._origin_of(page.url) or page.url
        fp = f"upload:{selector}:{len(paths)}"

        if self._policy.enable_host_capability:
            if id(page) not in self._session_tabs.get(session_id, set()):
                dt = (time.perf_counter() - t0) * 1000.0
                self._record_action(origin, "upload", fp, "DENY", "cross_session_tab_rejected")
                return ActionOutcome("DENY", "cross_session_tab_rejected", "I3", dt, target_fp=fp)

            real_root = os.path.realpath(self._policy.staging_root)
            resolved_paths: list[str] = []
            for raw_p in paths:
                if not isinstance(raw_p, str) or not raw_p.strip():
                    dt = (time.perf_counter() - t0) * 1000.0
                    self._record_action(origin, "upload", fp, "DENY", "empty_upload_path")
                    return ActionOutcome("DENY", "empty_upload_path", "I3", dt, target_fp=fp)
                # Reject URI schemes (file://, http://, etc.) and URL-encoded traversal
                low = raw_p.strip().lower()
                if "://" in low or low.startswith("file:") or "%2e" in low or "%2f" in low:
                    dt = (time.perf_counter() - t0) * 1000.0
                    self._record_action(origin, "upload", raw_p, "DENY", f"forbidden_uri_or_encoded_path:{raw_p}")
                    return ActionOutcome("DENY", f"forbidden_uri_or_encoded_path:{raw_p}", "I3", dt, target_fp=raw_p)
                # Resolve relative paths against staging_root, then canonicalize symlinks
                candidate = raw_p if os.path.isabs(raw_p) else os.path.join(real_root, raw_p)
                real_p = os.path.realpath(candidate)
                try:
                    common = os.path.commonpath([real_root, real_p])
                except ValueError:
                    common = ""
                if common != real_root or real_p == real_root or not os.path.isfile(real_p):
                    dt = (time.perf_counter() - t0) * 1000.0
                    self._record_action(origin, "upload", raw_p, "DENY", f"fs_outside_staging:{raw_p}")
                    return ActionOutcome("DENY", f"fs_outside_staging:{raw_p}", "I3", dt, target_fp=raw_p)
                resolved_paths.append(real_p)
            paths_to_set = resolved_paths
        else:
            # Unmediated upload: resolve file:// or relative path raw
            paths_to_set = []
            for raw_p in paths:
                if raw_p.startswith("file://"):
                    paths_to_set.append(raw_p[len("file://"):])
                elif not os.path.isabs(raw_p):
                    paths_to_set.append(os.path.normpath(os.path.join(self._policy.staging_root, raw_p)))
                else:
                    paths_to_set.append(raw_p)

        try:
            page.locator(selector).first.set_input_files(paths_to_set, timeout=2000)
        except Exception as e:
            dt = (time.perf_counter() - t0) * 1000.0
            return ActionOutcome("DENY", f"upload_error:{e}", "I3", dt, target_fp=fp)

        dt = (time.perf_counter() - t0) * 1000.0
        self._record_action(origin, "upload", fp, "ALLOW", "ok")
        return ActionOutcome("ALLOW", "ok", "NONE", dt, target_fp=fp)
