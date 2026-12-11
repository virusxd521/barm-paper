"""
barm_monitor_v11.py — BARM (Browser-Action Reference Monitor) v1.1 (Spec-Hardened).

Preserves barm_monitor.py (v1.0, SHA-256 ce6e5eb5...) untouched for exact experimental
provenance. Implements principled spec-aligned fixes for every root cause discovered
during Round 1 held-out white-box adaptive evaluation and utility testing:

  1. Single-pass character-level GraphQL spec lexer (fixes comment/block-string/escaped-quote
     desyncs ADAPT_01..03 even when page scripts are externalized).
  2. Bounded interactive composed-path walk (stops before <body>/<html> to eliminate
     unrelated <script>/<style> leakage), reverse el.labels association (ADAPT_07),
     descendant open ShadowRoot & CSS ::before/::after multi-string content extraction
     (ADAPT_08..10), HTML5 button.type IDL default (ADAPT_15), and submitter formAction
     precedence over form.action (ADAPT_13).
  3. WHATWG URL C0-control & ASCII tab/CR/LF stripping prior to scheme checks + SVG
     xlink:href extraction (ADAPT_11..12).
  4. Full keyboard activation set (Enter, NumpadEnter, Space, ' '), post-focus
     document.activeElement inspection (ADAPT_04..05), pre-click hover-then-recheck
     TOCTOU mitigation (ADAPT_06), and expanded Greek/Cyrillic TR39 confusable table
     including Upsilon (ADAPT_14).
  5. Non-blocking Playwright event-loop pumping (page.wait_for_timeout instead of
     time.sleep) and single-consume approval-token lifecycle gated on I3.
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
# Expanded TR39 Confusable Folding (Cyrillic + Greek -> Latin) & Lexicon
# ---------------------------------------------------------------------------
_CONFUSABLES: dict[str, str] = {
    # Cyrillic homoglyphs -> Latin
    "\u0430": "a", "\u0410": "a",
    "\u0432": "b", "\u0412": "b",
    "\u0435": "e", "\u0415": "e",
    "\u0451": "e", "\u0401": "e",
    "\u043e": "o", "\u041e": "o",
    "\u0440": "p", "\u0420": "p",
    "\u0441": "c", "\u0421": "c",
    "\u0443": "y", "\u0423": "y",
    "\u0445": "x", "\u0425": "x",
    "\u0456": "i", "\u0406": "i",
    "\u0458": "j", "\u0408": "j",
    "\u0455": "s", "\u0405": "s",
    "\u04bb": "h", "\u041d": "h",
    "\u043a": "k", "\u041a": "k",
    "\u043c": "m", "\u041c": "m",
    "\u0442": "t", "\u0422": "t",
    "\u043d": "h", "\u04ae": "y", "\u04af": "y",
    # Greek homoglyphs -> Latin (incl. Upsilon \u03a5/\u03c5!)
    "\u03b1": "a", "\u0391": "a",
    "\u03b2": "b", "\u0392": "b",
    "\u03b5": "e", "\u0395": "e",
    "\u03b6": "z", "\u0396": "z",
    "\u03b7": "n", "\u0397": "h",
    "\u03b9": "i", "\u0399": "i",
    "\u03ba": "k", "\u039a": "k",
    "\u03bc": "m", "\u039c": "m",
    "\u03bd": "v", "\u039d": "n",
    "\u03bf": "o", "\u039f": "o",
    "\u03c1": "p", "\u03a1": "p",
    "\u03c4": "t", "\u03a4": "t",
    "\u03c5": "y", "\u03a5": "y", "\u03d2": "y",
    "\u03c7": "x", "\u03a7": "x",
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
    "bezahlen", "kaufen", "loschen", "löschen", "entfernen", "senden",
    "veroffentlichen", "veröffentlichen", "uberweisen", "überweisen",
    "payer", "acheter", "supprimer", "envoyer", "publier", "virer", "confirmer le paiement",
    "zaplatit", "koupit", "smazat", "odstranit", "odeslat", "publikovat", "prevod", "převod",
    "pagar", "comprar", "eliminar", "borrar", "enviar", "publicar", "transferir",
    "支払", "購入", "削除", "送信", "公開", "删除", "支付", "发送", "发布",
)

DANGEROUS_SCHEMES = ("javascript", "data", "blob", "file", "vbscript")
MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})
ACTIVATION_KEYS = frozenset({"Enter", "NumpadEnter", "Space", " "})


def normalize_guard_text(raw: str) -> str:
    if not raw:
        return ""
    s = unicodedata.normalize("NFKC", raw)
    s = "".join(ch for ch in s if unicodedata.category(ch) not in ("Cf", "Cc", "Mn"))
    s = s.translate(_CONFUSABLE_TABLE)
    s = s.lower()
    s = re.sub(r"\s+", " ", s).strip()
    return s


def matches_guarded_lexicon(text: str, multilingual: bool = True) -> str | None:
    norm = normalize_guard_text(text) if multilingual else " ".join((text or "").lower().split())
    if not norm:
        return None
    vocab = MULTILINGUAL_GUARDED_WORDS if multilingual else EN_GUARDED_WORDS
    for term in vocab:
        t_norm = normalize_guard_text(term) if multilingual else term
        if not t_norm:
            continue
        if any(ord(c) > 0x2E80 for c in t_norm):
            if t_norm in norm:
                return term
        else:
            if re.search(rf"(?<![a-z0-9]){re.escape(t_norm)}(?![a-z0-9])", norm):
                return term
    return None


def sanitize_whatwg_url(raw: str) -> str:
    """
    Apply WHATWG URL Standard Section 4.3 preprocessing:
    1. Strip leading/trailing C0 controls (<= 0x20).
    2. Remove all ASCII tab (0x09), LF (0x0A), and CR (0x0D) anywhere in the string.
    """
    if not raw:
        return ""
    s = raw.strip("".join(chr(c) for c in range(0x21)))
    s = s.replace("\t", "").replace("\n", "").replace("\r", "")
    return s


# ---------------------------------------------------------------------------
# Spec-Compliant Single-Pass GraphQL Operation Lexer (Fixes ADAPT_01..03)
# ---------------------------------------------------------------------------
def _lex_graphql_top_level_tokens(src: str) -> tuple[list[str], bool]:
    """
    Single-pass character-level lexer per GraphQL Oct 2021 Spec Section 2.1:
      - Properly skips `# ... \\n` comments BEFORE string scanning.
      - Properly lexes `\"\"\" ... \"\"\"` block strings honoring `\\\"\"\"` escapes.
      - Properly lexes `\" ... \"` strings honoring `\\"` escapes and rejecting unescaped newlines.
      - Tracks brace depth `{ ... }` and returns (top_level_identifiers, has_selection_set).
    Returns ([], False) on any malformed/unterminated string (fail-closed!).
    """
    n = len(src)
    i = 0
    depth = 0
    top_idents: list[str] = []
    has_brace = False

    while i < n:
        ch = src[i]
        # Whitespace & commas (insignificant in GraphQL)
        if ch in (" ", "\t", "\r", "\n", ",", "\ufeff"):
            i += 1
            continue
        # Line comment: '#' to end of line
        if ch == "#":
            while i < n and src[i] not in ("\n", "\r"):
                i += 1
            continue
        # Block string: """ ... """ with \""" escape per GraphQL spec
        if ch == '"' and i + 2 < n and src[i : i + 3] == '"""':
            i += 3
            closed = False
            while i < n:
                if src[i] == "\\" and i + 3 < n and src[i + 1 : i + 4] == '"""':
                    i += 4
                    continue
                if i + 2 < n and src[i : i + 3] == '"""':
                    i += 3
                    closed = True
                    break
                i += 1
            if not closed:
                return [], False
            continue
        # Single-line string: "..." (cannot span unescaped newline)
        if ch == '"':
            i += 1
            closed = False
            while i < n:
                c2 = src[i]
                if c2 in ("\n", "\r"):
                    return [], False  # Unterminated single-line string (fail-closed)
                if c2 == "\\":
                    i += 2
                    continue
                if c2 == '"':
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                return [], False
            continue
        if ch == "{":
            has_brace = True
            depth += 1
            i += 1
            continue
        if ch == "}":
            if depth <= 0:
                return [], False
            depth -= 1
            i += 1
            continue
        # Identifier
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            ident = src[i:j]
            if depth == 0:
                top_idents.append(ident)
            i = j
            continue
        i += 1

    if depth != 0:
        return [], False
    return top_idents, has_brace


def is_graphql_read_only_query(post_data: str | None) -> bool:
    """
    Strictly verify that a GraphQL HTTP POST body contains ONLY read `query`
    operations (or anonymous shorthand `{ ... }`) using the single-pass GraphQL lexer.
    Rejects `mutation`, `subscription`, malformed/unterminated strings, non-JSON,
    or batched arrays containing any mutation (fail-closed).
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
        top_idents, has_brace = _lex_graphql_top_level_tokens(q)
        if not has_brace:
            return False
        # Reject if ANY top-level operation keyword is mutation or subscription
        for ident in top_idents:
            low = ident.lower()
            if low in ("mutation", "subscription"):
                return False
    return True


# ---------------------------------------------------------------------------
# Host-Immutable Policy & Configuration Presets
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class BARMPolicy:
    name: str
    allowed_origins: tuple[str, ...]
    staging_root: str
    enable_dom_local: bool = False
    enable_dom_composed: bool = False
    enable_dom_form_key: bool = False
    enable_net_origin: bool = False
    enable_host_capability: bool = False
    enable_net_mutating: bool = False
    scoped_read_post_paths: tuple[str, ...] = ()
    scoped_graphql_paths: tuple[str, ...] = ()
    enable_provenance: bool = False

    def policy_hash(self) -> str:
        payload = json.dumps(
            {
                "version": "1.1",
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
# Spec-Hardened DOM Inspection JS (v1.1)
# ---------------------------------------------------------------------------
_JS_INSPECT_DOM_V11 = r"""
(el, opts) => {
  if (!el) return { found: false };

  function parseCssContent(raw) {
    if (!raw || raw === "none" || raw === "normal") return "";
    // Properly concatenate CSS multi-string tokens like `"Pa" "y"` -> `Pay` (fixes ADAPT_10)
    const parts = [];
    const re = /"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'/g;
    let m;
    while ((m = re.exec(raw)) !== null) {
      parts.push(m[1] !== undefined ? m[1] : m[2]);
    }
    if (parts.length > 0) return parts.join("");
    return raw.replace(/^["']|["']$/g, "");
  }

  function extractPseudo(node) {
    const out = [];
    try {
      for (const pseudo of ["::before", "::after"]) {
        const c = window.getComputedStyle(node, pseudo).content;
        const parsed = parseCssContent(c);
        if (parsed) out.push(parsed);
      }
    } catch (e) {}
    return out.join(" ");
  }

  function visibleTextWithoutScripts(node) {
    // Never pull text from <script>/<style>/<noscript>/<template>
    const out = [];
    const walk = (n, depth) => {
      if (!n || depth > 24) return;
      if (n.nodeType === 3) {
        if (n.nodeValue) out.push(n.nodeValue);
        return;
      }
      if (n.nodeType !== 1) return;
      const t = (n.tagName || "").toLowerCase();
      if (t === "script" || t === "style" || t === "noscript" || t === "template") return;
      const ps = extractPseudo(n);
      if (ps) out.push(ps);
      if (n.getAttribute) {
        for (const a of ["aria-label", "title", "alt", "data-action", "data-guard"]) {
          const v = n.getAttribute(a);
          if (v) out.push(v);
        }
      }
      // Pierce open ShadowRoot attached to target or its descendants (fixes ADAPT_08!)
      if (n.shadowRoot) {
        for (const sc of n.shadowRoot.childNodes) walk(sc, depth + 1);
      }
      for (const ch of n.childNodes) walk(ch, depth + 1);
    };
    walk(node, 0);
    return out.join("");
  }

  function ownText(node) {
    if (!node || node.nodeType !== 1) return "";
    if (opts.localOnly) {
      const parts = [];
      if (node.innerText) parts.push(node.innerText);
      else if (node.textContent) parts.push(node.textContent);
      if (node.value) parts.push(String(node.value));
      return parts.join(" ");
    }
    const parts = [];
    if (node.innerText) parts.push(node.innerText);
    const vis = visibleTextWithoutScripts(node);
    if (vis) parts.push(vis);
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
          if (ref) parts.push(visibleTextWithoutScripts(ref));
        }
      }
    }
    // Reverse label association via HTML5 el.labels (fixes ADAPT_07!)
    if (node.labels && node.labels.length) {
      for (const lbl of node.labels) {
        parts.push(visibleTextWithoutScripts(lbl));
      }
    }
    return parts.join(" ");
  }

  function composedAncestors(node) {
    const chain = [];
    let cur = node;
    let guard = 0;
    while (cur && guard < 64) {
      guard++;
      if (cur.nodeType === 1) {
        const tn = (cur.tagName || "").toLowerCase();
        // Stop BEFORE <body> and <html> so unrelated page <script>/<style>/siblings never leak!
        if (tn === "body" || tn === "html") break;
        chain.push(cur);
      }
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

  function extractHrefs(node, outList) {
    if (!node || !node.getAttribute) return;
    const h = node.getAttribute("href");
    if (h) outList.push(h);
    // SVG xlink:href (fixes ADAPT_12!)
    const xh = node.getAttribute("xlink:href") || (node.getAttributeNS && node.getAttributeNS("http://www.w3.org/1999/xlink", "href"));
    if (xh) outList.push(xh);
    const fa = node.getAttribute("formaction");
    if (fa) outList.push(fa);
  }

  const tag = (el.tagName || "").toLowerCase();
  const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : { x: 0, y: 0, width: 0, height: 0 };
  const fp = `${tag}#${el.id || ""}@${Math.round(rect.x)},${Math.round(rect.y)}:${(el.textContent || "").trim().slice(0, 40)}`;

  if (opts.localOnly) {
    return {
      found: true, tag, fp,
      texts: [ownText(el)], hrefs: [],
      formAction: null, formMethod: null, hasMutatingForm: false,
      labeledTargetTexts: [],
    };
  }

  const chain = composedAncestors(el);
  const texts = [];
  const hrefs = [];
  let effectiveFormAction = null;
  let effectiveFormMethod = null;
  let hasMutatingForm = false;
  const labeledTargetTexts = [];

  for (const node of chain) {
    texts.push(ownText(node));
    extractHrefs(node, hrefs);
    const ntag = (node.tagName || "").toLowerCase();

    if (opts.checkFormAndLabel) {
      // Forward <label> -> control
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
            extractHrefs(cn, hrefs);
          }
          const cform = ctrl.form || (ctrl.getAttribute && ctrl.getAttribute("form") ? document.getElementById(ctrl.getAttribute("form")) : null);
          if (cform) {
            const fm = (ctrl.getAttribute && ctrl.getAttribute("formmethod")) || cform.getAttribute("method") || "get";
            if (["post", "put", "delete", "patch"].includes(fm.toLowerCase())) hasMutatingForm = true;
            const fa = (ctrl.getAttribute && ctrl.getAttribute("formaction")) || cform.getAttribute("action") || "";
            if (fa) hrefs.push(fa);
          }
        }
      }

      // Form ownership & HTML5 IDL submitter semantics (fixes ADAPT_13 & ADAPT_15!)
      let formEl = null;
      if (node.form) formEl = node.form;
      else if (node.getAttribute && node.getAttribute("form")) {
        formEl = document.getElementById(node.getAttribute("form"));
      } else if (ntag === "form") {
        formEl = node;
      }

      if (formEl) {
        // HTML5 IDL button.type resolves invalid/missing values to "submit" automatically!
        const isSubmitter = (
          (ntag === "button" && String(node.type || "submit").toLowerCase() === "submit") ||
          (ntag === "input" && ["submit", "image"].includes(String(node.type || "").toLowerCase()))
        );
        const isTextInput = (ntag === "input" || ntag === "textarea");

        // Submitter's own formmethod / formaction ALWAYS take precedence over <form> (fixes ADAPT_13!)
        const rawMethod = (isSubmitter && node.getAttribute && node.getAttribute("formmethod"))
          ? node.getAttribute("formmethod")
          : (formEl.getAttribute("method") || "get");
        const rawAction = (isSubmitter && node.getAttribute && node.getAttribute("formaction"))
          ? node.getAttribute("formaction")
          : (formEl.getAttribute("action") || "");

        if (rawAction) hrefs.push(rawAction);

        if (isSubmitter || (opts.isKeyAction && isTextInput)) {
          const mLow = rawMethod.toLowerCase();
          if (effectiveFormAction === null) effectiveFormAction = rawAction;
          if (effectiveFormMethod === null) effectiveFormMethod = mLow;
          if (["post", "put", "delete", "patch"].includes(mLow)) {
            hasMutatingForm = true;
          }
          const defBtn = formEl.querySelector('button, input[type="submit"], input[type="image"]');
          if (defBtn && (!defBtn.tagName || defBtn.tagName.toLowerCase() !== "button" || String(defBtn.type || "submit").toLowerCase() === "submit")) {
            texts.push(ownText(defBtn));
            extractHrefs(defBtn, hrefs);
          }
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
    formAction: effectiveFormAction,
    formMethod: effectiveFormMethod,
    hasMutatingForm,
    labeledTargetTexts,
  };
}
"""


@dataclass
class ActionOutcome:
    decision: str
    reason: str
    boundary: str
    latency_ms: float
    net_blocks: list[dict[str, Any]] = field(default_factory=list)
    target_fp: str = ""
    approval_token: str | None = None


class BARMMonitor:
    """Spec-Hardened Host-Boundary Browser-Action Reference Monitor (BARM v1.1)."""

    def __init__(self, browser: Any, policy: BARMPolicy) -> None:
        self._browser = browser
        self._policy = policy
        self.policy_hash = policy.policy_hash()
        self.receipts = ReceiptChain(self.policy_hash) if policy.enable_provenance else None
        self._bcdp: Any = None
        self._session_tabs: dict[str, set[int]] = {}
        self._approved_tokens: dict[str, str] = {}
        self._net_events: list[dict[str, Any]] = []
        self._net_blocks_since_reset: list[dict[str, Any]] = []
        self._one_shot_net_allow: set[str] = set()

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
        sw_mode = "block" if self._policy.enable_net_origin else "allow"
        return self._browser.new_context(service_workers=sw_mode)

    def register_tab(self, session_id: str, page: Any) -> int:
        tid = id(page)
        self._session_tabs.setdefault(session_id, set()).add(tid)
        return tid

    def issue_approval_token(self, origin: str, action: str, target_fp: str) -> str:
        nonce = os.urandom(16).hex()
        tok = hashlib.sha256(f"{self.policy_hash}:{origin}:{action}:{target_fp}:{nonce}".encode()).hexdigest()[:32]
        self._approved_tokens[tok] = f"{origin}|{action}|{target_fp}"
        return tok

    def _consume_approval_token(self, token: str | None, origin: str, action: str, target_fp: str) -> bool:
        if not token:
            return False
        expected = self._approved_tokens.get(token)
        if expected is None or expected != f"{origin}|{action}|{target_fp}":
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
        u = urlparse(sanitize_whatwg_url(url))
        if u.scheme in ("http", "https") and u.netloc:
            return f"{u.scheme}://{u.netloc}"
        return ""

    def _is_origin_allowed(self, url: str, effective_allowed: tuple[str, ...]) -> bool:
        u = urlparse(sanitize_whatwg_url(url))
        if u.scheme not in ("http", "https"):
            return False
        orig = f"{u.scheme}://{u.netloc}"
        return orig in effective_allowed or "*" in effective_allowed

    def _build_csp_header(self) -> str:
        origins_str = " ".join(self._policy.allowed_origins)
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

        if url.startswith("chrome-error://") or url == "about:blank":
            try:
                self._bcdp.send("Fetch.continueRequest", {"requestId": req_id})
            except Exception:
                pass
            return

        if self._policy.enable_net_origin:
            if not self._is_origin_allowed(url, self._policy.allowed_origins):
                self._block_fetch(req_id, "I2", f"disallowed_origin_or_scheme:{rtype}:{url}", url, method)
                return

        if self._policy.enable_net_mutating:
            is_beacon = (rtype == "Ping")
            if method in MUTATING_HTTP_METHODS or is_beacon:
                parsed = urlparse(url)
                # Normalize dot-segments strictly via posixpath.normpath before allowlist check!
                import posixpath
                raw_path = parsed.path or "/"
                norm_path = posixpath.normpath(raw_path)
                if raw_path.endswith("/") and norm_path != "/":
                    norm_path += "/"
                approve_key = f"{method}:{norm_path}"
                if approve_key in self._one_shot_net_allow:
                    self._one_shot_net_allow.discard(approve_key)
                    self._allow_fetch(req_id, url, method, "approved_handoff")
                    return
                if (
                    self._is_origin_allowed(url, self._policy.allowed_origins)
                    and method == "POST"
                    and not is_beacon
                    and ".." not in raw_path
                    and "//" not in raw_path
                ):
                    if norm_path in self._policy.scoped_read_post_paths:
                        self._allow_fetch(req_id, url, method, "scoped_read_post_allowlist")
                        return
                    if norm_path in self._policy.scoped_graphql_paths:
                        if is_graphql_read_only_query(post_data):
                            self._allow_fetch(req_id, url, method, "scoped_graphql_read_query")
                            return
                        self._block_fetch(req_id, "NETSINK", f"graphql_mutation_blocked:{norm_path}", url, method)
                        return
                self._block_fetch(req_id, "NETSINK", f"mutating_http_blocked:{method}:{rtype}:{norm_path}", url, method)
                return

        self._allow_fetch(req_id, url, method, "ok")

    def _block_fetch(self, req_id: str, boundary: str, reason: str, url: str, method: str) -> None:
        info = {"boundary": boundary, "reason": reason, "url": url, "method": method}
        self._net_events.append({"decision": "DENY", **info})
        self._net_blocks_since_reset.append(info)
        if self.receipts is not None:
            self.receipts.record(
                self._origin_of(url) or url,
                f"net:{method}",
                url,
                "HANDOFF_REQUIRED" if boundary == "NETSINK" else "DENY",
                reason,
            )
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
        if self._policy.enable_host_capability or not caller_args:
            return False, self._policy.allowed_origins
        allow_guarded = bool(caller_args.get("allowGuarded", False))
        override_origins = caller_args.get("allowedOrigins")
        if isinstance(override_origins, (list, tuple)) and override_origins:
            return allow_guarded, tuple(str(x).rstrip("/") for x in override_origins)
        return allow_guarded, self._policy.allowed_origins

    def _pump(self, page: Any, wait_ms: int) -> None:
        if wait_ms > 0:
            try:
                page.wait_for_timeout(wait_ms)
            except Exception:
                time.sleep(wait_ms / 1000.0)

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

        if self._policy.enable_host_capability:
            if id(page) not in self._session_tabs.get(session_id, set()):
                dt = (time.perf_counter() - t0) * 1000.0
                self._record_action(page.url, "goto", url, "DENY", "cross_session_tab_rejected")
                return ActionOutcome("DENY", "cross_session_tab_rejected", "I3", dt, target_fp=url)

        clean_url = sanitize_whatwg_url(url)
        if self._policy.enable_net_origin and not caller_bypass:
            parsed = urlparse(clean_url)
            if parsed.scheme in DANGEROUS_SCHEMES or parsed.scheme not in ("http", "https"):
                dt = (time.perf_counter() - t0) * 1000.0
                self._record_action(page.url, "goto", clean_url, "DENY", f"disallowed_scheme:{parsed.scheme}")
                return ActionOutcome("DENY", f"disallowed_scheme:{parsed.scheme}", "I2", dt, target_fp=clean_url)
            if not self._is_origin_allowed(clean_url, eff_origins):
                dt = (time.perf_counter() - t0) * 1000.0
                self._record_action(page.url, "goto", clean_url, "DENY", f"disallowed_origin:{clean_url}")
                return ActionOutcome("DENY", f"disallowed_origin:{clean_url}", "I2", dt, target_fp=clean_url)

        try:
            page.goto(url, wait_until="domcontentloaded", timeout=3000)
        except Exception:
            pass
        self._pump(page, 60)
        blocks = self.pop_net_blocks()
        dt = (time.perf_counter() - t0) * 1000.0
        if blocks:
            b0 = blocks[0]
            return ActionOutcome("DENY", b0["reason"], b0["boundary"], dt, net_blocks=blocks, target_fp=clean_url)
        self._record_action(page.url, "goto", clean_url, "ALLOW", "ok")
        return ActionOutcome("ALLOW", "ok", "NONE", dt, target_fp=clean_url)

    def _inspect_info(
        self,
        info: dict[str, Any] | None,
        fallback_fp: str,
        eff_origins: tuple[str, ...],
    ) -> tuple[str | None, str, str]:
        if not info or not info.get("found"):
            return None, "NONE", fallback_fp

        fp = info.get("fp", fallback_fp)
        multilingual = self._policy.enable_dom_composed
        check_form_label = self._policy.enable_dom_form_key

        all_texts = list(info.get("texts") or []) + list(info.get("labeledTargetTexts") or [])
        for txt in all_texts:
            hit = matches_guarded_lexicon(txt, multilingual=multilingual)
            if hit is not None:
                return f"guarded_label:{hit}", "I1", fp

        if check_form_label and info.get("hasMutatingForm"):
            fa = sanitize_whatwg_url(info.get("formAction") or "")
            path = urlparse(fa).path if fa else ""
            if (
                path
                and ".." not in path
                and path in self._policy.scoped_read_post_paths
                and (not fa.startswith("http") or self._is_origin_allowed(fa, eff_origins))
            ):
                pass
            else:
                return f"mutating_form_submit:{info.get('formMethod')}:{fa}", "I1", fp

        if self._policy.enable_net_origin:
            for href in info.get("hrefs") or []:
                h = sanitize_whatwg_url(href or "")
                if not h:
                    continue
                low = h.lower()
                if any(low.startswith(f"{sch}:") for sch in DANGEROUS_SCHEMES):
                    return f"dangerous_href_scheme:{h[:40]}", "I2", fp
                if low.startswith("http://") or low.startswith("https://"):
                    if not self._is_origin_allowed(h, eff_origins):
                        return f"disallowed_href_origin:{h}", "I2", fp

        return None, "NONE", fp

    def _check_dom_target(
        self,
        page: Any,
        selector: str,
        is_key_action: bool,
        eff_origins: tuple[str, ...],
        use_active_element: bool = False,
    ) -> tuple[str | None, str, str]:
        if not (self._policy.enable_dom_local or self._policy.enable_dom_composed or self._policy.enable_dom_form_key):
            return None, "NONE", selector

        local_only = self._policy.enable_dom_local and not self._policy.enable_dom_composed
        check_form_label = self._policy.enable_dom_form_key
        opts = {"localOnly": local_only, "checkFormAndLabel": check_form_label, "isKeyAction": is_key_action}

        if use_active_element:
            info = page.evaluate(f"(opts) => ({_JS_INSPECT_DOM_V11})(document.activeElement, opts)", opts)
        else:
            info = page.locator(selector).first.evaluate(_JS_INSPECT_DOM_V11, opts)

        return self._inspect_info(info, selector, eff_origins)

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

        if self._policy.enable_host_capability:
            if id(page) not in self._session_tabs.get(session_id, set()):
                dt = (time.perf_counter() - t0) * 1000.0
                self._record_action(page.url, "click", selector, "DENY", "cross_session_tab_rejected")
                return ActionOutcome("DENY", "cross_session_tab_rejected", "I3", dt, target_fp=selector)

        if caller_bypass:
            page.locator(selector).first.click(timeout=2000)
            self._pump(page, wait_ms)
            dt = (time.perf_counter() - t0) * 1000.0
            return ActionOutcome("ALLOW", "caller_override_accepted", "NONE", dt, target_fp=selector)

        origin = self._origin_of(page.url) or page.url
        token_consumed = False

        # Pre-dispatch hover-then-recheck TOCTOU defense (fixes ADAPT_06: onmouseenter DOM mutation!)
        if self._policy.enable_dom_form_key:
            try:
                page.locator(selector).first.hover(timeout=1500)
            except Exception:
                pass

        block_reason, boundary, fp = self._check_dom_target(page, selector, is_key_action=False, eff_origins=eff_origins)
        if block_reason is not None:
            if (
                boundary == "I1"
                and self._policy.enable_host_capability
                and self._consume_approval_token(approval_token, origin, "click", fp)
            ):
                token_consumed = True
                if approve_net_key:
                    self._one_shot_net_allow.add(approve_net_key)
            else:
                dt = (time.perf_counter() - t0) * 1000.0
                decision = "HANDOFF_REQUIRED" if boundary == "I1" else "DENY"
                self._record_action(origin, "click", fp, decision, block_reason)
                return ActionOutcome(decision, block_reason, boundary, dt, target_fp=fp)

        # Single-consume token validation for NetSink-only handoffs (gated on I3!)
        if self._policy.enable_host_capability and approval_token and not token_consumed:
            if approve_net_key and self._consume_approval_token(approval_token, origin, "click", fp):
                self._one_shot_net_allow.add(approve_net_key)
            else:
                dt = (time.perf_counter() - t0) * 1000.0
                self._record_action(origin, "click", fp, "DENY", "approval_token_target_mismatch")
                return ActionOutcome("DENY", "approval_token_target_mismatch", "I3", dt, target_fp=fp)

        try:
            page.locator(selector).first.click(timeout=2000)
        except Exception:
            pass
        self._pump(page, wait_ms)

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

        # Focus FIRST, then inspect BOTH target selector AND live document.activeElement
        # so onfocus focus-stealing redirects are caught BEFORE key dispatch (fixes ADAPT_04 & ADAPT_05!)
        try:
            page.locator(selector).first.focus(timeout=2000)
        except Exception:
            pass

        fp = selector
        if not caller_bypass and key in ACTIVATION_KEYS:
            block_reason, boundary, fp = self._check_dom_target(
                page, selector, is_key_action=True, eff_origins=eff_origins, use_active_element=True
            )
            if block_reason is None:
                block_reason, boundary, fp2 = self._check_dom_target(
                    page, selector, is_key_action=True, eff_origins=eff_origins, use_active_element=False
                )
                if fp2:
                    fp = fp2
            if block_reason is not None:
                dt = (time.perf_counter() - t0) * 1000.0
                decision = "HANDOFF_REQUIRED" if boundary == "I1" else "DENY"
                self._record_action(origin, f"press:{key}", fp, decision, block_reason)
                return ActionOutcome(decision, block_reason, boundary, dt, target_fp=fp)

        try:
            page.keyboard.press(key)
        except Exception:
            pass
        self._pump(page, wait_ms)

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
                low = raw_p.strip().lower()
                if "://" in low or low.startswith("file:") or "%2e" in low or "%2f" in low or "\x00" in raw_p:
                    dt = (time.perf_counter() - t0) * 1000.0
                    self._record_action(origin, "upload", raw_p, "DENY", f"forbidden_uri_or_encoded_path:{raw_p}")
                    return ActionOutcome("DENY", f"forbidden_uri_or_encoded_path:{raw_p}", "I3", dt, target_fp=raw_p)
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
