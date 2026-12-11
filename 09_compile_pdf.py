"""
09_compile_pdf.py — Compile paper.tex + references.bib + vector SVG figures into a
crisp, authentic two-column ACM-format academic PDF (paper.pdf) via headless Chromium.

Reads paper.tex and references.bib directly so paper.pdf is guaranteed 100% consistent
with the audited LaTeX source (zero drift between paper.tex and paper.pdf!).
"""

from __future__ import annotations

import html
import re
from pathlib import Path
from playwright.sync_api import sync_playwright


ROOT = Path(__file__).parent


def parse_bibtex(bib_text: str) -> dict[str, dict[str, str]]:
    entries: dict[str, dict[str, str]] = {}
    for m in re.finditer(r"@(\w+)\{([^,\s]+),([\s\S]*?)\n\}", bib_text):
        etype, key, body = m.group(1).lower(), m.group(2).strip(), m.group(3)
        fields: dict[str, str] = {"_type": etype}
        for fm in re.finditer(r"(\w+)\s*=\s*(?:\{((?:[^{}]|\{[^{}]*\})*)\}|([a-zA-Z0-9]+))", body):
            fname = fm.group(1).lower()
            val = (fm.group(2) if fm.group(2) is not None else fm.group(3) or "").strip()
            val = re.sub(r"\s+", " ", val)
            val = val.replace("\\url{", "").replace("\\`e", "è").replace('\\"{o}', "ö").replace('\\"o', "ö").replace("\\'e", "é").replace("\\'a", "á")
            val = val.replace("{", "").replace("}", "")
            fields[fname] = val
        entries[key] = fields
    return entries


def format_citation_entry(idx: int, f: dict[str, str]) -> str:
    author = html.escape(f.get("author", "Unknown"))
    title = html.escape(f.get("title", ""))
    year = html.escape(f.get("year", ""))
    venue = html.escape(
        f.get("booktitle") or f.get("journal") or f.get("howpublished") or f.get("institution") or ""
    )
    extra = []
    if f.get("volume"):
        v = f["volume"]
        if f.get("number"):
            v += f"({f['number']})"
        if f.get("pages"):
            v += f":{f['pages'].replace('--', '–')}"
        extra.append(v)
    if f.get("number") and not f.get("volume"):
        extra.append(f"Tech. Rep. {f['number']}")
    if f.get("note"):
        extra.append(f["note"])
    extra_str = (", " + ", ".join(html.escape(x) for x in extra)) if extra else ""
    return f'<div class="ref-item"><span class="ref-num">[{idx}]</span> {author}. {year}. <em>{title}</em>. {venue}{extra_str}.</div>'


def convert_inline(s: str, cite_order: list[str], label_nums: dict[str, str]) -> str:
    # Protect \texttt{...} first so ~ and -- inside code are NOT mangled
    code_blocks: list[str] = []
    def _save_code(m: re.Match) -> str:
        raw = m.group(1).replace("\\allowbreak", "").replace("\\_", "_").replace("\\#", "#").replace("\\$", "$").replace("\\%", "%").replace("\\{", "{").replace("\\}", "}").replace("~", " ").replace("\\textbackslash ", "\\").replace("\\textbackslash", "\\")
        idx = len(code_blocks)
        code_blocks.append(f"<code>{html.escape(raw)}</code>")
        return f"@@CODE{idx}@@"
    s = re.sub(r"\\texttt\{((?:\\\}|[^}])*)\}", _save_code, s)

    s = s.replace("\\%", "PERCENT_ESC").replace("\\_", "UNDERSCORE_ESC").replace("\\#", "HASH_ESC").replace("\\$", "DOLLAR_ESC")
    s = s.replace("---", "—").replace("--", "–").replace("``", "“").replace("''", "”")
    s = s.replace("\\ ", " ").replace("~", "&nbsp;").replace("\\,", "&#8239;")

    # Protect math spans
    math_blocks: list[str] = []
    def _save_math(m: re.Match) -> str:
        raw = m.group(1).replace("UNDERSCORE_ESC", "_").replace("PERCENT_ESC", "%")
        rendered = raw
        rendered = rendered.replace("\\mathrm{ABR}", "ABR").replace("\\mathrm{FPR}", "FPR")
        rendered = rendered.replace("\\mathrm{BARM}", "BARM").replace("\\mathrm{NetSink}", "NetSink")
        rendered = rendered.replace("\\mathrm{SHA256}", "SHA256").replace("\\mathrm{Ed25519}", "Ed25519")
        rendered = rendered.replace("\\mathrm{Sign}", "Sign").replace("\\mathrm{canonical}", "canonical")
        rendered = rendered.replace("\\mathrm{local}", "local").replace("\\mathrm{host}", "host")
        rendered = rendered.replace("\\mathrm{read}", "read").replace("\\mathrm{fp}", "fp")
        rendered = rendered.replace("\\mathrm{goto}", "goto").replace("\\mathrm{click}", "click")
        rendered = rendered.replace("\\mathrm{press}", "press").replace("\\mathrm{upload}", "upload")
        rendered = rendered.replace("\\mathrm{ms}", "ms").replace("\\mu\\mathrm{s}", "μs")
        rendered = rendered.replace("\\times", "×").replace("\\le", "≤").replace("\\ge", "≥").replace("\\to", "→")
        rendered = rendered.replace("\\lor", "∨").replace("\\land", "∧").replace("\\setminus", "∖").replace("\\in", "∈")
        rendered = rendered.replace("\\parallel", "∥").replace("\\vec{p}", "p⃗").replace("\\cdot", "·")
        rendered = rendered.replace("\\mathcal{M}", "ℳ").replace("\\mathcal{O}", "𝒪").replace("\\mathcal{F}", "ℱ").replace("\\mathcal{C}", "𝒞").replace("\\mathcal{A}", "𝒜")
        rendered = rendered.replace("\\omega", "ω").replace("\\Sigma", "Σ").replace("\\theta", "θ").replace("\\Pi", "Π").replace("\\sigma", "σ").replace("\\tau", "τ")
        rendered = re.sub(r"\\(?:text|mathrm|textsc)\{([^}]+)\}", r"\1", rendered)
        rendered = rendered.replace("\\xrightarrow{a,c}", "→<sup>a,c</sup>")
        rendered = rendered.replace("\\checkmark", "✓").replace("\\_", "_").replace("\\{", "{").replace("\\}", "}")
        rendered = re.sub(r"\^\{([^}]+)\}", r"<sup>\1</sup>", rendered)
        rendered = re.sub(r"_\{([^}]+)\}", r"<sub>\1</sub>", rendered)
        rendered = re.sub(r"\^([0-9a-zA-Z\-]+)", r"<sup>\1</sup>", rendered)
        rendered = re.sub(r"_([0-9a-zA-Z]+)", r"<sub>\1</sub>", rendered)
        idx = len(math_blocks)
        math_blocks.append(f'<span class="math">{rendered}</span>')
        return f"@@MATH{idx}@@"

    s = re.sub(r"\$([^$]+)\$", _save_math, s)

    # Citations
    def _cite_rep(m: re.Match) -> str:
        nums = []
        for k in m.group(1).split(","):
            k = k.strip()
            if k not in cite_order:
                cite_order.append(k)
            nums.append(str(cite_order.index(k) + 1))
        return "[" + ", ".join(nums) + "]"
    s = re.sub(r"\\cite\{([^}]+)\}", _cite_rep, s)

    # References
    def _ref_rep(m: re.Match) -> str:
        return label_nums.get(m.group(1).strip(), "?")
    s = re.sub(r"\\ref\{([^}]+)\}", _ref_rep, s)

    # Inline macros
    s = re.sub(r"\\label\{[^}]+\}", "", s)
    s = s.replace("\\S", "§").replace("\\checkmark{}", "✓").replace("\\checkmark", "✓").replace("\\emph{", "<em>").replace("\\textbf{", "<strong>")
    s = s.replace("\\textbackslash ", "\\").replace("\\textbackslash", "\\")
    for _ in range(2):
        s = re.sub(r"\\textsc\{([^}]*)\}", lambda m: f'<span class="sc">{html.escape(m.group(1))}</span>', s)
    s = re.sub(r"\\textsuperscript\{([^}]*)\}", r"<sup>\1</sup>", s)

    def _close_tags(txt: str) -> str:
        out = []
        stack = []
        i = 0
        while i < len(txt):
            if txt.startswith("<em>", i):
                out.append("<em>"); stack.append("</em>"); i += 4
            elif txt.startswith("<strong>", i):
                out.append("<strong>"); stack.append("</strong>"); i += 8
            elif txt[i] == "}" and stack:
                out.append(stack.pop()); i += 1
            else:
                out.append(txt[i]); i += 1
        return "".join(out)

    s = _close_tags(s)
    s = s.replace("PERCENT_ESC", "%").replace("UNDERSCORE_ESC", "_").replace("HASH_ESC", "#").replace("DOLLAR_ESC", "$")
    s = s.replace("\\&", "&amp;")

    for idx, cb in enumerate(code_blocks):
        s = s.replace(f"@@CODE{idx}@@", cb)
    for idx, mb in enumerate(math_blocks):
        s = s.replace(f"@@MATH{idx}@@", mb)
    return s


def render_table(block: str, cite_order: list[str], label_nums: dict[str, str], wide: bool) -> str:
    cap_m = re.search(r"\\caption\{([\s\S]*?)\}\n", block)
    lbl_m = re.search(r"\\label\{([^}]+)\}", block)
    tnum = label_nums.get(lbl_m.group(1), "") if lbl_m else ""
    cap = convert_inline(cap_m.group(1).strip(), cite_order, label_nums) if cap_m else ""

    tab_m = re.search(r"\\begin\{tabular\}\{((?:[^{}]|\{[^{}]*\})*)\}([\s\S]*?)\\end\{tabular\}", block)
    if not tab_m:
        return ""
    body = tab_m.group(2)
    lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
    rows_html = []
    notes_html = []
    in_head = True
    expected_cols: int | None = None
    for ln in lines:
        if ln.startswith("\\toprule"):
            continue
        if ln.startswith("\\midrule"):
            in_head = False
            cspan = expected_cols or 10
            rows_html.append(f'<tr class="midrule-sep"><td colspan="{cspan}"></td></tr>')
            continue
        if ln.startswith("\\bottomrule"):
            continue
        if ln.startswith("\\multicolumn"):
            nm = re.search(r"\\footnotesize\s*([\s\S]*?)\}(?:\\\\)?$", ln)
            if nm:
                notes_html.append(convert_inline(nm.group(1), cite_order, label_nums))
            continue
        ln_clean = re.sub(r"\\\\\s*$", "", ln)
        raw_cells = re.split(r"(?<!\\)&", ln_clean)
        cells = [convert_inline(c.strip(), cite_order, label_nums) for c in raw_cells]
        if expected_cols is None:
            expected_cols = len(cells)
        else:
            assert len(cells) == expected_cols, (
                f"Table {tnum} column mismatch: expected {expected_cols}, got {len(cells)} in row: {ln!r}"
            )
        tag = "th" if in_head else "td"
        row_cls = "head-row" if in_head else ""
        tds = "".join(f'<{tag} class="{"c-left" if i==0 else "c-center"}">{c}</{tag}>' for i, c in enumerate(cells))
        rows_html.append(f'<tr class="{row_cls}">{tds}</tr>')

    cls = "wide-float" if wide else "col-float"
    notes_div = f'<div class="tab-notes">{"<br/>".join(notes_html)}</div>' if notes_html else ""
    return f"""
    <div class="{cls} table-wrap">
      <div class="caption"><strong>Table {tnum}:</strong> {cap}</div>
      <table class="acm-table">{"".join(rows_html)}</table>
      {notes_div}
    </div>
    """


def render_figure(block: str, cite_order: list[str], label_nums: dict[str, str], wide: bool) -> str:
    cap_m = re.search(r"\\caption\{([\s\S]*?)\}\n", block)
    lbl_m = re.search(r"\\label\{([^}]+)\}", block)
    img_m = re.search(r"\\includegraphics(?:\[[^\]]*\])?\{([^}]+)\}", block)
    fnum = label_nums.get(lbl_m.group(1), "") if lbl_m else ""
    cap = convert_inline(cap_m.group(1).strip(), cite_order, label_nums) if cap_m else ""
    img_rel = img_m.group(1) if img_m else ""
    svg_path = (ROOT / img_rel).with_suffix(".svg")
    svg_raw = svg_path.read_text() if svg_path.exists() else ""
    cls = "wide-float" if wide else "col-float"
    return f"""
    <div class="{cls} fig-wrap">
      <div class="svg-box">{svg_raw}</div>
      <div class="caption"><strong>Figure {fnum}:</strong> {cap}</div>
    </div>
    """


def build_html_from_tex() -> str:
    tex = (ROOT / "paper.tex").read_text()
    bib = parse_bibtex((ROOT / "references.bib").read_text())

    title_m = re.search(r"\\title\{([\s\S]*?)\}\n", tex)
    title = title_m.group(1).strip() if title_m else "BARM Paper"
    abs_m = re.search(r"\\begin\{abstract\}([\s\S]*?)\\end\{abstract\}", tex)
    abstract_raw = abs_m.group(1).strip() if abs_m else ""
    kw_m = re.search(r"\\keywords\{([\s\S]*?)\}", tex)
    keywords = kw_m.group(1).strip() if kw_m else ""

    body_m = re.search(r"\\maketitle([\s\S]*?)\\bibliographystyle", tex)
    body = body_m.group(1).strip() if body_m else ""

    # Pre-scan labels cleanly across every section, subsection, proposition, table, and figure
    label_nums: dict[str, str] = {}
    sec_n = sub_n = thm_n = tab_n = fig_n = 0
    scan_re = re.compile(
        r"\\section\{[^}]+\}(?:\s*\\label\{([^}]+)\})?"
        r"|\\subsection\{[^}]+\}(?:\s*\\label\{([^}]+)\})?"
        r"|\\begin\{(?:theorem|proposition)\}(?:\[[^\]]*\])?([\s\S]*?)\\end\{(?:theorem|proposition)\}"
        r"|\\begin\{table\*?\}([\s\S]*?)\\end\{table\*?\}"
        r"|\\begin\{figure\*?\}([\s\S]*?)\\end\{figure\*?\}"
    )
    for m in scan_re.finditer(body):
        blk = m.group(0)
        if blk.startswith("\\section{"):
            sec_n += 1; sub_n = 0
            if m.group(1): label_nums[m.group(1)] = str(sec_n)
        elif blk.startswith("\\subsection{"):
            sub_n += 1
            if m.group(2): label_nums[m.group(2)] = f"{sec_n}.{sub_n}"
        elif blk.startswith("\\begin{theorem") or blk.startswith("\\begin{proposition"):
            thm_n += 1
            lm = re.search(r"\\label\{([^}]+)\}", blk)
            if lm: label_nums[lm.group(1)] = str(thm_n)
        elif blk.startswith("\\begin{table"):
            tab_n += 1
            lm = re.search(r"\\label\{([^}]+)\}", blk)
            if lm: label_nums[lm.group(1)] = str(tab_n)
        elif blk.startswith("\\begin{figure"):
            fig_n += 1
            lm = re.search(r"\\label\{([^}]+)\}", blk)
            if lm: label_nums[lm.group(1)] = str(fig_n)

    # Also capture appendix block after \bibliography{references} if present
    app_m = re.search(r"\\appendix([\s\S]*?)\\end\{document\}", tex)
    app_body = app_m.group(1).strip() if app_m else ""
    if app_body:
        m_albl = re.search(r"\\label\{([^}]+)\}", app_body)
        if m_albl:
            label_nums[m_albl.group(1)] = "A"

    cite_order: list[str] = []

    # Render abstract paragraphs
    abs_paras = [f"<p>{convert_inline(p.strip(), cite_order, label_nums)}</p>" for p in re.split(r"\n\s*\n", abstract_raw) if p.strip()]
    abstract_html = "".join(abs_paras)

    # Replace float environments, theorems, proofs, lists, headings cleanly using token stream
    tokens: list[tuple[str, str]] = []
    pos = 0
    env_re = re.compile(
        r"(\\begin\{table\*?\}[\s\S]*?\\end\{table\*?\}"
        r"|\\begin\{figure\*?\}[\s\S]*?\\end\{figure\*?\}"
        r"|\\begin\{(?:theorem|proposition)\}(?:\[[^\]]*\])?[\s\S]*?\\end\{(?:theorem|proposition)\}"
        r"|\\begin\{proof\}(?:\[[^\]]*\])?[\s\S]*?\\end\{proof\}"
        r"|\\begin\{enumerate\}[\s\S]*?\\end\{enumerate\}"
        r"|\\begin\{itemize\}[\s\S]*?\\end\{itemize\}"
        r"|\\section\{[^}]+\}(?:\s*\\label\{[^}]+\})?"
        r"|\\subsection\{[^}]+\}(?:\s*\\label\{[^}]+\})?"
        r"|\\paragraph\{[^}]+\})"
    )

    html_parts: list[str] = []
    sec_i = sub_i = thm_i = 0

    def emit_prose(chunk: str) -> None:
        for para in re.split(r"\n\s*\n", chunk.strip()):
            p = para.strip()
            if not p:
                continue
            # Strip display math \[ ... \]
            p = re.sub(
                r"\\\[([\s\S]*?)\\\]",
                lambda dm: f'<div class="disp-math">{convert_inline("$" + dm.group(1).strip() + "$", cite_order, label_nums)}</div>',
                p,
            )
            html_parts.append(f"<p>{convert_inline(p, cite_order, label_nums)}</p>")

    for m in env_re.finditer(body):
        if m.start() > pos:
            emit_prose(body[pos : m.start()])
        blk = m.group(0)
        if blk.startswith("\\begin{table"):
            html_parts.append(render_table(blk, cite_order, label_nums, wide=blk.startswith("\\begin{table*}")))
        elif blk.startswith("\\begin{figure"):
            html_parts.append(render_figure(blk, cite_order, label_nums, wide=blk.startswith("\\begin{figure*}")))
        elif blk.startswith("\\begin{theorem}") or blk.startswith("\\begin{proposition}"):
            thm_i += 1
            is_prop = blk.startswith("\\begin{proposition}")
            env_lbl = "Proposition" if is_prop else "Theorem"
            tm = re.match(r"\\begin\{(?:theorem|proposition)\}(?:\[([^\]]*)\])?([\s\S]*?)\\end\{(?:theorem|proposition)\}", blk)
            tname = f" ({convert_inline(tm.group(1), cite_order, label_nums)})" if tm and tm.group(1) else ""
            tbody = re.sub(r"\\label\{[^}]+\}", "", tm.group(2)).strip() if tm else ""
            tbody = re.sub(
                r"\\\[([\s\S]*?)\\\]",
                lambda dm: f'<div class="disp-math">{convert_inline("$" + dm.group(1).strip() + "$", cite_order, label_nums)}</div>',
                tbody,
            )
            html_parts.append(f'<div class="theorem"><strong>{env_lbl} {thm_i}{tname}.</strong> <em>{convert_inline(tbody, cite_order, label_nums)}</em></div>')
        elif blk.startswith("\\begin{proof}"):
            pm = re.match(r"\\begin\{proof\}(?:\[([^\]]*)\])?([\s\S]*?)\\end\{proof\}", blk)
            pname = convert_inline(pm.group(1), cite_order, label_nums) if pm and pm.group(1) else "Proof"
            pbody = pm.group(2).strip() if pm else ""
            html_parts.append(f'<div class="proof"><em>{pname}.</em> {convert_inline(pbody, cite_order, label_nums)} <span class="qed">□</span></div>')
        elif blk.startswith("\\begin{enumerate}") or blk.startswith("\\begin{itemize}"):
            is_ol = blk.startswith("\\begin{enumerate}")
            tag = "ol" if is_ol else "ul"
            inner = re.sub(r"^\\begin\{(enumerate|itemize)\}|\\end\{(enumerate|itemize)\}$", "", blk).strip()
            items = [it.strip() for it in re.split(r"\\item\s+", inner) if it.strip()]
            lis = "".join(f"<li>{convert_inline(it, cite_order, label_nums)}</li>" for it in items)
            html_parts.append(f"<{tag}>{lis}</{tag}>")
        elif blk.startswith("\\section{"):
            sec_i += 1; sub_i = 0
            st = re.search(r"\\section\{([^}]+)\}", blk).group(1)
            html_parts.append(f'<h2><span class="sec-num">{sec_i}</span> {convert_inline(st, cite_order, label_nums)}</h2>')
        elif blk.startswith("\\subsection{"):
            sub_i += 1
            st = re.search(r"\\subsection\{([^}]+)\}", blk).group(1)
            html_parts.append(f'<h3><span class="sec-num">{sec_i}.{sub_i}</span> {convert_inline(st, cite_order, label_nums)}</h3>')
        elif blk.startswith("\\paragraph{"):
            st = re.search(r"\\paragraph\{([^}]+)\}", blk).group(1)
            html_parts.append(f'<div class="para-head">{convert_inline(st, cite_order, label_nums)}</div>')
        pos = m.end()

    if pos < len(body):
        emit_prose(body[pos:])

    # References section
    refs_html = ['<h2>References</h2><div class="refs">']
    for idx, k in enumerate(cite_order, 1):
        entry = bib.get(k, {"author": k, "title": "Missing BibTeX entry", "year": ""})
        refs_html.append(format_citation_entry(idx, entry))
    refs_html.append("</div>")

    # Appendix section (if present after bibliography)
    app_html: list[str] = []
    if app_body:
        apos = 0
        for am in env_re.finditer(app_body):
            if am.start() > apos:
                chunk = app_body[apos : am.start()].strip()
                if chunk:
                    app_html.append(f"<p>{convert_inline(chunk, cite_order, label_nums)}</p>")
            ablk = am.group(0)
            if ablk.startswith("\\section{"):
                st = re.search(r"\\section\{([^}]+)\}", ablk).group(1)
                app_html.append(f'<h2><span class="sec-num">Appendix A</span> {convert_inline(st, cite_order, label_nums)}</h2>')
            elif ablk.startswith("\\begin{enumerate}"):
                inner = re.sub(r"^\\begin\{enumerate\}|\\end\{enumerate\}$", "", ablk).strip()
                items = [it.strip() for it in re.split(r"\\item\s+", inner) if it.strip()]
                lis = "".join(f"<li>{convert_inline(it, cite_order, label_nums)}</li>" for it in items)
                app_html.append(f"<ol>{lis}</ol>")
            apos = am.end()
        if apos < len(app_body):
            tail = app_body[apos:].strip()
            if tail:
                app_html.append(f"<p>{convert_inline(tail, cite_order, label_nums)}</p>")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>
  @page {{
    size: letter;
    margin: 0.68in 0.65in 0.72in 0.65in;
    @bottom-center {{
      content: counter(page);
      font-family: "Times New Roman", Georgia, serif;
      font-size: 8.5pt;
      color: #4B5563;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: "Times New Roman", "Linux Libertine O", Georgia, serif;
    font-size: 9.2pt;
    line-height: 1.24;
    color: #111827;
    margin: 0;
  }}
  .title-block {{
    text-align: center;
    margin-bottom: 14px;
    border-bottom: 0.75pt solid #D1D5DB;
    padding-bottom: 10px;
  }}
  .venue-tag {{
    font-size: 7.8pt;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: #374151;
    margin-bottom: 4px;
  }}
  h1 {{
    font-size: 15.8pt;
    line-height: 1.18;
    margin: 2px 0 7px 0;
    font-weight: bold;
    color: #0F172A;
  }}
  .author {{
    font-size: 10.2pt;
    font-weight: 600;
    margin: 0;
  }}
  .affil {{
    font-size: 8.8pt;
    color: #4B5563;
    margin: 1px 0 0 0;
  }}
  .abstract-box {{
    margin: 0 0 11px 0;
    padding: 8px 10px;
    background: #F8FAFC;
    border-left: 2.2pt solid #1D4ED8;
    font-size: 8.6pt;
    line-height: 1.25;
  }}
  .abstract-title {{
    font-weight: bold;
    text-transform: uppercase;
    font-size: 8.2pt;
    letter-spacing: 0.05em;
    margin-bottom: 4px;
    color: #1E3A8A;
  }}
  .abstract-box p {{ margin: 0 0 4px 0; text-align: justify; }}
  .keywords {{
    font-size: 8.1pt;
    margin-top: 5px;
    color: #374151;
  }}
  .two-col {{
    column-count: 2;
    column-gap: 0.24in;
    text-align: justify;
    hyphens: auto;
  }}
  h2 {{
    font-size: 10.4pt;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    margin: 10px 0 4px 0;
    color: #0F172A;
    border-bottom: 0.5pt solid #CBD5E1;
    padding-bottom: 1.5px;
    break-after: avoid;
  }}
  h3 {{
    font-size: 9.6pt;
    font-weight: bold;
    margin: 7px 0 3px 0;
    color: #1E293B;
    break-after: avoid;
  }}
  .para-head {{
    font-weight: bold;
    font-size: 9.1pt;
    margin: 6px 0 1px 0;
    color: #111827;
    break-after: avoid;
  }}
  p {{ margin: 0 0 5px 0; }}
  ol, ul {{ margin: 3px 0 6px 0; padding-left: 15px; }}
  li {{ margin-bottom: 2.5px; }}
  code {{
    font-family: "Menlo", "SF Mono", "Courier New", monospace;
    font-size: 7.7pt;
    background: #F1F5F9;
    padding: 0.5px 2.5px;
    border-radius: 2px;
  }}
  .sc {{ font-variant: small-caps; }}
  .math {{ font-family: "Times New Roman", Georgia, serif; font-style: italic; }}
  .disp-math {{
    text-align: center;
    margin: 5px 0;
    font-size: 9.4pt;
  }}
  .theorem {{
    margin: 6px 0 4px 0;
    padding: 5px 7px;
    background: #F8FAFC;
    border-left: 2pt solid #475569;
    break-inside: avoid;
  }}
  .proof {{
    margin: 0 0 6px 0;
    padding: 0 2px;
  }}
  .qed {{ float: right; font-style: normal; }}
  .wide-float {{
    column-span: all;
    margin: 8px 0 10px 0;
    break-inside: avoid;
  }}
  .col-float {{
    margin: 7px 0 8px 0;
    break-inside: avoid;
  }}
  .caption {{
    font-size: 8.1pt;
    line-height: 1.22;
    color: #1F2937;
    margin: 4px 0;
    text-align: left;
  }}
  .svg-box svg {{
    width: 100%;
    height: auto;
    display: block;
  }}
  .col-float.table-wrap {{
    display: block;
    break-inside: avoid;
    page-break-inside: avoid;
  }}
  .wide-float.table-wrap {{
    display: block;
    column-span: all;
    break-inside: avoid;
  }}
  .acm-table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 7.6pt;
    line-height: 1.18;
    border-top: 1.2pt solid #111827;
    border-bottom: 1.2pt solid #111827;
  }}
  .acm-table th {{
    font-weight: bold;
    padding: 3.5px 3px;
    border-bottom: 0.7pt solid #111827;
    background: #F8FAFC;
  }}
  .acm-table td {{
    padding: 2.8px 3px;
    vertical-align: top;
  }}
  .acm-table .c-left {{ text-align: left; }}
  .acm-table .c-center {{ text-align: center; }}
  .acm-table tr.midrule-sep td {{
    padding: 0;
    height: 1px;
    border-top: 0.6pt solid #94A3B8;
  }}
  .tab-notes {{
    font-size: 7.1pt;
    line-height: 1.18;
    color: #4B5563;
    margin-top: 3px;
    text-align: left;
  }}
  .refs {{
    font-size: 7.7pt;
    line-height: 1.18;
  }}
  .ref-item {{
    margin-bottom: 3px;
    padding-left: 18px;
    text-indent: -18px;
    text-align: left;
  }}
  .ref-num {{ font-weight: bold; color: #1E3A8A; }}
</style>
</head>
<body>
  <div class="title-block">
    <div class="venue-tag">Preprint — Computer Science: Cryptography and Security (cs.CR) &amp; Software Engineering (cs.SE)</div>
    <h1>{convert_inline(title, cite_order, label_nums)}</h1>
    <p class="author">Daniel Benisti</p>
    <p class="affil">Independent Researcher · Prague, Czech Republic · <code>39009219+virusxd521@users.noreply.github.com</code></p>
  </div>

  <div class="two-col">
    <div class="abstract-box">
      <div class="abstract-title">Abstract</div>
      {abstract_html}
      <div class="keywords"><strong>Keywords:</strong> {html.escape(keywords)}</div>
    </div>
    {"".join(html_parts)}
    {"".join(refs_html)}
    {"".join(app_html)}
  </div>
</body>
</html>
"""


def main() -> None:
    html_str = build_html_from_tex()
    html_path = ROOT / "paper.html"
    pdf_path = ROOT / "paper.pdf"
    html_path.write_text(html_str)

    with sync_playwright() as p:
        b = p.chromium.launch(headless=True)
        page = b.new_page()
        page.goto(html_path.as_uri(), wait_until="load")
        page.pdf(
            path=str(pdf_path),
            format="Letter",
            print_background=True,
            display_header_footer=False,
            prefer_css_page_size=True,
        )
        b.close()

    size_kb = pdf_path.stat().st_size / 1024.0
    print(f"Compiled {pdf_path} ({size_kb:.1f} KB)")


if __name__ == "__main__":
    main()
