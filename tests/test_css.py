"""The design system stays central: app.css components use tokens, not raw values.

Rules (see the header of vunscan/static/app.css):
  * colours (#hex, rgb(), rgba()) appear only in the :root token block;
  * spacing, radius, font size and durations in components come from tokens
    (hairlines of 0-2px are allowed; layout widths/heights are geometry, not tokens);
  * every var() used is defined, and every token defined is used;
  * every class the stylesheet styles is used by a template, the JS or the Python code.
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1] / "vunscan"
CSS = (ROOT / "static" / "app.css").read_text(encoding="utf-8")
NO_COMMENTS = re.sub(r"/\*.*?\*/", "", CSS, flags=re.S)
SPLIT = NO_COMMENTS.index("*{box-sizing:border-box}")
TOKENS, COMPONENTS = NO_COMMENTS[:SPLIT], NO_COMMENTS[SPLIT:]

# Complete sets kept whole on purpose (the system palette and the HIG type ramp).
PALETTE_OK = {"--indigo-ink", "--purple-ink", "--teal-ink", "--fs-title2", "--fs-title3", "--pink", "--pink-ink"}
# Custom properties set per element (e.g. by a modifier class), not global tokens.
LOCAL = {"--c", "--ci", "--k", "--callout-bg"}
SCALED = ("padding", "margin", "gap", "row-gap", "column-gap", "border-radius", "font-size", "font")


def _declarations(css):
    for m in re.finditer(r"(?<![\w-])([a-z-]+)\s*:\s*([^;{}]+)", css):
        yield m.group(1), m.group(2)


def test_no_raw_colours_outside_tokens():
    bad = re.findall(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", re.sub(r"url\([^)]*\)", "", COMPONENTS))
    assert not bad, f"raw colours in components: {bad}"


def test_spacing_radius_type_come_from_tokens():
    bad = []
    for prop, val in _declarations(COMPONENTS):
        if prop not in SCALED and not prop.startswith(("padding-", "margin-")):
            continue
        for px in re.findall(r"(?<![\w.-])(\d+(?:\.\d+)?)px", val):
            if float(px) > 2:
                bad.append(f"{prop}:{val}")
    assert not bad, "use a --sp-/--r-/--fs- token:\n" + "\n".join(bad)


def test_durations_come_from_tokens():
    for prop, val in _declarations(COMPONENTS):
        if prop.startswith(("transition", "animation")):
            assert not re.search(r"(?<![\w.-])\d*\.?\d+m?s\b", val), f"{prop}:{val}"


def test_every_var_is_defined_and_every_token_used():
    defined = set(re.findall(r"(--[\w-]+)\s*:", NO_COMMENTS))
    used = set(re.findall(r"var\((--[\w-]+)", NO_COMMENTS))
    assert not (used - defined - LOCAL), f"undefined: {sorted(used - defined - LOCAL)}"
    assert not (defined - used - PALETTE_OK - LOCAL), f"unused tokens: {sorted(defined - used - PALETTE_OK - LOCAL)}"


def test_every_styled_class_is_used():
    selectors = re.sub(r"\{[^{}]*\}", "{}", re.sub(r"\{[^{}]*\}", "{}", re.sub(r"url\([^)]*\)", "", NO_COMMENTS)))
    classes = set(re.findall(r"\.([a-zA-Z][\w-]*)", selectors))
    source = "".join(p.read_text(encoding="utf-8") for ext in ("*.html", "*.js", "*.py") for p in ROOT.rglob(ext))
    dynamic = ("sev-", "st-", "fix-")  # built as sev-{{ severity }} / st-{{ status }} / fix-{{ code }}
    unused = sorted(c for c in classes if c not in source and not c.startswith(dynamic))
    assert not unused, f"styled but never used: {unused}"


def test_every_class_in_the_templates_is_styled_or_a_known_script_hook():
    """A class written in a template but defined nowhere (like 'mb-2' was) silently does nothing."""
    defined = set(re.findall(r"\.([a-zA-Z][\w-]*)", CSS))
    hooks = {"row-check", "tab-pane", "dur", "import-actions", "detail-main", "detail-side"}   # used by app.js / layout only
    missing = set()
    for f in (ROOT / "templates").glob("*.html"):
        if f.name.startswith("email"):
            continue
        for m in re.finditer(r'class="([^"]*)"', f.read_text(encoding="utf-8")):
            for c in re.sub(r"\{\{.*?\}\}|\{%.*?%\}", " ", m.group(1)).split():
                if re.fullmatch(r"[a-zA-Z][\w]*(?:-[\w]+)*", c) and c not in defined and c not in hooks:
                    missing.add(f"{f.name}: {c}")
    assert not missing, sorted(missing)


def test_no_inline_styles_or_raw_colours_in_page_templates():
    """The CSP blocks style="" anyway; colours belong to tokens so dark mode follows them."""
    bad = []
    for f in (ROOT / "templates").glob("*.html"):
        if f.name.startswith("email"):
            continue                      # emails are sent, not served: inline styles are how email works
        t = f.read_text(encoding="utf-8")
        bad += [f"{f.name}: style=" for _ in re.finditer(r"\sstyle=\"", t)]
        bad += [f"{f.name}: {m.group(0)}" for m in re.finditer(r"(?:fill|stroke|color)=\"#[0-9a-fA-F]{3,8}\"", t)]
    assert not bad, bad


def test_rules_and_labels_are_defined_once():
    """Which statuses need a note, sidebar labels and badges: one definition each, read everywhere else."""
    from vunscan import health
    js = (ROOT / "static/app.js").read_text(encoding="utf-8")
    assert not re.search(r"\[\s*'(risk_accepted|not_affected|mitigated|eol)'", js), "status rules belong in statuses.py"
    assert set(health.MESSAGES) <= set(health.LABELS) and set(health.NOTES) <= set(health.NOTE_LABELS)
    for f in (ROOT / "templates").glob("*.html"):
        text = f.read_text(encoding="utf-8")
        if f.name != "_macros.html" and not f.name.startswith("email"):
            assert 'class="badge kev"' not in text, f"{f.name}: use kev_badge()"
            assert "attack chance" not in text, f"{f.name}: use attack_badge()"


def test_small_sizes_are_tokens():
    """Dots, the smallest icons and touch targets are named once in :root."""
    body = CSS[CSS.index("}") + 1:]   # after the token block
    for size in ("6px", "7px", "8px", "12px", "18px", "22px", "26px", "28px", "32px", "44px", "64px"):
        assert not re.search(rf"(width|height):{size}\b", body), f"{size} written out: use a token"


def test_one_back_link_style():
    for f in (ROOT / "templates").glob("*.html"):
        if f.name != "_macros.html":
            assert 'class="back"' not in f.read_text(encoding="utf-8"), f"{f.name}: use back()"
