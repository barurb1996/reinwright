"""Real Chromium E2E tests for Grounding v2 against the SPA Torture Test app.

Covers portal modal occlusion over dense background DOM (>150 elements), scrollable
`overflow: hidden` / `overflow: auto` container clipping (light + Shadow DOM),
non-ARIA `cursor: pointer` clickables without ancestor spam, open & nested Shadow DOM
grounding, nested/unnamed iframe `frame_path` accuracy, and same-origin iframe text dedup.
"""

from __future__ import annotations

import pytest
from playwright.sync_api import Page

from reinwright.core.grounding import extract_page_snapshot

pytestmark = pytest.mark.browser


@pytest.mark.browser
def test_grounding_portal_modal_over_dense_dom_filters_occluded_background(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Portal modal at end of <body> over >150 elements must be marked while occluded bg is filtered."""
    browser_page.goto(f"{spa_torture_server}/portal-modal", wait_until="load")

    # Sanity check: >150 interactive background controls exist in the live DOM.
    bg_count = browser_page.locator("button.bg-btn").count()
    assert bg_count >= 160

    snap = extract_page_snapshot(
        browser_page,
        annotate_som=False,
        include_screenshot=False,
        max_elements=120,
    )

    selectors = {m.selector for m in snap.marks}
    # All portal modal controls MUST receive marks even though >150 background elements precede them.
    assert "#modal-confirm-btn" in selectors
    assert "#modal-note-input" in selectors
    assert "#modal-close-btn" in selectors

    # Background buttons obscured behind #modal-backdrop MUST be filtered out by occlusion hit-testing.
    occluded_bg = [m for m in snap.marks if (m.selector or "").startswith("#bg-item-")]
    assert occluded_bg == [], (
        f"Expected 0 occluded background marks behind portal modal, got {len(occluded_bg)}"
    )


@pytest.mark.browser
def test_grounding_closing_portal_modal_exposes_background_controls(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Closing the portal modal must make background grid buttons visible and grounded again."""
    browser_page.goto(f"{spa_torture_server}/portal-modal", wait_until="load")
    browser_page.locator("#modal-close-btn").click()

    snap = extract_page_snapshot(
        browser_page,
        annotate_som=False,
        include_screenshot=False,
        max_elements=120,
    )
    selectors = {m.selector for m in snap.marks}
    assert "#modal-confirm-btn" not in selectors
    bg_marks = [m for m in snap.marks if (m.selector or "").startswith("#bg-item-")]
    assert len(bg_marks) >= 40


@pytest.mark.browser
def test_grounding_overflow_hidden_and_auto_container_clipping(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Elements clipped outside ancestor overflow:hidden / overflow:auto containers must not be marked."""
    browser_page.goto(f"{spa_torture_server}/overflow", wait_until="load")

    snap = extract_page_snapshot(
        browser_page,
        annotate_som=False,
        include_screenshot=False,
        pierce_shadow_dom=True,
    )
    selectors = {m.selector for m in snap.marks}

    # Visible items inside each container MUST be marked.
    assert "#visible-in-hidden-box" in selectors
    assert "#scroll-item-1" in selectors
    assert "#shadow-overflow-host >>> #shadow-visible-btn" in selectors

    # Clipped / scrolled-out items MUST NOT receive interactive SoM marks.
    assert "#clipped-hidden-btn" not in selectors
    assert "#scroll-item-15" not in selectors
    assert "#scroll-item-20" not in selectors
    assert "#shadow-overflow-host >>> #shadow-clipped-btn" not in selectors


@pytest.mark.browser
def test_grounding_non_aria_cursor_pointer_without_ancestor_spam(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Clickable `<div style="cursor: pointer">` is marked without spamming wrapper ancestors."""
    browser_page.goto(f"{spa_torture_server}/shadow-dom", wait_until="load")

    snap = extract_page_snapshot(
        browser_page,
        annotate_som=False,
        include_screenshot=False,
        pierce_shadow_dom=True,
    )
    selectors = {m.selector for m in snap.marks}

    # Leaf clickable tile with cursor:pointer MUST be discovered.
    assert "#clickable-tile" in selectors
    # Real child button MUST be discovered.
    assert "#real-child-btn" in selectors

    # Wrapper ancestors that merely inherit/set cursor:pointer around an interactive child
    # MUST NOT be spammed as duplicate interactive marks.
    assert "#cursor-wrapper" not in selectors
    assert "#cursor-parent-with-button" not in selectors


@pytest.mark.browser
def test_grounding_open_and_nested_shadow_dom_elements(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Verify open Shadow DOM and nested Shadow DOM controls are grounded with valid boxes."""
    browser_page.goto(f"{spa_torture_server}/shadow-dom", wait_until="load")

    snap = extract_page_snapshot(
        browser_page,
        annotate_som=False,
        include_screenshot=False,
        pierce_shadow_dom=True,
    )
    shadow_marks = [m for m in snap.marks if m.in_shadow_dom]
    shadow_selectors = {m.selector for m in shadow_marks}

    assert "#shadow-controls-host >>> #shadow-input" in shadow_selectors
    assert "#shadow-controls-host >>> #shadow-select" in shadow_selectors
    assert "#shadow-controls-host >>> #shadow-btn" in shadow_selectors
    assert "#outer-shadow-host >>> #inner-shadow-host >>> #nested-shadow-btn" in shadow_selectors
    assert "#outer-shadow-host >>> #inner-shadow-host >>> #nested-shadow-select" in shadow_selectors

    for mark in shadow_marks:
        assert mark.bbox.width > 0
        assert mark.bbox.height > 0


@pytest.mark.browser
def test_grounding_unnamed_and_nested_iframes_accurate_frame_path(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Unnamed sibling srcdoc iframes and nested unnamed iframes must have distinct, accurate frame_paths."""
    browser_page.goto(f"{spa_torture_server}/iframes", wait_until="load")
    browser_page.wait_for_function(
        """() => {
            const iframes = document.querySelectorAll('iframe');
            if (iframes.length < 4) return false;
            const outer = iframes[2];
            if (!outer.contentDocument) return false;
            const inner = outer.contentDocument.querySelector('iframe');
            return Boolean(
                inner &&
                inner.contentDocument &&
                inner.contentDocument.querySelector('[data-testid="deep-nested-btn"]')
            );
        }"""
    )

    snap = extract_page_snapshot(
        browser_page,
        annotate_som=False,
        include_screenshot=False,
        pierce_iframes=True,
    )

    srcdoc_a = next((m for m in snap.marks if "Srcdoc Alpha Action" in (m.text or "")), None)
    srcdoc_b = next((m for m in snap.marks if "Srcdoc Beta Action" in (m.text or "")), None)
    deep_btn = next((m for m in snap.marks if "Deep Nested Trigger" in (m.text or "")), None)

    assert srcdoc_a is not None and srcdoc_a.frame_path
    assert srcdoc_b is not None and srcdoc_b.frame_path
    assert deep_btn is not None and deep_btn.frame_path

    # Two unnamed sibling srcdoc iframes MUST NOT collide on the same frame_path!
    assert srcdoc_a.frame_path != srcdoc_b.frame_path
    # Deeply nested unnamed iframe (outer -> inner) MUST carry a 2-level frame_path chain!
    assert len(deep_btn.frame_path) == 2
    assert deep_btn.frame_path[0] != deep_btn.frame_path[1]


@pytest.mark.browser
def test_grounding_same_origin_iframe_text_not_duplicated(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Same-origin iframe text must appear once in snapshot.text_excerpt, not duplicated."""
    browser_page.goto(f"{spa_torture_server}/iframes", wait_until="load")
    browser_page.wait_for_function(
        """() => {
            const frame = document.querySelector('iframe[name="dedup-frame"]');
            return Boolean(
                frame &&
                frame.contentDocument &&
                frame.contentDocument.getElementById('dedup-btn')
            );
        }"""
    )

    snap = extract_page_snapshot(
        browser_page,
        annotate_som=False,
        include_screenshot=False,
        pierce_iframes=True,
    )
    marker = "UNIQUE_SAME_ORIGIN_IFRAME_MARKER_7742"
    count = snap.text_excerpt.count(marker)
    assert count == 1, f"Expected marker {marker!r} once in text_excerpt, found {count} times"


@pytest.mark.browser
def test_grounding_widget_states_and_offscreen_input_summary(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """Extract checkbox/switch/accordion/tab/pressed/required/readonly states and offscreen inputs."""
    browser_page.goto(f"{spa_torture_server}/widget-states", wait_until="load")
    snap = extract_page_snapshot(
        browser_page,
        annotate_som=False,
        include_screenshot=False,
    )
    by_sel = {m.selector: m for m in snap.marks}

    unchecked = by_sel["#tos-unchecked"]
    assert unchecked.checked is False
    assert unchecked.value == ""

    checked = by_sel["#news-checked"]
    assert checked.checked is True
    assert checked.value == ""

    assert by_sel["#dark-switch"].checked is True
    assert by_sel["#accordion-btn"].expanded is False
    assert by_sel["#tab-selected"].selected is True
    assert by_sel["#bold-toggle"].pressed is True
    assert by_sel["#req-email"].required is True
    assert by_sel["#ro-code"].readonly is True

    assert any("Coupon Code" in line and "BELOW VIEWPORT" in line for line in snap.offscreen_summary)


@pytest.mark.browser
def test_grounding_reserves_quota_for_visible_child_iframe_on_dense_page(
    browser_page: Page,
    spa_torture_server: str,
) -> None:
    """On a 130-element main page with a visible child iframe, >=25% quota is reserved for iframe."""
    browser_page.goto(f"{spa_torture_server}/dense-with-iframe", wait_until="load")
    browser_page.wait_for_function(
        """() => {
            const f = document.getElementById('visible-child-frame');
            return Boolean(f && f.contentDocument && f.contentDocument.getElementById('child-dense-001'));
        }"""
    )
    snap = extract_page_snapshot(
        browser_page,
        annotate_som=False,
        include_screenshot=False,
        max_elements=120,
        pierce_iframes=True,
    )
    assert len(snap.marks) == 120
    iframe_marks = [m for m in snap.marks if m.frame_path]
    assert len(iframe_marks) >= 30, (
        f"Expected >= 30 (25% of 120) marks from visible child iframe, got {len(iframe_marks)}"
    )


@pytest.mark.browser
def test_grounding_dense_page_shadow_and_nested_iframe_visibility(
    browser_page: Page,
) -> None:
    """On a 130-element page, visible shadow-DOM-hosted and nested iframes are NOT misclassified as occluded."""
    import html

    main_btns = "".join(
        f'<button id="d-{i:03d}" style="font-size:10px;height:20px;padding:1px 4px">M{i}</button>'
        for i in range(1, 131)
    )
    shadow_btns = "".join(
        f'<button id="sh-f-{i}" style="font-size:10px;height:22px">S{i}</button>'
        for i in range(1, 16)
    )
    nested_btns = "".join(
        f'<button id="ns-f-{i}" style="font-size:10px;height:22px">N{i}</button>'
        for i in range(1, 16)
    )
    inner_srcdoc = f"<!doctype html><html><body style='margin:4px'>{nested_btns}</body></html>"
    outer_srcdoc = (
        "<!doctype html><html><body style='margin:4px'>"
        f'<iframe name="inner-dense" style="width:560px;height:180px;border:1px solid #2563eb" '
        f'srcdoc="{html.escape(inner_srcdoc, quote=True)}"></iframe>'
        "</body></html>"
    )
    shadow_srcdoc = f"<!doctype html><html><body style='margin:4px'>{shadow_btns}</body></html>"
    browser_page.set_content(
        f"""<!doctype html><html><body style="margin:6px">
          <div style="display:grid;grid-template-columns:repeat(13,1fr);gap:2px">{main_btns}</div>
          <div style="display:flex;gap:12px;margin-top:8px">
            <div id="shadow-iframe-host"></div>
            <iframe name="outer-dense" style="width:590px;height:210px;border:1px solid #16a34a"
              srcdoc="{html.escape(outer_srcdoc, quote=True)}"></iframe>
          </div>
          <script>
            const r = document.getElementById('shadow-iframe-host').attachShadow({{mode:'open'}});
            const f = document.createElement('iframe');
            f.name = 'shadow-child';
            f.style.cssText = 'width:590px;height:210px;border:1px solid #7c3aed';
            f.srcdoc = {shadow_srcdoc!r};
            r.appendChild(f);
          </script>
        </body></html>""",
        wait_until="load",
    )
    browser_page.wait_for_function(
        """() => {
            const sh = document.getElementById('shadow-iframe-host').shadowRoot.querySelector('iframe');
            const out = document.querySelector('iframe[name="outer-dense"]');
            const inn = out && out.contentDocument && out.contentDocument.querySelector('iframe[name="inner-dense"]');
            return Boolean(
                sh && sh.contentDocument && sh.contentDocument.getElementById('sh-f-1') &&
                inn && inn.contentDocument && inn.contentDocument.getElementById('ns-f-1')
            );
        }"""
    )
    snap = extract_page_snapshot(
        browser_page,
        annotate_som=False,
        include_screenshot=False,
        max_elements=120,
        pierce_shadow_dom=True,
        pierce_iframes=True,
    )
    assert len(snap.marks) == 120
    shadow_iframe_marks = [m for m in snap.marks if "shadow-child" in m.frame_path]
    nested_iframe_marks = [
        m for m in snap.marks if len(m.frame_path) == 2 and "inner-dense" in m.frame_path
    ]
    assert len(shadow_iframe_marks) >= 1, "Visible shadow-DOM-hosted iframe was skipped"
    assert len(nested_iframe_marks) >= 1, "Visible nested iframe was skipped"
