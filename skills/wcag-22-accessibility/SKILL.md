---
name: wcag-22-accessibility
description: Practical WCAG 2.2 AA/AAA verification checklist for focus visibility, target sizes, keyboard flows, motion, and screen-reader announcements in web UIs.
---

# WCAG 2.2 Accessibility Checklist

Use this skill when auditing or fixing interactive web components, forms, dialogs, navigation bars, or design systems for WCAG 2.2 AA compliance.

## 1. Keyboard & Focus (WCAG 2.2)

- **Focus Not Obscured (2.4.11 AA)**: When an element receives keyboard focus, sticky headers, floating toolbars, or cookie banners must not completely hide it. Add `scroll-margin-top` / `scroll-margin-bottom` on focusable anchors and form controls.
- **Focus Appearance (2.4.13 AAA / 2.4.7 AA)**: Never remove `:focus-visible` outlines without a clear replacement. Use at least a `2px` solid ring with `>= 3:1` contrast against adjacent background colors and `outline-offset: 2px`.
- **No Keyboard Traps (2.1.2 A)**: Modals, drawers, and popovers must trap Tab inside while open, close on `Escape`, and restore focus to the triggering element on close.
- **Logical Tab Order**: Avoid positive `tabindex` (`tabindex="1"`+). Match DOM order to visual reading order.

## 2. Pointer, Touch & Dragging (WCAG 2.2)

- **Target Size Minimum (2.5.8 AA)**: Interactive controls (icon buttons, close buttons, checkboxes, pagination links) must be at least `24×24 CSS px` (aim for `44×44px` on touch devices) unless inline in text or spaced so `24px` circles do not intersect.
- **Dragging Movements (2.5.7 AA)**: Any drag-and-drop, slider, or reorder interaction must also have a single-pointer alternative (e.g. Move Up/Down buttons, click-to-set track, or numeric input).

## 3. Color, Contrast & Reduced Motion

- **Text Contrast (1.4.3 AA)**: `>= 4.5:1` for normal text, `>= 3:1` for large text (`>= 24px` or `>= 18.66px` bold).
- **Non-Text Contrast (1.4.11 AA)**: Input borders, focus rings, toggle tracks, and meaningful icons need `>= 3:1` contrast against adjacent surfaces.
- **Color Alone (1.4.1 A)**: Never convey error, status, or active state with color alone — pair with an icon, text label, or underline/border change.
- **Reduced Motion (2.3.3 AAA)**: Wrap non-essential transitions and keyframe animations in `@media (prefers-reduced-motion: reduce)` or Tailwind `motion-reduce:transition-none`.

## 4. Semantics, Forms & Live Announcements

- **Accessible Names**: Every `<button>`, `<a>`, `<input>`, and icon-only control needs visible text, an associated `<label for>`, or `aria-label` / `aria-labelledby`.
- **Error Identification & Live Regions**: Link field errors with `aria-describedby` and `aria-invalid="true"`. Announce async toasts/status changes via `role="status"` (`aria-live="polite"`) and blocking errors via `role="alert"`.
- **Headings & Landmarks**: Use one `<h1>` per page, sequential heading levels (`h1 -> h2 -> h3`), and semantic `<header>`, `<nav>`, `<main>`, `<footer>` landmarks.
