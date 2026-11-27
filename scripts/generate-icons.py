#!/usr/bin/env python3
"""Generate AdShield's precision vector icon suite and render crisp supersampled PNG assets."""

from __future__ import annotations

import math
import subprocess
import tempfile
from pathlib import Path
from PIL import Image


def apple_continuous_squircle_path(x: float, y: float, size: float, radius: float) -> str:
    """Exact Apple G2 continuous-corner squircle (iOS/macOS BorderCurve::Continuous / Figma 60% smoothing).

    Produces genuinely flat straight edges along the center span with zero curvature jump
    into the corners—matching native macOS Sequoia & Big Sur HIG icon silhouettes.
    """
    r = radius
    # Apple / Figma 60% continuous smoothing parameters
    # Corner span extends p = 1.528665 * r along each edge from the corner vertex
    p = min(size * 0.5, r * 1.528665)
    # Cubic Bezier knot offsets normalized to r (derived from Apple CALayer continuous corner curve)
    a = r * 1.088493
    b = r * 0.868407
    c = r * 0.631494
    d = r * 0.372824
    e = r * 0.169060
    f = r * 0.074911

    x0, y0 = x, y
    x1, y1 = x + size, y + size

    # Trace clockwise starting on the top edge after the top-left continuous corner
    return " ".join(
        [
            f"M {x0 + p:.2f} {y0:.2f}",
            # Top straight edge
            f"L {x1 - p:.2f} {y0:.2f}",
            # Top-right continuous corner (3 smooth cubic segments)
            f"C {x1 - a:.2f} {y0:.2f}, {x1 - b:.2f} {y0:.2f}, {x1 - c:.2f} {y0 + f:.2f}",
            f"C {x1 - d:.2f} {y0 + e:.2f}, {x1 - e:.2f} {y0 + d:.2f}, {x1 - f:.2f} {y0 + c:.2f}",
            f"C {x1:.2f} {y0 + b:.2f}, {x1:.2f} {y0 + a:.2f}, {x1:.2f} {y0 + p:.2f}",
            # Right straight edge
            f"L {x1:.2f} {y1 - p:.2f}",
            # Bottom-right continuous corner
            f"C {x1:.2f} {y1 - a:.2f}, {x1:.2f} {y1 - b:.2f}, {x1 - f:.2f} {y1 - c:.2f}",
            f"C {x1 - e:.2f} {y1 - d:.2f}, {x1 - d:.2f} {y1 - e:.2f}, {x1 - c:.2f} {y1 - f:.2f}",
            f"C {x1 - b:.2f} {y1:.2f}, {x1 - a:.2f} {y1:.2f}, {x1 - p:.2f} {y1:.2f}",
            # Bottom straight edge
            f"L {x0 + p:.2f} {y1:.2f}",
            # Bottom-left continuous corner
            f"C {x0 + a:.2f} {y1:.2f}, {x0 + b:.2f} {y1:.2f}, {x0 + c:.2f} {y1 - f:.2f}",
            f"C {x0 + d:.2f} {y1 - e:.2f}, {x0 + e:.2f} {y1 - d:.2f}, {x0 + f:.2f} {y1 - c:.2f}",
            f"C {x0:.2f} {y1 - b:.2f}, {x0:.2f} {y1 - a:.2f}, {x0:.2f} {y1 - p:.2f}",
            # Left straight edge
            f"L {x0:.2f} {y0 + p:.2f}",
            # Top-left continuous corner
            f"C {x0:.2f} {y0 + a:.2f}, {x0:.2f} {y0 + b:.2f}, {x0 + f:.2f} {y0 + c:.2f}",
            f"C {x0 + e:.2f} {y0 + d:.2f}, {x0 + d:.2f} {y0 + e:.2f}, {x0 + c:.2f} {y0 + f:.2f}",
            f"C {x0 + b:.2f} {y0:.2f}, {x0 + a:.2f} {y0:.2f}, {x0 + p:.2f} {y0:.2f}",
            "Z",
        ]
    )


def smooth_scallop_path(
    cx: float,
    cy: float,
    r_base: float,
    amp: float,
    lobes: int = 10,
    phase: float = -math.pi / 2.0,
    steps: int = 200,
) -> str:
    """Mathematically smooth polar harmonic 10-lobe FlClash scalloped halo."""
    pts = []
    for i in range(steps):
        theta = (i / steps) * 2.0 * math.pi
        r = r_base + amp * math.cos(lobes * (theta - phase))
        x = cx + r * math.cos(theta)
        y = cy + r * math.sin(theta)
        pts.append((x, y))
    cmds = [f"M {pts[0][0]:.2f} {pts[0][1]:.2f}"]
    for x, y in pts[1:]:
        cmds.append(f"L {x:.2f} {y:.2f}")
    cmds.append("Z")
    return " ".join(cmds)


# Outer modern sculpted Shield contour (centered x=512, optical center y=512, height 584, width 524)
SHIELD_OUTER_D = (
    "M 512 218 "
    "C 562 218, 658 247, 745 288 "
    "C 764 297, 774 316, 774 338 "
    "L 774 480 "
    "C 774 630, 662 742, 534 796 "
    "C 520 802, 504 802, 490 796 "
    "C 362 742, 250 630, 250 480 "
    "L 250 338 "
    "C 250 316, 260 297, 279 288 "
    "C 366 247, 462 218, 512 218 Z"
)

# Carved architectural Chevron-A portal (smoothly rounded top peak AND inner valley apex)
CHEVRON_A_CUTOUT_D = (
    "M 492 346 "
    "C 500 329, 524 329, 532 346 "
    "L 670 631 "
    "C 677 645, 667 662, 651 662 "
    "L 600 662 "
    "C 588 662, 577 655, 572 644 "
    "L 519 526 "
    "C 516 519, 508 519, 505 526 "
    "L 452 644 "
    "C 447 655, 436 662, 424 662 "
    "L 373 662 "
    "C 357 662, 347 645, 354 631 "
    "Z"
)

SHIELD_WITH_A_D = f"{SHIELD_OUTER_D} {CHEVRON_A_CUTOUT_D}"

# Monochrome open-arch A cutout (carves out the inner valley too so the floating shield core jewel
# has a razor-sharp negative-space moat in 1-color Android 13 Material You & macOS Tray icons!)
CHEVRON_A_MONO_CUTOUT_D = (
    "M 492 344 "
    "C 500 327, 524 327, 532 344 "
    "L 672 632 "
    "C 679 646, 669 664, 652 664 "
    "L 598 664 "
    "C 588 664, 579 659, 574 650 "
    "L 512 650 "
    "L 450 650 "
    "C 445 659, 436 664, 426 664 "
    "L 372 664 "
    "C 355 664, 345 646, 352 632 "
    "Z"
)

# Sculpted Emerald Core Jewel — mathematically parallel to inner chevron walls (26px perpendicular gap)
EMERALD_CORE_D = (
    "M 505 566 "
    "C 508 560, 516 560, 519 566 "
    "L 559 637 "
    "C 564 646, 558 657, 548 659 "
    "C 536 661, 524 665, 512 671 "
    "C 500 665, 488 661, 476 659 "
    "C 466 657, 460 646, 465 637 "
    "Z"
)

EMERALD_SPEC_D = (
    "M 512 565 "
    "L 548 627 "
    "C 530 635, 494 635, 476 627 "
    "Z"
)

# Slightly more open monochrome negative-space cutout around the core jewel
SHIELD_MONO_ARCH_D = (
    "M 492 342 "
    "C 500 325, 524 325, 532 342 "
    "L 672 634 "
    "C 679 648, 669 666, 652 666 "
    "L 604 666 "
    "C 590 666, 581 658, 574 646 "
    "L 524 544 "
    "C 519 534, 505 534, 500 544 "
    "L 450 646 "
    "C 443 658, 434 666, 420 666 "
    "L 372 666 "
    "C 355 666, 345 648, 352 634 "
    "Z"
)

# For monochrome: solid outer shield minus full A-triangle cavity, PLUS floating core jewel cleanly inside!
MONO_A_CAVITY_D = (
    "M 492 338 "
    "C 500 321, 524 321, 532 338 "
    "L 676 636 "
    "C 683 650, 673 668, 656 668 "
    "L 368 668 "
    "C 351 668, 341 650, 348 636 "
    "Z"
)

# Floating inner monochrome shield-core jewel with generous ~30px negative-space moat all around
MONO_INNER_VALLEY_D = (
    "M 505 538 "
    "C 508 531, 516 531, 519 538 "
    "L 557 608 "
    "C 562 618, 556 629, 545 631 "
    "C 534 633, 523 637, 512 643 "
    "C 501 637, 490 633, 479 631 "
    "C 468 629, 462 618, 467 608 "
    "Z"
)


def backdrop_defs(prefix: str) -> str:
    return f"""
    <linearGradient id="{prefix}-bg" x1="150" y1="70" x2="890" y2="954" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#2CA4FF"/>
      <stop offset="40%" stop-color="#0A7AFF"/>
      <stop offset="76%" stop-color="#074FD1"/>
      <stop offset="100%" stop-color="#052778"/>
    </linearGradient>
    <radialGradient id="{prefix}-zenith" cx="512" cy="96" r="650" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#9BE5FF" stop-opacity="0.54"/>
      <stop offset="45%" stop-color="#1E96FF" stop-opacity="0.12"/>
      <stop offset="100%" stop-color="#041E5E" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="{prefix}-bounce" cx="512" cy="884" r="380" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#38BDF8" stop-opacity="0.24"/>
      <stop offset="100%" stop-color="#052778" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="{prefix}-scallop" x1="512" y1="150" x2="512" y2="874" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.17"/>
      <stop offset="55%" stop-color="#E0F2FE" stop-opacity="0.08"/>
      <stop offset="100%" stop-color="#FFFFFF" stop-opacity="0.02"/>
    </linearGradient>
    <linearGradient id="{prefix}-rim" x1="512" y1="98" x2="512" y2="926" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.58"/>
      <stop offset="20%" stop-color="#FFFFFF" stop-opacity="0.14"/>
      <stop offset="78%" stop-color="#000B29" stop-opacity="0.10"/>
      <stop offset="100%" stop-color="#000B29" stop-opacity="0.42"/>
    </linearGradient>"""


def emblem_defs(prefix: str) -> str:
    return f"""
    <linearGradient id="{prefix}-left" x1="255" y1="218" x2="512" y2="802" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#FFFFFF"/>
      <stop offset="62%" stop-color="#F1F7FF"/>
      <stop offset="100%" stop-color="#D7E9FF"/>
    </linearGradient>
    <linearGradient id="{prefix}-right" x1="512" y1="218" x2="774" y2="802" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#E6F2FF"/>
      <stop offset="52%" stop-color="#C0DCFF"/>
      <stop offset="100%" stop-color="#8BC0FF"/>
    </linearGradient>
    <linearGradient id="{prefix}-crown-spec" x1="278" y1="292" x2="746" y2="292" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#FFFFFF" stop-opacity="0"/>
      <stop offset="22%" stop-color="#FFFFFF" stop-opacity="0.72"/>
      <stop offset="50%" stop-color="#FFFFFF" stop-opacity="0.92"/>
      <stop offset="78%" stop-color="#FFFFFF" stop-opacity="0.62"/>
      <stop offset="100%" stop-color="#FFFFFF" stop-opacity="0"/>
    </linearGradient>
    <linearGradient id="{prefix}-em-l" x1="464" y1="560" x2="512" y2="670" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#86EFAC"/>
      <stop offset="48%" stop-color="#34D399"/>
      <stop offset="100%" stop-color="#10B981"/>
    </linearGradient>
    <linearGradient id="{prefix}-em-r" x1="512" y1="560" x2="562" y2="670" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#34D399"/>
      <stop offset="55%" stop-color="#10B981"/>
      <stop offset="100%" stop-color="#047857"/>
    </linearGradient>
    <linearGradient id="{prefix}-em-spec" x1="512" y1="564" x2="512" y2="626" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.48"/>
      <stop offset="100%" stop-color="#FFFFFF" stop-opacity="0"/>
    </linearGradient>
    <filter id="{prefix}-shield-sh" x="-18%" y="-12%" width="136%" height="142%">
      <feDropShadow dx="0" dy="28" stdDeviation="24" flood-color="#02103A" flood-opacity="0.46"/>
      <feDropShadow dx="0" dy="7" stdDeviation="7" flood-color="#02103A" flood-opacity="0.24"/>
    </filter>
    <filter id="{prefix}-core-sh" x="-35%" y="-35%" width="170%" height="185%">
      <feDropShadow dx="0" dy="10" stdDeviation="11" flood-color="#022C22" flood-opacity="0.44"/>
      <feDropShadow dx="0" dy="2" stdDeviation="3" flood-color="#022C22" flood-opacity="0.22"/>
    </filter>
    <clipPath id="{prefix}-lh"><rect x="0" y="0" width="512" height="1024"/></clipPath>
    <clipPath id="{prefix}-rh"><rect x="512" y="0" width="512" height="1024"/></clipPath>
    <clipPath id="{prefix}-cutout"><path d="{CHEVRON_A_CUTOUT_D}"/></clipPath>"""


def emblem_group(prefix: str, transform: str = "") -> str:
    tr = f' transform="{transform}"' if transform else ""
    return f"""
  <g{tr}>
    <!-- Subtle inner cavity lip shadow visible inside the carved chevron-A -->
    <g clip-path="url(#{prefix}-cutout)" opacity="0.32">
      <path d="{CHEVRON_A_CUTOUT_D}" fill="none" stroke="#01123B" stroke-width="26" transform="translate(0, 10)"/>
    </g>

    <!-- Sculpted Dual-Facet Ceramic Shield -->
    <g filter="url(#{prefix}-shield-sh)">
      <path clip-path="url(#{prefix}-lh)" fill="url(#{prefix}-left)" fill-rule="evenodd" d="{SHIELD_WITH_A_D}"/>
      <path clip-path="url(#{prefix}-rh)" fill="url(#{prefix}-right)" fill-rule="evenodd" d="{SHIELD_WITH_A_D}"/>
      <!-- Seamlessly feathered top-crown specular catch-light -->
      <path fill="none" stroke="url(#{prefix}-crown-spec)" stroke-width="4" stroke-linecap="round"
            d="M 278 292 C 366 250, 462 222, 512 222 C 562 222, 658 250, 746 292"/>
      <!-- Precision central spine ridge highlight -->
      <line x1="511" y1="223" x2="511" y2="332" stroke="#FFFFFF" stroke-opacity="0.50" stroke-width="2.5"/>
      <line x1="511" y1="674" x2="511" y2="796" stroke="#FFFFFF" stroke-opacity="0.36" stroke-width="2.5"/>
    </g>

    <!-- Dual-Facet Sculpted Emerald Core Jewel (Active Protection Signal) -->
    <g filter="url(#{prefix}-core-sh)">
      <path clip-path="url(#{prefix}-lh)" fill="url(#{prefix}-em-l)" d="{EMERALD_CORE_D}"/>
      <path clip-path="url(#{prefix}-rh)" fill="url(#{prefix}-em-r)" d="{EMERALD_CORE_D}"/>
      <path fill="url(#{prefix}-em-spec)" d="{EMERALD_SPEC_D}"/>
    </g>
  </g>"""


def build_ios_svg() -> str:
    """Full-bleed opaque 1024x1024 icon for iOS AppIcon.appiconset (Apple masks corners)."""
    scallop = smooth_scallop_path(512, 512, 396, 30, 10)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024">
  <defs>
    {backdrop_defs("ios")}
    {emblem_defs("ios")}
  </defs>
  <rect width="1024" height="1024" fill="url(#ios-bg)"/>
  <rect width="1024" height="1024" fill="url(#ios-zenith)"/>
  <rect width="1024" height="1024" fill="url(#ios-bounce)"/>
  <path d="{scallop}" fill="url(#ios-scallop)"/>
  {emblem_group("ios", "translate(512 512) scale(1.16) translate(-512 -512)")}
</svg>
"""


def build_macos_svg() -> str:
    """macOS Sequoia / Big Sur HIG 824x824 continuous G2 squircle (185.4px radius) with soft shadow."""
    sq_outer = apple_continuous_squircle_path(100.0, 100.0, 824.0, 185.4)
    sq_rim = apple_continuous_squircle_path(102.0, 102.0, 820.0, 183.4)
    scallop = smooth_scallop_path(512, 512, 336, 25, 10)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024">
  <defs>
    {backdrop_defs("mac")}
    {emblem_defs("mac")}
    <filter id="mac-tile-sh" x="-16%" y="-10%" width="132%" height="136%">
      <feDropShadow dx="0" dy="24" stdDeviation="22" flood-color="#020B24" flood-opacity="0.34"/>
      <feDropShadow dx="0" dy="6" stdDeviation="8" flood-color="#020B24" flood-opacity="0.20"/>
    </filter>
    <clipPath id="mac-sq"><path d="{sq_outer}"/></clipPath>
  </defs>
  <g filter="url(#mac-tile-sh)">
    <path d="{sq_outer}" fill="url(#mac-bg)"/>
    <g clip-path="url(#mac-sq)">
      <rect x="100" y="100" width="824" height="824" fill="url(#mac-zenith)"/>
      <rect x="100" y="100" width="824" height="824" fill="url(#mac-bounce)"/>
      <path d="{scallop}" fill="url(#mac-scallop)"/>
    </g>
    <path d="{sq_rim}" fill="none" stroke="url(#mac-rim)" stroke-width="4"/>
  </g>
  {emblem_group("mac")}
</svg>
"""


def build_desktop_web_svg() -> str:
    """Universal 924x924 Apple continuous G2 squircle for Windows, Linux, Web favicon/PWA & default."""
    sq_outer = apple_continuous_squircle_path(50.0, 50.0, 924.0, 208.0)
    sq_rim = apple_continuous_squircle_path(52.25, 52.25, 919.5, 205.8)
    scallop = smooth_scallop_path(512, 512, 376, 28, 10)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024">
  <defs>
    {backdrop_defs("uni")}
    {emblem_defs("uni")}
    <filter id="uni-tile-sh" x="-12%" y="-8%" width="124%" height="126%">
      <feDropShadow dx="0" dy="16" stdDeviation="16" flood-color="#020B24" flood-opacity="0.26"/>
    </filter>
    <clipPath id="uni-sq"><path d="{sq_outer}"/></clipPath>
  </defs>
  <g filter="url(#uni-tile-sh)">
    <path d="{sq_outer}" fill="url(#uni-bg)"/>
    <g clip-path="url(#uni-sq)">
      <rect x="50" y="50" width="924" height="924" fill="url(#uni-zenith)"/>
      <rect x="50" y="50" width="924" height="924" fill="url(#uni-bounce)"/>
      <path d="{scallop}" fill="url(#uni-scallop)"/>
    </g>
    <path d="{sq_rim}" fill="none" stroke="url(#uni-rim)" stroke-width="4.5"/>
  </g>
  {emblem_group("uni", "translate(512 512) scale(1.11) translate(-512 -512)")}
</svg>
"""


def build_android_bg_svg() -> str:
    """Android Adaptive Icon background layer (108dp full-bleed opaque canvas)."""
    scallop = smooth_scallop_path(512, 512, 315, 22, 10)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024">
  <defs>
    {backdrop_defs("abg")}
  </defs>
  <rect width="1024" height="1024" fill="url(#abg-bg)"/>
  <rect width="1024" height="1024" fill="url(#abg-zenith)"/>
  <rect width="1024" height="1024" fill="url(#abg-bounce)"/>
  <path d="{scallop}" fill="url(#abg-scallop)"/>
</svg>
"""


def build_android_fg_svg() -> str:
    """Android Adaptive Icon foreground layer (centered cleanly inside 66/108 safe zone)."""
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024">
  <defs>
    {emblem_defs("afg")}
  </defs>
  {emblem_group("afg", "translate(512 512) scale(0.86) translate(-512 -512)")}
</svg>
"""


def build_android_mono_svg() -> str:
    """Android 13+ Material You Monochrome themed icon layer (solid white inside 66/108 safe zone).

    Uses an open A-portal cavity with the floating shield-core jewel centered inside so the
    distinctive A-Shield + Core silhouette reads with razor clarity in single-color mode.
    """
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024">
  <g transform="translate(512 512) scale(0.84) translate(-512 -512)" fill="#FFFFFF">
    <path fill-rule="evenodd" d="{SHIELD_OUTER_D} {MONO_A_CAVITY_D}"/>
    <path d="{MONO_INNER_VALLEY_D}"/>
  </g>
</svg>
"""


def build_brand_mark_svg() -> str:
    """Standalone transparent brand mark (no squircle tile) for README, docs & splash."""
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="160 150 704 724" width="704" height="724">
  <defs>
    <linearGradient id="bm-left" x1="255" y1="218" x2="512" y2="802" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#2CA4FF"/>
      <stop offset="55%" stop-color="#0A7AFF"/>
      <stop offset="100%" stop-color="#0750D6"/>
    </linearGradient>
    <linearGradient id="bm-right" x1="512" y1="218" x2="774" y2="802" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#0A6AF0"/>
      <stop offset="55%" stop-color="#0744B5"/>
      <stop offset="100%" stop-color="#052778"/>
    </linearGradient>
    <linearGradient id="bm-em-l" x1="464" y1="560" x2="512" y2="670" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#6EE7B7"/>
      <stop offset="100%" stop-color="#10B981"/>
    </linearGradient>
    <linearGradient id="bm-em-r" x1="512" y1="560" x2="562" y2="670" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#34D399"/>
      <stop offset="100%" stop-color="#059669"/>
    </linearGradient>
    <filter id="bm-sh" x="-18%" y="-12%" width="136%" height="140%">
      <feDropShadow dx="0" dy="18" stdDeviation="16" flood-color="#062266" flood-opacity="0.28"/>
    </filter>
    <clipPath id="bm-lh"><rect x="0" y="0" width="512" height="1024"/></clipPath>
    <clipPath id="bm-rh"><rect x="512" y="0" width="512" height="1024"/></clipPath>
  </defs>
  <g filter="url(#bm-sh)">
    <path clip-path="url(#bm-lh)" fill="url(#bm-left)" fill-rule="evenodd" d="{SHIELD_WITH_A_D}"/>
    <path clip-path="url(#bm-rh)" fill="url(#bm-right)" fill-rule="evenodd" d="{SHIELD_WITH_A_D}"/>
    <path clip-path="url(#bm-lh)" fill="url(#bm-em-l)" d="{EMERALD_CORE_D}"/>
    <path clip-path="url(#bm-rh)" fill="url(#bm-em-r)" d="{EMERALD_CORE_D}"/>
  </g>
</svg>
"""


# Crisp 24x24 pixel-fitted monochrome vector SVGs for macOS Menu Bar Tray & In-App UI.
# Open A-portal + floating shield core jewel so the mark reads clearly down to 16px!
TRAY_ACTIVE_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor">'
    '<path fill-rule="evenodd" d="M12 2.2c1.6 0 4.8 1 7.6 2.3.7.3 1.1 1 1.1 1.7v4.7c0 4.9-3.6 8.5-7.9 10.3-.5.2-1.1.2-1.6 0C6.9 19.4 3.3 15.8 3.3 10.9V6.2c0-.7.4-1.4 1.1-1.7C7.2 3.2 10.4 2.2 12 2.2Zm-.7 4.0-4.6 9.5c-.2.5.1 1 .7 1h9.2c.6 0 .9-.5.7-1l-4.6-9.5c-.3-.6-1.1-.6-1.4 0Z"/>'
    '<path d="M11.74 12.6c.12-.23.4-.23.52 0l1.26 2.35c.15.28-.03.62-.35.68-.41.07-.8.2-1.17.39-.37-.19-.76-.32-1.17-.39-.32-.06-.5-.4-.35-.68l1.26-2.35Z"/>'
    "</svg>"
)

TRAY_PAUSED_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
    'stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M12 2.7c1.5 0 4.5 1 7.1 2.2.6.3 1 .9 1 1.6v4.4c0 4.5-3.3 7.9-7.3 9.6-.5.2-1.1.2-1.6 0-4-1.7-7.3-5.1-7.3-9.6V6.5c0-.7.4-1.3 1-1.6C7.5 3.7 10.5 2.7 12 2.7Z"/>'
    '<path d="M8.6 15.3 12 8.1l3.4 7.2"/>'
    '<path d="M4.2 19.8 19.8 4.2" stroke-width="1.8"/>'
    "</svg>"
)


def render_svg_to_png(svg_path: Path, png_path: Path, size: int = 1024, opaque_rgb: bool = False) -> None:
    """Render an SVG to a crisp 2x-supersampled PNG via headless Chrome + Lanczos downsample."""
    chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    with tempfile.TemporaryDirectory() as tmpdir:
        html_path = Path(tmpdir) / "render.html"
        raw_png = Path(tmpdir) / "raw.png"
        svg_text = svg_path.read_text(encoding="utf-8")
        html_path.write_text(
            f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><style>
html, body {{ margin: 0; padding: 0; width: {size}px; height: {size}px; overflow: hidden; background: transparent; }}
svg {{ display: block; width: {size}px; height: {size}px; }}
</style></head>
<body>{svg_text}</body>
</html>""",
            encoding="utf-8",
        )
        cmd = [
            chrome,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--hide-scrollbars",
            "--force-device-scale-factor=2",
            "--default-background-color=00000000",
            f"--window-size={size},{size}",
            f"--screenshot={raw_png}",
            html_path.as_uri(),
        ]
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        with Image.open(raw_png) as img:
            img = img.convert("RGBA")
            if img.size != (size, size):
                img = img.resize((size, size), Image.Resampling.LANCZOS)
            if opaque_rgb:
                bg = Image.new("RGB", (size, size), (7, 45, 130))
                bg.paste(img, mask=img.split()[3])
                bg.save(png_path, format="PNG", optimize=True)
            else:
                img.save(png_path, format="PNG", optimize=True)


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    assets = root / "assets"
    assets.mkdir(parents=True, exist_ok=True)

    svgs = {
        "icon.svg": build_desktop_web_svg(),
        "icon-macos.svg": build_macos_svg(),
        "icon-ios.svg": build_ios_svg(),
        "icon-android-background.svg": build_android_bg_svg(),
        "icon-android-foreground.svg": build_android_fg_svg(),
        "icon-android-monochrome.svg": build_android_mono_svg(),
        "icon-mark.svg": build_brand_mark_svg(),
        "icon-tray.svg": TRAY_ACTIVE_SVG + "\n",
        "icon-tray-paused.svg": TRAY_PAUSED_SVG + "\n",
    }
    for name, content in svgs.items():
        (assets / name).write_text(content, encoding="utf-8")

    renders = [
        ("icon.svg", "icon.png", 1024, False),
        ("icon-macos.svg", "icon-macos.png", 1024, False),
        ("icon-ios.svg", "icon-ios.png", 1024, True),  # App Store Connect requires opaque RGB PNG
        ("icon-android-background.svg", "icon-android-background.png", 1024, True),
        ("icon-android-foreground.svg", "icon-android-foreground.png", 1024, False),
        ("icon-android-monochrome.svg", "icon-android-monochrome.png", 1024, False),
    ]
    for svg_name, png_name, size, opaque in renders:
        render_svg_to_png(assets / svg_name, assets / png_name, size=size, opaque_rgb=opaque)
        with Image.open(assets / png_name) as out:
            print(f"Generated {png_name}: {out.size} mode={out.mode} ({(assets / png_name).stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
