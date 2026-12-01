//! Purposeful native motion language for AdShield (`nsh_core` UI-thread animation graph).
//!
//! Designed for an Operate-mode native utility across macOS, Windows, Linux, iOS, Android,
//! and Web: fast routine state feedback (130–200 ms), one authored focal sequence on the
//! 10-lobe scalloped shield engagement, zero blocking page-load choreography, battery-safe
//! foreground-gated live indicators, and intentional `reduce_motion()` alternatives that
//! strip spatial travel while keeping state confirmations legible.

use std::{array, cell::Cell};

use nsh_core::{LayoutAnimation, LayoutCurve, LayoutTransition, platform::Lifecycle, prelude::*};

use crate::{
    state::{TELEMETRY_WAVE_BUCKETS, TelemetryWaveHistory},
    ui::theme::is_wide_layout,
};

/// Confident exponential deceleration for arrivals and state morphs (`cubic-bezier(0.16, 1, 0.3, 1)`).
pub const EASE_OUT_EXPO: Easing = Easing::Bezier(0.16, 1.0, 0.3, 1.0);

/// Immediate touch & pointer control feedback duration (snappy mobile press, hover, focus ring).
pub const DURATION_FEEDBACK_MS: f32 = 90.0;

/// Routine state change duration (colors, connected-segment corner morph, badge swaps).
pub const DURATION_STATE_MS: f32 = 160.0;

/// Fast exit / unwind duration (exits faster than entrances).
pub const DURATION_EXIT_MS: f32 = 120.0;

/// Calm opacity-only confirmation duration used when OS Reduce Motion is enabled.
pub const DURATION_REDUCED_MS: f32 = 120.0;

/// One lobe pitch of the 10-lobe scalloped shield seal (`360° / 10 = 36°`).
/// Because the scallop has 10-fold rotational symmetry, resting at `36°` when active
/// matches `0°` visually on boot while rotating one crisp lobe forward/back on toggle.
pub const SCALLOP_LOCK_DEGREES: f32 = 36.0;

/// One lobe pitch of the 8-lobe scalloped brand medallion (`360° / 8 = 45°`).
pub const MEDALLION_LOCK_DEGREES: f32 = 45.0;

/// Tactile damped spring for the focal 10-lobe shield engagement (~340 ms settle, crisp lock).
#[must_use]
pub fn shield_lock_spring() -> Spring {
    Spring::new(290.0).damping_ratio(0.80)
}

/// Calm, nearly critically damped spring for routine control releases and drag spring-back.
#[must_use]
pub fn control_spring() -> Spring {
    Spring::new(240.0).damping_ratio(0.88)
}

/// Crisp drop-in spring for mobile floating toasts (~250 ms settle, minimal overshoot).
#[must_use]
pub fn toast_enter_spring() -> Spring {
    Spring::new(360.0).damping_ratio(0.84)
}

/// Tactile micro-spring for active mobile NavigationDock icon selection confirmation.
#[must_use]
pub fn dock_icon_spring() -> Spring {
    Spring::new(340.0).damping_ratio(0.76)
}

/// Animates sibling layout shifts smoothly on the native UI thread when progressive-disclosure
/// panels or mobile guide cards expand or collapse. No-op when OS Reduce Motion is enabled.
pub fn animate_disclosure_layout() {
    if reduce_motion() {
        return;
    }
    animate_layout(LayoutAnimation {
        create: Some(LayoutTransition::new(
            LayoutCurve::bezier(0.16, 1.0, 0.3, 1.0),
            180.0,
        )),
        update: Some(LayoutTransition::new(
            LayoutCurve::bezier(0.16, 1.0, 0.3, 1.0),
            220.0,
        )),
        delete: Some(LayoutTransition::new(LayoutCurve::EaseOut, 140.0)),
    });
}

/// Smooth continuous rotation for the filter-list refresh glyph while syncing.
/// NSH's native transition engine automatically suppresses keyframe animations under Reduce Motion.
#[must_use]
pub fn sync_spin_animation() -> KeyframeAnimation {
    KeyframeAnimation::new(Keyframes::Spin)
        .duration(850.0)
        .easing([0.0, 0.0, 1.0, 1.0])
}

/// Authored focal motion controller for the hero 10-lobe scalloped protection seal
/// (Option A — Prism Detent & Kinetic Morph).
///
/// - **Press feedback**: compresses the inner scalloped seal (`0.89×`) without shifting the hit target.
/// - **Arming (`Paused -> Active`)**: rotates the 10-lobe scallop clockwise (`0° -> 36°`),
///   counter-rotates the inner precision bezel (`-16° -> 0°`), morphs and untwists Play into
///   Pause (`-22° -> 0°`, `0.78× -> 1.0×`), and lifts bezel contrast cleanly into the accent primary.
/// - **Pausing (`Active -> Paused`)**: fuses Pause bars back into Play (`185 ms`), unwinds the
///   scallop (`200 ms`, `EASE_OUT_EXPO`), and settles into calm matte slate.
/// - **Reduce Motion**: zero rotation, zero scale bounce; snaps geometry and preserves a crisp
///   `120 ms` color/opacity transition alongside the state swap.
#[derive(Clone, Copy)]
pub struct HeroShieldMotion {
    /// Scalloped badge rotation in degrees (`0°` paused, `36°` active).
    pub scallop_rotate: AnimatedValue,
    /// Scalloped badge uniform scale (`1.0` at rest, `1.045` hovered, `0.89` pressed).
    pub scallop_scale: AnimatedValue,
    /// Inner counter-detent precision bezel & compass notches rotation in degrees (`-16° -> 0°`).
    pub inner_bezel_rotate: AnimatedValue,
    /// Seal fill & bezel highlight progress (`0.0` paused slate, `1.0` active primary).
    pub seal_progress: AnimatedValue,
    /// Center Play <-> Pause vector path morph (`0.0` Play, `1.0` Pause).
    pub glyph_morph: AnimatedValue,
    /// Center Pause/Play glyph scale for crisp swap settle.
    pub glyph_scale: AnimatedValue,
    /// Center Pause/Play glyph kinetic twist in degrees (`-22° -> 0°` arm, `+14° -> 0°` disarm).
    pub glyph_rotate: AnimatedValue,
    /// Center Pause/Play glyph opacity crossfade.
    pub glyph_opacity: AnimatedValue,
    /// Inner precision bezel opacity (`0.14` paused, `0.30` active).
    pub rim_opacity: AnimatedValue,
    /// Tracks whether the toggle originated from a direct touch/pointer press so arming
    /// springs smoothly out of the compressed press without a double-dip hitch.
    pressed_down: Signal<bool>,
    /// Tracks desktop/web pointer hover poise without moving the outer hit target.
    hovered: Signal<bool>,
}

impl HeroShieldMotion {
    /// Creates and wires reactive state transitions for `enabled` with zero boot choreography.
    #[must_use]
    pub fn new(enabled: Signal<bool>) -> Self {
        let initial = enabled.get_untracked();
        let motion = Self {
            scallop_rotate: animated_value(if initial { SCALLOP_LOCK_DEGREES } else { 0.0 }),
            scallop_scale: animated_value(1.0),
            inner_bezel_rotate: animated_value(0.0),
            seal_progress: animated_value(if initial { 1.0 } else { 0.0 }),
            glyph_morph: animated_value(if initial { 1.0 } else { 0.0 }),
            glyph_scale: animated_value(1.0),
            glyph_rotate: animated_value(0.0),
            glyph_opacity: animated_value(1.0),
            rim_opacity: animated_value(if initial { 0.30 } else { 0.14 }),
            pressed_down: signal(false),
            hovered: signal(false),
        };

        let last_enabled = Cell::new(initial);
        effect(move || {
            let now = enabled.get();
            let reduced = reduce_motion();
            let prev = last_enabled.replace(now);
            if prev == now {
                if reduced {
                    motion.settle_reduced_static(now);
                }
                return;
            }

            let from_press = motion.pressed_down.get_untracked();
            motion.pressed_down.set(false);

            if reduced {
                motion.scallop_rotate.stop();
                motion.scallop_scale.stop();
                motion.inner_bezel_rotate.stop();
                motion.glyph_morph.stop();
                motion.glyph_scale.stop();
                motion.glyph_rotate.stop();
                motion
                    .scallop_rotate
                    .set(if now { SCALLOP_LOCK_DEGREES } else { 0.0 });
                motion.scallop_scale.set(1.0);
                motion.inner_bezel_rotate.set(0.0);
                motion.glyph_morph.set(if now { 1.0 } else { 0.0 });
                motion.glyph_scale.set(1.0);
                motion.glyph_rotate.set(0.0);

                motion.glyph_opacity.set(0.5);
                let _ = motion
                    .glyph_opacity
                    .timing(1.0, DURATION_REDUCED_MS, Easing::EaseOut);
                let _ = motion.seal_progress.timing(
                    if now { 1.0 } else { 0.0 },
                    DURATION_REDUCED_MS,
                    Easing::EaseOut,
                );
                let _ = motion.rim_opacity.timing(
                    if now { 0.30 } else { 0.14 },
                    DURATION_REDUCED_MS,
                    Easing::EaseOut,
                );
                return;
            }

            let rest_scale = if motion.hovered.get_untracked() {
                1.045
            } else {
                1.0
            };

            if now {
                let _ = motion.seal_progress.timing(1.0, 220.0, EASE_OUT_EXPO);
                let _ = motion.scallop_rotate.spring(
                    SCALLOP_LOCK_DEGREES,
                    Spring::from_stiffness(280.0).damping_ratio(0.60),
                );
                if !from_press {
                    motion.scallop_scale.set(0.90);
                }
                let _ = motion.scallop_scale.spring(
                    rest_scale,
                    Spring::from_stiffness(310.0).damping_ratio(0.60),
                );
                motion.inner_bezel_rotate.set(-16.0);
                let _ = motion
                    .inner_bezel_rotate
                    .spring(0.0, Spring::from_stiffness(260.0).damping_ratio(0.64));
                let _ = motion.glyph_morph.timing(1.0, 220.0, EASE_OUT_EXPO);
                motion.glyph_scale.set(0.78);
                let _ = motion
                    .glyph_scale
                    .spring(1.0, Spring::from_stiffness(300.0).damping_ratio(0.60));
                motion.glyph_rotate.set(-22.0);
                let _ = motion
                    .glyph_rotate
                    .spring(0.0, Spring::from_stiffness(270.0).damping_ratio(0.64));
                motion.glyph_opacity.set(0.65);
                let _ = motion.glyph_opacity.timing(1.0, 160.0, EASE_OUT_EXPO);
                let _ = motion.rim_opacity.timing(0.30, 220.0, EASE_OUT_EXPO);
            } else {
                let _ = motion.seal_progress.timing(0.0, 200.0, EASE_OUT_EXPO);
                let _ = motion.scallop_rotate.timing(0.0, 200.0, EASE_OUT_EXPO);
                let _ = motion
                    .scallop_scale
                    .timing(rest_scale, 150.0, EASE_OUT_EXPO);
                let _ = motion.inner_bezel_rotate.timing(0.0, 180.0, EASE_OUT_EXPO);
                let _ = motion.glyph_morph.timing(0.0, 185.0, EASE_OUT_EXPO);
                motion.glyph_scale.set(0.84);
                let _ = motion.glyph_scale.timing(1.0, 160.0, EASE_OUT_EXPO);
                motion.glyph_rotate.set(14.0);
                let _ = motion.glyph_rotate.timing(0.0, 185.0, EASE_OUT_EXPO);
                motion.glyph_opacity.set(0.70);
                let _ = motion
                    .glyph_opacity
                    .timing(1.0, DURATION_EXIT_MS, EASE_OUT_EXPO);
                let _ = motion
                    .rim_opacity
                    .timing(0.14, DURATION_EXIT_MS, EASE_OUT_EXPO);
            }
        });

        motion
    }

    /// Poises the inner scalloped seal on desktop/web pointer enter without moving the hit target.
    pub fn hover_enter(&self) {
        self.hovered.set(true);
        if reduce_motion() || self.pressed_down.get_untracked() {
            return;
        }
        let _ = self.scallop_scale.spring(1.045, control_spring());
    }

    /// Settles the inner scalloped seal back to `1.0` when the pointer leaves.
    pub fn hover_leave(&self) {
        self.hovered.set(false);
        if reduce_motion() || self.pressed_down.get_untracked() {
            return;
        }
        let _ = self.scallop_scale.spring(1.0, control_spring());
    }

    /// Compresses the inner scalloped seal on pointer/touch down without moving the hit target.
    pub fn press_down(&self) {
        self.pressed_down.set(true);
        if reduce_motion() {
            return;
        }
        let _ = self.scallop_scale.timing(0.89, 85.0, Easing::EaseOut);
    }

    /// Releases the inner scalloped seal smoothly if no toggle replaced it.
    pub fn press_up(&self) {
        self.pressed_down.set(false);
        if reduce_motion() {
            self.scallop_scale.set(1.0);
            return;
        }
        let target = if self.hovered.get_untracked() {
            1.045
        } else {
            1.0
        };
        let _ = self.scallop_scale.spring(target, control_spring());
    }

    fn settle_reduced_static(&self, active: bool) {
        self.scallop_rotate.stop();
        self.scallop_scale.stop();
        self.inner_bezel_rotate.stop();
        self.seal_progress.stop();
        self.glyph_morph.stop();
        self.glyph_scale.stop();
        self.glyph_rotate.stop();
        self.rim_opacity.stop();
        self.scallop_rotate
            .set(if active { SCALLOP_LOCK_DEGREES } else { 0.0 });
        self.scallop_scale.set(1.0);
        self.inner_bezel_rotate.set(0.0);
        self.seal_progress.set(if active { 1.0 } else { 0.0 });
        self.glyph_morph.set(if active { 1.0 } else { 0.0 });
        self.glyph_scale.set(1.0);
        self.glyph_rotate.set(0.0);
        self.rim_opacity.set(if active { 0.30 } else { 0.14 });
    }
}

/// Mechanical 45° lock rotation for the 8-lobe scalloped brand medallion in the sidebar,
/// echoing the 10-lobe hero seal across all tabs. Static under Reduce Motion.
#[must_use]
pub fn scallop_medallion_rotate(active: Signal<bool>) -> AnimatedValue {
    let initial = if active.get_untracked() {
        MEDALLION_LOCK_DEGREES
    } else {
        0.0
    };
    let rotate = animated_value(initial);
    let previous = Cell::new(active.get_untracked());

    effect(move || {
        let now = active.get();
        if previous.replace(now) == now {
            return;
        }
        let target = if now { MEDALLION_LOCK_DEGREES } else { 0.0 };
        if reduce_motion() {
            rotate.set(target);
        } else if now {
            let _ = rotate.spring(target, control_spring());
        } else {
            let _ = rotate.timing(0.0, 200.0, EASE_OUT_EXPO);
        }
    });

    rotate
}

/// Calm foreground-only breathing opacity for the tiny live status indicator dot.
///
/// Runs at 24 Hz (`1.0 -> 0.42 -> 1.0` over 2.6 s) ONLY when protection is active,
/// Reduce Motion is off, and the app is in the foreground (`Lifecycle::Active`).
/// Stops immediately and holds solid `1.0` opacity when paused, backgrounded, or reduced.
#[must_use]
pub fn live_dot_opacity(active: Signal<bool>) -> AnimatedValue {
    let opacity = animated_value(1.0);
    let pulse = Animation::keyframes(
        &opacity,
        [
            Keyframe::at(0.0, 1.0),
            Keyframe::at(0.5, 0.42),
            Keyframe::at(1.0, 1.0),
        ],
        KeyframeTiming::new(2600.0)
            .easing(Easing::EaseInOut)
            .infinite()
            .frame_rate(24.0),
    );

    let loop_anim = pulse.clone();
    effect(move || {
        let win_visible =
            nsh_core::element::desktop::window_state().is_none_or(|s| s.visible && !s.minimized);
        let should_pulse =
            active.get() && !reduce_motion() && lifecycle() == Lifecycle::Active && win_visible;
        if should_pulse {
            let _ = loop_anim.start();
        } else {
            loop_anim.stop();
            opacity.set(1.0);
        }
    });

    cleanup(move || {
        pulse.stop();
    });

    opacity
}

/// Foreground-only radar pulse ring `(scale, opacity)` paired behind [`live_dot_opacity`].
///
/// Expands cleanly (`1.0 -> 2.15`, `0.48 -> 0.0`) at 24 Hz over 2.6 s only while protection is
/// active, Reduce Motion is off, and the app is foregrounded. Stays hidden `(1.0, 0.0)` otherwise.
#[must_use]
pub fn live_dot_halo(active: Signal<bool>) -> (AnimatedValue, AnimatedValue) {
    let scale = animated_value(1.0);
    let opacity = animated_value(0.0);

    let scale_anim = Animation::keyframes(
        &scale,
        [
            Keyframe::at(0.0, 1.0),
            Keyframe::at(0.65, 2.15),
            Keyframe::at(1.0, 2.15),
        ],
        KeyframeTiming::new(2600.0)
            .easing(EASE_OUT_EXPO)
            .infinite()
            .frame_rate(24.0),
    );
    let opacity_anim = Animation::keyframes(
        &opacity,
        [
            Keyframe::at(0.0, 0.48),
            Keyframe::at(0.65, 0.0),
            Keyframe::at(1.0, 0.0),
        ],
        KeyframeTiming::new(2600.0)
            .easing(Easing::EaseOut)
            .infinite()
            .frame_rate(24.0),
    );

    let loop_scale = scale_anim.clone();
    let loop_opacity = opacity_anim.clone();
    effect(move || {
        let win_visible =
            nsh_core::element::desktop::window_state().is_none_or(|s| s.visible && !s.minimized);
        let should_pulse =
            active.get() && !reduce_motion() && lifecycle() == Lifecycle::Active && win_visible;
        if should_pulse {
            let _ = loop_scale.start();
            let _ = loop_opacity.start();
        } else {
            loop_scale.stop();
            loop_opacity.stop();
            scale.set(1.0);
            opacity.set(0.0);
        }
    });

    cleanup(move || {
        scale_anim.stop();
        opacity_anim.stop();
    });

    (scale, opacity)
}

/// Subtle reveal animation for newly mounted transient UI (status notice, inspection verdict,
/// modal cards). Drops spatial offset under Reduce Motion while keeping opacity confirmation.
#[must_use]
pub fn reveal_on_mount(offset_y: f32, duration_ms: f32) -> (AnimatedValue, AnimatedValue) {
    let opacity = animated_value(0.0);
    let reduced = reduce_motion();
    let translate_y = animated_value(if reduced { 0.0 } else { offset_y });

    if reduced {
        let _ = opacity.timing(1.0, DURATION_REDUCED_MS, Easing::EaseOut);
    } else {
        let _ = Animation::parallel([
            Animation::timing(&opacity, 1.0, Timing::new(duration_ms, EASE_OUT_EXPO)),
            Animation::timing(&translate_y, 0.0, Timing::new(duration_ms, EASE_OUT_EXPO)),
        ])
        .start();
    }

    (opacity, translate_y)
}

/// Crisp scale + vertical settle reveal for centered modal dialogs (`opacity`, `translate_y`, `scale`).
/// Under Reduce Motion, performs a calm opacity fade with static geometry (`0.0`, `1.0`).
#[must_use]
pub fn reveal_modal_on_mount() -> (AnimatedValue, AnimatedValue, AnimatedValue) {
    let opacity = animated_value(0.0);
    let reduced = reduce_motion();
    let translate_y = animated_value(if reduced { 0.0 } else { 10.0 });
    let scale = animated_value(if reduced { 1.0 } else { 0.96 });

    if reduced {
        let _ = opacity.timing(1.0, DURATION_REDUCED_MS, Easing::EaseOut);
    } else {
        let _ = Animation::parallel([
            Animation::timing(&opacity, 1.0, Timing::new(180.0, EASE_OUT_EXPO)),
            Animation::timing(&translate_y, 0.0, Timing::new(200.0, EASE_OUT_EXPO)),
            Animation::timing(&scale, 1.0, Timing::new(200.0, EASE_OUT_EXPO)),
        ])
        .start();
    }

    (opacity, translate_y, scale)
}

/// Brief tactile confirmation when an already-mounted surface updates its content
/// (e.g., inspecting a second domain while the verdict card is already visible, or replacing
/// an active status notice). Skips initial mount; keeps opacity-only feedback under Reduce Motion.
#[must_use]
pub fn pulse_on_change<T: PartialEq + 'static>(
    source: impl Fn() -> T + 'static,
) -> (AnimatedValue, AnimatedValue) {
    let scale = animated_value(1.0);
    let opacity = animated_value(1.0);
    let previous: std::cell::RefCell<Option<T>> = std::cell::RefCell::new(None);

    effect(move || {
        let next = source();
        let mut prev = previous.borrow_mut();
        let changed = prev.as_ref().is_some_and(|old| *old != next);
        *prev = Some(next);
        drop(prev);

        if !changed {
            return;
        }

        if reduce_motion() {
            scale.set(1.0);
            opacity.set(0.72);
            let _ = opacity.timing(1.0, DURATION_REDUCED_MS, Easing::EaseOut);
        } else {
            scale.set(0.985);
            opacity.set(0.72);
            let _ = Animation::parallel([
                Animation::timing(&scale, 1.0, Timing::new(180.0, EASE_OUT_EXPO)),
                Animation::timing(&opacity, 1.0, Timing::new(180.0, EASE_OUT_EXPO)),
            ])
            .start();
        }
    });

    (scale, opacity)
}

/// Directional Shared-Axis X arrival for horizontal tabs (mobile NavigationDock, Filters
/// sub-tab capsule, and coordinated mobile page headers). Never runs on cold boot.
///
/// Moving forward (`next_idx > prev_idx`) enters cleanly from `+travel_x -> 0`, and moving
/// backward enters from `-travel_x -> 0`, matching the spring-gliding horizontal tab indicator.
/// Under Reduce Motion, strips horizontal travel and uses a calm `100 ms` opacity settle.
#[must_use]
pub fn directional_tab_motion<T: PartialEq + Copy + 'static>(
    tab: Signal<T>,
    index_of: impl Fn(T) -> usize + 'static,
    travel_x: f32,
) -> (AnimatedValue, AnimatedValue) {
    let opacity = animated_value(1.0);
    let translate_x = animated_value(0.0);
    let previous = Cell::new(tab.get_untracked());

    effect(move || {
        let next = tab.get();
        let prev = previous.replace(next);
        if prev == next {
            return;
        }

        if reduce_motion() {
            translate_x.set(0.0);
            opacity.set(0.78);
            let _ = opacity.timing(1.0, 100.0, Easing::EaseOut);
        } else {
            let dir = if index_of(next) >= index_of(prev) {
                1.0
            } else {
                -1.0
            };
            opacity.set(0.5);
            translate_x.set(dir * travel_x.min(10.0));
            let _ = Animation::parallel([
                Animation::timing(&opacity, 1.0, Timing::new(135.0, EASE_OUT_EXPO)),
                Animation::timing(&translate_x, 0.0, Timing::new(150.0, EASE_OUT_EXPO)),
            ])
            .start();
        }
    });

    (opacity, translate_x)
}

/// Adaptive top-level screen arrival matching the active navigation shell:
/// - **Mobile / compact (`!is_wide_layout()`)**: horizontal Shared-Axis X (`±18 pt -> 0`)
///   matching the horizontal bottom `NavigationDock`.
/// - **Desktop / tablet (`is_wide_layout()`)**: subtle vertical Shared-Axis Y (`±8 pt -> 0`)
///   matching the vertical left sidebar rail.
/// - **Reduce Motion**: `100 ms` opacity crossfade with zero spatial travel.
#[must_use]
pub fn adaptive_nav_motion<T: PartialEq + Copy + 'static>(
    tab: Signal<T>,
    index_of: impl Fn(T) -> usize + 'static,
) -> (AnimatedValue, AnimatedValue, AnimatedValue) {
    let opacity = animated_value(1.0);
    let translate_x = animated_value(0.0);
    let translate_y = animated_value(0.0);
    let previous = Cell::new(tab.get_untracked());

    effect(move || {
        let next = tab.get();
        let prev = previous.replace(next);
        if prev == next {
            return;
        }

        if reduce_motion() {
            translate_x.set(0.0);
            translate_y.set(0.0);
            opacity.set(0.78);
            let _ = opacity.timing(1.0, 100.0, Easing::EaseOut);
            return;
        }

        let dir = if index_of(next) >= index_of(prev) {
            1.0
        } else {
            -1.0
        };
        opacity.set(0.5);
        if is_wide_layout() {
            translate_x.set(0.0);
            translate_y.set(dir * 6.0);
            let _ = Animation::parallel([
                Animation::timing(&opacity, 1.0, Timing::new(130.0, EASE_OUT_EXPO)),
                Animation::timing(&translate_y, 0.0, Timing::new(150.0, EASE_OUT_EXPO)),
            ])
            .start();
        } else {
            translate_y.set(0.0);
            translate_x.set(dir * 10.0);
            let _ = Animation::parallel([
                Animation::timing(&opacity, 1.0, Timing::new(135.0, EASE_OUT_EXPO)),
                Animation::timing(&translate_x, 0.0, Timing::new(150.0, EASE_OUT_EXPO)),
            ])
            .start();
        }
    });

    (opacity, translate_x, translate_y)
}

/// Restrained spring pop on mobile NavigationDock icons when a tab becomes active.
/// Skips cold boot; no-op under Reduce Motion.
#[must_use]
pub fn active_icon_pop(selected: impl Fn() -> bool + 'static) -> AnimatedValue {
    let scale = animated_value(1.0);
    let previous = Cell::new(untracked(&selected));

    effect(move || {
        let now = selected();
        let prev = previous.replace(now);
        if now && !prev && !reduce_motion() {
            scale.set(0.82);
            let _ = scale.spring(1.0, dock_icon_spring());
        }
    });

    scale
}

/// Smooth 0° <-> 180° disclosure chevron rotation driven on the native UI thread.
/// Snaps cleanly without rotation sweep when OS Reduce Motion is enabled.
#[must_use]
pub fn chevron_rotate(expanded: Signal<bool>) -> AnimatedValue {
    let initial = if expanded.get_untracked() { 180.0 } else { 0.0 };
    let rotate = animated_value(initial);
    let previous = Cell::new(expanded.get_untracked());

    effect(move || {
        let now = expanded.get();
        if previous.replace(now) == now {
            return;
        }
        let target = if now { 180.0 } else { 0.0 };
        if reduce_motion() {
            rotate.set(target);
        } else {
            let _ = rotate.timing(target, DURATION_STATE_MS, EASE_OUT_EXPO);
        }
    });

    rotate
}

/// Crisp icon twist-in when toggling appearance (Sun <-> Moon).
/// Skips initial mount; under Reduce Motion keeps a pure opacity crossfade with 0° rotation.
#[must_use]
pub fn icon_flip_on_change<T: PartialEq + Copy + 'static>(
    source: impl Fn() -> T + 'static,
) -> (AnimatedValue, AnimatedValue, AnimatedValue) {
    let rotate = animated_value(0.0);
    let scale = animated_value(1.0);
    let opacity = animated_value(1.0);
    let previous = Cell::new(untracked(&source));

    effect(move || {
        let next = source();
        if previous.replace(next) == next {
            return;
        }

        if reduce_motion() {
            rotate.set(0.0);
            scale.set(1.0);
            opacity.set(0.5);
            let _ = opacity.timing(1.0, DURATION_REDUCED_MS, Easing::EaseOut);
        } else {
            rotate.set(-72.0);
            scale.set(0.78);
            opacity.set(0.35);
            let _ = Animation::parallel([
                Animation::timing(&rotate, 0.0, Timing::new(220.0, EASE_OUT_EXPO)),
                Animation::timing(&scale, 1.0, Timing::new(200.0, EASE_OUT_EXPO)),
                Animation::timing(&opacity, 1.0, Timing::new(180.0, EASE_OUT_EXPO)),
            ])
            .start();
        }
    });

    (rotate, scale, opacity)
}

/// Smooth GPU-composited horizontal ratio (`scaleX` with `origin_left`) for proportional bars
/// without animating layout width. Initializes immediately to the starting ratio.
#[must_use]
pub fn animated_ratio(ratio_fn: impl Fn() -> f32 + 'static) -> AnimatedValue {
    let initial = untracked(&ratio_fn).clamp(0.0, 1.0);
    let ratio = animated_value(initial);
    let previous = Cell::new(initial);

    effect(move || {
        let next = ratio_fn().clamp(0.0, 1.0);
        let prev = previous.replace(next);
        if (prev - next).abs() < 0.0005 {
            return;
        }
        if reduce_motion() {
            ratio.set(next);
        } else {
            let _ = ratio.timing(next, 260.0, EASE_OUT_EXPO);
        }
    });

    ratio
}

const SHEEN_EASE: Easing = Easing::Bezier(0.42, 0.0, 0.58, 1.0);

fn is_foreground_visible() -> bool {
    let win_visible =
        nsh_core::element::desktop::window_state().is_none_or(|s| s.visible && !s.minimized);
    lifecycle() == Lifecycle::Active && win_visible
}

/// Foreground-gated soft bay glow, transient toggle-ON dual shockwave rings, diagonal
/// light sheen sweep, and live block-intercept feedback for Option A (`Prism Detent`).
///
/// Zero continuous idle animation loops: rests completely static when active or paused.
#[derive(Clone, Copy)]
pub struct HeroFieldMotion {
    /// Soft borderless bay ambient glow intensity (`0.0` paused -> `1.0` active).
    pub ambient_glow: AnimatedValue,
    /// Primary toggle-ON ring expansion (`0.0 -> 1.0`, resting at `1.0` with `alpha = 0`).
    pub pulse1_progress: AnimatedValue,
    /// Staggered secondary toggle-ON ring expansion (`0.0 -> 1.0`, resting at `1.0` with `alpha = 0`).
    pub pulse2_progress: AnimatedValue,
    /// Diagonal specular sheen sweep across the clipped 10-lobe seal (`0.0 -> 1.0`, resting at `1.0`).
    pub sheen_progress: AnimatedValue,
    /// Live blocked-query intercept shockwave expansion (`0.0 -> 1.0`, resting at `1.0`).
    pub intercept_progress: AnimatedValue,
    /// Subtle seal micro-pop scale on live blocked-query intercepts (`1.045 -> 1.0`).
    pub intercept_scale: AnimatedValue,
}

impl HeroFieldMotion {
    /// Wires bay ambient glow, toggle-ON dual pulse + sheen, and foreground intercept feedback.
    #[must_use]
    pub fn new(active: Signal<bool>, blocked_queries: impl Fn() -> u64 + 'static) -> Self {
        let initial = active.get_untracked();
        let ambient_glow = animated_value(if initial { 1.0 } else { 0.0 });
        let pulse1_progress = animated_value(1.0);
        let pulse2_progress = animated_value(1.0);
        let sheen_progress = animated_value(1.0);
        let intercept_progress = animated_value(1.0);
        let intercept_scale = animated_value(1.0);

        let settle_transients = move || {
            pulse1_progress.stop();
            pulse2_progress.stop();
            sheen_progress.stop();
            intercept_progress.stop();
            intercept_scale.stop();
            pulse1_progress.set(1.0);
            pulse2_progress.set(1.0);
            sheen_progress.set(1.0);
            intercept_progress.set(1.0);
            intercept_scale.set(1.0);
        };

        let prev_active = Cell::new(initial);
        effect(move || {
            let now = active.get();
            let prev = prev_active.replace(now);

            if reduce_motion() {
                ambient_glow.stop();
                settle_transients();
                if prev == now {
                    ambient_glow.set(if now { 1.0 } else { 0.0 });
                } else {
                    let _ = ambient_glow.timing(
                        if now { 1.0 } else { 0.0 },
                        DURATION_REDUCED_MS,
                        Easing::EaseOut,
                    );
                }
                return;
            }

            if prev == now {
                return;
            }

            if now {
                if is_foreground_visible() {
                    let _ = ambient_glow.timing(1.0, 240.0, EASE_OUT_EXPO);
                    pulse1_progress.stop();
                    pulse2_progress.stop();
                    sheen_progress.stop();
                    pulse1_progress.set(0.0);
                    pulse2_progress.set(0.0);
                    sheen_progress.set(0.0);
                    let _ = Animation::parallel([
                        Animation::timing(&pulse1_progress, 1.0, Timing::new(480.0, EASE_OUT_EXPO)),
                        Animation::timing(
                            &pulse2_progress,
                            1.0,
                            Timing {
                                delay_ms: 65.0,
                                ..Timing::new(415.0, EASE_OUT_EXPO)
                            },
                        ),
                        Animation::timing(&sheen_progress, 1.0, Timing::new(380.0, SHEEN_EASE)),
                    ])
                    .start();
                } else {
                    ambient_glow.set(1.0);
                    settle_transients();
                }
            } else {
                let _ = ambient_glow.timing(0.0, 200.0, EASE_OUT_EXPO);
                settle_transients();
            }
        });

        let prev_blocked = Cell::new(untracked(&blocked_queries));
        effect(move || {
            let next = blocked_queries();
            let prev = prev_blocked.replace(next);
            if next > prev && active.get_untracked() && !reduce_motion() && is_foreground_visible()
            {
                intercept_progress.stop();
                sheen_progress.stop();
                intercept_scale.stop();
                intercept_progress.set(0.0);
                sheen_progress.set(0.0);
                intercept_scale.set(1.045);
                let _ = Animation::parallel([
                    Animation::timing(&intercept_progress, 1.0, Timing::new(440.0, EASE_OUT_EXPO)),
                    Animation::timing(&sheen_progress, 1.0, Timing::new(440.0, SHEEN_EASE)),
                    Animation::spring(
                        &intercept_scale,
                        1.0,
                        Spring::from_stiffness(320.0).damping_ratio(0.60),
                    ),
                ])
                .start();
            }
        });

        cleanup(move || {
            ambient_glow.stop();
            pulse1_progress.stop();
            pulse2_progress.stop();
            sheen_progress.stop();
            intercept_progress.stop();
            intercept_scale.stop();
        });

        Self {
            ambient_glow,
            pulse1_progress,
            pulse2_progress,
            sheen_progress,
            intercept_progress,
            intercept_scale,
        }
    }
}

/// UI-thread animated coordinates and interactive scrub reticle for the telemetry wave canvas.
#[derive(Clone, Copy)]
pub struct TelemetryWaveMotion {
    /// Animated Y coordinate (in canvas points) for each blocked bucket.
    pub blocked_y: [AnimatedValue; TELEMETRY_WAVE_BUCKETS],
    /// Animated Y coordinate (in canvas points) for each allowed bucket.
    pub allowed_y: [AnimatedValue; TELEMETRY_WAVE_BUCKETS],
    /// Horizontal scrub reticle X coordinate (in canvas points).
    pub scrub_x: AnimatedValue,
    /// Scrub reticle opacity (`0.0` hidden, `1.0` active).
    pub scrub_alpha: AnimatedValue,
    /// Currently scrubbed bucket index (`None` when pointer is idle).
    pub active_scrub_idx: Signal<Option<usize>>,
    top_pad: f32,
    usable_h: f32,
}

impl TelemetryWaveMotion {
    /// Creates and binds per-bucket UI-thread wave animations to `wave`.
    #[must_use]
    pub fn new(wave: Signal<TelemetryWaveHistory>, top_pad: f32, usable_h: f32) -> Self {
        let baseline = top_pad + usable_h;
        let blocked_y = array::from_fn(|_| animated_value(baseline));
        let allowed_y = array::from_fn(|_| animated_value(baseline));
        let scrub_x = animated_value(0.0);
        let scrub_alpha = animated_value(0.0);
        let active_scrub_idx = signal(None);

        let last_rev = Cell::new(u64::MAX);
        effect(move || {
            let history = wave.get();
            if last_rev.replace(history.rev) == history.rev {
                return;
            }
            let scale = history.peak().max(3) as f32;
            let reduced = reduce_motion();

            for (i, bucket) in history.buckets.iter().enumerate() {
                let target_b = baseline - (bucket.blocked as f32 / scale) * usable_h;
                let target_a = baseline - (bucket.allowed as f32 / scale) * usable_h;
                if reduced {
                    blocked_y[i].stop();
                    allowed_y[i].stop();
                    blocked_y[i].set(target_b);
                    allowed_y[i].set(target_a);
                } else {
                    let _ = blocked_y[i].timing(target_b, 260.0, EASE_OUT_EXPO);
                    let _ = allowed_y[i].timing(target_a, 260.0, EASE_OUT_EXPO);
                }
            }
        });

        Self {
            blocked_y,
            allowed_y,
            scrub_x,
            scrub_alpha,
            active_scrub_idx,
            top_pad,
            usable_h,
        }
    }

    /// Computes bucket X coordinate for `idx` inside a canvas of width `width` and side padding `pad_x`.
    #[must_use]
    pub fn bucket_x(idx: usize, width: f32, pad_x: f32) -> f32 {
        let plot_w = (width - pad_x * 2.0).max(1.0);
        let step = plot_w / (TELEMETRY_WAVE_BUCKETS.saturating_sub(1).max(1) as f32);
        pad_x + (idx as f32) * step
    }

    /// Snaps the interactive scrub reticle to the nearest bucket under `pointer_x`.
    pub fn scrub_at(&self, pointer_x: f32, width: f32, pad_x: f32) {
        if width <= pad_x * 2.0 + 4.0 {
            return;
        }
        let plot_w = (width - pad_x * 2.0).max(1.0);
        let t = ((pointer_x - pad_x) / plot_w).clamp(0.0, 1.0);
        let idx = ((t * (TELEMETRY_WAVE_BUCKETS - 1) as f32).round() as usize)
            .min(TELEMETRY_WAVE_BUCKETS - 1);
        let target_x = Self::bucket_x(idx, width, pad_x);
        let was_active = self.active_scrub_idx.get_untracked().is_some();
        if self.active_scrub_idx.get_untracked() != Some(idx) {
            self.active_scrub_idx.set(Some(idx));
        }

        if reduce_motion() || !was_active {
            self.scrub_x.stop();
            self.scrub_x.set(target_x);
        } else {
            let _ = self.scrub_x.timing(target_x, 90.0, EASE_OUT_EXPO);
        }

        if reduce_motion() {
            self.scrub_alpha.set(1.0);
        } else if !was_active {
            let _ = self.scrub_alpha.timing(1.0, 110.0, EASE_OUT_EXPO);
        }
    }

    /// Hides the scrub reticle cleanly when the pointer leaves or touch lifts.
    pub fn clear_scrub(&self) {
        if self.active_scrub_idx.get_untracked().is_some() {
            self.active_scrub_idx.set(None);
        }
        if reduce_motion() {
            self.scrub_alpha.set(0.0);
        } else {
            let _ = self.scrub_alpha.timing(0.0, 140.0, Easing::EaseOut);
        }
    }

    /// Canvas baseline Y coordinate (`top_pad + usable_h`).
    #[must_use]
    pub const fn baseline_y(&self) -> f32 {
        self.top_pad + self.usable_h
    }
}
