//! Purposeful native motion language for AdShield (`nsh_core` UI-thread animation graph).
//!
//! Designed for an Operate-mode native utility across macOS, Windows, Linux, iOS, Android,
//! and Web: fast routine state feedback (130–200 ms), one authored focal sequence on the
//! 10-lobe scalloped shield engagement, zero blocking page-load choreography, battery-safe
//! foreground-gated live indicators, and intentional `reduce_motion()` alternatives that
//! strip spatial travel while keeping state confirmations legible.

use std::cell::Cell;

use nsh_core::{platform::Lifecycle, prelude::*};

/// Confident exponential deceleration for arrivals and state morphs (`cubic-bezier(0.16, 1, 0.3, 1)`).
pub const EASE_OUT_EXPO: Easing = Easing::Bezier(0.16, 1.0, 0.3, 1.0);

/// Immediate control feedback duration (press, hover, focus ring).
pub const DURATION_FEEDBACK_MS: f32 = 130.0;

/// Routine state change duration (colors, connected-segment corner morph, badge swaps).
pub const DURATION_STATE_MS: f32 = 200.0;

/// Fast exit / unwind duration (exits faster than entrances).
pub const DURATION_EXIT_MS: f32 = 140.0;

/// Calm opacity-only confirmation duration used when OS Reduce Motion is enabled.
pub const DURATION_REDUCED_MS: f32 = 120.0;

/// One lobe pitch of the 10-lobe scalloped shield seal (`360° / 10 = 36°`).
/// Because the scallop has 10-fold rotational symmetry, resting at `36°` when active
/// matches `0°` visually on boot while rotating one crisp lobe forward/back on toggle.
pub const SCALLOP_LOCK_DEGREES: f32 = 36.0;

/// Tactile damped spring for the focal 10-lobe shield engagement (~350 ms settle, minimal crisp overshoot).
#[must_use]
pub fn shield_lock_spring() -> Spring {
    Spring::new(290.0).damping_ratio(0.80)
}

/// Calm, nearly critically damped spring for routine control releases and icon settles.
#[must_use]
pub fn control_spring() -> Spring {
    Spring::new(220.0).damping_ratio(0.88)
}

/// Smooth continuous rotation for the filter-list refresh glyph while syncing.
/// NSH's native transition engine automatically suppresses keyframe animations under Reduce Motion.
#[must_use]
pub fn sync_spin_animation() -> KeyframeAnimation {
    KeyframeAnimation::new(Keyframes::Spin)
        .duration(850.0)
        .easing([0.0, 0.0, 1.0, 1.0])
}

/// Authored focal motion controller for the hero 10-lobe scalloped protection seal.
///
/// - **Arming (`Paused -> Active`)**: rotates the 10-lobe scallop by one lobe pitch (`36°`)
///   on [`shield_lock_spring`], settles the inner glyph, and emits a single non-looping
///   concentric confirmation ring.
/// - **Pausing (`Active -> Paused`)**: unwinds faster (`220 ms`, `EASE_OUT_EXPO`) back to `0°`
///   and stops any in-flight confirmation ring cleanly.
/// - **Press feedback**: compresses the inner seal (`0.92×`) without shifting the outer hit target.
/// - **Reduce Motion**: zero rotation, zero scale bounce, zero expanding ring; preserves a
///   legible `120 ms` glyph opacity crossfade alongside the color state change.
#[derive(Clone, Copy)]
pub struct HeroShieldMotion {
    /// Scalloped badge rotation in degrees (`0°` paused, `36°` active).
    pub scallop_rotate: AnimatedValue,
    /// Scalloped badge uniform scale (`1.0` at rest, `0.92` while pressed).
    pub scallop_scale: AnimatedValue,
    /// Center Pause/Play glyph scale for crisp swap settle.
    pub glyph_scale: AnimatedValue,
    /// Center Pause/Play glyph opacity crossfade.
    pub glyph_opacity: AnimatedValue,
    /// One-shot confirmation ring scale on arming (`0.90 -> 1.36`).
    pub halo_scale: AnimatedValue,
    /// One-shot confirmation ring opacity (`0.0` at rest; `0.30 -> 0.0` on arming).
    pub halo_opacity: AnimatedValue,
}

impl HeroShieldMotion {
    /// Creates and wires reactive state transitions for `enabled` with zero boot choreography.
    #[must_use]
    pub fn new(enabled: Signal<bool>) -> Self {
        let initial = enabled.get_untracked();
        let motion = Self {
            scallop_rotate: animated_value(if initial { SCALLOP_LOCK_DEGREES } else { 0.0 }),
            scallop_scale: animated_value(1.0),
            glyph_scale: animated_value(1.0),
            glyph_opacity: animated_value(1.0),
            halo_scale: animated_value(0.90),
            halo_opacity: animated_value(0.0),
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

            if reduced {
                motion.settle_reduced_static(now);
                motion.glyph_opacity.set(0.5);
                let _ = motion
                    .glyph_opacity
                    .timing(1.0, DURATION_REDUCED_MS, Easing::EaseOut);
                return;
            }

            if now {
                let _ = motion
                    .scallop_rotate
                    .spring(SCALLOP_LOCK_DEGREES, shield_lock_spring());
                motion.scallop_scale.set(0.93);
                let _ = motion.scallop_scale.spring(1.0, shield_lock_spring());
                motion.glyph_scale.set(0.78);
                let _ = motion.glyph_scale.spring(1.0, control_spring());
                motion.glyph_opacity.set(0.35);
                let _ = motion.glyph_opacity.timing(1.0, 180.0, EASE_OUT_EXPO);

                motion.halo_scale.set(0.90);
                motion.halo_opacity.set(0.30);
                let _ = Animation::parallel([
                    Animation::timing(&motion.halo_scale, 1.36, Timing::new(420.0, EASE_OUT_EXPO)),
                    Animation::timing(&motion.halo_opacity, 0.0, Timing::new(420.0, EASE_OUT_EXPO)),
                ])
                .start();
            } else {
                let _ = motion.scallop_rotate.timing(0.0, 220.0, EASE_OUT_EXPO);
                let _ = motion
                    .scallop_scale
                    .timing(1.0, DURATION_EXIT_MS, EASE_OUT_EXPO);
                motion.glyph_scale.set(0.84);
                let _ = motion
                    .glyph_scale
                    .timing(1.0, DURATION_EXIT_MS, EASE_OUT_EXPO);
                motion.glyph_opacity.set(0.45);
                let _ = motion
                    .glyph_opacity
                    .timing(1.0, DURATION_EXIT_MS, EASE_OUT_EXPO);
                motion.halo_scale.stop();
                motion.halo_opacity.stop();
                motion.halo_scale.set(0.90);
                motion.halo_opacity.set(0.0);
            }
        });

        motion
    }

    /// Compresses the inner scalloped seal on pointer/touch down without moving the hit target.
    pub fn press_down(&self) {
        if reduce_motion() {
            return;
        }
        let _ = self.scallop_scale.timing(0.92, 90.0, Easing::EaseOut);
    }

    /// Releases the inner scalloped seal back to `1.0` smoothly if no toggle replaced it.
    pub fn press_up(&self) {
        if reduce_motion() {
            self.scallop_scale.set(1.0);
            return;
        }
        let _ = self.scallop_scale.spring(1.0, control_spring());
    }

    fn settle_reduced_static(&self, active: bool) {
        self.scallop_rotate.stop();
        self.scallop_scale.stop();
        self.glyph_scale.stop();
        self.halo_scale.stop();
        self.halo_opacity.stop();
        self.scallop_rotate
            .set(if active { SCALLOP_LOCK_DEGREES } else { 0.0 });
        self.scallop_scale.set(1.0);
        self.glyph_scale.set(1.0);
        self.halo_scale.set(0.90);
        self.halo_opacity.set(0.0);
    }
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

/// Subtle reveal animation for newly mounted transient UI (status notice, inspection verdict,
/// video audit summary). Drops spatial offset under Reduce Motion while keeping opacity confirmation.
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

/// Lightweight screen arrival on tab or sub-tab switch (never runs on cold boot).
/// Moves only 5 pt over 160 ms so Operate-mode navigation feels crisp rather than slow;
/// under Reduce Motion falls back to a 100 ms opacity settle with zero displacement.
#[must_use]
pub fn tab_switch_motion<T: PartialEq + Copy + 'static>(
    tab: Signal<T>,
) -> (AnimatedValue, AnimatedValue) {
    let opacity = animated_value(1.0);
    let translate_y = animated_value(0.0);
    let previous = Cell::new(tab.get_untracked());

    effect(move || {
        let next = tab.get();
        if previous.replace(next) == next {
            return;
        }

        if reduce_motion() {
            translate_y.set(0.0);
            opacity.set(0.76);
            let _ = opacity.timing(1.0, 100.0, Easing::EaseOut);
        } else {
            opacity.set(0.55);
            translate_y.set(5.0);
            let _ = Animation::parallel([
                Animation::timing(&opacity, 1.0, Timing::new(160.0, EASE_OUT_EXPO)),
                Animation::timing(&translate_y, 0.0, Timing::new(160.0, EASE_OUT_EXPO)),
            ])
            .start();
        }
    });

    (opacity, translate_y)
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

/// Restrained secondary scale settle on supporting status medallions (e.g., VPN shield medallion)
/// when protection toggles. Zero boot choreography, no-op under Reduce Motion.
#[must_use]
pub fn status_echo_scale(enabled: Signal<bool>) -> AnimatedValue {
    let scale = animated_value(1.0);
    let previous = Cell::new(enabled.get_untracked());

    effect(move || {
        let next = enabled.get();
        if previous.replace(next) == next {
            return;
        }
        if reduce_motion() {
            scale.set(1.0);
        } else {
            scale.set(0.92);
            let _ = scale.spring(1.0, control_spring());
        }
    });

    scale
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
