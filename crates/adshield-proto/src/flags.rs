//! Shared bitmask definitions for AdShield's full HTTP/DNS filter rules and resource types.
//!
//! Bit positions align 1-to-1 with the 23 rule type bits and 12 resource type bits documented
//! in `doc/adguard-for-mac-analysis.md` (Sections 15.1–15.2).

use serde::{Deserialize, Serialize};

/// 23-bit rule classification bitmask (`u32`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct RuleTypeFlags(u32);

impl RuleTypeFlags {
    /// Total number of distinct rule type bits defined in this mask.
    pub const ALL_23_COUNT: usize = 23;

    pub const EMPTY: Self = Self(0);
    pub const WHITELIST: Self = Self(0x0000_0002);
    pub const GENERIC_BLOCK: Self = Self(0x0000_0008);
    pub const POPUP: Self = Self(0x0000_0010);
    pub const REPLACE: Self = Self(0x0000_0020);
    pub const GENERIC_HIDE: Self = Self(0x0000_0040);
    pub const ELEMHIDE: Self = Self(0x0000_0080);
    pub const JS_INJECT: Self = Self(0x0000_0100);
    pub const CONTENT: Self = Self(0x0000_0200);
    pub const URL_BLOCK: Self = Self(0x0000_0400);
    pub const CSP: Self = Self(0x0000_2000);
    pub const EXTENSION: Self = Self(0x0000_8000);
    pub const STEALTH: Self = Self(0x0001_0000);
    pub const COOKIE: Self = Self(0x0002_0000);
    pub const REDIRECT: Self = Self(0x0004_0000);
    pub const REMOVE_PARAM: Self = Self(0x0008_0000);
    pub const SPECIFIC_HIDE: Self = Self(0x0010_0000);
    pub const REMOVE_HEADER: Self = Self(0x0020_0000);
    pub const HLS: Self = Self(0x0040_0000);
    pub const JSON_PRUNE: Self = Self(0x0080_0000);
    pub const PERMISSIONS: Self = Self(0x0100_0000);
    pub const REFERRER_POLICY: Self = Self(0x0200_0000);
    pub const XML_PRUNE: Self = Self(0x0400_0000);
    pub const URL_TRANSFORM: Self = Self(0x0800_0000);

    /// Wraps a raw `u32` bitmask.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the underlying `u32` bitmask.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` when no bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` when every bit in `other` is set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` when `self` and `other` share at least one bit.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Combines two bitmasks with bitwise OR.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Inserts bits from `other` into `self` in place.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

/// 12-bit HTTP resource type bitmask (`u16`).
///
/// Note: matching "any resource" is represented separately (or as `Self::ALL` when unrestricted).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct ResourceTypeFlags(u16);

impl ResourceTypeFlags {
    /// Total number of distinct resource type bits defined in this mask.
    pub const ALL_12_COUNT: usize = 12;

    pub const EMPTY: Self = Self(0);
    pub const OTHER: Self = Self(0x0001);
    pub const IMAGE: Self = Self(0x0002);
    pub const SCRIPT: Self = Self(0x0004);
    pub const STYLESHEET: Self = Self(0x0008);
    pub const OBJECT: Self = Self(0x0010);
    pub const XMLHTTPREQUEST: Self = Self(0x0020);
    pub const MEDIA: Self = Self(0x0040);
    pub const FONT: Self = Self(0x0080);
    pub const DOCUMENT: Self = Self(0x0100);
    pub const WEBSOCKET: Self = Self(0x0200);
    pub const PING: Self = Self(0x0400);
    pub const SUBDOCUMENT: Self = Self(0x0800);
    /// All 12 resource type bits combined.
    pub const ALL: Self = Self(0x0FFF);

    /// Wraps a raw `u16` bitmask (masking to the defined 12 bits).
    #[must_use]
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Returns the underlying `u16` bitmask.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns `true` when no bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` when every bit in `other` is set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` when `self` and `other` share at least one bit.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Combines two bitmasks with bitwise OR.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Inserts bits from `other` into `self` in place.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }
}
