//! High-speed `$network` IPv4/IPv6 CIDR + port + `$app` connection matcher.
//!
//! Designed for macOS NetworkExtension `FlowGate` (Gate 2) and desktop Tier 3 IP literal filtering.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use rustc_hash::FxHashMap;

use crate::full_rule::NetworkIpRule;

/// Result of evaluating a connection `(ip, port, app_id)` against compiled `$network` rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkDecision {
    Blocked {
        raw: String,
        list_id: String,
        important: bool,
    },
    Allowed {
        raw: String,
        list_id: String,
        important: bool,
    },
    NoMatch,
}

impl NetworkDecision {
    /// Returns `true` when the connection must be rejected.
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NetRulePriority {
    SubscriptionBlock = 1,
    SubscriptionAllow = 2,
    UserBlock = 3,
    UserAllow = 4,
    ImportantBlock = 5,
    ImportantAllow = 6,
}

#[derive(Debug, Clone)]
struct StoredNetRule {
    priority: NetRulePriority,
    is_exception: bool,
    important: bool,
    cidr: IpNet,
    port: Option<u16>,
    apps: Vec<String>,
    excluded_apps: Vec<String>,
    raw: String,
    list_id: String,
}

impl StoredNetRule {
    fn matches_port_and_app(&self, port: u16, app_id_lower: Option<&str>) -> bool {
        if let Some(required_port) = self.port
            && required_port != port
        {
            return false;
        }
        if !self.apps.is_empty() {
            let Some(app) = app_id_lower else {
                return false;
            };
            if !self
                .apps
                .iter()
                .any(|allowed| app == allowed || app.ends_with(allowed))
            {
                return false;
            }
        }
        if !self.excluded_apps.is_empty()
            && let Some(app) = app_id_lower
            && self
                .excluded_apps
                .iter()
                .any(|ex| app == ex || app.ends_with(ex))
        {
            return false;
        }
        true
    }
}

/// Compiled, immutable `$network` IP/CIDR rule matcher.
#[derive(Debug, Default, Clone)]
pub struct NetworkRuleEngine {
    exact_v4: FxHashMap<Ipv4Addr, Vec<StoredNetRule>>,
    exact_v6: FxHashMap<Ipv6Addr, Vec<StoredNetRule>>,
    cidr_v4: Vec<StoredNetRule>,
    cidr_v6: Vec<StoredNetRule>,
    total_rules: usize,
}

impl NetworkRuleEngine {
    /// Creates an empty `$network` rule matcher.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Inserts a parsed `$network` rule from a subscription or user custom rule list.
    pub fn insert(&mut self, rule: NetworkIpRule, list_id: impl Into<String>, is_user: bool) {
        let priority = match (rule.important, is_user, rule.is_exception) {
            (true, _, true) => NetRulePriority::ImportantAllow,
            (true, _, false) => NetRulePriority::ImportantBlock,
            (false, true, true) => NetRulePriority::UserAllow,
            (false, true, false) => NetRulePriority::UserBlock,
            (false, false, true) => NetRulePriority::SubscriptionAllow,
            (false, false, false) => NetRulePriority::SubscriptionBlock,
        };
        let stored = StoredNetRule {
            priority,
            is_exception: rule.is_exception,
            important: rule.important,
            cidr: rule.cidr,
            port: rule.port,
            apps: rule.apps,
            excluded_apps: rule.excluded_apps,
            raw: rule.raw,
            list_id: list_id.into(),
        };

        match stored.cidr {
            IpNet::V4(net) if net.prefix_len() == 32 => {
                self.exact_v4.entry(net.addr()).or_default().push(stored);
            }
            IpNet::V6(net) if net.prefix_len() == 128 => {
                self.exact_v6.entry(net.addr()).or_default().push(stored);
            }
            IpNet::V4(_) => self.cidr_v4.push(stored),
            IpNet::V6(_) => self.cidr_v6.push(stored),
        }
        self.total_rules += 1;
    }

    /// Returns total number of compiled `$network` rules.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.total_rules
    }

    /// Returns `true` when zero `$network` rules are loaded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.total_rules == 0
    }

    /// Evaluates a remote `(ip, port)` and optional process/bundle identifier.
    #[must_use]
    pub fn evaluate(&self, ip: IpAddr, port: u16, app_id: Option<&str>) -> NetworkDecision {
        if self.total_rules == 0 {
            return NetworkDecision::NoMatch;
        }
        let app_lower = app_id.map(str::to_ascii_lowercase);
        let app_ref = app_lower.as_deref();
        let mut best: Option<&StoredNetRule> = None;

        match ip {
            IpAddr::V4(v4) => {
                if let Some(list) = self.exact_v4.get(&v4) {
                    for rule in list {
                        consider_net_rule(&mut best, rule, port, app_ref);
                    }
                }
                for rule in &self.cidr_v4 {
                    if rule.cidr.contains(&ip) {
                        consider_net_rule(&mut best, rule, port, app_ref);
                    }
                }
            }
            IpAddr::V6(v6) => {
                if let Some(list) = self.exact_v6.get(&v6) {
                    for rule in list {
                        consider_net_rule(&mut best, rule, port, app_ref);
                    }
                }
                for rule in &self.cidr_v6 {
                    if rule.cidr.contains(&ip) {
                        consider_net_rule(&mut best, rule, port, app_ref);
                    }
                }
            }
        }

        match best {
            None => NetworkDecision::NoMatch,
            Some(winner) if winner.is_exception => NetworkDecision::Allowed {
                raw: winner.raw.clone(),
                list_id: winner.list_id.clone(),
                important: winner.important,
            },
            Some(winner) => NetworkDecision::Blocked {
                raw: winner.raw.clone(),
                list_id: winner.list_id.clone(),
                important: winner.important,
            },
        }
    }
}

fn consider_net_rule<'a>(
    best: &mut Option<&'a StoredNetRule>,
    candidate: &'a StoredNetRule,
    port: u16,
    app_ref: Option<&str>,
) {
    if candidate.matches_port_and_app(port, app_ref)
        && best.is_none_or(|cur| candidate.priority > cur.priority)
    {
        *best = Some(candidate);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::full_rule::{FullParseResult, parse_full_rule_line};

    #[test]
    fn evaluates_exact_cidr_port_app_and_precedence() {
        let mut engine = NetworkRuleEngine::empty();
        for (line, list_id, is_user) in [
            ("203.0.113.0/24$network", "sub", false),
            ("@@203.0.113.10:443$network", "sub", false),
            (
                "198.51.100.7:443$network,app=com.apple.Safari",
                "sub",
                false,
            ),
            ("203.0.113.10:443$network,important", "user", true),
            ("2001:db8:abcd::/48$network", "sub", false),
        ] {
            if let FullParseResult::NetworkIp(r) = parse_full_rule_line(line) {
                engine.insert(r, list_id, is_user);
            }
        }

        assert_eq!(engine.len(), 5);
        // Sub CIDR blocks 203.0.113.5
        assert!(
            engine
                .evaluate("203.0.113.5".parse().unwrap(), 80, None)
                .is_blocked()
        );
        // Important block overrides non-important exception on 203.0.113.10:443
        assert!(
            engine
                .evaluate("203.0.113.10".parse().unwrap(), 443, None)
                .is_blocked()
        );
        // Port 80 on 203.0.113.10 still hits CIDR block
        assert!(
            engine
                .evaluate("203.0.113.10".parse().unwrap(), 80, None)
                .is_blocked()
        );
        // App-scoped rule only matches Safari
        assert!(
            engine
                .evaluate(
                    "198.51.100.7".parse().unwrap(),
                    443,
                    Some("com.apple.Safari")
                )
                .is_blocked()
        );
        assert!(
            !engine
                .evaluate("198.51.100.7".parse().unwrap(), 443, Some("curl"))
                .is_blocked()
        );
        // IPv6 CIDR matches
        assert!(
            engine
                .evaluate("2001:db8:abcd::42".parse().unwrap(), 443, None)
                .is_blocked()
        );
    }
}
