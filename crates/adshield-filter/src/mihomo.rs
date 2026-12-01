//! Routing rules for a local Mihomo rule-provider subscription.

use std::fmt::Write;

use crate::{
    FilterEngine,
    engine::RulePriority,
    rule::{MatcherPattern, RuleKind},
};

const INDEXED_DOMAINS: &str = "list-domains-block";
/// The first two providers share subscription-block priority. The others follow engine precedence.
pub const GROUPS: [&str; 9] = [
    INDEXED_DOMAINS,
    "list-block",
    "list-allow",
    "user-block",
    "user-allow",
    "list-important-block",
    "list-important-allow",
    "user-important-block",
    "user-important-allow",
];

#[derive(Default)]
pub struct RoutingRules {
    pub groups: [String; GROUPS.len()],
    /// DNS-only conditions and expressions that cannot be evaluated on a routed connection.
    pub limited: usize,
}

impl RoutingRules {
    #[must_use]
    pub fn from_engine(engine: &FilterEngine) -> Self {
        let mut out = Self::default();
        for (rule, origin) in engine.exported_dns_rules_with_origin() {
            let allow = rule.kind == RuleKind::Allow;
            let mods = &rule.modifiers;
            if !mods.dnstypes.is_empty() || !mods.excluded_dnstypes.is_empty() {
                out.limited += 1;
                if !allow
                    || (!mods.dnstypes.is_empty()
                        && mods
                            .dnstypes
                            .iter()
                            .all(|t| mods.excluded_dnstypes.contains(t)))
                {
                    continue;
                }
            }
            let priority = RulePriority::from_rule(rule.kind, origin, mods.important);
            // The VPN can index large domain lists instead of scanning each entry per connection.
            if priority == RulePriority::SubscriptionBlock && mods.denyallow.is_empty() {
                match &rule.pattern {
                    MatcherPattern::DomainSuffix(domain) => {
                        let _ = writeln!(out.groups[0], "+.{domain}");
                        continue;
                    }
                    MatcherPattern::ExactDomain(domain) => {
                        let _ = writeln!(out.groups[0], "{domain}");
                        continue;
                    }
                    _ => {}
                }
            }
            let predicate = match &rule.pattern {
                MatcherPattern::DomainSuffix(s) => format!("DOMAIN-SUFFIX,{s}"),
                MatcherPattern::ExactDomain(s) => format!("DOMAIN,{s}"),
                MatcherPattern::Keyword(s) => {
                    if !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
                    {
                        continue; // This literal cannot occur in a normalized DNS name.
                    }
                    format!("DOMAIN-KEYWORD,{s}")
                }
                MatcherPattern::Wildcard(s) => format!("DOMAIN-WILDCARD,{s}"),
                MatcherPattern::SuffixWildcard(s) => {
                    format!("OR,((DOMAIN-WILDCARD,{s}),(DOMAIN-WILDCARD,*.{s}))")
                }
                MatcherPattern::Regex(s) => match domain_regex_glob(s) {
                    Some(glob) if glob.is_empty() => continue,
                    Some(glob) => format!("DOMAIN-WILDCARD,{glob}"),
                    None => {
                        // Raw regex uses different syntax and unbounded backtracking in the VPN.
                        out.limited += 1;
                        if !allow {
                            continue;
                        }
                        "DOMAIN-WILDCARD,*".to_owned()
                    }
                },
            };
            let group = &mut out.groups[priority as usize];
            if !allow && !mods.denyallow.is_empty() {
                let _ = write!(group, "AND,(({predicate})");
                for domain in &mods.denyallow {
                    let _ = write!(group, ",(NOT,((DOMAIN-SUFFIX,{domain})))");
                }
                group.push_str(")\n");
            } else {
                group.push_str(&predicate);
                group.push('\n');
            }
        }
        out
    }
}

// On normalized ASCII domains, dots, anchors and literal labels translate to a glob exactly.
fn domain_regex_glob(pattern: &str) -> Option<String> {
    let mut glob = String::new();
    let mut chars = pattern.chars().peekable();
    if chars.next_if_eq(&'^').is_none() {
        glob.push('*');
    }
    while let Some(c) = chars.next() {
        match c {
            '$' if chars.peek().is_none() => return Some(glob),
            '.' if chars.next_if_eq(&'*').is_some() => glob.push('*'),
            '.' if chars.next_if_eq(&'+').is_some() => glob.push_str("?*"),
            '.' => glob.push('?'),
            '\\' => match chars.next()? {
                c @ ('.' | '-') => glob.push(c),
                _ => return None,
            },
            c if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') => {
                glob.push(c.to_ascii_lowercase())
            }
            _ => return None,
        }
    }
    glob.push('*');
    Some(glob)
}

// Leave IP-only connections on the original route even for a catch-all domain pattern.
const ENTRY: &str = "SUB-RULE,(DOMAIN-WILDCARD,?*),adshield-mobile";
const REFRESH_SECS: u32 = 20;

fn sub_rules() -> impl Iterator<Item = String> {
    GROUPS.iter().rev().map(|name| {
        // PASS leaves the sub-rule and resumes the user's original VPN routing.
        let policy = if name.ends_with("-allow") {
            "PASS"
        } else {
            "REJECT"
        };
        format!("RULE-SET,adshield-{name},{policy}")
    })
}

/// YAML fragment for clients that support manual profile overrides.
#[must_use]
pub fn configuration(base_url: &str) -> String {
    let mut yaml = String::from("rule-providers:\n");
    for name in GROUPS {
        let behavior = if name == INDEXED_DOMAINS {
            "domain"
        } else {
            "classical"
        };
        let _ = writeln!(
            yaml,
            "  adshield-{name}: {{type: http, behavior: {behavior}, format: text, proxy: DIRECT, interval: {REFRESH_SECS}, url: '{base_url}/{name}'}}"
        );
    }
    yaml.push_str("sub-rules:\n  adshield-mobile:\n");
    for rule in sub_rules() {
        let _ = writeln!(yaml, "    - {rule}");
    }
    let _ = writeln!(yaml, "rules:\n  - {ENTRY}");
    yaml
}

/// A FlClash / Clash Mi profile script. Reapplying it keeps the rest of the profile intact.
#[must_use]
pub fn profile_script(base_url: &str) -> String {
    let base = serde_json::json!(base_url);
    let groups = serde_json::json!(GROUPS);
    let rules = serde_json::json!(sub_rules().collect::<Vec<_>>());
    format!(
        r#"function main(config) {{
  const base = {base};
  const providers = Object.assign({{}}, config["rule-providers"]);
  for (const group of {groups}) {{
    providers["adshield-" + group] = {{
      type: "http", behavior: group === "{INDEXED_DOMAINS}" ? "domain" : "classical", format: "text",
      proxy: "DIRECT", interval: {REFRESH_SECS}, url: base + "/" + group
    }};
  }}
  config["rule-providers"] = providers;
  config["sub-rules"] = Object.assign({{}}, config["sub-rules"], {{ "adshield-mobile": {rules} }});
  const entry = "{ENTRY}";
  config.rules = [entry].concat((config.rules || []).filter(rule => rule !== entry));
  return config;
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FilterEngineBuilder;

    #[test]
    fn publishes_ranked_domains_and_preserves_exceptions() {
        let mut builder = FilterEngineBuilder::new();
        builder.add_subscription_list("privacy", "||ads.test^\n@@||safe.ads.test^\n||paid.test^$important\n||removed.test^\n||removed.test^$badfilter\n||conditional.test^$dnstype=A\n||parent.test^$denyallow=child.parent.test\n##.banner");
        builder.add_user_rules("||safe.ads.test^\n@@||paid.test^\n@@||trusted.test^$important\n||ad*.example^\n@@||types.test^$dnstype=AAAA");
        let out = RoutingRules::from_engine(&builder.build().unwrap());
        assert_eq!(out.limited, 2);
        assert!(out.groups[0].lines().any(|l| l == "+.ads.test"));
        assert!(out.groups[1].contains(
            "AND,((DOMAIN-SUFFIX,parent.test),(NOT,((DOMAIN-SUFFIX,child.parent.test))))"
        ));
        assert!(out.groups[2].contains("DOMAIN-SUFFIX,safe.ads.test"));
        assert!(out.groups[3].contains("DOMAIN-SUFFIX,safe.ads.test"));
        assert!(out.groups[3].contains("DOMAIN-WILDCARD,*.ad*.example"));
        assert!(out.groups[4].contains("DOMAIN-SUFFIX,types.test"));
        assert!(out.groups[5].contains("DOMAIN-SUFFIX,paid.test"));
        assert!(out.groups[8].contains("DOMAIN-SUFFIX,trusted.test"));
        assert!(!out.groups.join("").contains("removed.test"));
        assert!(!out.groups.join("").contains("conditional.test"));
        let config = configuration("http://127.0.0.1:1234/private");
        assert!(config.contains("RULE-SET,adshield-user-important-allow,PASS"));
        assert!(!config.contains("MATCH,"));
    }

    #[test]
    fn converts_simple_regex_and_preserves_exceptions_for_unsupported_conditions() {
        let mut builder = FilterEngineBuilder::new();
        builder.add_user_rules(
            r"/^Ads.*\.test$/
@@/safe\.ads\.test$/
/metric.+\.test/
@@/^(one|two)\.test$/
/^x[0-9]+\.test$/",
        );
        let rules = RoutingRules::from_engine(&builder.build().unwrap());
        assert_eq!(rules.limited, 2);
        let blocks = &rules.groups[RulePriority::UserBlock as usize];
        let allows = &rules.groups[RulePriority::UserAllow as usize];
        assert!(blocks.lines().any(|l| l == "DOMAIN-WILDCARD,ads*.test"));
        assert!(
            allows
                .lines()
                .any(|l| l == "DOMAIN-WILDCARD,*safe.ads.test")
        );
        assert!(
            blocks
                .lines()
                .any(|l| l == "DOMAIN-WILDCARD,*metric?*.test*")
        );
        assert!(allows.lines().any(|l| l == "DOMAIN-WILDCARD,*"));
        assert_eq!(blocks.lines().count(), 2);
    }
}
