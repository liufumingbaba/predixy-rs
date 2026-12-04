use std::hint::black_box;

use crate::config::model::{AuthRuleConf, AuthorityConf};
use crate::error::ProxyError;

pub use crate::config::model::AuthMode;

/// Compiled runtime authorization rule for an anonymous or password-authenticated client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRule {
    pub password: Option<String>,
    pub mode: AuthMode,
    pub read_prefixes: Vec<Vec<u8>>,
    pub write_prefixes: Vec<Vec<u8>>,
}

impl AuthRule {
    /// Builds an `AuthRule` from parsed configuration, resolving `KeyPrefix` fallbacks.
    pub fn from_conf(conf: &AuthRuleConf) -> Self {
        let read_source = if !conf.read_key_prefix.is_empty() {
            &conf.read_key_prefix
        } else {
            &conf.key_prefix
        };
        let write_source = if !conf.write_key_prefix.is_empty() {
            &conf.write_key_prefix
        } else {
            &conf.key_prefix
        };

        Self {
            password: conf.password.clone(),
            mode: conf.mode,
            read_prefixes: read_source.iter().map(|s| s.as_bytes().to_vec()).collect(),
            write_prefixes: write_source.iter().map(|s| s.as_bytes().to_vec()).collect(),
        }
    }

    /// Default unrestricted anonymous `admin` rule used when no `Authority` block is configured.
    pub fn anonymous_admin() -> Self {
        Self {
            password: None,
            mode: AuthMode::Admin,
            read_prefixes: Vec::new(),
            write_prefixes: Vec::new(),
        }
    }

    /// Checks whether this rule authorizes an operation with `required` mode across all `keys`.
    pub fn check_permission(&self, required: AuthMode, keys: &[&[u8]]) -> Result<(), ProxyError> {
        if !self.mode.allows(required) {
            return Err(ProxyError::PermissionDenied(format!(
                "当前连接权限为 '{}'，无法执行需要 '{}' 权限的命令",
                self.mode, required
            )));
        }

        let prefixes: &[Vec<u8>] = match required {
            AuthMode::Read => &self.read_prefixes,
            AuthMode::Write => &self.write_prefixes,
            AuthMode::Admin => &[],
        };

        if !prefixes.is_empty() {
            for key in keys {
                if !prefixes.iter().any(|p| key.starts_with(p.as_slice())) {
                    return Err(ProxyError::PermissionDenied(format!(
                        "Key '{}' 未命中允许的{}前缀白名单",
                        String::from_utf8_lossy(key),
                        match required {
                            AuthMode::Read => "读取",
                            AuthMode::Write => "写入",
                            AuthMode::Admin => "管理",
                        }
                    )));
                }
            }
        }

        Ok(())
    }
}

/// Authority engine managing anonymous defaults, constant-time password auth, and key ACLs.
#[derive(Debug, Clone)]
pub struct Authority {
    default_rule: Option<AuthRule>,
    password_rules: Vec<AuthRule>,
}

impl Authority {
    /// Builds an `Authority` engine from parsed `AuthorityConf`.
    ///
    /// If `conf.rules` is empty (no `Authority` block in configuration), anonymous `admin`
    /// access is permitted by default, matching original Predixy semantics.
    pub fn from_config(conf: &AuthorityConf) -> Self {
        if conf.rules.is_empty() {
            return Self::allow_all();
        }

        let mut default_rule: Option<AuthRule> = None;
        let mut password_rules: Vec<AuthRule> = Vec::new();

        for rule_conf in &conf.rules {
            let rule = AuthRule::from_conf(rule_conf);
            match &rule.password {
                None => {
                    default_rule = Some(rule);
                }
                Some(pwd) => {
                    if let Some(existing) = password_rules
                        .iter_mut()
                        .find(|r| r.password.as_deref() == Some(pwd.as_str()))
                    {
                        *existing = rule;
                    } else {
                        password_rules.push(rule);
                    }
                }
            }
        }

        Self {
            default_rule,
            password_rules,
        }
    }

    /// Creates an unrestricted `Authority` permitting anonymous `admin` access.
    pub fn allow_all() -> Self {
        Self {
            default_rule: Some(AuthRule::anonymous_admin()),
            password_rules: Vec::new(),
        }
    }

    /// Creates a locked-down `Authority` denying all anonymous and password logins.
    pub fn deny_all() -> Self {
        Self {
            default_rule: None,
            password_rules: Vec::new(),
        }
    }

    /// Returns the anonymous default rule if unauthenticated clients are permitted.
    pub fn default_rule(&self) -> Option<&AuthRule> {
        self.default_rule.as_ref()
    }

    /// Returns `true` if unauthenticated clients have no default rule and must run `AUTH`.
    pub fn requires_auth(&self) -> bool {
        self.default_rule.is_none()
    }

    /// Returns `true` if at least one password-protected `Auth` rule is configured.
    pub fn has_password_rules(&self) -> bool {
        !self.password_rules.is_empty()
    }

    /// Authenticates a password using constant-time comparison across configured password rules.
    pub fn authenticate(&self, password: &str) -> Option<&AuthRule> {
        let candidate = password.as_bytes();
        let mut matched: Option<&AuthRule> = None;
        for rule in &self.password_rules {
            if let Some(expected) = &rule.password {
                if constant_time_eq(expected.as_bytes(), candidate) {
                    matched = Some(rule);
                }
            }
        }
        matched
    }

    /// Validates mode hierarchy and key-prefix permissions for the given `AuthRule`.
    pub fn check_permission(
        rule: &AuthRule,
        required: AuthMode,
        keys: &[&[u8]],
    ) -> Result<(), ProxyError> {
        rule.check_permission(required, keys)
    }
}

impl Default for Authority {
    fn default() -> Self {
        Self::allow_all()
    }
}

/// Constant-time byte slice comparison preventing early-exit timing leaks.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= black_box(x ^ y);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_containment_and_ordering() {
        assert!(AuthMode::Admin > AuthMode::Write);
        assert!(AuthMode::Write > AuthMode::Read);
        assert!(AuthMode::Admin.allows(AuthMode::Admin));
        assert!(AuthMode::Admin.allows(AuthMode::Write));
        assert!(AuthMode::Admin.allows(AuthMode::Read));
        assert!(AuthMode::Write.allows(AuthMode::Write));
        assert!(AuthMode::Write.allows(AuthMode::Read));
        assert!(!AuthMode::Write.allows(AuthMode::Admin));
        assert!(AuthMode::Read.allows(AuthMode::Read));
        assert!(!AuthMode::Read.allows(AuthMode::Write));
    }

    #[test]
    fn empty_authority_conf_allows_anonymous_admin() {
        let conf = AuthorityConf::default();
        let auth = Authority::from_config(&conf);
        assert!(!auth.requires_auth());
        assert!(!auth.has_password_rules());
        let def = auth.default_rule().expect("should have default admin rule");
        assert_eq!(def.mode, AuthMode::Admin);
        assert!(Authority::check_permission(def, AuthMode::Admin, &[]).is_ok());
    }

    #[test]
    fn password_only_authority_requires_auth_and_validates_prefixes() {
        let conf = AuthorityConf {
            rules: vec![
                AuthRuleConf {
                    password: Some("#a complex password#".to_string()),
                    mode: AuthMode::Admin,
                    key_prefix: vec![],
                    read_key_prefix: vec![],
                    write_key_prefix: vec![],
                },
                AuthRuleConf {
                    password: Some("def".to_string()),
                    mode: AuthMode::Write,
                    key_prefix: vec![],
                    read_key_prefix: vec!["User".to_string(), "Stats".to_string()],
                    write_key_prefix: vec!["User".to_string()],
                },
                AuthRuleConf {
                    password: Some("reader".to_string()),
                    mode: AuthMode::Read,
                    key_prefix: vec!["Order".to_string()],
                    read_key_prefix: vec![],
                    write_key_prefix: vec![],
                },
            ],
        };

        let auth = Authority::from_config(&conf);
        assert!(auth.requires_auth());
        assert!(auth.default_rule().is_none());
        assert!(auth.has_password_rules());
        assert!(auth.authenticate("wrong").is_none());

        let admin = auth.authenticate("#a complex password#").unwrap();
        assert!(Authority::check_permission(admin, AuthMode::Admin, &[]).is_ok());

        let def_rule = auth.authenticate("def").unwrap();
        assert!(
            Authority::check_permission(def_rule, AuthMode::Read, &[b"User.1", b"Stats.2"])
                .is_ok()
        );
        assert!(
            Authority::check_permission(def_rule, AuthMode::Write, &[b"User.1"]).is_ok()
        );
        assert!(
            Authority::check_permission(def_rule, AuthMode::Write, &[b"Stats.2"]).is_err()
        );
        assert!(
            Authority::check_permission(def_rule, AuthMode::Admin, &[]).is_err()
        );

        let reader = auth.authenticate("reader").unwrap();
        assert!(
            Authority::check_permission(reader, AuthMode::Read, &[b"Order:99"]).is_ok()
        );
        assert!(
            Authority::check_permission(reader, AuthMode::Read, &[b"Order:99", b"User:1"])
                .is_err()
        );
        assert!(
            Authority::check_permission(reader, AuthMode::Write, &[b"Order:99"]).is_err()
        );
    }

    #[test]
    fn mixed_anonymous_and_password_rules() {
        let conf = AuthorityConf {
            rules: vec![
                AuthRuleConf {
                    password: None,
                    mode: AuthMode::Read,
                    key_prefix: vec!["pub:".to_string()],
                    read_key_prefix: vec![],
                    write_key_prefix: vec![],
                },
                AuthRuleConf {
                    password: Some("admin123".to_string()),
                    mode: AuthMode::Admin,
                    key_prefix: vec![],
                    read_key_prefix: vec![],
                    write_key_prefix: vec![],
                },
            ],
        };
        let auth = Authority::from_config(&conf);
        assert!(!auth.requires_auth());
        let def = auth.default_rule().unwrap();
        assert!(Authority::check_permission(def, AuthMode::Read, &[b"pub:k"]).is_ok());
        assert!(Authority::check_permission(def, AuthMode::Read, &[b"priv:k"]).is_err());
        assert!(Authority::check_permission(def, AuthMode::Write, &[b"pub:k"]).is_err());
        assert!(auth.authenticate("admin123").is_some());
    }
}
