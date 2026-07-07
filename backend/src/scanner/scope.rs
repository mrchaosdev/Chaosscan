use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use anyhow::{bail, Context, Result};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::Url;

use crate::config::AppConfig;

#[derive(Clone, Debug)]
pub struct ScopePolicy {
    allow_private_targets: bool,
}

impl ScopePolicy {
    pub fn new(allow_private_targets: bool) -> Self {
        Self {
            allow_private_targets,
        }
    }

    pub fn from_config(config: &AppConfig) -> Self {
        Self::new(config.allow_private_targets)
    }

    pub async fn validate_target(&self, url: &Url) -> Result<()> {
        if self.allow_private_targets {
            return Ok(());
        }

        if is_blocked_target_url(url) {
            bail!("target resolves to a private, loopback, link-local, multicast, or otherwise unsafe address; set RULESCAN_ALLOW_PRIVATE_TARGETS=true only for isolated internal labs");
        }

        let host = url.host_str().context("target URL must include a host")?;
        let port = url
            .port_or_known_default()
            .context("target URL must include a resolvable port")?;
        let addrs = tokio::net::lookup_host((host, port))
            .await
            .with_context(|| format!("failed to resolve target host: {host}"))?;

        for addr in addrs {
            if is_blocked_ip(addr.ip()) {
                bail!("target host resolves to blocked address {}", addr.ip());
            }
        }

        Ok(())
    }

    // Literal-hostname/IP fast check plus the redirect-chain length limit.
    // This alone does not stop DNS rebinding (a hostname that resolves to a
    // private IP at connect time): that is enforced at the socket layer by
    // `ScopedResolver`, which every scan HTTP client is built with.
    pub fn should_follow_redirect(&self, url: &Url, previous_redirects: usize) -> bool {
        previous_redirects < 5 && (self.allow_private_targets || !is_blocked_target_url(url))
    }

    /// A `reqwest` DNS resolver that rejects any hostname (initial request or
    /// redirect hop) whose resolved addresses are all private/loopback/
    /// link-local/multicast, closing the DNS-rebinding gap that a
    /// hostname-string check alone cannot catch.
    pub fn resolver(&self) -> ScopedResolver {
        ScopedResolver::new(self.allow_private_targets)
    }
}

#[derive(Clone, Debug)]
pub struct ScopedResolver {
    allow_private_targets: bool,
}

impl ScopedResolver {
    pub fn new(allow_private_targets: bool) -> Self {
        Self {
            allow_private_targets,
        }
    }
}

impl Resolve for ScopedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_private_targets = self.allow_private_targets;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let resolved: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();

            if allow_private_targets {
                return Ok(Box::new(resolved.into_iter()) as Addrs);
            }

            let safe: Vec<SocketAddr> = resolved
                .into_iter()
                .filter(|addr| !is_blocked_ip(addr.ip()))
                .collect();

            if safe.is_empty() {
                return Err(format!(
                    "host {host} resolves only to private, loopback, link-local, multicast, or otherwise unsafe addresses"
                )
                .into());
            }

            Ok(Box::new(safe.into_iter()) as Addrs)
        })
    }
}

pub fn normalize_target(target: &str) -> Result<String> {
    Ok(parse_target(target)?.to_string())
}

pub async fn normalize_allowed_target(target: &str, config: &AppConfig) -> Result<String> {
    let url = parse_target(target)?;
    ScopePolicy::from_config(config)
        .validate_target(&url)
        .await?;
    Ok(url.to_string())
}

pub fn parse_target(target: &str) -> Result<Url> {
    let url = Url::parse(target).with_context(|| format!("invalid target URL: {target}"))?;
    match url.scheme() {
        "http" | "https" => Ok(url),
        scheme => bail!("unsupported URL scheme: {scheme}. Use http or https"),
    }
}

pub fn same_origin(left: &Url, right: &Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

fn is_blocked_target_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return true;
    };

    let lower = host.trim_end_matches('.').to_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "local"
        || lower.ends_with(".local")
    {
        return true;
    }

    let ip_literal = lower
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(&lower);

    ip_literal.parse::<IpAddr>().is_ok_and(is_blocked_ip)
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_multicast()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || is_unique_local_v6(ip)
                || is_unicast_link_local_v6(ip)
        }
    }
}

fn is_unique_local_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn is_unicast_link_local_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_target_accepts_only_http_schemes() {
        assert!(parse_target("https://example.com").is_ok());
        assert!(parse_target("http://example.com").is_ok());

        let error = parse_target("ftp://example.com").unwrap_err().to_string();
        assert!(error.contains("unsupported URL scheme"));
    }

    #[test]
    fn same_origin_includes_scheme_host_and_effective_port() {
        let base = Url::parse("https://example.com/app").unwrap();
        assert!(same_origin(
            &base,
            &Url::parse("https://example.com:443/other").unwrap()
        ));
        assert!(!same_origin(
            &base,
            &Url::parse("http://example.com/app").unwrap()
        ));
        assert!(!same_origin(
            &base,
            &Url::parse("https://api.example.com/app").unwrap()
        ));
        assert!(!same_origin(
            &base,
            &Url::parse("https://example.com:8443/app").unwrap()
        ));
    }

    #[test]
    fn blocked_target_url_catches_local_and_private_literals() {
        for raw in [
            "http://localhost/",
            "http://app.localhost/",
            "http://example.local/",
            "http://127.0.0.1/",
            "http://10.0.0.5/",
            "http://172.16.0.2/",
            "http://192.168.1.10/",
            "http://169.254.1.1/",
            "http://[::1]/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
        ] {
            let url = Url::parse(raw).unwrap();
            assert!(is_blocked_target_url(&url), "{raw} should be blocked");
        }
    }

    #[test]
    fn redirect_policy_respects_private_targets_and_redirect_limit() {
        let public_url = Url::parse("https://example.com/path").unwrap();
        let private_url = Url::parse("http://127.0.0.1/admin").unwrap();
        let public_policy = ScopePolicy::new(false);
        let lab_policy = ScopePolicy::new(true);

        assert!(public_policy.should_follow_redirect(&public_url, 4));
        assert!(!public_policy.should_follow_redirect(&public_url, 5));
        assert!(!public_policy.should_follow_redirect(&private_url, 0));
        assert!(lab_policy.should_follow_redirect(&private_url, 0));
    }

    // Guards against DNS rebinding: a hostname that only resolves to
    // loopback/private addresses must fail resolution at the socket layer,
    // not just the literal-hostname check in `should_follow_redirect`.
    #[tokio::test]
    async fn scoped_resolver_rejects_hosts_that_resolve_to_blocked_addresses() {
        let blocked = ScopedResolver::new(false)
            .resolve("localhost".parse::<Name>().unwrap())
            .await;
        assert!(
            blocked.is_err(),
            "localhost should not resolve under a non-lab policy"
        );

        let allowed = ScopedResolver::new(true)
            .resolve("localhost".parse::<Name>().unwrap())
            .await;
        assert!(
            allowed.is_ok(),
            "localhost should resolve when private targets are explicitly allowed"
        );
    }
}
