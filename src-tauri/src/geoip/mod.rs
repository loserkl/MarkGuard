use std::net::{IpAddr, Ipv4Addr};

use crate::domain::models::IpScope;
use crate::domain::safety::classify_ip_scope;

struct CidrProvider {
    network: [u8; 4],
    prefix_len: u8,
    label: &'static str,
}

/// Offline well-known cloud / DNS / platform CIDR heuristics (zero external lookup, 100% private).
const KNOWN_V4_PROVIDERS: &[CidrProvider] = &[
    CidrProvider {
        network: [17, 0, 0, 0],
        prefix_len: 8,
        label: "Apple (美国)",
    },
    CidrProvider {
        network: [1, 1, 1, 0],
        prefix_len: 24,
        label: "Cloudflare DNS",
    },
    CidrProvider {
        network: [1, 0, 0, 0],
        prefix_len: 24,
        label: "Cloudflare DNS",
    },
    CidrProvider {
        network: [104, 16, 0, 0],
        prefix_len: 12,
        label: "Cloudflare CDN",
    },
    CidrProvider {
        network: [172, 64, 0, 0],
        prefix_len: 13,
        label: "Cloudflare CDN",
    },
    CidrProvider {
        network: [8, 8, 8, 0],
        prefix_len: 24,
        label: "Google DNS",
    },
    CidrProvider {
        network: [8, 8, 4, 0],
        prefix_len: 24,
        label: "Google DNS",
    },
    CidrProvider {
        network: [142, 250, 0, 0],
        prefix_len: 15,
        label: "Google Cloud / Services",
    },
    CidrProvider {
        network: [172, 217, 0, 0],
        prefix_len: 16,
        label: "Google Services",
    },
    CidrProvider {
        network: [34, 0, 0, 0],
        prefix_len: 8,
        label: "Google Cloud",
    },
    CidrProvider {
        network: [35, 192, 0, 0],
        prefix_len: 11,
        label: "Google Cloud",
    },
    CidrProvider {
        network: [140, 82, 112, 0],
        prefix_len: 20,
        label: "GitHub (美国)",
    },
    CidrProvider {
        network: [185, 199, 108, 0],
        prefix_len: 22,
        label: "GitHub Pages / CDN",
    },
    CidrProvider {
        network: [20, 0, 0, 0],
        prefix_len: 8,
        label: "Microsoft Azure",
    },
    CidrProvider {
        network: [13, 64, 0, 0],
        prefix_len: 11,
        label: "Microsoft Azure",
    },
    CidrProvider {
        network: [52, 0, 0, 0],
        prefix_len: 8,
        label: "AWS 云服务",
    },
    CidrProvider {
        network: [54, 0, 0, 0],
        prefix_len: 8,
        label: "AWS 云服务",
    },
    CidrProvider {
        network: [18, 128, 0, 0],
        prefix_len: 9,
        label: "AWS 云服务",
    },
    CidrProvider {
        network: [47, 88, 0, 0],
        prefix_len: 13,
        label: "阿里云",
    },
    CidrProvider {
        network: [47, 96, 0, 0],
        prefix_len: 11,
        label: "阿里云",
    },
    CidrProvider {
        network: [101, 32, 0, 0],
        prefix_len: 12,
        label: "腾讯云",
    },
    CidrProvider {
        network: [119, 28, 0, 0],
        prefix_len: 14,
        label: "腾讯云",
    },
    CidrProvider {
        network: [129, 226, 0, 0],
        prefix_len: 16,
        label: "腾讯云",
    },
    CidrProvider {
        network: [106, 52, 0, 0],
        prefix_len: 14,
        label: "腾讯云",
    },
    CidrProvider {
        network: [111, 225, 0, 0],
        prefix_len: 16,
        label: "字节跳动 / 火山引擎",
    },
    CidrProvider {
        network: [180, 101, 0, 0],
        prefix_len: 16,
        label: "百度云",
    },
    CidrProvider {
        network: [114, 114, 114, 0],
        prefix_len: 24,
        label: "114 公共 DNS",
    },
    CidrProvider {
        network: [223, 5, 5, 0],
        prefix_len: 24,
        label: "阿里公共 DNS",
    },
    CidrProvider {
        network: [192, 0, 2, 0],
        prefix_len: 24,
        label: "RFC-5737 示例网段",
    },
];

pub fn identify_remote_ip(ip_str: &str) -> (IpScope, String) {
    let scope = classify_ip_scope(ip_str);
    let label = match scope {
        IpScope::Loopback => "本机回环".to_string(),
        IpScope::Lan => "局域网内网".to_string(),
        IpScope::FakeIpProxy => "本机代理通道 (Fake-IP)".to_string(),
        IpScope::Public => lookup_offline_provider(ip_str)
            .unwrap_or("公网未知归属")
            .to_string(),
    };
    (scope, label)
}

fn lookup_offline_provider(ip_str: &str) -> Option<&'static str> {
    let cleaned = ip_str.trim().trim_start_matches('[').trim_end_matches(']');
    let IpAddr::V4(v4) = cleaned.parse::<IpAddr>().ok()? else {
        return Some("公网 IPv6");
    };
    let val = u32::from(v4);
    for entry in KNOWN_V4_PROVIDERS {
        let net = u32::from(Ipv4Addr::from(entry.network));
        let mask = if entry.prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - entry.prefix_len)
        };
        if (val & mask) == (net & mask) {
            return Some(entry.label);
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn identifies_fake_ip_apple_and_cloud_providers() {
        assert_eq!(
            identify_remote_ip("198.18.1.136"),
            (IpScope::FakeIpProxy, "本机代理通道 (Fake-IP)".to_string())
        );
        assert_eq!(
            identify_remote_ip("17.57.144.22"),
            (IpScope::Public, "Apple (美国)".to_string())
        );
        assert_eq!(
            identify_remote_ip("140.82.114.4"),
            (IpScope::Public, "GitHub (美国)".to_string())
        );
    }
}
