use crate::config::Settings;
use crate::core::{classify_ip, parse_ip, reverse_dns};
use crate::risk::calculate_risk;
use crate::sources::lookup_service;
use chrono::{SecondsFormat, Utc};
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::thread;
use std::time::{Duration, Instant};

pub const PROVIDERS: [&str; 4] = ["abuseipdb", "virustotal", "shodan", "greynoise"];

const CACHE_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_CACHE_ENTRIES: usize = 4096;

#[derive(Clone, Default)]
pub struct Quota {
    pub requests: usize,
    pub cached: usize,
    pub limited: usize,
    pub cooldown_until: Option<Instant>,
}

#[derive(Default)]
pub struct AnalysisSession {
    cache: BTreeMap<(String, String), (Instant, Value)>,
    pub quotas: BTreeMap<String, Quota>,
}

impl AnalysisSession {
    fn reuse(&mut self, source: &str, ip: &str, now: Instant) -> Option<Value> {
        let quota = self.quotas.entry(source.to_owned()).or_default();
        if let Some((saved, value)) = self.cache.get(&(source.to_owned(), ip.to_owned()))
            && now.duration_since(*saved) < CACHE_TTL
        {
            quota.cached += 1;
            let mut value = value.clone();
            value["cached"] = json!(true);
            return Some(value);
        }
        if quota.cooldown_until.is_some_and(|until| now < until) {
            quota.limited += 1;
            return Some(json!({"status":"quota_wait", "source":source}));
        }
        quota.requests += 1;
        None
    }

    fn record(&mut self, source: &str, ip: &str, value: &Value) {
        let now = Instant::now();
        if value["status"] == "rate_limited" {
            let wait = value["retry_after_seconds"]
                .as_u64()
                .unwrap_or(60)
                .clamp(1, 86_400);
            let quota = self.quotas.entry(source.to_owned()).or_default();
            quota.limited += 1;
            quota.cooldown_until = Some(now + Duration::from_secs(wait));
        }
        if value["status"] == "ok" {
            self.cache
                .retain(|_, (saved, _)| now.duration_since(*saved) < CACHE_TTL);
            if self.cache.len() >= MAX_CACHE_ENTRIES
                && let Some(oldest) = self
                    .cache
                    .iter()
                    .min_by_key(|(_, (saved, _))| saved)
                    .map(|(key, _)| key.clone())
            {
                self.cache.remove(&oldest);
            }
            self.cache
                .insert((source.to_owned(), ip.to_owned()), (now, value.clone()));
        }
    }
}

#[derive(Clone)]
pub struct AnalysisOptions {
    pub use_keyless: bool,
    pub providers: BTreeSet<String>,
}

impl Default for AnalysisOptions {
    fn default() -> Self {
        Self {
            use_keyless: true,
            providers: PROVIDERS.iter().map(|name| (*name).to_owned()).collect(),
        }
    }
}

pub fn analyze(
    value: &str,
    settings: &Settings,
    options: &AnalysisOptions,
) -> Result<Value, String> {
    analyze_in_session(value, settings, options, &mut AnalysisSession::default())
}

pub fn analyze_in_session(
    value: &str,
    settings: &Settings,
    options: &AnalysisOptions,
    session: &mut AnalysisSession,
) -> Result<Value, String> {
    let address = parse_ip(value)?;
    let ip = address.to_string();
    let classification = classify_ip(address);
    let mut report = json!({
        "schema_version": "1.0",
        "generated_at": Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true),
        "target": ip,
        "classification": classification,
        "reverse_dns": reverse_dns(address),
        "rdap": {"status": "skipped"},
        "network": {"status": "skipped"},
        "geolocation": {"status": "skipped"},
        "providers": {},
        "warnings": [
            "Use only for lawful, authorized, passive intelligence gathering.",
            "IP geolocation is approximate and is not a physical device location."
        ],
    });
    let mut provider_results = BTreeMap::new();
    if !classification["is_global"].as_bool().unwrap_or(false) {
        report["warnings"].as_array_mut().unwrap().push(json!(
            "Network lookups were skipped because the address is not globally routable."
        ));
        for name in PROVIDERS {
            report["providers"][name] = json!({"status":"skipped"});
        }
        report["risk"] = calculate_risk(&provider_results);
        return Ok(report);
    }

    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(Policy::limited(5))
        .user_agent("Barracuda-IP-Intelligence/0.2")
        .build()
        .map_err(|_| "HTTP istemcisi başlatılamadı".to_owned())?;
    // API keys must never be forwarded to another host through a redirect.
    let keyed_client = Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(Policy::none())
        .user_agent("Barracuda-IP-Intelligence/0.2")
        .build()
        .map_err(|_| "HTTP istemcisi başlatılamadı".to_owned())?;
    let mut jobs: Vec<(String, String)> = Vec::new();
    if options.use_keyless {
        for name in ["rdap", "network", "geolocation"] {
            jobs.push((name.to_owned(), String::new()));
        }
    }
    for name in PROVIDERS {
        if !options.providers.contains(name) {
            report["providers"][name] = json!({"status":"disabled"});
            continue;
        }
        let key = settings.key_for(name);
        if key.is_empty() {
            let disabled = json!({"status": "not_configured", "provider": name});
            report["providers"][name] = disabled.clone();
            provider_results.insert(name.to_owned(), disabled);
        } else {
            jobs.push((name.to_owned(), key.to_owned()));
        }
    }

    let mut results = Vec::new();
    let handles: Vec<_> = jobs
        .into_iter()
        .filter_map(|(name, key)| {
            if let Some(result) = session.reuse(&name, &ip, Instant::now()) {
                results.push((name, result));
                return None;
            }
            let client = if key.is_empty() {
                client.clone()
            } else {
                keyed_client.clone()
            };
            let ip = ip.clone();
            Some(thread::spawn(move || {
                let result = lookup_service(&client, &name, &ip, &key).unwrap_or_else(
                    |error| json!({"status": "error", "source": name, "error": error}),
                );
                let mut result = result;
                result["queried_at"] = json!(Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true));
                (name, result)
            }))
        })
        .collect();
    for handle in handles {
        let (name, result) = handle
            .join()
            .map_err(|_| "Analiz iş parçacığı beklenmedik şekilde durdu".to_owned())?;
        session.record(&name, &ip, &result);
        results.push((name, result));
    }
    for (name, result) in results {
        if PROVIDERS.contains(&name.as_str()) {
            report["providers"][name.as_str()] = result.clone();
            provider_results.insert(name, result);
        } else {
            report[name.as_str()] = result;
        }
    }
    report["risk"] = calculate_risk(&provider_results);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::{AnalysisOptions, AnalysisSession, CACHE_TTL, analyze};
    use crate::config::Settings;
    use serde_json::json;
    use std::time::{Duration, Instant};

    #[test]
    fn private_address_skips_remote_sources() {
        let report = analyze(
            "192.168.1.10",
            &Settings::default(),
            &AnalysisOptions::default(),
        )
        .unwrap();
        assert_eq!(report["classification"]["is_bogon"], true);
        assert_eq!(report["rdap"]["status"], "skipped");
        assert_eq!(report["risk"]["provider_count"], 0);
    }

    #[test]
    fn session_reuses_successes_and_waits_after_quota_error() {
        let mut session = AnalysisSession::default();
        assert!(
            session
                .reuse("abuseipdb", "192.0.2.1", Instant::now())
                .is_none()
        );
        session.record("abuseipdb", "192.0.2.1", &json!({"status":"ok","score":5}));
        assert_eq!(
            session
                .reuse("abuseipdb", "192.0.2.1", Instant::now())
                .unwrap()["cached"],
            true
        );
        session.record(
            "abuseipdb",
            "192.0.2.2",
            &json!({"status":"rate_limited","retry_after_seconds":5}),
        );
        assert_eq!(
            session
                .reuse("abuseipdb", "192.0.2.3", Instant::now())
                .unwrap()["status"],
            "quota_wait"
        );
        assert!(
            session
                .reuse(
                    "abuseipdb",
                    "192.0.2.1",
                    Instant::now() + CACHE_TTL + Duration::from_secs(1)
                )
                .is_none()
        );
        assert_eq!(session.quotas["abuseipdb"].requests, 2);
        assert_eq!(session.quotas["abuseipdb"].cached, 1);
    }
}
