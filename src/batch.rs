use crate::engine::Quota;
use eframe::egui::{self, ScrollArea};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::net::IpAddr;
use std::path::Path;
use std::time::Instant;

pub struct Input {
    pub ips: Vec<IpAddr>,
    pub duplicate: usize,
    pub invalid: usize,
}

impl Input {
    pub fn parse(text: &str) -> Self {
        Self::from_cells(text.split(|c: char| c.is_whitespace() || c == ',' || c == ';'))
    }

    fn from_cells<'a>(cells: impl IntoIterator<Item = &'a str>) -> Self {
        let mut result = Self {
            ips: Vec::new(),
            duplicate: 0,
            invalid: 0,
        };
        let mut seen = HashSet::new();
        for cell in cells {
            let cell = cell
                .trim()
                .trim_matches('\u{feff}')
                .trim_matches('"')
                .trim();
            if cell.is_empty()
                || ["ip", "address", "ip_address", "ip adresi", "target"]
                    .iter()
                    .any(|name| cell.eq_ignore_ascii_case(name))
            {
                continue;
            }
            match cell.parse() {
                Ok(ip) if seen.insert(ip) => result.ips.push(ip),
                Ok(_) => result.duplicate += 1,
                Err(_) => result.invalid += 1,
            }
        }
        result
    }

    pub fn read(path: &Path) -> Result<Self, String> {
        use std::io::Read;
        let mut file = File::open(path).map_err(|error| error.to_string())?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(2_000_001)
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
        if bytes.len() > 2_000_000 {
            return Err("CSV dosyası 2 MB sınırını aşıyor.".into());
        }
        let text =
            String::from_utf8(bytes).map_err(|_| "CSV UTF-8 olarak kaydedilmeli.".to_owned())?;
        let first = text
            .lines()
            .find(|line| !line.trim().is_empty())
            .unwrap_or("");
        let delimiter = if first.contains(';') && !first.contains(',') {
            b';'
        } else {
            b','
        };
        let mut reader = csv::ReaderBuilder::new()
            .has_headers(false)
            .flexible(true)
            .delimiter(delimiter)
            .from_reader(text.as_bytes());
        let records: Vec<_> = reader
            .records()
            .collect::<Result<_, _>>()
            .map_err(|error| error.to_string())?;
        let column = records.first().and_then(|row| {
            row.iter().position(|field| {
                ["ip", "address", "ip_address", "ip adresi", "target"]
                    .iter()
                    .any(|name| field.trim().eq_ignore_ascii_case(name))
            })
        });
        if let Some(column) = column {
            Ok(Self::from_cells(
                records.iter().skip(1).filter_map(|row| row.get(column)),
            ))
        } else {
            Ok(Self::from_cells(records.iter().flat_map(|row| row.iter())))
        }
    }
}

pub fn source_status(code: &str) -> &str {
    match code {
        "ok" => "Yanıt alındı",
        "error" => "Yanıt alınamadı",
        "rate_limited" => "Kota sınırı",
        "quota_wait" => "Kota beklemesi",
        "not_configured" => "Anahtar yok",
        "disabled" => "Kapalı",
        "skipped" => "Atlandı",
        _ => "—",
    }
}

pub fn evidence(ui: &mut egui::Ui, report: &Value) {
    ui.strong("Kaynak kanıtları");
    if let Some(time) = report["generated_at"].as_str() {
        ui.weak(format!("Rapor · {time}"));
    }
    let details = report["risk"]["evidence"].as_array();
    for name in [
        "abuseipdb",
        "virustotal",
        "shodan",
        "greynoise",
        "rdap",
        "network",
        "geolocation",
    ] {
        let result = report["providers"].get(name).unwrap_or(&report[name]);
        if result.is_null() {
            continue;
        }
        let status = source_status(result["status"].as_str().unwrap_or(""));
        ui.horizontal_wrapped(|ui| {
            ui.strong(name);
            ui.label(status);
            if let Some(item) =
                details.and_then(|items| items.iter().find(|item| item["provider"] == name))
            {
                ui.label(format!(
                    "Katkı {:.2}/100",
                    item["contribution"].as_f64().unwrap_or(0.0)
                ));
                if let Some(impact) = item["impact"].as_f64() {
                    ui.label(format!("Puan etkisi {impact:+.2}"));
                }
            }
            if let Some(time) = result["queried_at"].as_str() {
                ui.weak(time);
            }
            if result["cached"] == true {
                ui.weak("Önbellek");
            }
            if let Some(error) = result["error"].as_str() {
                ui.weak(error);
            }
        });
    }
}

pub fn quotas(ui: &mut egui::Ui, quotas: &BTreeMap<String, Quota>) {
    ui.collapsing("Kaynak kullanımı ve kota", |ui| {
        if quotas.is_empty() {
            ui.weak("Bu oturumda kaynak isteği yok.");
        }
        ScrollArea::vertical().max_height(125.0).show(ui, |ui| {
            for (name, quota) in quotas {
                let wait = quota.cooldown_until.map_or(0, |until| {
                    until.saturating_duration_since(Instant::now()).as_secs()
                });
                ui.label(format!(
                    "{name} · {} istek · {} önbellek · {} kota engeli{}",
                    quota.requests,
                    quota.cached,
                    quota.limited,
                    if wait > 0 {
                        format!(" · {wait} sn bekleme")
                    } else {
                        String::new()
                    }
                ));
            }
        });
    });
}

pub fn score(report: &Value) -> String {
    if report["risk"]["provider_count"].as_u64().unwrap_or(0) == 0 {
        return "—".into();
    }
    report["risk"]["score"].to_string()
}

#[cfg(test)]
mod tests {
    use super::Input;

    #[test]
    fn accepts_mixed_addresses_and_deduplicates_canonical_ipv6() {
        let input = Input::parse("IP\n\"192.0.2.1\", 2001:db8::1; 2001:0db8:0:0:0:0:0:1\ninvalid");
        assert_eq!(input.ips.len(), 2);
        assert_eq!(input.duplicate, 1);
        assert_eq!(input.invalid, 1);
    }
}
