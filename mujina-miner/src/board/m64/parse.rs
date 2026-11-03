//! Minimal parsers for the stock M64 configuration formats.
//!
//! The vendor `libwhatsminer.so` loaders accept far more than these
//! parsers do. These extract only the whitelisted keys the passive
//! probe reports, and record every line they cannot understand as a
//! warning instead of guessing. Input size is bounded upstream by
//! [`super::safefs`].

use std::collections::BTreeMap;

/// A parsed UCI file (the `/etc/config/*` format).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UciFile {
    /// Sections in file order.
    pub sections: Vec<UciSection>,
    /// Human-readable notes about unparseable lines.
    pub warnings: Vec<String>,
}

/// One `config <kind> ['<name>']` section of a UCI file.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UciSection {
    /// The section type, e.g. `btminer`.
    pub kind: String,
    /// The quoted section name, e.g. `default`.
    pub name: Option<String>,
    /// `option`/`list` entries of the section.
    pub options: BTreeMap<String, String>,
}

/// A parsed INI file (the `/data` and `/etc/config` INI formats).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IniFile {
    /// Sections keyed by their bracketed name.
    pub sections: BTreeMap<String, BTreeMap<String, String>>,
    /// Human-readable notes about unparseable lines.
    pub warnings: Vec<String>,
}

/// Parses UCI text (the format of `/etc/config/btminer`).
pub fn parse_uci(text: &str) -> UciFile {
    let mut file = UciFile::default();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens = tokenize(line);
        let Some(head) = tokens.first() else {
            file.warnings
                .push(format!("line {}: empty statement", index + 1));
            continue;
        };
        match head.as_str() {
            "config" => {
                if tokens.len() < 2 {
                    file.warnings
                        .push(format!("line {}: config section without a type", index + 1));
                    continue;
                }
                file.sections.push(UciSection {
                    kind: tokens[1].clone(),
                    name: tokens.get(2).cloned(),
                    options: BTreeMap::new(),
                });
            }
            "option" | "list" => {
                let Some(section) = file.sections.last_mut() else {
                    file.warnings.push(format!(
                        "line {}: {head} outside any config section",
                        index + 1
                    ));
                    continue;
                };
                if tokens.len() < 3 {
                    file.warnings.push(format!(
                        "line {}: {head} without a key and value",
                        index + 1
                    ));
                    continue;
                }
                // Join the remaining tokens so an unquoted value with
                // spaces still reads back as one string; stock files
                // always quote such values.
                let value = tokens[2..].join(" ");
                section.options.insert(tokens[1].clone(), value);
            }
            other => {
                file.warnings.push(format!(
                    "line {}: unrecognized statement `{other}`",
                    index + 1
                ));
            }
        }
    }
    file
}

/// Parses INI text (the format of `/tmp/platform.ini`, `/data/user_cfg`
/// and friends).
pub fn parse_ini(text: &str) -> IniFile {
    let mut file = IniFile::default();
    let mut current = String::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current = line[1..line.len() - 1].trim().to_owned();
            file.sections.entry(current.clone()).or_default();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            file.warnings
                .push(format!("line {}: not a `key = value` pair", index + 1));
            continue;
        };
        let section = file.sections.entry(current.clone()).or_default();
        section.insert(key.trim().to_owned(), unquote(value.trim()));
    }
    file
}

/// Parses `KEY='value'` shell-style assignment lines (the format of
/// `/etc/microbt_release`).
pub fn parse_shell_assignments(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            map.insert(key.trim().to_owned(), unquote(value.trim()));
        }
    }
    map
}

/// Splits a line into whitespace-separated tokens, keeping quoted
/// spans (single or double) together as one token.
fn tokenize(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for character in line.chars() {
        match quote {
            Some(open) if character == open => {
                quote = None;
                current.push(character);
            }
            Some(_) => current.push(character),
            None if character == '\'' || character == '"' => {
                quote = Some(character);
                current.push(character);
            }
            None if character.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => current.push(character),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    // Strip the quotes that kept spans together.
    tokens.into_iter().map(|token| unquote(&token)).collect()
}

/// Removes one matching pair of surrounding quotes, if present.
fn unquote(value: &str) -> String {
    let bytes = value.as_bytes();
    if bytes.len() >= 2
        && (bytes[0] == b'\'' || bytes[0] == b'"')
        && bytes[bytes.len() - 1] == bytes[0]
    {
        value[1..value.len() - 1].to_owned()
    } else {
        value.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verbatim stock `/etc/config/btminer.m64.vl20` (mixed quoting and
    /// tab indentation, as shipped).
    const STOCK_M64_VL20: &str = "\
config btminer 'default'
\toption miner_type 'M64VL20'
\toption chip_id '0x1980'
\toption cool_mode '3'
\toption baud_rate    '6000000'
    \toption detect_extend    '12000000'
\toption board_num\t'4'
\toption slot_link    \"0:1 2:3\"
\toption chip_num\t    '96'
\toption chip_column_num '3'
\toption temp_slot1_map '0'
\toption temp_slot3_map '2'
\toption eeprom_slot1_map '0'
\toption eeprom_slot3_map '2'
\toption cool_temp     '30'
";

    /// Verbatim stock `/etc/config/btminer.common` (the factory
    /// Sorting fallback).
    const STOCK_SORTING_COMMON: &str = "\
config btminer 'default'
\toption miner_type 'Sorting'
\toption chip_id '0x1990'
\toption baud_rate\t'12000000'
\toption board_num\t'1'
\toption chip_num\t\t'1'
\toption chip_column_num '1'
\toption cool_temp '60'
";

    #[test]
    fn parses_stock_m64_vl20_profile() {
        let file = parse_uci(STOCK_M64_VL20);
        assert!(file.warnings.is_empty(), "{:?}", file.warnings);
        assert_eq!(file.sections.len(), 1);
        let section = &file.sections[0];
        assert_eq!(section.kind, "btminer");
        assert_eq!(section.name.as_deref(), Some("default"));
        assert_eq!(section.options["miner_type"], "M64VL20");
        assert_eq!(section.options["chip_id"], "0x1980");
        assert_eq!(section.options["baud_rate"], "6000000");
        assert_eq!(section.options["detect_extend"], "12000000");
        assert_eq!(section.options["slot_link"], "0:1 2:3");
        assert_eq!(section.options["board_num"], "4");
    }

    #[test]
    fn parses_stock_sorting_fallback() {
        let file = parse_uci(STOCK_SORTING_COMMON);
        assert!(file.warnings.is_empty(), "{:?}", file.warnings);
        let section = &file.sections[0];
        assert_eq!(section.options["miner_type"], "Sorting");
        assert_eq!(section.options["chip_id"], "0x1990");
        assert!(!section.options.contains_key("slot_link"));
    }

    #[test]
    fn records_malformed_lines_without_stopping() {
        let file = parse_uci(
            "garbage line\noption orphan 'x'\nconfig btminer 'default'\noption ok '1'\noption broken\n",
        );
        assert!(file.sections[0].options.contains_key("ok"));
        assert_eq!(file.warnings.len(), 3, "{:?}", file.warnings);
    }

    #[test]
    fn parses_stock_platform_ini() {
        let text = "[common]\nplatform = \"H616\"\nname = \"CB6\"\nversion = 5\n\
                    [gpio]\nled_red = 257\nwatchdog_feed = -1\n\
                    [gpio_board4]\nboard_reset0 = 201\nboard_reset1 = -1\n";
        let file = parse_ini(text);
        assert!(file.warnings.is_empty(), "{:?}", file.warnings);
        assert_eq!(file.sections["common"]["platform"], "H616");
        assert_eq!(file.sections["common"]["version"], "5");
        assert_eq!(file.sections["gpio"]["led_red"], "257");
        assert_eq!(file.sections["gpio_board4"]["board_reset1"], "-1");
    }

    #[test]
    fn parses_stock_local_cfg_buckets() {
        let text = "[100]\nvoltage_target = 2170\nfreq     = 665\nfreq_target = 604\n\
                    [80]\nvoltage_target = 2117\nfreq = 555\n";
        let file = parse_ini(text);
        assert_eq!(file.sections["100"]["voltage_target"], "2170");
        assert_eq!(file.sections["80"]["freq"], "555");
    }

    #[test]
    fn parses_microbt_release_assignments() {
        let text = "MINER_NAME='WhatsMiner'\nFIRMWARE_VERSION='20250611.11.REL'\n";
        let map = parse_shell_assignments(text);
        assert_eq!(map["FIRMWARE_VERSION"], "20250611.11.REL");
        assert_eq!(map["MINER_NAME"], "WhatsMiner");
    }

    #[test]
    fn ini_records_malformed_lines() {
        let file = parse_ini("[common]\nno equals sign here\nkey = \"value\"\n");
        assert_eq!(file.sections["common"]["key"], "value");
        assert_eq!(file.warnings.len(), 1, "{:?}", file.warnings);
    }
}
