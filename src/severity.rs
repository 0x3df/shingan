//! Finding severities, ordered from least to most serious.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Low,
    Med,
    High,
    Crit,
}

impl Severity {
    pub const ALL_DESC: [Severity; 5] = [
        Severity::Crit,
        Severity::High,
        Severity::Med,
        Severity::Low,
        Severity::Info,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Crit => "CRIT",
            Severity::High => "HIGH",
            Severity::Med => "MED",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_uppercase().as_str() {
            "CRIT" | "CRITICAL" => Ok(Severity::Crit),
            "HIGH" => Ok(Severity::High),
            "MED" | "MEDIUM" => Ok(Severity::Med),
            "LOW" => Ok(Severity::Low),
            "INFO" => Ok(Severity::Info),
            other => Err(format!(
                "bad severity '{other}' (CRIT, HIGH, MED, LOW or INFO)"
            )),
        }
    }
}
