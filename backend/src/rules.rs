use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const FALLBACK_RULES: &str = include_str!("../../rules/baseline.json");

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSet {
    pub name: String,
    pub version: String,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub enabled: bool,
    pub mode: RuleMode,
    pub check: String,
    pub severity: String,
    pub confidence: Option<String>,
    #[serde(default)]
    pub params: Value,
    pub remediation: String,
    #[serde(default)]
    pub references: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum RuleMode {
    Passive,
    Active,
}

impl RuleSet {
    pub fn load(path: &str) -> Result<Self> {
        let json = std::fs::read_to_string(path).unwrap_or_else(|_| FALLBACK_RULES.to_string());
        serde_json::from_str(&json).with_context(|| format!("failed to parse rule set at {path}"))
    }

    pub fn active_count(&self) -> usize {
        self.rules.iter().filter(|rule| rule.enabled).count()
    }
}
