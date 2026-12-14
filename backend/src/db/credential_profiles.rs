use std::collections::HashMap;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use super::{format_optional, format_timestamp, sanitize_text, truncate, Database};
use crate::scanner::LoginConfig;

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialSecrets {
    #[serde(default)]
    pub custom_headers: HashMap<String, String>,
    #[serde(default)]
    pub login: Option<LoginConfig>,
    #[serde(default)]
    pub secondary_login: Option<LoginConfig>,
}

impl CredentialSecrets {
    pub fn validate(&self) -> std::result::Result<(), String> {
        let has_headers = self
            .custom_headers
            .iter()
            .any(|(name, value)| !name.trim().is_empty() && !value.trim().is_empty());
        if !has_headers && self.login.is_none() {
            return Err(
                "a credential profile needs at least one header or a login flow".to_string(),
            );
        }
        for (name, value) in &self.custom_headers {
            let name = name.trim();
            if name.is_empty() {
                return Err("header names cannot be empty".to_string());
            }
            if !name.bytes().all(is_header_name_byte) {
                return Err(format!("invalid header name: {name}"));
            }
            if value.contains(['\r', '\n']) {
                return Err(format!("header {name} contains a line break"));
            }
        }
        if let Some(login) = &self.login {
            validate_login(login, "login")?;
        }
        if let Some(secondary) = &self.secondary_login {
            if self.login.is_none() {
                return Err("secondaryLogin requires a primary login".to_string());
            }
            validate_login(secondary, "secondaryLogin")?;
        }
        Ok(())
    }

    pub fn metadata(&self) -> CredentialMetadata {
        let mut header_names: Vec<String> = self
            .custom_headers
            .keys()
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
            .collect();
        header_names.sort_by_key(|name| name.to_lowercase());
        header_names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        CredentialMetadata {
            header_names,
            login_url: self.login.as_ref().map(|login| login.login_url.trim().to_string()),
            login_username: self.login.as_ref().map(|login| login.username.trim().to_string()),
            secondary_login_username: self
                .secondary_login
                .as_ref()
                .map(|login| login.username.trim().to_string()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialMetadata {
    pub header_names: Vec<String>,
    pub login_url: Option<String>,
    pub login_username: Option<String>,
    pub secondary_login_username: Option<String>,
}

fn validate_login(login: &LoginConfig, field: &str) -> std::result::Result<(), String> {
    if login.login_url.trim().is_empty() {
        return Err(format!("{field}.loginUrl is required"));
    }
    if login.username.trim().is_empty() || login.password.is_empty() {
        return Err(format!("{field} needs a username and password"));
    }
    if login.username_field.trim().is_empty() || login.password_field.trim().is_empty() {
        return Err(format!("{field} usernameField/passwordField cannot be empty"));
    }
    match login.method.trim().to_uppercase().as_str() {
        "GET" | "POST" | "" => Ok(()),
        other => Err(format!("{field}.method must be GET or POST, not {other}")),
    }
}

/// RFC 9110 `token` characters.
fn is_header_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialProfileSummary {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub engagement_id: Option<String>,
    pub customer_name: Option<String>,
    pub engagement_name: Option<String>,
    pub header_names: Vec<String>,
    pub login_url: Option<String>,
    pub login_username: Option<String>,
    pub secondary_login_username: Option<String>,
    pub last_validated_at: Option<String>,
    pub last_validation_ok: Option<bool>,
    pub last_validation_message: Option<String>,
    pub last_validation_target: Option<String>,
    pub target_count: i64,
    pub scan_count: i64,
    pub last_used_at: Option<String>,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug)]
pub struct CredentialProfileDraft {
    pub name: String,
    pub description: Option<String>,
    pub engagement_id: Option<Uuid>,
    pub created_by: Option<String>,
}

const PROFILE_SELECT: &str = r#"
    SELECT cp.id, cp.name, cp.description, cp.engagement_id,
           e.customer_name, e.engagement_name,
           cp.header_names, cp.login_url, cp.login_username, cp.secondary_login_username,
           cp.last_validated_at, cp.last_validation_ok, cp.last_validation_message,
           cp.last_validation_target, cp.created_by, cp.created_at, cp.updated_at,
           (SELECT COUNT(*) FROM targets t WHERE t.credential_profile_id = cp.id) AS target_count,
           (SELECT COUNT(*) FROM scan_runs sr WHERE sr.credential_profile_id = cp.id) AS scan_count,
           (SELECT MAX(sr.created_at) FROM scan_runs sr
             WHERE sr.credential_profile_id = cp.id) AS last_used_at
    FROM credential_profiles cp
    LEFT JOIN engagements e ON e.id = cp.engagement_id
"#;

impl Database {
    pub async fn create_credential_profile(
        &self,
        draft: CredentialProfileDraft,
        secrets: &CredentialSecrets,
        key: &[u8; crate::crypto::KEY_LEN],
    ) -> Result<Uuid> {
        let id = Uuid::new_v4();
        let secrets_enc = encrypt_secrets(secrets, key)?;
        let meta = secrets.metadata();
        sqlx::query(
            r#"
            INSERT INTO credential_profiles (
                id, name, description, engagement_id, secrets_enc, header_names,
                login_url, login_username, secondary_login_username, created_by,
                created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now(), now());
            "#,
        )
        .bind(id)
        .bind(sanitize_text(&draft.name))
        .bind(draft.description.as_deref().map(sanitize_text))
        .bind(draft.engagement_id)
        .bind(secrets_enc)
        .bind(serde_json::to_value(&meta.header_names)?)
        .bind(meta.login_url.as_deref().map(sanitize_text))
        .bind(meta.login_username.as_deref().map(sanitize_text))
        .bind(meta.secondary_login_username.as_deref().map(sanitize_text))
        .bind(draft.created_by.as_deref().map(sanitize_text))
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn list_credential_profiles(&self) -> Result<Vec<CredentialProfileSummary>> {
        let rows = sqlx::query(&format!(
            "{PROFILE_SELECT} ORDER BY lower(cp.name), cp.created_at;"
        ))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(row_to_profile_summary).collect()
    }

    pub async fn get_credential_profile(
        &self,
        id: Uuid,
    ) -> Result<Option<CredentialProfileSummary>> {
        let row = sqlx::query(&format!("{PROFILE_SELECT} WHERE cp.id = $1;"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(row_to_profile_summary).transpose()
    }

    pub async fn update_credential_profile(
        &self,
        id: Uuid,
        draft: CredentialProfileDraft,
        secrets: Option<&CredentialSecrets>,
        key: Option<&[u8; crate::crypto::KEY_LEN]>,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query(
            r#"
            UPDATE credential_profiles
            SET name = $2, description = $3, engagement_id = $4, updated_at = now()
            WHERE id = $1;
            "#,
        )
        .bind(id)
        .bind(sanitize_text(&draft.name))
        .bind(draft.description.as_deref().map(sanitize_text))
        .bind(draft.engagement_id)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            > 0;
        if !updated {
            return Ok(false);
        }

        if let Some(secrets) = secrets {
            let key = key.context("replacing profile credentials requires RULESCAN_CREDENTIAL_KEY")?;
            let meta = secrets.metadata();
            sqlx::query(
                r#"
                UPDATE credential_profiles
                SET secrets_enc = $2,
                    header_names = $3,
                    login_url = $4,
                    login_username = $5,
                    secondary_login_username = $6,
                    last_validated_at = NULL,
                    last_validation_ok = NULL,
                    last_validation_message = NULL,
                    last_validation_target = NULL
                WHERE id = $1;
                "#,
            )
            .bind(id)
            .bind(encrypt_secrets(secrets, key)?)
            .bind(serde_json::to_value(&meta.header_names)?)
            .bind(meta.login_url.as_deref().map(sanitize_text))
            .bind(meta.login_username.as_deref().map(sanitize_text))
            .bind(meta.secondary_login_username.as_deref().map(sanitize_text))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn delete_credential_profile(&self, id: Uuid) -> Result<bool> {
        let result = sqlx::query("DELETE FROM credential_profiles WHERE id = $1;")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn load_credential_secrets(
        &self,
        id: Uuid,
        key: Option<&[u8; crate::crypto::KEY_LEN]>,
    ) -> Result<Option<(CredentialSecrets, Option<Uuid>)>> {
        let Some(row) = sqlx::query(
            "SELECT secrets_enc, engagement_id FROM credential_profiles WHERE id = $1;",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        let key = key.context(
            "credential profiles are encrypted but RULESCAN_CREDENTIAL_KEY is not configured",
        )?;
        let blob: String = row.try_get("secrets_enc")?;
        let value = crate::crypto::decrypt_json(key, &blob)
            .context("failed to decrypt credential profile (wrong RULESCAN_CREDENTIAL_KEY?)")?;
        let secrets: CredentialSecrets =
            serde_json::from_value(value).context("decrypted credential profile is not valid")?;
        Ok(Some((secrets, row.try_get("engagement_id")?)))
    }

    pub async fn record_credential_validation(
        &self,
        id: Uuid,
        ok: bool,
        message: &str,
        target: &str,
    ) -> Result<()> {
        sqlx::query(
            r#"
            UPDATE credential_profiles
            SET last_validated_at = now(),
                last_validation_ok = $2,
                last_validation_message = $3,
                last_validation_target = $4
            WHERE id = $1;
            "#,
        )
        .bind(id)
        .bind(ok)
        .bind(truncate(message, 1000))
        .bind(sanitize_text(target))
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

fn encrypt_secrets(
    secrets: &CredentialSecrets,
    key: &[u8; crate::crypto::KEY_LEN],
) -> Result<String> {
    let value = serde_json::to_value(secrets).context("failed to serialize credential profile")?;
    if value.is_null() {
        bail!("credential profile has no secrets to encrypt");
    }
    crate::crypto::encrypt_json(key, &value).context("failed to encrypt credential profile")
}

fn row_to_profile_summary(row: sqlx::postgres::PgRow) -> Result<CredentialProfileSummary> {
    let header_names: serde_json::Value = row.try_get("header_names")?;
    Ok(CredentialProfileSummary {
        id: row.try_get::<Uuid, _>("id")?.to_string(),
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        engagement_id: row
            .try_get::<Option<Uuid>, _>("engagement_id")?
            .map(|id| id.to_string()),
        customer_name: row.try_get("customer_name")?,
        engagement_name: row.try_get("engagement_name")?,
        header_names: serde_json::from_value(header_names).unwrap_or_default(),
        login_url: row.try_get("login_url")?,
        login_username: row.try_get("login_username")?,
        secondary_login_username: row.try_get("secondary_login_username")?,
        last_validated_at: format_optional(row.try_get("last_validated_at")?),
        last_validation_ok: row.try_get("last_validation_ok")?,
        last_validation_message: row.try_get("last_validation_message")?,
        last_validation_target: row.try_get("last_validation_target")?,
        target_count: row.try_get("target_count")?,
        scan_count: row.try_get("scan_count")?,
        last_used_at: format_optional(row.try_get("last_used_at")?),
        created_by: row.try_get("created_by")?,
        created_at: format_timestamp(row.try_get("created_at")?),
        updated_at: format_timestamp(row.try_get("updated_at")?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(username: &str, password: &str) -> LoginConfig {
        serde_json::from_value(serde_json::json!({
            "loginUrl": "/login",
            "username": username,
            "password": password,
        }))
        .unwrap()
    }

    #[test]
    fn rejects_a_profile_with_nothing_to_authenticate_with() {
        let empty = CredentialSecrets::default();
        assert!(empty.validate().is_err());

        let blank_header = CredentialSecrets {
            custom_headers: HashMap::from([("Authorization".to_string(), "  ".to_string())]),
            ..Default::default()
        };
        assert!(blank_header.validate().is_err());
    }

    #[test]
    fn rejects_header_injection_and_bad_header_names() {
        let crlf = CredentialSecrets {
            custom_headers: HashMap::from([(
                "Cookie".to_string(),
                "a=b\r\nX-Evil: 1".to_string(),
            )]),
            ..Default::default()
        };
        assert!(crlf.validate().unwrap_err().contains("line break"));

        let bad_name = CredentialSecrets {
            custom_headers: HashMap::from([("Bad Header".to_string(), "x".to_string())]),
            ..Default::default()
        };
        assert!(bad_name.validate().unwrap_err().contains("invalid header name"));
    }

    #[test]
    fn requires_a_primary_login_before_a_second_account() {
        let only_secondary = CredentialSecrets {
            custom_headers: HashMap::from([("Cookie".to_string(), "s=1".to_string())]),
            secondary_login: Some(login("bob", "pw")),
            ..Default::default()
        };
        assert!(only_secondary
            .validate()
            .unwrap_err()
            .contains("requires a primary login"));

        let both = CredentialSecrets {
            login: Some(login("alice", "pw1")),
            secondary_login: Some(login("bob", "pw2")),
            ..Default::default()
        };
        assert!(both.validate().is_ok());
    }

    #[test]
    fn rejects_incomplete_or_unsupported_login_flows() {
        let mut no_password = login("alice", "");
        assert!(CredentialSecrets {
            login: Some(no_password.clone()),
            ..Default::default()
        }
        .validate()
        .is_err());

        no_password.password = "pw".to_string();
        no_password.method = "PUT".to_string();
        assert!(CredentialSecrets {
            login: Some(no_password),
            ..Default::default()
        }
        .validate()
        .unwrap_err()
        .contains("GET or POST"));
    }

    #[test]
    fn metadata_exposes_names_and_usernames_but_never_secret_values() {
        let secrets = CredentialSecrets {
            custom_headers: HashMap::from([
                ("X-Api-Key".to_string(), "sk_live_supersecret".to_string()),
                ("authorization".to_string(), "Bearer topsecret".to_string()),
            ]),
            login: Some(login("alice@example.com", "hunter2")),
            secondary_login: Some(login("bob@example.com", "correct horse")),
        };
        let meta = secrets.metadata();
        assert_eq!(meta.header_names, vec!["authorization", "X-Api-Key"]);
        assert_eq!(meta.login_url.as_deref(), Some("/login"));
        assert_eq!(meta.login_username.as_deref(), Some("alice@example.com"));
        assert_eq!(
            meta.secondary_login_username.as_deref(),
            Some("bob@example.com")
        );

        let rendered = format!("{meta:?}");
        for secret in ["sk_live_supersecret", "topsecret", "hunter2", "correct horse"] {
            assert!(!rendered.contains(secret), "metadata leaked {secret}");
        }
    }

    #[test]
    fn secrets_round_trip_through_encryption() {
        let key = [7u8; crate::crypto::KEY_LEN];
        let secrets = CredentialSecrets {
            custom_headers: HashMap::from([("Cookie".to_string(), "session=abc".to_string())]),
            login: Some(login("alice", "hunter2")),
            secondary_login: None,
        };
        let blob = encrypt_secrets(&secrets, &key).unwrap();
        assert!(!blob.contains("hunter2") && !blob.contains("session=abc"));

        let decrypted: CredentialSecrets =
            serde_json::from_value(crate::crypto::decrypt_json(&key, &blob).unwrap()).unwrap();
        assert_eq!(decrypted.custom_headers["Cookie"], "session=abc");
        assert_eq!(decrypted.login.unwrap().password, "hunter2");
    }
}
