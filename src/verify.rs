use crate::ses::SnsMessage;
use base64::Engine;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use rsa::RsaPublicKey;
use sha1::Sha1;
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::RwLock;
use tracing::debug;
use url::Url;
use x509_parser::prelude::*;

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("invalid signing cert URL: {0}")]
    InvalidCertUrl(String),
    #[error("failed to fetch signing cert: {0}")]
    CertFetch(String),
    #[error("failed to parse signing cert: {0}")]
    CertParse(String),
    #[error("unsupported signature version: {0}")]
    UnsupportedVersion(String),
    #[error("invalid base64 signature: {0}")]
    InvalidSignatureEncoding(String),
    #[error("signature verification failed")]
    SignatureMismatch,
}

#[derive(Clone, Default)]
pub struct SnsVerifier {
    http: reqwest::Client,
    cert_cache: Arc<RwLock<HashMap<String, RsaPublicKey>>>,
}

impl SnsVerifier {
    pub fn new(http: reqwest::Client) -> Self {
        Self {
            http,
            cert_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn verify(&self, msg: &SnsMessage) -> Result<(), VerifyError> {
        validate_cert_url(&msg.signing_cert_url)?;
        let pub_key = self.get_public_key(&msg.signing_cert_url).await?;
        let canonical = build_canonical_string(msg);

        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(&msg.signature)
            .map_err(|e| VerifyError::InvalidSignatureEncoding(e.to_string()))?;

        let signature = Signature::try_from(sig_bytes.as_slice())
            .map_err(|e| VerifyError::InvalidSignatureEncoding(e.to_string()))?;

        match msg.signature_version.as_str() {
            "1" => {
                let verifying_key = VerifyingKey::<Sha1>::new(pub_key);
                verifying_key
                    .verify(canonical.as_bytes(), &signature)
                    .map_err(|_| VerifyError::SignatureMismatch)?;
                debug!(message_id = %msg.message_id, version = "1", "SNS signature verified");
                Ok(())
            }
            "2" => {
                let verifying_key = VerifyingKey::<Sha256>::new(pub_key);
                verifying_key
                    .verify(canonical.as_bytes(), &signature)
                    .map_err(|_| VerifyError::SignatureMismatch)?;
                debug!(message_id = %msg.message_id, version = "2", "SNS signature verified");
                Ok(())
            }
            other => Err(VerifyError::UnsupportedVersion(other.to_string())),
        }
    }

    async fn get_public_key(&self, cert_url: &str) -> Result<RsaPublicKey, VerifyError> {
        if let Some(key) = self.cert_cache.read().await.get(cert_url) {
            debug!(%cert_url, "SNS signing cert cache hit");
            return Ok(key.clone());
        }
        debug!(%cert_url, "fetching SNS signing cert");

        let pem_bytes = self
            .http
            .get(cert_url)
            .send()
            .await
            .map_err(|e| VerifyError::CertFetch(e.to_string()))?
            .error_for_status()
            .map_err(|e| VerifyError::CertFetch(e.to_string()))?
            .bytes()
            .await
            .map_err(|e| VerifyError::CertFetch(e.to_string()))?;

        let (_, pem) = x509_parser::pem::parse_x509_pem(&pem_bytes)
            .map_err(|e| VerifyError::CertParse(e.to_string()))?;
        let (_, cert) = X509Certificate::from_der(&pem.contents)
            .map_err(|e| VerifyError::CertParse(e.to_string()))?;

        let spki_der = cert.public_key().raw;
        let pub_key = RsaPublicKey::from_public_key_der(spki_der)
            .map_err(|e| VerifyError::CertParse(e.to_string()))?;

        self.cert_cache
            .write()
            .await
            .insert(cert_url.to_string(), pub_key.clone());

        Ok(pub_key)
    }
}

pub fn validate_cert_url(raw: &str) -> Result<(), VerifyError> {
    let url = Url::parse(raw).map_err(|e| VerifyError::InvalidCertUrl(e.to_string()))?;
    if url.scheme() != "https" {
        return Err(VerifyError::InvalidCertUrl(
            "SigningCertURL must use https".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| VerifyError::InvalidCertUrl("missing host".into()))?;
    let valid_host = host.starts_with("sns.")
        && (host.ends_with(".amazonaws.com") || host.ends_with(".amazonaws.com.cn"));
    if !valid_host {
        return Err(VerifyError::InvalidCertUrl(format!(
            "untrusted SNS cert host: {host}"
        )));
    }
    Ok(())
}

pub fn build_canonical_string(msg: &SnsMessage) -> String {
    let mut out = String::new();
    let mut push = |k: &str, v: &str| {
        out.push_str(k);
        out.push('\n');
        out.push_str(v);
        out.push('\n');
    };

    match msg.msg_type.as_str() {
        "Notification" => {
            push("Message", &msg.message);
            push("MessageId", &msg.message_id);
            if let Some(subject) = &msg.subject {
                push("Subject", subject);
            }
            push("Timestamp", &msg.timestamp);
            push("TopicArn", &msg.topic_arn);
            push("Type", &msg.msg_type);
        }
        "SubscriptionConfirmation" | "UnsubscribeConfirmation" => {
            push("Message", &msg.message);
            push("MessageId", &msg.message_id);
            if let Some(url) = &msg.subscribe_url {
                push("SubscribeURL", url);
            }
            push("Timestamp", &msg.timestamp);
            if let Some(token) = &msg.token {
                push("Token", token);
            }
            push("TopicArn", &msg.topic_arn);
            push("Type", &msg.msg_type);
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_cert_url() {
        assert!(validate_cert_url("https://sns.us-east-1.amazonaws.com/SimpleNotificationService.pem").is_ok());
        assert!(validate_cert_url("https://sns.cn-north-1.amazonaws.com.cn/cert.pem").is_ok());
        assert!(validate_cert_url("http://sns.us-east-1.amazonaws.com/cert.pem").is_err());
        assert!(validate_cert_url("https://evil.example.com/cert.pem").is_err());
    }

    #[test]
    fn test_build_canonical_string_notification() {
        let msg = SnsMessage {
            msg_type: "Notification".into(),
            message_id: "id-1".into(),
            topic_arn: "arn:aws:sns:us-east-1:123:topic".into(),
            subject: Some("Subj".into()),
            message: "hello".into(),
            timestamp: "2026-11-28T08:00:00Z".into(),
            signature_version: "2".into(),
            signature: "".into(),
            signing_cert_url: "https://sns.us-east-1.amazonaws.com/cert.pem".into(),
            subscribe_url: None,
            token: None,
        };
        let canonical = build_canonical_string(&msg);
        assert!(canonical.contains("Message\nhello\n"));
        assert!(canonical.contains("Subject\nSubj\n"));
        assert!(canonical.contains("Type\nNotification\n"));
    }
}
