use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SnsMessage {
    #[serde(rename = "Type")]
    pub msg_type: String,
    pub message_id: String,
    pub topic_arn: String,
    pub subject: Option<String>,
    pub message: String,
    pub timestamp: String,
    pub signature_version: String,
    pub signature: String,
    #[serde(rename = "SigningCertURL")]
    pub signing_cert_url: String,
    #[serde(rename = "SubscribeURL")]
    pub subscribe_url: Option<String>,
    pub token: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SesEvent {
    #[serde(alias = "notificationType")]
    pub event_type: String,
    pub mail: SesMail,
    pub delivery: Option<SesDelivery>,
    pub bounce: Option<SesBounce>,
    pub complaint: Option<SesComplaint>,
    pub open: Option<SesOpen>,
    pub click: Option<SesClick>,
    pub delivery_delay: Option<SesDeliveryDelay>,
    pub reject: Option<SesReject>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SesMail {
    pub timestamp: String,
    pub message_id: String,
    pub source: Option<String>,
    pub sending_account_id: Option<String>,
    pub common_headers: Option<SesCommonHeaders>,
    #[serde(default)]
    pub destination: Vec<String>,
    #[serde(default)]
    pub tags: HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SesCommonHeaders {
    #[serde(default)]
    pub from: Vec<String>,
    pub subject: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SesDelivery {
    pub timestamp: String,
    #[serde(default)]
    pub recipients: Vec<String>,
    pub smtp_response: Option<String>,
    pub processing_time_millis: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SesBounce {
    pub bounce_type: String,
    pub bounce_sub_type: Option<String>,
    pub timestamp: String,
    #[serde(default)]
    pub bounced_recipients: Vec<BouncedRecipient>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BouncedRecipient {
    pub email_address: String,
    pub action: Option<String>,
    pub status: Option<String>,
    pub diagnostic_code: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SesComplaint {
    pub timestamp: String,
    pub complaint_feedback_type: Option<String>,
    #[serde(default)]
    pub complained_recipients: Vec<ComplainedRecipient>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComplainedRecipient {
    pub email_address: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SesOpen {
    pub timestamp: String,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SesClick {
    pub timestamp: String,
    pub link: Option<String>,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SesDeliveryDelay {
    pub timestamp: String,
    pub delay_type: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SesReject {
    pub reason: Option<String>,
}

/// Normalized tracer record extracted from an SES event.
#[derive(Debug, Clone, Serialize)]
pub struct TraceRecord {
    pub event_type: String,
    pub message_id: String,
    pub source: Option<String>,
    pub from_name: String,
    pub account_id: String,
    pub subject: String,
    pub user_agent: String,
    pub ip_address: String,
    pub destination: Vec<String>,
    pub tags: HashMap<String, Vec<String>>,
    pub timestamp: String,
    pub should_suppress: bool,
    pub detail: serde_json::Value,
    pub raw_payload: String,
}

impl SesEvent {
    pub fn into_trace_record(self, raw_payload: String) -> TraceRecord {
        let should_suppress = match self.event_type.as_str() {
            "Complaint" => true,
            "Bounce" => self
                .bounce
                .as_ref()
                .map(|b| b.bounce_type.eq_ignore_ascii_case("Permanent"))
                .unwrap_or(false),
            _ => false,
        };

        let (user_agent, ip_address) = match self.event_type.as_str() {
            "Open" => (
                self.open.as_ref().and_then(|o| o.user_agent.clone()).unwrap_or_default(),
                self.open.as_ref().and_then(|o| o.ip_address.clone()).unwrap_or_default(),
            ),
            "Click" => (
                self.click.as_ref().and_then(|c| c.user_agent.clone()).unwrap_or_default(),
                self.click.as_ref().and_then(|c| c.ip_address.clone()).unwrap_or_default(),
            ),
            _ => (String::new(), String::new()),
        };

        let subject = self
            .mail
            .common_headers
            .as_ref()
            .and_then(|h| h.subject.clone())
            .unwrap_or_default();

        let from_name = self
            .mail
            .common_headers
            .as_ref()
            .and_then(|h| h.from.first())
            .map(|f| {
                if let Some(idx) = f.find('<') {
                    f[..idx].trim().trim_matches('"').to_string()
                } else {
                    String::new()
                }
            })
            .unwrap_or_default();

        let account_id = self.mail.sending_account_id.unwrap_or_default();

        TraceRecord {
            event_type: self.event_type,
            message_id: self.mail.message_id,
            source: self.mail.source,
            from_name,
            account_id,
            subject,
            user_agent,
            ip_address,
            destination: self.mail.destination,
            tags: self.mail.tags,
            timestamp: self.mail.timestamp,
            should_suppress,
            detail: serde_json::Value::Null,
            raw_payload,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_into_trace_record_open_and_click() {
        let open_json = r#"{
            "eventType": "Open",
            "mail": {
                "timestamp": "2026-11-28T08:00:00Z",
                "messageId": "m-open",
                "source": "sender@example.com",
                "sendingAccountId": "123456789012",
                "commonHeaders": {
                    "from": ["\"Acme\" <sender@example.com>"],
                    "subject": "Hello"
                },
                "destination": ["user@example.com"]
            },
            "open": {
                "timestamp": "2026-11-28T08:01:00Z",
                "userAgent": "Mozilla/5.0",
                "ipAddress": "1.2.3.4"
            }
        }"#;
        let ev: SesEvent = serde_json::from_str(open_json).unwrap();
        let rec = ev.into_trace_record(open_json.to_string());
        assert!(!rec.should_suppress);
        assert_eq!(rec.from_name, "Acme");
        assert_eq!(rec.account_id, "123456789012");
        assert_eq!(rec.subject, "Hello");
        assert_eq!(rec.user_agent, "Mozilla/5.0");
        assert_eq!(rec.ip_address, "1.2.3.4");
    }

    #[test]
    fn test_into_trace_record_complaint_suppresses() {
        let json = r#"{
            "eventType": "Complaint",
            "mail": {
                "timestamp": "2026-11-28T08:00:00Z",
                "messageId": "m-comp",
                "destination": ["spam@example.com"]
            },
            "complaint": {
                "timestamp": "2026-11-28T08:02:00Z",
                "complaintFeedbackType": "abuse",
                "complainedRecipients": [{"emailAddress": "spam@example.com"}]
            }
        }"#;
        let ev: SesEvent = serde_json::from_str(json).unwrap();
        let rec = ev.into_trace_record(json.to_string());
        assert!(rec.should_suppress);
        assert_eq!(rec.event_type, "Complaint");
    }
}
