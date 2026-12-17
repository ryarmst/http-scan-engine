//! Core wire types, chained insertion points, derived-value pipeline, metrics, and shared contracts.

pub mod body;
pub mod derived;
pub mod error;
pub mod insertion;
pub mod metrics;
pub mod options;
pub mod types;
pub mod wire;

pub use body::{BodyCollector, CollectedBody};

pub use derived::{
    apply_derived_fields, DerivedField, DerivedFunction, DigestFormat, MaterializeContext,
};
pub use error::{EngineError, ExchangeError};
pub use insertion::{
    apply_encodings, EncodingStep, InsertionOp, InsertionPoint, JsonValueMode, JwtPart,
    LayerCodec, LocatorScope, LocatorStep,
};
pub use metrics::{
    compute_structure_hash, fnv1a_64, hash_header_names, normalize_content_type,
    BodyMetricsSnapshot, ExchangeMetrics, RawWireRetention, RetentionPolicy,
    StreamingBodyMetrics, TimingReport,
};
pub use options::{
    BatchPrepareReport, BatchResult, ClientCertConfig, ClientFingerprintProfile, ConnectOptions,
    Http2Profile, ProxyConfig, PseudoHeader, RedirectPolicy, RequestOptions, RequestPlan,
    ScopeGuardrail, SocketOptions, SyncStrategy, TimeoutConfig, TlsProfile,
};
pub use types::{
    Attribution, BatchId, BatchItemId, ConnectionId, ConnectionMetadata, Criterion, CriterionKind,
    ExchangeId, JobId, ParseAnomaly, Protocol, ProtocolPreference, SafetyClass, Scheme, Target,
    TlsMetadata, TriggerHit,
};
pub use wire::{
    AppliedPayload, ExchangeRecord, FixupPolicy, HpackEncodingPolicy, HpackField, RawFrame,
    RawFramePayload, RawHeader, SentRequest, WireRequest, WireResponse,
};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn wire_request_standard_vs_verbatim_h1_serialization() {
        let target = Target::https("api.example.test", 8443);

        // Standard mode injects Host & computes Content-Length.
        let std_req = WireRequest::post("/v1/orders")
            .with_header("X-Custom-Case", "One")
            .with_header("X-Custom-Case", "Two")
            .with_body("hello");
        let bytes = std_req.to_h1_bytes(&target).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with("POST /v1/orders HTTP/1.1\r\n"));
        assert!(text.contains("Host: api.example.test:8443\r\n"));
        assert!(text.contains("X-Custom-Case: One\r\nX-Custom-Case: Two\r\n"));
        assert!(text.contains("Content-Length: 5\r\n\r\nhello"));

        // Verbatim mode omits Host and leaves mismatched Content-Length intact.
        let raw_structured = WireRequest::post("/weird path")
            .with_fixups(FixupPolicy::verbatim())
            .with_header("Content-Length", "999")
            .with_body("abc");
        let v_bytes = raw_structured.to_h1_bytes(&target).unwrap();
        let v_text = std::str::from_utf8(&v_bytes).unwrap();
        assert!(!v_text.contains("Host:"));
        assert!(v_text.contains("POST /weird path HTTP/1.1\r\n"));
        assert!(v_text.contains("Content-Length: 999\r\n\r\nabc"));
    }

    #[test]
    fn chained_insertion_cookie_base64url_json_pointer() {
        use base64::Engine as _;
        let inner = r#"{"user":"alice","role":"customer"}"#;
        let encoded_cookie = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(inner);

        let req = WireRequest::get("/account")
            .with_header("Cookie", format!("session={encoded_cookie}; theme=dark"));

        let ip = InsertionPoint::chained(
            "role-claim",
            vec![
                LocatorStep::CookieValue {
                    name: "session".into(),
                },
                LocatorStep::DecodeLayer {
                    codec: LayerCodec::Base64Url,
                },
                LocatorStep::JsonPointer {
                    pointer: "/role".into(),
                },
            ],
        );

        let mutated = req.apply_insertions(&[(&ip, b"admin")]).unwrap();
        if let WireRequest::Structured { headers, .. } = mutated {
            let cookie_val = std::str::from_utf8(&headers[0].value).unwrap();
            let sess = cookie_val
                .split(';')
                .find_map(|p| p.trim().strip_prefix("session="))
                .unwrap();
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(sess)
                .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
            assert_eq!(v["role"], "admin");
            assert_eq!(v["user"], "alice");
            assert!(cookie_val.contains("theme=dark"));
        } else {
            panic!("expected Structured");
        }
    }

    #[test]
    fn derived_fields_post_insertion_hmac_signing() {
        let req = WireRequest::post("/signed")
            .with_header("Content-Type", "application/json")
            .with_body(r#"{"amount":10}"#);

        let ip = InsertionPoint::simple(
            "amount",
            LocatorStep::JsonPointer {
                pointer: "/amount".into(),
            },
        )
        .with_op(InsertionOp::Json {
            mode: JsonValueMode::RawLiteral,
        });

        let mutated = req.apply_insertions(&[(&ip, b"9999")]).unwrap();
        let mut ctx = MaterializeContext::default();
        ctx.slot_vars
            .insert("secret".into(), "supersecret".into());

        let derived = vec![DerivedField {
            target: InsertionPoint::simple(
                "sig",
                LocatorStep::HeaderValue {
                    name: Bytes::from_static(b"X-Signature"),
                    occurrence: None,
                },
            ),
            function: DerivedFunction::HmacSha256 {
                key_expr: "$slot.secret".into(),
                message_expr: "$request.body".into(),
                output: DigestFormat::HexLower,
            },
        }];

        let signed = apply_derived_fields(mutated, &derived, &ctx).unwrap();
        if let WireRequest::Structured { headers, body, .. } = signed {
            assert_eq!(std::str::from_utf8(&body).unwrap(), r#"{"amount":9999}"#);
            let sig = headers
                .iter()
                .find(|h| h.name_eq_ignore_ascii_case(b"x-signature"))
                .unwrap();
            assert_eq!(sig.value.len(), 64); // 32-byte HMAC-SHA256 hex
        } else {
            panic!("expected Structured");
        }
    }

    #[test]
    fn streaming_metrics_and_structure_hash() {
        let mut calc = StreamingBodyMetrics::new();
        let body = br#"{"status":"ok","items":[{"id":1,"name":"widget"}]}"#;
        calc.update(&body[..12]);
        calc.update(&body[12..]);
        let snap = calc.finalize();

        assert_eq!(snap.decoded_bytes, body.len() as u64);
        assert_eq!(snap.line_count, 1);
        assert_eq!(snap.word_count, 1);
        assert_ne!(snap.simhash, 0);

        let h1 = compute_structure_hash(Some("application/json"), body).unwrap();
        let body_diff_vals = br#"{"status":"err","items":[{"id":999,"name":"other"}]}"#;
        let h2 = compute_structure_hash(Some("application/json"), body_diff_vals).unwrap();
        assert_eq!(h1, h2);
    }

    #[test]
    fn scope_guardrail_enforces_allowlist_excludes_and_safety() {
        let guard = ScopeGuardrail::new(
            &[r"^https://api\.example\.test/".into()],
            &[r"/admin/delete".into()],
            SafetyClass::StateChanging,
        )
        .unwrap();

        assert!(guard
            .check_url_and_safety("https://api.example.test/v1/orders", SafetyClass::Safe)
            .is_ok());
        assert!(matches!(
            guard.check_url_and_safety("https://evil.test/v1/orders", SafetyClass::Safe),
            Err(EngineError::ScopeBlocked { .. })
        ));
        assert!(matches!(
            guard.check_url_and_safety("https://api.example.test/admin/delete", SafetyClass::Safe),
            Err(EngineError::ScopeBlocked { .. })
        ));
        assert!(matches!(
            guard.check_url_and_safety("https://api.example.test/v1/orders", SafetyClass::Destructive),
            Err(EngineError::SafetyClassExceeded { .. })
        ));
    }
}
