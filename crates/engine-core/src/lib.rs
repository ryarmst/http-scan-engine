//! Core wire types, chained insertion points, derived-value pipeline, metrics, and shared contracts.

pub mod body;
pub mod criteria;
pub mod derived;
pub mod error;
pub mod insertion;
pub mod job;
pub mod metrics;
pub mod multipart;
pub mod options;
pub mod types;
pub mod wire;

pub use body::{cut_point, BodyCollector, CollectedBody};
pub use criteria::{
    compiled_regex, eval_simple_xpath, evaluate_all_criteria, evaluate_criterion, extract_jsonpath,
    find_xml_element_inner_span, find_xml_element_text, validate_criterion, EvalContext,
};
pub use job::{
    AutoTunePolicy, BaselinePolicy, CircuitState, CombinatorMode, CookieJarMode, EngineEvent,
    ExecutionPolicy, ExtractSource, ExtractTarget, Extractor, FlowSpec, FlowStep, HashAlg,
    HealthSnapshot, JobSnapshot, JobState, JobSummary, LatencyDriftRule, LatencyStat, MetricField,
    PayloadIterationSpec, PayloadSource, PauseReason, RateBudget, RateBudgetKey, RatePolicy,
    RunOutcome, SafetyPolicy, ScanJobSpec, ScriptLanguage, ScriptLimits, ScriptSpec,
    SessionPlacement, SessionSlotSpec, SessionSlotState, SessionSlotUpdate, SessionVerifyCheck, RunFailure, SkippedTarget, SlotCookie,
    SlotConnectionAffinity, StepAction, StepBinding, TemplateTarget, TemplatedStepRequest,
    TransitionAction, TransitionRule, TriggerAction, TriggerRule, ValueTransform, VarScope,
    WorkloadSpec, SCAN_IR_VERSION,
};

pub use derived::{
    apply_derived_fields, DerivedField, DerivedFunction, DigestFormat, MaterializeContext,
};
pub use error::{EngineError, ExchangeError};
pub use multipart::MultipartTarget;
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
    Http2Profile, Http3Profile, ProxyConfig, PseudoHeader, RedirectPolicy, RequestOptions,
    RequestBudget, RequestPlan, ScopeGuardrail, SocketOptions, SyncStrategy, TimeoutConfig, TlsFingerprintSpec,
    TlsProfile, TlsVersionBound,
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

    #[test]
    fn unified_wasms_criteria_simple_regex_jsonpath_xpath() {
        let gql_resp = WireResponse {
            protocol: Protocol::Http2,
            status_code: Some(200),
            raw_status_line: Bytes::from_static(b"HTTP/2 200"),
            headers: vec![RawHeader::new("content-type", "application/json")],
            body: Bytes::from_static(br#"{"errors":[{"extensions":{"code":"FORBIDDEN"}}]}"#),
            trailers: Vec::new(),
            raw_wire: None,
            anomalies: Vec::new(),
        };
        let metrics = ExchangeMetrics {
            status_code: Some(200),
            ..Default::default()
        };
        let vars = std::collections::BTreeMap::new();
        let ctx = EvalContext {
            response: Some(&gql_resp),
            metrics: &metrics,
            vars: &vars,
        };

        let c_simple = Criterion {
            kind: CriterionKind::Simple,
            context: None,
            condition: "$statusCode == 200 && $metrics.body_bytes >= 0".into(),
        };
        let c_jp = Criterion {
            kind: CriterionKind::JsonPath,
            context: Some("$response.body".into()),
            condition: "$.errors[0].extensions.code == 'FORBIDDEN'".into(),
        };
        validate_criterion(&c_simple).unwrap();
        validate_criterion(&c_jp).unwrap();
        assert!(evaluate_all_criteria(&[c_simple, c_jp], &ctx).unwrap());

        // SOAP XPath check
        let soap_resp = WireResponse {
            protocol: Protocol::Http1_1,
            status_code: Some(500),
            raw_status_line: Bytes::from_static(b"HTTP/1.1 500"),
            headers: Vec::new(),
            body: Bytes::from_static(
                b"<soap:Envelope><soap:Body><soap:Fault><faultcode>soap:Client</faultcode></soap:Fault></soap:Body></soap:Envelope>",
            ),
            trailers: Vec::new(),
            raw_wire: None,
            anomalies: Vec::new(),
        };
        let soap_ctx = EvalContext {
            response: Some(&soap_resp),
            metrics: &metrics,
            vars: &vars,
        };
        let c_xpath = Criterion {
            kind: CriterionKind::XPath,
            context: Some("$response.body".into()),
            condition: "//*[local-name()='faultcode'] = 'soap:Client'".into(),
        };
        assert!(evaluate_criterion(&c_xpath, &soap_ctx).unwrap());

        // Invalid criterion fails fast at validation time.
        let bad = Criterion {
            kind: CriterionKind::Simple,
            context: None,
            condition: "$statusCode ==".into(),
        };
        assert!(validate_criterion(&bad).is_err());
    }

    #[test]
    fn xml_and_graphql_inline_insertion_locators() {
        let soap = WireRequest::post("/ws/Billing").with_body(
            "<soap:Envelope><soap:Body><ns:GetInvoice><ns:invoiceNumber>INV-1</ns:invoiceNumber></ns:GetInvoice></soap:Body></soap:Envelope>",
        );
        let xml_ip = InsertionPoint::simple(
            "inv",
            LocatorStep::XmlElementPath {
                path: "Envelope/Body/GetInvoice/invoiceNumber".into(),
            },
        );
        let mutated_soap = soap.apply_insertions(&[(&xml_ip, b"INV-999")]).unwrap();
        if let WireRequest::Structured { body, .. } = mutated_soap {
            assert!(std::str::from_utf8(&body)
                .unwrap()
                .contains("<ns:invoiceNumber>INV-999</ns:invoiceNumber>"));
        }

        let gql = WireRequest::post("/graphql")
            .with_body(r#"{"query":"query { order(id: 42) { total } }"}"#);
        let gql_ip = InsertionPoint::simple(
            "id",
            LocatorStep::GraphQlInlineArg {
                path: "order.id".into(),
            },
        );
        let mutated_gql = gql.apply_insertions(&[(&gql_ip, b"999")]).unwrap();
        if let WireRequest::Structured { body, .. } = mutated_gql {
            assert!(std::str::from_utf8(&body)
                .unwrap()
                .contains("order(id: 999)"));
        }
    }
}
