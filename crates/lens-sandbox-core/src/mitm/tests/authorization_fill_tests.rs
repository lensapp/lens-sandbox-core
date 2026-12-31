//! Ordinary header injections select only the matching placeholder and scheme.

use super::*;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

const PLACEHOLDER: &str = "lnshub_LNSPLACEHOLDER0000000000";
const LOGIN: &str = "lnshub_pat_some-login";

fn fill(username: &str) -> Vec<CredentialInjection> {
    [format!("Bearer {LOGIN}"), basic(username, LOGIN)]
        .into_iter()
        .map(|value| CredentialInjection {
            credential_id: "some-credential".into(),
            header: "Authorization".to_string(),
            value,
            body: None,
            rules: vec![],
            placeholder: Some(PLACEHOLDER.to_string()),
        })
        .collect()
}

fn basic(user: &str, password: &str) -> String {
    format!("Basic {}", BASE64.encode(format!("{user}:{password}")))
}

fn request(path: &str, authorization: Option<&str>) -> String {
    let mut head = format!("GET {path} HTTP/1.1\r\nHost: hub.some-hub.example");
    if let Some(value) = authorization {
        head.push_str(&format!("\r\nAuthorization: {value}"));
    }
    head.push_str("\r\nAccept: */*");
    head
}

fn authorizations(head: &str) -> Vec<&str> {
    head.split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.trim())
        .collect()
}

#[test]
fn given_a_bearer_placeholder_when_the_request_passes_then_it_carries_the_login() {
    let head = request("/api/v1/me", Some(&format!("Bearer {PLACEHOLDER}")));

    let sent = inject_headers(&head, &fill("some-user"));

    assert_eq!(authorizations(&sent), [format!("Bearer {LOGIN}")]);
}

#[test]
fn given_a_basic_placeholder_password_when_the_request_passes_then_it_carries_the_stored_user_and_the_login()
 {
    let head = request("/token?service=hub", Some(&basic("x", PLACEHOLDER)));

    let sent = inject_headers(&head, &fill("some-fleet/some-sub"));

    assert_eq!(authorizations(&sent), [basic("some-fleet/some-sub", LOGIN)]);
}

#[test]
fn given_a_lowercase_scheme_and_header_name_when_the_request_passes_then_the_placeholder_is_filled()
{
    let head = format!(
        "GET /token HTTP/1.1\r\nHost: hub.some-hub.example\r\nauthorization: basic {}",
        BASE64.encode(format!("x:{PLACEHOLDER}"))
    );

    let sent = inject_headers(&head, &fill("some-user"));

    assert_eq!(authorizations(&sent), [basic("some-user", LOGIN)]);
}

#[test]
fn given_a_real_bearer_token_when_the_request_passes_then_it_is_unchanged() {
    let head = request("/api/v1/me", Some("Bearer lnshub_pat_the-workloads-own"));

    let sent = inject_headers(&head, &fill("some-user"));

    assert_eq!(
        authorizations(&sent),
        ["Bearer lnshub_pat_the-workloads-own"]
    );
}

#[test]
fn given_a_real_basic_password_when_the_request_passes_then_it_is_unchanged() {
    let head = request("/token", Some(&basic("x", "lnshub_pat_the-workloads-own")));

    let sent = inject_headers(&head, &fill("some-user"));

    assert_eq!(
        authorizations(&sent),
        [basic("x", "lnshub_pat_the-workloads-own")]
    );
}

#[test]
fn given_the_registry_jwt_on_v2_when_the_request_passes_then_it_is_unchanged() {
    let head = request(
        "/v2/some-ns/some-repo/manifests/latest",
        Some("Bearer eyJhbGciOiJIUzI1NiJ9.e30.c2lnbmF0dXJl"),
    );

    let sent = inject_headers(&head, &fill("some-user"));

    assert_eq!(
        authorizations(&sent),
        ["Bearer eyJhbGciOiJIUzI1NiJ9.e30.c2lnbmF0dXJl"]
    );
}

#[test]
fn given_no_authorization_header_when_the_request_passes_then_none_is_added() {
    let head = request("/v2/", None);

    let sent = inject_headers(&head, &fill("some-user"));

    assert!(authorizations(&sent).is_empty(), "{sent}");
}

#[test]
fn given_the_placeholder_in_the_request_line_when_the_request_passes_then_it_is_not_filled() {
    let head = request(&format!("/token?account={PLACEHOLDER}"), None);

    let sent = inject_headers(&head, &fill("some-user"));

    assert!(
        sent.starts_with(&format!("GET /token?account={PLACEHOLDER} ")),
        "{sent}"
    );
    assert!(!sent.contains(LOGIN), "{sent}");
}

#[test]
fn given_the_placeholder_in_another_header_when_the_request_passes_then_it_is_not_filled() {
    let head = format!("{}\r\nX-Token: {PLACEHOLDER}", request("/api", None));

    let sent = inject_headers(&head, &fill("some-user"));

    assert!(sent.contains(&format!("X-Token: {PLACEHOLDER}")), "{sent}");
    assert!(!sent.contains(LOGIN), "{sent}");
}

#[test]
fn given_a_bearer_placeholder_with_more_after_it_when_the_request_passes_then_it_is_unchanged() {
    let carried = format!("Bearer {PLACEHOLDER}extra");
    let head = request("/api", Some(&carried));

    let sent = inject_headers(&head, &fill("some-user"));

    assert_eq!(authorizations(&sent), [carried.as_str()]);
}

#[test]
fn given_two_authorization_headers_when_the_request_passes_then_only_the_one_with_the_placeholder_is_filled()
 {
    let head = format!(
        "{}\r\nAuthorization: Bearer {PLACEHOLDER}",
        request("/api", Some("Bearer some-other-token"))
    );

    let sent = inject_headers(&head, &fill("some-user"));

    assert_eq!(
        authorizations(&sent),
        [
            "Bearer some-other-token".to_string(),
            format!("Bearer {LOGIN}")
        ]
    );
}

#[test]
fn given_a_basic_token_that_is_not_base64_when_the_request_passes_then_it_is_unchanged() {
    let head = request("/token", Some("Basic !!!not-base64!!!"));

    let sent = inject_headers(&head, &fill("some-user"));

    assert_eq!(authorizations(&sent), ["Basic !!!not-base64!!!"]);
}

#[test]
fn given_an_unarmed_placeholder_as_a_basic_password_when_the_request_is_scanned_then_its_credential_is_gated()
 {
    let state = make_test_state_with_placeholder("hub", PLACEHOLDER);
    let head = request("/token", Some(&basic("x", PLACEHOLDER)));

    let gated = scan_for_unarmed_placeholders(&state, &head);

    assert_eq!(gated.len(), 1);
    assert_eq!(gated[0].credential_id, "hub");
}

fn with_the_fill(login: &str) -> std::sync::Arc<crate::proxy::ProxyState> {
    let (state, _rx) = crate::proxy::tests::test_state();
    let mut fills = fill("some-user");
    fills[0].value = format!("Bearer {login}");
    fills[1].value = basic("some-user", login);
    state
        .credential_injections
        .write()
        .unwrap()
        .insert("hub.some-hub.example".to_string(), fills);
    state
}

fn resend(head: String) -> Resend {
    Resend {
        head,
        sent: fill("some-user"),
        match_host: "hub.some-hub.example".to_string(),
        placeholders: vec![],
        mcp: None,
        body_len: None,
    }
}

#[test]
fn given_a_renewed_login_when_a_request_carried_the_placeholder_then_it_is_sent_again_with_the_new_login()
 {
    let state = with_the_fill("lnshub_pat_renewed");
    let carried = resend(request("/token", Some(&basic("x", PLACEHOLDER))));

    let again = carried.renewed_head(&state).expect("sent again");

    assert_eq!(
        authorizations(&again.head),
        [basic("some-user", "lnshub_pat_renewed")]
    );
}

#[test]
fn given_a_renewed_login_when_a_request_carried_the_registry_jwt_then_it_is_not_sent_again() {
    let state = with_the_fill("lnshub_pat_renewed");
    let carried = resend(request(
        "/v2/",
        Some("Bearer eyJhbGciOiJIUzI1NiJ9.e30.c2ln"),
    ));

    assert!(carried.renewed_head(&state).is_none());
}

#[test]
fn a_basic_header_template_can_render_an_empty_username() {
    let head = request("/token", Some(&basic("alice", PLACEHOLDER)));

    let sent = inject_headers(&head, &fill(""));

    assert_eq!(authorizations(&sent), [basic("", LOGIN)]);
}

#[test]
fn given_a_renewed_login_when_the_placeholder_was_in_another_header_then_the_request_is_not_sent_again()
 {
    let state = with_the_fill("lnshub_pat_renewed");
    let head = format!(
        "{}\r\nX-Something: {}",
        request("/v2/", Some("Bearer eyJhbGciOiJIUzI1NiJ9.e30.c2ln")),
        basic("x", PLACEHOLDER)
    );

    assert!(resend(head).renewed_head(&state).is_none());
}

#[test]
fn given_another_credentials_fill_was_renewed_when_a_request_carried_this_placeholder_then_it_is_not_sent_again()
 {
    let (state, _rx) = crate::proxy::tests::test_state();
    let mut other = fill("some-user");
    for injection in &mut other {
        injection.value = injection.value.replace(LOGIN, "some-other-login");
        injection.placeholder = Some("other_PLACEHOLDER".to_string());
    }
    let mut both = fill("some-user");
    both.extend(other);
    state
        .credential_injections
        .write()
        .unwrap()
        .insert("hub.some-hub.example".to_string(), both);
    let carried = resend(request("/token", Some(&basic("x", PLACEHOLDER))));

    assert!(carried.renewed_head(&state).is_none());
}

#[test]
fn a_skipped_header_cannot_supply_a_body_field() {
    let mut injections = fill("some-user");
    injections[0].body = Some(crate::body_field::BodyField {
        field: "access_token".into(),
        value: LOGIN.into(),
    });
    for head in [request("/", None), request("/", Some("Bearer own-token"))] {
        assert!(matching_injections(&head, &injections).is_empty());
    }
    let head = request("/", Some(&format!("Bearer {PLACEHOLDER}")));
    let matched = matching_injections(&head, &injections);
    assert_eq!(matched.len(), 1);
    assert!(matched[0].body.is_some());
}

#[test]
fn a_header_placeholder_selects_one_of_two_connections() {
    let mut injections = fill("some-user");
    let mut other = injections[0].clone();
    other.placeholder = Some("second_PLACEHOLDER".into());
    other.value = "Bearer second-secret".into();
    injections.push(other);
    let sent = inject_headers(
        &request("/", Some("Bearer second_PLACEHOLDER")),
        &injections,
    );
    assert_eq!(authorizations(&sent), ["Bearer second-secret"]);
}

#[test]
fn custom_header_matching_does_not_decode_base64() {
    let injection = CredentialInjection {
        credential_id: "some-credential".into(),
        header: "X-Api-Key".into(),
        value: LOGIN.into(),
        body: None,
        rules: vec![],
        placeholder: Some(PLACEHOLDER.into()),
    };
    for value in [basic("user", PLACEHOLDER), "own-key".into()] {
        let line = format!("X-Api-Key: {value}");
        assert!(filled_header(&line, &injection).is_none());
    }
    assert_eq!(
        filled_header(&format!("x-api-key: Key {PLACEHOLDER}"), &injection),
        Some(format!("x-api-key: {LOGIN}"))
    );
}

#[test]
fn placeholder_matching_preserves_the_path_restriction() {
    let mut injections = fill("some-user");
    for injection in &mut injections {
        injection.rules = vec![crate::policy_schema::HttpRequestMatch {
            path: Some("/allowed".into()),
            method: None,
        }];
    }
    let head = request("/elsewhere", Some(&format!("Bearer {PLACEHOLDER}")));
    assert_eq!(
        authorizations(&inject_headers(&head, &injections)),
        [format!("Bearer {PLACEHOLDER}")]
    );
}

#[test]
fn a_bare_authorization_placeholder_is_filled() {
    let mut injections = fill("some-user");
    injections.truncate(1);
    injections[0].value = "lin_api_real".into();
    assert_eq!(
        authorizations(&inject_headers(
            &request("/", Some(PLACEHOLDER)),
            &injections
        )),
        ["lin_api_real"]
    );
    assert_eq!(
        authorizations(&inject_headers(
            &request("/", Some("lin_api_own")),
            &injections
        )),
        ["lin_api_own"]
    );
}

#[test]
fn a_matching_placeholder_can_arrive_under_another_authorization_scheme() {
    let mut injections = fill("some-user");
    injections.truncate(1);
    for value in [
        basic("x-access-token", PLACEHOLDER),
        format!("token {PLACEHOLDER}"),
    ] {
        assert_eq!(
            authorizations(&inject_headers(&request("/", Some(&value)), &injections)),
            [format!("Bearer {LOGIN}")]
        );
    }
}

#[test]
fn an_explicit_matching_scheme_wins_in_either_declaration_order() {
    {
        let mut injections = fill("some-user");
        for _ in 0..2 {
            for value in [
                basic("ignored", PLACEHOLDER),
                format!("Bearer {PLACEHOLDER}"),
            ] {
                let head = request("/", Some(&value));
                let selected = matching_injections(&head, &injections);
                assert_eq!(selected.len(), 1);
                let expected = if value.starts_with("Basic ") {
                    basic("some-user", LOGIN)
                } else {
                    format!("Bearer {LOGIN}")
                };
                assert_eq!(selected[0].value, expected);
                assert_eq!(
                    authorizations(&inject_headers(&head, &injections)),
                    [expected]
                );
            }
            injections.reverse();
        }
    }
}
