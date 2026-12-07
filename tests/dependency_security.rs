use reqwest::Url;

#[test]
fn nested_blob_origin_is_opaque() {
    let url = Url::parse("blob:blob:https://example.com/").expect("valid URL");
    assert_eq!(url.origin().ascii_serialization(), "null");
}

#[test]
fn ordinary_blob_https_origin_is_preserved() {
    let url = Url::parse("blob:https://example.com/id").expect("valid URL");
    assert_eq!(url.origin().ascii_serialization(), "https://example.com");
}

#[test]
fn blob_websocket_origin_is_opaque() {
    let url = Url::parse("blob:ws://example.com/").expect("valid URL");
    assert_eq!(url.origin().ascii_serialization(), "null");
}
