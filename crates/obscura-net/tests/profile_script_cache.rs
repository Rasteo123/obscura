//! Network-level contract for a single persistent browser profile.
use obscura_net::{CookieJar, ObscuraHttpClient, ResourceRequest, ResourceType};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use url::Url;

async fn fixture(policy: &'static str) -> (Url, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!(
        "http://{}/app.js?v=1",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = [0; 4096];
            if stream.read(&mut request).await.unwrap_or_default() == 0 {
                continue;
            }
            let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
            let body = format!("window.loaded={n};");
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nSet-Cookie: session=fixture-secret; Path=/; HttpOnly\r\n{policy}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    (url, count)
}

fn client(dir: &Path) -> ObscuraHttpClient {
    let client = ObscuraHttpClient::with_full_options(Arc::new(CookieJar::new()), None, true);
    client.enable_profile_script_cache(dir);
    client
}

async fn get(c: &ObscuraHttpClient, url: &Url, page: &str) -> obscura_net::Response {
    let request = ResourceRequest::subresource(ResourceType::Script, &url.join(page).unwrap());
    c.fetch_resource_with_callbacks(url, request, None)
        .await
        .unwrap()
}

#[tokio::test]
async fn persistent_scripts_are_private_to_the_profile_and_keep_no_cookie_headers() {
    let (url, count) =
        fixture("Cache-Control: public, max-age=3600\r\nVary: Accept-Encoding\r\n").await;
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let c = client(a.path());
    let first = get(&c, &url, "/first").await;
    assert!(first.header("set-cookie").is_some());
    let next = get(&c, &url, "/second").await;
    assert_eq!(next.body, first.body);
    assert!(next.header("set-cookie").is_none());
    c.save_profile_script_cache().unwrap();
    drop(c);
    let path = a.path().join("script-cache-v1.json");
    let stored = std::fs::read_to_string(&path).unwrap();
    assert!(!stored.contains("fixture-secret") && !stored.contains("127.0.0.1"));
    std::fs::copy(&path, b.path().join("script-cache-v1.json")).unwrap();
    let again = client(a.path());
    assert_eq!(get(&again, &url, "/third").await.body, first.body);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_ne!(
        get(&client(b.path()), &url, "/first").await.body,
        first.body
    );
    let mut changed = url.clone();
    changed.set_query(Some("v=2"));
    assert_ne!(get(&again, &changed, "/first").await.body, first.body);
    assert_eq!(count.load(Ordering::SeqCst), 3);
    std::fs::write(&path, "broken").unwrap();
    let repaired = client(a.path());
    assert_ne!(get(&repaired, &url, "/first").await.body, first.body);
    repaired.save_profile_script_cache().unwrap();
    assert_eq!(
        get(&client(a.path()), &url, "/second").await.text(),
        "window.loaded=4;"
    );
    assert_eq!(count.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn persistent_scripts_miss_on_unsafe_or_stale_response_policies() {
    for policy in [
        "Cache-Control: private, max-age=3600\r\n",
        "Cache-Control: public, max-age=3600, no-store\r\n",
        "Cache-Control: max-age=3600, no-cache\r\n",
        "Cache-Control: max-age=20\r\nAge: 99\r\n",
        "Cache-Control: max-age=3600\r\nVary: Cookie\r\n",
        "Cache-Control: max-age=3600\r\nVary: Referer\r\n",
    ] {
        let (url, count) = fixture(policy).await;
        let dir = tempfile::tempdir().unwrap();
        let c = client(dir.path());
        get(&c, &url, "/first").await;
        get(&c, &url, "/first").await;
        c.save_profile_script_cache().unwrap();
        get(&client(dir.path()), &url, "/other").await;
        assert_eq!(count.load(Ordering::SeqCst), 3, "{policy}");
    }
}

#[tokio::test]
async fn persistent_scripts_skip_cross_origin_and_explicit_authorization() {
    let (url, count) = fixture("Cache-Control: max-age=3600\r\n").await;
    let dir = tempfile::tempdir().unwrap();
    let c = client(dir.path());
    get(&c, &url, "/first").await;
    get(&c, &url, "http://other.example.test/other").await;
    c.set_extra_headers(HashMap::from([(
        "Authorization".into(),
        "Bearer fixture".into(),
    )]))
    .await;
    get(&c, &url, "/first").await;
    assert_eq!(count.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn persistent_scripts_expire_at_the_original_deadline_after_restart() {
    let (url, count) = fixture("Cache-Control: max-age=1\r\n").await;
    let dir = tempfile::tempdir().unwrap();
    let c = client(dir.path());
    get(&c, &url, "/first").await;
    c.save_profile_script_cache().unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(
        get(&client(dir.path()), &url, "/first").await.text(),
        "window.loaded=2;"
    );
    assert_eq!(count.load(Ordering::SeqCst), 2);
}
