//! The HTTP handlers, driven directly against the shared offline mock.
//!
//! No HTTP client: `axum` handlers are plain functions, so the test calls them
//! with the extractors they declare. That covers resolution, the JSON shapes and
//! the error codes without another dependency.

#[path = "../../wxproto/tests/mock/mod.rs"]
mod mock;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde_json::Value;
use mock::{Mock, FRIEND, OWN_USERNAME, PEER, ROOM};
use wxproto::client::{Client, LoginStatus};

async fn logged_in_app(mock: &Arc<Mock>) -> Result<wxapi::App> {
    std::env::set_var("WXPROTO_PIN_OVERRIDE_PEM", mock.longterm_pem.clone());
    let client = Client::new(Duration::from_secs(10));
    client.set_hosts("127.0.0.1", "127.0.0.1")?;

    // The installation device is pinned through the store, so a challenge and a
    // restart report the same identity instead of a new one every few minutes.
    let root = std::env::temp_dir().join("wxapi-api-test");
    let store = wxproto::store::AccountStore::new(&root);
    let device = wxproto::client::DeviceProfile::generate()?;
    store.save_device(&device)?;
    let reloaded = store.load_device().expect("device round trip");
    assert_eq!(reloaded.device_id, device.device_id);
    assert_eq!(reloaded.device_type, device.device_type);
    client.set_device(reloaded);

    // the mock refuses the first challenge on purpose, so retry once here too
    let mut attempt = match client.start_qr_login("api-test").await {
        Ok(attempt) => attempt,
        Err(_) => client.start_qr_login("api-test").await?,
    };
    assert_eq!(
        attempt.device.device_id, device.device_id,
        "the pinned device must be the one the challenge carries"
    );
    for _ in 0..10 {
        if client.poll_login(&mut attempt).await? == LoginStatus::Approved {
            break;
        }
    }
    let account = client.complete_login(&mut attempt).await?;
    assert_eq!(account.own_username, OWN_USERNAME);

    store.save_account(&account)?;
    let state = Arc::new(Mutex::new(wxapi::LocalState::default()));
    state.lock().unwrap().own_username = account.own_username.clone();
    Ok(wxapi::App::new(client, store, state))
}

/// As `raw`, but also returns the response head so headers can be checked.
async fn raw_full(port: u16, method: &str, path: &str, body: Option<&str>) -> Result<(u16, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    let payload = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let head = text.split("\r\n\r\n").next().unwrap_or("").to_string();
    Ok((status, head))
}

#[test]
fn a_requested_device_type_applies_to_the_pinned_device() {
    let root = std::env::temp_dir().join("wxapi-device-type-test");
    let _ = std::fs::remove_dir_all(&root);
    let store = wxproto::store::AccountStore::new(&root);

    // first call pins one
    let first = wxapi::pinned_device(&store, None).expect("create");
    assert_eq!(store.load_device().unwrap().device_id, first.device_id);

    // a requested type rewrites the type but keeps the identity
    let changed = wxapi::pinned_device(&store, Some("Windows 10")).expect("apply");
    assert_eq!(changed.device_type, "Windows 10");
    assert_eq!(changed.device_id, first.device_id, "identity stays pinned");
    assert_eq!(
        store.load_device().unwrap().device_type,
        "Windows 10",
        "and the change is persisted"
    );

    // an empty request leaves it alone
    let same = wxapi::pinned_device(&store, Some("  ")).expect("noop");
    assert_eq!(same.device_type, "Windows 10");
}

#[tokio::test]
async fn handlers_work_against_the_mock() -> Result<()> {
    let mock = Arc::new(Mock::new()?);
    let (serving, serving_cdn) = mock::start(mock.clone()).await?;
    let app = logged_in_app(&mock).await?;
    let client = app.client.clone();

    // status reports the logged-in account and the pending link
    let body = wxapi::status(State(app.clone())).await.0;
    assert_eq!(body["logged_in"], true);
    assert_eq!(body["own_username"], OWN_USERNAME);
    assert_eq!(body["contacts"], 0);
    assert!(
        body.get("login_phase").is_some(),
        "status reports how far the phone got"
    );
    assert!(body.get("challenge_age_seconds").is_some());
    assert!(body.get("pending_auth").is_some());
    assert!(body.get("last_sync_age_seconds").is_some());
    assert!(body.get("sync_failures").is_some());

    // contacts come from the address book and land in the local state
    let body = wxapi::contacts(
        State(app.clone()),
        Query(wxapi::RefreshQuery { refresh: true }),
    )
    .await
    .map_err(|e| anyhow::anyhow!("{e:?}"))?
    .0;
    let list = body.as_array().expect("an array of contacts");
    let friend = list
        .iter()
        .find(|c| c["username"] == FRIEND)
        .unwrap_or_else(|| panic!("the friend is missing from {list:?}"));
    assert_eq!(friend["display"], "备注");
    assert_eq!(friend["is_group"], false);
    // the group catalog rides along, marked as a group
    let group = list
        .iter()
        .find(|c| c["is_group"] == true)
        .expect("the catalog group");
    assert_eq!(group["username"], "2222@chatroom");

    // a send resolves the display name through that address book
    let body = wxapi::send_text(
        State(app.clone()),
        Json(wxapi::TextBody {
            to: "备注".to_string(),
            text: "hi from the api".to_string(),
        }),
    )
    .await
    .map_err(|e| anyhow::anyhow!("{e:?}"))?
    .0;
    assert_eq!(body["to"], FRIEND, "the display name should resolve");
    assert_eq!(body["receipt"]["accepted"], true);
    assert_eq!(
        mock.state.lock().unwrap().sent_text.last().map(String::as_str),
        Some("hi from the api")
    );

    // an unknown name is a 404, and nothing is sent
    let error = wxapi::send_text(
        State(app.clone()),
        Json(wxapi::TextBody {
            to: "nobody".to_string(),
            text: "x".to_string(),
        }),
    )
    .await
    .expect_err("unknown recipient");
    assert_eq!(error.0, StatusCode::NOT_FOUND);
    assert!(error.1.contains("nobody"));

    // sync folds a message in, and the chat list shows it as unread
    let synced = wxapi::sync(State(app.clone()))
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?
        .0;
    assert_eq!(synced["new_messages"], 1);
    let body = wxapi::chats(State(app.clone())).await.0;
    let list = body["chats"].as_array().expect("a chat list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["peer"], PEER);
    assert_eq!(list[0]["unread"], 1);
    assert_eq!(list[0]["last_text"], "hello from the mock");

    // history for that peer, and the group-only listing
    let body = wxapi::history(
        State(app.clone()),
        Query(wxapi::HistoryQuery {
            peer: PEER.to_string(),
            limit: 10,
        }),
    )
    .await
    .map_err(|e| anyhow::anyhow!("{e:?}"))?
    .0;
    assert_eq!(body["peer"], PEER);
    assert_eq!(body["messages"].as_array().unwrap().len(), 1);
    assert_eq!(body["messages"][0]["text"], "hello from the mock");

    // the group catalog put a group in, even though it is not a contact
    let groups = wxapi::groups(State(app.clone())).await.0;
    let groups = groups.as_array().expect("an array");
    assert_eq!(groups.len(), 1, "only the catalog group: {groups:?}");
    assert_eq!(groups[0]["peer"], "2222@chatroom");
    assert_eq!(groups[0]["display"], "一个群");

    let body = wxapi::room(State(app.clone()), Query(wxapi::PeerQuery { peer: ROOM.into() }))
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?
        .0;
    assert_eq!(body["members"].as_array().unwrap().len(), 2);

    // media: probe sends nothing, then an image goes out
    let image = std::env::temp_dir().join("wxapi-api-test.png");
    image::DynamicImage::new_rgb8(64, 48).save_with_format(&image, image::ImageFormat::Png)?;
    let body = wxapi::probe_image(
        State(app.clone()),
        Json(wxapi::ProbeBody {
            path: Some(image.display().to_string()),
            url: None,
            to: Some(FRIEND.to_string()),
            keep: false,
        }),
    )
    .await
    .map_err(|e| anyhow::anyhow!("{e:?}"))?
    .0;
    assert_eq!(body["report"]["endpoints"][0], "127.0.0.1");
    assert_eq!(body["to"], FRIEND);
    assert_eq!(mock.state.lock().unwrap().sent_text.len(), 1, "probe sends nothing");

    let body = wxapi::send_image(
        State(app.clone()),
        Json(wxapi::MediaBody {
            to: FRIEND.to_string(),
            thumb: None,
            path: Some(image.display().to_string()),
            url: None,
            seconds: None,
            duration_ms: None,
            keep: false,
        }),
    )
    .await
    .map_err(|e| anyhow::anyhow!("{e:?}"))?
    .0;
    assert_eq!(body["result"]["accepted"], true);

    // and a group send goes to the room id untouched
    let body = wxapi::send_text(
        State(app.clone()),
        Json(wxapi::TextBody {
            to: ROOM.to_string(),
            text: "hi room".to_string(),
        }),
    )
    .await
    .map_err(|e| anyhow::anyhow!("{e:?}"))?
    .0;
    assert_eq!(body["to"], ROOM);


    // the QR asset and the published link, which the console path fills in
    let attempt = client.start_qr_login("api-test-again").await?;
    assert!(!attempt.qr_png.is_empty());
    assert!(wxapi::qr_png_handler(State(app.clone())).await.is_err(), "no PNG cached yet");
    assert_eq!(wxapi::status(State(app.clone())).await.0["login_link"], Value::Null);
    app.qr_png.lock().unwrap().replace(attempt.qr_png.clone());
    *app.login_link.lock().unwrap() = Some(attempt.login_link());
    let (headers, bytes) = wxapi::qr_png_handler(State(app.clone())).await.unwrap();
    assert_eq!(headers[0].1, "image/png", "so a browser shows it, not downloads it");
    assert_eq!(bytes, attempt.qr_png);
    let link = wxapi::status(State(app.clone())).await.0["login_link"].clone();
    assert_eq!(link.as_str().unwrap(), attempt.login_link());
    assert!(link.as_str().unwrap().starts_with("https://login.weixin.qq.com/l/"));
    // the second challenge is independent of the logged-in account
    assert_eq!(app.client.hosts().0, "127.0.0.1");

    // nothing is subscribed to the request body yet: run the read-only self
    // check and the one-text verify, which is what a real scan triggers
    let before = mock.state.lock().unwrap().sent_text.len();
    wxapi::self_check(&app.client, &app.state, &app.store).await;
    {
        let state = app.state.lock().unwrap();
        assert!(
            state.contacts.iter().any(|c| c.username == FRIEND),
            "the self check should fetch contacts"
        );
        assert!(!state.cursor.is_empty(), "and advance the cursor");
    }
    assert_eq!(
        mock.state.lock().unwrap().sent_text.len(),
        before,
        "the self check sends nothing"
    );
    assert_eq!(
        mock.state.lock().unwrap().heartbeats,
        1,
        "the self check heartbeats once, carrying the cursor"
    );

    // the CDN half, which must actually reach the CDN carrier
    let uploads = mock.state.lock().unwrap().cdn_uploads;
    wxapi::media_self_check(&app.client).await;
    assert!(
        mock.state.lock().unwrap().cdn_uploads > uploads,
        "the CDN probe should upload"
    );
    assert_eq!(mock.state.lock().unwrap().sent_text.len(), before);

    // and verify, which sends exactly one text to the named contact
    // the walkthrough no longer harvests a video, so hand it one
    let fake_video = std::env::temp_dir().join("wxapi-test-video.mp4");
    std::fs::write(&fake_video, vec![7u8; 4096])?;
    wxapi::verify(
        &app.client,
        &app.state,
        &app.store,
        "张三",
        None,
        Some(fake_video.as_path()),
        true,
    )
    .await;
    let sent = mock.state.lock().unwrap().sent_text.clone();
    assert_eq!(sent.len(), before + 1, "verify sends exactly one text");
    assert!(sent.last().unwrap().contains("客户端已连通"));

    // the self-media run also sent one image and one voice note
    assert_eq!(
        mock.state.lock().unwrap().sent_images,
        2,
        "one from the explicit send above, one from the self-media run"
    );
    assert_eq!(mock.state.lock().unwrap().sent_voices, 1, "and a voice note");
    // The video comes from a real mp4 on this machine, so it is only guaranteed
    // to have happened for the explicit send above.
    assert!(mock.state.lock().unwrap().sent_videos >= 1);

    // the on-demand self test is read-only and reports what state it has
    let before_sends = mock.state.lock().unwrap().sent_text.len();
    let report = wxapi::selftest(State(app.clone()))
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?
        .0;
    assert!(report["contacts"].as_u64().unwrap() >= 1);
    assert_eq!(
        mock.state.lock().unwrap().sent_text.len(),
        before_sends,
        "selftest sends nothing"
    );

    // an unknown name is reported, and sends nothing further
    wxapi::verify(&app.client, &app.state, &app.store, "nobody here", None, None, false).await;
    assert_eq!(mock.state.lock().unwrap().sent_text.len(), sent.len());

    // a port of its own: the mock already holds 80
    let server_app = app.clone();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, wxapi::router(server_app)).await;
    });

    let (status, body) = raw(port, "GET", "/", None).await?;
    assert_eq!(status, 200);
    assert!(body.contains("wxapi"));

    let (status, _) = raw(port, "POST", "/api/selftest", None).await?;
    assert_eq!(status, 200, "selftest is routed");

    let (status, _body) = raw(port, "GET", "/api/qr", None).await?;
    assert_eq!(status, 200, "the QR asset is served");
    let (_, head) = raw_full(port, "GET", "/api/qr", None).await?;
    assert!(
        head.to_ascii_lowercase().contains("content-type: image/png"),
        "header said: {head}"
    );

    let (status, body) = raw(port, "GET", "/api/status", None).await?;
    assert_eq!(status, 200);
    let json: Value = serde_json::from_str(&body)?;
    assert_eq!(json["logged_in"], true);

    // every documented path exists, with the right method
    for path in ["/api/contacts", "/api/chats", "/api/groups"] {
        let (status, _) = raw(port, "GET", path, None).await?;
        assert_eq!(status, 200, "{path}");
    }
    for path in [
        "/api/send/text",
        "/api/send/image",
        "/api/send/video",
        "/api/send/voice",
        "/api/probe/image",
    ] {
        // a bad body must reach the handler, not the router
        let (status, _) = raw(port, "POST", path, Some("{}")).await?;
        assert_ne!(status, 404, "{path} is not routed");
        assert_ne!(status, 405, "{path} does not accept POST");
    }

    let (status, body) = raw(
        port,
        "POST",
        "/api/send/text",
        Some(r#"{"to":"张三","text":"over http"}"#),
    )
    .await?;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        mock.state.lock().unwrap().sent_text.last().map(String::as_str),
        Some("over http")
    );

    // a wrong method and an unknown path are refused, not swallowed
    let (status, _) = raw(port, "GET", "/api/send/text", None).await?;
    assert_eq!(status, 405);
    let (status, _) = raw(port, "GET", "/api/nope", None).await?;
    assert_eq!(status, 404);

    server.abort();

    serving.abort();
    serving_cdn.abort();
    Ok(())
}

/// One hand-written HTTP/1.1 exchange, so the routes are exercised as routes.
async fn raw(port: u16, method: &str, path: &str, body: Option<&str>) -> Result<(u16, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    let payload = body.unwrap_or("");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Ok((status, body))
}

