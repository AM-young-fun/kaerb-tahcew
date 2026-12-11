//! One full session against the offline mock: login, contacts, sync, text and
//! media sends. The server itself lives in `mock/mod.rs`, shared with the
//! `wxapi` API test.

mod mock;

use std::sync::Arc;

use anyhow::Result;
use mock::{Mock, FRIEND, OWN_USERNAME, PEER, ROOM, SESSION_KEY_LEN, UIN};
use wxproto::client::Client;

// ---------------------------------------------------------------------------

#[tokio::test]
async fn offline_session_against_the_mock() -> Result<()> {
    let mock = Arc::new(Mock::new()?);
    std::env::set_var("WXPROTO_PIN_OVERRIDE_PEM", mock.longterm_pem.clone());

    let (serving, serving_cdn) = mock::start(mock.clone()).await?;

    let client = Client::new(std::time::Duration::from_secs(10));
    client.set_hosts("127.0.0.1", "127.0.0.1")?;

    // 1. QR challenge
    // the mock refuses the first challenge, so one retry - as the runtime does
    let mut attempt = match client.start_qr_login("mock").await {
        Ok(attempt) => attempt,
        Err(_) => client.start_qr_login("mock").await?,
    };
    assert!(!attempt.qr_png.is_empty(), "no QR image");
    assert!(attempt.qr_png.starts_with(&[0x89, b'P', b'N', b'G']));
    assert_eq!(attempt.status(), wxproto::LoginStatus::Pending);
    assert!(!attempt.identifier.is_empty());

    // 2. the server opens with a LAN risk challenge: it is neither approval nor
    //    a scan, so the reported status stays Pending
    assert_eq!(
        client.poll_login(&mut attempt).await?,
        wxproto::LoginStatus::Pending
    );
    assert!(attempt.credential3.is_none());
    assert_eq!(
        client.poll_login(&mut attempt).await?,
        wxproto::LoginStatus::Pending
    );
    assert_eq!(
        client.poll_login(&mut attempt).await?,
        wxproto::LoginStatus::Approved
    );
    assert_eq!(
        mock.state.lock().unwrap().lan_uploads,
        1,
        "the LAN challenge should have been answered exactly once"
    );

    // 3. credential exchange: the first attempt is redirected (-301) and the
    //    retry carries the same request bytes, then the P-224 unwrap
    let account = client.complete_login(&mut attempt).await?;
    assert_eq!(
        mock.state.lock().unwrap().auth_calls,
        3,
        "one attempt, one redirect retry, one retry after the transient refusal"
    );
    assert_eq!(client.hosts().0, "127.0.0.1");
    assert_eq!(account.uin, UIN);
    assert_eq!(account.own_username, OWN_USERNAME);
    assert_eq!(account.session_key.len(), SESSION_KEY_LEN);
    assert!(account.request_key.is_empty() && account.response_key.is_empty());

    // 4. sync carries one message, and the second page carries a read control
    let batch = client.sync(&[]).await?;
    assert_eq!(batch.commands.len(), 1);
    assert!(!batch.cursor.is_empty());
    let message = wxproto::wire::decode_add_message(&batch.commands[0].payload, OWN_USERNAME)?;
    assert_eq!(message.peer, PEER);
    assert_eq!(message.content_text.as_deref(), Some("hello from the mock"));
    assert!(!message.outgoing);
    assert_eq!(message.server_message_id.as_deref(), Some("4242"));

    let batch = client.sync(&batch.cursor).await?;
    assert_eq!(batch.commands[0].id, 51);
    let control = wxproto::wire::parse_read_control(
        &wxproto::wire::decode_add_message(&batch.commands[0].payload, OWN_USERNAME)?.content,
    )
    .expect("read control");
    assert_eq!(control.op, 5);
    assert_eq!(control.peer, PEER);

    // 5. send a text and get an accepted receipt
    let receipt = client.send_text(PEER, "hi from the client").await?;
    assert!(receipt.accepted, "send rejected: {receipt:?}");
    assert!(receipt.destination_matches && receipt.client_id_matches);
    assert_eq!(receipt.server_message_id.as_deref(), Some("9000001"));
    assert_eq!(
        mock.state.lock().unwrap().sent_text,
        vec!["hi from the client".to_string()]
    );

    // 6. contacts, both through the stream and through a direct lookup
    let contacts = client.sync_contacts(4).await?;
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].username, FRIEND);
    assert_eq!(contacts[0].nickname.as_deref(), Some("张三"));
    assert_eq!(contacts[0].remark.as_deref(), Some("备注"));
    assert_eq!(contacts[0].alias.as_deref(), Some("mock-alias"));
    assert!(contacts[0].large_avatar_url.is_some());
    assert!(!contacts[0].is_group);

    let looked_up = client.lookup_contacts(&[FRIEND.to_string()]).await?;
    assert_eq!(looked_up.len(), 1);
    assert_eq!(looked_up[0].username, FRIEND);

    let identities = client.contact_identities(4).await?;
    assert_eq!(identities, vec![FRIEND.to_string()]);

    // 7. a group roster, which is where a group display name comes from
    let roster = client.room_members(ROOM, 0).await?;
    assert_eq!(roster.room_id, ROOM);
    assert_eq!(roster.members.len(), 2);
    assert_eq!(roster.display_names[0].as_deref(), Some("群内显示名"));

    // 8. a group destination goes down exactly the same path, only the
    //    recipient differs - which is the whole point of `@chatroom`
    let receipt = client.send_text(ROOM, "hi group").await?;
    assert!(receipt.accepted);
    assert!(receipt.destination_matches && receipt.client_id_matches);
    assert_eq!(
        mock.state.lock().unwrap().sent_text.last().map(String::as_str),
        Some("hi group")
    );

    // 9. the media path: CDN credentials, a probe that sends nothing, then the
    //    three media submits.
    let image_path = std::env::temp_dir().join("wxproto-mock-selftest.png");
    image::DynamicImage::new_rgb8(320, 240).save_with_format(&image_path, image::ImageFormat::Png)?;
    let report = wxproto::media::probe_image(&client, PEER, &image_path).await?;
    assert_eq!(report["endpoints"][0], "127.0.0.1");
    assert_eq!(report["file_id"], "@mock-cdn-file");

    let outcome = wxproto::media::send_image(&client, PEER, &image_path).await?;
    assert!(outcome.accepted);
    assert_eq!(outcome.message_type, 3);
    assert_eq!(outcome.server_message_id.as_deref(), Some("77000001"));

    let video_path = std::env::temp_dir().join("wxproto-mock-selftest.mp4");
    std::fs::write(&video_path, vec![0u8; 40_000])?;
    // a group image, same pipeline
    let outcome = wxproto::media::send_image(&client, ROOM, &image_path).await?;
    assert!(outcome.accepted);

    let outcome = wxproto::media::send_video(&client, PEER, &video_path, 3, None).await?;
    assert!(outcome.accepted);
    assert_eq!(outcome.message_type, 43);
    assert_eq!(outcome.server_message_id.as_deref(), Some("77000002"));

    let pcm: Vec<i16> = (0..16_000)
        .map(|i| ((i as f64 * 0.05).sin() * 8_000.0) as i16)
        .collect();
    let silk = wxproto::silk::encode_pcm(&pcm)?;
    let voice_path = std::env::temp_dir().join("wxproto-mock-selftest.silk");
    std::fs::write(&voice_path, &silk)?;
    let outcome = wxproto::media::send_voice(&client, PEER, &voice_path, 1_000).await?;
    assert!(outcome.accepted);
    assert_eq!(outcome.message_type, 34);
    assert_eq!(outcome.server_message_id.as_deref(), Some("8275660292518663123"));

    serving.abort();
    serving_cdn.abort();
    Ok(())
}
