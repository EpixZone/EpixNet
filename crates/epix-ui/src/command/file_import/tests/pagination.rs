use super::*;

fn page(source: &str, folder: &str, size: usize) -> Value {
    json!({"action":"list", "source":source, "inner_path":folder, "page_size":size})
}

#[tokio::test]
async fn explorer_lists_every_row_above_both_previous_limits() {
    let temp = tempfile::tempdir().unwrap();
    let client = Client::owner(&temp).await;
    let mut request = page("public", PUBLIC, 4096);
    let absent = client.send(request.clone()).await.unwrap();
    assert_eq!(absent["exists"], false);
    assert_eq!(absent["total"], 0);
    assert_eq!(absent["next"], Value::Null);
    let prepared = client.prepare("public", PUBLIC).await;
    let folder = temp.path().join(prepared["directory"].as_str().unwrap());
    fs::write(folder.join("content.json"), b"{}").unwrap();
    fs::write(folder.join(".DS_Store"), b"ignored").unwrap();
    for index in (0..8193).rev() {
        fs::write(folder.join(format!("{index:04}.txt")), b"x").unwrap();
    }
    assert!(client
        .list("public", PUBLIC)
        .await
        .unwrap_err()
        .contains("page_size"));
    let mut offset = 0;
    for expected in [4096, 4096, 1] {
        let reply = client.send(request.clone()).await.unwrap();
        assert_eq!(reply["total"], 8193);
        assert_eq!(reply["offset"], offset);
        assert!(reply["manifest_modified"].is_number());
        let rows = reply["files"].as_array().unwrap();
        assert_eq!(rows.len(), expected);
        for row in rows {
            assert_eq!(row["name"], format!("{offset:04}.txt"));
            offset += 1;
        }
        request["cursor"] = reply["next"].clone();
    }
    assert_eq!(request["cursor"], Value::Null);
    assert_eq!(offset, 8193);
}

#[tokio::test]
async fn cursor_needs_the_same_session_folder_and_page_size_and_is_consumed_once() {
    let temp = tempfile::tempdir().unwrap();
    let client = Client::owner(&temp).await;
    let prepared = client.prepare("inbox", INBOX).await;
    let folder = temp.path().join(prepared["directory"].as_str().unwrap());
    for name in ["a.txt", "b.txt"] {
        fs::write(folder.join(name), b"local").unwrap();
    }
    let mut request = page("inbox", INBOX, 1);
    let first = client.send(request.clone()).await.unwrap();
    request["cursor"] = first["next"].clone();
    let site = client.page.address().unwrap();
    let second = Client::for_site(client.page.state.clone(), site);
    assert!(second.send(request.clone()).await.is_err());
    let other = "imports/ffffffffffffffffffffffffffffffff";
    client.prepare("inbox", other).await;
    for (field, value) in [
        ("page_size", json!(2)),
        ("page_size", json!(0)),
        ("page_size", json!(4097)),
        ("page_size", Value::Null),
        ("action", json!("prepare")),
        ("cursor", json!("bad cursor")),
        ("inner_path", json!(other)),
    ] {
        let mut wrong = request.clone();
        wrong[field] = value;
        assert!(client.send(wrong).await.is_err());
    }
    let last = client.send(request.clone()).await.unwrap();
    assert_eq!(last["directory_id"], prepared["directory_id"]);
    assert_eq!(last["files"][0]["name"], "b.txt");
    assert_eq!(last["next"], Value::Null);
    assert!(client.send(request).await.is_err());
}

#[tokio::test]
async fn final_page_refuses_an_in_place_edit_or_a_disappearing_directory() {
    let temp = tempfile::tempdir().unwrap();
    let client = Client::owner(&temp).await;
    let prepared = client.prepare("public", PUBLIC).await;
    let folder = temp.path().join(prepared["directory"].as_str().unwrap());
    for name in ["a.txt", "b.txt", "content.json"] {
        fs::write(folder.join(name), b"original").unwrap();
    }
    for name in ["a.txt", "content.json", "added.txt", ""] {
        let mut request = page("public", PUBLIC, 1);
        let first = client.send(request.clone()).await.unwrap();
        request["cursor"] = first["next"].clone();
        if name.is_empty() {
            fs::rename(&folder, folder.with_extension("moved")).unwrap();
        } else {
            fs::write(folder.join(name), b"changed while reviewing").unwrap();
        }
        assert!(client.send(request).await.is_err());
    }
}

#[cfg(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple"
))]
#[tokio::test]
async fn second_inbox_page_keeps_revision_and_publication_guards_for_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let (client, input, _) = Client::signed_inbox(&temp).await;
    let request = client.consume_request().await;
    let adjacent = input.parent().unwrap().join("another.txt");
    fs::write(&adjacent, b"must stay").unwrap();
    let mut list = page("inbox", INBOX, 1);
    let first = client.send(list.clone()).await.unwrap();
    list["cursor"] = first["next"].clone();
    let final_page = client.send(list).await.unwrap();
    assert_eq!(final_page["files"][0]["revision"], request["revision"]);
    assert_eq!(final_page["directory_id"], request["directory_id"]);
    assert!(client.send(request.clone()).await.is_err());
    client.publication().await;
    assert_eq!(client.send(request).await.unwrap()["consumed"], true);
    assert!(!input.exists());
    assert_eq!(fs::read(adjacent).unwrap(), b"must stay");
}
