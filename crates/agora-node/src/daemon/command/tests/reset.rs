use super::*;

#[cfg(unix)]
#[tokio::test]
async fn reset_stops_the_scope_deletes_the_session_and_starts_fresh_next_time() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let script = temp.path().join("codex");
    let invocations = temp.path().join("invocations");
    std::fs::write(
        &script,
        concat!(
            "#!/bin/sh\n",
            "script_dir=${0%/*}\n",
            "printf '%s\\n' \"$*\" >> \"$script_dir/invocations\"\n",
            "if [ \"$1\" = delete ]; then exit 0; fi\n",
            "cat >/dev/null\n",
            "printf '%s\\n' '{\"type\":\"thread.started\",\"thread_id\":\"new-session\"}'\n",
        ),
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&script).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&script, permissions).unwrap();

    let agent = ConfiguredAgent::from_config(AgentConfig {
        name: "codex-dev".to_string(),
        isolate: IsolateMode::None,
        workspace: temp.path().to_string_lossy().into_owned(),
        agent_type: AgentType::Codex,
        path: script.to_string_lossy().into_owned(),
        model: None,
        effort: None,
        agent_sandbox: None,
        proxy: None,
        timeout_seconds: 3600,
        max_output_bytes: 64 * 1024 * 1024,
        subscribe: Vec::new(),
    })
    .unwrap();
    let store = SessionStore::open(temp.path().join("store.db")).unwrap();
    let dispatcher = AgentDispatcher::new(store.clone());
    let scheduler_key = SessionKey::new(agent.name(), agent.isolation_scope("lark", "chat-1"));
    let store_key = agent.store_session_key(&command_channel_identity(), "chat-1");
    store.observe(&store_key, None, "old-session").unwrap();

    let active_ticket = dispatcher.scheduler.enqueue(ExecutionScope::new(
        "telegram",
        "chat-2",
        scheduler_key.clone(),
        std::path::PathBuf::from("/tmp/agora-command-test"),
    ));
    let active_control = active_ticket.control();
    let active_run = tokio::spawn(async move {
        assert_eq!(
            active_control.cancelled().await,
            AgentRunCancellation::Stopped
        );
        drop(active_ticket);
    });

    let replies = Arc::new(Mutex::new(Vec::new()));
    let channel = CommandTestChannel {
        tasks: VecDeque::new(),
        received: None,
        events: Arc::new(Mutex::new(Vec::new())),
        contexts: Arc::new(Mutex::new(Vec::new())),
        interrupts: Arc::new(Mutex::new(Vec::new())),
        replies: Arc::clone(&replies),
    };
    let mut runs = tokio::task::JoinSet::new();
    Daemon::route_channel_task(
        &channel,
        std::slice::from_ref(&agent),
        &dispatcher,
        &command_runtime(&dispatcher),
        CommandTestTask::new("reset", "chat-1", "/reset"),
        &mut runs,
    )
    .await
    .unwrap();
    timeout(Duration::from_secs(1), active_run)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(store.get(&store_key).unwrap(), None);
    assert_eq!(
        replies.lock().unwrap().as_slice(),
        [ChannelReply::new("重置成功。")]
    );

    let mut output = IgnoreAgentOutput;
    dispatcher
        .execute_agent(
            &store_key,
            &agent,
            AgentTask::new("next task"),
            AgentRunControl::new(),
            &mut output,
        )
        .await
        .unwrap();

    assert_eq!(
        store.get(&store_key).unwrap().as_deref(),
        Some("new-session")
    );
    let invocations = std::fs::read_to_string(invocations).unwrap();
    assert!(invocations.contains("delete --force old-session\n"));
    assert!(invocations.lines().any(|line| line.starts_with("exec ")));
    assert!(!invocations.lines().any(|line| line.contains(" resume ")));
}

#[cfg(unix)]
#[tokio::test]
async fn reset_preserves_the_mapping_when_backend_deletion_fails() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let script = temp.path().join("codex");
    std::fs::write(
        &script,
        "#!/bin/sh\nprintf 'warning: session not found\\nError: backend refused deletion' >&2\nexit 7\n",
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&script).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&script, permissions).unwrap();

    let agent = ConfiguredAgent::from_config(AgentConfig {
        name: "codex-dev".to_string(),
        isolate: IsolateMode::Session,
        workspace: temp.path().to_string_lossy().into_owned(),
        agent_type: AgentType::Codex,
        path: script.to_string_lossy().into_owned(),
        model: None,
        effort: None,
        agent_sandbox: None,
        proxy: None,
        timeout_seconds: 3600,
        max_output_bytes: 64 * 1024 * 1024,
        subscribe: Vec::new(),
    })
    .unwrap();
    let store = SessionStore::open(temp.path().join("store.db")).unwrap();
    let dispatcher = AgentDispatcher::new(store.clone());
    let store_key = agent.store_session_key(&command_channel_identity(), "chat-1");
    store.observe(&store_key, None, "old-session").unwrap();

    let replies = Arc::new(Mutex::new(Vec::new()));
    let channel = CommandTestChannel {
        tasks: VecDeque::new(),
        received: None,
        events: Arc::new(Mutex::new(Vec::new())),
        contexts: Arc::new(Mutex::new(Vec::new())),
        interrupts: Arc::new(Mutex::new(Vec::new())),
        replies: Arc::clone(&replies),
    };
    let mut runs = tokio::task::JoinSet::new();
    Daemon::route_channel_task(
        &channel,
        std::slice::from_ref(&agent),
        &dispatcher,
        &command_runtime(&dispatcher),
        CommandTestTask::new("reset", "chat-1", "/reset"),
        &mut runs,
    )
    .await
    .unwrap();

    assert_eq!(
        store.get(&store_key).unwrap().as_deref(),
        Some("old-session")
    );
    assert_eq!(
        replies.lock().unwrap().as_slice(),
        [ChannelReply::new("以下 Agent 重置失败：codex-dev。")]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn reset_treats_an_already_missing_backend_session_as_deleted() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let script = temp.path().join("codex");
    std::fs::write(
        &script,
        "#!/bin/sh\nprintf 'thread not found' >&2\nexit 1\n",
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&script).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&script, permissions).unwrap();

    let agent = ConfiguredAgent::from_config(AgentConfig {
        name: "codex-dev".to_string(),
        isolate: IsolateMode::Session,
        workspace: temp.path().to_string_lossy().into_owned(),
        agent_type: AgentType::Codex,
        path: script.to_string_lossy().into_owned(),
        model: None,
        effort: None,
        agent_sandbox: None,
        proxy: None,
        timeout_seconds: 3600,
        max_output_bytes: 64 * 1024 * 1024,
        subscribe: Vec::new(),
    })
    .unwrap();
    let store = SessionStore::open(temp.path().join("store.db")).unwrap();
    let dispatcher = AgentDispatcher::new(store.clone());
    let store_key = agent.store_session_key(&command_channel_identity(), "chat-1");
    store.observe(&store_key, None, "old-session").unwrap();
    let replies = Arc::new(Mutex::new(Vec::new()));
    let channel = CommandTestChannel::new(Arc::clone(&replies));
    let mut runs = tokio::task::JoinSet::new();

    Daemon::route_channel_task(
        &channel,
        std::slice::from_ref(&agent),
        &dispatcher,
        &command_runtime(&dispatcher),
        CommandTestTask::new("reset", "chat-1", "/reset"),
        &mut runs,
    )
    .await
    .unwrap();

    assert_eq!(store.get(&store_key).unwrap(), None);
    assert_eq!(
        replies.lock().unwrap().as_slice(),
        [ChannelReply::new("重置成功。")]
    );
}

#[tokio::test]
async fn reset_removes_the_mapping_when_backend_deletion_is_unsupported() {
    let temp = tempfile::tempdir().unwrap();
    let agent = ConfiguredAgent::from_config(AgentConfig {
        name: "custom-dev".to_string(),
        isolate: IsolateMode::Session,
        workspace: temp.path().to_string_lossy().into_owned(),
        agent_type: AgentType::Custom,
        path: "/bin/cat".to_string(),
        model: None,
        effort: None,
        agent_sandbox: None,
        proxy: None,
        timeout_seconds: 3600,
        max_output_bytes: 64 * 1024 * 1024,
        subscribe: Vec::new(),
    })
    .unwrap();
    let store = SessionStore::open(temp.path().join("store.db")).unwrap();
    let dispatcher = AgentDispatcher::new(store.clone());
    let store_key = agent.store_session_key(&command_channel_identity(), "chat-1");
    store.observe(&store_key, None, "custom-session").unwrap();
    let replies = Arc::new(Mutex::new(Vec::new()));
    let channel = CommandTestChannel::new(Arc::clone(&replies));
    let mut runs = tokio::task::JoinSet::new();

    Daemon::route_channel_task(
        &channel,
        std::slice::from_ref(&agent),
        &dispatcher,
        &command_runtime(&dispatcher),
        CommandTestTask::new("reset", "chat-1", "/reset"),
        &mut runs,
    )
    .await
    .unwrap();

    assert_eq!(store.get(&store_key).unwrap(), None);
    assert_eq!(
        replies.lock().unwrap().as_slice(),
        [ChannelReply::new("重置成功。")]
    );
}

#[tokio::test]
async fn reset_succeeds_when_no_session_mapping_exists() {
    let temp = tempfile::tempdir().unwrap();
    let agent = command_test_agent("custom-dev", temp.path());
    let dispatcher =
        AgentDispatcher::new(SessionStore::open(temp.path().join("store.db")).unwrap());
    let runtime = command_runtime(&dispatcher);

    let outcome = runtime
        .handle(
            &command_channel_identity(),
            "chat-1",
            &[agent],
            &ChannelTaskInput::Message(TaskContent::new("/reset")),
        )
        .await
        .unwrap();

    let CommandOutcome::Reply(Some(reply)) = outcome else {
        panic!("expected reset reply");
    };
    assert_eq!(reply, ChannelReply::new("重置成功。"));
}

#[tokio::test]
async fn redelivered_reset_preserves_a_later_session() {
    let temp = tempfile::tempdir().unwrap();
    let agent = command_test_agent("review", temp.path());
    let store = SessionStore::open(temp.path().join("store.db")).unwrap();
    let dispatcher = AgentDispatcher::new(store.clone());
    let commands = command_runtime(&dispatcher);
    let key = agent.store_session_key(&command_channel_identity(), "chat-1");
    let channel = CommandTestChannel::new(Arc::new(Mutex::new(Vec::new())));
    let mut task = CommandTestTask::new("same-message", "chat-1", "/reset");
    task.fail_first_reply = true;
    let mut runs = tokio::task::JoinSet::new();
    store.observe(&key, None, "old-session").unwrap();
    assert!(
        Daemon::route_channel_task(
            &channel,
            std::slice::from_ref(&agent),
            &dispatcher,
            &commands,
            task.clone(),
            &mut runs
        )
        .await
        .is_err()
    );
    assert_eq!(store.get(&key).unwrap(), None);
    store.observe(&key, None, "later-session").unwrap();
    Daemon::route_channel_task(
        &channel,
        std::slice::from_ref(&agent),
        &dispatcher,
        &commands,
        task,
        &mut runs,
    )
    .await
    .unwrap();
    let retained = store.get(&key).unwrap();
    assert_eq!(retained.as_deref(), Some("later-session"));
}

#[tokio::test]
async fn redelivery_joins_a_mutation_after_its_first_waiter_times_out() {
    use super::super::replay::CommandReplies;
    use tokio::sync::oneshot;

    let cache = Arc::new(CommandReplies::default());
    let key = (command_channel_session("chat"), "source".to_owned());
    let (started, ready) = oneshot::channel();
    let (release, blocked) = oneshot::channel();
    let first = tokio::spawn({
        let cache = cache.clone();
        let key = key.clone();
        async move {
            cache
                .run(key, &Default::default(), async move {
                    started.send(()).unwrap();
                    blocked.await.unwrap();
                    Ok(Some(ChannelReply::new("original outcome")))
                })
                .await
        }
    });
    ready.await.unwrap();
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    release.send(()).unwrap();
    let reply = cache
        .run(key, &Default::default(), async {
            panic!("redelivery executed the mutation twice")
        })
        .await
        .unwrap();
    assert_eq!(reply.unwrap().as_text(), Some("original outcome"));
}
