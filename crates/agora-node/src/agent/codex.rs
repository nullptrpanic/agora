use super::command::{Command, CommandLimits, CommandOutput};
use super::{
    Agent, AgentOutcome, AgentOutput, AgentRequest, AgentSessionUpdate, DeleteSessionOutcome,
};
use crate::config::AgentSandbox;
use crate::task::{
    ConversationContext, OutputEvent, ProgressStatus, TaskAttachment, TaskAttachmentKind,
    TokenUsage, WebAction,
};
use agora_core::logger;
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tempfile::TempDir;

mod images;
use images::CodexImages;

#[derive(Clone)]
pub(super) struct CodexAgent {
    name: String,
    path: String,
    model: Option<String>,
    effort: Option<String>,
    agent_sandbox: Option<AgentSandbox>,
    env: HashMap<String, String>,
    limits: CommandLimits,
}

impl CodexAgent {
    pub(super) fn new(
        name: String,
        path: String,
        model: Option<String>,
        effort: Option<String>,
        agent_sandbox: Option<AgentSandbox>,
        env: HashMap<String, String>,
        limits: CommandLimits,
    ) -> Self {
        Self {
            name,
            path,
            model,
            effort,
            agent_sandbox,
            env,
            limits,
        }
    }

    fn command(&self, request: AgentRequest) -> Result<PreparedCommand> {
        #[derive(serde::Serialize)]
        struct ChannelInput<'a> {
            user_request: &'a str,
            context: &'a ConversationContext,
        }

        let (text, attachments) = request.content.into_parts();
        let input = match request.conversation.as_deref() {
            Some(context) => serde_json::to_string(&ChannelInput {
                user_request: &text,
                context,
            })?,
            None => text,
        };
        let workdir = request.workdir;
        let session_id = request.session_id;
        let (attachment_dir, image_paths) = Self::materialize_images(&workdir, &attachments)?;
        let resume_requested = session_id.is_some();
        let mut args = match &session_id {
            Some(_) => vec![
                "exec".to_string(),
                "resume".to_string(),
                "--json".to_string(),
            ],
            None => vec![
                "exec".to_string(),
                "--json".to_string(),
                "--color".to_string(),
                "never".to_string(),
            ],
        };
        args.push("--skip-git-repo-check".to_string());
        self.append_options(&mut args);
        for path in image_paths {
            args.push("--image".to_string());
            args.push(path.to_string_lossy().into_owned());
        }
        if let Some(session_id) = session_id {
            args.push(session_id);
        }
        args.push("-".to_string());
        Ok(PreparedCommand {
            command: Command::new(&self.path)
                .args(args)
                .envs(self.env.clone())
                .current_dir(workdir)
                .input(input)
                .limits(self.limits),
            resume_requested,
            _attachment_dir: attachment_dir,
        })
    }

    fn materialize_images(
        workdir: &Path,
        attachments: &[TaskAttachment],
    ) -> Result<(Option<TempDir>, Vec<PathBuf>)> {
        let images = attachments
            .iter()
            .filter(|attachment| attachment.kind() == TaskAttachmentKind::Image)
            .collect::<Vec<_>>();
        if images.is_empty() {
            return Ok((None, Vec::new()));
        }

        let directory = tempfile::Builder::new()
            .prefix(".agora-attachments-")
            .tempdir_in(workdir)
            .context("create temporary agent attachment directory failed")?;
        let mut paths = Vec::with_capacity(images.len());
        for (index, image) in images.into_iter().enumerate() {
            let extension = Path::new(image.file_name())
                .extension()
                .and_then(|extension| extension.to_str())
                .filter(|extension| {
                    !extension.is_empty()
                        && extension.len() <= 10
                        && extension.chars().all(|ch| ch.is_ascii_alphanumeric())
                })
                .unwrap_or("img");
            let path = directory
                .path()
                .join(format!("image-{}.{}", index + 1, extension));
            std::fs::write(&path, image.data()).with_context(|| {
                format!("write agent image attachment failed: {}", path.display())
            })?;
            paths.push(path);
        }
        Ok((Some(directory), paths))
    }

    fn append_options(&self, args: &mut Vec<String>) {
        if let Some(model) = &self.model {
            args.push("--model".to_string());
            args.push(model.clone());
        }
        if let Some(effort) = &self.effort {
            args.push("--config".to_string());
            args.push(format!("model_reasoning_effort={effort}"));
        }
        if let Some(agent_sandbox) = self.agent_sandbox {
            args.push("--config".to_string());
            args.push(format!("sandbox_mode=\"{}\"", agent_sandbox.as_str()));
            args.push("--config".to_string());
            args.push("approval_policy=\"never\"".to_string());
        }
        args.push("--config".to_string());
        args.push("model_reasoning_summary=concise".to_string());
    }
}

impl Agent for CodexAgent {
    async fn run<O>(&self, request: AgentRequest, output: &mut O) -> Result<AgentOutcome>
    where
        O: AgentOutput + Send,
    {
        let images = CodexImages::prepare(
            request.workdir.clone(),
            request.session_id.as_deref(),
            &self.env,
        )
        .await;
        let prepared = self.command(request)?;
        let mut stream =
            CodexCommandOutput::new(&self.name, output, prepared.resume_requested, images);
        let outcome = prepared.command.run(&mut stream).await?;
        let session = if stream.session_not_found(outcome.exit_code()) {
            AgentSessionUpdate::NotFound
        } else if let Some(id) = stream.take_session_id() {
            AgentSessionUpdate::Set(id)
        } else {
            AgentSessionUpdate::Unchanged
        };
        Ok(AgentOutcome::new(outcome.exit_code(), session))
    }

    async fn delete_session(&self, session_id: &str) -> Result<DeleteSessionOutcome> {
        let command = Command::new(&self.path)
            .args(["delete", "--force", session_id])
            .envs(self.env.clone())
            .limits(self.limits);
        let mut command_output = DeleteSessionCommandOutput::default();
        let outcome = command.run(&mut command_output).await?;
        if outcome.exit_code() != 0 {
            let message = command_output.message();
            if missing_session_message(&message, session_id) {
                return Ok(DeleteSessionOutcome::Deleted);
            }
            bail!(
                "codex delete session failed exit_code={} output={}",
                outcome.exit_code(),
                message
            );
        }
        Ok(DeleteSessionOutcome::Deleted)
    }
}

#[derive(Default)]
struct DeleteSessionCommandOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl DeleteSessionCommandOutput {
    fn message(&self) -> String {
        let stdout = String::from_utf8_lossy(&self.stdout);
        let stderr = String::from_utf8_lossy(&self.stderr);
        match (stdout.trim(), stderr.trim()) {
            ("", message) | (message, "") => message.to_owned(),
            (stdout, stderr) => format!("{stdout}\n{stderr}"),
        }
    }
}

impl CommandOutput for DeleteSessionCommandOutput {
    async fn stdout(&mut self, chunk: &[u8]) -> Result<()> {
        self.stdout.extend_from_slice(chunk);
        Ok(())
    }

    async fn stderr(&mut self, chunk: &[u8]) -> Result<()> {
        self.stderr.extend_from_slice(chunk);
        Ok(())
    }
}

struct PreparedCommand {
    command: Command,
    resume_requested: bool,
    _attachment_dir: Option<TempDir>,
}

struct CodexCommandOutput<'a, O> {
    agent_name: &'a str,
    output: &'a mut O,
    stdout_buffer: Vec<u8>,
    stderr_buffer: Vec<u8>,
    stderr_truncated: bool,
    session_id: Option<String>,
    pending_message: Option<PendingAgentMessage>,
    resume_requested: bool,
    stdout_observed: bool,
    images: CodexImages,
    tool_started: HashMap<String, Instant>,
    diagnostics: VecDeque<String>,
}

impl<'a, O> CodexCommandOutput<'a, O>
where
    O: AgentOutput + Send,
{
    fn new(
        agent_name: &'a str,
        output: &'a mut O,
        resume_requested: bool,
        images: CodexImages,
    ) -> Self {
        Self {
            agent_name,
            output,
            stdout_buffer: Vec::new(),
            stderr_buffer: Vec::new(),
            stderr_truncated: false,
            session_id: None,
            pending_message: None,
            resume_requested,
            stdout_observed: false,
            images,
            tool_started: HashMap::new(),
            diagnostics: VecDeque::new(),
        }
    }

    fn take_session_id(&mut self) -> Option<String> {
        self.session_id.take()
    }

    fn session_not_found(&self, exit_code: i32) -> bool {
        // A resume rejection happens before the JSONL execution stream starts.
        // Once any stdout is observed, replaying may repeat user side effects.
        self.resume_requested
            && exit_code != 0
            && !self.stdout_observed
            && !self.stderr_truncated
            && missing_resume_session_message(&String::from_utf8_lossy(&self.stderr_buffer))
    }

    async fn push_stdout(&mut self, chunk: &[u8]) -> Result<()> {
        self.stdout_observed |= !chunk.is_empty();
        // Only search the newly read bytes. A single MCP result can span many reads.
        let mut remaining = chunk;
        while let Some(newline) = remaining.iter().position(|byte| *byte == b'\n') {
            self.stdout_buffer.extend_from_slice(&remaining[..newline]);
            let line = std::mem::take(&mut self.stdout_buffer);
            let line = line.strip_suffix(b"\r").unwrap_or(&line);
            self.handle_line(&String::from_utf8_lossy(line)).await?;
            remaining = &remaining[newline + 1..];
        }
        self.stdout_buffer.extend_from_slice(remaining);
        Ok(())
    }

    async fn flush_stdout(&mut self) -> Result<()> {
        if self.stdout_buffer.is_empty() {
            return Ok(());
        }
        let line = std::mem::take(&mut self.stdout_buffer);
        self.handle_line(&String::from_utf8_lossy(&line)).await
    }

    async fn publish_pending_message(&mut self, final_answer: bool) -> Result<()> {
        let Some(message) = self.pending_message.take() else {
            return Ok(());
        };
        if final_answer {
            let (text, images) = self.images.markdown(message.text).await;
            self.output.write(OutputEvent::Answer { text }).await?;
            for image in images {
                self.output.write(image).await?;
            }
            Ok(())
        } else {
            self.output
                .write(OutputEvent::Commentary {
                    id: message.id,
                    text: Self::concise(&message.text, 240),
                })
                .await
        }
    }

    async fn handle_item(&mut self, event_type: &str, item: &Value) -> Result<()> {
        let item_type = item.get("type").and_then(Value::as_str).unwrap_or_default();
        // Codex emits configuration/deprecation warnings as error *items*.
        // Fatal errors are top-level error/turn.failed events. A diagnostic is
        // not further agent work and must not displace a pending final answer.
        if item_type == "error" {
            let message = item
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("codex item failed");
            let logged = Self::concise(message, 2048);
            if !self.diagnostics.contains(&logged) {
                logger::log::warn!("codex diagnostic agent={}: {}", self.agent_name, logged);
                if self.diagnostics.len() == 64 {
                    self.diagnostics.pop_front();
                }
                self.diagnostics.push_back(logged);
            }
            return self
                .output
                .write(OutputEvent::Diagnostic {
                    id: Self::progress_id(item),
                    text: message.to_owned(),
                })
                .await;
        }
        if item_type == "agent_message" && event_type == "item.completed" {
            self.publish_pending_message(false).await?;
            if let Some(text) = item.get("text").and_then(Value::as_str) {
                self.pending_message = Some(PendingAgentMessage {
                    id: item
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("agent-message")
                        .to_string(),
                    text: text.to_string(),
                });
            }
            return Ok(());
        }

        let elapsed_ms = self.observe_tool_time(event_type, item);
        // Codex closes its plan and reconciles already-started items immediately
        // before turn.completed, even after it has emitted the final message.
        if !(event_type == "item.completed" && (item_type == "todo_list" || elapsed_ms.is_some())) {
            self.publish_pending_message(false).await?;
        }
        match item_type {
            "reasoning" if event_type == "item.completed" => {
                if let Some(text) = item.get("text").and_then(Value::as_str) {
                    let text = Self::concise(text, 600);
                    if !text.is_empty() {
                        self.output.write(OutputEvent::Thinking { text }).await?;
                    }
                }
            }
            "command_execution" => {
                let command = item
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or("command");
                self.output
                    .write(OutputEvent::CommandExecution {
                        id: Self::progress_id(item),
                        command: command.to_string(),
                        status: Self::progress_status(event_type, item),
                        exit_code: item
                            .get("exit_code")
                            .and_then(Value::as_i64)
                            .and_then(|code| i32::try_from(code).ok()),
                    })
                    .await?;
                if event_type == "item.completed" {
                    self.output
                        .write(OutputEvent::ToolOutput {
                            id: Self::progress_id(item),
                            text: item
                                .get("aggregated_output")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                            elapsed_ms,
                        })
                        .await?;
                }
            }
            "file_change" => {
                let count = item
                    .get("changes")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                self.publish_progress(
                    item,
                    format!("Changed {count} file(s)"),
                    Self::progress_status(event_type, item),
                )
                .await?;
            }
            "todo_list" => {
                let items = item
                    .get("items")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let completed = items
                    .iter()
                    .filter(|item| {
                        item.get("completed")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                    })
                    .count();
                self.publish_progress(
                    item,
                    format!("Plan progress: {completed}/{}", items.len()),
                    Self::progress_status(event_type, item),
                )
                .await?;
            }
            "mcp_tool_call" => {
                let server = item.get("server").and_then(Value::as_str).unwrap_or("mcp");
                let tool = item.get("tool").and_then(Value::as_str).unwrap_or("tool");
                self.publish_progress(
                    item,
                    format!("Call `{server}/{tool}`"),
                    Self::progress_status(event_type, item),
                )
                .await?;
                if event_type == "item.completed" {
                    let text = item
                        .pointer("/result/content")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter(|block| block.get("type").and_then(Value::as_str) == Some("text"))
                        .filter_map(|block| block.get("text").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join("\n");
                    let text = if text.is_empty() {
                        item.pointer("/error/message")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned()
                    } else {
                        text
                    };
                    if !text.is_empty() || elapsed_ms.is_some() {
                        self.output
                            .write(OutputEvent::ToolOutput {
                                id: Self::progress_id(item),
                                text,
                                elapsed_ms,
                            })
                            .await?;
                    }
                    for image in self.images.mcp_images(item) {
                        self.output.write(image).await?;
                    }
                }
            }
            "web_search" => {
                let query = item
                    .get("query")
                    .and_then(Value::as_str)
                    .unwrap_or("web search");
                self.publish_progress(
                    item,
                    format!("Search `{}`", Self::concise(&query.replace('`', "'"), 160)),
                    Self::progress_status(event_type, item),
                )
                .await?;
            }
            _ => {}
        }
        Ok(())
    }

    fn observe_tool_time(&mut self, event_type: &str, item: &Value) -> Option<u64> {
        if !matches!(
            item.get("type").and_then(Value::as_str),
            Some("command_execution" | "mcp_tool_call" | "file_change" | "web_search")
        ) {
            return None;
        }
        let id = item.get("id").and_then(Value::as_str)?;
        if id.is_empty() || id.len() > 512 {
            return None;
        }
        if event_type == "item.started"
            && self.tool_started.len() < 64
            && Self::progress_status(event_type, item) == ProgressStatus::Running
        {
            self.tool_started
                .entry(id.to_owned())
                .or_insert_with(Instant::now);
        }
        if event_type != "item.completed" {
            return None;
        }
        // This is the adapter's observed interval, not backend-reported CPU time.
        self.tool_started
            .remove(id)
            .and_then(|started| u64::try_from(started.elapsed().as_millis()).ok())
    }

    async fn publish_progress(
        &mut self,
        item: &Value,
        text: String,
        status: ProgressStatus,
    ) -> Result<()> {
        let id = Self::progress_id(item);
        let event = match item.get("type").and_then(Value::as_str) {
            Some("file_change" | "mcp_tool_call" | "web_search") => OutputEvent::ToolCall {
                id,
                text,
                status,
                web_action: (item.get("type").and_then(Value::as_str) == Some("web_search"))
                    .then(|| Self::web_action(item)),
            },
            _ => OutputEvent::Progress { id, text, status },
        };
        self.output.write(event).await
    }

    fn web_action(item: &Value) -> WebAction {
        let nonempty = |value: &Value| {
            value
                .as_str()
                .map(|text| text.split_whitespace().collect::<Vec<_>>().join(" "))
                .filter(|text| !text.is_empty())
        };
        let action = &item["action"];
        match action.get("type").and_then(Value::as_str) {
            Some("open_page") => WebAction::OpenPage {
                url: nonempty(&action["url"]),
            },
            Some("find_in_page") => WebAction::FindInPage {
                url: nonempty(&action["url"]),
                pattern: nonempty(&action["pattern"]),
            },
            _ => {
                let mut queries: Vec<_> = action
                    .get("queries")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(nonempty)
                    .collect();
                if queries.is_empty() {
                    queries.extend(nonempty(&action["query"]).or_else(|| nonempty(&item["query"])));
                }
                WebAction::Search { queries }
            }
        }
    }

    fn progress_id(item: &Value) -> String {
        item.get("id")
            .and_then(Value::as_str)
            .unwrap_or("codex-progress")
            .to_string()
    }

    fn progress_status(event_type: &str, item: &Value) -> ProgressStatus {
        match item.get("status").and_then(Value::as_str) {
            Some("completed") => ProgressStatus::Completed,
            Some("failed" | "declined") => ProgressStatus::Failed,
            Some("in_progress") => ProgressStatus::Running,
            _ if event_type == "item.completed" => ProgressStatus::Completed,
            _ => ProgressStatus::Running,
        }
    }

    fn concise(text: &str, max_chars: usize) -> String {
        let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if normalized.chars().count() <= max_chars {
            return normalized;
        }
        let mut result = normalized.chars().take(max_chars).collect::<String>();
        result.push_str("...");
        result
    }

    fn token_usage(event: &Value) -> Option<TokenUsage> {
        let usage = event.get("usage")?;
        Some(TokenUsage {
            input_tokens: usage.get("input_tokens")?.as_u64()?,
            cached_input_tokens: usage
                .get("cached_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            output_tokens: usage.get("output_tokens")?.as_u64()?,
            reasoning_output_tokens: usage
                .get("reasoning_output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
        })
    }

    async fn handle_line(&mut self, line: &str) -> Result<()> {
        let event = match serde_json::from_str::<Value>(line) {
            Ok(event) => event,
            Err(_) => {
                return self
                    .output
                    .write(OutputEvent::Answer {
                        text: format!("{line}\n"),
                    })
                    .await;
            }
        };

        match event.get("type").and_then(Value::as_str) {
            Some("thread.started") => {
                if let Some(thread_id) = event.get("thread_id").and_then(Value::as_str) {
                    if thread_id.trim().is_empty() {
                        bail!("codex reported an empty session id");
                    }
                    if self.session_id.as_deref().is_some_and(|id| id != thread_id) {
                        bail!("codex changed session id during execution");
                    }
                    self.output.session_started(thread_id)?;
                    self.images.session_started(thread_id);
                    self.session_id = Some(thread_id.to_string());
                }
            }
            Some(event_type @ ("item.started" | "item.updated" | "item.completed")) => {
                if let Some(item) = event.get("item") {
                    self.handle_item(event_type, item).await?;
                }
            }
            Some("turn.completed") => {
                self.publish_pending_message(true).await?;
                for image in self.images.native_images().await {
                    self.output.write(image).await?;
                }
                if let Some(usage) = Self::token_usage(&event) {
                    self.output.write(OutputEvent::Usage(usage)).await?;
                }
            }
            Some("error") | Some("turn.failed") => {
                self.publish_pending_message(false).await?;
                let message = event
                    .get("message")
                    .or_else(|| event.pointer("/error/message"))
                    .and_then(Value::as_str)
                    .unwrap_or("codex execution failed");
                self.output
                    .write(OutputEvent::Answer {
                        text: message.to_string(),
                    })
                    .await?;
            }
            _ => {}
        }
        Ok(())
    }
}

fn missing_resume_session_message(message: &str) -> bool {
    message.lines().any(|line| {
        let line = line.trim().to_ascii_lowercase();
        let Some(error) = line.strip_prefix("error: ") else {
            return false;
        };
        error
            .strip_prefix("thread/resume failed: ")
            .unwrap_or(error)
            .starts_with("no rollout found for thread id ")
    })
}

fn missing_session_message(message: &str, session_id: &str) -> bool {
    let mut diagnostics = message.lines().map(str::trim).filter(|line| {
        !line.is_empty()
            && !line
                .get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("warning:"))
    });
    let Some(mut diagnostic) = diagnostics.next() else {
        return false;
    };
    if diagnostics.next().is_some() {
        return false;
    }

    for prefix in ["error: ", "thread/delete failed: "] {
        if let Some((label, rest)) = diagnostic.split_at_checked(prefix.len())
            && label.eq_ignore_ascii_case(prefix)
        {
            diagnostic = rest;
        }
    }
    if diagnostic.eq_ignore_ascii_case("session not found")
        || diagnostic.eq_ignore_ascii_case("thread not found")
    {
        return true;
    }
    diagnostic.strip_suffix(session_id).is_some_and(|label| {
        [
            "no rollout found for thread id ",
            "session not found: ",
            "thread not found: ",
        ]
        .iter()
        .any(|expected| label.eq_ignore_ascii_case(expected))
    })
}

#[cfg(test)]
#[test]
fn delete_diagnostics_require_one_missing_session_result_for_the_attempted_id() {
    assert!(missing_session_message(
        "warning: deprecated flag\nERROR: thread/delete failed: Session Not Found: Abc",
        "Abc"
    ));
    assert!(missing_session_message(
        "Error: no rollout found for thread id Abc",
        "Abc"
    ));
    assert!(!missing_session_message(
        "Error: no rollout found for thread id abc",
        "Abc"
    ));
    assert!(!missing_session_message(
        "thread not found\nError: database is locked",
        "Abc"
    ));
    assert!(!missing_session_message(
        "warning: background lookup: session not found",
        "Abc"
    ));
}

struct PendingAgentMessage {
    id: String,
    text: String,
}

impl<O> CommandOutput for CodexCommandOutput<'_, O>
where
    O: AgentOutput + Send,
{
    async fn stdout(&mut self, chunk: &[u8]) -> Result<()> {
        self.push_stdout(chunk).await
    }

    async fn stderr(&mut self, chunk: &[u8]) -> Result<()> {
        // Log while the process is alive: cancellation and timeouts skip finish().
        logger::error!(
            "codex stderr agent={}: {}",
            self.agent_name,
            String::from_utf8_lossy(chunk)
        );
        self.stderr_buffer.extend_from_slice(chunk);
        const MAX_DIAGNOSTIC_BYTES: usize = 16 * 1024;
        if self.stderr_buffer.len() > MAX_DIAGNOSTIC_BYTES {
            self.stderr_truncated = true;
            let excess = self.stderr_buffer.len() - MAX_DIAGNOSTIC_BYTES;
            self.stderr_buffer.drain(..excess);
        }
        Ok(())
    }

    async fn finish(&mut self) -> Result<()> {
        self.flush_stdout().await?;
        self.publish_pending_message(true).await?;
        for image in self.images.native_images().await {
            self.output.write(image).await?;
        }
        Ok(())
    }
}
