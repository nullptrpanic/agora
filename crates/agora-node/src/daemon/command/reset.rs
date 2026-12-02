use super::{CommandArguments, CommandContext, CommandHandler, CommandNode};
use crate::agent::{ConfiguredAgent, DeleteSessionOutcome};
use crate::channel::ChannelReply;
use crate::daemon::ExecutionScheduler;
use crate::i18n;
use crate::store::{SessionKey, SessionStore, StoreSessionKey};
use agora_core::logger;
use anyhow::Result;

#[derive(Clone)]
pub(super) struct ResetCommand {
    store: SessionStore,
    scheduler: ExecutionScheduler,
}

impl ResetCommand {
    pub(super) fn new(store: SessionStore, scheduler: ExecutionScheduler) -> Self {
        Self { store, scheduler }
    }

    pub(super) fn command(&self) -> CommandNode<CommandHandler> {
        let command = self.clone();
        CommandNode::new("reset", i18n::RESET_COMMAND_DESCRIPTION).handler(
            CommandHandler::new(move |context, arguments| {
                let command = command.clone();
                async move { command.reset(context, arguments).await }
            })
            .mutation(),
        )
    }

    async fn reset(
        &self,
        context: CommandContext,
        _arguments: CommandArguments,
    ) -> Result<Option<ChannelReply>> {
        let failed = self
            .reset_sessions(
                context.channel_identity(),
                context.session_id(),
                context.agents(),
                &context.admission,
            )
            .await;
        Ok(Some(if failed.is_empty() {
            ChannelReply::new(i18n::RESET_SUCCESSFUL)
        } else {
            ChannelReply::new(i18n::reset_failed(&failed))
        }))
    }

    async fn reset_sessions(
        &self,
        channel: &crate::store::ChannelIdentity,
        session_id: &str,
        agents: &[ConfiguredAgent],
        admission: &crate::daemon::RouteAdmission,
    ) -> Vec<String> {
        let resets = agents
            .iter()
            .map(|agent| {
                let key = SessionKey::new(
                    agent.name(),
                    agent.isolation_scope(channel.configured_name(), session_id),
                );
                let store_key = agent.store_session_key(channel, session_id);
                (agent, key, store_key)
            })
            .collect::<Vec<_>>();
        let barriers = self
            .scheduler
            .reset_barriers(resets.iter().map(|(_, key, _)| key));
        admission.complete();
        let barriers = match barriers {
            Ok(barriers) => barriers,
            Err(error) => {
                logger::error!("agent session reset admission failed: {}", error);
                return agents.iter().map(|agent| agent.name().to_owned()).collect();
            }
        };

        let mut failed = Vec::new();
        for ((agent, key, store_key), mut barrier) in resets.into_iter().zip(barriers) {
            let result = async {
                barrier.wait_until_front().await?;
                self.reset_agent_session(&store_key, agent).await
            }
            .await;
            if let Err(err) = result {
                logger::error!(
                    "agent session reset failed agent={} isolation={}: {}",
                    key.agent_name(),
                    key.isolation_scope().as_str(),
                    err
                );
                failed.push(key.agent_name().to_string());
            }
        }
        failed
    }

    async fn reset_agent_session(
        &self,
        key: &StoreSessionKey,
        agent: &ConfiguredAgent,
    ) -> Result<()> {
        let Some(session_id) = self.store.get(key)? else {
            return Ok(());
        };

        match agent.delete_session(&session_id).await? {
            DeleteSessionOutcome::Deleted => {}
            DeleteSessionOutcome::Unsupported => logger::info!(
                "agent does not support backend session deletion agent={}",
                agent.name()
            ),
        }
        self.store.remove_if_matches(key, &session_id)?;
        logger::info!("agent session reset agent={}", agent.name());
        Ok(())
    }
}
