//! Сообщения о ходе скана (для полосы прогресса в интерфейсе) и отмена.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    Preparing,
    Cloning,
    ScanningFiles,
    ScanningHistory,
    CheckingDependencies,
    Finishing,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ProgressEvent {
    Stage { stage: Stage },
    #[serde(rename_all = "camelCase")]
    Clone { received_objects: usize, total_objects: usize, received_bytes: usize },
    Files { done: usize, total: usize },
    Commits { done: usize, total: usize },
    Packages { total: usize },
    /// Предварительное число находок — чтобы счётчик рос в реальном времени
    Found { secrets: usize },
}

pub trait Progress: Sync {
    fn event(&self, event: ProgressEvent);
    fn is_cancelled(&self) -> bool {
        false
    }
}

/// Ничего не показывает и никогда не отменяется (для CLI и тестов).
pub struct Silent;

impl Progress for Silent {
    fn event(&self, _event: ProgressEvent) {}
}

/// Ошибка «пользователь нажал Отмена» — отличаем от настоящих ошибок.
#[derive(Debug)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("скан отменён")
    }
}

impl std::error::Error for Cancelled {}

pub fn check_cancel(progress: &dyn Progress) -> anyhow::Result<()> {
    if progress.is_cancelled() {
        Err(Cancelled.into())
    } else {
        Ok(())
    }
}
