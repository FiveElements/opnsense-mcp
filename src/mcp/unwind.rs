//! Panic pendant un appel d'outil (bogue) : capturé et rendu au client en erreur d'outil structurée, au lieu de le
//! laisser sans réponse. Le message du panic peut reprendre des données d'OPNsense : il n'est que journalisé.
use std::{
    any::Any,
    future::Future,
    panic::AssertUnwindSafe,
    pin::Pin,
    task::{Context, Poll},
};

use rmcp::model::CallToolResult;

use crate::app::ServiceError;

/// Futur qui rend un panic de `inner` en `Err(message du panic)`.
pub struct CatchUnwind<F> {
    inner: Pin<Box<F>>,
}

/// Enveloppe `fut` : un panic pendant l'un de ses `poll` termine le futur en `Err` (le panic ne remonte pas).
pub fn catch_unwind<F: Future>(fut: F) -> CatchUnwind<F> {
    CatchUnwind { inner: Box::pin(fut) }
}

impl<F: Future> Future for CatchUnwind<F> {
    type Output = Result<F::Output, String>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let inner = self.inner.as_mut();
        match std::panic::catch_unwind(AssertUnwindSafe(|| inner.poll(cx))) {
            Ok(Poll::Ready(v)) => Poll::Ready(Ok(v)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(payload) => Poll::Ready(Err(panic_message(payload.as_ref()))),
        }
    }
}

/// Texte d'un panic (`panic!("…")` ou `expect`), pour le journal seulement.
pub fn panic_message(payload: &(dyn Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic sans message".into())
}

/// Réponse à un appel d'outil interrompu par un panic : `code: interrupted`, et `indeterminate` pour un outil qui
/// écrit (une écriture a pu avoir lieu) ; jamais le message du panic, journalisé ici.
pub fn interrupted(tool: &str, panic: &str, read_only: bool) -> CallToolResult {
    tracing::error!(tool, panic, "panic pendant un appel d'outil : erreur générique renvoyée au client");
    let err = ServiceError::Interrupted;
    CallToolResult::structured_error(if read_only { err.to_read_json() } else { err.to_json() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_panic_becomes_an_error_and_a_result_passes_through() {
        assert_eq!(catch_unwind(async { 7 }).await, Ok(7));
        let err = catch_unwind(async {
            tokio::task::yield_now().await;
            panic!("panne simulée {}", 42)
        })
        .await;
        assert_eq!(err, Err::<(), _>("panne simulée 42".into()));
        let err = catch_unwind(async { std::panic::panic_any(3_u8) }).await;
        assert_eq!(err, Err::<(), _>("panic sans message".into()));
    }

    #[test]
    fn the_reply_is_generic_and_flags_writes_as_indeterminate() {
        let write = interrupted("delete", "secret dans le panic", false);
        assert_eq!(write.is_error, Some(true));
        let v = write.structured_content.clone().unwrap_or_default();
        assert_eq!(
            (v["code"].clone(), v["indeterminate"].clone()),
            (serde_json::json!("interrupted"), serde_json::json!(true))
        );
        let read = interrupted("search", "secret dans le panic", true);
        let r = read.structured_content.clone().unwrap_or_default();
        assert_eq!(r["code"], "interrupted");
        assert!(r.get("indeterminate").is_none(), "{r}");
        for out in [write, read] {
            let text = serde_json::to_string(&out).unwrap_or_default();
            assert!(!text.contains("secret dans le panic"), "{text}");
        }
    }
}
