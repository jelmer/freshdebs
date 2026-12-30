//! Trying again after errors that can go away by themselves.

use crate::{Error, TIMEOUT};
use reqwest::StatusCode;
use std::future::Future;
use std::time::Duration;
use upstream_ontologist::{HTTPJSONError, ProviderError};

const ATTEMPTS: u32 = 5;

/// How long to wait after the first time that it fails; this doubles every time.
const DELAY: Duration = Duration::from_secs(5);

fn is_temporary_status(status: StatusCode) -> bool {
    status.is_server_error()
        || matches!(
            status,
            StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
        )
}

fn is_temporary_http(error: &reqwest::Error) -> bool {
    if let Some(status) = error.status() {
        return is_temporary_status(status);
    }
    let is_invalid_json =
        std::error::Error::source(error).is_some_and(|source| source.is::<serde_json::Error>());
    !(is_invalid_json || error.is_builder() || error.is_redirect())
}

/// Whether something can work the next time.
fn is_temporary(error: &Error) -> bool {
    match error {
        Error::Http(e) => is_temporary_http(e),
        // These have the error type of another version of reqwest.
        Error::Osv(osv::client::ApiError::RequestFailed(e))
        | Error::CratesIo(crates_io_api::Error::Http(e)) => {
            e.status().is_none_or(is_temporary_status)
        }
        Error::Metadata(ProviderError::HttpJsonError(e)) => match &**e {
            HTTPJSONError::HTTPError(e) => is_temporary_http(e),
            HTTPJSONError::Timeout(_) => true,
            HTTPJSONError::Error { status, .. } => {
                StatusCode::from_u16(*status).is_ok_and(is_temporary_status)
            }
        },
        // Git only has messages for people about what went wrong.
        Error::Git { .. } | Error::RateLimited(_) | Error::TimedOut(_) => true,
        _ => false,
    }
}

/// Wait for a client that doesn't have a timeout of its own.
pub async fn with_timeout<T, E: Into<Error>>(
    server: &str,
    request: impl Future<Output = Result<T, E>>,
) -> Result<T, Error> {
    match tokio::time::timeout(TIMEOUT, request).await {
        Ok(result) => result.map_err(Into::into),
        Err(_) => Err(Error::TimedOut(server.to_string())),
    }
}

/// Do something, a few times if necessary. `what` is for in the log.
pub async fn retry<T, F, Fut>(what: &str, action: F) -> Result<T, Error>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<T, Error>>,
{
    let mut delay = DELAY;
    for _ in 1..ATTEMPTS {
        match action().await {
            Err(e) if is_temporary(&e) => log::warn!("{what}: {e}; trying again"),
            result => return result.inspect_err(|e| log::error!("{what}: {e}")),
        }
        tokio::time::sleep(delay).await;
        delay *= 2;
    }
    action()
        .await
        .inspect_err(|e| log::error!("{what}: {e}; giving up"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, Router};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Number of attempts for something that works at the given one, and whether it did.
    async fn attempts(works_at: u32, error: fn() -> Error) -> (u32, bool) {
        let count = AtomicU32::new(0);
        let result = retry("foo", || async {
            if count.fetch_add(1, Ordering::Relaxed) + 1 < works_at {
                return Err(error());
            }
            Ok(())
        })
        .await;
        (count.into_inner(), result.is_ok())
    }

    #[tokio::test(start_paused = true)]
    async fn test_retry() {
        let temporary = || Error::RateLimited("foo".to_string());
        assert_eq!((1, true), attempts(1, temporary).await);
        assert_eq!((ATTEMPTS, true), attempts(ATTEMPTS, temporary).await);
        assert_eq!((ATTEMPTS, false), attempts(ATTEMPTS + 1, temporary).await);
        let permanent = || Error::parse("version", "broken");
        assert_eq!((1, false), attempts(2, permanent).await);
    }

    #[tokio::test(start_paused = true)]
    async fn test_with_timeout() {
        assert_eq!(
            1,
            with_timeout("foo", async { Ok::<_, Error>(1) })
                .await
                .unwrap()
        );
        let never = std::future::pending::<Result<(), Error>>();
        let error = with_timeout("foo", never).await.unwrap_err();
        assert_eq!("no answer from foo in time", error.to_string());
    }

    #[tokio::test]
    async fn test_is_temporary_http() {
        let app = Router::new()
            .route("/invalid", get(|| async { "<html>" }))
            .route("/broken", get(|| async { StatusCode::BAD_GATEWAY }))
            .route("/busy", get(|| async { StatusCode::TOO_MANY_REQUESTS }))
            .route("/forbidden", get(|| async { StatusCode::FORBIDDEN }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let fetch = |path: &str| {
            let url = format!("http://{address}/{path}");
            async move {
                let response = reqwest::get(url).await?.error_for_status()?;
                response.json::<serde_json::Value>().await
            }
        };
        for (path, expected) in [
            ("invalid", false),
            ("forbidden", false),
            ("broken", true),
            ("busy", true),
        ] {
            let error = fetch(path).await.unwrap_err();
            assert_eq!(expected, is_temporary_http(&error), "{path}: {error}");
        }
        server.abort();
        // Wait until nothing listens there anymore.
        assert!(server.await.unwrap_err().is_cancelled());
        assert!(is_temporary_http(&fetch("invalid").await.unwrap_err()));
    }
}
