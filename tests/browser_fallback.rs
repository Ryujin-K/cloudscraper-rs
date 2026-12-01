//! Integration test for the headless-browser fallback wiring.
//!
//! Verifies the end-to-end orchestration without a real browser: a mock
//! [`BrowserChallengeSolver`] stands in for headless Chrome, and a tiny local
//! HTTP server serves an interactive Cloudflare challenge (`chl_page`) on the
//! first request and either a clear page or the same challenge on the retry.
//! The tests assert the fallback runs once per request and that the caller gets
//! the retried response, the browser-rendered page, or a precise error.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use async_trait::async_trait;
use cloudscraper_rs::{
    BrowserChallengeSolver, BrowserSolveError, BrowserSolveOutcome, BrowserSolveRequest,
    CloudScraper, CloudScraperError, SolvedCookie,
};
use http::Method;
use url::Url;

/// Trimmed modern managed challenge (orchestrate/chl_page/v1, no form).
const CHALLENGE_BODY: &str = r#"<!DOCTYPE html><html><head><title>Just a moment...</title></head>
<body><script>window._cf_chl_opt = {cvId:'3',cType:'managed'};
var a=document.createElement('script');
a.src='/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1?ray=abc';</script></body></html>"#;

const CLEAR_BODY: &str = "<html><body>cleared content</body></html>";

const BROWSER_BODY: &str = "<html><head><title>Story</title></head><body>rendered by the browser\
<script src='/cdn-cgi/challenge-platform/scripts/jsd/main.js'></script></body></html>";

/// What the mock browser does when asked to solve.
#[derive(Clone, Copy)]
enum MockBehavior {
    /// Clear the challenge, returning `html` as the rendered page.
    Clear { html: &'static str },
    /// Fail as if the challenge never cleared.
    Timeout,
}

/// Mock browser solver: records invocations and returns a cf_clearance cookie.
struct MockBrowserSolver {
    calls: Arc<AtomicUsize>,
    behavior: MockBehavior,
}

impl MockBrowserSolver {
    fn new(behavior: MockBehavior) -> (Arc<Self>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let solver = Arc::new(Self {
            calls: calls.clone(),
            behavior,
        });
        (solver, calls)
    }
}

#[async_trait]
impl BrowserChallengeSolver for MockBrowserSolver {
    async fn solve(
        &self,
        request: BrowserSolveRequest<'_>,
    ) -> Result<BrowserSolveOutcome, BrowserSolveError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let html = match self.behavior {
            MockBehavior::Clear { html } => html,
            MockBehavior::Timeout => return Err(BrowserSolveError::Timeout),
        };
        let host = request.url.host_str().unwrap_or("localhost").to_string();
        Ok(BrowserSolveOutcome {
            cookies: vec![SolvedCookie {
                name: "cf_clearance".into(),
                value: "mock-token".into(),
                domain: host,
                path: "/".into(),
                secure: false,
            }],
            final_url: request.url.clone(),
            html: html.to_string(),
            user_agent: request.user_agent.map(str::to_owned),
        })
    }
}

/// How the local server answers requests after the first one.
#[derive(Clone, Copy, PartialEq)]
enum ServerMode {
    /// Challenge once, then serve the clear page (clearance accepted).
    ChallengeOnce,
    /// Challenge every request (clearance rejected, e.g. TLS fingerprint).
    AlwaysChallenge,
}

fn build_scraper(solver: Option<Arc<MockBrowserSolver>>) -> CloudScraper {
    let mut builder = CloudScraper::builder().disable_adaptive_timing(); // fast and deterministic
    if let Some(solver) = solver {
        builder = builder.with_browser_solver(solver);
    }
    builder.build().expect("scraper builds")
}

/// Serves a Cloudflare challenge first, then (depending on `mode`) a clear 200
/// page or the same challenge again. Each response closes its connection so
/// request boundaries are unambiguous.
fn spawn_challenge_server(mode: ServerMode) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    thread::spawn(move || {
        for (served, stream) in listener.incoming().enumerate() {
            let Ok(mut stream) = stream else { break };
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf); // consume request headers; content ignored

            let response = if served == 0 || mode == ServerMode::AlwaysChallenge {
                format!(
                    "HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    CHALLENGE_BODY.len(),
                    CHALLENGE_BODY
                )
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    CLEAR_BODY.len(),
                    CLEAR_BODY
                )
            };
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });

    format!("http://{addr}/")
}

#[tokio::test]
async fn browser_fallback_clears_challenge_and_retries() {
    let (solver, calls) = MockBrowserSolver::new(MockBehavior::Clear { html: "" });
    let url = spawn_challenge_server(ServerMode::ChallengeOnce);
    let scraper = build_scraper(Some(solver));

    let response = scraper
        .get(&url)
        .await
        .expect("request should succeed after the browser fallback retries it");

    assert_eq!(response.status(), 200, "retry should return the clear page");
    assert!(
        !response.is_browser_rendered(),
        "accepted clearance should return the real HTTP response"
    );
    let body = response.text().await.expect("utf-8 body");
    assert!(
        body.contains("cleared content"),
        "expected the cleared page, got: {body}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "browser fallback should be invoked exactly once"
    );
}

#[tokio::test]
async fn rejected_clearance_returns_browser_rendered_page_for_get() {
    // Issues #2/#3: the browser clears the challenge, but Cloudflare keeps
    // challenging the HTTP client. GET falls back to the rendered page.
    let (solver, calls) = MockBrowserSolver::new(MockBehavior::Clear { html: BROWSER_BODY });
    let url = spawn_challenge_server(ServerMode::AlwaysChallenge);
    let scraper = build_scraper(Some(solver));

    let response = scraper
        .get(&url)
        .await
        .expect("GET should fall back to the browser-rendered page");

    assert!(response.is_browser_rendered());
    assert_eq!(response.status(), 200);
    assert_eq!(response.url().as_str(), url);
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
    let body = response.text().await.expect("utf-8 body");
    assert!(body.contains("rendered by the browser"), "got: {body}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the browser must not be relaunched after it already cleared the challenge"
    );
}

#[tokio::test]
async fn rejected_clearance_errors_for_non_get() {
    let (solver, calls) = MockBrowserSolver::new(MockBehavior::Clear { html: BROWSER_BODY });
    let url = spawn_challenge_server(ServerMode::AlwaysChallenge);
    let scraper = build_scraper(Some(solver));

    let err = scraper
        .request(
            Method::POST,
            Url::parse(&url).unwrap(),
            Some(b"a=1".to_vec()),
        )
        .await
        .expect_err("POST cannot be replayed through the rendered page");

    assert!(
        matches!(err, CloudScraperError::BrowserClearanceRejected(_)),
        "got: {err:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn rejected_clearance_errors_when_browser_page_is_still_a_challenge() {
    // A solver that reports cookies but never got past the interstitial must
    // not hand the challenge page back as if it were content.
    let (solver, _calls) = MockBrowserSolver::new(MockBehavior::Clear {
        html: CHALLENGE_BODY,
    });
    let url = spawn_challenge_server(ServerMode::AlwaysChallenge);
    let scraper = build_scraper(Some(solver));

    let err = scraper
        .get(&url)
        .await
        .expect_err("challenge page is not content");
    assert!(
        matches!(err, CloudScraperError::BrowserClearanceRejected(_)),
        "got: {err:?}"
    );
}

#[tokio::test]
async fn browser_failure_reports_the_real_cause() {
    // Previously this surfaced as Unsupported(MissingDependency("browser_fallback")),
    // which wrongly suggested the browser feature was missing.
    let (solver, calls) = MockBrowserSolver::new(MockBehavior::Timeout);
    let url = spawn_challenge_server(ServerMode::AlwaysChallenge);
    let scraper = build_scraper(Some(solver));

    let err = scraper.get(&url).await.expect_err("browser timed out");

    assert!(
        matches!(
            err,
            CloudScraperError::BrowserFallback(BrowserSolveError::Timeout)
        ),
        "got: {err:?}"
    );
    assert!(err.to_string().contains("browser fallback failed"), "{err}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "no relaunch after a failure"
    );
}

#[tokio::test]
async fn interactive_challenge_without_solver_is_unsupported() {
    // Same challenge, but no browser solver configured: the caller gets a clear
    // Unsupported error instead of a silent 403.
    let url = spawn_challenge_server(ServerMode::ChallengeOnce);
    let scraper = build_scraper(None);

    let err = scraper
        .get(&url)
        .await
        .expect_err("interactive challenge without a browser solver should error");

    assert!(
        err.to_string().contains("browser_fallback"),
        "error should point at the missing browser fallback, got: {err}"
    );
}
