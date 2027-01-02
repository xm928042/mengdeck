//! Local HTTP/HTTPS traffic capture proxy, MITM root CA, system proxy control,
//! declarative request/response breakpoints, and SQLite WAL capture store.

pub mod app_resolver;
pub mod breakpoints;
pub mod capture_store;
pub mod manager;
pub mod mihomo;
pub mod mitm_ca;
pub mod proto_decode;
pub mod proxy_server;
pub mod replay;
pub mod rewrite;
pub mod sys_proxy;
pub mod types;
pub mod ws_frames;

/// Maximum allowed length (in bytes) for user-supplied capture regular expressions.
pub const MAX_CAPTURE_REGEX_LEN: usize = 2048;
/// Maximum compiled regex NFA size limit (1 MiB).
pub const MAX_CAPTURE_REGEX_SIZE_LIMIT: usize = 1 << 20;
/// Maximum compiled regex lazy DFA cache size limit (1 MiB).
pub const MAX_CAPTURE_REGEX_DFA_SIZE_LIMIT: usize = 1 << 20;

/// Compiles a user-supplied regular expression with strict length and memory bounds
/// to prevent regex-bomb OOM and excessive CPU usage.
pub(crate) fn compile_bounded_regex(pattern: &str) -> Result<regex::Regex, String> {
    if pattern.len() > MAX_CAPTURE_REGEX_LEN {
        return Err(format!(
            "regex pattern exceeds maximum length of {MAX_CAPTURE_REGEX_LEN} bytes (got {})",
            pattern.len()
        ));
    }
    regex::RegexBuilder::new(pattern)
        .size_limit(MAX_CAPTURE_REGEX_SIZE_LIMIT)
        .dfa_size_limit(MAX_CAPTURE_REGEX_DFA_SIZE_LIMIT)
        .build()
        .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn bounded_regex_rejects_overlong_and_bloated_patterns() {
        let too_long = "a".repeat(MAX_CAPTURE_REGEX_LEN + 1);
        let err = compile_bounded_regex(&too_long).expect_err("overlong regex must be rejected");
        assert!(err.contains("maximum length"), "unexpected error: {err}");

        let bloated = "([a-z0-9]{1000}){200}".to_string();
        let bloated_err =
            compile_bounded_regex(&bloated).expect_err("bloated NFA regex must exceed size_limit");
        assert!(
            bloated_err.contains("size limit") || bloated_err.contains("too big"),
            "unexpected bloated regex error: {bloated_err}"
        );
    }

    #[test]
    fn bounded_regex_runs_redos_candidate_in_linear_time() {
        let re = compile_bounded_regex("(a+)+b").expect("compile bounded regex");
        let input = "a".repeat(40);
        let start = Instant::now();
        assert!(!re.is_match(&input));
        assert!(
            start.elapsed().as_millis() < 100,
            "regex evaluation took too long: {:?}",
            start.elapsed()
        );
    }
}
