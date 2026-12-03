/// Map a client path onto the OpenCode Go origin.
///
/// pi-ai concatenates `baseURL + path` (it does not resolve the URL). dsh is
/// pointed at `http://127.0.0.1:<port>` with no `/v1` suffix so that both of
/// these stay intact:
///
/// * OpenAI posts `/chat/completions` and `/responses` → `{origin}/v1/...`
/// * Anthropic posts `/v1/messages` → `{origin}/v1/messages` (not `/v1/v1`)
pub fn map_upstream(origin: &str, path_and_query: &str) -> String {
    let origin = origin.trim_end_matches('/');
    let pq = if path_and_query.is_empty() {
        "/"
    } else if path_and_query.starts_with('/') {
        path_and_query
    } else {
        return format!("{origin}/v1/{path_and_query}");
    };
    if pq == "/v1" || pq.starts_with("/v1/") || pq.starts_with("/v1?") {
        format!("{origin}{pq}")
    } else {
        format!("{origin}/v1{pq}")
    }
}

#[cfg(test)]
mod tests {
    use super::map_upstream;

    #[test]
    fn v1_prefix_is_not_doubled() {
        let origin = "https://opencode.ai/inference/go";
        assert_eq!(
            map_upstream(origin, "/v1/chat/completions"),
            "https://opencode.ai/inference/go/v1/chat/completions"
        );
        assert_eq!(
            map_upstream(origin, "/v1/responses"),
            "https://opencode.ai/inference/go/v1/responses"
        );
        assert_eq!(
            map_upstream("https://opencode.ai/inference/go/", "/v1/messages"),
            "https://opencode.ai/inference/go/v1/messages"
        );
    }

    #[test]
    fn openai_and_anthropic_paths_share_one_origin() {
        let origin = "https://opencode.ai/inference/go";
        assert_eq!(
            map_upstream(origin, "/chat/completions"),
            "https://opencode.ai/inference/go/v1/chat/completions"
        );
        assert_eq!(
            map_upstream(origin, "/responses?x=1"),
            "https://opencode.ai/inference/go/v1/responses?x=1"
        );
        assert_eq!(
            map_upstream(origin, "/v1/messages"),
            "https://opencode.ai/inference/go/v1/messages"
        );
        assert_eq!(
            map_upstream(origin, "/v1/chat/completions"),
            "https://opencode.ai/inference/go/v1/chat/completions"
        );
        assert_eq!(
            map_upstream(origin, "/models"),
            "https://opencode.ai/inference/go/v1/models"
        );
    }
}
