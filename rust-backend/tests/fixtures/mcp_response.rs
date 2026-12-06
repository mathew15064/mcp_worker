/// decode_response
///
/// @description Decode the fixture's one terminal JSON-RPC event, preserving
/// transport assertions. HTTP-level failures use JSON.
pub fn decode_response(content_type: &str, bytes: &[u8]) -> serde_json::Value {

    if content_type.starts_with("text/event-stream") {
        let text = std::str::from_utf8(bytes).expect("UTF-8 SSE");
        let mut data = String::new();
        let mut messages = Vec::new();
        for line in text.split_terminator('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() {
                if !data.is_empty() {
                    messages.push(serde_json::from_str::<serde_json::Value>(&data).expect("SSE JSON event"));
                    data.clear();
                }
            } else if let Some(value) = line.strip_prefix("data:") {
                data.push_str(value.strip_prefix(' ').unwrap_or(value));
                data.push('\n');
            }
        }
        assert!(data.is_empty(),"incomplete terminal event");
        assert_eq!(messages.len(),1,"one terminal event, no invented progress");
        let message = messages.pop().expect("terminal event");
        assert_eq!(message["jsonrpc"],"2.0");
        assert!(message.get("id").is_some());
        return message;
    }

    serde_json::from_slice(bytes).expect("JSON response")
}
