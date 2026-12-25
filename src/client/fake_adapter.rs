//! An adapter that a test plays itself, over pipes in memory.

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream, duplex};

use super::{DapClient, DapClientConfig};
use crate::framing::{
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_HEADER_BYTES, DapWireMessage, read_dap_frame,
    write_dap_frame,
};

pub(crate) struct FakeAdapter {
    input: BufReader<DuplexStream>,
    output: DuplexStream,
}

impl FakeAdapter {
    /// The adapter and its client. `input_buffer` is how much the client can write before the
    /// adapter reads.
    pub(crate) fn connect(input_buffer: usize, config: DapClientConfig) -> (Self, DapClient) {
        let (client_writer, input) = duplex(input_buffer);
        let (output, client_reader) = duplex(64 * 1024);
        let adapter = Self {
            input: BufReader::new(input),
            output,
        };
        let client = DapClient::over_streams(client_writer, client_reader, config);
        (adapter, client)
    }

    /// Close the input. The output stays open as long as the returned value.
    pub(super) fn close_input(self) -> DuplexStream {
        self.output
    }

    /// Wait until a part of a request has arrived.
    pub(super) async fn wait_for_input(&mut self) {
        let part = self.input.fill_buf().await.expect("the pipe is open");
        assert!(!part.is_empty(), "the pipe was closed");
    }

    /// Read the next wire message (request or response) written by the client.
    pub(super) async fn next_message(&mut self) -> Option<DapWireMessage> {
        read_dap_frame(
            &mut self.input,
            DEFAULT_MAX_HEADER_BYTES,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .ok()
        .flatten()
    }

    /// The next request: its number, command and arguments. `None` if the client closed the pipe,
    /// also in the middle of a frame.
    pub(crate) async fn next_request(&mut self) -> Option<(u64, String, Value)> {
        match self.next_message().await {
            Some(DapWireMessage::Request {
                seq,
                command,
                arguments,
            }) => Some((seq, command, arguments.unwrap_or_default())),
            _ => None,
        }
    }

    pub(crate) async fn send(&mut self, message: &DapWireMessage) {
        write_dap_frame(&mut self.output, message, DEFAULT_MAX_FRAME_BYTES)
            .await
            .expect("the client reads");
    }

    pub(crate) async fn send_event(&mut self, event: &str, body: Value) {
        self.send(&DapWireMessage::Event {
            seq: 0,
            event: event.to_owned(),
            body: Some(body),
        })
        .await;
    }

    /// Answer the next request, which must be `expected`. Returns its arguments.
    pub(crate) async fn answer(&mut self, expected: &str, answer: Result<Value, &str>) -> Value {
        let (request_seq, command, arguments) = self.next_request().await.expect("a request");
        assert_eq!(command, expected);
        self.send(&DapWireMessage::Response {
            seq: 0,
            request_seq,
            success: answer.is_ok(),
            command,
            message: answer.as_ref().err().map(|&message| message.to_owned()),
            body: answer.ok(),
        })
        .await;
        arguments
    }
}
