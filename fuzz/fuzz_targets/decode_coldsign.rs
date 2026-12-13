// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
#![no_main]
//! cargo-fuzz target: decode_coldsign
//!
//! The cold-signing parsers (request, response, signing bytes, transport frames) must reject or
//! accept, never panic; whatever they accept must re-encode to exactly the input (canonical).

use libfuzzer_sys::fuzz_target;
use methalox_coldsign::{
    parse_signing_bytes, Frame, Reassembler, SigningRequest, SigningResponse, MAX_MESSAGE_BYTES,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = SigningRequest::parse(data) {
        assert_eq!(req.encode(), data, "request encoding is not canonical");
    }
    if let Ok(resp) = SigningResponse::parse(data) {
        assert_eq!(resp.encode(), data, "response encoding is not canonical");
    }
    if let Ok(frame) = Frame::parse(data) {
        assert_eq!(frame.encode(), data, "frame encoding is not canonical");
    }
    let _ = parse_signing_bytes(data);

    // Treat the input as a stream of frames: split it at every byte that equals the frame magic's
    // first byte, so the corpus can find multi-frame inputs, and feed them to one reassembler.
    let mut reassembler = Reassembler::new(MAX_MESSAGE_BYTES);
    for chunk in data.split(|b| *b == b'M').take(64) {
        let _ = reassembler.push(chunk);
    }
});

// יְהֹוָה יִרְאֶה
