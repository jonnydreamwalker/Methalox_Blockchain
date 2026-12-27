// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
#![no_main]
//! cargo-fuzz target: decode_bft_net (methalox-net BFT network codec)

use libfuzzer_sys::fuzz_target;
use methalox_net::bft_codec::{decode_bft_message, encode_bft_message};

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = decode_bft_message(data) {
        let enc = encode_bft_message(&msg).expect("re-encode accepted frame");
        assert_eq!(enc, data, "accepted BFT frame is not canonical");
        let again = decode_bft_message(&enc).expect("decode own encoding");
        assert_eq!(encode_bft_message(&again).unwrap(), enc);
    }
});
// יְהֹוָה יִרְאֶה
