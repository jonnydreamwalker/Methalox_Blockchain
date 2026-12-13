// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
#![no_main]
//! cargo-fuzz target: decode_sync_message

use libfuzzer_sys::fuzz_target;
use methalox_types::SyncMessage;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = bincode::deserialize::<SyncMessage>(data) {
        let enc = bincode::serialize(&msg).expect("re-encode");
        let again: SyncMessage = bincode::deserialize(&enc).expect("decode own encoding");
        assert_eq!(
            bincode::serialize(&again).unwrap(),
            enc,
            "encoding is not canonical"
        );
    }
});

// יְהֹוָה יִרְאֶה
