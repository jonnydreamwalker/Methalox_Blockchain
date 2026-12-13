// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
#![no_main]
//! cargo-fuzz target: decode_block

use libfuzzer_sys::fuzz_target;
use methalox_types::Block;

fuzz_target!(|data: &[u8]| {
    if let Ok(block) = bincode::deserialize::<Block>(data) {
        let enc = bincode::serialize(&block).expect("re-encode");
        let again: Block = bincode::deserialize(&enc).expect("decode own encoding");
        assert_eq!(
            bincode::serialize(&again).unwrap(),
            enc,
            "encoding is not canonical"
        );
        for tx in &block.transactions {
            let _ = methalox_crypto::verify_tx_stateless(tx);
        }
    }
});

// יְהֹוָה יִרְאֶה
