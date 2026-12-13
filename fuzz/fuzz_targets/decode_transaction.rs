// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
#![no_main]
//! cargo-fuzz target: decode_transaction

use libfuzzer_sys::fuzz_target;
use methalox_types::Transaction;

fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = bincode::deserialize::<Transaction>(data) {
        let enc = bincode::serialize(&tx).expect("re-encode");
        let again: Transaction = bincode::deserialize(&enc).expect("decode own encoding");
        assert_eq!(
            bincode::serialize(&again).unwrap(),
            enc,
            "encoding is not canonical"
        );
        // Stateless verification must reject or accept, never panic.
        let _ = methalox_crypto::verify_tx_stateless(&tx);
        let _ = methalox_crypto::tx_signing_bytes(methalox_types::CHAIN_ID, &tx);
    }
});

// יְהֹוָה יִרְאֶה
