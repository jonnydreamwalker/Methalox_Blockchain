// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
#![no_main]
//! cargo-fuzz target: decode_account_key

use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if let Ok(key) = methalox_crypto::AccountKey::decode(data) {
        // A decoded key re-encodes to exactly the input (lengths are exact, no trailing bytes).
        assert_eq!(key.encode(), data, "account key encoding is not canonical");
        let _ = key.address();
    }
    // Raw ML-DSA verification of arbitrary bytes must never panic.
    if data.len() >= 1312 {
        let (pk, rest) = data.split_at(1312);
        let _ = methalox_crypto::verify_mldsa44(pk, b"fuzz", rest);
    }
});

// יְהֹוָה יִרְאֶה
