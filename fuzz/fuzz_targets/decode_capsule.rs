// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = methalox_crypto::scroll::decode_capsule(data) {
        assert_eq!(v.lamp, v.share);
    }
});

// יְהֹוָה יִרְאֶה
