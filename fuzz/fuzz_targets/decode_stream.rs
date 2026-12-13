// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
#![no_main]
use libfuzzer_sys::fuzz_target;
use methalox_spiritgraph::{rs, stream};

fuzz_target!(|data: &[u8]| {
    let _ = stream::decode(stream::Kind::Sound, data);
    let _ = stream::parse_frame(data);
    if data.len() > 33 && data.len() <= 255 {
        if let Some((d, _)) = rs::decode(data, 32) {
            let p = rs::encode(&d, 32);
            assert!(rs::decode(&[d, p].concat(), 32).is_some());
        }
    }
});

// יְהֹוָה יִרְאֶה
