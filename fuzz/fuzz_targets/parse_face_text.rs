// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
#![no_main]
use libfuzzer_sys::fuzz_target;
use methalox_spiritgraph::display::{parse_text_voices, verify_voices, FaceState};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Some(v) = parse_text_voices(s) {
            let _ = verify_voices(&[0u8; 32], FaceState::Crowned, &v);
        }
    }
});

// יְהֹוָה יִרְאֶה
