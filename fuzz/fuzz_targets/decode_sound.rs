// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
#![no_main]
use libfuzzer_sys::fuzz_target;
use methalox_spiritgraph::{fsk, lock, stream, wav};

fuzz_target!(|data: &[u8]| {
    if let Ok(x) = wav::read(data) {
        if let Ok(s) = fsk::demodulate(&x, stream::Kind::Sound) {
            if let Ok(d) = stream::decode(stream::Kind::Sound, &s) {
                let _ = lock::decode_sound_items(&d.payload);
            }
        }
    }
    let _ = lock::decode_sound_items(data);
});

// יְהֹוָה יִרְאֶה
