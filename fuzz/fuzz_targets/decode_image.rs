// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
#![no_main]
use libfuzzer_sys::fuzz_target;
use methalox_spiritgraph::{grid, png, stream};

fuzz_target!(|data: &[u8]| {
    if let Ok(img) = png::read(data) {
        if let Ok(s) = grid::read(&img, stream::Kind::Image) {
            let _ = stream::decode(stream::Kind::Image, &s);
        }
    }
});

// יְהֹוָה יִרְאֶה
