// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Writes sample files so Jonny can hear and see them: per lamp a WAV and a PNG, the public face
//! (chord.wav, shape.png, face.txt) and, after a full opening with demo keys, the revealed face
//! (revealed_face.png, revealed_sound.wav). DEMO ONLY: every key here comes from a fixed seed and
//! is printed nowhere; never use them for anything real.
//!
//! Usage: spiritgraph-samples [OUT_DIR]   (default: ./spiritgraph-samples)

use methalox_crypto::scroll::{
    open_scroll, simulated_ceremony, ScrollBinding, Witness, WitnessHalf, WitnessKemSecret,
};
use methalox_env::{with_entropy, SeededEntropy};
use methalox_spiritgraph::display::{self, CheckOutcome, FaceState};
use methalox_spiritgraph::lamps::ALL_LAMPS;
use methalox_spiritgraph::lock::{make_lamp_files, read_lamp_files, RecordPublic};
use methalox_spiritgraph::{face, png, sg_hash, wav};
use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "spiritgraph-samples".into());
    std::fs::create_dir_all(&out)?;
    let w = |name: &str, b: &[u8]| std::fs::write(format!("{out}/{name}"), b);
    with_entropy(
        SeededEntropy::new(20_261_213),
        || -> Result<(), Box<dyn std::error::Error>> {
            let binding = ScrollBinding {
                record_id: sg_hash("demo-record-id", &[]),
                record_hash: sg_hash("demo-record-hash", &[]),
                position: 1,
                session: [7u8; 16],
            };
            let (pieces, commitments) = simulated_ceremony(&binding);
            let (enoch_sk, enoch_key) = WitnessKemSecret::generate();
            let (elijah_sk, elijah_key) = WitnessKemSecret::generate();
            let (he, hl) = (
                WitnessHalf::generate(Witness::Enoch),
                WitnessHalf::generate(Witness::Elijah),
            );
            let record = RecordPublic {
                enoch_commitment: he.commitment(&binding),
                elijah_commitment: hl.commitment(&binding),
                binding: binding.clone(),
                commitments: commitments.clone(),
                enoch_key,
                elijah_key,
            };
            let mut opened = Vec::new();
            for (lamp, piece) in ALL_LAMPS.iter().zip(&pieces) {
                let t = Instant::now();
                let f = make_lamp_files(&record, piece)?;
                let made = t.elapsed();
                w(&format!("{}_sound.wav", lamp.name()), &f.wav)?;
                w(&format!("{}_image.png", lamp.name()), &f.png)?;
                let t = Instant::now();
                opened.push(read_lamp_files(
                    &record,
                    Witness::Enoch,
                    &enoch_sk,
                    *lamp,
                    &f.wav,
                    &f.png,
                )?);
                let _ =
                    read_lamp_files(&record, Witness::Elijah, &elijah_sk, *lamp, &f.wav, &f.png)?;
                let img = png::read(&f.png)?;
                println!(
                "{:<4} sound {:>6} bytes {:>5} ms | image {:>6} bytes {}x{} px | make {:?} read(both witnesses) {:?}",
                lamp.name(),
                f.wav.len(),
                wav::read(&f.wav)?.len() / 16,
                f.png.len(),
                img.width,
                img.height,
                made,
                t.elapsed()
            );
            }
            let reveal = open_scroll(
                &binding,
                &opened,
                &commitments,
                &he.reveal(),
                &hl.reveal(),
                &record.enoch_commitment,
                &record.elijah_commitment,
            )?;
            let seeds = methalox_crypto::scroll::verify_opening(
                &reveal,
                &commitments,
                &record.enoch_commitment,
                &record.elijah_commitment,
            )?;
            let fimg = png::write(&face::render(&seeds));
            let fp = face::verify_revealed_face(&fimg, &record, &reveal)?;
            w("revealed_face.png", &fimg)?;
            w(
                "revealed_sound.wav",
                &wav::write(&face::sound(&seeds, 16000 * 3)),
            )?;
            for (name, state, checks) in [
                (
                    "sealed",
                    FaceState::Sealed,
                    vec![CheckOutcome::Passed, CheckOutcome::Pending],
                ),
                (
                    "awaiting_crown",
                    FaceState::AwaitingCrown,
                    vec![CheckOutcome::Passed, CheckOutcome::Pending],
                ),
                ("crowned", FaceState::Crowned, vec![CheckOutcome::Passed]),
                (
                    "witnessed",
                    FaceState::Witnessed,
                    vec![CheckOutcome::Passed],
                ),
                ("building", FaceState::Building, vec![CheckOutcome::Pending]),
                (
                    "failed_check",
                    FaceState::Sealed,
                    vec![CheckOutcome::Failed("demo: lamp 3 signature failed")],
                ),
            ] {
                let fc = display::face(&binding.record_hash, state, &checks);
                w(
                    &format!("chord_{name}.wav"),
                    &wav::write(&display::render_chord(&fc, 16000 * 3)),
                )?;
                w(
                    &format!("shape_{name}.png"),
                    &png::write(&display::shape_image(&fc.shape)),
                )?;
                w(&format!("face_{name}.txt"), display::text(&fc).as_bytes())?;
            }
            println!(
                "scroll opened with 7 lamps and both halves; revealed face fingerprint {}",
                hex::encode(fp)
            );
            println!("wrote samples to {out}/ (DEMO keys from a fixed seed)");
            Ok(())
        },
    )
}

// יְהֹוָה יִרְאֶה
