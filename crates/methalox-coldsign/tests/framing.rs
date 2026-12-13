// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Framing tests: chunking and reassembly with checksums and sequence numbers; loss, reorder,
//! duplication and corruption; format limits for QR, USB and NFC profiles; a golden vector.

mod common;

use common::Rng;
use methalox_coldsign::*;

fn message(len: usize) -> Vec<u8> {
    let mut rng = Rng(0xC0FF_EE00_1234_5678);
    (0..len).map(|_| rng.next() as u8).collect()
}

const PROFILES: [FrameProfile; 3] = [
    FrameProfile::QR,
    FrameProfile::NFC_SHORT_APDU,
    FrameProfile::USB_HID,
];

fn feed(r: &mut Reassembler, frames: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut done = None;
    for f in frames {
        if let Progress::Complete(m) = r.push(f).unwrap() {
            assert!(done.is_none(), "completed twice");
            done = Some(m);
        }
    }
    done
}

#[test]
fn crc32_matches_the_standard_check_value() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
}

#[test]
fn profile_sizes_come_from_constants() {
    assert_eq!(FrameProfile::QR.max_frame_bytes(), FRAME_BYTES_QR);
    assert_eq!(FrameProfile::NFC_SHORT_APDU.max_frame_bytes(), 255);
    assert_eq!(FrameProfile::USB_HID.max_frame_bytes(), 64);
    assert_eq!(
        FrameProfile::USB_HID.payload_capacity(),
        64 - FRAME_OVERHEAD_BYTES
    );
    assert_eq!(FRAME_HEADER_BYTES + FRAME_CRC_BYTES, FRAME_OVERHEAD_BYTES);
    assert!(FrameProfile::new(FRAME_OVERHEAD_BYTES).is_err());
    assert!(FrameProfile::new(FRAME_OVERHEAD_BYTES + 1).is_ok());
    assert!(FrameProfile::new(MAX_FRAME_BYTES).is_ok());
    assert!(FrameProfile::new(MAX_FRAME_BYTES + 1).is_err());
}

#[test]
fn every_profile_round_trips_the_largest_messages_in_order() {
    for profile in PROFILES {
        for len in [
            1,
            2,
            profile.payload_capacity(),
            profile.payload_capacity() + 1,
            RESPONSE_DUAL_BYTES,
            MAX_MESSAGE_BYTES,
        ] {
            let msg = message(len);
            let frames = split_message(profile, 77, &msg).unwrap();
            assert!(frames.iter().all(|f| f.len() <= profile.max_frame_bytes()));
            assert!(frames[..frames.len() - 1]
                .iter()
                .all(|f| f.len() == profile.max_frame_bytes()));
            let mut r = Reassembler::new(MAX_MESSAGE_BYTES);
            assert_eq!(
                feed(&mut r, &frames),
                Some(msg),
                "profile {profile:?} len {len}"
            );
            assert!(r.is_idle());
        }
    }
}

#[test]
fn frames_arriving_in_any_order_reassemble() {
    let msg = message(5000);
    let frames = split_message(FrameProfile::QR, 1, &msg).unwrap();
    let mut reversed = frames.clone();
    reversed.reverse();
    let mut r = Reassembler::new(MAX_MESSAGE_BYTES);
    assert_eq!(feed(&mut r, &reversed), Some(msg.clone()));

    let mut rng = Rng(42);
    for _ in 0..20 {
        let mut shuffled = frames.clone();
        for i in (1..shuffled.len()).rev() {
            shuffled.swap(i, rng.below(i + 1));
        }
        assert_eq!(feed(&mut r, &shuffled), Some(msg.clone()));
    }
}

#[test]
fn a_lost_frame_is_reported_and_a_resend_completes() {
    let msg = message(3000);
    let frames = split_message(FrameProfile::NFC_SHORT_APDU, 9, &msg).unwrap();
    let lost = 4usize;
    let mut r = Reassembler::new(MAX_MESSAGE_BYTES);
    for (i, f) in frames.iter().enumerate() {
        if i != lost {
            assert!(
                matches!(r.push(f).unwrap(), Progress::Incomplete { .. }) || i == frames.len() - 1
            );
        }
    }
    assert_eq!(r.missing(), vec![lost as u16]);
    assert_eq!(
        r.incomplete_error(),
        FramingError::Incomplete {
            missing: vec![lost as u16]
        }
    );
    assert_eq!(r.push(&frames[lost]).unwrap(), Progress::Complete(msg));
    assert!(r.missing().is_empty());
}

#[test]
fn a_corrupted_frame_is_rejected_changes_nothing_and_a_clean_resend_works() {
    let msg = message(2000);
    let frames = split_message(FrameProfile::USB_HID, 5, &msg).unwrap();
    let mut r = Reassembler::new(MAX_MESSAGE_BYTES);
    r.push(&frames[0]).unwrap();
    // every single-bit flip in a frame is caught by the checksum or the strict header checks
    for i in 0..frames[1].len() {
        for bit in 0..8 {
            let mut bad = frames[1].clone();
            bad[i] ^= 1 << bit;
            assert!(
                r.push(&bad).is_err(),
                "flip of byte {i} bit {bit} was accepted"
            );
        }
    }
    assert_eq!(
        r.missing().len(),
        frames.len() - 1,
        "rejected frames left no trace"
    );
    assert_eq!(feed(&mut r, &frames[1..]), Some(msg));
}

#[test]
fn truncated_and_extended_frames_are_rejected() {
    let frames = split_message(FrameProfile::QR, 5, &message(100)).unwrap();
    let f = &frames[0];
    for n in 0..f.len() {
        assert!(Frame::parse(&f[..n]).is_err(), "prefix {n}");
    }
    let mut longer = f.clone();
    longer.push(0);
    assert!(Frame::parse(&longer).is_err());
}

fn frame_with(seq: u16, total: u16, id: u32, payload: &[u8]) -> Vec<u8> {
    Frame {
        message_id: id,
        seq,
        total,
        payload: payload.to_vec(),
    }
    .encode()
}

#[test]
fn duplicates_are_tolerated_only_when_identical() {
    let a = frame_with(0, 2, 1, b"aaaa");
    let b = frame_with(1, 2, 1, b"bbbb");
    let mut r = Reassembler::new(100);
    assert_eq!(
        r.push(&a).unwrap(),
        Progress::Incomplete {
            received: 1,
            total: 2
        }
    );
    assert_eq!(
        r.push(&a).unwrap(),
        Progress::Incomplete {
            received: 1,
            total: 2
        }
    );
    let conflicting = frame_with(0, 2, 1, b"evil");
    assert_eq!(
        r.push(&conflicting),
        Err(FramingError::ConflictingDuplicate { seq: 0 })
    );
    assert_eq!(
        r.push(&b).unwrap(),
        Progress::Complete(b"aaaabbbb".to_vec())
    );
}

#[test]
fn frames_of_another_message_or_total_are_rejected() {
    let mut r = Reassembler::new(100);
    r.push(&frame_with(0, 3, 1, b"x")).unwrap();
    assert_eq!(
        r.push(&frame_with(1, 3, 2, b"y")),
        Err(FramingError::MessageIdMismatch {
            expected: 1,
            got: 2
        })
    );
    assert_eq!(
        r.push(&frame_with(1, 4, 1, b"y")),
        Err(FramingError::TotalMismatch {
            expected: 3,
            got: 4
        })
    );
    r.reset();
    assert!(r.is_idle());
    assert!(r.push(&frame_with(0, 1, 2, b"z")).is_ok());
}

#[test]
fn structurally_invalid_frames_are_rejected_even_with_a_good_checksum() {
    fn reseal(mut body: Vec<u8>) -> Vec<u8> {
        let crc = crc32(&body);
        body.extend_from_slice(&crc.to_be_bytes());
        body
    }
    let good = frame_with(0, 1, 7, b"hello");
    let body = good[..good.len() - FRAME_CRC_BYTES].to_vec();
    let with = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = body.clone();
        f(&mut b);
        Frame::parse(&reseal(b))
    };
    assert_eq!(with(&|b| b[0] = b'X'), Err(FramingError::BadMagic));
    assert_eq!(
        with(&|b| b[2] = 2),
        Err(FramingError::UnsupportedVersion(2))
    );
    assert_eq!(with(&|b| b[12] = 9), Err(FramingError::BadLength));
    assert_eq!(
        with(&|b| b[8] = 1),
        Err(FramingError::InvalidSequence { seq: 1, total: 1 })
    );
    assert_eq!(
        with(&|b| b[10] = 0),
        Err(FramingError::InvalidSequence { seq: 0, total: 0 })
    );
    assert!(matches!(
        with(&|b| {
            b[9] = 0xFF;
            b[10] = 0xFF
        }),
        Err(FramingError::InvalidSequence { .. })
    ));
}

#[test]
fn message_and_frame_limits_are_enforced() {
    assert_eq!(
        split_message(FrameProfile::QR, 1, &[]),
        Err(FramingError::EmptyMessage)
    );
    assert!(matches!(
        split_message(FrameProfile::QR, 1, &message(MAX_MESSAGE_BYTES + 1)),
        Err(FramingError::MessageTooLarge { .. })
    ));
    // a 1-byte payload per frame would need more frames than a message may span
    let tiny = FrameProfile::new(FRAME_OVERHEAD_BYTES + 1).unwrap();
    assert!(matches!(
        split_message(tiny, 1, &message(MAX_MESSAGE_BYTES)),
        Err(FramingError::TooManyFrames { .. })
    ));
    assert_eq!(
        split_message(tiny, 1, &message(MAX_FRAMES_PER_MESSAGE))
            .unwrap()
            .len(),
        MAX_FRAMES_PER_MESSAGE
    );

    // a receiver with a smaller limit stops a message that would exceed it, and recovers
    let frames = split_message(FrameProfile::QR, 3, &message(4000)).unwrap();
    let mut r = Reassembler::new(1000);
    let mut failed = false;
    for f in &frames {
        if let Err(e) = r.push(f) {
            assert!(matches!(e, FramingError::MessageTooLarge { max: 1000, .. }));
            failed = true;
            break;
        }
    }
    assert!(failed);
    assert!(
        r.is_idle(),
        "an oversize message is dropped so the next one starts clean"
    );
}

#[test]
fn frame_encoding_golden_vector() {
    let frames = split_message(
        FrameProfile::new(FRAME_OVERHEAD_BYTES + 4).unwrap(),
        0x0102_0304,
        b"METHALOX!",
    )
    .unwrap();
    let hexes: Vec<String> = frames.iter().map(hex::encode).collect();
    assert_eq!(
        hexes,
        vec![
            "4d4601010203040000000300044d4554480580a486".to_string(),
            "4d460101020304000100030004414c4f58e37def0c".to_string(),
            "4d46010102030400020003000121d386ee4c".to_string(),
        ]
    );
}

#[test]
fn reassembler_never_panics_on_mutated_and_random_frames() {
    let frames = split_message(FrameProfile::QR, 8, &message(3000)).unwrap();
    let mut rng = Rng(0xDEAD_BEEF_0BAD_F00D);
    let mut r = Reassembler::new(MAX_MESSAGE_BYTES);
    for _ in 0..5000 {
        let mut f = frames[rng.below(frames.len())].clone();
        match rng.below(3) {
            0 => {
                let i = rng.below(f.len());
                f[i] ^= 1 << rng.below(8);
            }
            1 => f.truncate(rng.below(f.len())),
            _ => {
                let n = rng.below(40);
                f = (0..n).map(|_| rng.next() as u8).collect();
            }
        }
        let _ = r.push(&f);
        if rng.below(50) == 0 {
            r.reset();
        }
    }
}

// יְהֹוָה יִרְאֶה
