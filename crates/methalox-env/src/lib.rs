// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Clock and randomness, injectable so tests are repeatable.
//!
//! Production never installs an override, so now_secs() is exactly the v13.5.1 system clock read
//! and InjectedRng is exactly OsRng. A test installs a Clock or Entropy for the current thread
//! with with_clock / with_entropy; the previous setting is restored afterwards, also on panic.
//!
//! Not injectable (randomness drawn inside the libraries): ML-DSA-44 signing and key generation
//! (pqcrypto), ML-KEM-768 key generation and encapsulation (ml-kem), and the bulletproofs range
//! proof transcript RNG.

use rand::rngs::{OsRng, StdRng};
use rand::{CryptoRng, RngCore, SeedableRng};
use std::cell::RefCell;
use std::time::{SystemTime, UNIX_EPOCH};

/// Source of wall-clock time in whole seconds since the Unix epoch.
pub trait Clock {
    fn now_secs(&self) -> u64;
}

/// Source of random bytes.
pub trait Entropy {
    fn fill_bytes(&mut self, dest: &mut [u8]);
}

/// The production clock (same read as v13.5.1).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_secs()
    }
}

/// A clock stopped at a fixed second (tests).
#[derive(Clone, Copy, Debug)]
pub struct FixedClock(pub u64);

impl Clock for FixedClock {
    fn now_secs(&self) -> u64 {
        self.0
    }
}

/// Deterministic randomness from a 64-bit seed (tests).
pub struct SeededEntropy(StdRng);

impl SeededEntropy {
    pub fn new(seed: u64) -> Self {
        SeededEntropy(StdRng::seed_from_u64(seed))
    }
}

impl Entropy for SeededEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest);
    }
}

thread_local! {
    static CLOCK: RefCell<Option<Box<dyn Clock>>> = const { RefCell::new(None) };
    static ENTROPY: RefCell<Option<Box<dyn Entropy>>> = const { RefCell::new(None) };
}

/// Current time: the thread's injected clock, else the system clock.
pub fn now_secs() -> u64 {
    CLOCK.with(|c| match c.borrow().as_ref() {
        Some(clock) => clock.now_secs(),
        None => SystemClock.now_secs(),
    })
}

struct Restore<T: 'static>(
    &'static std::thread::LocalKey<RefCell<Option<T>>>,
    Option<T>,
);

impl<T: 'static> Drop for Restore<T> {
    fn drop(&mut self) {
        let prev = self.1.take();
        self.0.with(|slot| *slot.borrow_mut() = prev);
    }
}

/// Run f with clock injected for the current thread.
pub fn with_clock<R>(clock: impl Clock + 'static, f: impl FnOnce() -> R) -> R {
    let prev = CLOCK.with(|c| c.borrow_mut().replace(Box::new(clock)));
    let _restore = Restore(&CLOCK, prev);
    f()
}

/// Run f with entropy injected for the current thread (InjectedRng draws from it).
pub fn with_entropy<R>(entropy: impl Entropy + 'static, f: impl FnOnce() -> R) -> R {
    let prev = ENTROPY.with(|e| e.borrow_mut().replace(Box::new(entropy)));
    let _restore = Restore(&ENTROPY, prev);
    f()
}

/// Drop-in for OsRng: OsRng unless the thread has injected entropy.
#[derive(Clone, Copy, Debug, Default)]
pub struct InjectedRng;

impl InjectedRng {
    fn injected(dest: &mut [u8]) -> bool {
        ENTROPY.with(|e| match e.borrow_mut().as_mut() {
            Some(entropy) => {
                entropy.fill_bytes(dest);
                true
            }
            None => false,
        })
    }
}

impl RngCore for InjectedRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        if Self::injected(&mut b) {
            u32::from_le_bytes(b)
        } else {
            OsRng.next_u32()
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        if Self::injected(&mut b) {
            u64::from_le_bytes(b)
        } else {
            OsRng.next_u64()
        }
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if !Self::injected(dest) {
            OsRng.fill_bytes(dest);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        if Self::injected(dest) {
            Ok(())
        } else {
            OsRng.try_fill_bytes(dest)
        }
    }
}

/// OsRng is a CSPRNG; an injected source is for tests only.
impl CryptoRng for InjectedRng {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_clock_is_used_and_restored() {
        let before = now_secs();
        assert_eq!(
            with_clock(FixedClock(1_700_000_123), now_secs),
            1_700_000_123
        );
        let after = now_secs();
        assert!(after >= before && after > 1_700_000_123);
    }

    #[test]
    fn seeded_entropy_is_repeatable_and_restored() {
        let draw = || {
            let mut b = [0u8; 32];
            InjectedRng.fill_bytes(&mut b);
            (b, InjectedRng.next_u64())
        };
        let a = with_entropy(SeededEntropy::new(7), draw);
        let b = with_entropy(SeededEntropy::new(7), draw);
        assert_eq!(a, b);
        let c = with_entropy(SeededEntropy::new(8), draw);
        assert_ne!(a, c);
        let os1 = draw();
        let os2 = draw();
        assert_ne!(os1, os2);
    }

    #[test]
    fn restore_on_panic() {
        let r = std::panic::catch_unwind(|| with_clock(FixedClock(5), || panic!("boom")));
        assert!(r.is_err());
        assert_ne!(now_secs(), 5);
    }
}

// יְהֹוָה יִרְאֶה
