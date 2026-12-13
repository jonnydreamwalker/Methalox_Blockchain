// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! The seven lamps (founder decision O2). Methalox is not a lamp: it is the spirit that walks
//! among them. DECIDED (Dec 13 2026): Methalox sings as the 8th voice (near 880 Hz) in every state
//! that carries a Methalox stamp (SEALED, awaiting crown, CROWNED, WITNESSED), and the golden apex
//! lights only at CROWNED.

/// One lamp; the number is the voice number k and the share number x.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lamp {
    /// Lamp 1: Bitcoin.
    Btc = 1,
    /// Lamp 2: Ethereum.
    Eth = 2,
    /// Lamp 3: XRP Ledger.
    Xrp = 3,
    /// Lamp 4: NEAR.
    Near = 4,
    /// Lamp 5: Hedera (HBAR).
    Hbar = 5,
    /// Lamp 6: Algorand (ALGO).
    Algo = 6,
    /// Lamp 7: IOTA.
    Iota = 7,
}

pub const ALL_LAMPS: [Lamp; 7] = [
    Lamp::Btc,
    Lamp::Eth,
    Lamp::Xrp,
    Lamp::Near,
    Lamp::Hbar,
    Lamp::Algo,
    Lamp::Iota,
];

impl Lamp {
    pub fn number(self) -> u8 {
        self as u8
    }
    pub fn from_number(n: u8) -> Option<Lamp> {
        ALL_LAMPS.get((n as usize).wrapping_sub(1)).copied()
    }
    pub fn name(self) -> &'static str {
        ["BTC", "ETH", "XRP", "NEAR", "HBAR", "ALGO", "IOTA"][self as usize - 1]
    }
}

// יְהֹוָה יִרְאֶה
