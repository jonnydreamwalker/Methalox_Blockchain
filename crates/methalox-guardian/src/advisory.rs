// בָּרוּךְ שֵׁם יֵשׁוּעַ הַמָּשִׁיחַ
//! Advice-only output wrapper.
//!
//! Every result the hound produces is an [\`Advisory\`]. An \`Advisory\` can be read, copied and
//! logged; it carries no capability. Nothing in this crate accepts an \`Advisory\` and turns it
//! into a state change, and this crate cannot reach the ledger at all (see the manifest test in
//! tests/hound.rs). Protocol action on evidence (jail, freeze, slash) belongs to the chain's
//! published rule in methalox-bft, applied by nodes, never by the Guardian.

/// A read-only piece of Guardian advice. `Advisory` deliberately implements no conversion into
/// any action type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advisory<T> {
    inner: T,
}

impl<T> Advisory<T> {
    pub(crate) fn new(inner: T) -> Self {
        Advisory { inner }
    }

    /// Read the advice.
    pub fn get(&self) -> &T {
        &self.inner
    }

    /// Take the advice out, for display or logging.
    pub fn into_inner(self) -> T {
        self.inner
    }

    /// Always true: marks that this output is advice, never protocol authority.
    pub const fn is_advisory_only(&self) -> bool {
        true
    }
}
// יְהֹוָה יִרְאֶה
