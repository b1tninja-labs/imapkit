use core::fmt;

use mailkit_core::LineError;

/// Which limit of [`Limits`](crate::Limits) was exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Oversize {
    /// One literal.
    Literal,
    /// One whole command or response, literals included.
    Total,
    /// The number of values or literals in one command or response.
    Nodes,
    /// The nesting of parenthesized lists.
    Depth,
}

/// Why received octets were refused. It carries none of them, since they may hold a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Line framing failed.
    Line(LineError),
    /// A limit was exceeded.
    TooLarge(Oversize),
    /// The octets are not the grammar; the text names what was expected.
    Syntax(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Line(e) => e.fmt(f),
            Self::TooLarge(what) => write!(f, "limit exceeded: {what:?}"),
            Self::Syntax(what) => write!(f, "syntax error: {what}"),
        }
    }
}

impl core::error::Error for Error {}

impl From<LineError> for Error {
    fn from(e: LineError) -> Self {
        Self::Line(e)
    }
}
