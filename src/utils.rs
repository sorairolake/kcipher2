// SPDX-FileCopyrightText: 2026 Shun Sakai
//
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Utilities for the [KCipher-2] stream cipher.
//!
//! [KCipher-2]: https://en.wikipedia.org/wiki/KCipher-2

use crate::consts;

/// The operation mode.
#[derive(Clone, Copy)]
pub enum Mode {
    /// The operation is used for initialization.
    Init,

    /// The operation is used for generating secure key streams.
    Normal,
}

/// A non-linear function as defined in [RFC 7008 Section 2.4.1].
///
/// [RFC 7008 Section 2.4.1]: https://datatracker.ietf.org/doc/html/rfc7008#section-2.4.1
pub const fn nlf(a: u32, b: u32, c: u32, d: u32) -> u32 {
    a.wrapping_add(b) ^ c ^ d
}

/// A substitution function as defined in [RFC 7008 Section 2.4.2].
///
/// [RFC 7008 Section 2.4.2]: https://datatracker.ietf.org/doc/html/rfc7008#section-2.4.2
pub const fn sub_k2(input: u32) -> u32 {
    let w = input.to_be_bytes();

    // TODO: use `u8::widen()` when stable.
    //
    // - <https://github.com/rust-lang/rust/issues/154330>
    consts::T_0[w[3] as usize]
        ^ consts::T_1[w[2] as usize]
        ^ consts::T_2[w[1] as usize]
        ^ consts::T_3[w[0] as usize]
}
