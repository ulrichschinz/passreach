// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Output that survives a closed pipe (ADR 0825).
//!
//! The `print!` family of the standard library panics if its output is
//! gone, and a panic ends a release build with an abort in the middle of the
//! command. The four macros here take its place in the whole crate.
//! They and all results of commands use one writer, [`crate::fdio::Output`],
//! which also wipes what it has written (ADR 0831):
//!
//! - standard error: a message that cannot be written is dropped;
//! - standard output: the command goes on. A reader that has gone
//!   (`passreach ls | head`) wanted no more, which is no error. Any other
//!   failure, such as a full disk, is kept, and [`finish`] reports it, so
//!   that a cut file never comes with status 0.

use std::io::{self, Write};
use std::sync::OnceLock;

/// The first failure of standard output that is not a closed pipe.
static FAILED: OnceLock<String> = OnceLock::new();

/// Notes a failure of standard output for [`finish`]. The writer itself is
/// [`crate::fdio::Output`].
pub fn keep<T>(r: io::Result<T>) -> io::Result<T> {
    if let Err(e) = &r
        && !matches!(
            e.kind(),
            io::ErrorKind::BrokenPipe | io::ErrorKind::Interrupted
        )
    {
        let _ = FAILED.set(e.to_string());
    }
    r
}

/// Writes out what is buffered; an error if some of the output was lost
/// although somebody still wanted it.
pub fn finish() -> Result<(), String> {
    let _ = crate::fdio::Output.flush();
    match FAILED.get() {
        Some(e) => Err(format!(
            "the command was carried out, but its output is not complete: {e}"
        )),
        None => Ok(()),
    }
}

macro_rules! print {
    ($($arg:tt)*) => {{
        let _ = ::std::io::Write::write_fmt(&mut $crate::fdio::Output, format_args!($($arg)*));
    }};
}

macro_rules! println {
    ($($arg:tt)*) => {{
        let _ = ::std::io::Write::write_fmt(
            &mut $crate::fdio::Output,
            format_args!("{}\n", format_args!($($arg)*)),
        );
    }};
}

macro_rules! eprint {
    ($($arg:tt)*) => {{
        let _ = ::std::io::Write::write_fmt(&mut ::std::io::stderr(), format_args!($($arg)*));
    }};
}

macro_rules! eprintln {
    () => {
        eprint!("\n")
    };
    ($($arg:tt)*) => {{
        let _ = ::std::io::Write::write_fmt(
            &mut ::std::io::stderr(),
            format_args!("{}\n", format_args!($($arg)*)),
        );
    }};
}
