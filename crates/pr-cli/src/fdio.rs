// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Standard input and output without the buffers of `std` (ADR 0831). Those
//! live as long as the process and keep what went through them last: the
//! session agent held the master password that way, the shell a password that
//! was shown, also after the lock.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::sync::{Mutex, OnceLock, PoisonError};

use zeroize::{Zeroize, Zeroizing};

/// An own handle to a standard stream.
fn own(slot: &'static OnceLock<File>, fd: impl AsFd) -> io::Result<&'static File> {
    if let Some(f) = slot.get() {
        return Ok(f);
    }
    let file = File::from(fd.as_fd().try_clone_to_owned()?);
    Ok(slot.get_or_init(|| file))
}

/// Standard input. Nothing is read ahead, so what a prompt does not take is
/// there for the next one, and for a program started from here.
pub struct Input;

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        static IN: OnceLock<File> = OnceLock::new();
        own(&IN, io::stdin())?.read(buf)
    }
}

/// Adds `more` to `buf`. A buffer that is too small is wiped, not only freed.
fn push(buf: &mut Vec<u8>, more: &[u8]) {
    let len = buf.len() + more.len();
    if len > buf.capacity() {
        let mut new = Vec::with_capacity(len.next_power_of_two().max(256));
        new.extend_from_slice(buf);
        std::mem::replace(buf, new).zeroize();
    }
    buf.extend_from_slice(more);
}

/// A buffer in memory that is wiped, also when it grows.
#[derive(Default)]
pub struct Buffer(Zeroizing<Vec<u8>>);

impl std::ops::Deref for Buffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Write for Buffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        push(&mut self.0, buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One line without its end; `None` at the end of the input.
pub fn line(input: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut line = Zeroizing::new(Vec::new());
    let mut byte = Zeroizing::new([0u8; 1]);
    let mut any = false;
    loop {
        match input.read(&mut *byte) {
            Ok(0) => break,
            Ok(_) => any = true,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        if byte[0] == b'\n' {
            break;
        }
        push(&mut line, &*byte);
    }
    while line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(any.then_some(line))
}

/// Everything up to the end of the input.
pub fn rest(input: &mut impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut all = Zeroizing::new(Vec::new());
    let mut part = Zeroizing::new([0u8; 1024]);
    loop {
        match input.read(&mut *part) {
            Ok(0) => return Ok(all),
            Ok(n) => push(&mut all, part.get(..n).unwrap_or_default()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// The text of what was read.
pub fn text(bytes: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the input is not valid UTF-8"))
}

/// What waits for the end of its line. One buffer for the whole process, so
/// that `println!` and the output of a command keep their order.
static WAITING: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// Standard output, line by line like `std`'s. What was written is wiped.
/// The first failure that is not a closed pipe is kept for
/// [`crate::output::finish`] (ADR 0825).
pub struct Output;

fn write_out(waiting: &mut Vec<u8>) -> io::Result<()> {
    static OUT: OnceLock<File> = OnceLock::new();
    if waiting.is_empty() {
        return Ok(());
    }
    let r = own(&OUT, io::stdout()).and_then(|mut out| out.write_all(waiting));
    // Wipes the whole capacity and empties it, also if nobody took it.
    waiting.zeroize();
    crate::output::keep(r)
}

impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut waiting = WAITING.lock().unwrap_or_else(PoisonError::into_inner);
        push(&mut waiting, buf);
        if buf.contains(&b'\n') {
            write_out(&mut waiting)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        write_out(&mut WAITING.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, reason = "tests")]
mod tests {
    use std::process::{Command, Stdio};

    use super::*;

    #[test]
    fn lines_as_scripts_send_them() {
        let mut input: &[u8] = b"one\r\n\ntwo words\nlast";
        let mut next = || {
            let l = line(&mut input).unwrap();
            l.map(|l| text(&l).unwrap().to_owned())
        };
        assert_eq!(next().as_deref(), Some("one"));
        assert_eq!(next().as_deref(), Some(""));
        assert_eq!(next().as_deref(), Some("two words"));
        assert_eq!(next().as_deref(), Some("last"));
        assert_eq!(next(), None);
        assert!(text(b"\xff").is_err());
        let long = vec![b'x'; 5000];
        assert_eq!(*rest(&mut long.as_slice()).unwrap(), long);
        assert_eq!(*line(&mut long.as_slice()).unwrap().unwrap(), long);
    }

    /// The secrets of the test below, made here so that only what was read
    /// or written has them in one piece.
    fn secret(n: u8) -> Zeroizing<Vec<u8>> {
        Zeroizing::new((0..24).map(|i| b'a' + (i * 7 + n * 5) % 26).collect())
    }

    /// How often `what` lies in the writable memory of this process.
    fn in_memory(what: &[u8]) -> usize {
        use std::io::{Seek as _, SeekFrom};
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let mut mem = File::open("/proc/self/mem").unwrap();
        // `what` itself and the buffer of the search do not count.
        let mut part = Zeroizing::new(vec![0u8; 1 << 16]);
        let own = [
            what.as_ptr() as u64..what.as_ptr() as u64 + 1,
            part.as_ptr() as u64..part.as_ptr() as u64 + (1 << 16),
        ];
        let mut n = 0;
        for l in maps.lines().filter(|l| l.contains(" rw")) {
            let (from, to) = l.split(' ').next().unwrap().split_once('-').unwrap();
            let end = u64::from_str_radix(to, 16).unwrap();
            let mut at = u64::from_str_radix(from, 16).unwrap();
            while at < end {
                part.fill(0);
                mem.seek(SeekFrom::Start(at)).unwrap();
                // Some mappings cannot be read.
                let len = usize::try_from(end - at).unwrap().min(1 << 16);
                let len = mem.read(&mut part[..len]).unwrap_or(0);
                let found = (at..).zip(part[..len].windows(what.len()));
                n += found
                    .filter(|(a, w)| *w == what && !own.iter().any(|o| o.contains(a)))
                    .count();
                // The parts overlap, so nothing is cut in two.
                at += (1 << 16) - 64;
            }
        }
        n
    }

    /// Reads two passwords and shows one, as the shell does, then looks for
    /// them in its own memory. Runs in a process of its own, see below.
    #[test]
    #[ignore = "started by nothing_stays_in_memory"]
    fn child() {
        let first = crate::term::read_secret("").unwrap();
        assert_eq!(first.expose().as_bytes(), &**secret(1));
        drop(first);
        let second = crate::term::read_line("").unwrap().unwrap();
        assert_eq!(second, "second line");
        let shown = crate::term::read_secret("").unwrap();
        writeln!(Output, "value: {}", shown.expose()).unwrap();
        // The control: the search does find what is there.
        assert!(in_memory(&secret(2)) > 0, "the search finds nothing");
        drop(shown);
        assert_eq!(in_memory(&secret(1)), 0, "the password that was read");
        assert_eq!(in_memory(&secret(2)), 0, "the password that was shown");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nothing_stays_in_memory() {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "fdio::tests::child", "--ignored", "--nocapture"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = [&**secret(1), b"\nsecond line\n", &**secret(2), b"\n"].concat();
        child.stdin.take().unwrap().write_all(&input).unwrap();
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            out.status.success(),
            "{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let shown = secret(2);
        assert!(text.contains(&format!("value: {}\n", String::from_utf8_lossy(&shown))));
    }
}
