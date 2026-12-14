// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Terminal input (hidden prompts) and the clipboard.
//!
//! No extra dependencies: echo is switched off with `stty`, the clipboard
//! is reached through the platform tools (`pbcopy`/`pbpaste` on macOS,
//! `wl-copy`/`wl-paste` or `xclip` on Linux). Secrets are passed to those
//! tools on stdin, never as arguments (which other users could see in the
//! process list).

use std::fs::File;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use pr_client::SecretString;

/// Reads one line from stdin without the line end. `None` at end of input.
pub fn read_line(prompt: &str) -> io::Result<Option<String>> {
    if !prompt.is_empty() {
        eprint!("{prompt}");
        io::stderr().flush()?;
    }
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line)? == 0 {
        return Ok(None);
    }
    trim_newline(&mut line);
    Ok(Some(line))
}

fn trim_newline(line: &mut String) {
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
}

/// Switches terminal echo on or off (only when stdin is a terminal).
fn set_echo(on: bool) {
    if let Ok(tty) = File::open("/dev/tty") {
        let _ = Command::new("stty")
            .arg(if on { "echo" } else { "-echo" })
            .stdin(tty)
            .status();
    }
}

/// Reads a secret without echo. From a pipe (scripts, tests) it reads one
/// plain line. The value goes straight into a [`SecretString`], which wipes
/// it on drop.
pub fn read_secret(prompt: &str) -> io::Result<SecretString> {
    let tty = io::stdin().is_terminal();
    eprint!("{prompt}");
    io::stderr().flush()?;
    if tty {
        set_echo(false);
    }
    let mut line = String::new();
    let result = io::stdin().lock().read_line(&mut line);
    if tty {
        set_echo(true);
        eprintln!();
    }
    let read = result?;
    trim_newline(&mut line);
    let secret = SecretString::from(line);
    if read == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no input"));
    }
    Ok(secret)
}

/// Reads a new secret twice (only on a terminal) and checks both agree.
pub fn read_new_secret(prompt: &str, again: &str) -> io::Result<SecretString> {
    let first = read_secret(prompt)?;
    if io::stdin().is_terminal() {
        let second = read_secret(again)?;
        if first.expose() != second.expose() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the two entries do not match",
            ));
        }
    }
    Ok(first)
}

/// Asks a yes/no question; `default` on an empty answer or end of input.
pub fn confirm(question: &str, default: bool) -> io::Result<bool> {
    let hint = if default { "[Y/n]" } else { "[y/N]" };
    match read_line(&format!("{question} {hint} "))? {
        Some(answer) => {
            let answer = answer.trim().to_ascii_lowercase();
            Ok(match answer.as_str() {
                "" => default,
                "y" | "yes" | "j" | "ja" => true,
                _ => false,
            })
        }
        None => Ok(default),
    }
}

/// The copy and paste commands of this platform.
fn clipboard_tools() -> Option<(Vec<&'static str>, Vec<&'static str>)> {
    let have = |tool: &str| {
        Command::new("sh")
            .args(["-c", "command -v \"$0\" >/dev/null 2>&1", tool])
            .status()
            .is_ok_and(|s| s.success())
    };
    if cfg!(target_os = "macos") {
        return Some((vec!["pbcopy"], vec!["pbpaste"]));
    }
    if std::env::var_os("WAYLAND_DISPLAY").is_some() && have("wl-copy") {
        return Some((vec!["wl-copy"], vec!["wl-paste", "--no-newline"]));
    }
    if have("xclip") {
        return Some((
            vec!["xclip", "-selection", "clipboard"],
            vec!["xclip", "-selection", "clipboard", "-o"],
        ));
    }
    None
}

fn write_clipboard(copy: &[&str], value: &str) -> io::Result<()> {
    let (cmd, args) = copy
        .split_first()
        .ok_or_else(|| io::Error::other("no clipboard tool"))?;
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(value.as_bytes())?;
    }
    let status = child.wait()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("the clipboard tool failed"))
    }
}

fn read_clipboard(paste: &[&str]) -> io::Result<SecretString> {
    let (cmd, args) = paste
        .split_first()
        .ok_or_else(|| io::Error::other("no clipboard tool"))?;
    let out = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    Ok(SecretString::from(
        String::from_utf8(out.stdout).unwrap_or_default(),
    ))
}

/// Copies `value` to the clipboard and starts a detached helper (this
/// binary, `__clear-clipboard`) that clears it after `secs` seconds if it
/// still holds the value. The helper gets the value on stdin.
pub fn copy_with_timeout(value: &SecretString, secs: u64) -> io::Result<()> {
    let (copy, _) = clipboard_tools()
        .ok_or_else(|| io::Error::other("no clipboard tool found (pbcopy, wl-copy or xclip)"))?;
    write_clipboard(&copy, value.expose())?;
    let exe = std::env::current_exe()?;
    let mut child = Command::new(exe)
        .args(["__clear-clipboard", &secs.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(value.expose().as_bytes())?;
    }
    // Not waited for: the helper outlives this process.
    Ok(())
}

/// The helper's side of [`copy_with_timeout`].
pub fn clear_clipboard_later(secs: u64) -> io::Result<()> {
    let mut raw = String::new();
    io::stdin().read_to_string(&mut raw)?;
    let value = SecretString::from(raw);
    std::thread::sleep(Duration::from_secs(secs));
    let Some((copy, paste)) = clipboard_tools() else {
        return Ok(());
    };
    let current = read_clipboard(&paste)?;
    if current.expose() == value.expose() {
        write_clipboard(&copy, "")?;
    }
    Ok(())
}

/// Splits a shell line into words: whitespace separates, single and double
/// quotes group, backslash escapes the next character.
pub fn split_words(line: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), '\\') | (None, '\\') => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
                in_word = true;
            }
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                in_word = true;
            }
            (None, c) if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            (None, c) => {
                cur.push(c);
                in_word = true;
            }
        }
    }
    if quote.is_some() {
        return Err("unterminated quote".to_owned());
    }
    if in_word {
        words.push(cur);
    }
    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::split_words;

    #[test]
    fn splits_quoted_words() {
        assert_eq!(
            split_words(r#"add "My Bank" --url 'https://a b' x\ y"#).ok(),
            Some(vec![
                "add".to_owned(),
                "My Bank".to_owned(),
                "--url".to_owned(),
                "https://a b".to_owned(),
                "x y".to_owned()
            ])
        );
        assert!(split_words("\"open").is_err());
    }
}
