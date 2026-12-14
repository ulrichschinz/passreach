// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A small line editor for `passreach shell`: history (up/down, in memory
//! only, never written to disk), Tab completion and fuzzy matching.
//!
//! No extra dependencies: raw mode is switched with `stty` on `/dev/tty`.
//! When stdin is not a terminal the shell reads plain lines instead.

use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::process::Command;

/// Most lines kept in the history.
const HISTORY_MAX: usize = 200;

/// Editor state for one line plus the session history.
#[derive(Debug, Default)]
pub struct Editor {
    /// Entered lines, oldest first. Lines with `--show`, secrets typed as
    /// arguments, or a leading space are not kept.
    pub history: Vec<String>,
    buf: Vec<char>,
    cursor: usize,
    /// Position while browsing the history (`None`: the new line).
    hist_pos: Option<usize>,
    draft: Vec<char>,
}

/// What a key did.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Continue,
    Done(String),
    Eof,
    Cancel,
}

/// A decoded key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Backspace,
    Tab,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    CtrlC,
    CtrlD,
    CtrlU,
    CtrlW,
}

impl Editor {
    pub fn line(&self) -> String {
        self.buf.iter().collect()
    }

    fn set(&mut self, chars: Vec<char>) {
        self.cursor = chars.len();
        self.buf = chars;
    }

    /// Adds `line` to the history unless it should not be remembered.
    pub fn remember(&mut self, line: &str) {
        let t = line.trim();
        if t.is_empty() || line.starts_with(' ') || self.history.last().is_some_and(|l| l == t) {
            return;
        }
        // Commands that may carry secret values as arguments stay out.
        let first = t.split_whitespace().next().unwrap_or_default();
        if t.contains("--show") || matches!(first, "run") {
            return;
        }
        self.history.push(t.to_owned());
        if self.history.len() > HISTORY_MAX {
            self.history.remove(0);
        }
    }

    /// Applies one key. `complete` returns candidates for the word before
    /// the cursor (given the words before it).
    pub fn key(&mut self, key: Key, complete: &dyn Fn(&[String], &str) -> Vec<String>) -> Step {
        match key {
            Key::Char(c) => {
                self.buf.insert(self.cursor, c);
                self.cursor += 1;
            }
            Key::Enter => {
                let line = self.line();
                self.reset();
                return Step::Done(line);
            }
            Key::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                self.buf.remove(self.cursor);
            }
            Key::Backspace => {}
            Key::Left => self.cursor = self.cursor.saturating_sub(1),
            Key::Right => self.cursor = (self.cursor + 1).min(self.buf.len()),
            Key::Home => self.cursor = 0,
            Key::End => self.cursor = self.buf.len(),
            Key::CtrlU => {
                self.buf.drain(..self.cursor);
                self.cursor = 0;
            }
            Key::CtrlW => {
                let mut start = self.cursor;
                while start > 0 && self.buf[start - 1] == ' ' {
                    start -= 1;
                }
                while start > 0 && self.buf[start - 1] != ' ' {
                    start -= 1;
                }
                self.buf.drain(start..self.cursor);
                self.cursor = start;
            }
            Key::CtrlC => {
                self.reset();
                return Step::Cancel;
            }
            Key::CtrlD if self.buf.is_empty() => return Step::Eof,
            Key::CtrlD => {}
            Key::Up => {
                let pos = match self.hist_pos {
                    None if self.history.is_empty() => return Step::Continue,
                    None => {
                        self.draft = self.buf.clone();
                        self.history.len() - 1
                    }
                    Some(p) => p.saturating_sub(1),
                };
                self.hist_pos = Some(pos);
                self.set(self.history[pos].chars().collect());
            }
            Key::Down => match self.hist_pos {
                None => {}
                Some(p) if p + 1 < self.history.len() => {
                    self.hist_pos = Some(p + 1);
                    self.set(self.history[p + 1].chars().collect());
                }
                Some(_) => {
                    self.hist_pos = None;
                    let d = std::mem::take(&mut self.draft);
                    self.set(d);
                }
            },
            Key::Tab => self.tab(complete),
        }
        Step::Continue
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.cursor = 0;
        self.hist_pos = None;
        self.draft.clear();
    }

    fn tab(&mut self, complete: &dyn Fn(&[String], &str) -> Vec<String>) {
        let before: String = self.buf[..self.cursor].iter().collect();
        let start = before.rfind(' ').map_or(0, |i| i + 1);
        let word = &before[start..];
        let words: Vec<String> = before[..start]
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        let cands = complete(&words, word);
        let insert = match cands.as_slice() {
            [] => return,
            [one] => format!("{} ", quote_word(one)),
            many => {
                let common = common_prefix(many);
                if common.chars().count() <= word.chars().count() {
                    eprint!("\r\n{}\r\n", many.join("  "));
                    return;
                }
                if common.contains(' ') {
                    // A quoted partial word cannot be completed further.
                    eprint!("\r\n{}\r\n", many.join("  "));
                    return;
                }
                common
            }
        };
        let new: Vec<char> = insert.chars().collect();
        let start_idx = before[..start].chars().count();
        self.buf.splice(start_idx..self.cursor, new.iter().copied());
        self.cursor = start_idx + new.len();
    }

    /// Redraws the prompt and the line.
    fn draw(&self, prompt: &str) {
        let tail = self.buf.len() - self.cursor;
        let mut s = format!("\r\x1b[K{prompt}{}", self.line());
        if tail > 0 {
            s.push_str(&format!("\x1b[{tail}D"));
        }
        eprint!("{s}");
        let _ = io::stderr().flush();
    }
}

/// Quotes a completion candidate for [`crate::term::split_words`].
pub fn quote_word(w: &str) -> String {
    if w.chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\'))
    {
        format!("\"{}\"", w.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        w.to_owned()
    }
}

fn common_prefix(words: &[String]) -> String {
    let mut prefix: Vec<char> = words[0].chars().collect();
    for w in &words[1..] {
        let n = prefix
            .iter()
            .zip(w.chars())
            .take_while(|(a, b)| a.to_lowercase().eq(b.to_lowercase()))
            .count();
        prefix.truncate(n);
    }
    prefix.into_iter().collect()
}

/// Fuzzy score of `query` against `name`: every query character must
/// appear in order (case-insensitive). Higher is better; `None` no match.
pub fn fuzzy_score(query: &str, name: &str) -> Option<i64> {
    let q: Vec<char> = query
        .to_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    if q.is_empty() {
        return Some(0);
    }
    let mut score = 0i64;
    let mut qi = 0;
    let mut last: Option<usize> = None;
    for (i, c) in n.iter().enumerate() {
        if qi < q.len() && *c == q[qi] {
            score += 10;
            if last.is_some_and(|l| l + 1 == i) {
                score += 15; // consecutive
            }
            if i == 0 || !n[i - 1].is_alphanumeric() {
                score += 20; // word start
            }
            last = Some(i);
            qi += 1;
        }
    }
    if qi < q.len() {
        return None;
    }
    // Shorter names first among equal matches.
    Some(score * 100 - n.len() as i64)
}

/// Switches the terminal to raw mode (or back).
fn set_raw(on: bool) -> bool {
    let Ok(tty) = File::open("/dev/tty") else {
        return false;
    };
    Command::new("stty")
        .args(if on {
            &["raw", "-echo"][..]
        } else {
            &["-raw", "echo"][..]
        })
        .stdin(tty)
        .status()
        .is_ok_and(|s| s.success())
}

fn read_byte(input: &mut impl Read) -> io::Result<Option<u8>> {
    let mut b = [0u8; 1];
    match input.read(&mut b)? {
        0 => Ok(None),
        _ => Ok(Some(b[0])),
    }
}

/// Reads one key from raw input; `None` at end of input.
fn read_key(input: &mut impl Read) -> io::Result<Option<Key>> {
    loop {
        let Some(b) = read_byte(input)? else {
            return Ok(None);
        };
        let key = match b {
            b'\r' | b'\n' => Key::Enter,
            0x7f | 0x08 => Key::Backspace,
            b'\t' => Key::Tab,
            0x03 => Key::CtrlC,
            0x04 => Key::CtrlD,
            0x15 => Key::CtrlU,
            0x17 => Key::CtrlW,
            0x01 => Key::Home,
            0x05 => Key::End,
            0x1b => {
                if read_byte(input)? != Some(b'[') {
                    continue;
                }
                match read_byte(input)? {
                    Some(b'A') => Key::Up,
                    Some(b'B') => Key::Down,
                    Some(b'C') => Key::Right,
                    Some(b'D') => Key::Left,
                    Some(b'H') => Key::Home,
                    Some(b'F') => Key::End,
                    Some(b'3') => {
                        let _ = read_byte(input)?; // '~' of Delete
                        continue;
                    }
                    _ => continue,
                }
            }
            b if b < 0x20 => continue,
            b => {
                // UTF-8: collect the continuation bytes.
                let len = match b {
                    0xc0..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf7 => 4,
                    _ => 1,
                };
                let mut bytes = vec![b];
                for _ in 1..len {
                    match read_byte(input)? {
                        Some(c) => bytes.push(c),
                        None => break,
                    }
                }
                match std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(|s| s.chars().next())
                {
                    Some(c) => Key::Char(c),
                    None => continue,
                }
            }
        };
        return Ok(Some(key));
    }
}

/// Reads a line with editing on a terminal; plain lines otherwise.
/// `Ok(None)` at end of input; Ctrl-C gives an empty line.
pub fn read_line(
    ed: &mut Editor,
    prompt: &str,
    complete: &dyn Fn(&[String], &str) -> Vec<String>,
) -> io::Result<Option<String>> {
    if !io::stdin().is_terminal() || !set_raw(true) {
        return crate::term::read_line(prompt);
    }
    ed.draw(prompt);
    let mut stdin = io::stdin().lock();
    let result = loop {
        match read_key(&mut stdin) {
            Ok(None) => break Ok(None),
            Ok(Some(k)) => match ed.key(k, complete) {
                Step::Continue => ed.draw(prompt),
                Step::Done(l) => break Ok(Some(l)),
                Step::Eof => break Ok(None),
                Step::Cancel => break Ok(Some(String::new())),
            },
            Err(e) => break Err(e),
        }
    };
    set_raw(false);
    eprintln!();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none(_: &[String], _: &str) -> Vec<String> {
        Vec::new()
    }

    fn type_str(ed: &mut Editor, s: &str) {
        for c in s.chars() {
            ed.key(Key::Char(c), &none);
        }
    }

    #[test]
    fn history_up_down_keeps_draft() {
        let mut ed = Editor::default();
        ed.remember("ls");
        ed.remember("get GitHub");
        ed.remember("get GitHub --show"); // not kept
        ed.remember(" secret"); // leading space: not kept
        assert_eq!(ed.history, vec!["ls", "get GitHub"]);
        type_str(&mut ed, "dr");
        ed.key(Key::Up, &none);
        assert_eq!(ed.line(), "get GitHub");
        ed.key(Key::Up, &none);
        assert_eq!(ed.line(), "ls");
        ed.key(Key::Down, &none);
        ed.key(Key::Down, &none);
        assert_eq!(ed.line(), "dr");
        assert_eq!(ed.key(Key::Enter, &none), Step::Done("dr".to_owned()));
    }

    #[test]
    fn tab_completes_and_quotes() {
        let comp = |_: &[String], w: &str| -> Vec<String> {
            ["My Bank", "Mail"]
                .iter()
                .filter(|n| n.to_lowercase().starts_with(&w.to_lowercase()))
                .map(|s| (*s).to_owned())
                .collect()
        };
        let mut ed = Editor::default();
        type_str(&mut ed, "copy my");
        ed.key(Key::Tab, &comp);
        assert_eq!(ed.line(), "copy \"My Bank\" ");
        let mut ed = Editor::default();
        type_str(&mut ed, "copy m");
        ed.key(Key::Tab, &comp); // two candidates, common prefix "M" only
        assert_eq!(ed.line(), "copy m");
    }

    #[test]
    fn editing_keys() {
        let mut ed = Editor::default();
        type_str(&mut ed, "get foo bar");
        ed.key(Key::CtrlW, &none);
        assert_eq!(ed.line(), "get foo ");
        ed.key(Key::Backspace, &none);
        ed.key(Key::Home, &none);
        ed.key(Key::Char('x'), &none);
        assert_eq!(ed.line(), "xget foo");
        ed.key(Key::End, &none);
        ed.key(Key::CtrlU, &none);
        assert_eq!(ed.line(), "");
        assert_eq!(ed.key(Key::CtrlD, &none), Step::Eof);
    }

    #[test]
    fn fuzzy_ranks_word_starts() {
        assert!(fuzzy_score("gh", "GitHub").is_some());
        assert!(fuzzy_score("xyz", "GitHub").is_none());
        let a = fuzzy_score("gh", "GitHub").unwrap_or_default();
        let b = fuzzy_score("gh", "Laughing").unwrap_or_default();
        assert!(a > b);
    }

    #[test]
    fn decodes_keys() {
        let mut input: &[u8] = b"a\x1b[A\t\r\xc3\xa4";
        let mut keys = Vec::new();
        while let Ok(Some(k)) = read_key(&mut input) {
            keys.push(k);
        }
        assert_eq!(
            keys,
            vec![
                Key::Char('a'),
                Key::Up,
                Key::Tab,
                Key::Enter,
                Key::Char('ä')
            ]
        );
    }
}
