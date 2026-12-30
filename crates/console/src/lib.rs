#![cfg_attr(not(test), no_std)]
//! Turns raw keyboard bytes into edited lines.
//!
//! Keys wait unprocessed until somebody asks for a line, because only the reader
//! knows whether they may be shown. Bytes are erased once they are used.

pub const MAX_LINE: usize = 256;
const MAX_WAITING: usize = 1024;

pub const CTRL_C: u8 = 0x03;
const CTRL_D: u8 = 0x04;
const BACKSPACE: u8 = 0x08;
const CTRL_U: u8 = 0x15;
const ESC: u8 = 0x1b;
const DELETE: u8 = 0x7f;

#[derive(Copy, Clone, PartialEq, Eq)]
enum Escape {
    None,
    Started,
    Sequence,
}

pub struct LineEditor {
    waiting: [u8; MAX_WAITING],
    head: usize,
    waiting_len: usize,
    /// The line, its newline, and how much of a finished line has been read.
    line: [u8; MAX_LINE],
    len: usize,
    taken: usize,
    ready: bool,
    escape: Escape,
    after_cr: bool,
}

impl LineEditor {
    pub const fn new() -> Self {
        Self {
            waiting: [0; MAX_WAITING],
            head: 0,
            waiting_len: 0,
            line: [0; MAX_LINE],
            len: 0,
            taken: 0,
            ready: false,
            escape: Escape::None,
            after_cr: false,
        }
    }

    /// Queue a key. Keys are lost once too many are waiting.
    pub fn push(&mut self, byte: u8) {
        if self.waiting_len < MAX_WAITING {
            self.waiting[(self.head + self.waiting_len) % MAX_WAITING] = byte;
            self.waiting_len += 1;
        }
    }

    /// Forget and erase everything typed so far.
    pub fn clear(&mut self) {
        *self = Self::new();
        // Keep the compiler from dropping writes that nothing reads.
        core::hint::black_box(&mut *self);
    }

    fn pop(&mut self) -> Option<u8> {
        if self.waiting_len == 0 {
            return None;
        }
        let byte = core::mem::take(&mut self.waiting[self.head]);
        self.head = (self.head + 1) % MAX_WAITING;
        self.waiting_len -= 1;
        Some(byte)
    }

    /// Process waiting keys until a line is finished or none are left. Returns
    /// whether a line is ready.
    pub fn poll(&mut self, echo: bool, mut show: impl FnMut(&[u8])) -> bool {
        while !self.ready
            && let Some(byte) = self.pop()
        {
            let after_cr = core::mem::replace(&mut self.after_cr, byte == b'\r');
            match self.escape {
                Escape::Started => {
                    self.escape = if matches!(byte, b'[' | b'O') {
                        Escape::Sequence
                    } else {
                        Escape::None
                    };
                    continue;
                }
                Escape::Sequence => {
                    if (0x40..=0x7e).contains(&byte) {
                        self.escape = Escape::None;
                    }
                    continue;
                }
                Escape::None => {}
            }
            match byte {
                b'\n' if after_cr => {}
                b'\r' | b'\n' => {
                    show(b"\n");
                    self.finish(true);
                }
                CTRL_C => {
                    show(b"^C\n");
                    self.line[..self.len].fill(0);
                    self.len = 0;
                    self.finish(true);
                }
                CTRL_D if self.len == 0 => {
                    show(b"\n");
                    self.finish(false);
                }
                CTRL_U => {
                    while self.erase_char() {
                        if echo {
                            show(b"\x08 \x08");
                        }
                    }
                }
                BACKSPACE | DELETE => {
                    if self.erase_char() && echo {
                        show(b"\x08 \x08");
                    }
                }
                ESC => self.escape = Escape::Started,
                0..=0x1f => {}
                _ if self.len + 1 < MAX_LINE => {
                    self.line[self.len] = byte;
                    self.len += 1;
                    if echo {
                        show(&[byte]);
                    }
                }
                _ => show(b"\x07"),
            }
        }
        self.ready
    }

    fn finish(&mut self, newline: bool) {
        if newline {
            self.line[self.len] = b'\n';
            self.len += 1;
        }
        self.ready = true;
    }

    /// Remove the last character, which may be several bytes of UTF-8.
    fn erase_char(&mut self) -> bool {
        while self.len > 0 {
            self.len -= 1;
            let byte = core::mem::take(&mut self.line[self.len]);
            if byte & 0xc0 != 0x80 {
                return true;
            }
        }
        false
    }

    /// Copy out the next part of a finished line and erase it here. Returns 0 at
    /// the end of input.
    pub fn take(&mut self, out: &mut [u8]) -> usize {
        let n = (self.len - self.taken).min(out.len());
        let part = &mut self.line[self.taken..self.taken + n];
        out[..n].copy_from_slice(part);
        part.fill(0);
        self.taken += n;
        if self.taken == self.len {
            self.len = 0;
            self.taken = 0;
            self.ready = false;
        }
        n
    }
}

impl Default for LineEditor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(editor: &mut LineEditor, keys: &[u8], echo: bool) -> (bool, Vec<u8>) {
        let mut shown = Vec::new();
        keys.iter().for_each(|&k| editor.push(k));
        let ready = editor.poll(echo, |b| shown.extend_from_slice(b));
        (ready, shown)
    }

    fn line(keys: &[u8]) -> Vec<u8> {
        let mut editor = LineEditor::new();
        assert!(run(&mut editor, keys, true).0);
        let mut out = [0; MAX_LINE];
        let n = editor.take(&mut out);
        out[..n].to_vec()
    }

    #[test]
    fn edits_lines() {
        assert_eq!(line(b"hello\r"), b"hello\n");
        assert_eq!(line(b"helxx\x7f\x08lo\n"), b"hello\n");
        assert_eq!(line(b"junk\x15ok\r"), b"ok\n");
        assert_eq!(line("a\u{e9}\x7fb\r".as_bytes()), b"ab\n");
        assert_eq!(line(b"a\x1b[A\x1bOBb\r"), b"ab\n");
        assert_eq!(line(b"dropped\x03"), b"\n");
        assert_eq!(line(b"\x04"), b"");
        assert_eq!(line(b"a\x04b\r"), b"ab\n");
    }

    #[test]
    fn crlf_is_one_line() {
        let mut editor = LineEditor::new();
        run(&mut editor, b"a\r\nb\r", true);
        let mut out = [0; 8];
        assert_eq!(editor.take(&mut out), 2);
        assert!(editor.poll(true, |_| {}));
        assert_eq!(editor.take(&mut out), 2);
        assert_eq!(&out[..2], b"b\n");
    }

    #[test]
    fn hides_and_erases_secrets() {
        let mut editor = LineEditor::new();
        let (ready, shown) = run(&mut editor, b"hunteq\x7fr2\r", false);
        assert!(ready);
        assert_eq!(shown, b"\n");
        let mut out = [0; 32];
        assert_eq!(editor.take(&mut out), 8);
        assert_eq!(&out[..8], b"hunter2\n");
        assert!(editor.waiting.iter().chain(&editor.line).all(|&b| b == 0));
    }

    #[test]
    fn early_keys_follow_the_reader_that_gets_them() {
        let mut editor = LineEditor::new();
        let (_, shown) = run(&mut editor, b"alice\rsecret\r", true);
        assert_eq!(shown, b"alice\n");
        editor.take(&mut [0; 32]);
        let (_, shown) = run(&mut editor, b"", false);
        assert_eq!(shown, b"\n");
    }

    #[test]
    fn long_input_is_bounded() {
        let mut editor = LineEditor::new();
        (0..5000).for_each(|_| editor.push(b'x'));
        assert!(!editor.poll(true, |_| {}));
        assert!(run(&mut editor, b"\r", true).0);
        let mut out = [0; 100];
        assert_eq!(editor.take(&mut out), 100);
        assert_eq!(editor.take(&mut out), 100);
        assert_eq!(editor.take(&mut out), 56);
        assert_eq!(out[55], b'\n');
        assert!(!editor.poll(true, |_| {}));
    }
}
