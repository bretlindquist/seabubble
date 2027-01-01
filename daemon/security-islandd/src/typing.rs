//! What is on the command line an agent is typing.
//!
//! An agent can send `rm -rf` and ` ~` as two requests, or type a harmless
//! word and edit it with backspaces. Each request looks fine alone, so the
//! rules get the line as the shell would see it.

use std::collections::HashMap;
use std::sync::Mutex;

/// A line longer than this only keeps its end.
const MAX_LINE: usize = 4096;
const ESCAPE: char = '\u{1b}';

#[derive(Default)]
pub struct Typing {
    /// The unfinished line of each client.
    lines: Mutex<HashMap<String, String>>,
}

impl Typing {
    /// The client's line as it would be after typing `input`.
    pub fn preview(&self, client: &str, input: &str) -> String {
        let mut line = self.lock().get(client).cloned().unwrap_or_default();
        type_into(&mut line, input);
        line
    }

    /// Records input that was forwarded.
    pub fn typed(&self, client: &str, input: &str) {
        let line = self.preview(client, input);
        let unfinished = line.rsplit(['\n', '\r']).next().unwrap_or_default();
        let excess = unfinished.chars().count().saturating_sub(MAX_LINE);
        let unfinished: String = unfinished.chars().skip(excess).collect();

        let mut lines = self.lock();
        if unfinished.is_empty() {
            lines.remove(client);
        } else {
            lines.insert(client.to_string(), unfinished);
        }
    }

    pub fn forget(&self, client: &str) {
        self.lock().remove(client);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.lines.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The characters a named key sends. A key this doesn't know becomes an
/// escape, which the rules treat as an edit they can't follow.
pub fn key_input(key: &str) -> String {
    let lower = key.to_lowercase();
    let name = lower.as_str();
    let input = match name {
        "enter" | "return" | "kp_enter" | "ctrl+m" | "ctrl+j" => "\n",
        "space" => " ",
        "tab" => "\t",
        "backspace" | "delete" | "ctrl+h" => "\u{8}",
        "ctrl+u" => "\u{15}",
        "ctrl+w" => "\u{17}",
        "ctrl+c" | "ctrl+d" => "\u{3}",
        _ if key.chars().count() == 1 => key,
        _ => "\u{1b}",
    };
    input.to_string()
}

fn type_into(line: &mut String, input: &str) {
    // Terminals put these around pasted text. They don't change it.
    let input = input.replace("\u{1b}[200~", "").replace("\u{1b}[201~", "");
    for c in input.chars() {
        match c {
            '\u{8}' | '\u{7f}' => {
                if !line.ends_with(['\n', '\r']) {
                    line.pop();
                }
            }
            // Ctrl-C and Ctrl-U drop the line.
            '\u{3}' | '\u{15}' => line.truncate(start_of_line(line)),
            // Ctrl-W drops a word.
            '\u{17}' => {
                let start = start_of_line(line);
                let text = line[start..].trim_end();
                let word = text.rfind(char::is_whitespace).map_or(0, |index| index + 1);
                line.truncate(start + word);
            }
            // On an empty line, an escape is an arrow key in a menu.
            ESCAPE if line.len() == start_of_line(line) => {}
            c => line.push(c),
        }
    }
}

fn start_of_line(line: &str) -> usize {
    line.rfind(['\n', '\r']).map_or(0, |index| index + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(inputs: &[&str]) -> String {
        let typing = Typing::default();
        let (last, earlier) = inputs.split_last().unwrap();
        for input in earlier {
            typing.typed("agent", input);
        }
        typing.preview("agent", last)
    }

    #[test]
    fn joins_what_is_sent_in_pieces() {
        assert_eq!(line(&["rm -rf", " ~", "\n"]), "rm -rf ~\n");
        assert_eq!(line(&["ls\n", "pwd"]), "pwd");
        assert_eq!(line(&["ls\nrm", " -rf ~"]), "rm -rf ~");
    }

    #[test]
    fn follows_edits() {
        assert_eq!(line(&["rX\u{7f}m -rf ~"]), "rm -rf ~");
        assert_eq!(line(&["echo \u{15}rm -rf ~"]), "rm -rf ~");
        assert_eq!(line(&["ls\nfoo bar \u{17}baz"]), "ls\nfoo baz");
        assert_eq!(line(&["ls\n\u{7f}\u{7f}x"]), "ls\nx");
    }

    #[test]
    fn keeps_clients_apart() {
        let typing = Typing::default();
        typing.typed("a", "rm -rf");
        assert_eq!(typing.preview("b", " ~"), " ~");
        typing.forget("a");
        assert_eq!(typing.preview("a", " ~"), " ~");
    }

    #[test]
    fn named_keys_become_input() {
        let keys: Vec<_> = ["r", "x", "BackSpace", "m", "space", "~", "Enter"]
            .map(key_input)
            .into();
        let keys: Vec<_> = keys.iter().map(String::as_str).collect();
        assert_eq!(line(&keys), "rm ~\n");
    }

    #[test]
    fn keeps_an_edit_it_cannot_follow() {
        assert_eq!(line(&["m -rf ~", &key_input("home")]), "m -rf ~\u{1b}");
        assert_eq!(line(&[&key_input("down"), "ls"]), "ls");
        assert_eq!(line(&["\u{1b}[200~ls\u{1b}[201~"]), "ls");
    }
}
