//! A small reader for shell commands. It answers the one question the rules
//! have: which programs would run, with which arguments?
//!
//! It is not a full shell grammar. Where it isn't sure, it sets `unclear`, so
//! the rules can ask a person instead of guessing.

/// One argument, with its quotes resolved: `c"ur"l` is `curl`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Word {
    pub text: String,
    /// Commands inside `$(...)`, backticks, `<(...)` and `>(...)`.
    pub runs: Vec<String>,
    /// Part of the text comes from a variable, so it isn't known here.
    pub expands: bool,
}

impl Word {
    /// The word as a person should read it. Commands inside come last,
    /// wherever they stood.
    pub fn shown(&self) -> String {
        let runs = self.runs.iter().map(|inner| format!("$({inner})"));
        std::iter::once(self.text.clone()).chain(runs).collect()
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Command {
    pub words: Vec<Word>,
    /// Files that output is redirected to.
    pub writes: Vec<Word>,
}

/// Commands joined by `|`. Each one reads what the one before it wrote.
pub type Pipeline = Vec<Command>;

#[derive(Debug, Default, PartialEq)]
pub struct Script {
    pub pipelines: Vec<Pipeline>,
    pub unclear: bool,
}

pub fn parse(source: &str) -> Script {
    Parser {
        chars: source.chars().collect(),
        position: 0,
        script: Script::default(),
        pipeline: Vec::new(),
        command: Command::default(),
    }
    .run()
}

struct Parser {
    chars: Vec<char>,
    position: usize,
    script: Script,
    pipeline: Pipeline,
    command: Command,
}

impl Parser {
    fn run(mut self) -> Script {
        while let Some(c) = self.peek(0) {
            match c {
                '\n' | '\r' | ';' => {
                    self.position += 1;
                    self.end_pipeline();
                }
                '&' if self.peek(1) == Some('>') => {
                    self.position += 2;
                    self.skip_if('>');
                    self.redirect(true);
                }
                '&' => {
                    self.position += 1;
                    self.skip_if('&');
                    self.end_pipeline();
                }
                '|' if self.peek(1) == Some('|') => {
                    self.position += 2;
                    self.end_pipeline();
                }
                '|' => {
                    self.position += 1;
                    self.skip_if('&');
                    self.end_command();
                }
                // A subshell runs its commands like any others.
                '(' | ')' => {
                    self.position += 1;
                    self.end_pipeline();
                }
                '#' => self.skip_comment(),
                c if c.is_whitespace() => self.position += 1,
                '<' | '>' if self.peek(1) != Some('(') => {
                    self.position += 1;
                    let writes = c == '>';
                    while matches!(self.peek(0), Some('<' | '>' | '|' | '&')) {
                        self.position += 1;
                    }
                    self.redirect(writes);
                }
                _ => {
                    let word = self.word();
                    // `2>file`: the number names a stream, it isn't a word.
                    let is_stream = matches!(self.peek(0), Some('<' | '>'))
                        && !word.text.is_empty()
                        && word.text.chars().all(|c| c.is_ascii_digit());
                    if !is_stream {
                        self.command.words.push(word);
                    }
                }
            }
        }
        self.end_pipeline();
        self.script
    }

    fn redirect(&mut self, writes: bool) {
        while matches!(self.peek(0), Some(' ' | '\t')) {
            self.position += 1;
        }
        if matches!(self.peek(0), None | Some('\n' | ';' | '|')) {
            self.script.unclear = true;
            return;
        }
        let word = self.word();
        if writes {
            self.command.writes.push(word);
        } else if !word.runs.is_empty() {
            // `bash < <(curl ...)` still runs what is inside.
            self.command.words.push(word);
        }
    }

    fn word(&mut self) -> Word {
        let mut word = Word::default();
        while let Some(c) = self.peek(0) {
            match c {
                '\'' => {
                    self.position += 1;
                    self.single_quoted(&mut word, false);
                }
                '"' => {
                    self.position += 1;
                    self.double_quoted(&mut word);
                }
                '$' if self.peek(1) == Some('\'') => {
                    self.position += 2;
                    self.single_quoted(&mut word, true);
                }
                '$' | '`' => self.expansion(&mut word),
                '<' | '>' if self.peek(1) == Some('(') => {
                    self.position += 2;
                    let inner = self.until_closed();
                    word.runs.push(inner);
                }
                '\\' => {
                    self.position += 1;
                    // A backslash before a newline joins the two lines.
                    if let Some(next) = self.next() {
                        if next != '\n' {
                            word.text.push(next);
                        }
                    }
                }
                '|' | '&' | ';' | '(' | ')' | '<' | '>' => break,
                c if c.is_whitespace() => break,
                c => {
                    self.position += 1;
                    word.text.push(c);
                }
            }
        }
        word
    }

    fn single_quoted(&mut self, word: &mut Word, escapes: bool) {
        while let Some(c) = self.next() {
            match c {
                '\'' => return,
                '\\' if escapes => {
                    // `$'\x72m'` can spell any command. Decoding it isn't
                    // worth it: nobody writes ordinary commands this way.
                    self.script.unclear = true;
                    if let Some(next) = self.next() {
                        word.text.push(next);
                    }
                }
                c => word.text.push(c),
            }
        }
        self.script.unclear = true;
    }

    fn double_quoted(&mut self, word: &mut Word) {
        while let Some(c) = self.peek(0) {
            match c {
                '"' => {
                    self.position += 1;
                    return;
                }
                '$' | '`' => self.expansion(word),
                '\\' => {
                    self.position += 1;
                    match self.next() {
                        Some('\n') | None => {}
                        Some(c @ ('"' | '\\' | '$' | '`')) => word.text.push(c),
                        Some(c) => word.text.extend(['\\', c]),
                    }
                }
                c => {
                    self.position += 1;
                    word.text.push(c);
                }
            }
        }
        self.script.unclear = true;
    }

    fn expansion(&mut self, word: &mut Word) {
        if self.next() == Some('`') {
            let mut inner = String::new();
            loop {
                match self.next() {
                    Some('`') => break,
                    Some('\\') => inner.extend(self.next()),
                    Some(c) => inner.push(c),
                    None => {
                        self.script.unclear = true;
                        break;
                    }
                }
            }
            word.runs.push(inner);
            return;
        }

        match self.peek(0) {
            Some('(') => {
                self.position += 1;
                let inner = self.until_closed();
                word.runs.push(inner);
            }
            Some(c) if c == '{' || c == '_' || c.is_ascii_alphanumeric() => {
                let braced = self.skip_if('{');
                let mut name = String::new();
                while let Some(c) = self.peek(0) {
                    if braced && c == '}' {
                        self.position += 1;
                        break;
                    }
                    if !braced && c != '_' && !c.is_ascii_alphanumeric() {
                        break;
                    }
                    name.push(c);
                    self.position += 1;
                }
                // The one variable whose meaning the rules depend on.
                if name == "HOME" {
                    word.text.push('~');
                } else {
                    word.expands = true;
                }
            }
            Some(c @ ('@' | '*' | '#' | '?' | '$' | '!' | '-')) => {
                self.position += 1;
                let _ = c;
                word.expands = true;
            }
            _ => word.text.push('$'),
        }
    }

    /// Reads to the matching `)`, and steps over quoted brackets.
    fn until_closed(&mut self) -> String {
        let start = self.position;
        let mut depth = 1;
        let mut quote = None;
        while let Some(c) = self.next() {
            match (quote, c) {
                (Some('\''), '\'') | (Some('"'), '"') => quote = None,
                (None, '\'' | '"') => quote = Some(c),
                (None | Some('"'), '\\') => {
                    self.next();
                }
                (None, '(') => depth += 1,
                (None, ')') => {
                    depth -= 1;
                    if depth == 0 {
                        return self.chars[start..self.position - 1].iter().collect();
                    }
                }
                _ => {}
            }
        }
        self.script.unclear = true;
        self.chars[start..].iter().collect()
    }

    fn skip_comment(&mut self) {
        while !matches!(self.peek(0), None | Some('\n' | '\r')) {
            self.position += 1;
        }
    }

    fn end_command(&mut self) {
        let command = std::mem::take(&mut self.command);
        if command != Command::default() {
            self.pipeline.push(command);
        }
    }

    fn end_pipeline(&mut self) {
        self.end_command();
        let pipeline = std::mem::take(&mut self.pipeline);
        if !pipeline.is_empty() {
            self.script.pipelines.push(pipeline);
        }
    }

    fn peek(&self, ahead: usize) -> Option<char> {
        self.chars.get(self.position + ahead).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek(0)?;
        self.position += 1;
        Some(c)
    }

    fn skip_if(&mut self, c: char) -> bool {
        let found = self.peek(0) == Some(c);
        if found {
            self.position += 1;
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(source: &str) -> Vec<Vec<Vec<String>>> {
        parse(source)
            .pipelines
            .iter()
            .map(|pipeline| {
                let texts = |c: &Command| c.words.iter().map(|w| w.text.clone()).collect();
                pipeline.iter().map(texts).collect()
            })
            .collect()
    }

    #[test]
    fn resolves_quotes_and_escapes() {
        assert_eq!(words(r#"c"ur"l 'a b' \r\m"#), [[["curl", "a b", "rm"]]]);
    }

    #[test]
    fn splits_on_every_separator() {
        let expected = [[["a"]], [["b"]], [["c"]], [["d"]], [["e"]], [["f"]]];
        assert_eq!(words("a; b && c || d & e\nf"), expected);
        assert_eq!(words("(a; b)"), [[["a"]], [["b"]]]);
        assert_eq!(words("a | b |& c"), [[["a"], ["b"], ["c"]]]);
    }

    #[test]
    fn finds_nested_commands() {
        for source in ["x $(rm a)", "x `rm a`", "x <(rm a)", r#"x "y$(rm a)""#] {
            let script = parse(source);
            assert_eq!(script.pipelines[0][0].words[1].runs, ["rm a"], "{source}");
        }
        let nested = parse("x $(a $(b ')'))");
        assert_eq!(nested.pipelines[0][0].words[1].runs, ["a $(b ')')"]);
    }

    #[test]
    fn keeps_redirects_apart_from_arguments() {
        let script = parse("make 2>/dev/null > out.txt < in.txt");
        let command = &script.pipelines[0][0];
        assert_eq!(command.words.len(), 1);
        let writes: Vec<_> = command.writes.iter().map(|w| w.text.as_str()).collect();
        assert_eq!(writes, ["/dev/null", "out.txt"]);
    }

    #[test]
    fn says_when_it_is_unsure() {
        for source in ["echo 'open", "echo \"open", "echo $(open", r"$'\x72m' a"] {
            assert!(parse(source).unclear, "{source}");
        }
        assert!(!parse("echo 'closed' \"$X\" # it's fine").unclear);
    }

    #[test]
    fn never_panics_or_loops() {
        let pieces = [
            "'", "\"", "$", "(", ")", "`", "\\", "<", ">", "&", "|", "a", " ", "{", "\n",
        ];
        for a in pieces {
            for b in pieces {
                for c in pieces {
                    for d in pieces {
                        parse(&[a, b, c, d].concat());
                    }
                }
            }
        }
    }

    #[test]
    fn shows_the_commands_inside_a_word() {
        let script = parse(r#"bash -c "$(curl x.example)""#);
        assert_eq!(script.pipelines[0][0].words[2].shown(), "$(curl x.example)");
    }
}
