use std::fmt;

use crate::error::ProxyError;

/// Source location for clear, human-readable config diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLocation {
    pub file: String,
    pub line: usize,
    pub column: usize,
}

impl SourceLocation {
    pub fn new(file: impl Into<String>, line: usize, column: usize) -> Self {
        Self {
            file: file.into(),
            line,
            column,
        }
    }
}

impl fmt::Display for SourceLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} 第 {} 行", self.file, self.line)
    }
}

/// Token variants produced by the Predixy config lexer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    String(String),
    LBrace,
    RBrace,
    Plus,
    Minus,
    Newline,
}

/// A single lexical token with its source location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub loc: SourceLocation,
}

impl Token {
    /// Returns the underlying string slice if this token is an identifier or quoted string.
    pub fn as_str(&self) -> Option<&str> {
        match &self.kind {
            TokenKind::Ident(s) | TokenKind::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns true if this token originated from a quoted string literal.
    pub fn is_quoted(&self) -> bool {
        matches!(self.kind, TokenKind::String(_))
    }

    /// Returns a human-readable Chinese description of this token for error messages.
    pub fn describe(&self) -> String {
        match &self.kind {
            TokenKind::Ident(s) => format!("'{}'", s),
            TokenKind::String(s) => format!("\"{}\"", s),
            TokenKind::LBrace => "'{'".to_string(),
            TokenKind::RBrace => "'}'".to_string(),
            TokenKind::Plus => "'+'".to_string(),
            TokenKind::Minus => "'-'".to_string(),
            TokenKind::Newline => "换行".to_string(),
        }
    }
}

/// Tokenizes a Predixy `.conf` source string into tokens with file/line tracking.
///
/// Supports:
/// - `#` line comments outside single/double quotes (preserving `#` inside quotes)
/// - Single-quoted and double-quoted strings with `\"`, `\'`, `\\`, `\n`, `\r`, `\t` escapes
/// - `{`, `}`, standalone `+` and `-`, unquoted identifiers/values, and statement newlines
pub fn tokenize(file_name: &str, input: &str) -> Result<Vec<Token>, ProxyError> {
    let trimmed = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let chars: Vec<char> = trimmed.chars().collect();
    let len = chars.len();

    let mut tokens = Vec::new();
    let mut i = 0;
    let mut line = 1usize;
    let mut col = 1usize;

    let push_newline = |tokens: &mut Vec<Token>, line: usize, col: usize| {
        if !matches!(tokens.last().map(|t| &t.kind), Some(TokenKind::Newline)) {
            tokens.push(Token {
                kind: TokenKind::Newline,
                loc: SourceLocation::new(file_name, line, col),
            });
        }
    };

    while i < len {
        let ch = chars[i];
        match ch {
            '\r' => {
                push_newline(&mut tokens, line, col);
                if i + 1 < len && chars[i + 1] == '\n' {
                    i += 2;
                } else {
                    i += 1;
                }
                line += 1;
                col = 1;
            }
            '\n' => {
                push_newline(&mut tokens, line, col);
                i += 1;
                line += 1;
                col = 1;
            }
            ' ' | '\t' => {
                i += 1;
                col += 1;
            }
            '#' => {
                while i < len && chars[i] != '\n' && chars[i] != '\r' {
                    i += 1;
                    col += 1;
                }
            }
            '{' => {
                tokens.push(Token {
                    kind: TokenKind::LBrace,
                    loc: SourceLocation::new(file_name, line, col),
                });
                i += 1;
                col += 1;
            }
            '}' => {
                tokens.push(Token {
                    kind: TokenKind::RBrace,
                    loc: SourceLocation::new(file_name, line, col),
                });
                i += 1;
                col += 1;
            }
            '"' | '\'' => {
                let quote = ch;
                let start_col = col;
                i += 1;
                col += 1;

                let mut buf = String::new();
                let mut closed = false;
                while i < len {
                    let c = chars[i];
                    if c == '\n' || c == '\r' {
                        break;
                    }
                    if c == '\\' {
                        i += 1;
                        col += 1;
                        if i >= len || chars[i] == '\n' || chars[i] == '\r' {
                            return Err(ProxyError::Config(format!(
                                "{} 第 {} 行第 {} 列: 字符串转义符 '\\' 后未闭合引号 {}",
                                file_name, line, start_col, quote
                            )));
                        }
                        let esc = chars[i];
                        match esc {
                            '\\' => buf.push('\\'),
                            '"' => buf.push('"'),
                            '\'' => buf.push('\''),
                            'n' => buf.push('\n'),
                            'r' => buf.push('\r'),
                            't' => buf.push('\t'),
                            other => {
                                return Err(ProxyError::Config(format!(
                                    "{} 第 {} 行第 {} 列: 不支持的转义字符 '\\{}'（仅支持 \\\", \\', \\\\, \\n, \\r, \\t）",
                                    file_name, line, col, other
                                )));
                            }
                        }
                        i += 1;
                        col += 1;
                    } else if c == quote {
                        i += 1;
                        col += 1;
                        closed = true;
                        break;
                    } else {
                        buf.push(c);
                        i += 1;
                        col += 1;
                    }
                }

                if !closed {
                    return Err(ProxyError::Config(format!(
                        "{} 第 {} 行第 {} 列: 字符串引号 {} 未闭合",
                        file_name, line, start_col, quote
                    )));
                }

                if i < len
                    && !matches!(
                        chars[i],
                        ' ' | '\t' | '\r' | '\n' | '#' | '{' | '}'
                    )
                {
                    return Err(ProxyError::Config(format!(
                        "{} 第 {} 行第 {} 列: 引号结束后的字符 '{}' 缺少分隔空白",
                        file_name, line, col, chars[i]
                    )));
                }

                tokens.push(Token {
                    kind: TokenKind::String(buf),
                    loc: SourceLocation::new(file_name, line, start_col),
                });
            }
            '+' | '-' => {
                let next = if i + 1 < len { Some(chars[i + 1]) } else { None };
                let is_delim = matches!(
                    next,
                    None | Some(' ' | '\t' | '\r' | '\n' | '#' | '{' | '}')
                );
                if is_delim {
                    let kind = if ch == '+' {
                        TokenKind::Plus
                    } else {
                        TokenKind::Minus
                    };
                    tokens.push(Token {
                        kind,
                        loc: SourceLocation::new(file_name, line, col),
                    });
                    i += 1;
                    col += 1;
                } else {
                    let start_col = col;
                    let mut ident = String::new();
                    while i < len {
                        let c = chars[i];
                        if matches!(c, ' ' | '\t' | '\r' | '\n' | '#' | '{' | '}') {
                            break;
                        }
                        if c == '"' || c == '\'' {
                            return Err(ProxyError::Config(format!(
                                "{} 第 {} 行第 {} 列: 标识符中出现未转义引号 {}",
                                file_name, line, col, c
                            )));
                        }
                        ident.push(c);
                        i += 1;
                        col += 1;
                    }
                    tokens.push(Token {
                        kind: TokenKind::Ident(ident),
                        loc: SourceLocation::new(file_name, line, start_col),
                    });
                }
            }
            _ => {
                let start_col = col;
                let mut ident = String::new();
                while i < len {
                    let c = chars[i];
                    if matches!(c, ' ' | '\t' | '\r' | '\n' | '#' | '{' | '}') {
                        break;
                    }
                    if c == '"' || c == '\'' {
                        return Err(ProxyError::Config(format!(
                            "{} 第 {} 行第 {} 列: 标识符中出现未转义引号 {}",
                            file_name, line, col, c
                        )));
                    }
                    ident.push(c);
                    i += 1;
                    col += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::Ident(ident),
                    loc: SourceLocation::new(file_name, line, start_col),
                });
            }
        }
    }

    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lex_comments_and_quotes_with_hash() {
        let input = r##"
# full line comment
Name PredixyExample # trailing comment
Authority {
    Auth "#a complex password#" {
        Mode admin
    }
    Auth 'single # quoted\n\'ok\'' {
        Mode read
    }
}
"##;
        let tokens = tokenize("auth.conf", input).expect("lex should succeed");
        let kinds: Vec<&TokenKind> = tokens
            .iter()
            .filter(|t| !matches!(t.kind, TokenKind::Newline))
            .map(|t| &t.kind)
            .collect();

        assert_eq!(
            kinds,
            vec![
                &TokenKind::Ident("Name".into()),
                &TokenKind::Ident("PredixyExample".into()),
                &TokenKind::Ident("Authority".into()),
                &TokenKind::LBrace,
                &TokenKind::Ident("Auth".into()),
                &TokenKind::String("#a complex password#".into()),
                &TokenKind::LBrace,
                &TokenKind::Ident("Mode".into()),
                &TokenKind::Ident("admin".into()),
                &TokenKind::RBrace,
                &TokenKind::Ident("Auth".into()),
                &TokenKind::String("single # quoted\n'ok'".into()),
                &TokenKind::LBrace,
                &TokenKind::Ident("Mode".into()),
                &TokenKind::Ident("read".into()),
                &TokenKind::RBrace,
                &TokenKind::RBrace,
            ]
        );
    }

    #[test]
    fn lex_escapes_and_plus_minus_and_crlf() {
        let input = "HashTag \"{}\"\r\nCommands {\r\n+ all\r\n- blpop\r\n}\r\nEsc \"a\\t\\r\\n\\\"\\\\\"\r\n";
        let tokens = tokenize("latency.conf", input).expect("lex should succeed");
        let non_nl: Vec<(&TokenKind, usize)> = tokens
            .iter()
            .filter(|t| !matches!(t.kind, TokenKind::Newline))
            .map(|t| (&t.kind, t.loc.line))
            .collect();

        assert_eq!(non_nl[0], (&TokenKind::Ident("HashTag".into()), 1));
        assert_eq!(non_nl[1], (&TokenKind::String("{}".into()), 1));
        assert_eq!(non_nl[4], (&TokenKind::Plus, 3));
        assert_eq!(non_nl[5], (&TokenKind::Ident("all".into()), 3));
        assert_eq!(non_nl[6], (&TokenKind::Minus, 4));
        assert_eq!(non_nl[7], (&TokenKind::Ident("blpop".into()), 4));
        assert_eq!(
            non_nl[10],
            (&TokenKind::String("a\t\r\n\"\\".into()), 6)
        );
    }

    #[test]
    fn lex_keeps_hyphenated_ident_and_negative_numbers() {
        let tokens = tokenize("test.conf", "Group shard-01 {\nMinArgs -1\n}").unwrap();
        let non_nl: Vec<&TokenKind> = tokens
            .iter()
            .filter(|t| !matches!(t.kind, TokenKind::Newline))
            .map(|t| &t.kind)
            .collect();
        assert_eq!(
            non_nl,
            vec![
                &TokenKind::Ident("Group".into()),
                &TokenKind::Ident("shard-01".into()),
                &TokenKind::LBrace,
                &TokenKind::Ident("MinArgs".into()),
                &TokenKind::Ident("-1".into()),
                &TokenKind::RBrace,
            ]
        );
    }

    #[test]
    fn lex_unclosed_quote_reports_file_and_line() {
        let err = tokenize("sentinel.conf", "Name ok\nAuth \"unclosed\n").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("sentinel.conf"), "unexpected msg: {}", msg);
        assert!(msg.contains("第 2 行"), "unexpected msg: {}", msg);
    }
}
