/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

//! What a list's lines need before adblock-rust parses them.
//!
//! uBlock Origin's lists keep rules for other browsers and for uBlock Origin Lite between `!#if <condition>`,
//! `!#else` and `!#endif` lines. adblock-rust reads those lines as comments, which would apply every branch, so the
//! lines of the branches that do not apply here are dropped.
//!
//! adblock-rust also refuses a `$csp` rule with a type option, such as uBlock Origin's `*$doc,csp=worker-src 'none'`,
//! though it applies `$csp` rules to documents and subdocuments only. Such a rule loses its type options instead, so a
//! rule for documents applies to subdocuments as well.

use std::borrow::Cow;

/// The conditions that hold here. The browser runs uBlock Origin's rules, and, like Chromium, it can neither filter a
/// response's HTML nor match a request by its IP address. Any other condition does not hold.
fn condition_holds(token: &str) -> bool {
    matches!(token, "ext_ublock" | "env_chromium" | "cap_user_stylesheet")
}

/// Parses `!a && (b || !c)` and gives whether it holds. An expression that does not parse does not hold.
struct Expression<'a> {
    tokens: Vec<&'a str>,
    position: usize,
}

impl<'a> Expression<'a> {
    fn evaluate(text: &'a str) -> bool {
        let mut tokens = Vec::new();
        let bytes = text.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            let byte = bytes[index];
            if byte.is_ascii_whitespace() {
                index += 1;
            } else if byte == b'!' || byte == b'(' || byte == b')' {
                tokens.push(&text[index..index + 1]);
                index += 1;
            } else if text[index..].starts_with("&&") || text[index..].starts_with("||") {
                tokens.push(&text[index..index + 2]);
                index += 2;
            } else if byte.is_ascii_alphanumeric() || byte == b'_' {
                let start = index;
                while index < bytes.len() && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_') {
                    index += 1;
                }
                tokens.push(&text[start..index]);
            } else {
                return false;
            }
        }

        let mut expression = Expression { tokens, position: 0 };
        let value = expression.parse_or();
        value == Some(true) && expression.position == expression.tokens.len()
    }

    fn next_is(&self, token: &str) -> bool {
        self.tokens.get(self.position) == Some(&token)
    }

    fn parse_or(&mut self) -> Option<bool> {
        let mut value = self.parse_and()?;
        while self.next_is("||") {
            self.position += 1;
            value |= self.parse_and()?;
        }
        Some(value)
    }

    fn parse_and(&mut self) -> Option<bool> {
        let mut value = self.parse_unary()?;
        while self.next_is("&&") {
            self.position += 1;
            value &= self.parse_unary()?;
        }
        Some(value)
    }

    fn parse_unary(&mut self) -> Option<bool> {
        let token = *self.tokens.get(self.position)?;
        self.position += 1;
        match token {
            "!" => Some(!self.parse_unary()?),
            "(" => {
                let value = self.parse_or()?;
                if !self.next_is(")") {
                    return None;
                }
                self.position += 1;
                Some(value)
            }
            "&&" | "||" | ")" => None,
            _ => Some(condition_holds(token)),
        }
    }
}

/// The directive that a line is, if it is one.
enum Directive<'a> {
    If(&'a str),
    Else,
    EndIf,
}

fn directive_of_line(line: &str) -> Option<Directive<'_>> {
    let rest = line.trim_end().strip_prefix("!#")?;
    if let Some(condition) = rest.strip_prefix("if ") {
        return Some(Directive::If(condition));
    }
    match rest {
        "else" => Some(Directive::Else),
        "endif" => Some(Directive::EndIf),
        _ => None,
    }
}

/// The rules of a list without the lines of its `!#if` branches that do not apply. A block that a list leaves open
/// ends with the list, and an `!#else` or `!#endif` outside any block does nothing.
pub(crate) fn rules_that_apply(rules: &str) -> Cow<'_, str> {
    if !rules.contains("!#") {
        return Cow::Borrowed(rules);
    }

    struct Block {
        /// Whether the lines around the block apply.
        outer_applies: bool,
        /// Whether the branch that the block is in holds.
        branch_holds: bool,
    }

    let mut blocks: Vec<Block> = Vec::new();
    let mut applies = true;
    let mut result = String::with_capacity(rules.len());
    for line in rules.lines() {
        match directive_of_line(line) {
            Some(Directive::If(condition)) => {
                let branch_holds = Expression::evaluate(condition);
                blocks.push(Block {
                    outer_applies: applies,
                    branch_holds,
                });
                applies = applies && branch_holds;
            }
            Some(Directive::Else) => {
                if let Some(block) = blocks.last_mut() {
                    block.branch_holds = !block.branch_holds;
                    applies = block.outer_applies && block.branch_holds;
                }
            }
            Some(Directive::EndIf) => {
                if let Some(block) = blocks.pop() {
                    applies = block.outer_applies;
                }
            }
            None => {
                if applies {
                    result.push_str(line);
                    result.push('\n');
                }
            }
        }
    }
    Cow::Owned(result)
}

/// The types of request that a `$csp` rule may name, which adblock-rust refuses with `$csp`.
fn is_csp_type_option(option: &str) -> bool {
    matches!(
        option.strip_prefix('~').unwrap_or(option),
        "doc" | "document" | "frame" | "subdocument"
    )
}

/// The line of a `$csp` rule without its type options, if it is one that has any.
fn csp_rule_without_type_options(line: &str) -> Option<String> {
    if !line.contains("csp") || line.starts_with('!') || line.contains("##") || line.contains("#@#") {
        return None;
    }
    let (pattern, options) = line.rsplit_once('$')?;
    let options: Vec<&str> = options.split(',').collect();
    let is_csp_rule = options
        .iter()
        .any(|option| *option == "csp" || option.starts_with("csp="));
    if !is_csp_rule || !options.iter().any(|option| is_csp_type_option(option)) {
        return None;
    }
    let kept: Vec<&str> = options
        .into_iter()
        .filter(|option| !is_csp_type_option(option))
        .collect();
    Some(format!("{pattern}${}", kept.join(",")))
}

/// The rules of a list as adblock-rust can read them: without the lines of its `!#if` branches that do not apply, and
/// with `$csp` rules that adblock-rust does not refuse.
pub(crate) fn rules_for_adblock_rust(rules: &str) -> Cow<'_, str> {
    let rules = rules_that_apply(rules);
    if !rules.contains("csp") {
        return rules;
    }
    let mut changed = false;
    let mut result = String::with_capacity(rules.len());
    for line in rules.lines() {
        match csp_rule_without_type_options(line) {
            Some(rewritten) => {
                changed = true;
                result.push_str(&rewritten);
            }
            None => result.push_str(line),
        }
        result.push('\n');
    }
    if changed { Cow::Owned(result) } else { rules }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditions() {
        for (condition, holds) in [
            ("ext_ublock", true),
            ("env_chromium", true),
            ("cap_user_stylesheet", true),
            ("env_firefox", false),
            ("env_safari", false),
            ("env_mobile", false),
            ("ext_ubol", false),
            ("cap_html_filtering", false),
            ("cap_ipaddress", false),
            ("false", false),
            ("unknown_token", false),
            ("!env_firefox", true),
            ("!!ext_ublock", true),
            ("(ext_ublock || adguard)", true),
            ("ext_ubol || env_safari", false),
            ("ext_ublock && !env_mobile", true),
            ("ext_ublock && env_mobile", false),
            ("!(env_firefox || env_safari) && ext_ublock", true),
            ("(ext_ublock", false),
            ("ext_ublock)", false),
            ("ext_ublock &&", false),
            ("ext_ublock env_chromium", false),
            ("ext-ublock", false),
            ("", false),
        ] {
            assert_eq!(Expression::evaluate(condition), holds, "{condition}");
        }
    }

    #[test]
    fn keeps_the_branches_that_apply() {
        let rules = "\
a
!#if env_firefox
firefox
!#else
not-firefox
!#endif
!#if ext_ubol
lite
!#endif
!#if !ext_ubol
!#if env_mobile
mobile
!#else
desktop
!#endif
after-nested
!#endif
!#if false
!#if ext_ublock
inside-false
!#else
else-inside-false
!#endif
!#endif
z
";
        assert_eq!(rules_that_apply(rules), "a\nnot-firefox\ndesktop\nafter-nested\nz\n");
    }

    #[test]
    fn leaves_lists_without_directives_as_they_are() {
        assert!(matches!(
            rules_that_apply("||ads.example^\nsite.example##.ad\n"),
            Cow::Borrowed(_)
        ));
        assert_eq!(
            rules_that_apply("! !#if-looking comment\n!#include filters-2025.txt\n||ads.example^"),
            "! !#if-looking comment\n!#include filters-2025.txt\n||ads.example^\n"
        );
    }

    #[test]
    fn ignores_unbalanced_directives() {
        assert_eq!(rules_that_apply("a\n!#endif\n!#else\nb\n"), "a\nb\n");
        assert_eq!(rules_that_apply("a\n!#if false\nb\n"), "a\n");
    }

    #[test]
    fn csp_rules_lose_their_type_options() {
        assert_eq!(
            rules_for_adblock_rust(
                "*$doc,csp=worker-src 'none',domain=a.example\n@@||b.example^$frame,csp=worker-src 'none'\n@@||c.example/$csp,subdocument\n||d.example^$document,csp=script-src 'none'\n||e.example^$csp=script-src 'none'\n||f.example^$doc\nsite.example##.csp\n! $doc,csp=x\n"
            ),
            "*$csp=worker-src 'none',domain=a.example\n@@||b.example^$csp=worker-src 'none'\n@@||c.example/$csp\n||d.example^$csp=script-src 'none'\n||e.example^$csp=script-src 'none'\n||f.example^$doc\nsite.example##.csp\n! $doc,csp=x\n"
        );
        assert!(matches!(
            rules_for_adblock_rust("||a.example^$csp=x\n"),
            Cow::Borrowed(_)
        ));
    }
}
