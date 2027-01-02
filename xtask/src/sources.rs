//! Source lint (`cargo xtask lint-sources`, plan §6.2): product crates never
//! resolve names, open sockets or spawn processes (INV-3, INV-11), and only the
//! gate mints permits (INV-96).
//!
//! Files are parsed with `syn` and inspected via the syntax tree (plus macro
//! token streams), so comments, doc comments and string literals are ignored
//! while brace imports, multi-line imports, aliases, turbofish calls and
//! `Self::new` inside `permit.rs` are caught.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use proc_macro2::{Spacing, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{ExprMethodCall, ExprPath, ItemImpl, ItemType, ItemUse, Macro, Type, TypePath, UseTree};

/// Names that must not appear in product sources, with the rule each enforces.
pub const FORBIDDEN: &[(&str, &str)] = &[
    (
        "process::Command",
        "INV-11: product crates spawn no processes",
    ),
    ("to_socket_addrs", "INV-3: no name resolution"),
    ("lookup_host", "INV-3: no name resolution"),
    ("TcpStream", "INV-3: no direct sockets"),
    ("TcpListener", "INV-3: no direct sockets"),
    ("UdpSocket", "INV-3: no direct sockets"),
    ("ToSocketAddrs", "INV-3: no name resolution"),
];

/// Single path/method segments banned anywhere in product sources.
const FORBIDDEN_SEGMENTS: &[(&str, &str)] = &[
    ("to_socket_addrs", "INV-3: no name resolution"),
    ("lookup_host", "INV-3: no name resolution"),
    ("TcpStream", "INV-3: no direct sockets"),
    ("TcpListener", "INV-3: no direct sockets"),
    ("UdpSocket", "INV-3: no direct sockets"),
    ("ToSocketAddrs", "INV-3: no name resolution"),
];

/// The only file that may call `Permit::new`.
pub const PERMIT_MINTER: &str = "crates/corro-kernel/src/gate.rs";

/// The file that defines `Permit`; `Self::new` inside `impl Permit` is checked here.
const PERMIT_DEF: &str = "crates/corro-kernel/src/permit.rs";

/// The sole file in `corro-server` allowed to bind a `TcpListener` (P1.3).
pub const SERVER_LISTENER_FILE: &str = "crates/corro-server/src/listen.rs";

fn forbidden_segment_rule(name: &str) -> Option<&'static str> {
    FORBIDDEN_SEGMENTS
        .iter()
        .find_map(|(needle, rule)| (*needle == name).then_some(*rule))
}

fn type_last_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(type_path) => type_path
            .path
            .segments
            .last()
            .map(|seg| seg.ident.to_string()),
        Type::Reference(reference) => type_last_ident(&reference.elem),
        Type::Group(group) => type_last_ident(&group.elem),
        Type::Paren(paren) => type_last_ident(&paren.elem),
        _ => None,
    }
}

#[derive(Default)]
struct AliasCollector {
    process_aliases: BTreeSet<String>,
    permit_aliases: BTreeSet<String>,
    net_aliases: BTreeSet<String>,
    type_aliases: Vec<(String, String)>,
}

impl AliasCollector {
    fn collect_use_tree(&mut self, prefix: &mut Vec<String>, tree: &UseTree) {
        match tree {
            UseTree::Path(path) => {
                prefix.push(path.ident.to_string());
                self.collect_use_tree(prefix, &path.tree);
                prefix.pop();
            }
            UseTree::Group(group) => {
                for item in &group.items {
                    self.collect_use_tree(prefix, item);
                }
            }
            UseTree::Name(name) => {
                let ident = name.ident.to_string();
                let _ = (prefix, ident);
            }
            UseTree::Rename(rename) => {
                let original = rename.ident.to_string();
                let alias = rename.rename.to_string();
                if original == "process" {
                    self.process_aliases.insert(alias);
                } else if original == "net" {
                    self.net_aliases.insert(alias);
                } else if original == "Permit" {
                    self.permit_aliases.insert(alias);
                }
            }
            UseTree::Glob(_) => {}
        }
    }

    fn resolve_type_aliases(&mut self) {
        let mut changed = true;
        while changed {
            changed = false;
            for (alias, target) in &self.type_aliases {
                if (target == "Permit" || self.permit_aliases.contains(target))
                    && self.permit_aliases.insert(alias.clone())
                {
                    changed = true;
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for AliasCollector {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        let mut prefix = Vec::new();
        self.collect_use_tree(&mut prefix, &node.tree);
        visit::visit_item_use(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast ItemType) {
        if let Some(target) = type_last_ident(&node.ty) {
            self.type_aliases.push((node.ident.to_string(), target));
        }
        visit::visit_item_type(self, node);
    }
}

struct LintVisitor<'a> {
    relative: &'a str,
    allow_permit_new: bool,
    allow_tcp_listener: bool,
    is_permit_def: bool,
    in_permit_impl: bool,
    aliases: &'a AliasCollector,
    problems: Vec<String>,
}

impl<'a> LintVisitor<'a> {
    fn report(&mut self, line: usize, message: impl std::fmt::Display) {
        self.problems
            .push(format!("{}:{line}: {message}", self.relative));
    }

    fn is_process_mod(&self, name: &str) -> bool {
        name == "process" || self.aliases.process_aliases.contains(name)
    }

    fn is_net_mod(&self, name: &str) -> bool {
        name == "net" || self.aliases.net_aliases.contains(name)
    }

    fn is_permit_type(&self, name: &str) -> bool {
        name == "Permit" || self.aliases.permit_aliases.contains(name)
    }

    fn check_segment_list(&mut self, segments: &[(String, usize)], check_self: bool) {
        for (name, line) in segments {
            if self.allow_tcp_listener && name == "TcpListener" {
                continue;
            }
            if let Some(rule) = forbidden_segment_rule(name) {
                self.report(*line, format!("`{name}` ({rule})"));
            }
        }
        for pair in segments.windows(2) {
            let (first, _) = &pair[0];
            let (second, line) = &pair[1];
            if self.is_process_mod(first) && second == "Command" {
                self.report(
                    *line,
                    "`process::Command` (INV-11: product crates spawn no processes)",
                );
            }
            if !self.allow_permit_new && self.is_permit_type(first) && second == "new" {
                self.report(
                    *line,
                    format!("`Permit::new` outside {PERMIT_MINTER} (INV-96)"),
                );
            }
            if check_self && first == "Self" && second == "new" {
                self.report(
                    *line,
                    format!("`Self::new` inside impl Permit in {PERMIT_DEF} (INV-96)"),
                );
            }
        }
    }

    fn check_use_tree(&mut self, prefix: &mut Vec<(String, usize)>, tree: &UseTree) {
        match tree {
            UseTree::Path(path) => {
                let name = path.ident.to_string();
                let line = path.ident.span().start().line;
                if !(self.allow_tcp_listener && name == "TcpListener")
                    && let Some(rule) = forbidden_segment_rule(&name)
                {
                    self.report(line, format!("`{name}` ({rule})"));
                }
                prefix.push((name, line));
                self.check_use_tree(prefix, &path.tree);
                prefix.pop();
            }
            UseTree::Group(group) => {
                for item in &group.items {
                    self.check_use_tree(prefix, item);
                }
            }
            UseTree::Name(name) => {
                prefix.push((name.ident.to_string(), name.ident.span().start().line));
                self.check_segment_list(prefix, false);
                prefix.pop();
            }
            UseTree::Rename(rename) => {
                prefix.push((rename.ident.to_string(), rename.ident.span().start().line));
                self.check_segment_list(prefix, false);
                prefix.pop();
            }
            UseTree::Glob(glob) => {
                let line = glob.star_token.span.start().line;
                if let Some((last, _)) = prefix.last() {
                    if self.is_process_mod(last) {
                        self.report(
                            line,
                            "`process::*` (INV-11: product crates spawn no processes)",
                        );
                    } else if self.is_net_mod(last) {
                        self.report(
                            line,
                            "`net::*` (INV-3: no direct sockets or name resolution)",
                        );
                    }
                }
            }
        }
    }

    fn check_qself_path(&mut self, qself: Option<&syn::QSelf>, path: &syn::Path) {
        let segments: Vec<(String, usize)> = path
            .segments
            .iter()
            .map(|seg| (seg.ident.to_string(), seg.ident.span().start().line))
            .collect();
        self.check_segment_list(&segments, self.is_permit_def && self.in_permit_impl);
        if let Some(qself) = qself
            && let Some(first) = segments.first()
            && first.0 == "new"
            && let Some(ty_name) = type_last_ident(&qself.ty)
        {
            if !self.allow_permit_new && self.is_permit_type(&ty_name) {
                self.report(
                    first.1,
                    format!("`Permit::new` outside {PERMIT_MINTER} (INV-96)"),
                );
            } else if self.is_permit_def && self.in_permit_impl && ty_name == "Self" {
                self.report(
                    first.1,
                    format!("`Self::new` inside impl Permit in {PERMIT_DEF} (INV-96)"),
                );
            }
        }
    }

    fn check_token_stream(&mut self, stream: TokenStream) {
        let tokens: Vec<TokenTree> = stream.into_iter().collect();
        let mut index = 0;
        while index < tokens.len() {
            match &tokens[index] {
                TokenTree::Group(group) => {
                    self.check_token_stream(group.stream());
                    index += 1;
                }
                TokenTree::Ident(_) => {
                    let (chain, next) = read_token_path(&tokens, index);
                    self.check_segment_list(&chain, self.is_permit_def && self.in_permit_impl);
                    index = next;
                }
                _ => {
                    index += 1;
                }
            }
        }
    }
}

fn is_path_sep(tokens: &[TokenTree], index: usize) -> bool {
    matches!(
        (tokens.get(index), tokens.get(index + 1)),
        (Some(TokenTree::Punct(first)), Some(TokenTree::Punct(second)))
            if first.as_char() == ':'
                && first.spacing() == Spacing::Joint
                && second.as_char() == ':'
    )
}

/// Skips balanced `<...>` generic or turbofish arguments when starting at `<`.
fn skip_angle_group(tokens: &[TokenTree], start: usize) -> usize {
    if !matches!(tokens.get(start), Some(TokenTree::Punct(p)) if p.as_char() == '<') {
        return start;
    }
    let mut depth = 0_usize;
    let mut index = start;
    while let Some(token) = tokens.get(index) {
        if let TokenTree::Punct(punct) = token {
            match punct.as_char() {
                '<' => depth += 1,
                '>' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return index + 1;
                    }
                }
                _ => {}
            }
        }
        index += 1;
    }
    index
}

fn read_token_path(tokens: &[TokenTree], start: usize) -> (Vec<(String, usize)>, usize) {
    let mut chain = Vec::new();
    let mut index = start;
    while let Some(TokenTree::Ident(ident)) = tokens.get(index) {
        chain.push((ident.to_string(), ident.span().start().line));
        index += 1;
        if is_path_sep(tokens, index) {
            let after_sep = index + 2;
            let after_generics = skip_angle_group(tokens, after_sep);
            if after_generics > after_sep {
                if is_path_sep(tokens, after_generics) {
                    index = after_generics + 2;
                    continue;
                }
                break;
            }
            index = after_sep;
        } else {
            break;
        }
    }
    (chain, index.max(start + 1))
}

impl<'ast> Visit<'ast> for LintVisitor<'_> {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        let mut prefix = Vec::new();
        self.check_use_tree(&mut prefix, &node.tree);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if let Some((_, trait_path, _)) = &node.trait_ {
            self.check_qself_path(None, trait_path);
        }
        let was_in_permit_impl = self.in_permit_impl;
        if self.is_permit_def
            && type_last_ident(&node.self_ty).is_some_and(|name| self.is_permit_type(&name))
        {
            self.in_permit_impl = true;
        }
        visit::visit_item_impl(self, node);
        self.in_permit_impl = was_in_permit_impl;
    }

    fn visit_trait_bound(&mut self, node: &'ast syn::TraitBound) {
        self.check_qself_path(None, &node.path);
        visit::visit_trait_bound(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast ExprPath) {
        self.check_qself_path(node.qself.as_ref(), &node.path);
        visit::visit_expr_path(self, node);
    }

    fn visit_type_path(&mut self, node: &'ast TypePath) {
        self.check_qself_path(node.qself.as_ref(), &node.path);
        visit::visit_type_path(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let name = node.method.to_string();
        if let Some(rule) = forbidden_segment_rule(&name) {
            self.report(
                node.method.span().start().line,
                format!("`.{name}()` ({rule})"),
            );
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        self.check_token_stream(node.tokens.clone());
        visit::visit_macro(self, node);
    }
}

/// Checks one source file given its path relative to the workspace root.
pub fn check_file(relative: &str, text: &str) -> Vec<String> {
    let syntax = match syn::parse_file(text) {
        Ok(file) => file,
        Err(error) => {
            let line = error.span().start().line;
            return vec![format!("{relative}:{line}: parse error: {error}")];
        }
    };
    let mut aliases = AliasCollector::default();
    aliases.visit_file(&syntax);
    aliases.resolve_type_aliases();
    let mut visitor = LintVisitor {
        relative,
        allow_permit_new: relative == PERMIT_MINTER,
        allow_tcp_listener: relative == SERVER_LISTENER_FILE,
        is_permit_def: relative == PERMIT_DEF,
        in_permit_impl: false,
        aliases: &aliases,
        problems: Vec::new(),
    };
    visitor.visit_file(&syntax);
    visitor.problems
}

fn walk(root: &Path, dir: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            walk(root, &path, problems)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            problems.extend(check_file(&relative, &text));
        }
    }
    Ok(())
}

/// Checks `crates/*/src/**/*.rs`.
pub fn check(root: &Path) -> Result<Vec<String>, String> {
    let crates = root.join("crates");
    let mut problems = Vec::new();
    let mut members: Vec<_> = fs::read_dir(&crates)
        .map_err(|e| format!("{}: {e}", crates.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("src"))
        .filter(|src| src.is_dir())
        .collect();
    members.sort();
    for src in members {
        walk(root, &src, &mut problems)?;
    }
    Ok(problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_calls_are_reported_and_comments_ignored() {
        let text = "use std::process::Command;\n// TcpStream in a comment\nfn f() { let _ = TcpStream::connect(a); }\n";
        let problems = check_file("crates/x/src/lib.rs", text);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].starts_with("crates/x/src/lib.rs:1:"));
        assert!(problems[1].starts_with("crates/x/src/lib.rs:3:"));
    }

    #[test]
    fn only_the_gate_mints_permits() {
        let call = "fn f() { let _ = Permit::new(a, b, c, d); }\n";
        assert!(check_file(PERMIT_MINTER, call).is_empty());
        assert_eq!(
            check_file("crates/corro-pipeline/src/lib.rs", call).len(),
            1
        );
        assert!(
            check_file(
                "crates/x/src/lib.rs",
                "/// Permit::new(x)\npub fn ok() {}\n"
            )
            .is_empty()
        );
    }

    #[test]
    fn brace_multiline_aliased_and_turbofish_bypasses_are_caught() {
        let cases = [
            (
                "crates/x/src/lib.rs",
                "use std::process::{Command, Stdio};\n",
                "process::Command",
            ),
            (
                "crates/x/src/lib.rs",
                "use std::process::{\n    Stdio,\n    Command as Cmd,\n};\n",
                "process::Command",
            ),
            (
                "crates/x/src/lib.rs",
                "use std::process as p;\nfn f() { let _ = p::Command::new(\"sh\"); }\n",
                "process::Command",
            ),
            (
                "crates/x/src/lib.rs",
                "use std::process::*;\n",
                "process::*",
            ),
            ("crates/x/src/lib.rs", "use std::net::*;\n", "net::*"),
            (
                "crates/x/src/lib.rs",
                "use std::net::TcpListener;\n",
                "TcpListener",
            ),
            (
                "crates/x/src/lib.rs",
                "fn f<T: std::net::ToSocketAddrs>(_: T) {}\n",
                "ToSocketAddrs",
            ),
            (
                "crates/x/src/lib.rs",
                "fn f() { let _ = Permit::<ScaAnalyze>::new(a, b, c, d); }\n",
                "Permit::new",
            ),
            (
                "crates/x/src/lib.rs",
                "use crate::permit::Permit as P;\nfn f() { let _ = P::new(a, b, c, d); }\n",
                "Permit::new",
            ),
            (
                "crates/corro-kernel/src/permit.rs",
                "impl<A: Action> Permit<A> { fn dup() -> Self { Self::new(a, b, c, d) } }\n",
                "Self::new",
            ),
            (
                "crates/x/src/lib.rs",
                "fn f() { let _ = vec![std::net::TcpStream::connect(\"a:1\")]; }\n",
                "TcpStream",
            ),
            (
                "crates/x/src/lib.rs",
                "fn f() { let _ = \"a:1\".to_socket_addrs(); }\n",
                "to_socket_addrs",
            ),
            (
                "crates/x/src/lib.rs",
                "fn f() { let _ = Permit::<ScaAnalyze>::new; }\n",
                "Permit::new",
            ),
            (
                "crates/x/src/lib.rs",
                "type P = Permit<ScaAnalyze>;\nfn f() { let _ = P::new(a, b, c, d); }\n",
                "Permit::new",
            ),
        ];
        for (path, source, expected) in cases {
            let problems = check_file(path, source);
            assert!(
                !problems.is_empty() && problems.iter().any(|p| p.contains(expected)),
                "expected {expected} for:\n{source}\ngot: {problems:?}"
            );
        }
    }

    #[test]
    fn strings_block_comments_and_unqualified_clap_command_are_ignored() {
        let source = r#"
/* std::process::Command TcpStream Permit::new */
use clap::Command;
fn f() {
    let _ = "std::process::Command TcpListener Permit::new";
    let _ = Command::new("corro");
    let _ = std::process::ExitCode::SUCCESS;
}
"#;
        assert!(
            check_file("crates/corro/src/lib.rs", source).is_empty(),
            "got: {:?}",
            check_file("crates/corro/src/lib.rs", source)
        );
    }

    #[test]
    fn syntax_errors_are_reported() {
        let problems = check_file("crates/x/src/lib.rs", "fn broken( {");
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("parse error"), "{problems:?}");
    }

    #[test]
    fn tcp_listener_is_allowed_only_in_server_listen_file() {
        let listener = "use tokio::net::TcpListener;\nasync fn b(a: &str) { let _ = TcpListener::bind(a).await; }\n";
        assert!(check_file(SERVER_LISTENER_FILE, listener).is_empty());
        assert!(!check_file("crates/corro-server/src/main.rs", listener).is_empty());
        assert!(!check_file("crates/corro-kernel/src/lib.rs", listener).is_empty());
        let stream = "use tokio::net::TcpStream;\nasync fn c(a: &str) { let _ = TcpStream::connect(a).await; }\n";
        assert!(!check_file(SERVER_LISTENER_FILE, stream).is_empty());
    }
}
