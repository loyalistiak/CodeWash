//! Compiler-lexer-backed, exact standalone Rust comment discovery.
//!
//! Runtime literals and doc comments never become optional markers. Malformed
//! or unsupported lexical constructs suppress removal eligibility for the file.
use super::{CommentForm, Mark, MarkerRule, Scan, invalid, rule_scope};
use crate::{
    domain::{
        identity::{IdentityError, RelativePath},
        records::FindingCategory,
    },
    policy::evaluate::ContentStatus,
};
use ra_ap_rustc_lexer::{self as lexer, FrontmatterAllowed, LiteralKind, TokenKind};
pub fn valid_literal(literal: &str, form: CommentForm) -> bool {
    let mut t = lexer::tokenize(literal, FrontmatterAllowed::No);
    let Some(token) = t.next() else {
        return false;
    };
    t.next().is_none()
        && token.len as usize == literal.len()
        && matches!(
            (form, token.kind),
            (
                CommentForm::LineComment,
                TokenKind::LineComment { doc_style: None }
            ) | (
                CommentForm::BlockComment,
                TokenKind::BlockComment {
                    doc_style: None,
                    terminated: true
                }
            )
        )
}
fn malformed(kind: TokenKind) -> bool {
    match kind {
        TokenKind::BlockComment {
            terminated: false, ..
        }
        | TokenKind::Unknown
        | TokenKind::UnknownPrefix
        | TokenKind::UnknownPrefixLifetime
        | TokenKind::GuardedStrPrefix
        | TokenKind::InvalidIdent
        | TokenKind::Frontmatter { .. } => true,
        TokenKind::Literal { kind, .. } => matches!(
            kind,
            LiteralKind::Char { terminated: false }
                | LiteralKind::Byte { terminated: false }
                | LiteralKind::Str { terminated: false }
                | LiteralKind::ByteStr { terminated: false }
                | LiteralKind::CStr { terminated: false }
                | LiteralKind::RawStr { n_hashes: None }
                | LiteralKind::RawByteStr { n_hashes: None }
                | LiteralKind::RawCStr { n_hashes: None }
                | LiteralKind::Int {
                    empty_int: true,
                    ..
                }
                | LiteralKind::Float {
                    empty_exponent: true,
                    ..
                }
        ),
        _ => false,
    }
}
pub fn scan(
    text: &str,
    path: &RelativePath,
    rules: &[MarkerRule],
    guard: &mut impl FnMut() -> Result<(), IdentityError>,
) -> Result<Scan, IdentityError> {
    let mut offset = lexer::strip_shebang(text).unwrap_or(0);
    let mut marks = vec![];
    for token in lexer::tokenize(&text[offset..], FrontmatterAllowed::Yes) {
        guard()?;
        let start = offset;
        offset = offset
            .checked_add(token.len as usize)
            .ok_or_else(|| invalid("Rust token offset overflow"))?;
        if malformed(token.kind) {
            return Ok(Scan {
                marks: vec![Mark::unsupported()],
                complete: false,
            });
        }
        let (form, doc) = match token.kind {
            TokenKind::LineComment { doc_style } => (CommentForm::LineComment, doc_style.is_some()),
            TokenKind::BlockComment { doc_style, .. } => {
                (CommentForm::BlockComment, doc_style.is_some())
            }
            _ => continue,
        };
        let comment = &text[start..offset];
        if doc || super::protections::protected_text(comment) {
            marks.push(Mark {
                category: FindingCategory::ProtectedNotice,
                range: Some((start, offset)),
                rule_id: None,
                content: ContentStatus::Protected,
                summary: "Rust documentation, notice or directive is preserved.",
            });
            continue;
        }
        let line_start = text[..start].rfind('\n').map_or(0, |n| n + 1);
        let line_end = text[offset..]
            .find('\n')
            .map_or(text.len(), |n| offset + n + 1);
        let standalone = text[line_start..start]
            .bytes()
            .all(|b| b == b' ' || b == b'\t')
            && text[offset..line_end]
                .bytes()
                .all(|b| b == b' ' || b == b'\t' || b == b'\r' || b == b'\n');
        let literal = if form == CommentForm::LineComment {
            comment.strip_suffix('\r').unwrap_or(comment)
        } else {
            comment
        };
        let matched = rules
            .iter()
            .filter(|r| r.form == form && r.literal == literal && rule_scope(&r.scope, path))
            .collect::<Vec<_>>();
        if standalone && matched.len() == 1 {
            marks.push(Mark{category:FindingCategory::ExplicitMarker,range:Some((line_start,line_end)),rule_id:Some(matched[0].rule_id.clone()),content:ContentStatus::OptionalMarker,summary:"Exact registered standalone Rust comment marker; policy and authority still govern removal."});
        } else if !matched.is_empty()
            || ["generated by", "watermark", "generated-by"]
                .iter()
                .any(|s| comment.to_ascii_lowercase().contains(s))
        {
            marks.push(Mark {
                category: FindingCategory::Unknown,
                range: Some((start, offset)),
                rule_id: None,
                content: ContentStatus::Ambiguous,
                summary: "Unregistered, ambiguous or inline marker is preserved pending review.",
            });
        }
    }
    Ok(Scan {
        marks,
        complete: true,
    })
}
