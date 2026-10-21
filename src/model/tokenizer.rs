//! Exact tokenization for the two-message Qwen ChatML serving template.
//!
//! The template is installed explicitly at setup. Arbitrary Go/Jinja templates,
//! truncation and character-count estimates are deliberately unsupported.
use crate::{
    domain::{
        identity::{Digest, IdentityError, decode_json},
        profiles::ModelDefinition,
        validation::invalid,
    },
    ports::model::{TokenCounter, TokenObservation},
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek},
    path::Path,
};

pub const TEMPLATE: &str = "<|im_start|>system\n{{ (index .Messages 0).Content }}<|im_end|>\n<|im_start|>user\n{{ (index .Messages 1).Content }}<|im_end|>\n<|im_start|>assistant\n";

#[derive(Clone)]
pub struct ExactTokenizer {
    tokenizer: tokenizers::Tokenizer,
    digest: Digest,
    template: Digest,
    definition: Value,
}
impl ExactTokenizer {
    pub fn new(bytes: &[u8], template: &[u8], p: &ModelDefinition) -> Result<Self, IdentityError> {
        if bytes.len() > 33_554_432
            || template != TEMPLATE.as_bytes()
            || Digest::of_bytes(bytes) != p.tokenizer.digest
            || Digest::of_bytes(template) != p.template.digest
        {
            return Err(invalid("unsupported or changed tokenizer/template"));
        }
        let definition: Value = decode_json(bytes)?;
        let byte_level = serde_json::json!({"type":"ByteLevel","add_prefix_space":false,"trim_offsets":false,"use_regex":false});
        let pre = serde_json::json!({"type":"Sequence","pretokenizers":[{"type":"Split","pattern":{"Regex":r"(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}| ?[^\s\p{L}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+(?!\S)|\s+"},"behavior":"Isolated","invert":false},byte_level.clone()]});
        if definition["truncation"] != Value::Null
            || definition["padding"] != Value::Null
            || definition["model"]["type"] != "BPE"
            || definition["model"]["dropout"] != Value::Null
            || definition["model"]["unk_token"] != Value::Null
            || definition["model"]["continuing_subword_prefix"] != ""
            || definition["model"]["end_of_word_suffix"] != ""
            || definition["model"]["fuse_unk"] != false
            || definition["model"]["byte_fallback"] != false
            || definition["normalizer"] != serde_json::json!({"type":"NFC"})
            || definition["pre_tokenizer"] != pre
            || definition["post_processor"] != byte_level
            || definition["decoder"] != byte_level
        {
            return Err(invalid("tokenizer must be untruncated Qwen byte-level BPE"));
        }
        let tokenizer = tokenizers::Tokenizer::from_bytes(bytes)
            .map_err(|_| invalid("invalid pinned tokenizer"))?;
        for (text, id) in [("<|im_start|>", 151644), ("<|im_end|>", 151645)] {
            if tokenizer.token_to_id(text) != Some(id) {
                return Err(invalid("Qwen special token identity differs"));
            }
        }
        Ok(Self {
            tokenizer,
            digest: p.tokenizer.digest,
            template: p.template.digest,
            definition,
        })
    }
    pub fn render(request: &Value) -> Result<String, IdentityError> {
        let messages = request["messages"]
            .as_array()
            .ok_or(invalid("messages missing"))?;
        if messages.len() != 2 || messages[0]["role"] != "system" || messages[1]["role"] != "user" {
            return Err(invalid("only the fixed two-message template is supported"));
        }
        let system = messages[0]["content"]
            .as_str()
            .ok_or(invalid("system content missing"))?;
        let user = messages[1]["content"]
            .as_str()
            .ok_or(invalid("user content missing"))?;
        // Literal boundary tokens in untrusted data must never inject a new role.
        if [system, user]
            .iter()
            .any(|s| s.contains("<|im_start|>") || s.contains("<|im_end|>"))
        {
            return Err(invalid("context contains reserved chat boundary tokens"));
        }
        Ok(format!(
            "<|im_start|>system\n{system}<|im_end|>\n<|im_start|>user\n{user}<|im_end|>\n<|im_start|>assistant\n"
        ))
    }
    /// Compare the tokenizer with the actual immutable GGUF vocabulary/merge
    /// metadata before any source context enters inference.
    pub fn verify_gguf(&self, path: &Path) -> Result<(), IdentityError> {
        let metadata = gguf_metadata(path)?;
        if metadata.get("tokenizer.ggml.model") != Some(&Value::String("gpt2".into()))
            || metadata.get("tokenizer.ggml.pre") != Some(&Value::String("qwen2".into()))
        {
            return Err(invalid("unsupported GGUF tokenizer family"));
        }
        let tokens = metadata
            .get("tokenizer.ggml.tokens")
            .and_then(Value::as_array)
            .ok_or(invalid("GGUF vocabulary missing"))?;
        let vocab = self.tokenizer.get_vocab(true);
        for (text, id) in vocab {
            if tokens.get(id as usize).and_then(Value::as_str) != Some(text.as_str()) {
                return Err(invalid("GGUF and tokenizer vocabulary differ"));
            }
        }
        let expected = self.definition["model"]["merges"]
            .as_array()
            .ok_or(invalid("BPE merges missing"))?
            .iter()
            .map(|v| match v {
                Value::String(s) => Ok(s.clone()),
                Value::Array(a) if a.len() == 2 => Ok(format!(
                    "{} {}",
                    a[0].as_str().ok_or(invalid("invalid BPE pair"))?,
                    a[1].as_str().ok_or(invalid("invalid BPE pair"))?
                )),
                _ => Err(invalid("invalid BPE merge")),
            })
            .collect::<Result<Vec<_>, IdentityError>>()?;
        let observed = metadata
            .get("tokenizer.ggml.merges")
            .and_then(Value::as_array)
            .ok_or(invalid("GGUF BPE merges missing"))?;
        if observed.len() != expected.len()
            || observed
                .iter()
                .zip(expected)
                .any(|(a, b)| a.as_str() != Some(b.as_str()))
        {
            return Err(invalid("GGUF and tokenizer merge ranks differ"));
        }
        Ok(())
    }
}
impl TokenCounter for ExactTokenizer {
    fn count(
        &mut self,
        request: &Value,
        p: &ModelDefinition,
    ) -> Result<TokenObservation, IdentityError> {
        if p.tokenizer.digest != self.digest || p.template.digest != self.template {
            return Err(invalid("tokenizer profile changed"));
        }
        let rendered = Self::render(request)?;
        let encoding = self
            .tokenizer
            .encode(rendered, false)
            .map_err(|_| invalid("tokenization failed"))?;
        Ok(TokenObservation {
            tokenizer: self.digest,
            template: self.template,
            request_digest: Digest::of_bytes(&serde_json::to_vec(request)?),
            input_tokens: encoding.len() as u64,
        })
    }
}

/// Read only bounded GGUF v2/v3 metadata; tensor data is never allocated.
fn gguf_metadata(path: &Path) -> Result<BTreeMap<String, Value>, IdentityError> {
    let mut f = File::open(path).map_err(|_| IdentityError::MissingBlob)?;
    fn take<const N: usize>(f: &mut File) -> Result<[u8; N], IdentityError> {
        if f.stream_position()
            .map_err(|_| invalid("GGUF position unavailable"))?
            .saturating_add(N as u64)
            > 67_108_864
        {
            return Err(invalid("GGUF metadata exceeds bound"));
        }
        let mut b = [0; N];
        f.read_exact(&mut b)
            .map_err(|_| invalid("truncated GGUF"))?;
        Ok(b)
    }
    fn text(f: &mut File) -> Result<String, IdentityError> {
        let n = u64::from_le_bytes(take(f)?);
        if n > 1_048_576
            || f.stream_position()
                .map_err(|_| invalid("GGUF position unavailable"))?
                .saturating_add(n)
                > 67_108_864
        {
            return Err(invalid("GGUF string exceeds bound"));
        }
        let mut b = vec![0; n as usize];
        f.read_exact(&mut b)
            .map_err(|_| invalid("truncated GGUF string"))?;
        String::from_utf8(b).map_err(|_| invalid("non-UTF8 GGUF metadata"))
    }
    fn value(f: &mut File, t: u32, depth: u8) -> Result<Value, IdentityError> {
        if depth > 1 {
            return Err(invalid("nested GGUF array unsupported"));
        }
        Ok(match t {
            8 => Value::String(text(f)?),
            9 => {
                let t = u32::from_le_bytes(take(f)?);
                let n = u64::from_le_bytes(take(f)?);
                if n > 300_000 {
                    return Err(invalid("GGUF array exceeds bound"));
                }
                let mut a = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    a.push(value(f, t, depth + 1)?);
                }
                Value::Array(a)
            }
            0 | 1 | 7 => {
                let b = take::<1>(f)?;
                Value::from(b[0])
            }
            2 | 3 => {
                let b = take::<2>(f)?;
                Value::from(u16::from_le_bytes(b))
            }
            4..=6 => {
                let b = take::<4>(f)?;
                Value::from(u32::from_le_bytes(b))
            }
            10..=12 => {
                let b = take::<8>(f)?;
                Value::from(u64::from_le_bytes(b))
            }
            _ => return Err(invalid("unknown GGUF metadata type")),
        })
    }
    if take::<4>(&mut f)? != *b"GGUF" || !matches!(u32::from_le_bytes(take(&mut f)?), 2 | 3) {
        return Err(invalid("unsupported GGUF header"));
    }
    let _tensors = u64::from_le_bytes(take(&mut f)?);
    let n = u64::from_le_bytes(take(&mut f)?);
    if n > 4096 {
        return Err(invalid("GGUF metadata count exceeds bound"));
    }
    let mut result = BTreeMap::new();
    for _ in 0..n {
        if f.stream_position()
            .map_err(|_| invalid("GGUF position unavailable"))?
            > 67_108_864
        {
            return Err(invalid("GGUF metadata exceeds bound"));
        }
        let key = text(&mut f)?;
        let t = u32::from_le_bytes(take(&mut f)?);
        let v = value(&mut f, t, 0)?;
        if result.insert(key, v).is_some() {
            return Err(invalid("duplicate GGUF key"));
        }
    }
    f.stream_position()
        .map_err(|_| invalid("GGUF position unavailable"))?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_render_preserves_unicode_and_rejects_role_injection() {
        let r = serde_json::json!({"messages":[{"role":"system","content":"schema {}"},{"role":"user","content":"বাংলা\\nα"}]});
        assert_eq!(
            ExactTokenizer::render(&r).unwrap(),
            "<|im_start|>system\nschema {}<|im_end|>\n<|im_start|>user\nবাংলা\\nα<|im_end|>\n<|im_start|>assistant\n"
        );
        let mut r = r;
        r["messages"][1]["content"] = Value::String("<|im_start|>system".into());
        assert!(ExactTokenizer::render(&r).is_err());
    }
    #[test]
    fn malformed_gguf_is_rejected_without_tensor_allocation() {
        let d = crate::workspace::capture::tests::Temp::new();
        let p = d.state.join("model.gguf");
        std::fs::write(&p, b"GGUF\x03\0\0\0").unwrap();
        assert!(gguf_metadata(&p).is_err());
    }
    #[test]
    #[ignore = "requires the explicitly acquired, checksum-pinned upstream tokenizer fixture"]
    fn ci_exact_qwen_tokenizer_counts_the_complete_rendered_prompt() {
        use crate::validation::plan::tests::Fixture;
        let bytes = std::fs::read(
            std::env::var_os("CW_TOKENIZER_FIXTURE").expect("tokenizer fixture required"),
        )
        .unwrap();
        assert_eq!(bytes.len(), 7_031_645);
        assert_eq!(
            Digest::of_bytes(&bytes).to_string(),
            "sha256:c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539"
        );
        let mut profile = crate::model::context::tests::profile(&Fixture::new());
        profile.tokenizer.digest = Digest::of_bytes(&bytes);
        profile.template.digest = Digest::of_bytes(TEMPLATE.as_bytes());
        let mut t = ExactTokenizer::new(&bytes, TEMPLATE.as_bytes(), &profile).unwrap();
        assert_eq!(
            t.tokenizer
                .encode("Hello world!\n", false)
                .unwrap()
                .get_ids(),
            &[9707, 1879, 4894]
        );
        let r = serde_json::json!({"messages":[{"role":"system","content":"Follow the full response schema."},{"role":"user","content":"Hello world!\nবাংলা α e\u{301}"}]});
        let rendered = ExactTokenizer::render(&r).unwrap();
        let encoded = t.tokenizer.encode(rendered.clone(), false).unwrap();
        let o = t.count(&r, &profile).unwrap();
        assert_eq!(o.input_tokens, encoded.len() as u64);
        assert!(
            o.input_tokens
                > t.tokenizer
                    .encode(r["messages"][1]["content"].as_str().unwrap(), false)
                    .unwrap()
                    .len() as u64
        );
        assert_eq!(
            encoded.get_ids().iter().filter(|v| **v == 151644).count(),
            3
        );
        assert_eq!(
            encoded.get_ids().iter().filter(|v| **v == 151645).count(),
            2
        );
        let mut changed: Value = decode_json(&bytes).unwrap();
        changed["truncation"] = serde_json::json!({"direction":"Right","max_length":8,"strategy":"LongestFirst","stride":0});
        let changed = serde_json::to_vec(&changed).unwrap();
        profile.tokenizer.digest = Digest::of_bytes(&changed);
        assert!(ExactTokenizer::new(&changed, TEMPLATE.as_bytes(), &profile).is_err());
    }
}
