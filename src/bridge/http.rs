//! Bounded HTTP/1.1 transport to one inference-namespace loopback address.
use crate::domain::{
    identity::{IdentityError, decode_json},
    model::MAX_FRAME,
    validation::invalid,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    time::{Duration, Instant},
};
const MAX_HEADERS: usize = 16384;
/// This enum, not a URL supplied by source/model text, selects the API route.
pub(crate) enum Route {
    Version,
    Tags,
    Ps,
    Show(Value),
    Chat(Value),
}
impl Route {
    fn parts(&self) -> (&'static str, &'static str, Option<&Value>) {
        match self {
            Self::Version => ("GET", "/api/version", None),
            Self::Tags => ("GET", "/api/tags", None),
            Self::Ps => ("GET", "/api/ps", None),
            Self::Show(v) => ("POST", "/api/show", Some(v)),
            Self::Chat(v) => ("POST", "/api/chat", Some(v)),
        }
    }
}
fn io<T>(v: std::io::Result<T>) -> Result<T, IdentityError> {
    v.map_err(|_| invalid("local model transport failed or timed out"))
}
fn line(input: &mut impl BufRead, max: usize) -> Result<Vec<u8>, IdentityError> {
    let mut result = vec![];
    let n = io(input.take((max + 1) as u64).read_until(b'\n', &mut result))?;
    if n == 0 || n > max || !result.ends_with(b"\r\n") {
        return Err(invalid("invalid or oversized HTTP line"));
    }
    result.truncate(n - 2);
    Ok(result)
}
fn exact(input: &mut impl Read, n: usize) -> Result<Vec<u8>, IdentityError> {
    if n > MAX_FRAME {
        return Err(invalid("oversized model HTTP response"));
    }
    let mut body = vec![0; n];
    io(input.read_exact(&mut body))?;
    Ok(body)
}
fn response(input: &mut impl BufRead) -> Result<Value, IdentityError> {
    let status = line(input, MAX_HEADERS)?;
    if !status.starts_with(b"HTTP/1.1 200 ") && !status.starts_with(b"HTTP/1.0 200 ") {
        return Err(invalid("model API returned an unsuccessful HTTP status"));
    }
    let mut headers = BTreeMap::new();
    let mut total = status.len() + 2;
    loop {
        let b = line(input, MAX_HEADERS.saturating_sub(total))?;
        total += b.len() + 2;
        if b.is_empty() {
            break;
        }
        let s = std::str::from_utf8(&b).map_err(|_| invalid("non-UTF8 HTTP headers"))?;
        let (name, value) = s.split_once(':').ok_or(invalid("invalid HTTP header"))?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.chars().any(|c| c.is_control() && c != '\t')
            || headers
                .insert(name.to_ascii_lowercase(), value.trim().to_owned())
                .is_some()
        {
            return Err(invalid("duplicate or malformed HTTP header"));
        }
    }
    if !headers.get("content-type").is_some_and(|v| {
        v.split(';')
            .next()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
    }) || headers
        .get("content-encoding")
        .is_some_and(|v| v != "identity")
    {
        return Err(invalid("unsupported model response encoding"));
    }
    let body = match (
        headers.get("content-length"),
        headers.get("transfer-encoding"),
    ) {
        (Some(n), None) => {
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid("invalid HTTP length"));
            }
            exact(
                input,
                n.parse().map_err(|_| invalid("invalid HTTP length"))?,
            )?
        }
        (None, Some(t)) if t.eq_ignore_ascii_case("chunked") => {
            let mut out = vec![];
            let mut chunks = 0;
            loop {
                chunks += 1;
                if chunks > 8192 {
                    return Err(invalid("too many model HTTP chunks"));
                }
                let b = line(input, 128)?;
                let s = std::str::from_utf8(&b).map_err(|_| invalid("invalid HTTP chunk"))?;
                if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(invalid("unsupported HTTP chunk extension"));
                }
                let n =
                    usize::from_str_radix(s, 16).map_err(|_| invalid("invalid HTTP chunk size"))?;
                if n == 0 {
                    if !line(input, 2)?.is_empty() {
                        return Err(invalid("HTTP trailers are unsupported"));
                    }
                    break;
                }
                if out.len().checked_add(n).is_none_or(|n| n > MAX_FRAME) {
                    return Err(invalid("oversized chunked model response"));
                }
                out.extend(exact(input, n)?);
                if !line(input, 2)?.is_empty() {
                    return Err(invalid("invalid HTTP chunk terminator"));
                }
            }
            out
        }
        _ => return Err(invalid("ambiguous or missing HTTP response framing")),
    };
    // Connection: close makes trailing responses/data observable and unambiguous.
    if !io(input.fill_buf())?.is_empty() {
        return Err(invalid("extra data after model HTTP body"));
    }
    let v: Value = decode_json(&body)?;
    if !v.is_object() {
        return Err(invalid("model API must return one object"));
    }
    Ok(v)
}
struct DeadlineStream {
    stream: TcpStream,
    deadline: Instant,
}
impl Read for DeadlineStream {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let left = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(std::io::ErrorKind::TimedOut)?;
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(b)
    }
}
pub(crate) fn exchange(route: Route, timeout: Duration) -> Result<Value, IdentityError> {
    if timeout.is_zero() || timeout > Duration::from_secs(600) {
        return Err(invalid("invalid model transport timeout"));
    }
    let deadline = Instant::now() + timeout;
    let mut stream = io(TcpStream::connect_timeout(
        &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 11434).into(),
        timeout.min(Duration::from_secs(2)),
    ))?;
    io(stream.set_write_timeout(Some(timeout)))?;
    let (method, path, body) = route.parts();
    let bytes = body
        .map(serde_json::to_vec)
        .transpose()?
        .unwrap_or_default();
    if bytes.len() > MAX_FRAME {
        return Err(invalid("oversized model API request"));
    }
    let header = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nConnection: close\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        bytes.len()
    );
    io(stream.write_all(header.as_bytes()))?;
    io(stream.write_all(&bytes))?;
    response(&mut BufReader::new(DeadlineStream { stream, deadline }))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[test]
    fn fixed_routes_and_bounded_http_framing() {
        let v = response(&mut Cursor::new(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        ));
        assert_eq!(v.unwrap(), serde_json::json!({}));
        let v=response(&mut Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"));
        assert!(v.is_ok());
        for s in [
            "HTTP/1.1 302 Found\r\nLocation: http://external\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}more",
        ] {
            assert!(response(&mut Cursor::new(s.as_bytes())).is_err());
        }
        assert_eq!(Route::Tags.parts().1, "/api/tags");
        assert_eq!(Route::Chat(serde_json::json!({})).parts().1, "/api/chat");
    }
}
