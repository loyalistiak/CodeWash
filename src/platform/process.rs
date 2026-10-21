//! Nonblocking bounded subprocess transport for trusted launchers.
//!
//! This controls the launcher child only. The Podman adapter must independently
//! stop and inspect its entire owned container before reporting job termination.
use crate::domain::identity::{Digest, IdentityError};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Completed,
    Unavailable,
    Error,
    Timeout,
    OutputLimit,
    Cancelled,
    Uncertain,
}
pub struct CommandRequest<'a> {
    pub executable: &'a Path,
    pub digest: Digest,
    pub args: &'a [String],
    pub directory: &'a Path,
    pub environment: &'a BTreeMap<String, String>,
    pub timeout: Duration,
    pub output_limit: usize,
}
pub struct Observation {
    pub stop: Stop,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration_ms: u64,
    pub child_stopped: bool,
}
pub fn pinned_file(path: &Path, digest: Digest) -> Result<(), IdentityError> {
    let m = fs::symlink_metadata(path).map_err(|_| IdentityError::MissingBlob)?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() > 134217728 {
        return Err(IdentityError::InvalidDocument(
            "trusted executable is unavailable",
        ));
    }
    if Digest::of_bytes(&fs::read(path).map_err(|_| IdentityError::MissingBlob)?) != digest {
        return Err(IdentityError::DigestMismatch);
    }
    Ok(())
}
pub fn observe(r: CommandRequest<'_>, cancelled: &mut dyn FnMut() -> bool) -> Observation {
    observe_input(r, None, cancelled)
}
/// Bounded nonblocking stdin, stdout and stderr share one launcher deadline.
pub fn observe_input(
    r: CommandRequest<'_>,
    input: Option<&[u8]>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Observation {
    let started = Instant::now();
    let mut out = Observation {
        stop: Stop::Unavailable,
        code: None,
        stdout: vec![],
        stderr: vec![],
        duration_ms: 0,
        child_stopped: true,
    };
    if r.timeout.is_zero()
        || r.output_limit == 0
        || input.is_some_and(|b| b.len() > 262148)
        || !r.executable.is_absolute()
        || pinned_file(r.executable, r.digest).is_err()
    {
        return out;
    }
    if cancelled() {
        out.stop = Stop::Cancelled;
        return out;
    }
    let spawned = Command::new(r.executable)
        .args(r.args)
        .current_dir(r.directory)
        .env_clear()
        .envs(r.environment)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let Ok(mut child) = spawned else {
        return out;
    };
    let mut stdin = child.stdin.take();
    let mut sent = 0;
    let mut stdout = child.stdout.take().expect("requested stdout pipe");
    let mut stderr = child.stderr.take().expect("requested stderr pipe");
    #[cfg(unix)]
    let nonblocking = (|| {
        use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
        if let Some(s) = &stdin {
            fcntl_setfl(s, fcntl_getfl(s)? | OFlags::NONBLOCK)?;
        }
        fcntl_setfl(&stdout, fcntl_getfl(&stdout)? | OFlags::NONBLOCK)?;
        fcntl_setfl(&stderr, fcntl_getfl(&stderr)? | OFlags::NONBLOCK)?;
        Ok::<(), rustix::io::Errno>(())
    })()
    .is_ok();
    #[cfg(not(unix))]
    let nonblocking = false;
    out.stop = Stop::Completed;
    let mut eof = [false, false];
    if !nonblocking {
        out.stop = Stop::Error;
    }
    loop {
        if out.stop != Stop::Completed {
            break;
        }
        if cancelled() {
            out.stop = Stop::Cancelled;
            break;
        }
        if started.elapsed() >= r.timeout {
            out.stop = Stop::Timeout;
            break;
        }
        if let (Some(pipe), Some(bytes)) = (&mut stdin, input) {
            match pipe.write(&bytes[sent..]) {
                Ok(n) => {
                    sent += n;
                    if sent == bytes.len() {
                        stdin.take();
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => {
                    out.stop = Stop::Error;
                    break;
                }
            }
        }
        for (index, ended) in eof.iter_mut().enumerate() {
            if *ended {
                continue;
            }
            let mut bytes = [0u8; 4096];
            let read = if index == 0 {
                stdout.read(&mut bytes)
            } else {
                stderr.read(&mut bytes)
            };
            match read {
                Ok(0) => *ended = true,
                Ok(n) => {
                    let available = r
                        .output_limit
                        .saturating_sub(out.stdout.len() + out.stderr.len());
                    let target = if index == 0 {
                        &mut out.stdout
                    } else {
                        &mut out.stderr
                    };
                    target.extend_from_slice(&bytes[..n.min(available)]);
                    if n > available {
                        out.stop = Stop::OutputLimit;
                        break;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => {
                    out.stop = Stop::Error;
                    break;
                }
            }
        }
        match child.try_wait() {
            Ok(Some(status)) if eof == [true, true] => {
                out.code = status.code();
                break;
            }
            Ok(_) => {}
            Err(_) => {
                out.stop = Stop::Error;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    if out.stop != Stop::Completed {
        let _ = child.kill();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    out.code = status.code();
                    break;
                }
                _ if Instant::now() >= deadline => {
                    out.stop = Stop::Uncertain;
                    out.child_stopped = false;
                    break;
                }
                _ => std::thread::sleep(Duration::from_millis(2)),
            }
        }
    }
    out.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    out
}
pub fn fingerprint(path: &Path) -> Result<(PathBuf, Digest), IdentityError> {
    let p = path
        .canonicalize()
        .map_err(|_| IdentityError::MissingBlob)?;
    let bytes = fs::read(&p).map_err(|_| IdentityError::MissingBlob)?;
    Ok((p, Digest::of_bytes(&bytes)))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    fn launcher() -> &'static (crate::workspace::capture::tests::Temp, PathBuf, Digest) {
        static FIXTURE: std::sync::OnceLock<(
            crate::workspace::capture::tests::Temp,
            PathBuf,
            Digest,
        )> = std::sync::OnceLock::new();
        FIXTURE.get_or_init(|| {
            let disk = crate::workspace::capture::tests::Temp::new();
            let source = disk.state.join("launcher.c");
            let binary = disk.state.join("launcher");
            fs::write(
                &source,
                br#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(void) {
  const char *mode=getenv("CW_LAUNCH_FIXTURE");
  if (!mode) return 2;
  if (!strcmp(mode,"environment")) {
    if (getenv("HOME") || getenv("PATH")) return 3;
    fputs("clean-environment",stdout);return 0;
  }
  if (!strcmp(mode,"output")) {
    for (int i=0;i<8192;i++) {fputc('x',stdout);fputc('y',stderr);}return 0;
  }
  if (!strcmp(mode,"wait")) {sleep(20);return 0;}
  if (!strcmp(mode,"input")) {
    unsigned char bytes[4096];size_t n,total=0;
    while ((n=fread(bytes,1,sizeof(bytes),stdin))>0) total+=n;
    printf("%zu",total);return 0;
  }
  return 4;
}
"#,
            )
            .unwrap();
            assert!(
                Command::new("cc")
                    .arg(&source)
                    .arg("-o")
                    .arg(&binary)
                    .status()
                    .unwrap()
                    .success()
            );
            let (_, digest) = fingerprint(&binary).unwrap();
            (disk, binary, digest)
        })
    }
    fn run(
        case: &str,
        timeout: Duration,
        cap: usize,
        cancel: &mut dyn FnMut() -> bool,
    ) -> Observation {
        let (_, executable, digest) = launcher();
        let environment = BTreeMap::from([("CW_LAUNCH_FIXTURE".into(), case.into())]);
        observe(
            CommandRequest {
                executable,
                digest: *digest,
                args: &[],
                directory: &std::env::temp_dir(),
                environment: &environment,
                timeout,
                output_limit: cap,
            },
            cancel,
        )
    }
    #[test]
    fn trusted_child_uses_only_explicit_environment_and_confirms_exit() {
        let o = run("environment", Duration::from_secs(3), 8192, &mut || false);
        assert_eq!(o.stop, Stop::Completed);
        assert_eq!(o.code, Some(0));
        assert!(o.child_stopped);
        assert!(
            String::from_utf8(o.stdout)
                .unwrap()
                .contains("clean-environment")
        );
    }
    #[test]
    fn output_limit_applies_to_both_streams_and_stops_without_reader_threads() {
        let o = run("output", Duration::from_secs(3), 1024, &mut || false);
        assert_eq!(o.stop, Stop::OutputLimit);
        assert!(o.stdout.len() + o.stderr.len() <= 1024);
        assert!(o.child_stopped);
    }
    #[test]
    fn timeout_and_cancellation_confirm_only_the_launcher_child_stop() {
        let o = run("wait", Duration::from_millis(50), 8192, &mut || false);
        assert_eq!(o.stop, Stop::Timeout);
        assert!(o.child_stopped);
        let mut polls = 0;
        let o = run("wait", Duration::from_secs(3), 8192, &mut || {
            polls += 1;
            polls > 4
        });
        assert_eq!(o.stop, Stop::Cancelled);
        assert!(o.child_stopped);
    }
    #[test]
    fn wrong_or_missing_executable_pin_never_launches_a_child() {
        let (_, path, digest) = launcher();
        let digest = *digest;
        assert!(pinned_file(path, Digest::of_bytes(b"wrong")).is_err());
        assert!(pinned_file(Path::new("/missing-codewash-launcher"), digest).is_err());
        let o = observe(
            CommandRequest {
                executable: path,
                digest: Digest::of_bytes(b"wrong"),
                args: &[],
                directory: &std::env::temp_dir(),
                environment: &BTreeMap::new(),
                timeout: Duration::from_secs(1),
                output_limit: 1024,
            },
            &mut || panic!("must not dispatch"),
        );
        assert_eq!(o.stop, Stop::Unavailable);
        assert!(o.child_stopped);
    }
    #[test]
    fn bounded_stdin_is_fully_written_then_closed_and_nonreader_times_out() {
        let (_, executable, digest) = launcher();
        let input = vec![b'x'; 200_000];
        let invoke = |mode: &str, timeout: Duration, bytes: &[u8]| {
            let environment = BTreeMap::from([("CW_LAUNCH_FIXTURE".into(), mode.into())]);
            observe_input(
                CommandRequest {
                    executable,
                    digest: *digest,
                    args: &[],
                    directory: &std::env::temp_dir(),
                    environment: &environment,
                    timeout,
                    output_limit: 1024,
                },
                Some(bytes),
                &mut || false,
            )
        };
        let o = invoke("input", Duration::from_secs(3), &input);
        assert_eq!(o.stop, Stop::Completed);
        assert_eq!(o.stdout, b"200000");
        assert!(o.child_stopped);
        let o = invoke("wait", Duration::from_millis(50), &input);
        assert_eq!(o.stop, Stop::Timeout);
        assert!(o.child_stopped);
        assert_eq!(
            invoke("input", Duration::from_secs(3), &vec![0; 262149]).stop,
            Stop::Unavailable
        );
    }
}
