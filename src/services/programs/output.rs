use bytes::Bytes;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;

const MAX_LINE: usize = 8192;
const MAX_IDS: usize = 4096;

pub type Sender = tokio::sync::mpsc::Sender<Chunk>;

pub struct Chunk {
    pub stderr: bool,
    pub gap: bool,
    pub bytes: Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Exit {
    Proxy,
    Direct,
}

enum Flow {
    Path(String),
    Outbound(Exit),
    Done,
}

#[derive(Default)]
struct Line {
    bytes: Vec<u8>,
    discard: bool,
}

pub(super) struct Parser {
    lines: [Line; 2],
    ids: HashMap<u64, Flow>,
    order: VecDeque<u64>,
    own: Option<PathBuf>,
}

impl Default for Parser {
    fn default() -> Self {
        Self {
            lines: Default::default(),
            ids: HashMap::new(),
            order: VecDeque::new(),
            own: std::env::current_exe().ok(),
        }
    }
}

impl Parser {
    pub(super) fn feed(&mut self, chunk: Chunk, mut record: impl FnMut(&str, Option<Exit>)) {
        // stdout and stderr can interleave in the middle of a UTF-8 character.
        let stream = usize::from(chunk.stderr);
        let mut line = std::mem::take(&mut self.lines[stream]);
        if chunk.gap {
            line.discard = true;
            line.bytes.clear();
        }
        for part in chunk.bytes.split_inclusive(|&b| b == b'\n') {
            if line.bytes.len() + part.len() > MAX_LINE {
                line.discard = true;
            }
            if !line.discard {
                line.bytes.extend_from_slice(part);
            }
            if part.ends_with(b"\n") {
                if !line.discard {
                    if let Ok(text) = std::str::from_utf8(&line.bytes) {
                        let text = super::super::singbox::strip_ansi(text);
                        self.parse(text.trim_end(), &mut record);
                    }
                }
                line.discard = false;
                line.bytes.clear();
            }
        }
        self.lines[stream] = line;
    }

    fn remember(&mut self, id: u64, flow: Flow) {
        if self.ids.insert(id, flow).is_none() {
            self.order.push_back(id);
            if self.order.len() > MAX_IDS {
                if let Some(old) = self.order.pop_front() {
                    self.ids.remove(&old);
                }
            }
        }
    }

    fn parse(&mut self, line: &str, record: &mut impl FnMut(&str, Option<Exit>)) {
        let Some((id, msg)) = message(line) else {
            return;
        };
        if matches!(self.ids.get(&id), Some(Flow::Done)) {
            return;
        }
        if msg.starts_with("inbound/") {
            if msg.contains(": inbound DNS packet") || destination(msg).is_some_and(excluded) {
                self.remember(id, Flow::Done);
            }
        } else if let Some(path) = msg.strip_prefix("router: found process path: ") {
            let path = path.rsplit_once(", user: ").map_or(path, |(path, _)| path);
            if super::executable_name(path).is_none()
                || self.own.as_deref()
                    == Some(std::path::Path::new(
                        path.strip_suffix(" (deleted)").unwrap_or(path),
                    ))
            {
                self.remember(id, Flow::Done);
                return;
            }
            match self.ids.get(&id) {
                Some(Flow::Outbound(exit)) => {
                    record(path, Some(*exit));
                    self.remember(id, Flow::Done);
                }
                None => {
                    record(path, None);
                    self.remember(id, Flow::Path(path.into()));
                }
                _ => {}
            }
        } else if let Some(outbound) = msg.strip_prefix("outbound/") {
            let Some((kind, rest)) = outbound.split_once('[') else {
                return;
            };
            if kind.is_empty()
                || !(rest.contains("]: outbound connection")
                    || rest.contains("]: outbound packet connection"))
            {
                return;
            }
            if destination(msg).is_some_and(excluded) {
                self.remember(id, Flow::Done);
                return;
            }
            let exit = if kind == "direct" {
                Exit::Direct
            } else {
                Exit::Proxy
            };
            match self.ids.get(&id) {
                Some(Flow::Path(path)) => {
                    record(path, Some(exit));
                    self.remember(id, Flow::Done);
                }
                None => self.remember(id, Flow::Outbound(exit)),
                _ => {}
            }
        }
    }
}

fn message(line: &str) -> Option<(u64, &str)> {
    let (_, rest) = line.split_once('[')?;
    let (prefix, msg) = rest.split_once("] ")?;
    let (id, elapsed) = prefix.split_once(' ')?;
    if elapsed.is_empty() {
        return None;
    }
    Some((id.parse().ok()?, msg))
}

fn destination(msg: &str) -> Option<&str> {
    msg.rsplit_once("connection to ").map(|(_, dst)| dst)
}

fn excluded(destination: &str) -> bool {
    let Some((host, port)) = destination.rsplit_once(':') else {
        return true;
    };
    if matches!(port.parse::<u16>(), Ok(53) | Err(_)) {
        return true;
    }
    let host = host.trim_matches(['[', ']']);
    match host.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V4(ip)) => {
            ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()
        }
        Ok(IpAddr::V6(ip)) => {
            ip.is_unique_local()
                || ip.is_loopback()
                || ip.is_unicast_link_local()
                || ip.is_unspecified()
        }
        Err(_) => host.is_empty() || host.eq_ignore_ascii_case("localhost"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::programs::History;

    fn chunk(bytes: impl Into<Bytes>) -> Chunk {
        Chunk {
            stderr: false,
            gap: false,
            bytes: bytes.into(),
        }
    }

    #[test]
    fn split_coloured_lines_count_the_first_outbound_once_and_keep_bypass() {
        let mut parser = Parser::default();
        let mut history = History::default();
        let mut record = |path: &str, exit| history.record(path, exit);
        let lines = "+0000 2027-01-01 10:16:03 INFO [\x1b[38;5;1m793776309\x1b[0m 0ms] inbound/tun[tun-in]: inbound connection to 203.0.113.10:80\n\
                     INFO [\x1b[32m793776309 0ms\x1b[0m] router: found process path: /usr/工具/curl, user: root\n";
        for b in lines.as_bytes() {
            parser.feed(chunk(vec![*b]), &mut record);
            parser.feed(
                Chunk {
                    stderr: true,
                    ..chunk("unrelated\n")
                },
                &mut record,
            );
        }
        parser.feed(chunk("INFO [98 0ms] router: found process path: /bin/ssh\n\
                           INFO [793776309 1ms] outbound/socks[node1]: outbound connection to 203.0.113.10:80\n\
                           INFO [793776309 1ms] router: found process path: /usr/工具/curl, user: root\n\
                           INFO [793776309 1ms] outbound/direct[direct]: outbound connection to 203.0.113.10:80\n\
                           INFO [1 0ms] router: found process path: /new/curl, user: user\n\
                           INFO [1 0ms] outbound/direct[other]: outbound packet connection\n"), &mut record);
        assert_eq!(history.entries.len(), 2);
        let curl = &history.entries[0];
        assert_eq!(
            (curl.path.as_str(), curl.proxy, curl.direct),
            ("/new/curl", 1, 1)
        );
        let ssh = &history.entries[1];
        assert_eq!((ssh.name.as_str(), ssh.proxy, ssh.direct), ("ssh", 0, 0));
        let json = serde_json::to_string(&history.entries).unwrap();
        assert!(!json.contains("203.0.113.10") && !json.contains("root"));
    }

    #[test]
    fn excludes_dns_local_destinations_and_our_executables() {
        let mut parser = Parser {
            own: Some("/opt/custom-manager".into()),
            ..Default::default()
        };
        let mut input = String::new();
        for (id, dst) in [
            "8.8.8.8:53",
            "dns.example:53",
            "10.1.2.3:80",
            "192.168.0.1:80",
            "172.16.0.1:80",
            "169.254.0.1:80",
            "127.1.2.3:80",
            "[::1]:80",
            "[fc00::1]:443",
            "[fe80::1]:80",
            "[::ffff:127.0.0.1]:80",
        ]
        .iter()
        .enumerate()
        {
            input.push_str(&format!(
                "INFO [{id} 0ms] inbound/tun[tun-in]: inbound packet connection to {dst}\n\
                INFO [{id} 0ms] router: found process path: /bin/test\n\
                INFO [{id} 0ms] outbound/direct[direct]: outbound packet connection\n"
            ));
        }
        input.push_str(
            "INFO [12 0ms] inbound/dns[dns-in]: inbound DNS packet from 1.2.3.4:5252\n\
            INFO [12 0ms] router: found process path: /bin/dns\n\
            INFO [13 0ms] router: found process path: /opt/custom-manager (deleted), user: root\n\
            INFO [14 0ms] router: found process path: /opt/sing-box, user: root\n",
        );
        parser.feed(chunk(input), |path, _| panic!("unexpected program {path}"));
    }

    #[test]
    fn discards_broken_overlong_and_gapped_lines_and_bounds_flow_ids() {
        let mut parser = Parser::default();
        let reject = |_: &str, _| panic!("broken line accepted");
        parser.feed(
            chunk("INFO [1 0ms] router: found process path: /bin/bad, user: "),
            reject,
        );
        parser.feed(chunk(vec![b'x'; MAX_LINE * 2]), reject);
        assert!(parser.lines[0].bytes.len() <= MAX_LINE);
        parser.feed(
            chunk("\n[??] nope\n[1 0ms] router: found process path: relative\n"),
            reject,
        );
        parser.feed(chunk(b"[2 0ms] router: found process path: /bin/\xff\n[4 0ms] router: found process path: /bin/par".as_slice()), reject);
        parser.feed(
            Chunk {
                gap: true,
                ..chunk("tial\n")
            },
            reject,
        );
        for id in 10..MAX_IDS + 12 {
            parser.feed(
                chunk(format!(
                    "INFO [{id} 0ms] router: found process path: /bin/ok\n"
                )),
                |path, exit| {
                    assert_eq!((path, exit), ("/bin/ok", None));
                },
            );
        }
        assert_eq!(parser.ids.len(), MAX_IDS);
        assert_eq!(parser.order.len(), MAX_IDS);
        assert!(!parser.ids.contains_key(&10));
    }
}
