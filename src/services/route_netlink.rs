//! Exact policy rule cleanup, including table IDs unsupported by BusyBox ip.
use nix::libc;
use std::{
    collections::BTreeSet,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

fn exchange(kind: u16, payload: &[u8], dump: bool) -> io::Result<Vec<Vec<u8>>> {
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &timeout as *const _ as *const _,
            std::mem::size_of_val(&timeout) as _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut request = Vec::new();
    request.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    request.extend_from_slice(&kind.to_ne_bytes());
    request.extend_from_slice(&(if dump { 0x301u16 } else { 5u16 }).to_ne_bytes());
    request.extend_from_slice(&1u32.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(payload);
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as _;
    if unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
            &address as *const _ as *const _,
            std::mem::size_of_val(&address) as _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut records = Vec::new();
    let mut total = 0;
    loop {
        let mut buffer = [0u8; 65536];
        let count = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_TRUNC,
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        if count == 0 || count as usize > buffer.len() {
            return Err(io::Error::other("truncated routing response"));
        }
        total += count as usize;
        if total > 4 * 1024 * 1024 {
            return Err(io::Error::other("routing dump exceeded limit"));
        }
        let mut remaining = &buffer[..count as usize];
        while remaining.len() >= 16 {
            let length = u32::from_ne_bytes(remaining[..4].try_into().unwrap()) as usize;
            if length < 16 || length > remaining.len() {
                return Err(io::Error::other("invalid routing message"));
            }
            let kind = u16::from_ne_bytes(remaining[4..6].try_into().unwrap());
            let flags = u16::from_ne_bytes(remaining[6..8].try_into().unwrap());
            if u32::from_ne_bytes(remaining[8..12].try_into().unwrap()) == 1 {
                if flags & 0x10 != 0 {
                    return Err(io::Error::other("routing dump interrupted"));
                }
                if kind == 2 || kind == 3 {
                    if length >= 20 {
                        let code = i32::from_ne_bytes(remaining[16..20].try_into().unwrap());
                        if code < 0 {
                            return Err(io::Error::from_raw_os_error(-code));
                        }
                    } else if kind == 2 {
                        return Err(io::Error::other("truncated routing error"));
                    }
                    if kind == 3 || !dump {
                        return Ok(records);
                    }
                } else if matches!(kind, 24 | 32) {
                    if length < 28 {
                        return Err(io::Error::other("short routing payload"));
                    }
                    records.push(remaining[16..length].to_vec());
                }
            }
            let aligned = (length + 3) & !3;
            if aligned > remaining.len() {
                break;
            }
            remaining = &remaining[aligned..];
        }
    }
}

fn attribute(payload: &[u8], wanted: u16) -> Option<&[u8]> {
    let mut remaining = payload.get(12..)?;
    while remaining.len() >= 4 {
        let length = u16::from_ne_bytes(remaining[..2].try_into().ok()?) as usize;
        let kind = u16::from_ne_bytes(remaining[2..4].try_into().ok()?) & 0x3fff;
        if length < 4 || length > remaining.len() {
            return None;
        }
        if kind == wanted {
            return Some(&remaining[4..length]);
        }
        remaining = remaining.get((length + 3) & !3..)?;
    }
    None
}

fn attribute_map(payload: &[u8]) -> Option<std::collections::BTreeMap<u16, Vec<u8>>> {
    let mut attributes = std::collections::BTreeMap::new();
    let mut remaining = payload.get(12..)?;
    while remaining.len() >= 4 {
        let length = u16::from_ne_bytes(remaining[..2].try_into().ok()?) as usize;
        let kind = u16::from_ne_bytes(remaining[2..4].try_into().ok()?);
        if length < 4 || length > remaining.len() {
            return None;
        }
        if attributes
            .insert(kind, remaining[4..length].to_vec())
            .is_some()
        {
            return None;
        }
        remaining = remaining.get((length + 3) & !3..)?;
    }
    if remaining.iter().any(|byte| *byte != 0) {
        return None;
    }
    Some(attributes)
}

fn number(payload: &[u8], kind: u16) -> Option<u32> {
    Some(u32::from_ne_bytes(
        attribute(payload, kind)?.try_into().ok()?,
    ))
}
pub fn priority(rule: &[u8]) -> u32 {
    number(rule, 6).unwrap_or(0)
}
pub fn table(payload: &[u8]) -> u32 {
    number(payload, 15).unwrap_or_else(|| payload.get(4).copied().unwrap_or(0) as u32)
}

pub(super) const AUTO_REDIRECT_OUTPUT_MARK: u32 = 0x2024;

fn is_output_bypass(rule: &[u8]) -> bool {
    // sing-tun's output rule jumps over its input-mark lookup to the next rule.
    rule.get(7) == Some(&2) // FR_ACT_GOTO
        && rule.get(8..12) == Some(&[0, 0, 0, 0])
        && number(rule, 10) == Some(AUTO_REDIRECT_OUTPUT_MARK) // FRA_FWMARK
        && number(rule, 16).unwrap_or(u32::MAX) == u32::MAX // FRA_FWMASK
        && priority(rule).checked_add(2).is_some_and(|target| number(rule, 4) == Some(target))
}

pub(super) fn auto_redirect_active() -> bool {
    super::netfilter::table_handle().ok().flatten().is_some()
        && rules().is_ok_and(|rules| rules.iter().any(|rule| is_output_bypass(rule)))
}

pub fn rules() -> io::Result<BTreeSet<Vec<u8>>> {
    rules_family(libc::AF_INET as u8)
}

pub fn rules_family(family: u8) -> io::Result<BTreeSet<Vec<u8>>> {
    let mut header = [0u8; 12];
    header[0] = family;
    Ok(exchange(34, &header, true)?
        .into_iter()
        .map(|mut rule| {
            // Interface detachment and unresolved goto targets are transient, not ownership.
            let flags = u32::from_ne_bytes(rule[8..12].try_into().unwrap()) & !0x1c;
            rule[8..12].copy_from_slice(&flags.to_ne_bytes());
            rule
        })
        .collect())
}
fn delete(kind: u16, payload: &[u8]) -> io::Result<()> {
    match exchange(kind, payload, false) {
        Ok(_) => Ok(()),
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => Ok(()),
        Err(error) => Err(error),
    }
}
pub fn delete_rule(rule: &[u8]) -> io::Result<()> {
    delete(33, rule)
}

fn owned_redirect_route(route: &[u8], tables: &BTreeSet<u32>) -> bool {
    route.len() >= 12
        && route[0] == libc::AF_INET as u8
        && route[1] == 32
        && route[6] == 254
        && route[7] == 2
        && attribute(route, 1) == Some(&[127, 0, 0, 1][..])
        && number(route, 4).is_some()
        && tables.contains(&table(route))
}
pub fn routes_family(family: u8) -> io::Result<BTreeSet<Vec<u8>>> {
    let mut header = [0u8; 12];
    header[0] = family;
    exchange(26, &header, true).map(|routes| routes.into_iter().collect())
}

pub fn cleanup_redirect_routes(tables: &BTreeSet<u32>) -> io::Result<()> {
    if tables.is_empty() {
        return Ok(());
    }
    for route in routes_family(libc::AF_INET as u8)? {
        if owned_redirect_route(&route, tables) {
            delete(25, &route)?;
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub(crate) struct NetworkFacts {
    pub v4_rules: BTreeSet<Vec<u8>>,
    pub v6_rules: BTreeSet<Vec<u8>>,
    pub v4_routes: BTreeSet<Vec<u8>>,
    pub v6_routes: BTreeSet<Vec<u8>>,
    pub tun_present: bool,
    pub nft_handle: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LeftoverRemains {
    pub rules: BTreeSet<Vec<u8>>,
    pub redirect_routes: BTreeSet<Vec<u8>>,
    pub nft_handle: Option<u64>,
    pub lines: Vec<String>,
}

impl LeftoverRemains {
    pub(super) fn delete(&self) -> io::Result<()> {
        if let Some(handle) = self.nft_handle {
            super::netfilter::delete_owned_table(handle)?;
        }
        for route in &self.redirect_routes {
            delete(25, route)?;
        }
        for rule in &self.rules {
            delete_rule(rule)?;
        }
        Ok(())
    }

    pub(super) fn gone(&self, facts: &NetworkFacts) -> bool {
        // A priority-1 rule may no longer pass the proof once its routes are gone.
        self.rules.is_disjoint(&facts.v4_rules)
            && self.rules.is_disjoint(&facts.v6_rules)
            && self.redirect_routes.is_disjoint(&facts.v4_routes)
            && (self.nft_handle.is_none() || facts.nft_handle.is_none())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LeftoverProof {
    Clean,
    Foreign,
    Owned(LeftoverRemains),
}

struct RuleView {
    family: u8,
    dst_len: u8,
    src_len: u8,
    action: u8,
    flags: u32,
    attributes: std::collections::BTreeMap<u16, Vec<u8>>,
}

fn rule_view(rule: &[u8]) -> Option<RuleView> {
    if rule.len() < 12 {
        return None;
    }
    let view = RuleView {
        family: rule[0],
        dst_len: rule[1],
        src_len: rule[2],
        action: rule[7],
        flags: u32::from_ne_bytes(rule[8..12].try_into().ok()?),
        attributes: attribute_map(rule)?,
    };
    for kind in [4, 6, 10, 14, 15, 16] {
        if view
            .attributes
            .get(&kind)
            .is_some_and(|value| value.len() != 4)
        {
            return None;
        }
    }
    // Linux uses RT_TABLE_COMPAT for table IDs too large for the header.
    if u32_attr(&view, 15).is_some_and(|id| rule[4] != u8::try_from(id).unwrap_or(252)) {
        return None;
    }
    if view
        .attributes
        .get(&21)
        .is_some_and(|value| value.as_slice() != [0])
        || view
            .attributes
            .get(&24)
            .is_some_and(|value| value.len() != 4)
    {
        return None;
    }
    Some(view)
}

fn only_attributes(view: &RuleView, allowed: &[u16]) -> bool {
    view.attributes.keys().all(|kind| allowed.contains(kind))
}

fn u32_attr(view: &RuleView, kind: u16) -> Option<u32> {
    Some(u32::from_ne_bytes(
        view.attributes.get(&kind)?.as_slice().try_into().ok()?,
    ))
}

fn priority_value(view: &RuleView) -> u32 {
    u32_attr(view, 6).unwrap_or(0)
}

fn table_value(view: &RuleView, rule: &[u8]) -> u32 {
    u32_attr(view, 15).unwrap_or_else(|| rule.get(4).copied().unwrap_or(0) as u32)
}

fn plain_header(view: &RuleView) -> bool {
    view.dst_len == 0
        && view.src_len == 0
        && !view.attributes.contains_key(&1)
        && !view.attributes.contains_key(&2)
}

fn suppression(view: &RuleView, zero: bool) -> bool {
    match u32_attr(view, 14) {
        Some(value) if zero => value == 0,
        Some(value) => value == u32::MAX,
        None => !zero,
    }
}

fn fwmark(view: &RuleView, mark: u32) -> bool {
    u32_attr(view, 10) == Some(mark) && u32_attr(view, 16) == Some(u32::MAX)
}

fn goto(view: &RuleView, target: u32) -> bool {
    view.action == 2 && u32_attr(view, 4) == Some(target)
}

fn interface(view: &RuleView, name: &str) -> bool {
    let mut expected = name.as_bytes().to_vec();
    expected.push(0);
    view.attributes.get(&3) == Some(&expected)
}

fn address(view: &RuleView, kind: u16, prefix: u8, address: [u8; 4]) -> bool {
    let length_matches = if kind == 1 {
        view.dst_len == prefix
    } else {
        view.src_len == prefix
    };
    length_matches && view.attributes.get(&kind) == Some(&address.to_vec())
}

fn dns_port(view: &RuleView) -> bool {
    view.attributes.get(&24).is_some_and(|range| {
        u16::from_ne_bytes(range[0..2].try_into().unwrap_or([0; 2])) == 53
            && u16::from_ne_bytes(range[2..4].try_into().unwrap_or([0; 2])) == 53
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnedShape {
    RedirectLookup(u32),
    NftOutputBypass,
    NftInputLookup,
    NftNoop,
    NftFallback,
    PolicyDestination,
    PolicyLookup,
    PolicyDnsBypass,
    PolicyTunGoto,
    PolicyLoopbackInverted,
    PolicyLoopbackUnspecified,
    PolicyLoopbackTunnel,
    PolicyNoop,
    V6Unreachable,
}

impl OwnedShape {
    fn nft_evidence(self) -> bool {
        matches!(
            self,
            Self::NftOutputBypass | Self::NftInputLookup | Self::NftNoop | Self::NftFallback
        )
    }
}

fn classify_v4_rule(
    rule: &[u8],
    first: u32,
    fallback: u32,
    table: u32,
    tun: &str,
) -> Option<OwnedShape> {
    let view = rule_view(rule)?;
    if view.family != libc::AF_INET as u8 || rule.get(3) != Some(&0) {
        return None;
    }
    if rule.get(5) != Some(&0) || rule.get(6) != Some(&0) {
        return None;
    }
    let priority = priority_value(&view);
    let rule_table = table_value(&view, rule);
    let invert = view.flags & 2 != 0;
    let base = [6, 14, 15, 21];

    if priority == 1
        && view.action == 1
        && view.flags == 0
        && plain_header(&view)
        && suppression(&view, false)
        && only_attributes(&view, &base)
    {
        return Some(OwnedShape::RedirectLookup(rule_table));
    }

    if priority == first
        && goto(&view, first.checked_add(2)?)
        && view.flags == 0
        && plain_header(&view)
        && rule_table == 0
        && fwmark(&view, AUTO_REDIRECT_OUTPUT_MARK)
        && suppression(&view, false)
        && only_attributes(&view, &[4, 6, 10, 14, 15, 16, 21])
    {
        return Some(OwnedShape::NftOutputBypass);
    }

    if priority == first.checked_add(1)?
        && view.action == 1
        && view.flags == 0
        && plain_header(&view)
        && rule_table == table
        && fwmark(&view, 0x2023)
        && suppression(&view, false)
        && only_attributes(&view, &[6, 10, 14, 15, 16, 21])
    {
        return Some(OwnedShape::NftInputLookup);
    }

    if priority == first.checked_add(2)?
        && view.action == 3
        && view.flags == 0
        && plain_header(&view)
        && rule_table == 0
        && suppression(&view, false)
        && only_attributes(&view, &base)
    {
        return Some(OwnedShape::NftNoop);
    }

    if priority == fallback
        && view.action == 1
        && invert
        && view.flags & !2 == 0
        && plain_header(&view)
        && rule_table == table
        && fwmark(&view, AUTO_REDIRECT_OUTPUT_MARK)
        && suppression(&view, false)
        && only_attributes(&view, &[6, 10, 14, 15, 16, 21])
    {
        return Some(OwnedShape::NftFallback);
    }

    if priority == first
        && view.action == 1
        && view.flags == 0
        && view.src_len == 0
        && !view.attributes.contains_key(&2)
        && address(&view, 1, 30, [172, 18, 0, 0])
        && rule_table == table
        && suppression(&view, false)
        && only_attributes(&view, &[1, 6, 14, 15, 21])
    {
        return Some(OwnedShape::PolicyDestination);
    }

    if priority == first.checked_add(1)?
        && view.action == 1
        && view.flags == 0
        && plain_header(&view)
        && rule_table == table
        && suppression(&view, true)
        && only_attributes(&view, &base)
    {
        return Some(OwnedShape::PolicyLookup);
    }

    if priority == first.checked_add(2)?
        && view.action == 1
        && invert
        && view.flags & !2 == 0
        && plain_header(&view)
        && rule_table == 254
        && suppression(&view, true)
        && dns_port(&view)
        && only_attributes(&view, &[6, 14, 15, 21, 24])
    {
        return Some(OwnedShape::PolicyDnsBypass);
    }

    if priority == first.checked_add(2)?
        && goto(&view, first.checked_add(10)?)
        && view.flags == 0
        && plain_header(&view)
        && rule_table == 0
        && interface(&view, tun)
        && suppression(&view, false)
        && only_attributes(&view, &[3, 4, 6, 14, 15, 21])
    {
        return Some(OwnedShape::PolicyTunGoto);
    }

    if priority == first.checked_add(3)? && view.action == 1 && rule_table == table {
        let loopback = interface(&view, "lo")
            && view.dst_len == 0
            && !view.attributes.contains_key(&1)
            && suppression(&view, false)
            && only_attributes(&view, &[2, 3, 6, 14, 15, 21]);
        if loopback
            && invert
            && view.flags & !2 == 0
            && view.src_len == 0
            && !view.attributes.contains_key(&2)
        {
            return Some(OwnedShape::PolicyLoopbackInverted);
        }
        if loopback && view.flags == 0 && address(&view, 2, 32, [0, 0, 0, 0]) {
            return Some(OwnedShape::PolicyLoopbackUnspecified);
        }
        if loopback && view.flags == 0 && address(&view, 2, 30, [172, 18, 0, 0]) {
            return Some(OwnedShape::PolicyLoopbackTunnel);
        }
    }

    if priority == first.checked_add(10)?
        && view.action == 3
        && view.flags == 0
        && plain_header(&view)
        && rule_table == 0
        && suppression(&view, false)
        && only_attributes(&view, &base)
    {
        return Some(OwnedShape::PolicyNoop);
    }

    None
}

pub(crate) fn is_policy_v6_rule(rule: &[u8], first: u32) -> bool {
    classify_v6_rule(rule, first).is_some()
}

fn classify_v6_rule(rule: &[u8], first: u32) -> Option<OwnedShape> {
    let view = rule_view(rule)?;
    if view.family != libc::AF_INET6 as u8
        || priority_value(&view) != first
        || view.action != 7
        || view.flags != 0
        || !plain_header(&view)
        || table_value(&view, rule) != 0
        || !suppression(&view, false)
        || !only_attributes(&view, &[6, 14, 15, 21])
        || rule.get(3) != Some(&0)
        || rule.get(5) != Some(&0)
        || rule.get(6) != Some(&0)
    {
        return None;
    }
    Some(OwnedShape::V6Unreachable)
}

fn shape_line(shape: OwnedShape, first: u32, fallback: u32, table: u32, tun: &str) -> String {
    match shape {
        OwnedShape::RedirectLookup(table) => format!("1: from all lookup {table}"),
        OwnedShape::NftOutputBypass => format!(
            "{first}: from all fwmark 0x2024 goto {}",
            first.saturating_add(2)
        ),
        OwnedShape::NftInputLookup => format!(
            "{}: from all fwmark 0x2023 lookup {table}",
            first.saturating_add(1)
        ),
        OwnedShape::NftNoop => format!("{}: from all nop", first.saturating_add(2)),
        OwnedShape::NftFallback => format!("{fallback}: not from all fwmark 0x2024 lookup {table}"),
        OwnedShape::PolicyDestination => {
            format!("{first}: from all to 172.18.0.0/30 lookup {table}")
        }
        OwnedShape::PolicyLookup => format!(
            "{}: from all lookup {table} suppress_prefixlength 0",
            first.saturating_add(1)
        ),
        OwnedShape::PolicyDnsBypass => format!(
            "{}: not from all dport 53 lookup main suppress_prefixlength 0",
            first.saturating_add(2)
        ),
        OwnedShape::PolicyTunGoto => format!(
            "{}: from all iif {tun} goto {}",
            first.saturating_add(2),
            first.saturating_add(10)
        ),
        OwnedShape::PolicyLoopbackInverted => format!(
            "{}: not from all iif lo lookup {table}",
            first.saturating_add(3)
        ),
        OwnedShape::PolicyLoopbackUnspecified => format!(
            "{}: from 0.0.0.0 iif lo lookup {table}",
            first.saturating_add(3)
        ),
        OwnedShape::PolicyLoopbackTunnel => format!(
            "{}: from 172.18.0.0/30 iif lo lookup {table}",
            first.saturating_add(3)
        ),
        OwnedShape::PolicyNoop => format!("{}: from all nop", first.saturating_add(10)),
        OwnedShape::V6Unreachable => format!("IPv6 {first}: from all unreachable"),
    }
}

fn uses_redirect_mark(rule: &[u8]) -> bool {
    attribute(rule, 10)
        .and_then(|value| value.try_into().ok())
        .map(u32::from_ne_bytes)
        .is_some_and(|mark| matches!(mark, 0x2023 | AUTO_REDIRECT_OUTPUT_MARK))
}

fn table_has_route(routes: &BTreeSet<Vec<u8>>, wanted: u32) -> bool {
    routes.iter().any(|route| table(route) == wanted)
}

pub(crate) fn prove_leftovers(
    facts: &NetworkFacts,
    first: u32,
    fallback: u32,
    table: u32,
    tun: &str,
) -> LeftoverProof {
    if facts.tun_present
        || table_has_route(&facts.v4_routes, table)
        || table_has_route(&facts.v6_routes, table)
    {
        return LeftoverProof::Foreign;
    }

    let mut owned = BTreeSet::new();
    let mut nft_evidence = false;
    let mut entries = Vec::new();
    let mut redirect_candidates = Vec::new();
    let mut redirect_routes = BTreeSet::new();
    for rule in &facts.v4_rules {
        let priority = priority(rule);
        let in_range = (first..=first.saturating_add(10)).contains(&priority)
            || (priority == fallback && self::table(rule) == table);
        if !in_range && priority != 1 {
            continue;
        }
        let shape = classify_v4_rule(rule, first, fallback, table, tun);
        if in_range {
            let Some(shape) = shape.filter(|shape| !matches!(shape, OwnedShape::RedirectLookup(_)))
            else {
                return LeftoverProof::Foreign;
            };
            nft_evidence |= shape.nft_evidence();
            owned.insert(rule.clone());
            entries.push((
                0u8,
                priority,
                shape_line(shape, first, fallback, table, tun),
            ));
        } else if let Some(OwnedShape::RedirectLookup(redirect_table)) = shape {
            redirect_candidates.push((redirect_table, rule.clone()));
        }
    }
    for rule in &facts.v6_rules {
        let priority = priority(rule);
        if (first..=first.saturating_add(10)).contains(&priority)
            || (priority == fallback && self::table(rule) == table)
        {
            let Some(shape) = classify_v6_rule(rule, first) else {
                return LeftoverProof::Foreign;
            };
            owned.insert(rule.clone());
            entries.push((
                1u8,
                priority,
                shape_line(shape, first, fallback, table, tun),
            ));
        }
    }

    if nft_evidence {
        for (redirect_table, rule) in redirect_candidates {
            let routes: Vec<_> = facts
                .v4_routes
                .iter()
                .filter(|route| self::table(route) == redirect_table)
                .collect();
            let tables = BTreeSet::from([redirect_table]);
            if !routes.is_empty()
                && !table_has_route(&facts.v6_routes, redirect_table)
                && routes
                    .iter()
                    .all(|route| owned_redirect_route(route, &tables))
            {
                owned.insert(rule);
                redirect_routes.extend(routes.into_iter().cloned());
                let shape = OwnedShape::RedirectLookup(redirect_table);
                entries.push((0u8, 1, shape_line(shape, first, fallback, table, tun)));
            }
        }
    }

    for rule in facts.v4_rules.iter().chain(&facts.v6_rules) {
        if uses_redirect_mark(rule) && !owned.contains(rule) {
            return LeftoverProof::Foreign;
        }
    }

    if owned.is_empty() && facts.nft_handle.is_none() {
        return LeftoverProof::Clean;
    }
    entries.sort();
    let mut lines: Vec<_> = entries.into_iter().map(|(_, _, line)| line).collect();
    if facts.nft_handle.is_some() {
        lines.push("nftables: inet sing-box".into());
    }
    LeftoverProof::Owned(LeftoverRemains {
        rules: owned,
        redirect_routes,
        nft_handle: facts.nft_handle,
        lines,
    })
}

fn unsupported_family(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::EOPNOTSUPP)
    )
}

fn unsupported_netfilter(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::EINVAL
                | libc::ENOENT
                | libc::EAFNOSUPPORT
                | libc::EPROTONOSUPPORT
                | libc::ENOPROTOOPT
                | libc::EOPNOTSUPP
        )
    )
}

pub(crate) fn collect_facts(tun: &str) -> io::Result<NetworkFacts> {
    let v6_rules = match rules_family(libc::AF_INET6 as u8) {
        Ok(rules) => rules,
        Err(error) if unsupported_family(&error) => BTreeSet::new(),
        Err(error) => return Err(error),
    };
    let v6_routes = match routes_family(libc::AF_INET6 as u8) {
        Ok(routes) => routes,
        Err(error) if unsupported_family(&error) => BTreeSet::new(),
        Err(error) => return Err(error),
    };
    let nft_handle = match super::netfilter::table_handle() {
        Ok(handle) => handle,
        Err(error) if unsupported_netfilter(&error) => None,
        Err(error) => return Err(error),
    };
    Ok(NetworkFacts {
        v4_rules: rules()?,
        v6_rules,
        v4_routes: routes_family(libc::AF_INET as u8)?,
        v6_routes,
        tun_present: std::path::Path::new("/sys/class/net")
            .join(tun)
            .try_exists()?,
        nft_handle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut value = Vec::new();
        value.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        value.extend_from_slice(&kind.to_ne_bytes());
        value.extend_from_slice(data);
        value.resize((value.len() + 3) & !3, 0);
        value
    }
    #[test]
    fn verification_mark_requires_an_exact_output_bypass_rule() {
        let mut rule = vec![0; 12];
        rule[7] = 2;
        rule.extend(attr(6, &9000u32.to_ne_bytes()));
        rule.extend(attr(10, &AUTO_REDIRECT_OUTPUT_MARK.to_ne_bytes()));
        assert!(!is_output_bypass(&rule));
        rule.extend(attr(4, &9002u32.to_ne_bytes()));
        assert!(is_output_bypass(&rule));
        rule[8] = 2;
        assert!(!is_output_bypass(&rule));
        rule[8] = 0;
        rule.extend(attr(16, &0xffu32.to_ne_bytes()));
        assert!(!is_output_bypass(&rule));
    }
    #[test]
    fn large_table_cleanup_requires_exact_owned_local_host_route() {
        let id = 420548906u32;
        let tables = BTreeSet::from([id]);
        let mut route = vec![2, 32, 0, 0, 0, 3, 254, 2, 0, 0, 0, 0];
        route.extend(attr(1, &[127, 0, 0, 1]));
        route.extend(attr(4, &2u32.to_ne_bytes()));
        route.extend(attr(15, &id.to_ne_bytes()));
        assert_eq!(table(&route), id);
        assert!(owned_redirect_route(&route, &tables));
        assert!(!owned_redirect_route(&route, &BTreeSet::from([id + 1])));
        route[1] = 8;
        assert!(!owned_redirect_route(&route, &tables));
        route[1] = 32;
        route[7] = 1;
        assert!(!owned_redirect_route(&route, &tables));
        route[7] = 2;
        route[16] = 126;
        assert!(!owned_redirect_route(&route, &tables));
    }

    fn bytes(hex: &str) -> Vec<u8> {
        hex::decode(hex).unwrap()
    }

    fn normalized_bytes(mut rule: Vec<u8>) -> Vec<u8> {
        let flags = u32::from_ne_bytes(rule[8..12].try_into().unwrap()) & !0x1c;
        rule[8..12].copy_from_slice(&flags.to_ne_bytes());
        rule
    }

    fn normalized(hex: &str) -> Vec<u8> {
        normalized_bytes(bytes(hex))
    }

    fn raw_fixture(section: &str) -> NetworkFacts {
        let mut facts = NetworkFacts::default();
        let mut selected = false;
        for line in include_str!("testdata/left-rules-raw.txt").lines() {
            if line.ends_with(" after SIGKILL") {
                selected = line == section;
                continue;
            }
            if !selected {
                continue;
            }
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() != 3 {
                continue;
            }
            let family = match fields[0] {
                "2" => libc::AF_INET as u8,
                "10" => libc::AF_INET6 as u8,
                _ => continue,
            };
            let payload = bytes(fields[2]);
            match (fields[1], family) {
                ("rule", 2) => {
                    facts.v4_rules.insert(normalized_bytes(payload));
                }
                ("rule", 10) => {
                    facts.v6_rules.insert(normalized_bytes(payload));
                }
                ("route", 2) => {
                    facts.v4_routes.insert(payload);
                }
                ("route", 10) => {
                    facts.v6_routes.insert(payload);
                }
                _ => {}
            }
        }
        if section == "NFT after SIGKILL" {
            facts.nft_handle = Some(7);
        }
        facts
    }

    const NFT_REDIRECT: &str =
        "02000000fc0000010000000008000f00dd5eec8508000e00ffffffff05001500000000000800060001000000";
    const NFT_OUTPUT: &str = "02000000000000020000000008000f000000000008000e00ffffffff0500150000000000080006002823000008000a002420000008001000ffffffff080004002a230000";
    const NFT_INPUT: &str = "02000000fc0000010000000008000f00e607000008000e00ffffffff0500150000000000080006002923000008000a002320000008001000ffffffff";
    const NFT_NOP: &str =
        "02000000000000030000000008000f000000000008000e00ffffffff0500150000000000080006002a230000";
    const NFT_FALLBACK: &str = "02000000fc0000010200000008000f00e607000008000e00ffffffff0500150000000000080006000080000008000a002420000008001000ffffffff";
    const NFT_LOCAL_ROUTE: &str =
        "02200000fc03fe020000000008000f00dd5eec85080001007f0000010800040002000000";
    const POLICY_DESTINATION: &str = "021e0000fc0000010000000008000f00e607000008000e00ffffffff0500150000000000080006002823000008000100ac120000";
    const POLICY_LOOKUP: &str =
        "02000000fc0000010000000008000f00e607000008000e000000000005001500000000000800060029230000";
    const POLICY_DNS: &str = "02000000fe0000010200000008000f00fe00000008000e00000000000500150000000000080006002a2300000800180035003500";
    const POLICY_TUN: &str = "02000000000000020800000008000f000000000008000e00ffffffff05001500000000000d00030073696e672d74756e00000000080006002a2300000800040032230000";
    const POLICY_LO_INVERTED: &str = "02000000fc0000010200000008000f00e607000008000e00ffffffff0500150000000000070003006c6f0000080006002b230000";
    const POLICY_LO_UNSPECIFIED: &str = "02002000fc0000010000000008000f00e607000008000e00ffffffff0500150000000000070003006c6f0000080006002b2300000800020000000000";
    const POLICY_LO_TUNNEL: &str = "02001e00fc0000010000000008000f00e607000008000e00ffffffff0500150000000000070003006c6f0000080006002b23000008000200ac120000";
    const POLICY_NOP: &str =
        "02000000000000030000000008000f000000000008000e00ffffffff05001500000000000800060032230000";
    const POLICY_V6: &str =
        "0a000000000000070000000008000f000000000008000e00ffffffff05001500000000000800060028230000";

    fn nft_fixture() -> NetworkFacts {
        raw_fixture("NFT after SIGKILL")
    }

    fn policy_fixture() -> NetworkFacts {
        raw_fixture("POLICY after SIGKILL")
    }

    fn proof(facts: &NetworkFacts) -> LeftoverProof {
        prove_leftovers(facts, 9000, 32768, 2022, "sing-tun")
    }

    fn owned(facts: &NetworkFacts) -> LeftoverRemains {
        match proof(facts) {
            LeftoverProof::Owned(remains) => remains,
            other => panic!("expected owned remains, got {other:?}"),
        }
    }

    fn with_u32_attr(rule: &[u8], wanted: u16, replacement: u32) -> Vec<u8> {
        let mut changed = rule[..12].to_vec();
        let mut remaining = &rule[12..];
        while remaining.len() >= 4 {
            let length = u16::from_ne_bytes(remaining[..2].try_into().unwrap()) as usize;
            let kind = u16::from_ne_bytes(remaining[2..4].try_into().unwrap()) & 0x3fff;
            let aligned = (length + 3) & !3;
            let mut attribute = remaining[..aligned].to_vec();
            if kind == wanted {
                attribute[4..8].copy_from_slice(&replacement.to_ne_bytes());
            }
            changed.extend(attribute);
            remaining = &remaining[aligned..];
        }
        changed
    }

    #[test]
    fn real_nftables_bytes_prove_all_rules_routes_and_the_table() {
        let remains = owned(&nft_fixture());
        assert_eq!(remains.nft_handle, Some(7));
        assert_eq!(
            remains.redirect_routes,
            BTreeSet::from([bytes(NFT_LOCAL_ROUTE)])
        );
        assert_eq!(
            remains.lines,
            [
                "1: from all lookup 2246860509",
                "9000: from all fwmark 0x2024 goto 9002",
                "9001: from all fwmark 0x2023 lookup 2022",
                "9002: from all nop",
                "32768: not from all fwmark 0x2024 lookup 2022",
                "nftables: inet sing-box",
            ]
        );
    }

    #[test]
    fn real_policy_route_bytes_prove_ipv4_and_ipv6_rules() {
        let remains = owned(&policy_fixture());
        assert!(remains
            .lines
            .contains(&"9000: from all to 172.18.0.0/30 lookup 2022".to_string()));
        assert!(remains
            .lines
            .contains(&"9002: from all iif sing-tun goto 9010".to_string()));
        assert!(remains
            .lines
            .contains(&"IPv6 9000: from all unreachable".to_string()));
        assert!(remains.redirect_routes.is_empty());
    }

    #[test]
    fn every_real_shape_can_be_a_partial_remain() {
        for hex in [
            NFT_OUTPUT,
            NFT_INPUT,
            NFT_NOP,
            NFT_FALLBACK,
            POLICY_DESTINATION,
            POLICY_LOOKUP,
            POLICY_DNS,
            POLICY_TUN,
            POLICY_LO_INVERTED,
            POLICY_LO_UNSPECIFIED,
            POLICY_LO_TUNNEL,
            POLICY_NOP,
        ] {
            let facts = NetworkFacts {
                v4_rules: BTreeSet::from([normalized(hex)]),
                ..Default::default()
            };
            assert!(
                matches!(proof(&facts), LeftoverProof::Owned(_)),
                "shape {hex} was not claimed"
            );
        }
        let facts = NetworkFacts {
            v6_rules: BTreeSet::from([normalized(POLICY_V6)]),
            ..Default::default()
        };
        assert!(matches!(proof(&facts), LeftoverProof::Owned(_)));
    }

    #[test]
    fn one_changed_field_or_unknown_attribute_makes_every_shape_foreign() {
        for hex in [
            NFT_OUTPUT,
            NFT_INPUT,
            NFT_NOP,
            NFT_FALLBACK,
            POLICY_DESTINATION,
            POLICY_LOOKUP,
            POLICY_DNS,
            POLICY_TUN,
            POLICY_LO_INVERTED,
            POLICY_LO_UNSPECIFIED,
            POLICY_LO_TUNNEL,
            POLICY_NOP,
        ] {
            let mut action_changed = normalized(hex);
            action_changed[7] = 8;
            for rule in [action_changed, {
                let mut rule = normalized(hex);
                rule.extend(attr(99, &[0]));
                rule
            }] {
                let facts = NetworkFacts {
                    v4_rules: BTreeSet::from([rule]),
                    ..Default::default()
                };
                assert_eq!(proof(&facts), LeftoverProof::Foreign, "shape {hex}");
            }
        }
        let mut v6 = normalized(POLICY_V6);
        v6[7] = 8;
        let facts = NetworkFacts {
            v6_rules: BTreeSet::from([v6]),
            ..Default::default()
        };
        assert_eq!(proof(&facts), LeftoverProof::Foreign);
    }

    #[test]
    fn foreign_priority_fwmark_table_routes_and_tun_block_the_proof() {
        let mut foreign = normalized(POLICY_LOOKUP);
        foreign = with_u32_attr(&foreign, 6, 9005);
        let mut facts = policy_fixture();
        facts.v4_rules.insert(foreign);
        assert_eq!(proof(&facts), LeftoverProof::Foreign);

        for hex in [NFT_INPUT, NFT_OUTPUT] {
            let mut facts = nft_fixture();
            facts
                .v4_rules
                .insert(with_u32_attr(&normalized(hex), 6, 8000));
            assert_eq!(proof(&facts), LeftoverProof::Foreign);
        }

        let mut facts = policy_fixture();
        let mut route2022 = bytes(NFT_LOCAL_ROUTE);
        route2022 = with_u32_attr(&route2022, 15, 2022);
        facts.v4_routes.insert(route2022);
        assert_eq!(proof(&facts), LeftoverProof::Foreign);

        let mut facts = policy_fixture();
        facts.tun_present = true;
        assert_eq!(proof(&facts), LeftoverProof::Foreign);
    }

    #[test]
    fn priority_one_needs_local_host_routes_and_nft_evidence() {
        let mut facts = NetworkFacts {
            v4_rules: BTreeSet::from([normalized(NFT_REDIRECT)]),
            v4_routes: BTreeSet::from([bytes(NFT_LOCAL_ROUTE)]),
            ..Default::default()
        };
        assert_eq!(proof(&facts), LeftoverProof::Clean);

        facts.v4_rules.insert(normalized(NFT_NOP));
        assert!(owned(&facts)
            .lines
            .iter()
            .any(|line| line.starts_with("1:")));

        let mut extra_route = bytes(NFT_LOCAL_ROUTE);
        extra_route[7] = 1;
        facts.v4_routes.insert(extra_route);
        assert!(!owned(&facts)
            .lines
            .iter()
            .any(|line| line.starts_with("1:")));
    }

    #[test]
    fn foreign_ipv6_rules_and_routes_are_checked_even_for_nftables() {
        let mut facts = nft_fixture();
        let mut foreign = normalized(POLICY_V6);
        foreign.extend(attr(99, &[1]));
        facts.v6_rules.insert(foreign);
        assert_eq!(proof(&facts), LeftoverProof::Foreign);

        let mut facts = nft_fixture();
        let v6_route = facts.v6_routes.first().unwrap().clone();
        facts
            .v6_routes
            .insert(with_u32_attr(&v6_route, 15, 2246860509));
        assert!(owned(&facts).redirect_routes.is_empty());
        facts.v6_routes.insert(with_u32_attr(&v6_route, 15, 2022));
        assert_eq!(proof(&facts), LeftoverProof::Foreign);
    }

    #[test]
    fn a_modified_priority_one_rule_is_ignored_and_a_foreign_protocol_blocks_the_offer() {
        let mut facts = nft_fixture();
        let mut redirect = normalized(NFT_REDIRECT);
        facts.v4_rules.remove(&redirect);
        redirect[8] = 2;
        facts.v4_rules.insert(redirect);
        assert!(owned(&facts).redirect_routes.is_empty());

        let mut rule = normalized(NFT_OUTPUT);
        rule[32] = 2; // FRA_PROTOCOL
        facts.v4_rules.insert(rule);
        assert_eq!(proof(&facts), LeftoverProof::Foreign);
    }

    #[test]
    fn cleanup_checks_original_rules_routes_and_table_even_after_evidence_disappears() {
        for original in [nft_fixture(), policy_fixture()] {
            let remains = owned(&original);
            let mut after = NetworkFacts::default();
            assert!(remains.gone(&after));
            for rule in &remains.rules {
                if rule[0] == libc::AF_INET6 as u8 {
                    after.v6_rules.insert(rule.clone());
                } else {
                    after.v4_rules.insert(rule.clone());
                }
                assert!(!remains.gone(&after));
                after = NetworkFacts::default();
            }
            after.v4_routes = remains.redirect_routes.clone();
            assert_eq!(remains.gone(&after), remains.redirect_routes.is_empty());
            after.v4_routes.clear();
            after.nft_handle = remains.nft_handle;
            assert_eq!(remains.gone(&after), remains.nft_handle.is_none());
        }
    }

    #[test]
    fn the_table_alone_is_a_remain_but_a_clean_machine_has_none() {
        assert_eq!(proof(&NetworkFacts::default()), LeftoverProof::Clean);
        let facts = NetworkFacts {
            nft_handle: Some(9),
            ..Default::default()
        };
        let remains = owned(&facts);
        assert_eq!(remains.lines, ["nftables: inet sing-box"]);
        assert!(remains.rules.is_empty());
    }
}
