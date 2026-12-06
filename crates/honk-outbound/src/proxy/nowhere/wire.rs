use std::{io, net::SocketAddr};

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::proxy::{
    PacketRejection,
    addr::{ATYP_SOCKS5, SocksAddr, dialed_domain_peer},
};

pub(super) const UDP_REQUEST: &[u8] = &[1];
pub(super) const UDP_BODY_MAX: usize = u16::MAX as usize;
const DOMAIN_MAX: usize = 253;
pub(super) const ADDRESS_MAX: usize = 1 + 1 + DOMAIN_MAX + 2;
pub(super) const EXPORTER: &str = "EXPORTER-Nowhere-nw3-Auth";

pub(super) fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts arbitrary key lengths");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub(super) fn auth_key(key: &str) -> [u8; 32] {
    let salt = Sha256::digest(b"nowhere/nw3/auth-root");
    let root = hmac(&salt, key.as_bytes());
    hmac(&root, b"vector-authentication\x01")
}

pub(super) fn auth(key: &[u8; 32], carrier: u8, exporter: &[u8; 32]) -> [u8; 16] {
    let mut input = [0; 33];
    input[0] = carrier;
    input[1..].copy_from_slice(exporter);
    hmac(key, &input)[..16].try_into().unwrap()
}

pub(super) struct Request {
    bytes: [u8; 1 + ADDRESS_MAX],
    len: usize,
}

impl std::ops::Deref for Request {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl AsRef<[u8]> for Request {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

pub(super) fn request(target: SocketAddr, domain: Option<&str>) -> io::Result<Request> {
    let mut request = Request {
        bytes: [0; 1 + ADDRESS_MAX],
        len: 0,
    };
    request.len = 1 + encode_address(&mut request.bytes[1..], target, domain)?;
    Ok(request)
}

fn valid_domain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= DOMAIN_MAX
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn encode_address(bytes: &mut [u8], target: SocketAddr, domain: Option<&str>) -> io::Result<usize> {
    if target.port() == 0 || domain.is_some_and(|name| !valid_domain(name)) {
        return Err(PacketRejection::Policy.into());
    }
    let port_offset = if let Some(domain) = domain {
        bytes[0] = ATYP_SOCKS5.domain;
        bytes[1] = domain.len() as u8;
        bytes[2..2 + domain.len()].copy_from_slice(domain.as_bytes());
        2 + domain.len()
    } else {
        match target {
            SocketAddr::V4(addr) => {
                bytes[0] = ATYP_SOCKS5.ipv4;
                bytes[1..5].copy_from_slice(&addr.ip().octets());
                5
            }
            SocketAddr::V6(addr) => {
                bytes[0] = ATYP_SOCKS5.ipv6;
                bytes[1..17].copy_from_slice(&addr.ip().octets());
                17
            }
        }
    };
    bytes[port_offset..port_offset + 2].copy_from_slice(&target.port().to_be_bytes());
    Ok(port_offset + 2)
}

pub(super) struct UdpTarget {
    pub addr: SocketAddr,
    domain: Option<Box<str>>,
}

impl UdpTarget {
    pub(super) fn new(addr: SocketAddr, domain: Option<&str>) -> io::Result<Self> {
        if addr.port() == 0 || domain.is_some_and(|name| !valid_domain(name)) {
            return Err(PacketRejection::Policy.into());
        }
        Ok(Self {
            addr,
            domain: domain.map(Into::into),
        })
    }

    pub(super) fn body_address<'a>(
        &self,
        destination: Option<(SocketAddr, Option<&str>)>,
        payload_len: usize,
        bytes: &'a mut [u8; ADDRESS_MAX],
    ) -> io::Result<&'a [u8]> {
        let dialed = self.domain.as_deref();
        let (target, domain) = destination.unwrap_or((self.addr, dialed));
        // Only the original name and address have an unambiguous reply projection.
        let domain = domain.filter(|name| {
            target == self.addr && dialed.is_some_and(|dialed| dialed.eq_ignore_ascii_case(name))
        });
        let len = encode_address(bytes, target, domain)?;
        if payload_len > UDP_BODY_MAX - len {
            return Err(PacketRejection::InvalidSize.into());
        }
        Ok(&bytes[..len])
    }

    pub(super) fn copy_reply(
        &self,
        mut body: &[u8],
        buf: &mut [u8],
    ) -> Option<(usize, SocketAddr)> {
        let peer = match SocksAddr::decode_with(&mut body, ATYP_SOCKS5).ok()? {
            SocksAddr::V4(addr) => SocketAddr::V4(addr),
            SocksAddr::V6(addr) => SocketAddr::new(addr.ip().to_canonical(), addr.port()),
            SocksAddr::Domain(name, port) if valid_domain(&name) => {
                dialed_domain_peer(self.domain.as_deref(), self.addr, name, port)?
            }
            SocksAddr::Domain(..) => return None,
        };
        if peer.port() == 0 || body.len() > buf.len() {
            return None;
        }
        buf[..body.len()].copy_from_slice(body);
        Some((body.len(), peer))
    }
}

pub(super) async fn ready(reader: &mut (impl AsyncRead + Unpin)) -> anyhow::Result<()> {
    let result = reader.read_u8().await?;
    match result {
        0 => Ok(()),
        2 => Err(super::super::PacketRejection::Capacity.into()),
        3 => Err(super::super::TargetFailure(anyhow::anyhow!("Nowhere target dial failed")).into()),
        1 | 4 => anyhow::bail!("Nowhere rejected flow setup ({result})"),
        _ => anyhow::bail!("invalid Nowhere setup result"),
    }
}
