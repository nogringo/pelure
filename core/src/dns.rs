use std::net::Ipv4Addr;

const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;

pub const NOERROR: u8 = 0;
pub const SERVFAIL: u8 = 2;
pub const NXDOMAIN: u8 = 3;

pub struct Query {
    id: [u8; 2],
    recursion_desired: bool,
    question: Vec<u8>,
    pub name: String,
    qtype: u16,
    qclass: u16,
}

impl Query {
    pub fn parse(packet: &[u8]) -> Option<Query> {
        let header = packet.get(..12)?;
        let is_response = header[2] & 0x80 != 0;
        let opcode = header[2] & 0x78;
        if is_response || opcode != 0 || header[4..6] != [0, 1] {
            return None;
        }

        let mut pos = 12;
        let mut labels = Vec::new();
        loop {
            let len = *packet.get(pos)? as usize;
            pos += 1;
            if len == 0 {
                break;
            }
            if len > 63 {
                return None;
            }
            labels.push(std::str::from_utf8(packet.get(pos..pos + len)?).ok()?);
            pos += len;
        }
        let tail = packet.get(pos..pos + 4)?;

        Some(Query {
            id: [header[0], header[1]],
            recursion_desired: header[2] & 1 != 0,
            question: packet[12..pos + 4].to_vec(),
            name: labels.join(".").to_ascii_lowercase(),
            qtype: u16::from_be_bytes([tail[0], tail[1]]),
            qclass: u16::from_be_bytes([tail[2], tail[3]]),
        })
    }

    pub fn wants_ipv4(&self) -> bool {
        self.qtype == TYPE_A && self.qclass == CLASS_IN
    }

    pub fn reply(&self, rcode: u8, addrs: &[Ipv4Addr], ttl: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + self.question.len() + addrs.len() * 16);
        out.extend(self.id);
        out.push(0x80 | self.recursion_desired as u8);
        out.push(0x80 | rcode);
        out.extend([0, 1]);
        out.extend((addrs.len() as u16).to_be_bytes());
        out.extend([0; 4]);
        out.extend(&self.question);
        for addr in addrs {
            out.extend([0xc0, 12]);
            out.extend(TYPE_A.to_be_bytes());
            out.extend(CLASS_IN.to_be_bytes());
            out.extend(ttl.to_be_bytes());
            out.extend([0, 4]);
            out.extend(addr.octets());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(qtype: u8) -> Vec<u8> {
        let mut q = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend(b"\x07Example\x03com\x00");
        q.extend([0, qtype, 0, 1]);
        q
    }

    #[test]
    fn parses_name_and_type() {
        let q = Query::parse(&query(1)).unwrap();
        assert_eq!(q.name, "example.com");
        assert!(q.wants_ipv4());
        assert!(!Query::parse(&query(28)).unwrap().wants_ipv4());
    }

    #[test]
    fn rejects_truncated_and_malformed_packets() {
        let full = query(1);
        for len in 0..full.len() {
            assert!(Query::parse(&full[..len]).is_none(), "accepted {len} bytes");
        }
        let mut compressed = full.clone();
        compressed[12] = 0xc0;
        assert!(Query::parse(&compressed).is_none());
        let mut response = full;
        response[2] |= 0x80;
        assert!(Query::parse(&response).is_none());
    }

    #[test]
    fn builds_answer() {
        let reply = Query::parse(&query(1)).unwrap().reply(NOERROR, &[Ipv4Addr::new(1, 2, 3, 4)], 60);
        assert_eq!(reply[..8], [0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 1]);
        assert_eq!(reply[reply.len() - 16..], [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
    }
}
