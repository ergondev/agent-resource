use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use crate::cpulimits::{format_cpu_quota_usec, parse_cpu_quota_pct, parse_cpu_weight};
use crate::limits::Applier;
use crate::units::parse_size;

/// Resolves a `DBUS_SESSION_BUS_ADDRESS` value like `unix:path=/run/user/1000/bus` to a socket path.
pub fn parse_dbus_unix_path(addr: &str) -> Option<PathBuf> {
    let rest = addr.trim().strip_prefix("unix:")?;
    for part in rest.split(',') {
        if let Some(p) = part.strip_prefix("path=")
            && !p.is_empty()
        {
            return Some(PathBuf::from(p));
        }
    }
    None
}

/// Applies unit limits through the user systemd manager over D-Bus (`org.freedesktop.systemd1`).
pub struct SystemdUserApplier {
    pub bus_address: String,
    pub timeout: Duration,
}

impl SystemdUserApplier {
    pub fn new(bus_address: impl Into<String>) -> Self {
        Self {
            bus_address: bus_address.into(),
            timeout: Duration::from_secs(5),
        }
    }

    pub fn from_env() -> Option<Self> {
        let addr = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok()?;
        parse_dbus_unix_path(&addr)?;
        Some(Self::new(addr))
    }

    fn connect(&self) -> Result<DbusConn, String> {
        let path = parse_dbus_unix_path(&self.bus_address)
            .ok_or_else(|| format!("unsupported D-Bus address {:?}", self.bus_address))?;
        DbusConn::connect(&path, self.timeout)
    }

    /// Calls `org.freedesktop.systemd1.Manager.Reload`.
    pub fn daemon_reload(&self) -> Result<(), String> {
        let mut conn = self.connect()?;
        conn.call(
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "Reload",
            "",
            &[],
        )?;
        Ok(())
    }

    /// Calls `org.freedesktop.systemd1.Manager.SetUnitProperties(unit, runtime, properties)`.
    pub fn set_unit_properties(
        &self,
        unit: &str,
        props: &HashMap<String, String>,
        runtime: bool,
    ) -> Result<(), String> {
        let mut body = Vec::new();
        marshal_string(&mut body, unit);
        marshal_u32(&mut body, u32::from(runtime));

        let mut array_buf = Vec::new();
        for (k, v) in props {
            align(&mut array_buf, 8);
            match k.as_str() {
                "MemoryHigh" | "MemoryMax" | "MemorySwapMax" => {
                    let bytes = if v.trim().eq_ignore_ascii_case("infinity") || v.trim().is_empty()
                    {
                        u64::MAX
                    } else {
                        parse_size(v)
                            .map(|b| b.raw())
                            .map_err(|e| format!("invalid {k} {v:?}: {e}"))?
                    };
                    marshal_string(&mut array_buf, k);
                    marshal_sig(&mut array_buf, "t");
                    marshal_u64(&mut array_buf, bytes);
                }
                "CPUQuota" => {
                    let pct = parse_cpu_quota_pct(v)?;
                    let usec = format_cpu_quota_usec(pct);
                    marshal_string(&mut array_buf, "CPUQuotaPerSecUSec");
                    marshal_sig(&mut array_buf, "t");
                    marshal_u64(&mut array_buf, usec);
                }
                "CPUWeight" => {
                    let w = parse_cpu_weight(v)?;
                    let val = if w <= 0 { u64::MAX } else { w as u64 };
                    marshal_string(&mut array_buf, "CPUWeight");
                    marshal_sig(&mut array_buf, "t");
                    marshal_u64(&mut array_buf, val);
                }
                other => {
                    return Err(format!("unsupported systemd property {other:?}"));
                }
            }
        }
        marshal_u32(&mut body, array_buf.len() as u32);
        align(&mut body, 8);
        body.extend_from_slice(&array_buf);

        let mut conn = self.connect()?;
        conn.call(
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "SetUnitProperties",
            "sba(sv)",
            &body,
        )?;
        Ok(())
    }

    /// Reads a unit's `InvocationID` hex string from systemd over D-Bus.
    pub fn invocation_id(&self, unit: &str) -> Result<String, String> {
        let mut conn = self.connect()?;
        let mut get_body = Vec::new();
        marshal_string(&mut get_body, unit);
        let obj_reply = conn.call(
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "GetUnit",
            "s",
            &get_body,
        )?;
        let obj_path = unmarshal_string(&obj_reply, 0)
            .map(|(s, _)| s)
            .ok_or_else(|| "invalid GetUnit reply".to_string())?;

        let mut prop_body = Vec::new();
        marshal_string(&mut prop_body, "org.freedesktop.systemd1.Unit");
        marshal_string(&mut prop_body, "InvocationID");
        let prop_reply = conn.call(
            "org.freedesktop.systemd1",
            &obj_path,
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            &prop_body,
        )?;
        // Variant: sig len (u8) + "ay\0" + pad4 + array len (u32) + bytes
        if prop_reply.len() < 4 {
            return Err("short InvocationID reply".to_string());
        }
        let sig_len = prop_reply[0] as usize;
        let after_sig = 1 + sig_len + 1;
        let arr_pos = (after_sig + 3) & !3;
        if arr_pos + 4 > prop_reply.len() {
            return Err("truncated InvocationID array".to_string());
        }
        let len = u32::from_le_bytes(prop_reply[arr_pos..arr_pos + 4].try_into().unwrap()) as usize;
        let start = arr_pos + 4;
        if start + len > prop_reply.len() {
            return Err("truncated InvocationID bytes".to_string());
        }
        Ok(hex::encode(&prop_reply[start..start + len]))
    }

    /// Reads a unit's `MemoryMax` in bytes from systemd over D-Bus.
    ///
    /// Returns `Ok(None)` when systemd reports `MemoryMax=infinity` (`u64::MAX`),
    /// `Ok(Some(bytes))` when a finite limit is set, and `Err(_)` when the unit or
    /// property cannot be read.
    pub fn unit_memory_max(&self, unit: &str) -> Result<Option<u64>, String> {
        let mut conn = self.connect()?;
        let mut get_body = Vec::new();
        marshal_string(&mut get_body, unit);
        let obj_reply = conn.call(
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "GetUnit",
            "s",
            &get_body,
        )?;
        let obj_path = unmarshal_string(&obj_reply, 0)
            .map(|(s, _)| s)
            .ok_or_else(|| "invalid GetUnit reply".to_string())?;

        let iface = if unit.ends_with(".service") {
            "org.freedesktop.systemd1.Service"
        } else if unit.ends_with(".scope") {
            "org.freedesktop.systemd1.Scope"
        } else if unit.ends_with(".slice") {
            "org.freedesktop.systemd1.Slice"
        } else if unit.ends_with(".socket") {
            "org.freedesktop.systemd1.Socket"
        } else {
            "org.freedesktop.systemd1.Service"
        };

        let mut prop_body = Vec::new();
        marshal_string(&mut prop_body, iface);
        marshal_string(&mut prop_body, "MemoryMax");
        let prop_reply = conn.call(
            "org.freedesktop.systemd1",
            &obj_path,
            "org.freedesktop.DBus.Properties",
            "Get",
            "ss",
            &prop_body,
        )?;
        let val = unmarshal_variant_u64(&prop_reply)
            .ok_or_else(|| "invalid MemoryMax variant reply".to_string())?;
        if val == u64::MAX {
            Ok(None)
        } else {
            Ok(Some(val))
        }
    }
}

impl Applier for SystemdUserApplier {
    fn apply(
        &self,
        unit: &str,
        props: &HashMap<String, String>,
        persist: bool,
    ) -> Result<String, String> {
        self.set_unit_properties(unit, props, !persist)?;
        Ok("dbus".to_string())
    }

    fn method(&self) -> &str {
        "dbus"
    }
}

/// Minimal pure-Rust D-Bus v1 client over UnixStream using SASL EXTERNAL authentication.
struct DbusConn {
    stream: UnixStream,
    serial: u32,
}

impl DbusConn {
    fn connect(path: &PathBuf, timeout: Duration) -> Result<Self, String> {
        let mut stream =
            UnixStream::connect(path).map_err(|e| format!("dbus connect {path:?}: {e}"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let uid_hex = hex::encode(unsafe { libc::geteuid() }.to_string().as_bytes());
        stream
            .write_all(format!("\0AUTH EXTERNAL {uid_hex}\r\n").as_bytes())
            .map_err(|e| format!("dbus auth write: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("dbus auth flush: {e}"))?;

        let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| format!("dbus auth read: {e}"))?;
        if !line.starts_with("OK ") {
            return Err(format!("dbus auth refused: {}", line.trim()));
        }
        stream
            .write_all(b"BEGIN\r\n")
            .map_err(|e| format!("dbus begin: {e}"))?;
        stream.flush().map_err(|e| e.to_string())?;

        let mut conn = Self { stream, serial: 1 };
        // Hello handshake required by dbus-daemon / dbus-broker.
        conn.call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            "",
            &[],
        )?;
        Ok(conn)
    }

    fn call(
        &mut self,
        dest: &str,
        path: &str,
        iface: &str,
        member: &str,
        sig: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, String> {
        let serial = self.serial;
        self.serial = self.serial.wrapping_add(1).max(1);

        let mut fields = Vec::new();
        marshal_header_field(&mut fields, 1, "o", path);
        marshal_header_field(&mut fields, 2, "s", iface);
        marshal_header_field(&mut fields, 3, "s", member);
        marshal_header_field(&mut fields, 6, "s", dest);
        if !sig.is_empty() {
            align(&mut fields, 8);
            fields.push(8);
            marshal_sig(&mut fields, "g");
            marshal_sig(&mut fields, sig);
        }

        let mut msg = Vec::with_capacity(16 + fields.len() + body.len());
        msg.push(b'l'); // little-endian
        msg.push(1); // METHOD_CALL
        msg.push(0); // flags
        msg.push(1); // protocol version
        msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
        msg.extend_from_slice(&serial.to_le_bytes());
        msg.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        msg.extend_from_slice(&fields);
        align(&mut msg, 8);
        msg.extend_from_slice(body);

        self.stream
            .write_all(&msg)
            .map_err(|e| format!("dbus write: {e}"))?;
        self.stream.flush().map_err(|e| e.to_string())?;

        // Read messages until we see METHOD_RETURN (2) or ERROR (3) matching our serial.
        for _ in 0..64 {
            let mut hdr = [0u8; 16];
            self.stream
                .read_exact(&mut hdr)
                .map_err(|e| format!("dbus read header: {e}"))?;
            let msg_type = hdr[1];
            let body_len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
            let fields_len = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
            let padded_fields = (fields_len + 7) & !7;
            let mut rest = vec![0u8; padded_fields + body_len];
            self.stream
                .read_exact(&mut rest)
                .map_err(|e| format!("dbus read body: {e}"))?;
            let reply_serial = find_reply_serial(&rest[..fields_len]);
            if reply_serial == Some(serial) {
                let rbody = rest[padded_fields..].to_vec();
                if msg_type == 2 {
                    return Ok(rbody);
                }
                if msg_type == 3 {
                    let err_msg = unmarshal_string(&rbody, 0)
                        .map(|(s, _)| s)
                        .unwrap_or_else(|| "D-Bus error".to_string());
                    return Err(err_msg);
                }
            }
        }
        Err("dbus reply not received".to_string())
    }
}

fn align(buf: &mut Vec<u8>, n: usize) {
    while !buf.len().is_multiple_of(n) {
        buf.push(0);
    }
}

fn marshal_u32(buf: &mut Vec<u8>, v: u32) {
    align(buf, 4);
    buf.extend_from_slice(&v.to_le_bytes());
}

fn marshal_u64(buf: &mut Vec<u8>, v: u64) {
    align(buf, 8);
    buf.extend_from_slice(&v.to_le_bytes());
}

fn marshal_string(buf: &mut Vec<u8>, s: &str) {
    marshal_u32(buf, s.len() as u32);
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

fn marshal_sig(buf: &mut Vec<u8>, sig: &str) {
    buf.push(sig.len() as u8);
    buf.extend_from_slice(sig.as_bytes());
    buf.push(0);
}

fn marshal_header_field(buf: &mut Vec<u8>, code: u8, sig: &str, value: &str) {
    align(buf, 8);
    buf.push(code);
    marshal_sig(buf, sig);
    marshal_string(buf, value);
}

fn unmarshal_variant_u64(buf: &[u8]) -> Option<u64> {
    if buf.len() < 3 {
        return None;
    }
    let sig_len = buf[0] as usize;
    let sig_end = 1 + sig_len;
    if sig_end >= buf.len() || &buf[1..sig_end] != b"t" {
        return None;
    }
    let after_sig = sig_end + 1;
    let pos = (after_sig + 7) & !7;
    if pos + 8 > buf.len() {
        return None;
    }
    Some(u64::from_le_bytes(buf[pos..pos + 8].try_into().ok()?))
}

fn unmarshal_string(buf: &[u8], offset: usize) -> Option<(String, usize)> {
    let pos = (offset + 3) & !3;
    if pos + 4 > buf.len() {
        return None;
    }
    let len = u32::from_le_bytes(buf[pos..pos + 4].try_into().ok()?) as usize;
    let start = pos + 4;
    if start + len + 1 > buf.len() {
        return None;
    }
    let s = String::from_utf8_lossy(&buf[start..start + len]).into_owned();
    Some((s, start + len + 1))
}

fn find_reply_serial(fields: &[u8]) -> Option<u32> {
    let mut pos = 0;
    while pos < fields.len() {
        pos = (pos + 7) & !7;
        if pos + 2 >= fields.len() {
            break;
        }
        let code = fields[pos];
        let sig_len = fields[pos + 1] as usize;
        let sig_start = pos + 2;
        let sig_end = sig_start + sig_len;
        if sig_end >= fields.len() {
            break;
        }
        let sig = &fields[sig_start..sig_end];
        let val_pos = sig_end + 1;
        if code == 5 && sig == b"u" {
            let p = (val_pos + 3) & !3;
            if p + 4 <= fields.len() {
                return Some(u32::from_le_bytes(fields[p..p + 4].try_into().ok()?));
            }
        }
        pos = match sig {
            b"u" => ((val_pos + 3) & !3) + 4,
            b"s" | b"o" => {
                let p = (val_pos + 3) & !3;
                if p + 4 > fields.len() {
                    break;
                }
                let l = u32::from_le_bytes(fields[p..p + 4].try_into().ok()?) as usize;
                p + 4 + l + 1
            }
            b"g" => {
                if val_pos >= fields.len() {
                    break;
                }
                val_pos + 1 + fields[val_pos] as usize + 1
            }
            _ => break,
        };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_unix_dbus_address() {
        assert_eq!(
            parse_dbus_unix_path("unix:path=/run/user/1000/bus"),
            Some(PathBuf::from("/run/user/1000/bus"))
        );
        assert_eq!(parse_dbus_unix_path("tcp:host=127.0.0.1"), None);
    }

    #[test]
    fn unmarshals_variant_u64() {
        let mut buf = Vec::new();
        marshal_sig(&mut buf, "t");
        marshal_u64(&mut buf, 16 * 1024 * 1024 * 1024);
        assert_eq!(unmarshal_variant_u64(&buf), Some(16 * 1024 * 1024 * 1024));

        let mut wrong_sig = Vec::new();
        marshal_sig(&mut wrong_sig, "u");
        marshal_u32(&mut wrong_sig, 42);
        assert_eq!(unmarshal_variant_u64(&wrong_sig), None);
    }
}
