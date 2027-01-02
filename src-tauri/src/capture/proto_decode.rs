//! Safe-Rust gRPC frame unpacking and Protobuf decoding for captured traffic.
//! Supports both workspace `.proto` schema decoding (via `simmock_runner::grpc::DynamicProtoRegistry`)
//! and zero-schema black-box wire-format decoding with strict resource caps.

use std::collections::BTreeMap;
use std::io::Read;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use simmock_runner::grpc::DynamicProtoRegistry;

/// Hard upper bound on a single gzip-decompressed gRPC frame (8 MiB, bomb guard).
pub const MAX_GRPC_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;
/// Hard recursion cap for black-box nested Protobuf message decoding.
pub const MAX_WIRE_DEPTH: usize = 16;
/// Hard field count cap per message to prevent CPU/memory exhaustion on hostile payloads.
pub const MAX_WIRE_FIELDS: usize = 4096;

/// Single decoded gRPC or raw Protobuf frame payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaptureGrpcDecodedFrame {
    pub index: usize,
    pub compressed: bool,
    pub byte_len: usize,
    pub json: Value,
    pub decode_error: Option<String>,
}

/// Complete decoded gRPC / Protobuf inspection result for a captured entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaptureGrpcDecodeResult {
    pub entry_id: String,
    /// `"schema"` when decoded using a workspace `.proto`, otherwise `"wire_blackbox"`.
    pub mode: String,
    pub service_name: Option<String>,
    pub method_name: Option<String>,
    pub input_type: Option<String>,
    pub output_type: Option<String>,
    pub grpc_status: Option<String>,
    pub grpc_message: Option<String>,
    pub grpc_encoding: Option<String>,
    pub request_frames: Vec<CaptureGrpcDecodedFrame>,
    pub response_frames: Vec<CaptureGrpcDecodedFrame>,
    pub notice: Option<String>,
}

/// Unpacks 5-byte length-prefixed gRPC frames (with optional capped `gzip` decompression),
/// or wraps raw `application/x-protobuf` / `application/protobuf` bytes as a single frame.
pub fn unpack_grpc_or_protobuf_frames(
    raw: &[u8],
    content_type: &str,
    grpc_encoding: Option<&str>,
) -> Result<Vec<(bool, Vec<u8>)>, String> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let ct_lower = content_type.trim().to_ascii_lowercase();
    let is_grpc = ct_lower.contains("application/grpc");
    let is_protobuf = ct_lower.contains("protobuf");

    if !is_grpc && is_protobuf {
        return Ok(vec![(false, raw.to_vec())]);
    }

    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset < raw.len() {
        let remaining = raw.len() - offset;
        if remaining < 5 {
            if !is_grpc && frames.is_empty() {
                return Ok(vec![(false, raw.to_vec())]);
            }
            return Err(format!(
                "Truncated gRPC frame header: {remaining} bytes left (need 5)"
            ));
        }
        let flag = raw[offset];
        let len = u32::from_be_bytes([
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
            raw[offset + 4],
        ]) as usize;
        offset += 5;

        let body_remaining = raw.len() - offset;
        if body_remaining < len {
            return Err(format!(
                "Truncated gRPC frame body: declared {len} bytes, got {body_remaining}"
            ));
        }
        let slice = &raw[offset..offset + len];
        offset += len;

        match flag {
            0 => frames.push((false, slice.to_vec())),
            1 => {
                let enc = grpc_encoding.unwrap_or("").trim().to_ascii_lowercase();
                if enc != "gzip" {
                    return Err(format!(
                        "Unsupported compressed gRPC encoding: '{}'",
                        if enc.is_empty() { "unknown" } else { &enc }
                    ));
                }
                let mut decoder = GzDecoder::new(slice).take((MAX_GRPC_DECOMPRESSED_BYTES + 1) as u64);
                let mut out = Vec::new();
                decoder
                    .read_to_end(&mut out)
                    .map_err(|err| format!("Failed to gunzip gRPC frame: {err}"))?;
                if out.len() > MAX_GRPC_DECOMPRESSED_BYTES {
                    return Err(format!(
                        "Decompressed gRPC frame exceeds {} MiB limit",
                        MAX_GRPC_DECOMPRESSED_BYTES / (1024 * 1024)
                    ));
                }
                frames.push((true, out));
            }
            other => {
                return Err(format!("Unsupported gRPC compression flag: {other}"));
            }
        }
    }
    Ok(frames)
}

fn read_varint(bytes: &[u8], offset: &mut usize) -> Result<u64, String> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        if *offset >= bytes.len() {
            return Err("Unexpected EOF while reading varint".to_string());
        }
        let b = bytes[*offset];
        *offset += 1;
        let payload = u64::from(b & 0x7f);
        if shift == 63 && payload > 1 {
            return Err("Varint overflow (exceeds 64 bits)".to_string());
        }
        result |= payload << shift;
        if b & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err("Varint exceeds 10 bytes".to_string())
}

fn is_printable_utf8(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    text.chars()
        .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
}

fn insert_wire_value(map: &mut Map<String, Value>, field_num: u64, value: Value) {
    let key = format!("field_{field_num}");
    match map.remove(&key) {
        None => {
            map.insert(key, value);
        }
        Some(Value::Array(mut arr)) => {
            arr.push(value);
            map.insert(key, Value::Array(arr));
        }
        Some(prev) => {
            map.insert(key, Value::Array(vec![prev, value]));
        }
    }
}

/// Decodes raw Protobuf wire bytes without a `.proto` schema into a JSON object
/// keyed by `field_<number>`, grouping repeated fields into JSON arrays.
pub fn decode_protobuf_wire_to_json(bytes: &[u8], depth: usize) -> Result<Value, String> {
    if depth > MAX_WIRE_DEPTH {
        return Err(format!("Nested Protobuf depth exceeds limit ({MAX_WIRE_DEPTH})"));
    }
    let mut offset = 0usize;
    let mut field_count = 0usize;
    let mut map = Map::new();

    while offset < bytes.len() {
        field_count += 1;
        if field_count > MAX_WIRE_FIELDS {
            return Err(format!("Protobuf field count exceeds limit ({MAX_WIRE_FIELDS})"));
        }
        let tag = read_varint(bytes, &mut offset)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 0 {
            return Err("Invalid Protobuf field number 0".to_string());
        }

        let val = match wire_type {
            0 => Value::from(read_varint(bytes, &mut offset)?),
            1 => {
                if bytes.len() - offset < 8 {
                    return Err("Truncated 64-bit fixed field".to_string());
                }
                let raw: [u8; 8] = bytes[offset..offset + 8]
                    .try_into()
                    .map_err(|_| "Invalid 64-bit slice".to_string())?;
                offset += 8;
                let num = u64::from_le_bytes(raw);
                serde_json::json!({ "fixed64": num, "hex": format!("0x{num:016x}") })
            }
            2 => {
                let len_u64 = read_varint(bytes, &mut offset)?;
                let len = usize::try_from(len_u64)
                    .map_err(|_| "Length-delimited field size overflows usize".to_string())?;
                if bytes.len() - offset < len {
                    return Err(format!(
                        "Truncated length-delimited field: declared {len}, remaining {}",
                        bytes.len() - offset
                    ));
                }
                let slice = &bytes[offset..offset + len];
                offset += len;
                if slice.is_empty() {
                    Value::String(String::new())
                } else if is_printable_utf8(slice) {
                    Value::String(String::from_utf8_lossy(slice).to_string())
                } else if depth < MAX_WIRE_DEPTH {
                    match decode_protobuf_wire_to_json(slice, depth + 1) {
                        Ok(nested) if nested.as_object().is_some_and(|o| !o.is_empty()) => nested,
                        _ => serde_json::json!({
                            "bytes_len": slice.len(),
                            "base64": BASE64_STD.encode(slice),
                        }),
                    }
                } else {
                    serde_json::json!({
                        "bytes_len": slice.len(),
                        "base64": BASE64_STD.encode(slice),
                    })
                }
            }
            5 => {
                if bytes.len() - offset < 4 {
                    return Err("Truncated 32-bit fixed field".to_string());
                }
                let raw: [u8; 4] = bytes[offset..offset + 4]
                    .try_into()
                    .map_err(|_| "Invalid 32-bit slice".to_string())?;
                offset += 4;
                let num = u32::from_le_bytes(raw);
                serde_json::json!({ "fixed32": num, "hex": format!("0x{num:08x}") })
            }
            other => {
                return Err(format!("Unsupported Protobuf wire type: {other}"));
            }
        };
        insert_wire_value(&mut map, field_num, val);
    }

    Ok(Value::Object(map))
}

fn lookup_header_ci(headers: &BTreeMap<String, String>, key: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.clone())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes an RFC 3986 `grpc-message` trailer/header value while preserving
/// invalid or incomplete `%` sequences verbatim.
fn percent_decode_grpc_message(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_frames_list<F>(
    raw: &[u8],
    content_type: &str,
    grpc_encoding: Option<&str>,
    schema_decode: Option<F>,
) -> (Vec<CaptureGrpcDecodedFrame>, Option<String>)
where
    F: Fn(&[u8]) -> Result<Value, String>,
{
    let unpacked = match unpack_grpc_or_protobuf_frames(raw, content_type, grpc_encoding) {
        Ok(list) => list,
        Err(err) => return (Vec::new(), Some(err)),
    };
    let mut out = Vec::with_capacity(unpacked.len());
    for (idx, (compressed, payload)) in unpacked.into_iter().enumerate() {
        let byte_len = payload.len();
        let (json, decode_error) = if let Some(ref decode_fn) = schema_decode {
            match decode_fn(&payload) {
                Ok(v) => (v, None),
                Err(schema_err) => match decode_protobuf_wire_to_json(&payload, 0) {
                    Ok(fallback) => (fallback, Some(schema_err)),
                    Err(wire_err) => (Value::Null, Some(format!("{schema_err}; {wire_err}"))),
                },
            }
        } else {
            match decode_protobuf_wire_to_json(&payload, 0) {
                Ok(v) => (v, None),
                Err(err) => (Value::Null, Some(err)),
            }
        };
        out.push(CaptureGrpcDecodedFrame {
            index: idx,
            compressed,
            byte_len,
            json,
            decode_error,
        });
    }
    (out, None)
}

/// Decodes request and response frames of a captured gRPC/Protobuf record,
/// using `proto_sources` for schema-aware decoding when available and matching `path`.
pub fn decode_grpc_entry_payload(
    entry_id: String,
    path: &str,
    request_headers: &BTreeMap<String, String>,
    response_headers: &BTreeMap<String, String>,
    request_blob: &[u8],
    response_blob: &[u8],
    proto_sources: Option<&BTreeMap<String, String>>,
) -> CaptureGrpcDecodeResult {
    let req_ct = lookup_header_ci(request_headers, "content-type").unwrap_or_default();
    let resp_ct = lookup_header_ci(response_headers, "content-type")
        .unwrap_or_else(|| req_ct.clone());
    let req_enc = lookup_header_ci(request_headers, "grpc-encoding");
    let resp_enc = lookup_header_ci(response_headers, "grpc-encoding");
    let grpc_status = lookup_header_ci(response_headers, "grpc-status");
    let grpc_message = lookup_header_ci(response_headers, "grpc-message")
        .map(|raw| percent_decode_grpc_message(&raw));

    let mut notice: Option<String> = None;
    let mut service_name = None;
    let mut method_name = None;
    let mut input_type = None;
    let mut output_type = None;

    let trimmed_path = path.trim().trim_start_matches('/');
    if let Some((svc, mtd)) = trimmed_path.split_once('/') {
        if !svc.is_empty() && !mtd.is_empty() {
            service_name = Some(svc.to_string());
            method_name = Some(mtd.to_string());
        }
    }

    let resolved_pair = proto_sources
        .filter(|m| !m.is_empty())
        .and_then(|sources| {
            let entry_keys: Vec<&str> = sources.keys().map(String::as_str).collect();
            match DynamicProtoRegistry::from_proto_sources(&entry_keys, sources) {
                Ok(registry) => match registry.resolve_method(path, None) {
                    Ok(method_desc) => {
                        service_name = Some(method_desc.parent_service().full_name().to_string());
                        method_name = Some(method_desc.name().to_string());
                        input_type = Some(method_desc.input().full_name().to_string());
                        output_type = Some(method_desc.output().full_name().to_string());
                        Some((registry, method_desc))
                    }
                    Err(_) => {
                        notice = Some(
                            "Workspace .proto files did not match this RPC path; showing black-box wire decode."
                                .to_string(),
                        );
                        None
                    }
                },
                Err(err) => {
                    notice = Some(format!(
                        "Failed to compile workspace .proto schema ({}); showing black-box wire decode.",
                        err.en
                    ));
                    None
                }
            }
        });

    let mode = if resolved_pair.is_some() {
        "schema"
    } else {
        "wire_blackbox"
    };

    let (request_frames, req_err) = decode_frames_list(
        request_blob,
        &req_ct,
        req_enc.as_deref(),
        resolved_pair.as_ref().map(|(registry, method_desc)| {
            let input_desc = method_desc.input();
            move |payload: &[u8]| {
                registry
                    .decode_protobuf_to_json(&input_desc, payload)
                    .map_err(|e| e.en)
            }
        }),
    );
    let (response_frames, resp_err) = decode_frames_list(
        response_blob,
        &resp_ct,
        resp_enc.as_deref(),
        resolved_pair.as_ref().map(|(registry, method_desc)| {
            let output_desc = method_desc.output();
            move |payload: &[u8]| {
                registry
                    .decode_protobuf_to_json(&output_desc, payload)
                    .map_err(|e| e.en)
            }
        }),
    );

    if let Some(extra) = req_err.or(resp_err) {
        notice = Some(match notice {
            Some(prev) => format!("{prev} | {extra}"),
            None => extra,
        });
    }

    CaptureGrpcDecodeResult {
        entry_id,
        mode: mode.to_string(),
        service_name,
        method_name,
        input_type,
        output_type,
        grpc_status,
        grpc_message,
        grpc_encoding: resp_enc.or(req_enc),
        request_frames,
        response_frames,
        notice,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use simmock_runner::grpc::encode_grpc_frame;
    use std::io::Write;

    #[test]
    fn unpacks_uncompressed_and_gzip_grpc_frames_with_bomb_guard() {
        let raw_payload = b"\x08\x2a\x12\x05hello";
        let frame = encode_grpc_frame(raw_payload);
        let unpacked = unpack_grpc_or_protobuf_frames(&frame, "application/grpc", None).unwrap();
        assert_eq!(unpacked, vec![(false, raw_payload.to_vec())]);

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw_payload).unwrap();
        let gz_bytes = enc.finish().unwrap();
        let mut gz_frame = Vec::with_capacity(5 + gz_bytes.len());
        gz_frame.push(1);
        gz_frame.extend_from_slice(&(gz_bytes.len() as u32).to_be_bytes());
        gz_frame.extend_from_slice(&gz_bytes);
        let unpacked_gz =
            unpack_grpc_or_protobuf_frames(&gz_frame, "application/grpc+proto", Some("gzip"))
                .unwrap();
        assert_eq!(unpacked_gz, vec![(true, raw_payload.to_vec())]);

        // Gzip bomb exceeding MAX_GRPC_DECOMPRESSED_BYTES must be rejected.
        let mut bomb_enc = GzEncoder::new(Vec::new(), Compression::fast());
        let zeros = vec![0u8; MAX_GRPC_DECOMPRESSED_BYTES + 1024];
        bomb_enc.write_all(&zeros).unwrap();
        let bomb_gz = bomb_enc.finish().unwrap();
        let mut bomb_frame = Vec::with_capacity(5 + bomb_gz.len());
        bomb_frame.push(1);
        bomb_frame.extend_from_slice(&(bomb_gz.len() as u32).to_be_bytes());
        bomb_frame.extend_from_slice(&bomb_gz);
        let bomb_err =
            unpack_grpc_or_protobuf_frames(&bomb_frame, "application/grpc", Some("gzip"))
                .unwrap_err();
        assert!(bomb_err.contains("8 MiB"), "unexpected err: {bomb_err}");

        // Raw protobuf falls back without 5-byte prefix.
        let raw_pb = unpack_grpc_or_protobuf_frames(raw_payload, "application/x-protobuf", None)
            .unwrap();
        assert_eq!(raw_pb, vec![(false, raw_payload.to_vec())]);
    }

    #[test]
    fn blackbox_wire_decode_handles_scalars_nested_repeated_and_depth_limit() {
        // field 1 (varint) = 150, field 2 (string) = "hi", field 3 (fixed32) = 7,
        // field 4 (nested) = { field 1: 42 }, field 1 (repeated varint) = 99
        let nested = [0x08u8, 42];
        let mut msg = vec![0x08, 0x96, 0x01, 0x12, 0x02, b'h', b'i', 0x1d, 7, 0, 0, 0];
        msg.push(0x22);
        msg.push(nested.len() as u8);
        msg.extend_from_slice(&nested);
        msg.extend_from_slice(&[0x08, 99]);

        let decoded = decode_protobuf_wire_to_json(&msg, 0).unwrap();
        assert_eq!(decoded["field_1"], serde_json::json!([150, 99]));
        assert_eq!(decoded["field_2"], "hi");
        assert_eq!(decoded["field_3"]["fixed32"], 7);
        assert_eq!(decoded["field_4"]["field_1"], 42);

        assert!(decode_protobuf_wire_to_json(&nested, MAX_WIRE_DEPTH + 1).is_err());
    }

    #[test]
    fn schema_decode_uses_inline_proto_registry() {
        let mut protos = BTreeMap::new();
        protos.insert(
            "greeter.proto".to_string(),
            r#"
syntax = "proto3";
package demo;
message HelloRequest { string name = 1; }
message HelloReply { string message = 1; }
service Greeter {
  rpc SayHello (HelloRequest) returns (HelloReply);
}
"#
            .to_string(),
        );
        let reg = DynamicProtoRegistry::from_proto_sources(&["greeter.proto"], &protos).unwrap();
        let method = reg.resolve_method("/demo.Greeter/SayHello", None).unwrap();
        let req_pb = reg
            .encode_json_to_protobuf(&method.input(), &serde_json::json!({ "name": "MengDeck" }))
            .unwrap();
        let resp_pb = reg
            .encode_json_to_protobuf(
                &method.output(),
                &serde_json::json!({ "message": "hi MengDeck" }),
            )
            .unwrap();

        let mut req_headers = BTreeMap::new();
        req_headers.insert("content-type".to_string(), "application/grpc".to_string());
        let mut resp_headers = BTreeMap::new();
        resp_headers.insert("content-type".to_string(), "application/grpc".to_string());
        resp_headers.insert("grpc-status".to_string(), "0".to_string());

        let result = decode_grpc_entry_payload(
            "e-1".to_string(),
            "/demo.Greeter/SayHello",
            &req_headers,
            &resp_headers,
            &encode_grpc_frame(&req_pb),
            &encode_grpc_frame(&resp_pb),
            Some(&protos),
        );
        assert_eq!(result.mode, "schema");
        assert_eq!(result.service_name.as_deref(), Some("demo.Greeter"));
        assert_eq!(result.method_name.as_deref(), Some("SayHello"));
        assert_eq!(result.grpc_status.as_deref(), Some("0"));
        assert_eq!(result.request_frames[0].json["name"], "MengDeck");
        assert_eq!(result.response_frames[0].json["message"], "hi MengDeck");
    }

    #[test]
    fn istqb_grpc_framing_wire_types_and_schema_fallback_matrix() {
        // Multi-frame streaming (including 0-byte empty message).
        let mut multi = encode_grpc_frame(b"\x08\x01");
        multi.extend_from_slice(&encode_grpc_frame(b""));
        multi.extend_from_slice(&encode_grpc_frame(b"\x08\x02"));
        let frames = unpack_grpc_or_protobuf_frames(&multi, "application/grpc", None).unwrap();
        assert_eq!(frames.len(), 3);
        assert!(frames[1].1.is_empty());

        // Truncated header, truncated body, unsupported compression flag & encoding.
        assert!(unpack_grpc_or_protobuf_frames(&[0, 0, 1], "application/grpc", None).is_err());
        assert!(
            unpack_grpc_or_protobuf_frames(&[0, 0, 0, 0, 10, 1, 2, 3, 4], "application/grpc", None)
                .is_err()
        );
        assert!(
            unpack_grpc_or_protobuf_frames(&[2, 0, 0, 0, 0], "application/grpc", None).is_err()
        );
        assert!(
            unpack_grpc_or_protobuf_frames(&[1, 0, 0, 0, 1, 0], "application/grpc", Some("snappy"))
                .is_err()
        );
        assert!(
            unpack_grpc_or_protobuf_frames(&[1, 0, 0, 0, 1, 0], "application/grpc", None).is_err()
        );

        // Wire types: varint u64::MAX, fixed64, empty string, binary base64, fixed32.
        let mut wire = vec![0x08];
        wire.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
        wire.push(0x11); // field 2 wire type 1 (fixed64)
        wire.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        wire.extend_from_slice(&[0x1a, 0x00]); // field 3 empty string
        wire.extend_from_slice(&[0x22, 0x03, 0xff, 0xfe, 0xfd]); // field 4 raw non-UTF8 bytes
        wire.push(0x2d); // field 5 wire type 5 (fixed32)
        wire.extend_from_slice(&0x1122_3344u32.to_le_bytes());
        let decoded = decode_protobuf_wire_to_json(&wire, 0).unwrap();
        assert_eq!(decoded["field_1"], serde_json::json!(u64::MAX));
        assert_eq!(decoded["field_2"]["hex"], "0x0102030405060708");
        assert_eq!(decoded["field_3"], "");
        assert_eq!(decoded["field_4"]["bytes_len"], 3);
        assert!(decoded["field_4"]["base64"].is_string());
        assert_eq!(decoded["field_5"]["fixed32"], 0x1122_3344u32);

        // Negative wire decode cases: varint overflow, field 0, invalid wire types, truncations, field cap.
        let mut overflow = vec![0x08];
        overflow.extend_from_slice(&[0xff; 10]);
        overflow.push(0x01);
        assert!(decode_protobuf_wire_to_json(&overflow, 0).is_err());
        assert!(decode_protobuf_wire_to_json(&[0x00, 0x01], 0).is_err());
        for wt in [3u8, 4, 6, 7] {
            assert!(decode_protobuf_wire_to_json(&[(1 << 3) | wt], 0).is_err());
        }
        assert!(decode_protobuf_wire_to_json(&[0x11, 1, 2, 3, 4], 0).is_err());
        assert!(decode_protobuf_wire_to_json(&[0x1d, 1, 2], 0).is_err());
        assert!(decode_protobuf_wire_to_json(&[0x12, 0x05, b'a'], 0).is_err());

        let mut too_many = Vec::with_capacity((MAX_WIRE_FIELDS + 1) * 2);
        for _ in 0..=MAX_WIRE_FIELDS {
            too_many.extend_from_slice(&[0x08, 0x01]);
        }
        assert!(decode_protobuf_wire_to_json(&too_many, 0).is_err());

        // Schema fallback decision table.
        let mut req_h = BTreeMap::new();
        req_h.insert("content-type".to_string(), "application/grpc".to_string());
        let mut protos = BTreeMap::new();
        protos.insert(
            "svc.proto".to_string(),
            "syntax = \"proto3\"; package p; message A { string s = 1; } service S { rpc M(A) returns (A); }".to_string(),
        );
        let unmatched = decode_grpc_entry_payload(
            "e-unmatched".to_string(),
            "/other.Svc/Call",
            &req_h,
            &req_h,
            &encode_grpc_frame(b"\x0a\x02ok"),
            &[],
            Some(&protos),
        );
        assert_eq!(unmatched.mode, "wire_blackbox");
        assert!(unmatched.notice.as_deref().unwrap_or("").contains("did not match"));
        assert_eq!(unmatched.request_frames[0].json["field_1"], "ok");

        let mut bad_protos = BTreeMap::new();
        bad_protos.insert("bad.proto".to_string(), "not valid proto!!!".to_string());
        let invalid_schema = decode_grpc_entry_payload(
            "e-bad-proto".to_string(),
            "/p.S/M",
            &req_h,
            &req_h,
            &encode_grpc_frame(b"\x0a\x02hi"),
            &[],
            Some(&bad_protos),
        );
        assert_eq!(invalid_schema.mode, "wire_blackbox");
        assert!(invalid_schema.notice.as_deref().unwrap_or("").contains("Failed to compile"));
        assert_eq!(invalid_schema.request_frames[0].json["field_1"], "hi");

        // Malformed payload under valid schema degrades per frame with decode_error.
        let bad_frame = decode_grpc_entry_payload(
            "e-bad-frame".to_string(),
            "/p.S/M",
            &req_h,
            &req_h,
            &encode_grpc_frame(b"\x0a\x09short"),
            &[],
            Some(&protos),
        );
        assert_eq!(bad_frame.mode, "schema");
        assert!(bad_frame.request_frames[0].decode_error.is_some());
    }

    #[test]
    fn deep_decodes_percent_encoded_utf8_grpc_message() {
        assert_eq!(
            percent_decode_grpc_message("user%20not%20found%20%E6%9C%AA%E6%89%BE%E5%88%B0"),
            "user not found 未找到"
        );
        assert_eq!(percent_decode_grpc_message("bad%ZZand%2"), "bad%ZZand%2");
        let mut req_h = BTreeMap::new();
        req_h.insert("content-type".to_string(), "application/grpc".to_string());
        let mut resp_h = req_h.clone();
        resp_h.insert("grpc-status".to_string(), "5".to_string());
        resp_h.insert(
            "grpc-message".to_string(),
            "user%20not%20found%20%E6%9C%AA%E6%89%BE%E5%88%B0".to_string(),
        );
        let decoded = decode_grpc_entry_payload(
            "e-pct".to_string(),
            "/pkg.Svc/Get",
            &req_h,
            &resp_h,
            &[],
            &[],
            None,
        );
        assert_eq!(decoded.grpc_message.as_deref(), Some("user not found 未找到"));
    }
}
