//! Native Postman Collection JSON -> [`SavedRequestSpec`] direct importer for API Caller.
//!
//! Preserves original external URLs, nested folder hierarchy, query/path params, headers,
//! inherited auth (`bearer`/`basic`/`apikey`/`noauth`), body modes, and GraphQL fields while
//! enforcing SimMock's zero-JS (`pm.*` skip reporting) and zero-secret (`${vars.*}` scrubbing)
//! invariants.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use simmock_protocol::{
    is_secret_variable_name, unsupported_jmx_error, GrpcCallType, ImportDiagnostic,
    ImportWarningSeverity, ProtocolKind, SkippedScriptReport, WsFrameType,
};
use uuid::Uuid;

use crate::error::DesktopHostError;
use crate::workspace_store::{
    ApiKeyLocation, MultipartFieldKind, MultipartFieldSpec, RequestAuthKind, RequestAuthSpec,
    RequestBodyMode, RequestKvItem, RequestSettingsSpec, SavedRequestSpec,
};

/// Result payload returned by `personal_request_import_postman`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersonalRequestImportReport {
    pub collection_name: String,
    pub requests: Vec<SavedRequestSpec>,
    pub directories: Vec<String>,
    pub diagnostics: Vec<ImportDiagnostic>,
    pub skipped_scripts: Vec<SkippedScriptReport>,
    pub skipped_items: usize,
}

#[derive(Default)]
struct ImportCtx {
    directories: Vec<String>,
    requests: Vec<SavedRequestSpec>,
    diagnostics: Vec<ImportDiagnostic>,
    skipped_scripts: Vec<SkippedScriptReport>,
    skipped_items: usize,
}

/// Parses a Postman Collection JSON payload directly into Personal Domain [`SavedRequestSpec`]s.
pub fn parse_postman_collection_to_requests(
    raw: &str,
) -> Result<PersonalRequestImportReport, DesktopHostError> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(DesktopHostError::new(
            "protocol.empty_input",
            "导入内容为空，请提供有效的 Postman Collection JSON 数据",
            "Import input is empty; provide a valid Postman Collection JSON payload",
        ));
    }
    if trimmed.starts_with('<') && trimmed.contains("<jmeterTestPlan") {
        return Err(DesktopHostError::from(unsupported_jmx_error()));
    }

    let value: Value = serde_json::from_str(trimmed).map_err(|err| {
        DesktopHostError::new(
            "protocol.invalid_json",
            format!("无效的 JSON 内容：{err}"),
            format!("Invalid JSON payload: {err}"),
        )
    })?;

    let root = value.as_object().ok_or_else(invalid_collection_error)?;
    let info = root
        .get("info")
        .and_then(Value::as_object)
        .ok_or_else(invalid_collection_error)?;
    let items = root
        .get("item")
        .and_then(Value::as_array)
        .ok_or_else(invalid_collection_error)?;

    let collection_name = info
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Postman Collection")
        .to_string();

    let mut ctx = ImportCtx::default();
    let root_auth = parse_postman_auth(root.get("auth"), &collection_name, &mut ctx);
    extract_events(root.get("event"), &collection_name, &mut ctx);

    walk_items(items, "", root_auth.as_ref(), &mut ctx);

    Ok(PersonalRequestImportReport {
        collection_name,
        requests: ctx.requests,
        directories: ctx.directories,
        diagnostics: ctx.diagnostics,
        skipped_scripts: ctx.skipped_scripts,
        skipped_items: ctx.skipped_items,
    })
}

fn invalid_collection_error() -> DesktopHostError {
    DesktopHostError::new(
        "protocol.invalid_postman_collection",
        "无效的 Postman Collection JSON：缺少 `info` 对象或 `item` 数组",
        "Invalid Postman Collection JSON: missing `info` object or `item` array",
    )
}

fn push_dir_unique(dirs: &mut Vec<String>, dir: &str) {
    let clean = dir.trim().trim_matches('/');
    if !clean.is_empty() && !dirs.iter().any(|existing| existing == clean) {
        dirs.push(clean.to_string());
    }
}

fn walk_items(
    items: &[Value],
    current_dir: &str,
    inherited_auth: Option<&RequestAuthSpec>,
    ctx: &mut ImportCtx,
) {
    for item_val in items {
        let Some(item_obj) = item_val.as_object() else {
            ctx.skipped_items += 1;
            continue;
        };

        let has_request = item_obj.get("request").is_some_and(|v| !v.is_null());
        let nested_items = item_obj.get("item").and_then(Value::as_array);

        if has_request {
            import_request_item(item_obj, current_dir, inherited_auth, ctx);
        } else if let Some(children) = nested_items {
            let folder_name = item_obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Folder")
                .replace(['/', '\\'], "-");
            let next_dir = if current_dir.is_empty() {
                folder_name
            } else {
                format!("{current_dir}/{folder_name}")
            };
            push_dir_unique(&mut ctx.directories, &next_dir);
            let folder_auth = if item_obj.contains_key("auth") && !item_obj["auth"].is_null() {
                parse_postman_auth(item_obj.get("auth"), &next_dir, ctx)
            } else {
                inherited_auth.cloned()
            };
            extract_events(item_obj.get("event"), &next_dir, ctx);
            walk_items(children, &next_dir, folder_auth.as_ref(), ctx);
        } else {
            ctx.skipped_items += 1;
        }
    }
}

fn import_request_item(
    item_obj: &Map<String, Value>,
    current_dir: &str,
    inherited_auth: Option<&RequestAuthSpec>,
    ctx: &mut ImportCtx,
) {
    let Some(request_val) = item_obj.get("request").filter(|v| !v.is_null()) else {
        ctx.skipped_items += 1;
        return;
    };

    let item_name_hint = item_obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let loc_label = item_name_hint
        .clone()
        .unwrap_or_else(|| "request".to_string());

    let mut protocol = ProtocolKind::Http;
    let mut method = "GET".to_string();
    let url;
    let params;
    let mut path_params = Vec::new();
    let mut headers = Vec::new();
    let mut body_mode = RequestBodyMode::None;
    let mut body_text = String::new();
    let mut multipart_fields = Vec::new();
    let mut binary_file_path = String::new();
    let mut graphql_query = String::new();
    let mut graphql_variables = String::new();
    let mut auth = inherited_auth.cloned().unwrap_or_default();
    let mut req_description = String::new();

    match request_val {
        Value::String(raw_url) => {
            let (base, parsed_params) = split_url_and_query(raw_url, &loc_label, ctx);
            url = base;
            params = parsed_params;
        }
        Value::Object(req_obj) => {
            if let Some(m) = req_obj
                .get("method")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                method = m.to_ascii_uppercase();
            }

            let (extracted_url, extracted_params, extracted_path_params) =
                extract_url_details(req_obj.get("url"), &loc_label, ctx);
            url = extracted_url;
            params = extracted_params;
            path_params = extracted_path_params;

            if let Some(raw_headers) = req_obj.get("header").and_then(Value::as_array) {
                headers = extract_headers(raw_headers, &loc_label, ctx);
            }

            if req_obj.contains_key("auth") && !req_obj["auth"].is_null() {
                if let Some(req_auth) = parse_postman_auth(req_obj.get("auth"), &loc_label, ctx) {
                    auth = req_auth;
                }
            }

            req_description = extract_description(req_obj.get("description"));

            if let Some(body_obj) = req_obj.get("body").and_then(Value::as_object) {
                let raw_mode = body_obj
                    .get("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let is_graphql =
                    raw_mode == "graphql" || body_obj.get("graphql").is_some_and(Value::is_object);

                if is_graphql {
                    protocol = ProtocolKind::Graphql;
                    if req_obj.get("method").is_none() {
                        method = "POST".to_string();
                    }
                    body_mode = RequestBodyMode::Json;
                    if let Some(gql) = body_obj.get("graphql").and_then(Value::as_object) {
                        let q = gql.get("query").and_then(Value::as_str).unwrap_or("");
                        let vars = gql.get("variables").and_then(Value::as_str).unwrap_or("{}");
                        graphql_query = convert_and_scrub(q, &format!("{loc_label}.graphql.query"), ctx);
                        let cleaned_vars = if vars.trim().is_empty() { "{}" } else { vars };
                        graphql_variables =
                            convert_and_scrub(cleaned_vars, &format!("{loc_label}.graphql.variables"), ctx);
                    }
                } else {
                    match raw_mode.as_str() {
                        "raw" => {
                            let raw_body = body_obj.get("raw").and_then(Value::as_str).unwrap_or("");
                            body_mode = detect_raw_body_mode(body_obj, raw_body, &headers);
                            body_text =
                                convert_and_scrub(raw_body, &format!("{loc_label}.body"), ctx);
                        }
                        "urlencoded" => {
                            body_mode = RequestBodyMode::Urlencoded;
                            let pairs = body_obj
                                .get("urlencoded")
                                .and_then(Value::as_array)
                                .map(|arr| encode_urlencoded_rows(arr, &loc_label, ctx))
                                .unwrap_or_default();
                            body_text = pairs;
                        }
                        "formdata" => {
                            body_mode = RequestBodyMode::Multipart;
                            if let Some(arr) = body_obj.get("formdata").and_then(Value::as_array) {
                                multipart_fields = extract_multipart_fields(arr, &loc_label, ctx);
                            }
                        }
                        "file" => {
                            body_mode = RequestBodyMode::Binary;
                            if let Some(src) = body_obj
                                .get("file")
                                .and_then(Value::as_object)
                                .and_then(|f| f.get("src"))
                                .and_then(Value::as_str)
                            {
                                binary_file_path =
                                    convert_and_scrub(src, &format!("{loc_label}.body.file"), ctx);
                            }
                        }
                        "" | "none" => {
                            body_mode = RequestBodyMode::None;
                        }
                        other => {
                            ctx.diagnostics.push(ImportDiagnostic {
                                severity: ImportWarningSeverity::Info,
                                code: "import.unsupported_body_mode".to_string(),
                                message_zh: format!("暂不支持的 Postman 请求体模式 `{other}`，已按空请求体导入"),
                                message_en: format!("Unsupported Postman body mode `{other}`; imported as empty body"),
                                location: Some(loc_label.clone()),
                            });
                        }
                    }
                }
            }
        }
        _ => {
            ctx.skipped_items += 1;
            return;
        }
    }

    let name = item_name_hint.unwrap_or_else(|| {
        if url.is_empty() {
            method.clone()
        } else {
            format!("{method} {url}")
        }
    });
    let item_desc = extract_description(item_obj.get("description"));
    let description = convert_and_scrub(
        if item_desc.is_empty() {
            &req_description
        } else {
            &item_desc
        },
        &format!("{name}.description"),
        ctx,
    );

    extract_events(item_obj.get("event"), &name, ctx);

    let sort_order = ctx.requests.len() as i32;
    ctx.requests.push(SavedRequestSpec {
        id: format!("req-{}", Uuid::new_v4()),
        name,
        directory_path: current_dir.to_string(),
        sort_order,
        protocol,
        method,
        url,
        params,
        path_params,
        headers,
        disabled_auto_headers: Vec::new(),
        body_mode,
        body_text,
        multipart_fields,
        binary_file_path,
        auth,
        graphql_query,
        graphql_variables,
        graphql_operation_name: String::new(),
        grpc_service: String::new(),
        grpc_method: String::new(),
        grpc_call_type: GrpcCallType::Unary,
        grpc_message_json: String::new(),
        grpc_metadata: Vec::new(),
        ws_send_text: String::new(),
        ws_frame_type: WsFrameType::Text,
        assertions: Vec::new(),
        extract_rules: Vec::new(),
        pre_steps: Vec::new(),
        post_steps: Vec::new(),
        settings: RequestSettingsSpec::default(),
        description,
    });
}

fn extract_description(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Object(obj)) => obj
            .get("content")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default()
            .to_string(),
        _ => String::new(),
    }
}

fn extract_url_details(
    url_val: Option<&Value>,
    location: &str,
    ctx: &mut ImportCtx,
) -> (String, Vec<RequestKvItem>, Vec<RequestKvItem>) {
    match url_val {
        Some(Value::String(raw)) => {
            let (base, params) = split_url_and_query(raw, location, ctx);
            (base, params, Vec::new())
        }
        Some(Value::Object(obj)) => {
            let params = obj
                .get("query")
                .and_then(Value::as_array)
                .map(|arr| extract_kv_rows(arr, &format!("{location}.query"), true, ctx))
                .unwrap_or_default();
            let path_params = obj
                .get("variable")
                .and_then(Value::as_array)
                .map(|arr| extract_kv_rows(arr, &format!("{location}.path"), false, ctx))
                .unwrap_or_default();

            let raw = obj
                .get("raw")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let base_url = if let Some(raw_str) = raw {
                let (base, fallback_params) = split_url_and_query(raw_str, location, ctx);
                if params.is_empty() && !fallback_params.is_empty() {
                    return (base, fallback_params, path_params);
                }
                base
            } else {
                let proto = obj
                    .get("protocol")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let host = match obj.get("host") {
                    Some(Value::String(s)) => s.trim().to_string(),
                    Some(Value::Array(parts)) => parts
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join("."),
                    _ => String::new(),
                };
                let port = obj
                    .get("port")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let path = match obj.get("path") {
                    Some(Value::String(s)) => s.trim().trim_start_matches('/').to_string(),
                    Some(Value::Array(parts)) => parts
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join("/"),
                    _ => String::new(),
                };

                let mut built = String::new();
                if !host.is_empty() {
                    if let Some(p) = proto {
                        built.push_str(p);
                        built.push_str("://");
                    } else if !host.starts_with("{{") && !host.starts_with("${") {
                        built.push_str("https://");
                    }
                    built.push_str(&host);
                    if let Some(pt) = port {
                        built.push(':');
                        built.push_str(pt);
                    }
                }
                if !path.is_empty() {
                    if !built.is_empty() && !built.ends_with('/') {
                        built.push('/');
                    }
                    built.push_str(&path);
                }
                convert_and_scrub(&built, &format!("{location}.url"), ctx)
            };

            (base_url, params, path_params)
        }
        _ => (String::new(), Vec::new(), Vec::new()),
    }
}

fn split_url_and_query(
    raw: &str,
    location: &str,
    ctx: &mut ImportCtx,
) -> (String, Vec<RequestKvItem>) {
    let trimmed = raw.trim();
    let (without_hash, _fragment) = match trimmed.split_once('#') {
        Some((before, after)) => (before, Some(after)),
        None => (trimmed, None),
    };
    let (base, query_opt) = match without_hash.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (without_hash, None),
    };

    let clean_base = convert_and_scrub(base, &format!("{location}.url"), ctx);
    let mut params = Vec::new();
    if let Some(q) = query_opt {
        for part in q.split('&') {
            if part.is_empty() {
                continue;
            }
            let (raw_k, raw_v) = part.split_once('=').unwrap_or((part, ""));
            let key = convert_and_scrub(raw_k, &format!("{location}.query"), ctx);
            let value = maybe_scrub_kv_value(
                &key,
                &convert_and_scrub(raw_v, &format!("{location}.query.{key}"), ctx),
                &format!("{location}.query.{key}"),
                ctx,
            );
            params.push(RequestKvItem {
                key,
                value,
                enabled: true,
                description: String::new(),
            });
        }
    }
    (clean_base, params)
}

fn extract_kv_rows(
    arr: &[Value],
    location: &str,
    scrub_secrets: bool,
    ctx: &mut ImportCtx,
) -> Vec<RequestKvItem> {
    let mut out = Vec::new();
    for entry in arr {
        let Some(obj) = entry.as_object() else { continue };
        let raw_key = obj.get("key").and_then(Value::as_str).unwrap_or("").trim();
        if raw_key.is_empty() {
            continue;
        }
        let raw_val = obj.get("value").and_then(Value::as_str).unwrap_or("");
        let disabled = obj.get("disabled").and_then(Value::as_bool).unwrap_or(false);
        let desc = extract_description(obj.get("description"));
        let key = convert_and_scrub(raw_key, location, ctx);
        let mut value = convert_and_scrub(raw_val, &format!("{location}.{key}"), ctx);
        if scrub_secrets {
            value = maybe_scrub_kv_value(&key, &value, &format!("{location}.{key}"), ctx);
        }
        let description = convert_and_scrub(&desc, &format!("{location}.{key}.desc"), ctx);
        out.push(RequestKvItem {
            key,
            value,
            enabled: !disabled,
            description,
        });
    }
    out
}

fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "api-key"
            | "x-auth-token"
            | "cookie"
    ) || is_secret_variable_name(&lower)
}

fn extract_headers(arr: &[Value], location: &str, ctx: &mut ImportCtx) -> Vec<RequestKvItem> {
    let mut out = Vec::new();
    for entry in arr {
        let Some(obj) = entry.as_object() else { continue };
        let raw_key = obj.get("key").and_then(Value::as_str).unwrap_or("").trim();
        if raw_key.is_empty() {
            continue;
        }
        let raw_val = obj.get("value").and_then(Value::as_str).unwrap_or("");
        let disabled = obj.get("disabled").and_then(Value::as_bool).unwrap_or(false);
        let desc = extract_description(obj.get("description"));
        let key = convert_and_scrub(raw_key, &format!("{location}.headers"), ctx);
        let mut value = convert_and_scrub(raw_val, &format!("{location}.headers.{key}"), ctx);

        if is_sensitive_header_name(&key) && !value.trim().is_empty() {
            if key.eq_ignore_ascii_case("authorization") {
                if let Some(rest) = value
                    .trim()
                    .strip_prefix("Bearer ")
                    .or_else(|| value.trim().strip_prefix("bearer "))
                {
                    if !is_pure_template_ref(rest.trim()) {
                        value = "Bearer ${vars.BEARER_TOKEN}".to_string();
                        emit_secret_scrubbed(&format!("{location}.headers.{key}"), ctx);
                    }
                } else if !is_pure_template_ref(value.trim()) {
                    value = "${vars.AUTHORIZATION}".to_string();
                    emit_secret_scrubbed(&format!("{location}.headers.{key}"), ctx);
                }
            } else if !is_pure_template_ref(value.trim()) {
                let placeholder = to_upper_snake_var(&key, "SECRET_VALUE");
                value = format!("${{vars.{placeholder}}}");
                emit_secret_scrubbed(&format!("{location}.headers.{key}"), ctx);
            }
        }

        let description = convert_and_scrub(&desc, &format!("{location}.headers.{key}.desc"), ctx);
        out.push(RequestKvItem {
            key,
            value,
            enabled: !disabled,
            description,
        });
    }
    out
}

fn encode_urlencoded_rows(arr: &[Value], location: &str, ctx: &mut ImportCtx) -> String {
    let mut parts = Vec::new();
    for entry in arr {
        let Some(obj) = entry.as_object() else { continue };
        if obj.get("disabled").and_then(Value::as_bool).unwrap_or(false) {
            continue;
        }
        let raw_key = obj.get("key").and_then(Value::as_str).unwrap_or("").trim();
        if raw_key.is_empty() {
            continue;
        }
        let raw_val = obj.get("value").and_then(Value::as_str).unwrap_or("");
        let key = convert_and_scrub(raw_key, &format!("{location}.urlencoded"), ctx);
        let value = maybe_scrub_kv_value(
            &key,
            &convert_and_scrub(raw_val, &format!("{location}.urlencoded.{key}"), ctx),
            &format!("{location}.urlencoded.{key}"),
            ctx,
        );
        parts.push(format!("{key}={value}"));
    }
    parts.join("&")
}

fn extract_multipart_fields(
    arr: &[Value],
    location: &str,
    ctx: &mut ImportCtx,
) -> Vec<MultipartFieldSpec> {
    let mut out = Vec::new();
    for entry in arr {
        let Some(obj) = entry.as_object() else { continue };
        let raw_key = obj.get("key").and_then(Value::as_str).unwrap_or("").trim();
        if raw_key.is_empty() {
            continue;
        }
        let disabled = obj.get("disabled").and_then(Value::as_bool).unwrap_or(false);
        let desc = extract_description(obj.get("description"));
        let ct = obj
            .get("contentType")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let kind_str = obj
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("text")
            .trim()
            .to_ascii_lowercase();
        let key = convert_and_scrub(raw_key, &format!("{location}.formdata"), ctx);

        if kind_str == "file" {
            let file_path = match obj.get("src") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Array(items)) => items
                    .iter()
                    .find_map(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                _ => String::new(),
            };
            out.push(MultipartFieldSpec {
                key,
                field_type: MultipartFieldKind::File,
                value: String::new(),
                file_path: convert_and_scrub(&file_path, &format!("{location}.formdata.src"), ctx),
                content_type: ct,
                enabled: !disabled,
                description: convert_and_scrub(&desc, &format!("{location}.formdata.desc"), ctx),
            });
        } else {
            let raw_val = obj.get("value").and_then(Value::as_str).unwrap_or("");
            let value = maybe_scrub_kv_value(
                &key,
                &convert_and_scrub(raw_val, &format!("{location}.formdata.{key}"), ctx),
                &format!("{location}.formdata.{key}"),
                ctx,
            );
            out.push(MultipartFieldSpec {
                key,
                field_type: MultipartFieldKind::Text,
                value,
                file_path: String::new(),
                content_type: ct,
                enabled: !disabled,
                description: convert_and_scrub(&desc, &format!("{location}.formdata.desc"), ctx),
            });
        }
    }
    out
}

fn detect_raw_body_mode(
    body_obj: &Map<String, Value>,
    raw_body: &str,
    headers: &[RequestKvItem],
) -> RequestBodyMode {
    if let Some(lang) = body_obj
        .get("options")
        .and_then(Value::as_object)
        .and_then(|o| o.get("raw"))
        .and_then(Value::as_object)
        .and_then(|r| r.get("language"))
        .and_then(Value::as_str)
    {
        match lang.trim().to_ascii_lowercase().as_str() {
            "json" => return RequestBodyMode::Json,
            "xml" => return RequestBodyMode::Xml,
            "html" => return RequestBodyMode::Html,
            "javascript" | "js" => return RequestBodyMode::Javascript,
            "text" => return RequestBodyMode::Text,
            _ => {}
        }
    }

    if let Some(ct) = headers
        .iter()
        .find(|h| h.enabled && h.key.eq_ignore_ascii_case("content-type"))
        .map(|h| h.value.to_ascii_lowercase())
    {
        if ct.contains("json") {
            return RequestBodyMode::Json;
        }
        if ct.contains("xml") {
            return RequestBodyMode::Xml;
        }
        if ct.contains("html") {
            return RequestBodyMode::Html;
        }
        if ct.contains("javascript") {
            return RequestBodyMode::Javascript;
        }
    }

    let trimmed = raw_body.trim();
    if trimmed.is_empty() {
        return RequestBodyMode::None;
    }
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        return RequestBodyMode::Json;
    }
    RequestBodyMode::Text
}

fn auth_kv_value(arr: &[Value], key: &str) -> String {
    for entry in arr {
        let Some(obj) = entry.as_object() else { continue };
        let k = obj.get("key").and_then(Value::as_str).unwrap_or("");
        if k.eq_ignore_ascii_case(key) {
            return obj
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
        }
    }
    String::new()
}

fn parse_postman_auth(
    auth_val: Option<&Value>,
    location: &str,
    ctx: &mut ImportCtx,
) -> Option<RequestAuthSpec> {
    let auth_obj = auth_val?.as_object()?;
    let auth_type = auth_obj
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    match auth_type.as_str() {
        "" => None,
        "noauth" => Some(RequestAuthSpec::default()),
        "bearer" => {
            let items = auth_obj.get("bearer").and_then(Value::as_array)?;
            let raw_token = convert_and_scrub(
                &auth_kv_value(items, "token"),
                &format!("{location}.auth.bearer"),
                ctx,
            );
            let token = if raw_token.trim().is_empty() || is_pure_template_ref(raw_token.trim()) {
                raw_token
            } else {
                emit_secret_scrubbed(&format!("{location}.auth.bearer.token"), ctx);
                "${vars.BEARER_TOKEN}".to_string()
            };
            Some(RequestAuthSpec {
                kind: RequestAuthKind::Bearer,
                token,
                ..Default::default()
            })
        }
        "basic" => {
            let items = auth_obj.get("basic").and_then(Value::as_array)?;
            let username = convert_and_scrub(
                &auth_kv_value(items, "username"),
                &format!("{location}.auth.basic.username"),
                ctx,
            );
            let raw_pw = convert_and_scrub(
                &auth_kv_value(items, "password"),
                &format!("{location}.auth.basic.password"),
                ctx,
            );
            let password = if raw_pw.trim().is_empty() || is_pure_template_ref(raw_pw.trim()) {
                raw_pw
            } else {
                emit_secret_scrubbed(&format!("{location}.auth.basic.password"), ctx);
                "${vars.BASIC_PASSWORD}".to_string()
            };
            Some(RequestAuthSpec {
                kind: RequestAuthKind::Basic,
                username,
                password,
                ..Default::default()
            })
        }
        "apikey" => {
            let items = auth_obj.get("apikey").and_then(Value::as_array)?;
            let api_key_name = convert_and_scrub(
                &auth_kv_value(items, "key"),
                &format!("{location}.auth.apikey.key"),
                ctx,
            );
            let raw_val = convert_and_scrub(
                &auth_kv_value(items, "value"),
                &format!("{location}.auth.apikey.value"),
                ctx,
            );
            let api_key_value = if raw_val.trim().is_empty() || is_pure_template_ref(raw_val.trim())
            {
                raw_val
            } else {
                let var_name = to_upper_snake_var(&api_key_name, "API_KEY");
                emit_secret_scrubbed(&format!("{location}.auth.apikey.value"), ctx);
                format!("${{vars.{var_name}}}")
            };
            let loc_str = auth_kv_value(items, "in").to_ascii_lowercase();
            let api_key_in = if loc_str == "query" {
                ApiKeyLocation::Query
            } else {
                ApiKeyLocation::Header
            };
            Some(RequestAuthSpec {
                kind: RequestAuthKind::ApiKey,
                api_key_name,
                api_key_value,
                api_key_in,
                ..Default::default()
            })
        }
        other => {
            ctx.diagnostics.push(ImportDiagnostic {
                severity: ImportWarningSeverity::Warning,
                code: "import.unsupported_auth_type".to_string(),
                message_zh: format!("暂不支持的鉴权类型 `{other}`，已忽略并需在请求头或鉴权面板中手动配置"),
                message_en: format!("Unsupported auth type `{other}`; skipped for manual configuration"),
                location: Some(location.to_string()),
            });
            None
        }
    }
}

fn extract_events(event_val: Option<&Value>, owner: &str, ctx: &mut ImportCtx) {
    let Some(events) = event_val.and_then(Value::as_array) else { return };
    for ev in events {
        let Some(obj) = ev.as_object() else { continue };
        let listen = obj
            .get("listen")
            .and_then(Value::as_str)
            .unwrap_or("script")
            .trim()
            .to_string();
        let script_text = match obj
            .get("script")
            .and_then(Value::as_object)
            .and_then(|s| s.get("exec"))
        {
            Some(Value::Array(lines)) => lines
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        };
        if script_text.trim().is_empty() {
            continue;
        }
        let (suggestion_zh, suggestion_en) = if listen.eq_ignore_ascii_case("prerequest") {
            (
                "MengDeck 不执行 JS 脚本，请在「前后置步骤」中使用原生前置步骤或 `${vars.*}` 模板表达式替代。",
                "MengDeck does not execute JS scripts; replace with native pre-steps or `${vars.*}` template expressions.",
            )
        } else {
            (
                "MengDeck 不执行 JS 脚本，请使用「断言」面板与「变量提取」规则替代 `pm.test` / `pm.environment.set`。",
                "MengDeck does not execute JS scripts; replace `pm.test` / `pm.environment.set` with native Assertions and Extractors.",
            )
        };
        ctx.skipped_scripts.push(SkippedScriptReport {
            api_name: owner.to_string(),
            event: listen,
            script: script_text,
            suggestion_zh: suggestion_zh.to_string(),
            suggestion_en: suggestion_en.to_string(),
        });
    }
}

fn convert_and_scrub(input: &str, location: &str, ctx: &mut ImportCtx) -> String {
    let mut converted = convert_postman_vars(input, location, ctx);
    if converted.contains("smp_") {
        let scrubbed = scrub_smp_tokens(&converted);
        if scrubbed != converted {
            converted = scrubbed;
            emit_secret_scrubbed(location, ctx);
        }
    }
    converted
}

fn convert_postman_vars(input: &str, location: &str, ctx: &mut ImportCtx) -> String {
    if !input.contains("{{") {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut warned_dynamic = false;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find("}}") {
            let token = after_open[..end].trim();
            if token.starts_with('$') {
                if !warned_dynamic {
                    warned_dynamic = true;
                    ctx.diagnostics.push(ImportDiagnostic {
                        severity: ImportWarningSeverity::Info,
                        code: "import.dynamic_postman_var".to_string(),
                        message_zh: format!("检测到 Postman 动态变量 `{{{{{token}}}}}`，已保留占位，请按需改为 SimMock Faker 表达式"),
                        message_en: format!("Detected Postman dynamic variable `{{{{{token}}}}}`; preserved placeholder for manual mapping to SimMock Faker"),
                        location: Some(location.to_string()),
                    });
                }
                out.push_str(&format!("{{{{{token}}}}}"));
            } else if !token.is_empty() && token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
                out.push_str(&format!("${{vars.{token}}}"));
            } else {
                out.push_str("{{");
                out.push_str(&after_open[..end]);
                out.push_str("}}");
            }
            rest = &after_open[end + 2..];
        } else {
            out.push_str(rest);
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn scrub_smp_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find("smp_") {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 4..];
        let token_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        out.push_str("${vars.SIMMOCK_TOKEN}");
        rest = &after[token_len..];
    }
    out.push_str(rest);
    out
}

fn is_pure_template_ref(value: &str) -> bool {
    value.starts_with("${") && value.ends_with('}') && !value[2..value.len() - 1].contains("${")
}

fn maybe_scrub_kv_value(key: &str, value: &str, location: &str, ctx: &mut ImportCtx) -> String {
    if value.trim().is_empty() || is_pure_template_ref(value.trim()) {
        return value.to_string();
    }
    if is_secret_variable_name(key) {
        let var_name = to_upper_snake_var(key, "SECRET_VALUE");
        emit_secret_scrubbed(location, ctx);
        return format!("${{vars.{var_name}}}");
    }
    value.to_string()
}

fn to_upper_snake_var(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
    }
    let cleaned = out.trim_matches('_');
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned.to_string()
    }
}

fn emit_secret_scrubbed(location: &str, ctx: &mut ImportCtx) {
    ctx.diagnostics.push(ImportDiagnostic {
        severity: ImportWarningSeverity::Warning,
        code: "import.secret_scrubbed".to_string(),
        message_zh: "检测到明文凭据或令牌，已自动脱敏为 `${vars.*}` 变量占位，请在环境变量或系统钥匙串中配置真实值".to_string(),
        message_en: "Plaintext credential or token detected and scrubbed to `${vars.*}`; configure real value in environments or OS Keychain".to_string(),
        location: Some(location.to_string()),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_nested_folders_external_urls_params_auth_inheritance_and_scrubs_secrets() {
        let json = r#"{
          "info": { "name": "Orders API" },
          "auth": {
            "type": "bearer",
            "bearer": [{ "key": "token", "value": "raw-collection-secret" }]
          },
          "event": [{ "listen": "prerequest", "script": { "exec": ["console.log('hi')"] } }],
          "item": [
            {
              "name": "Core/Orders",
              "item": [
                {
                  "name": "Get Order",
                  "event": [{ "listen": "test", "script": { "exec": ["pm.test('ok', () => {})"] } }],
                  "request": {
                    "method": "GET",
                    "header": [
                      { "key": "X-Api-Key", "value": "plain-api-key" },
                      { "key": "Authorization", "value": "Bearer {{ACCESS_TOKEN}}" }
                    ],
                    "url": {
                      "raw": "https://api.example.com/v1/orders/:id?expand=items&limit={{PAGE_SIZE}}",
                      "protocol": "https",
                      "host": ["api", "example", "com"],
                      "path": ["v1", "orders", ":id"],
                      "query": [
                        { "key": "expand", "value": "items" },
                        { "key": "limit", "value": "{{PAGE_SIZE}}" }
                      ],
                      "variable": [{ "key": "id", "value": "42" }]
                    },
                    "description": "Contains token smp_abcd1234"
                  }
                }
              ]
            },
            {
              "name": "Empty Folder",
              "item": []
            }
          ]
        }"#;

        let report = parse_postman_collection_to_requests(json).expect("should parse");
        assert_eq!(report.collection_name, "Orders API");
        assert_eq!(report.directories, vec!["Core-Orders", "Empty Folder"]);
        assert_eq!(report.requests.len(), 1);
        assert_eq!(report.skipped_scripts.len(), 2);

        let req = &report.requests[0];
        assert_eq!(req.directory_path, "Core-Orders");
        assert_eq!(req.method, "GET");
        assert_eq!(req.url, "https://api.example.com/v1/orders/:id");
        assert_eq!(req.params.len(), 2);
        assert_eq!(req.params[1].value, "${vars.PAGE_SIZE}");
        assert_eq!(req.path_params.len(), 1);
        assert_eq!(req.path_params[0].key, "id");
        assert_eq!(req.path_params[0].value, "42");
        assert_eq!(req.auth.kind, RequestAuthKind::Bearer);
        assert_eq!(req.auth.token, "${vars.BEARER_TOKEN}");
        assert_eq!(req.headers[0].value, "${vars.X_API_KEY}");
        assert_eq!(req.headers[1].value, "Bearer ${vars.ACCESS_TOKEN}");
        assert!(!req.description.contains("smp_abcd1234"));
        assert!(req.description.contains("${vars.SIMMOCK_TOKEN}"));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.code == "import.secret_scrubbed"));
    }

    #[test]
    fn imports_all_body_modes_and_graphql() {
        let json = r#"{
          "info": { "name": "Bodies" },
          "item": [
            {
              "name": "JSON Raw",
              "request": {
                "method": "POST",
                "url": "https://api.example.com/json",
                "body": {
                  "mode": "raw",
                  "raw": "{\"name\":\"{{USER}}\"}",
                  "options": { "raw": { "language": "json" } }
                }
              }
            },
            {
              "name": "Form Urlencoded",
              "request": {
                "method": "POST",
                "url": "https://api.example.com/form",
                "body": {
                  "mode": "urlencoded",
                  "urlencoded": [{ "key": "a", "value": "1" }, { "key": "b", "value": "{{B}}" }]
                }
              }
            },
            {
              "name": "Multipart Upload",
              "request": {
                "method": "POST",
                "url": "https://api.example.com/upload",
                "body": {
                  "mode": "formdata",
                  "formdata": [
                    { "key": "note", "value": "hello", "type": "text" },
                    { "key": "avatar", "src": "/tmp/a.png", "type": "file" }
                  ]
                }
              }
            },
            {
              "name": "Binary File",
              "request": {
                "method": "PUT",
                "url": "https://api.example.com/bin",
                "body": { "mode": "file", "file": { "src": "/tmp/data.bin" } }
              }
            },
            {
              "name": "GraphQL Query",
              "request": {
                "method": "POST",
                "url": "https://api.example.com/graphql",
                "body": {
                  "mode": "graphql",
                  "graphql": { "query": "query($id: ID!){ user(id:$id){ name } }", "variables": "{\"id\":\"{{ID}}\"}" }
                }
              }
            }
          ]
        }"#;

        let report = parse_postman_collection_to_requests(json).expect("should parse");
        assert_eq!(report.requests.len(), 5);
        assert_eq!(report.requests[0].body_mode, RequestBodyMode::Json);
        assert_eq!(report.requests[0].body_text, "{\"name\":\"${vars.USER}\"}");
        assert_eq!(report.requests[1].body_mode, RequestBodyMode::Urlencoded);
        assert_eq!(report.requests[1].body_text, "a=1&b=${vars.B}");
        assert_eq!(report.requests[2].body_mode, RequestBodyMode::Multipart);
        assert_eq!(report.requests[2].multipart_fields.len(), 2);
        assert_eq!(report.requests[2].multipart_fields[1].field_type, MultipartFieldKind::File);
        assert_eq!(report.requests[2].multipart_fields[1].file_path, "/tmp/a.png");
        assert_eq!(report.requests[3].body_mode, RequestBodyMode::Binary);
        assert_eq!(report.requests[3].binary_file_path, "/tmp/data.bin");
        assert_eq!(report.requests[4].protocol, ProtocolKind::Graphql);
        assert_eq!(report.requests[4].graphql_variables, "{\"id\":\"${vars.ID}\"}");
    }

    #[test]
    fn rejects_empty_invalid_and_jmx_payloads() {
        assert_eq!(
            parse_postman_collection_to_requests("  ").unwrap_err().code,
            "protocol.empty_input"
        );
        assert_eq!(
            parse_postman_collection_to_requests("{}").unwrap_err().code,
            "protocol.invalid_postman_collection"
        );
        assert!(parse_postman_collection_to_requests("<?xml?><jmeterTestPlan/>").is_err());
    }
}
