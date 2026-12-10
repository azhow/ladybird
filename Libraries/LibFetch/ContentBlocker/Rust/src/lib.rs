/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#[cfg(feature = "allocator")]
extern crate ladybird_allocator;

#[path = "../../../../RustDemangle.rs"]
mod rust_demangle;

#[path = "../../../../RustPanic.rs"]
mod rust_panic;

use crate::rust_panic::abort_on_panic;
use std::collections::HashMap;
use std::collections::HashSet;

#[repr(C)]
pub struct ContentBlockerString {
    data: *mut u8,
    length: usize,
}

/// A filter list C++ builds an engine from, and whether it may use the resources that need trust.
#[repr(C)]
pub struct ContentBlockerFilterList<'a> {
    rules: ak::Span<'a, u8>,
    trusted: bool,
}

/// What the engine decides for a network request. C++ frees its strings with `rust_content_blocker_free_string`.
#[repr(C)]
pub struct ContentBlockerNetworkVerdict {
    /// The request must not load as asked: a rule blocks it, and an exception does not undo the block.
    blocked: bool,
    /// The rule that blocks the request is `$important`, which no exception undoes.
    important: bool,
    /// A blocked request loads the resource a `$redirect` rule names instead, if the engine has that resource.
    has_redirect: bool,
    redirect_content_type: ContentBlockerString,
    redirect_body: ContentBlockerString,
    /// The URL that `$removeparam` rules leave of the URL of a request that is not blocked, if they removed anything.
    rewritten_url: ContentBlockerString,
}

pub struct ContentBlockerEngine {
    engine: adblock::engine::Engine,
    generic_selector_list_rules: GenericSelectorListRules,
}

/// The permissions of the rules of a trusted list, which may use every resource that asks for trust.
const TRUSTED_LIST_PERMISSIONS: adblock::resources::PermissionMask =
    adblock::resources::PermissionMask::from_bits(u8::MAX);

/// The permission that a uBlock Origin scriptlet which only trusted lists may use asks for.
const REQUIRES_TRUST_PERMISSION: adblock::resources::PermissionMask = adblock::resources::PermissionMask::from_bits(1);

#[derive(Default)]
struct GenericSelectorListRules {
    always_needed: HashSet<String>,
    by_class: HashMap<String, Vec<String>>,
    by_id: HashMap<String, Vec<String>>,
}

enum SelectorKey {
    Class(String),
    Id(String),
}

/// The bytes as a string, or none where they are not UTF-8.
fn as_str(bytes: ak::Span<'_, u8>) -> Option<&str> {
    std::str::from_utf8(bytes.as_slice()).ok()
}

fn string_to_ffi(string: String) -> ContentBlockerString {
    bytes_to_ffi(string.into_bytes())
}

fn bytes_to_ffi(bytes: Vec<u8>) -> ContentBlockerString {
    if bytes.is_empty() {
        return ContentBlockerString {
            data: std::ptr::null_mut(),
            length: 0,
        };
    }

    let bytes = Box::leak(bytes.into_boxed_slice());
    let data = bytes.as_mut_ptr();
    let length = bytes.len();

    ContentBlockerString { data, length }
}

/// The resources `text` describes: either adblock-rust's own list of resources, or the `redirects` and `scriptlets`
/// that Ghostery's adblocker publishes from uBlock Origin's resources.
fn parse_resources(text: &str) -> Option<Vec<adblock::resources::Resource>> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    if value.is_array() {
        return serde_json::from_value(value).ok();
    }

    let object = value.as_object()?;
    let redirects = object.get("redirects")?.as_array()?;
    let scriptlets = object.get("scriptlets")?.as_array()?;

    let mut resources = Vec::with_capacity(redirects.len() + scriptlets.len());
    for redirect in redirects {
        if let Some(resource) = resource_from_ublock_redirect(redirect) {
            resources.push(resource);
        }
    }
    for scriptlet in scriptlets {
        if let Some(resource) = resource_from_ublock_scriptlet(scriptlet) {
            resources.push(resource);
        }
    }
    Some(resources)
}

fn string_list(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(|value| value.as_array())
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// A resource from `{ "name", "aliases", "body", "contentType" }`, whose body is base64 where its content type ends in
/// `;base64`.
fn resource_from_ublock_redirect(redirect: &serde_json::Value) -> Option<adblock::resources::Resource> {
    use base64::{engine::Engine as _, prelude::BASE64_STANDARD};

    let name = redirect.get("name")?.as_str()?;
    let body = redirect.get("body")?.as_str()?;
    let content_type = redirect.get("contentType")?.as_str()?;

    let mut mime_type = content_type;
    let mut is_base64 = false;
    while let Some(stripped) = mime_type.strip_suffix(";base64") {
        mime_type = stripped;
        is_base64 = true;
    }

    let content = if is_base64 {
        body.to_string()
    } else {
        BASE64_STANDARD.encode(body)
    };

    Some(adblock::resources::Resource {
        name: name.to_string(),
        aliases: string_list(redirect.get("aliases")),
        kind: adblock::resources::ResourceType::Mime(adblock::resources::MimeType::from(mime_type)),
        content,
        dependencies: vec![],
        permission: adblock::resources::PermissionMask::default(),
    })
}

/// A resource from `{ "name", "aliases", "body", "dependencies", "requiresTrust" }`, whose body is a function. A
/// name ending in `.fn` is a function that other scriptlets depend on, rather than one a filter injects.
fn resource_from_ublock_scriptlet(scriptlet: &serde_json::Value) -> Option<adblock::resources::Resource> {
    use base64::{engine::Engine as _, prelude::BASE64_STANDARD};

    let name = scriptlet.get("name")?.as_str()?;
    let body = scriptlet.get("body")?.as_str()?;
    let requires_trust = scriptlet
        .get("requiresTrust")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);

    let mime_type = if name.ends_with(".fn") {
        adblock::resources::MimeType::FnJavascript
    } else {
        adblock::resources::MimeType::ApplicationJavascript
    };

    Some(adblock::resources::Resource {
        name: name.to_string(),
        aliases: string_list(scriptlet.get("aliases")),
        kind: adblock::resources::ResourceType::Mime(mime_type),
        content: BASE64_STANDARD.encode(body),
        dependencies: string_list(scriptlet.get("dependencies")),
        permission: if requires_trust {
            REQUIRES_TRUST_PERMISSION
        } else {
            adblock::resources::PermissionMask::default()
        },
    })
}

/// The content type and body of a `data:<content type>;base64,<body>` URL, as adblock-rust gives a redirect resource.
fn decode_redirect_data_url(url: &str) -> Option<(String, Vec<u8>)> {
    use base64::{engine::Engine as _, prelude::BASE64_STANDARD};

    let (content_type, body) = url.strip_prefix("data:")?.split_once(";base64,")?;
    Some((content_type.to_string(), BASE64_STANDARD.decode(body).ok()?))
}

fn create_engine(lists: &[(&str, bool)], resources: &str) -> ContentBlockerEngine {
    let mut filter_set = adblock::lists::FilterSet::new(false);
    let mut generic_selector_list_rules = GenericSelectorListRules::default();
    for (rules, trusted) in lists {
        let permissions = if *trusted {
            TRUSTED_LIST_PERMISSIONS
        } else {
            adblock::resources::PermissionMask::default()
        };
        filter_set.add_filter_list(
            rules.to_string(),
            adblock::lists::ParseOptions {
                permissions,
                ..Default::default()
            },
        );
        generic_selector_list_rules.add_rules(rules);
    }

    let mut engine = adblock::engine::Engine::new_with_filter_set(filter_set);
    // NB: Resources that do not parse leave the engine without any, which blocks what a `$redirect` rule would have
    //     redirected.
    if let Some(resources) = parse_resources(resources) {
        engine.use_resources(resources);
    }

    ContentBlockerEngine {
        engine,
        generic_selector_list_rules,
    }
}

fn network_verdict(
    engine: &ContentBlockerEngine,
    url: &str,
    request: &adblock::request::Request,
) -> ContentBlockerNetworkVerdict {
    let result = engine.engine.check_network_request(request);
    let blocked = result.should_block();

    let redirect = if blocked {
        result.redirect.as_deref().and_then(decode_redirect_data_url)
    } else {
        None
    };
    let rewritten_url = if blocked {
        None
    } else {
        result.rewritten_url.filter(|rewritten_url| rewritten_url != url)
    };

    let has_redirect = redirect.is_some();
    let (redirect_content_type, redirect_body) = redirect.unwrap_or_default();
    ContentBlockerNetworkVerdict {
        blocked,
        important: result.important,
        has_redirect,
        redirect_content_type: string_to_ffi(redirect_content_type),
        redirect_body: bytes_to_ffi(redirect_body),
        rewritten_url: string_to_ffi(rewritten_url.unwrap_or_default()),
    }
}

fn request_from_ffi(
    url: ak::Span<'_, u8>,
    source_url: ak::Span<'_, u8>,
    request_type: ak::Span<'_, u8>,
) -> Option<adblock::request::Request> {
    // The content blocker interface does not currently provide the request method.
    adblock::request::Request::new(as_str(url)?, as_str(source_url)?, as_str(request_type)?, "").ok()
}

fn for_each_selector_list_item(selector: &str, mut callback: impl FnMut(&str)) {
    let mut start = 0;
    let mut parenthesis_depth: u32 = 0;
    let mut bracket_depth: u32 = 0;
    let mut quote = None;
    let mut escaped = false;

    for (index, character) in selector.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }

        if character == '\\' {
            escaped = true;
            continue;
        }

        if let Some(quote_character) = quote {
            if character == quote_character {
                quote = None;
            }
            continue;
        }

        match character {
            '"' | '\'' => quote = Some(character),
            '(' => parenthesis_depth += 1,
            ')' => parenthesis_depth = parenthesis_depth.saturating_sub(1),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            ',' if parenthesis_depth == 0 && bracket_depth == 0 => {
                callback(&selector[start..index]);
                start = index + character.len_utf8();
            }
            _ => {}
        }
    }

    callback(&selector[start..]);
}

fn selector_key_from_start(selector: &str) -> Option<SelectorKey> {
    let selector = selector.trim_start();
    let marker = selector.chars().next()?;
    if marker != '.' && marker != '#' {
        return None;
    }

    let mut end = marker.len_utf8();
    for (offset, character) in selector[end..].char_indices() {
        if character == '\\' {
            return None;
        }
        if !character.is_alphanumeric() && character != '_' && character != '-' {
            break;
        }
        end = marker.len_utf8() + offset + character.len_utf8();
    }

    if end == marker.len_utf8() {
        return None;
    }

    let key = selector[marker.len_utf8()..end].to_string();
    match marker {
        '.' => Some(SelectorKey::Class(key)),
        '#' => Some(SelectorKey::Id(key)),
        _ => None,
    }
}

impl GenericSelectorListRules {
    fn add_rules(&mut self, rules: &str) {
        for line in rules.lines() {
            let trimmed_line = line.trim();
            if trimmed_line.is_empty() || trimmed_line.starts_with('!') || trimmed_line.starts_with('[') {
                continue;
            }

            let Ok(filter) = adblock::filters::cosmetic::CosmeticFilter::parse(
                trimmed_line,
                false,
                adblock::resources::PermissionMask::default(),
            ) else {
                continue;
            };

            let generic_filter = if filter.has_hostname_constraint() {
                filter.hidden_generic_rule()
            } else {
                Some(filter)
            };

            let Some(generic_filter) = generic_filter else {
                continue;
            };
            let Some(selector) = generic_filter.plain_css_selector() else {
                continue;
            };
            self.add_selector(selector);
        }
    }

    fn add_selector(&mut self, selector: &str) {
        let mut selector_list_item_count = 0;
        let mut has_unkeyable_item = false;
        let mut class_keys = HashSet::new();
        let mut id_keys = HashSet::new();
        for_each_selector_list_item(selector, |selector_list_item| {
            selector_list_item_count += 1;

            match selector_key_from_start(selector_list_item) {
                Some(SelectorKey::Class(class)) => {
                    class_keys.insert(class);
                }
                Some(SelectorKey::Id(id)) => {
                    id_keys.insert(id);
                }
                None => has_unkeyable_item = true,
            }
        });

        if selector_list_item_count < 2 {
            return;
        }

        let selector = selector.to_string();
        if has_unkeyable_item {
            self.always_needed.insert(selector);
            return;
        }

        for class in class_keys {
            self.by_class.entry(class).or_default().push(selector.clone());
        }
        for id in id_keys {
            self.by_id.entry(id).or_default().push(selector.clone());
        }
    }

    fn hidden_selectors(
        &self,
        classes: impl IntoIterator<Item = impl AsRef<str>>,
        ids: impl IntoIterator<Item = impl AsRef<str>>,
        exceptions: &HashSet<String>,
    ) -> Vec<String> {
        let mut selectors: Vec<_> = self
            .always_needed
            .iter()
            .filter(|selector| !exceptions.contains(*selector))
            .cloned()
            .collect();

        for class in classes {
            if let Some(class_selectors) = self.by_class.get(class.as_ref()) {
                selectors.extend(
                    class_selectors
                        .iter()
                        .filter(|selector| !exceptions.contains(*selector))
                        .cloned(),
                );
            }
        }

        for id in ids {
            if let Some(id_selectors) = self.by_id.get(id.as_ref()) {
                selectors.extend(
                    id_selectors
                        .iter()
                        .filter(|selector| !exceptions.contains(*selector))
                        .cloned(),
                );
            }
        }

        selectors
    }

    fn has_hidden_selectors_for_class_or_id(
        &self,
        classes: impl IntoIterator<Item = impl AsRef<str>>,
        ids: impl IntoIterator<Item = impl AsRef<str>>,
        exceptions: &HashSet<String>,
    ) -> bool {
        for class in classes {
            if let Some(class_selectors) = self.by_class.get(class.as_ref())
                && class_selectors.iter().any(|selector| !exceptions.contains(selector))
            {
                return true;
            }
        }

        for id in ids {
            if let Some(id_selectors) = self.by_id.get(id.as_ref())
                && id_selectors.iter().any(|selector| !exceptions.contains(selector))
            {
                return true;
            }
        }

        false
    }
}

fn cosmetic_css_for_url(engine: &ContentBlockerEngine, url: &str, classes: &[&str], ids: &[&str]) -> String {
    let resources = engine.engine.url_cosmetic_resources(url);
    let mut selectors = resources.hide_selectors;

    if !resources.generichide {
        selectors.extend(engine.engine.hidden_class_id_selectors(
            classes.iter().copied(),
            ids.iter().copied(),
            &resources.exceptions,
        ));
        selectors.extend(engine.generic_selector_list_rules.hidden_selectors(
            classes.iter().copied(),
            ids.iter().copied(),
            &resources.exceptions,
        ));
    }

    let mut selector_styles: Vec<_> = selectors
        .into_iter()
        .map(|selector| (selector, "display: none !important".to_string()))
        .collect();

    for action in resources.procedural_actions {
        let Ok(filter) = serde_json::from_str::<adblock::cosmetic_filter_cache::ProceduralOrActionFilter>(&action)
        else {
            continue;
        };
        if let Some((selector, style)) = filter.as_css() {
            selector_styles.push((selector, style));
        }
    }

    selector_styles.sort_unstable();
    selector_styles.dedup();

    let mut css = String::new();
    for (selector, style) in selector_styles {
        css.push_str(&selector);
        css.push_str(" { ");
        css.push_str(&style);
        if !style.trim_end().ends_with(';') {
            css.push(';');
        }
        css.push_str(" }\n");
    }
    css
}

fn has_generic_cosmetic_selectors_for_url(
    engine: &ContentBlockerEngine,
    url: &str,
    classes: &[&str],
    ids: &[&str],
) -> bool {
    let resources = engine.engine.url_cosmetic_resources(url);
    if resources.generichide {
        return false;
    }

    !engine
        .engine
        .hidden_class_id_selectors(classes.iter().copied(), ids.iter().copied(), &resources.exceptions)
        .is_empty()
        || engine.generic_selector_list_rules.has_hidden_selectors_for_class_or_id(
            classes.iter().copied(),
            ids.iter().copied(),
            &resources.exceptions,
        )
}

/// An engine for the rules of `lists` and the resources described by `resources`, which C++ frees with
/// `rust_content_blocker_free`, or null where the rules or the resources are not UTF-8. Resources that do not parse
/// leave the engine without any.
#[unsafe(no_mangle)]
pub extern "C" fn rust_content_blocker_create(
    lists: ak::Span<'_, ContentBlockerFilterList<'_>>,
    resources: ak::Span<'_, u8>,
) -> *mut ContentBlockerEngine {
    abort_on_panic(|| {
        let mut list_texts = Vec::with_capacity(lists.as_slice().len());
        for list in lists.as_slice() {
            let Some(rules) = as_str(list.rules) else {
                return std::ptr::null_mut();
            };
            list_texts.push((rules, list.trusted));
        }
        let Some(resources) = as_str(resources) else {
            return std::ptr::null_mut();
        };

        Box::into_raw(Box::new(create_engine(&list_texts, resources)))
    })
}

/// Whether `resources` describes resources that an engine can use.
#[unsafe(no_mangle)]
pub extern "C" fn rust_content_blocker_resources_are_valid(resources: ak::Span<'_, u8>) -> bool {
    abort_on_panic(|| as_str(resources).and_then(parse_resources).is_some())
}

/// # Safety
/// - `engine` must be null or a valid pointer returned by `rust_content_blocker_create`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_content_blocker_free(engine: *mut ContentBlockerEngine) {
    abort_on_panic(|| {
        if !engine.is_null() {
            drop(unsafe { Box::from_raw(engine) });
        }
    });
}

/// What the engine decides for a request of `request_type` for `url` from `source_url`. C++ frees the verdict's strings
/// with `rust_content_blocker_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn rust_content_blocker_check_request(
    engine: Option<&ContentBlockerEngine>,
    url: ak::Span<'_, u8>,
    source_url: ak::Span<'_, u8>,
    request_type: ak::Span<'_, u8>,
) -> ContentBlockerNetworkVerdict {
    abort_on_panic(|| {
        let request = engine.zip(request_from_ffi(url, source_url, request_type));
        let (Some((engine, request)), Some(url)) = (request, as_str(url)) else {
            return ContentBlockerNetworkVerdict {
                blocked: false,
                important: false,
                has_redirect: false,
                redirect_content_type: string_to_ffi(String::new()),
                redirect_body: string_to_ffi(String::new()),
                rewritten_url: string_to_ffi(String::new()),
            };
        };
        network_verdict(engine, url, &request)
    })
}

/// The `Content-Security-Policy` that `$csp` rules add to the response of a document or subdocument request, or an
/// empty string. C++ frees it with `rust_content_blocker_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn rust_content_blocker_csp_directives(
    engine: Option<&ContentBlockerEngine>,
    url: ak::Span<'_, u8>,
    source_url: ak::Span<'_, u8>,
    request_type: ak::Span<'_, u8>,
) -> ContentBlockerString {
    abort_on_panic(|| {
        let Some((engine, request)) = engine.zip(request_from_ffi(url, source_url, request_type)) else {
            return string_to_ffi(String::new());
        };
        string_to_ffi(engine.engine.get_csp_directives(&request).unwrap_or_default())
    })
}

/// The script of the scriptlets that `+js(...)` rules inject into a document at `url`, or an empty string. C++ frees it
/// with `rust_content_blocker_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn rust_content_blocker_injected_script(
    engine: Option<&ContentBlockerEngine>,
    url: ak::Span<'_, u8>,
) -> ContentBlockerString {
    abort_on_panic(|| {
        let Some((engine, url)) = engine.zip(as_str(url)) else {
            return string_to_ffi(String::new());
        };
        string_to_ffi(engine.engine.url_cosmetic_resources(url).injected_script)
    })
}

/// C++ frees the returned string with `rust_content_blocker_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn rust_content_blocker_cosmetic_css(
    engine: Option<&ContentBlockerEngine>,
    url: ak::Span<'_, u8>,
    classes: ak::Span<'_, u8>,
    ids: ak::Span<'_, u8>,
) -> ContentBlockerString {
    abort_on_panic(|| {
        let Some(engine) = engine else {
            return string_to_ffi(String::new());
        };
        let Some(url) = as_str(url) else {
            return string_to_ffi(String::new());
        };
        let Some(classes) = as_str(classes) else {
            return string_to_ffi(String::new());
        };
        let Some(ids) = as_str(ids) else {
            return string_to_ffi(String::new());
        };

        let classes: Vec<_> = classes.lines().collect();
        let ids: Vec<_> = ids.lines().collect();
        string_to_ffi(cosmetic_css_for_url(engine, url, &classes, &ids))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_content_blocker_has_generic_cosmetic_selectors(
    engine: Option<&ContentBlockerEngine>,
    url: ak::Span<'_, u8>,
    classes: ak::Span<'_, u8>,
    ids: ak::Span<'_, u8>,
) -> bool {
    abort_on_panic(|| {
        let Some(engine) = engine else {
            return false;
        };
        let Some(url) = as_str(url) else {
            return false;
        };
        let Some(classes) = as_str(classes) else {
            return false;
        };
        let Some(ids) = as_str(ids) else {
            return false;
        };

        let classes: Vec<_> = classes.lines().collect();
        let ids: Vec<_> = ids.lines().collect();
        has_generic_cosmetic_selectors_for_url(engine, url, &classes, &ids)
    })
}

/// # Safety
/// - `data` and `length` must match a string returned by `rust_content_blocker_cosmetic_css`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rust_content_blocker_free_string(data: *mut u8, length: usize) {
    abort_on_panic(|| {
        if !data.is_null() {
            drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(data, length)) });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESOURCES: &str = r#"[
        { "name": "noop.js", "aliases": ["noopjs"], "kind": { "mime": "application/javascript" }, "content": "KGZ1bmN0aW9uKCl7fSkoKTs=" },
        { "name": "trusted-log.js", "kind": { "mime": "application/javascript" }, "content": "ZnVuY3Rpb24gdHJ1c3RlZExvZygpIHt9", "permission": 1 }
    ]"#;

    fn engine(rules: &str, resources: &str) -> ContentBlockerEngine {
        create_engine(&[(rules, false)], resources)
    }

    fn check(
        engine: &ContentBlockerEngine,
        url: &str,
        source_url: &str,
        request_type: &str,
    ) -> ContentBlockerNetworkVerdict {
        let request = adblock::request::Request::new(url, source_url, request_type, "").unwrap();
        network_verdict(engine, url, &request)
    }

    fn take(string: ContentBlockerString) -> Vec<u8> {
        if string.data.is_null() {
            return vec![];
        }
        // SAFETY: The string came from `bytes_to_ffi`, which leaked a boxed slice of `length` bytes.
        unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(string.data, string.length)) }.into_vec()
    }

    fn take_string(string: ContentBlockerString) -> String {
        String::from_utf8(take(string)).unwrap()
    }

    #[test]
    fn block_verdict() {
        let engine = engine("||ads.example^", "");
        let verdict = check(&engine, "https://ads.example/a.js", "https://site.example/", "script");
        assert!(verdict.blocked);
        assert!(!verdict.important);
        assert!(!verdict.has_redirect);
        assert_eq!(take_string(verdict.rewritten_url), "");
    }

    #[test]
    fn redirect_verdict_gives_the_resource() {
        let engine = engine("||ads.example/a.js$script,redirect=noop.js", RESOURCES);
        let verdict = check(&engine, "https://ads.example/a.js", "https://site.example/", "script");
        assert!(verdict.blocked);
        assert!(verdict.has_redirect);
        assert_eq!(take_string(verdict.redirect_content_type), "application/javascript");
        assert_eq!(take_string(verdict.redirect_body), "(function(){})();");
    }

    #[test]
    fn redirect_without_resources_blocks() {
        let engine = engine("||ads.example/a.js$script,redirect=noop.js", "");
        let verdict = check(&engine, "https://ads.example/a.js", "https://site.example/", "script");
        assert!(verdict.blocked);
        assert!(!verdict.has_redirect);
    }

    #[test]
    fn invalid_resources_leave_the_engine_without_resources() {
        let engine = engine("||ads.example/a.js$script,redirect=noop.js", "{ not json");
        let verdict = check(&engine, "https://ads.example/a.js", "https://site.example/", "script");
        assert!(verdict.blocked);
        assert!(!verdict.has_redirect);
    }

    #[test]
    fn removeparam_verdict_rewrites_the_url() {
        let engine = engine("$removeparam=utm_source", "");
        let verdict = check(
            &engine,
            "https://site.example/page?utm_source=feed&id=1#top",
            "https://site.example/",
            "document",
        );
        assert!(!verdict.blocked);
        assert_eq!(take_string(verdict.rewritten_url), "https://site.example/page?id=1#top");

        let verdict = check(
            &engine,
            "https://site.example/page?id=1",
            "https://site.example/",
            "document",
        );
        assert_eq!(take_string(verdict.rewritten_url), "");
    }

    #[test]
    fn important_beats_an_exception() {
        let engine = engine("||ads.example^$important\n@@||ads.example^", "");
        let verdict = check(&engine, "https://ads.example/a.js", "https://site.example/", "script");
        assert!(verdict.blocked);
        assert!(verdict.important);

        let engine = self::engine("||ads.example^\n@@||ads.example^", "");
        let verdict = check(&engine, "https://ads.example/a.js", "https://site.example/", "script");
        assert!(!verdict.blocked);
    }

    #[test]
    fn csp_directives_apply_to_documents() {
        let engine = engine("||site.example^$csp=script-src 'none'", "");
        let request =
            adblock::request::Request::new("https://site.example/", "https://site.example/", "document", "").unwrap();
        assert_eq!(
            engine.engine.get_csp_directives(&request).as_deref(),
            Some("script-src 'none'")
        );
        let request =
            adblock::request::Request::new("https://site.example/a.js", "https://site.example/", "script", "").unwrap();
        assert_eq!(engine.engine.get_csp_directives(&request), None);
    }

    #[test]
    fn only_trusted_lists_inject_scriptlets_that_need_trust() {
        let rule = "site.example##+js(trusted-log)";
        let trusted = create_engine(&[(rule, true)], RESOURCES);
        let untrusted = create_engine(&[(rule, false)], RESOURCES);
        assert!(
            trusted
                .engine
                .url_cosmetic_resources("https://site.example/")
                .injected_script
                .contains("trustedLog")
        );
        assert!(
            !untrusted
                .engine
                .url_cosmetic_resources("https://site.example/")
                .injected_script
                .contains("trustedLog")
        );
    }

    #[test]
    fn ublock_origin_resources_parse() {
        let resources = r#"{
            "redirects": [
                { "name": "1x1.gif", "aliases": ["1x1-transparent.gif"], "body": "R0lGODlhAQABAIAAAP///////yH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==", "contentType": "image/gif;base64" },
                { "name": "noop.txt", "aliases": ["nooptext"], "body": "", "contentType": "text/plain" }
            ],
            "scriptlets": [
                { "name": "safe-self.fn", "aliases": [], "body": "function safeSelf() {}", "dependencies": [] },
                { "name": "trusted-log.js", "aliases": [], "body": "function trustedLog() { safeSelf(); }", "dependencies": ["safe-self.fn"], "requiresTrust": true }
            ]
        }"#;
        let rules = "||ads.example/pixel$image,redirect=1x1-transparent.gif\n||ads.example/empty$xmlhttprequest,redirect=nooptext\nsite.example##+js(trusted-log)";

        let engine = create_engine(&[(rules, true)], resources);
        let verdict = check(&engine, "https://ads.example/pixel", "https://site.example/", "image");
        assert!(verdict.has_redirect);
        assert_eq!(take_string(verdict.redirect_content_type), "image/gif");
        assert_eq!(&take(verdict.redirect_body)[..6], b"GIF89a");

        let verdict = check(
            &engine,
            "https://ads.example/empty",
            "https://site.example/",
            "xmlhttprequest",
        );
        assert!(verdict.has_redirect);
        assert_eq!(take_string(verdict.redirect_content_type), "text/plain");
        assert!(take(verdict.redirect_body).is_empty());

        let script = engine
            .engine
            .url_cosmetic_resources("https://site.example/")
            .injected_script;
        assert!(script.contains("function safeSelf()"));
        assert!(script.contains("trustedLog()"));

        let untrusted = create_engine(&[(rules, false)], resources);
        assert!(
            !untrusted
                .engine
                .url_cosmetic_resources("https://site.example/")
                .injected_script
                .contains("trustedLog")
        );
    }

}
