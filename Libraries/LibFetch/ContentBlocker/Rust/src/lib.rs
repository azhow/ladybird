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

mod preprocessor;

use crate::rust_panic::abort_on_panic;
use std::cell::Cell;
use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::HashSet;
use std::rc::Rc;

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

/// What the content blocker runs in a document: the scripts of the scriptlets that `+js(...)` rules inject, for the
/// page's own world and for the content blocker's isolated world, and the procedural cosmetic filters that CSS cannot
/// express, as a JSON array of adblock-rust's `ProceduralOrActionFilter`s. Each is empty where there is nothing to run.
/// C++ frees the strings with `rust_content_blocker_free_string`.
#[repr(C)]
pub struct ContentBlockerDocumentScripts {
    main_world_scriptlets: ContentBlockerString,
    isolated_world_scriptlets: ContentBlockerString,
    procedural_filters: ContentBlockerString,
}

pub struct ContentBlockerEngine {
    engine: adblock::engine::Engine,
    generic_selector_list_rules: GenericSelectorListRules,
    procedural_filter_arguments: ProceduralFilterArguments,
    scriptlet_world_selection: Rc<ScriptletWorldSelection>,
    generic_hide_exceptions: RefCell<Vec<Rc<GenericHideExceptions>>>,
}

/// What keeps the generic cosmetic filters from hiding elements of a page: all of them where it has `$generichide`,
/// and otherwise the selectors of its `#@#` exceptions.
struct GenericHideExceptions {
    url: String,
    generichide: bool,
    exceptions: HashSet<String>,
}

/// How many pages' generic hide exceptions an engine keeps. A document asks for those of its own URL each time one of
/// its elements gets a new class or id, and a process can have a few documents loading at once.
const CACHED_GENERIC_HIDE_EXCEPTIONS: usize = 4;

/// The world that uBlock Origin runs a scriptlet in: most run in the page's own world, and some in an isolated world
/// whose globals the page's scripts cannot reach.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ScriptletWorld {
    Main,
    Isolated,
}

/// Which world's scriptlets the engine's resources give, so that one lookup of the `+js(...)` rules for a page gives the
/// script of the scriptlets of one world.
#[derive(Default)]
struct ScriptletWorldSelection {
    /// The world whose scriptlets the resources give, or none for the scriptlets of every world.
    world: Cell<Option<ScriptletWorld>>,
    /// Whether a rule asked for a scriptlet of another world since the world was selected.
    asked_for_other_world: Cell<bool>,
}

/// The engine's resources, which give the scriptlets of the selected world only. The functions that scriptlets depend
/// on, and the resources of `$redirect` rules, belong to no world.
struct WorldResourceStorage {
    resources: adblock::resources::InMemoryResourceStorage,
    /// The world of each name and alias of a scriptlet.
    scriptlet_worlds: HashMap<String, ScriptletWorld>,
    selection: Rc<ScriptletWorldSelection>,
}

impl adblock::resources::ResourceStorageBackend for WorldResourceStorage {
    fn get_resource(&self, resource_ident: &str) -> Option<adblock::resources::ResourceImpl> {
        if let (Some(selected_world), Some(world)) =
            (self.selection.world.get(), self.scriptlet_worlds.get(resource_ident))
            && selected_world != *world
        {
            self.selection.asked_for_other_world.set(true);
            return None;
        }
        self.resources.get_resource(resource_ident)
    }
}

/// The resources that C++ gives an engine, and the world of each scriptlet among them.
#[derive(Default)]
struct ParsedResources {
    resources: Vec<adblock::resources::Resource>,
    scriptlet_worlds: HashMap<String, ScriptletWorld>,
}

impl ParsedResources {
    fn add_scriptlet(&mut self, resource: adblock::resources::Resource, world: ScriptletWorld) {
        for ident in std::iter::once(&resource.name).chain(resource.aliases.iter()) {
            self.scriptlet_worlds.insert(ident.clone(), world);
        }
        self.resources.push(resource);
    }
}

/// The permissions of the rules of a trusted list, which may use every resource that asks for trust.
const TRUSTED_LIST_PERMISSIONS: adblock::resources::PermissionMask =
    adblock::resources::PermissionMask::from_bits(u8::MAX);

/// The permission that a uBlock Origin scriptlet which only trusted lists may use asks for.
const REQUIRES_TRUST_PERMISSION: adblock::resources::PermissionMask = adblock::resources::PermissionMask::from_bits(1);

/// The procedural filters of the lists with the arguments of their operators as the lists write them.
///
/// adblock-rust writes a procedural filter's arguments back out as CSS tokens, which loses the backslashes of a regular
/// expression: `:has-text(/^Ad\s+\d+$/)` becomes `:has-text(/^Ads+\d +$/)`. This maps the filters that adblock-rust
/// gives, as JSON, to the same filters with the arguments of the lists.
#[derive(Default)]
struct ProceduralFilterArguments {
    by_filter: HashMap<String, String>,
}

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

/// The resources `text` describes: either adblock-rust's own list of resources, whose scriptlets all run in the page's
/// own world, or the `redirects` and `scriptlets` that Ghostery's adblocker publishes from uBlock Origin's resources.
fn parse_resources(text: &str) -> Option<ParsedResources> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    if value.is_array() {
        return Some(ParsedResources {
            resources: serde_json::from_value(value).ok()?,
            scriptlet_worlds: HashMap::new(),
        });
    }

    let object = value.as_object()?;
    let redirects = object.get("redirects")?.as_array()?;
    let scriptlets = object.get("scriptlets")?.as_array()?;

    let mut parsed = ParsedResources {
        resources: Vec::with_capacity(redirects.len() + scriptlets.len()),
        scriptlet_worlds: HashMap::new(),
    };
    for redirect in redirects {
        if let Some(resource) = resource_from_ublock_redirect(redirect) {
            parsed.resources.push(resource);
        }
    }
    for scriptlet in scriptlets {
        let Some(resource) = resource_from_ublock_scriptlet(scriptlet) else {
            continue;
        };
        if resource.name.ends_with(".fn") {
            parsed.resources.push(resource);
            continue;
        }
        let world = match scriptlet.get("executionWorld").and_then(|value| value.as_str()) {
            Some("ISOLATED") => ScriptletWorld::Isolated,
            _ => ScriptletWorld::Main,
        };
        parsed.add_scriptlet(resource, world);
    }
    Some(parsed)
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

/// A resource from `{ "name", "aliases", "body", "dependencies", "requiresTrust", "executionWorld" }`, whose body is a
/// function. A name ending in `.fn` is a function that other scriptlets depend on, rather than one a filter injects.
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
    let mut procedural_filter_arguments = ProceduralFilterArguments::default();
    for (rules, trusted) in lists {
        let rules = preprocessor::rules_for_adblock_rust(rules);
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
        for (line, filter) in cosmetic_filters(&rules) {
            procedural_filter_arguments.add_filter(line, &filter);
            generic_selector_list_rules.add_filter(filter);
        }
    }

    engine_with_resources(
        adblock::engine::Engine::new_with_filter_set(filter_set),
        generic_selector_list_rules,
        procedural_filter_arguments,
        resources,
    )
}

fn engine_with_resources(
    mut engine: adblock::engine::Engine,
    generic_selector_list_rules: GenericSelectorListRules,
    procedural_filter_arguments: ProceduralFilterArguments,
    resources: &str,
) -> ContentBlockerEngine {
    // NB: Resources that do not parse leave the engine without any, which blocks what a `$redirect` rule would have
    //     redirected.
    let parsed_resources = parse_resources(resources).unwrap_or_default();
    let scriptlet_world_selection = Rc::new(ScriptletWorldSelection::default());
    engine.use_resource_storage(WorldResourceStorage {
        resources: adblock::resources::InMemoryResourceStorage::from_resources(parsed_resources.resources),
        scriptlet_worlds: parsed_resources.scriptlet_worlds,
        selection: scriptlet_world_selection.clone(),
    });

    ContentBlockerEngine {
        engine,
        generic_selector_list_rules,
        procedural_filter_arguments,
        scriptlet_world_selection,
        generic_hide_exceptions: RefCell::default(),
    }
}

/// What starts the bytes of a serialized engine, which change with what an engine keeps.
const SERIALIZED_ENGINE_MAGIC: &[u8; 8] = b"LBCBEng1";

/// What an engine keeps of its lists, other than adblock-rust's own engine.
type SerializedEngineExtras = (
    HashSet<String>,
    HashMap<String, Vec<String>>,
    HashMap<String, Vec<String>>,
    HashMap<String, String>,
);

/// The engine as bytes from which `deserialize_engine` makes the same engine, without its resources: the magic, the
/// length of adblock-rust's serialized engine, that engine, and what this engine keeps of its lists as JSON.
fn serialize_engine(engine: &ContentBlockerEngine) -> Vec<u8> {
    let adblock_engine = engine.engine.serialize();
    let rules = &engine.generic_selector_list_rules;
    let extras = serde_json::to_vec(&(
        &rules.always_needed,
        &rules.by_class,
        &rules.by_id,
        &engine.procedural_filter_arguments.by_filter,
    ))
    .unwrap_or_default();

    let mut bytes = Vec::with_capacity(SERIALIZED_ENGINE_MAGIC.len() + 8 + adblock_engine.len() + extras.len());
    bytes.extend_from_slice(SERIALIZED_ENGINE_MAGIC);
    bytes.extend_from_slice(&(adblock_engine.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&adblock_engine);
    bytes.extend_from_slice(&extras);
    bytes
}

/// The engine that `serialize_engine` gave the bytes of, with the resources that `resources` describes, or none where
/// the bytes are not those of an engine of this build.
fn deserialize_engine(bytes: &[u8], resources: &str) -> Option<ContentBlockerEngine> {
    let bytes = bytes.strip_prefix(SERIALIZED_ENGINE_MAGIC)?;
    let (length, bytes) = bytes.split_first_chunk::<8>()?;
    let length = usize::try_from(u64::from_le_bytes(*length)).ok()?;
    let (adblock_engine_bytes, extras) = bytes.split_at_checked(length)?;

    let mut adblock_engine = adblock::engine::Engine::default();
    adblock_engine.deserialize(adblock_engine_bytes).ok()?;
    let (always_needed, by_class, by_id, by_filter): SerializedEngineExtras = serde_json::from_slice(extras).ok()?;

    Some(engine_with_resources(
        adblock_engine,
        GenericSelectorListRules {
            always_needed,
            by_class,
            by_id,
        },
        ProceduralFilterArguments { by_filter },
        resources,
    ))
}

/// The script of scriptlets in a function of its own, so that the functions of the scriptlets do not become globals of
/// the page, or an empty string where there are none.
///
/// NB: uBlock Origin's scriptlets share state through a `scriptletGlobals` object that the code which injects them
///     declares. Without it, the first scriptlet to look at it throws, and adblock-rust drops that scriptlet silently.
fn wrap_scriptlets(script: String) -> String {
    if script.is_empty() {
        return script;
    }
    format!("(function () {{\nconst scriptletGlobals = {{}};\n{script}}})();\n")
}

/// The procedural cosmetic filters among the procedural and action filters that CSS cannot express, with the arguments
/// that the lists write, as a JSON array, or an empty string where there are none.
fn procedural_filters_json(engine: &ContentBlockerEngine, procedural_actions: HashSet<String>) -> String {
    let mut filters: Vec<_> = procedural_actions
        .into_iter()
        .filter(|action| {
            serde_json::from_str::<adblock::cosmetic_filter_cache::ProceduralOrActionFilter>(action)
                .is_ok_and(|filter| filter.as_css().is_none())
        })
        .map(|action| engine.procedural_filter_arguments.as_written(action))
        .collect();
    if filters.is_empty() {
        return String::new();
    }
    filters.sort_unstable();
    format!("[{}]", filters.join(","))
}

/// What the content blocker runs in a document at `url`: the scriptlets of each world, and the procedural filters.
fn document_scripts(engine: &ContentBlockerEngine, url: &str) -> (String, String, String) {
    let selection = &engine.scriptlet_world_selection;
    selection.world.set(Some(ScriptletWorld::Main));
    selection.asked_for_other_world.set(false);
    let resources = engine.engine.url_cosmetic_resources(url);

    // OPTIMIZATION: Most pages have no scriptlet of the isolated world, which the first lookup tells.
    let isolated_world_scriptlets = if selection.asked_for_other_world.get() {
        selection.world.set(Some(ScriptletWorld::Isolated));
        engine.engine.url_cosmetic_resources(url).injected_script
    } else {
        String::new()
    };
    selection.world.set(None);

    (
        wrap_scriptlets(resources.injected_script),
        wrap_scriptlets(isolated_world_scriptlets),
        procedural_filters_json(engine, resources.procedural_actions),
    )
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

/// Each cosmetic filter of the rules whose selector is a selector list or has procedural operators, with the line that
/// it is on: the filters that `GenericSelectorListRules` and `ProceduralFilterArguments` keep.
fn cosmetic_filters(rules: &str) -> impl Iterator<Item = (&str, adblock::filters::cosmetic::CosmeticFilter)> {
    rules.lines().filter_map(|line| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
            return None;
        }
        // OPTIMIZATION: Parsing every cosmetic filter of uBlock Origin's default lists again costs more than 100 ms,
        //               and only a few of them have a comma or a procedural operator.
        let selector = selector_of_line(line)?;
        if selector.starts_with("+js(") || (!selector.contains(',') && procedural_operators_of_line(line).is_empty()) {
            return None;
        }
        let filter = adblock::filters::cosmetic::CosmeticFilter::parse(
            line,
            false,
            adblock::resources::PermissionMask::default(),
        )
        .ok()?;
        Some((line, filter))
    })
}

/// The name of the procedural operator that adblock-rust gives for the name that a list writes, if it is one.
fn procedural_operator_name(name: &str) -> Option<&str> {
    match name {
        "has-text" | "-abp-contains" | "contains" => Some("has-text"),
        "matches-attr" | "matches-css" | "matches-css-before" | "matches-css-after" | "matches-path"
        | "min-text-length" | "upward" | "xpath" => Some(name),
        _ => None,
    }
}

/// The selector of a cosmetic filter's line: what follows its first `##`, `#@#`, `#?#` or `#@?#`.
fn selector_of_line(line: &str) -> Option<&str> {
    let mut rest = line;
    while let Some(index) = rest.find('#') {
        rest = &rest[index..];
        if let Some(separator) = ["##", "#@#", "#?#", "#@?#"]
            .iter()
            .find(|separator| rest.starts_with(*separator))
        {
            return Some(&rest[separator.len()..]);
        }
        rest = &rest[1..];
    }
    None
}

/// The procedural operators of the selector of a cosmetic filter's line, outside any other pseudo-class, with their
/// arguments as the line writes them.
fn procedural_operators_of_line(line: &str) -> Vec<(&str, &str)> {
    let Some(selector) = selector_of_line(line) else {
        return vec![];
    };
    let bytes = selector.as_bytes();

    let mut operators = vec![];
    let mut depth: u32 = 0;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 1,
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b':' if depth == 0 => {
                let name_start = index + 1;
                let name_end = selector[name_start..]
                    .find(|character: char| !character.is_ascii_alphanumeric() && character != '-')
                    .map_or(selector.len(), |offset| name_start + offset);
                if let Some(name) = procedural_operator_name(&selector[name_start..name_end])
                    && bytes.get(name_end) == Some(&b'(')
                {
                    // NB: A regular expression of an argument may have parentheses of its own, which balance.
                    let argument_start = name_end + 1;
                    let mut argument_depth: u32 = 1;
                    let mut argument_end = argument_start;
                    while argument_end < bytes.len() {
                        match bytes[argument_end] {
                            b'\\' => argument_end += 1,
                            b'(' => argument_depth += 1,
                            b')' => {
                                argument_depth -= 1;
                                if argument_depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                        argument_end += 1;
                    }
                    let Some(argument) = selector.get(argument_start..argument_end) else {
                        return vec![];
                    };
                    operators.push((name, argument));
                    index = argument_end + 1;
                    continue;
                }
            }
            _ => {}
        }
        index += 1;
    }
    operators
}

impl ProceduralFilterArguments {
    fn add_filter(&mut self, line: &str, filter: &adblock::filters::cosmetic::CosmeticFilter) {
        use adblock::filters::cosmetic::CosmeticFilterOperator;

        let as_given = adblock::cosmetic_filter_cache::ProceduralOrActionFilter {
            selector: filter.selector.clone(),
            action: filter.action.clone(),
        };
        let mut as_written = as_given.clone();
        let mut operators_of_line = procedural_operators_of_line(line).into_iter();
        for operator in &mut as_written.selector {
            let (name, argument) = match operator {
                CosmeticFilterOperator::CssSelector(_) => continue,
                CosmeticFilterOperator::HasText(argument) => ("has-text", argument),
                CosmeticFilterOperator::MatchesAttr(argument) => ("matches-attr", argument),
                CosmeticFilterOperator::MatchesCss(argument) => ("matches-css", argument),
                CosmeticFilterOperator::MatchesCssBefore(argument) => ("matches-css-before", argument),
                CosmeticFilterOperator::MatchesCssAfter(argument) => ("matches-css-after", argument),
                CosmeticFilterOperator::MatchesPath(argument) => ("matches-path", argument),
                CosmeticFilterOperator::MinTextLength(argument) => ("min-text-length", argument),
                CosmeticFilterOperator::Upward(argument) => ("upward", argument),
                CosmeticFilterOperator::Xpath(argument) => ("xpath", argument),
            };
            // NB: Where the line does not give the operators that adblock-rust does, the filter keeps its arguments.
            let Some((name_of_line, argument_of_line)) = operators_of_line.next() else {
                return;
            };
            if name != name_of_line {
                return;
            }
            *argument = argument_of_line.to_string();
        }
        if operators_of_line.next().is_some() {
            return;
        }

        let (Ok(as_given), Ok(as_written)) = (serde_json::to_string(&as_given), serde_json::to_string(&as_written))
        else {
            return;
        };
        if as_given != as_written {
            self.by_filter.insert(as_given, as_written);
        }
    }

    fn as_written(&self, filter: String) -> String {
        self.by_filter.get(&filter).cloned().unwrap_or(filter)
    }
}

impl GenericSelectorListRules {
    fn add_filter(&mut self, filter: adblock::filters::cosmetic::CosmeticFilter) {
        let generic_filter = if filter.has_hostname_constraint() {
            filter.hidden_generic_rule()
        } else {
            Some(filter)
        };

        let Some(generic_filter) = generic_filter else {
            return;
        };
        let Some(selector) = generic_filter.plain_css_selector() else {
            return;
        };
        self.add_selector(selector);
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

// OPTIMIZATION: The engine finds the exceptions of a URL along with everything else that it does to the page, such as
//               its scriptlets, which takes far longer than checking a few classes and ids. A page asks again for each
//               new class or id, so the engine keeps the answers for the last few URLs.
fn generic_hide_exceptions_for_url(engine: &ContentBlockerEngine, url: &str) -> Rc<GenericHideExceptions> {
    let mut cache = engine.generic_hide_exceptions.borrow_mut();
    if let Some(index) = cache.iter().position(|entry| entry.url == url) {
        let entry = cache.remove(index);
        cache.push(entry.clone());
        return entry;
    }

    let resources = engine.engine.url_cosmetic_resources(url);
    let entry = Rc::new(GenericHideExceptions {
        url: url.to_string(),
        generichide: resources.generichide,
        exceptions: resources.exceptions,
    });
    if cache.len() == CACHED_GENERIC_HIDE_EXCEPTIONS {
        cache.remove(0);
    }
    cache.push(entry.clone());
    entry
}

fn has_generic_cosmetic_selectors_for_url(
    engine: &ContentBlockerEngine,
    url: &str,
    classes: &[&str],
    ids: &[&str],
) -> bool {
    let resources = generic_hide_exceptions_for_url(engine, url);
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

/// The engine as bytes from which `rust_content_blocker_create_from_serialized` makes the same engine, without its
/// resources. C++ frees them with `rust_content_blocker_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn rust_content_blocker_serialize(engine: &ContentBlockerEngine) -> ContentBlockerString {
    abort_on_panic(|| bytes_to_ffi(serialize_engine(engine)))
}

/// The engine that `rust_content_blocker_serialize` gave the bytes of, with the resources described by `resources`,
/// which C++ frees with `rust_content_blocker_free`, or null where the bytes are not those of an engine of this build or
/// the resources are not UTF-8.
#[unsafe(no_mangle)]
pub extern "C" fn rust_content_blocker_create_from_serialized(
    serialized: ak::Span<'_, u8>,
    resources: ak::Span<'_, u8>,
) -> *mut ContentBlockerEngine {
    abort_on_panic(|| {
        let Some(resources) = as_str(resources) else {
            return std::ptr::null_mut();
        };
        match deserialize_engine(serialized.as_slice(), resources) {
            Some(engine) => Box::into_raw(Box::new(engine)),
            None => std::ptr::null_mut(),
        }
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

/// What the content blocker runs in a document at `url`.
#[unsafe(no_mangle)]
pub extern "C" fn rust_content_blocker_document_scripts(
    engine: Option<&ContentBlockerEngine>,
    url: ak::Span<'_, u8>,
) -> ContentBlockerDocumentScripts {
    abort_on_panic(|| {
        let (main_world_scriptlets, isolated_world_scriptlets, procedural_filters) = engine
            .zip(as_str(url))
            .map(|(engine, url)| document_scripts(engine, url))
            .unwrap_or_default();
        ContentBlockerDocumentScripts {
            main_world_scriptlets: string_to_ffi(main_world_scriptlets),
            isolated_world_scriptlets: string_to_ffi(isolated_world_scriptlets),
            procedural_filters: string_to_ffi(procedural_filters),
        }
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
    fn only_the_branches_of_a_list_that_apply_take_effect() {
        let engine = engine(
            "!#if ext_ubol\n||lite.example^\n!#else\n||ublock.example^\n!#endif\n!#if env_safari\nsite.example##.safari\n!#endif",
            "",
        );
        assert!(!check(&engine, "https://lite.example/a.js", "https://site.example/", "script").blocked);
        assert!(
            check(
                &engine,
                "https://ublock.example/a.js",
                "https://site.example/",
                "script"
            )
            .blocked
        );
        assert!(!cosmetic_css_for_url(&engine, "https://site.example/", &[], &[]).contains(".safari"));
    }

    #[test]
    fn csp_rules_with_type_options_apply_to_documents() {
        let engine = engine("*$doc,csp=worker-src 'none',domain=site.example", "");
        let request =
            adblock::request::Request::new("https://site.example/", "https://site.example/", "document", "").unwrap();
        assert_eq!(
            engine.engine.get_csp_directives(&request).as_deref(),
            Some("worker-src 'none'")
        );
    }

    #[test]
    fn a_block_that_a_list_leaves_open_ends_with_the_list() {
        let engine = create_engine(
            &[("!#if false\n||first.example^", false), ("||second.example^", false)],
            "",
        );
        assert!(!check(&engine, "https://first.example/a.js", "https://site.example/", "script").blocked);
        assert!(
            check(
                &engine,
                "https://second.example/a.js",
                "https://site.example/",
                "script"
            )
            .blocked
        );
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

    const WORLD_RESOURCES: &str = r#"{
        "redirects": [],
        "scriptlets": [
            { "name": "shared.fn", "aliases": [], "body": "function sharedFn() {}", "dependencies": [] },
            { "name": "main-mark.js", "aliases": ["mm.js"], "body": "function mainMark() { sharedFn(); }", "dependencies": ["shared.fn"] },
            { "name": "isolated-mark.js", "aliases": ["im.js"], "body": "function isolatedMark() { sharedFn(); }", "dependencies": ["shared.fn"], "executionWorld": "ISOLATED" }
        ]
    }"#;

    #[test]
    fn scriptlets_run_in_their_world() {
        let engine = create_engine(
            &[("site.example##+js(mm)\nsite.example##+js(isolated-mark)", false)],
            WORLD_RESOURCES,
        );
        let (main, isolated, procedural) = document_scripts(&engine, "https://site.example/");
        assert!(main.starts_with("(function () {\nconst scriptletGlobals = {};\n"));
        assert!(main.ends_with("})();\n"));
        assert!(main.contains("function sharedFn()"));
        assert!(main.contains("mainMark()"));
        assert!(!main.contains("isolatedMark"));
        assert!(isolated.contains("function sharedFn()"));
        assert!(isolated.contains("isolatedMark()"));
        assert!(!isolated.contains("mainMark"));
        assert!(procedural.is_empty());

        // Without a scriptlet of the isolated world, there is no script for it.
        let (main, isolated, _) = document_scripts(&engine, "https://other.example/");
        assert!(main.is_empty());
        assert!(isolated.is_empty());

        // Selecting a world for a document leaves the resources giving the scriptlets of every world.
        let script = engine
            .engine
            .url_cosmetic_resources("https://site.example/")
            .injected_script;
        assert!(script.contains("mainMark()"));
        assert!(script.contains("isolatedMark()"));
    }

    #[test]
    fn document_scripts_honor_scriptlet_exceptions() {
        let engine = create_engine(
            &[(
                "site.example##+js(main-mark)\nsite.example##+js(im)\nsite.example#@#+js(im)",
                false,
            )],
            WORLD_RESOURCES,
        );
        let (main, isolated, _) = document_scripts(&engine, "https://site.example/");
        assert!(main.contains("mainMark()"));
        assert!(isolated.is_empty());
    }

    #[test]
    fn procedural_filters_that_css_cannot_express() {
        let rules = [
            "site.example##.card:has-text(Sponsored)",
            "site.example##.label:upward(.wrapper)",
            "site.example##.promo:remove()",
            "site.example##.link:remove-attr(onclick)",
            "site.example##.box:remove-class(ad-box)",
            "site.example##.banner:style(opacity: 0.5 !important)",
            "site.example##.plain",
            "site.example##.excepted:has-text(x)",
            "site.example#@#.excepted:has-text(x)",
        ]
        .join("\n");
        let engine = create_engine(&[(&rules, false)], "");
        let (main, isolated, procedural) = document_scripts(&engine, "https://site.example/");
        assert!(main.is_empty());
        assert!(isolated.is_empty());
        assert_eq!(
            procedural,
            concat!(
                "[",
                r#"{"selector":[{"type":"css-selector","arg":".box"}],"action":{"type":"remove-class","arg":"ad-box"}},"#,
                r#"{"selector":[{"type":"css-selector","arg":".card"},{"type":"has-text","arg":"Sponsored"}]},"#,
                r#"{"selector":[{"type":"css-selector","arg":".label"},{"type":"upward","arg":".wrapper"}]},"#,
                r#"{"selector":[{"type":"css-selector","arg":".link"}],"action":{"type":"remove-attr","arg":"onclick"}},"#,
                r#"{"selector":[{"type":"css-selector","arg":".promo"}],"action":{"type":"remove"}}"#,
                "]"
            )
        );

        // The style filter and the plain one are CSS, which the style sheet has instead.
        let css = cosmetic_css_for_url(&engine, "https://site.example/", &[], &[]);
        assert!(css.contains(".banner { opacity: 0.5 !important; }"));
        assert!(css.contains(".plain { display: none !important; }"));
        assert!(!css.contains("has-text"));
    }

    #[test]
    fn a_serialized_engine_decides_as_the_engine_did() {
        let trusted_rules = "site.example##+js(trusted-log)\nsite.example##+js(isolated-mark)";
        let untrusted_rules = [
            "||ads.example^",
            "||ads.example/allowed.js^$script",
            "@@||ads.example/allowed.js^",
            "||ads.example/important.js^$important",
            "@@||ads.example/important.js^",
            "||ads.example/noop.js$script,redirect=noop.js",
            "$removeparam=utm_source",
            "||site.example^$csp=script-src 'none'",
            "site.example##.specific-ad",
            "##.generic-ad",
            "##.list-a, .list-b",
            "##[data-ad-slot]",
            r"site.example##.a:has-text(/^Ad\s+\d+$/i)",
            "site.example##+js(mm)",
            "other.example##+js(trusted-log)",
        ]
        .join("\n");
        let resources = r#"{
            "redirects": [{ "name": "noop.js", "aliases": [], "body": "(function(){})();", "contentType": "application/javascript" }],
            "scriptlets": [
                { "name": "shared.fn", "aliases": [], "body": "function sharedFn() {}", "dependencies": [] },
                { "name": "main-mark.js", "aliases": ["mm.js"], "body": "function mainMark() { sharedFn(); }", "dependencies": ["shared.fn"] },
                { "name": "isolated-mark.js", "aliases": [], "body": "function isolatedMark() {}", "dependencies": [], "executionWorld": "ISOLATED" },
                { "name": "trusted-log.js", "aliases": [], "body": "function trustedLog() {}", "dependencies": [], "requiresTrust": true }
            ]
        }"#;
        let engine = create_engine(&[(trusted_rules, true), (&untrusted_rules, false)], resources);
        let serialized = serialize_engine(&engine);
        let copy = deserialize_engine(&serialized, resources).unwrap();

        for (url, request_type) in [
            ("https://ads.example/a.js", "script"),
            ("https://ads.example/allowed.js", "script"),
            ("https://ads.example/important.js", "script"),
            ("https://ads.example/noop.js", "script"),
            ("https://site.example/page?utm_source=x&id=1", "document"),
            ("https://cdn.example/a.js", "script"),
        ] {
            let (expected, actual) = (
                check(&engine, url, "https://site.example/", request_type),
                check(&copy, url, "https://site.example/", request_type),
            );
            assert_eq!(expected.blocked, actual.blocked, "{url}");
            assert_eq!(expected.important, actual.important, "{url}");
            assert_eq!(expected.has_redirect, actual.has_redirect, "{url}");
            assert_eq!(take(expected.redirect_body), take(actual.redirect_body), "{url}");
            assert_eq!(
                take_string(expected.rewritten_url),
                take_string(actual.rewritten_url),
                "{url}"
            );
        }
        let request =
            adblock::request::Request::new("https://site.example/", "https://site.example/", "document", "").unwrap();
        assert_eq!(
            copy.engine.get_csp_directives(&request).as_deref(),
            Some("script-src 'none'")
        );

        for url in ["https://site.example/", "https://other.example/"] {
            let classes = ["generic-ad", "list-a", "unrelated"];
            assert_eq!(
                cosmetic_css_for_url(&engine, url, &classes, &[]),
                cosmetic_css_for_url(&copy, url, &classes, &[])
            );
            assert_eq!(document_scripts(&engine, url), document_scripts(&copy, url));
        }
        let css = cosmetic_css_for_url(&copy, "https://site.example/", &["generic-ad", "list-a"], &[]);
        for selector in [".specific-ad", ".generic-ad", ".list-a, .list-b", "[data-ad-slot]"] {
            assert!(css.contains(selector), "{selector} in {css}");
        }
        let (main, isolated, procedural) = document_scripts(&copy, "https://site.example/");
        assert!(main.contains("trustedLog") && main.contains("mainMark()"));
        assert!(isolated.contains("isolatedMark()"));
        assert!(procedural.contains(r"/^Ad\\s+\\d+$/i"), "{procedural}");
        let (main, _, _) = document_scripts(&copy, "https://other.example/");
        assert!(!main.contains("trustedLog"));
    }

    #[test]
    fn bytes_that_are_not_a_serialized_engine_make_none() {
        let serialized = serialize_engine(&engine("||ads.example^", ""));
        assert!(deserialize_engine(&serialized, "").is_some());
        assert!(deserialize_engine(b"", "").is_none());
        assert!(deserialize_engine(&serialized[..serialized.len() / 2], "").is_none());
        let mut other_magic = serialized;
        other_magic[0] ^= 1;
        assert!(deserialize_engine(&other_magic, "").is_none());
    }

    #[test]
    fn each_page_keeps_its_own_generic_hide_exceptions() {
        let engine = engine(
            "##.ad\n##.promo, div.sponsored\nexception.example#@#.ad\n@@||generichide.example^$generichide\n",
            "",
        );
        let has_generic_selectors =
            |url: &str, class: &str| has_generic_cosmetic_selectors_for_url(&engine, url, &[class], &[]);

        // More pages than the engine keeps the exceptions of, and then the same pages again.
        for _ in 0..2 {
            assert!(!has_generic_selectors("https://exception.example/", "ad"));
            assert!(has_generic_selectors("https://exception.example/", "promo"));
            assert!(!has_generic_selectors("https://generichide.example/", "ad"));
            assert!(!has_generic_selectors("https://generichide.example/", "promo"));
            for page in 1..=CACHED_GENERIC_HIDE_EXCEPTIONS {
                let url = format!("https://page-{page}.example/");
                assert!(has_generic_selectors(&url, "ad"));
                assert!(has_generic_selectors(&url, "promo"));
                assert!(!has_generic_selectors(&url, "article"));
            }
        }
    }

    #[test]
    fn procedural_filters_keep_the_arguments_of_the_lists() {
        let rules = [
            r"site.example##.a:has-text(/^Ad\s+\d+$/i)",
            r"site.example##.b:matches-attr(data-x=/^y\d/):upward(2)",
            r"site.example##.c:has(.d:has-text(x)):matches-path(/^\/(news|blog)\//)",
            r"site.example#?#.e:-abp-contains(/\(sponsored\)/)",
        ]
        .join("\n");
        let engine = create_engine(&[(&rules, false)], "");
        let (_, _, procedural) = document_scripts(&engine, "https://site.example/");
        let filters: serde_json::Value = serde_json::from_str(&procedural).unwrap();
        let arguments: Vec<_> = filters
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|filter| filter["selector"].as_array().unwrap())
            .filter(|operator| operator["type"] != "css-selector")
            .map(|operator| operator["arg"].as_str().unwrap())
            .collect();
        assert_eq!(
            arguments,
            [
                r"/^Ad\s+\d+$/i",
                r"data-x=/^y\d/",
                "2",
                r"/^\/(news|blog)\//",
                r"/\(sponsored\)/"
            ]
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
