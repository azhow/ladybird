/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/ScopeGuard.h>
#include <AK/StringBuilder.h>
#include <AK/Vector.h>
#include <LibCore/EventLoop.h>
#include <LibFetch/ContentBlockerRustFFI.h>
#include <LibFetch/Loader/ContentBlocker.h>
#include <LibURL/Parser.h>

namespace Web {

ContentBlocker& ContentBlocker::the()
{
    static ContentBlocker& blocker = create().leak_ref();
    return blocker;
}

NonnullRefPtr<ContentBlocker> ContentBlocker::create()
{
    return adopt_ref(*new ContentBlocker);
}

ContentBlocker::ContentBlocker() = default;

ContentBlocker::~ContentBlocker()
{
    ContentBlocking::FFI::rust_content_blocker_free(m_engine.load());
}

static StringView resource_type_to_adblock_request_type(ContentBlocker::ResourceType type)
{
    switch (type) {
    case ContentBlocker::ResourceType::Document:
        return "document"sv;
    case ContentBlocker::ResourceType::Font:
        return "font"sv;
    case ContentBlocker::ResourceType::Image:
        return "image"sv;
    case ContentBlocker::ResourceType::Media:
        return "media"sv;
    case ContentBlocker::ResourceType::Object:
        return "object"sv;
    case ContentBlocker::ResourceType::Other:
        return "other"sv;
    case ContentBlocker::ResourceType::Ping:
        return "ping"sv;
    case ContentBlocker::ResourceType::Script:
        return "script"sv;
    case ContentBlocker::ResourceType::Stylesheet:
        return "stylesheet"sv;
    case ContentBlocker::ResourceType::Subdocument:
        return "subdocument"sv;
    case ContentBlocker::ResourceType::WebSocket:
        return "websocket"sv;
    case ContentBlocker::ResourceType::XMLHttpRequest:
        return "xmlhttprequest"sv;
    }
    VERIFY_NOT_REACHED();
}

static ByteString serialized_url(URL::URL const& url)
{
    return url.serialize().to_byte_string();
}

static constexpr auto local_file_matching_prefix = "http://local-file.invalid/"sv;

static ByteString serialized_url_for_matching(URL::URL const& url)
{
    if (url.scheme() == "file"sv)
        return ByteString::formatted("{}{}", local_file_matching_prefix, serialized_url(url));
    return serialized_url(url);
}

static ByteString take_rust_byte_string(ContentBlocking::FFI::ContentBlockerString rust_string)
{
    if (!rust_string.data)
        return {};

    ScopeGuard free_string = [&] {
        ContentBlocking::FFI::rust_content_blocker_free_string(rust_string.data, rust_string.length);
    };
    return ByteString { ReadonlyBytes { rust_string.data, rust_string.length } };
}

static ByteBuffer take_rust_bytes(ContentBlocking::FFI::ContentBlockerString rust_string)
{
    if (!rust_string.data)
        return {};

    ScopeGuard free_string = [&] {
        ContentBlocking::FFI::rust_content_blocker_free_string(rust_string.data, rust_string.length);
    };
    return MUST(ByteBuffer::copy(rust_string.data, rust_string.length));
}

static Utf16String take_rust_utf16_string(ContentBlocking::FFI::ContentBlockerString rust_string)
{
    if (!rust_string.data)
        return {};

    ArmedScopeGuard free_string = [&] {
        ContentBlocking::FFI::rust_content_blocker_free_string(rust_string.data, rust_string.length);
    };

    auto maybe_string = Utf16String::try_from_utf8({ reinterpret_cast<char const*>(rust_string.data), rust_string.length });
    if (maybe_string.is_error())
        return {};
    return maybe_string.release_value();
}

static ErrorOr<String> join_lines(ReadonlySpan<Utf16FlyString> lines)
{
    StringBuilder builder;
    for (auto const& line : lines) {
        builder.append(TRY(line.view().to_utf8()));
        builder.append('\n');
    }
    return builder.to_string();
}

static bool line_looks_like_supported_cosmetic_rule(StringView line)
{
    auto trimmed_line = line.trim_whitespace();
    if (trimmed_line.is_empty() || trimmed_line.starts_with('!') || trimmed_line.starts_with('['))
        return false;

    auto sharp_index = trimmed_line.find('#');
    if (!sharp_index.has_value())
        return false;

    auto after_sharp_index = *sharp_index + 1;
    if (after_sharp_index >= trimmed_line.length())
        return false;

    auto second_sharp_index = trimmed_line.find('#', after_sharp_index);
    if (!second_sharp_index.has_value())
        return false;

    auto between_sharps = trimmed_line.substring_view(after_sharp_index, *second_sharp_index - after_sharp_index);
    if (between_sharps.starts_with('@')) {
        if (*sharp_index == 0)
            return false;
        between_sharps = between_sharps.substring_view(1);
    }
    if (between_sharps.starts_with('?'))
        between_sharps = between_sharps.substring_view(1);

    return between_sharps.is_empty();
}

static bool rules_contain_cosmetic_rules(ReadonlyBytes rules_bytes)
{
    bool has_cosmetic_rules = false;
    StringView { rules_bytes }.for_each_split_view('\n', SplitBehavior::Nothing, [&](StringView line) {
        if (line_looks_like_supported_cosmetic_rule(line))
            has_cosmetic_rules = true;
    });
    return has_cosmetic_rules;
}

ErrorOr<void> ContentBlocker::set_patterns(ReadonlySpan<String> patterns)
{
    StringBuilder builder;
    for (auto const& pattern : patterns) {
        if (pattern.is_empty())
            continue;
        builder.append(pattern);
        builder.append('\n');
    }

    auto patterns_string = TRY(builder.to_string());
    FilterList list { .rules = patterns_string.bytes_as_string_view().bytes() };
    return set_rules({ &list, 1 });
}

ErrorOr<void> ContentBlocker::set_rules(ReadonlySpan<FilterList> lists, ReadonlyBytes resources)
{
    // OPTIMIZATION: Building an engine costs the same tokenizing and flatbuffer work whether or not there are any
    //               rules to put in it, and every caller already treats a missing engine as "nothing is blocked".
    //               Drop the engine instead of rebuilding an empty one.
    if (all_of(lists, [](auto const& list) { return list.rules.is_empty(); })) {
        MutexLocker locker(m_mutex);
        ContentBlocking::FFI::rust_content_blocker_free(m_engine.exchange(nullptr));
        m_has_cosmetic_rules = false;
        return {};
    }

    Vector<ContentBlocking::FFI::ContentBlockerFilterList> ffi_lists;
    TRY(ffi_lists.try_ensure_capacity(lists.size()));
    bool has_cosmetic_rules = false;
    for (auto const& list : lists) {
        ffi_lists.unchecked_append({ .rules = list.rules, .trusted = list.trust == FilterListTrust::Trusted });
        if (!has_cosmetic_rules)
            has_cosmetic_rules = rules_contain_cosmetic_rules(list.rules);
    }

    auto* engine = ContentBlocking::FFI::rust_content_blocker_create(ffi_lists.span(), resources);
    if (!engine)
        return Error::from_string_literal("Failed to create content blocker");

    MutexLocker locker(m_mutex);
    ContentBlocking::FFI::rust_content_blocker_free(m_engine.exchange(engine));
    m_has_cosmetic_rules = has_cosmetic_rules;
    return {};
}

// NB: The bytes of a serialized engine are whether it has cosmetic rules, then the bytes that Rust gives.
ErrorOr<ByteBuffer> ContentBlocker::serialize() const
{
    MutexLocker locker(m_mutex);
    auto* engine = m_engine.load();
    if (!engine)
        return ByteBuffer {};

    auto rust_bytes = ContentBlocking::FFI::rust_content_blocker_serialize(engine);
    ScopeGuard free_bytes = [&] {
        if (rust_bytes.data)
            ContentBlocking::FFI::rust_content_blocker_free_string(rust_bytes.data, rust_bytes.length);
    };
    auto bytes = TRY(ByteBuffer::create_uninitialized(1 + rust_bytes.length));
    bytes[0] = has_cosmetic_rules() ? 1 : 0;
    if (rust_bytes.length > 0)
        bytes.overwrite(1, rust_bytes.data, rust_bytes.length);
    return bytes;
}

ErrorOr<void> ContentBlocker::set_serialized_rules(ReadonlyBytes serialized, ReadonlyBytes resources)
{
    if (serialized.is_empty()) {
        MutexLocker locker(m_mutex);
        ContentBlocking::FFI::rust_content_blocker_free(m_engine.exchange(nullptr));
        m_has_cosmetic_rules = false;
        return {};
    }

    auto* engine = ContentBlocking::FFI::rust_content_blocker_create_from_serialized(serialized.slice(1), resources);
    if (!engine)
        return Error::from_string_literal("Not the bytes of a serialized content blocker");

    MutexLocker locker(m_mutex);
    ContentBlocking::FFI::rust_content_blocker_free(m_engine.exchange(engine));
    m_has_cosmetic_rules = serialized[0] != 0;
    return {};
}

bool ContentBlocker::resources_are_valid(ReadonlyBytes resources)
{
    return ContentBlocking::FFI::rust_content_blocker_resources_are_valid(resources);
}

ContentBlocker::NetworkVerdict ContentBlocker::check_request(URL::URL const& url, URL::URL const& source_url, Optional<Fetch::Infrastructure::Request::Destination> const& destination, Optional<Fetch::Infrastructure::Request::InitiatorType> const& initiator_type, Fetch::Infrastructure::Request::Mode mode) const
{
    return check_request(url, source_url_for_matching(source_url), resource_type_from_fetch_metadata(destination, initiator_type, mode));
}

// The URL that a rewritten URL for matching names.
static Optional<URL::URL> url_from_rewritten_url_for_matching(URL::URL const& url, StringView rewritten_url)
{
    if (url.scheme() == "file"sv) {
        if (!rewritten_url.starts_with(local_file_matching_prefix))
            return {};
        rewritten_url = rewritten_url.substring_view(local_file_matching_prefix.length());
    }
    return URL::Parser::basic_parse(rewritten_url);
}

ContentBlocker::NetworkVerdict ContentBlocker::check_request(URL::URL const& url, URL::URL const& source_url, ResourceType resource_type) const
{
    if (!has_rules())
        return {};

    if (url.scheme() == "data"sv)
        return {};

    auto url_string = serialized_url_for_matching(url);
    auto normalized_source_url = source_url_for_matching(source_url);
    auto source_url_string = serialized_url_for_matching(normalized_source_url);
    auto request_type = resource_type_to_adblock_request_type(resource_type);

    ContentBlocking::FFI::ContentBlockerNetworkVerdict ffi_verdict;
    ByteString content_security_policy;
    {
        MutexLocker locker(m_mutex);
        auto* engine = m_engine.load();
        if (!engine)
            return {};
        ffi_verdict = ContentBlocking::FFI::rust_content_blocker_check_request(engine, url_string.bytes(), source_url_string.bytes(), request_type.bytes());
        if (!ffi_verdict.blocked && ffi_verdict.rewritten_url.data == nullptr && (resource_type == ResourceType::Document || resource_type == ResourceType::Subdocument))
            content_security_policy = take_rust_byte_string(ContentBlocking::FFI::rust_content_blocker_csp_directives(engine, url_string.bytes(), source_url_string.bytes(), request_type.bytes()));
    }

    auto redirect_content_type = take_rust_byte_string(ffi_verdict.redirect_content_type);
    auto redirect_body = take_rust_bytes(ffi_verdict.redirect_body);
    auto rewritten_url = take_rust_byte_string(ffi_verdict.rewritten_url);

    NetworkVerdict verdict;
    verdict.important = ffi_verdict.important;

    if (ffi_verdict.blocked && ffi_verdict.has_redirect) {
        verdict.decision = Fetch::Engine::ProvideResponse {
            .response = {
                .status = 200,
                .reason = "OK"sv,
                .headers = Vector<HTTP::Header> { { "Content-Type"sv, move(redirect_content_type) } },
                .set_cookie_values = {},
            },
            .body = move(redirect_body),
        };
    } else if (ffi_verdict.blocked) {
        verdict.decision = Fetch::Engine::FailFetch {};
    } else if (!rewritten_url.is_empty()) {
        if (auto new_url = url_from_rewritten_url_for_matching(url, rewritten_url); new_url.has_value() && *new_url != url)
            verdict.decision = Fetch::Engine::ModifyRequest { .url = new_url.release_value(), .method = {}, .headers = {}, .cookie = {}, .body = {} };
    } else if (!content_security_policy.is_empty()) {
        verdict.content_security_policy = move(content_security_policy);
    }

    return verdict;
}

ContentBlocker::DocumentScripts ContentBlocker::document_scripts_for_url(URL::URL const& url) const
{
    // NB: The rules that a document runs scripts for are cosmetic rules.
    if (!has_cosmetic_rules())
        return {};

    auto url_string = serialized_url_for_matching(url);

    ContentBlocking::FFI::ContentBlockerDocumentScripts ffi_scripts;
    {
        MutexLocker locker(m_mutex);
        auto* engine = m_engine.load();
        if (!engine)
            return {};
        ffi_scripts = ContentBlocking::FFI::rust_content_blocker_document_scripts(engine, url_string.bytes());
    }

    // NB: Rust strings are UTF-8.
    auto take_string = [](ContentBlocking::FFI::ContentBlockerString rust_string) {
        return MUST(String::from_byte_string(take_rust_byte_string(rust_string)));
    };
    return {
        .main_world_scriptlets = take_string(ffi_scripts.main_world_scriptlets),
        .isolated_world_scriptlets = take_string(ffi_scripts.isolated_world_scriptlets),
        .procedural_filters = take_string(ffi_scripts.procedural_filters),
    };
}

Utf16String ContentBlocker::cosmetic_style_sheet_for_url(URL::URL const& url) const
{
    return cosmetic_style_sheet_for_url(url, {}, {});
}

Utf16String ContentBlocker::cosmetic_style_sheet_for_url(URL::URL const& url, ReadonlySpan<Utf16FlyString> classes, ReadonlySpan<Utf16FlyString> ids) const
{
    if (!has_cosmetic_rules())
        return {};

    auto url_string = serialized_url(url);
    auto classes_string = join_lines(classes);
    if (classes_string.is_error())
        return {};

    auto ids_string = join_lines(ids);
    if (ids_string.is_error())
        return {};

    auto classes_bytes = classes_string.value().bytes_as_string_view();
    auto ids_bytes = ids_string.value().bytes_as_string_view();

    MutexLocker locker(m_mutex);
    auto* engine = m_engine.load();
    if (!engine)
        return {};
    return take_rust_utf16_string(ContentBlocking::FFI::rust_content_blocker_cosmetic_css(
        engine,
        url_string.bytes(),
        classes_bytes.bytes(),
        ids_bytes.bytes()));
}

bool ContentBlocker::has_generic_cosmetic_selectors_for_url(URL::URL const& url, ReadonlySpan<Utf16FlyString> classes, ReadonlySpan<Utf16FlyString> ids) const
{
    if (!has_cosmetic_rules())
        return false;

    auto url_string = serialized_url(url);
    auto classes_string = join_lines(classes);
    if (classes_string.is_error())
        return false;

    auto ids_string = join_lines(ids);
    if (ids_string.is_error())
        return false;

    auto classes_bytes = classes_string.value().bytes_as_string_view();
    auto ids_bytes = ids_string.value().bytes_as_string_view();

    MutexLocker locker(m_mutex);
    auto* engine = m_engine.load();
    if (!engine)
        return false;
    return ContentBlocking::FFI::rust_content_blocker_has_generic_cosmetic_selectors(
        engine,
        url_string.bytes(),
        classes_bytes.bytes(),
        ids_bytes.bytes());
}

ContentBlocker::ResourceType ContentBlocker::resource_type_from_fetch_metadata(Optional<Fetch::Infrastructure::Request::Destination> const& destination, Optional<Fetch::Infrastructure::Request::InitiatorType> const& initiator_type, Fetch::Infrastructure::Request::Mode mode)
{
    using Fetch::Infrastructure::Request;

    if (mode == Request::Mode::WebSocket)
        return ResourceType::WebSocket;

    if (destination.has_value()) {
        switch (*destination) {
        case Request::Destination::Audio:
        case Request::Destination::Track:
        case Request::Destination::Video:
            return ResourceType::Media;
        case Request::Destination::Document:
            return ResourceType::Document;
        case Request::Destination::Embed:
        case Request::Destination::Object:
            return ResourceType::Object;
        case Request::Destination::Font:
            return ResourceType::Font;
        case Request::Destination::Frame:
        case Request::Destination::IFrame:
            return ResourceType::Subdocument;
        case Request::Destination::Image:
            return ResourceType::Image;
        case Request::Destination::AudioWorklet:
        case Request::Destination::PaintWorklet:
        case Request::Destination::Script:
        case Request::Destination::ServiceWorker:
        case Request::Destination::SharedWorker:
        case Request::Destination::Worker:
            return ResourceType::Script;
        case Request::Destination::Style:
            return ResourceType::Stylesheet;
        case Request::Destination::Text:
            return ResourceType::Other;
        case Request::Destination::JSON:
        case Request::Destination::Manifest:
        case Request::Destination::Report:
        case Request::Destination::WebIdentity:
        case Request::Destination::XSLT:
            return ResourceType::Other;
        }
        VERIFY_NOT_REACHED();
    }

    if (initiator_type.has_value()) {
        switch (*initiator_type) {
        case Request::InitiatorType::Audio:
        case Request::InitiatorType::Video:
        case Request::InitiatorType::Track:
            return ResourceType::Media;
        case Request::InitiatorType::Beacon:
        case Request::InitiatorType::Ping:
            return ResourceType::Ping;
        case Request::InitiatorType::Embed:
        case Request::InitiatorType::Object:
            return ResourceType::Object;
        case Request::InitiatorType::Fetch:
        case Request::InitiatorType::XMLHttpRequest:
            return ResourceType::XMLHttpRequest;
        case Request::InitiatorType::Font:
            return ResourceType::Font;
        case Request::InitiatorType::Frame:
        case Request::InitiatorType::IFrame:
            return ResourceType::Subdocument;
        case Request::InitiatorType::Image:
        case Request::InitiatorType::IMG:
            return ResourceType::Image;
        case Request::InitiatorType::Script:
            return ResourceType::Script;
        case Request::InitiatorType::CSS:
            return ResourceType::Stylesheet;
        case Request::InitiatorType::EarlyHint:
        case Request::InitiatorType::Body:
        case Request::InitiatorType::Input:
        case Request::InitiatorType::Link:
        case Request::InitiatorType::Other:
            return ResourceType::Other;
        }
        VERIFY_NOT_REACHED();
    }

    return ResourceType::Other;
}

URL::URL ContentBlocker::source_url_for_matching(URL::URL const& source_url)
{
    if (source_url.scheme() != "blob"sv)
        return source_url;

    auto parsed_url = URL::Parser::basic_parse(source_url.serialize_path());
    if (!parsed_url.has_value())
        return source_url;

    return parsed_url.release_value();
}

// The response that a load answers a request with in place of loading it.
struct ResponseInPlaceOfRequest {
    u32 status { 200 };
    String reason_phrase;
    NonnullRefPtr<HTTP::HeaderList> headers;
    ByteBuffer body;
};

static ResponseInPlaceOfRequest response_in_place_of_request(Fetch::Engine::NetworkDecision decision, Fetch::Engine::NetworkLoadRequest const& request)
{
    auto headers = HTTP::HeaderList::create();
    // NB: The response is the content blocker's answer for its rules at the time, which no cache may answer with later.
    headers->set({ "Cache-Control"sv, "no-store"sv });

    // AD-HOC: Like the answers of the request interception of other engines, the response passes the CORS check of the
    //         request that it answers, which reads the response it replaces as the server would have answered it.
    if (auto origin = request.headers().get("Origin"sv); origin.has_value()) {
        headers->set({ "Access-Control-Allow-Origin"sv, *origin });
        headers->set({ "Access-Control-Allow-Credentials"sv, "true"sv });
    }

    if (auto* modified_request = decision.get_pointer<Fetch::Engine::ModifyRequest>()) {
        VERIFY(modified_request->url.has_value());
        headers->set({ "Location"sv, modified_request->url->serialize().to_byte_string() });
        return { .status = 307, .reason_phrase = "Internal Redirect"_string, .headers = move(headers), .body = {} };
    }

    auto& provided_response = decision.get<Fetch::Engine::ProvideResponse>();
    for (auto& header : provided_response.response.headers.value_or({}))
        headers->set(move(header));
    return {
        .status = provided_response.response.status.value_or(200),
        .reason_phrase = MUST(String::from_byte_string(provided_response.response.reason.value_or("OK"sv))),
        .headers = move(headers),
        .body = provided_response.body.value_or({}),
    };
}

bool answer_load_in_place_of_request(Fetch::Engine::NetworkDecision decision, Fetch::Engine::NetworkLoadRequest const& request, Fetch::Engine::NetworkLoader::OnHeadersReceived& on_headers_received, Fetch::Engine::NetworkLoader::OnDataReceived& on_data_received, Fetch::Engine::NetworkLoader::OnComplete& on_complete)
{
    if (decision.has<Fetch::Engine::ContinueFetch>())
        return false;

    if (decision.has<Fetch::Engine::FailFetch>()) {
        Core::deferred_invoke([on_complete = move(on_complete)] {
            on_complete(false, {}, "Request was blocked"sv, {});
        });
        return true;
    }

    auto response = response_in_place_of_request(move(decision), request);
    Core::deferred_invoke([response = move(response), on_headers_received = move(on_headers_received), on_data_received = move(on_data_received), on_complete = move(on_complete)] {
        on_headers_received(nullptr, *response.headers, response.status, response.reason_phrase, Requests::CacheState::NotCached);
        if (!response.body.is_empty())
            on_data_received(nullptr, Requests::ResponseData::from_bytes(response.body));
        on_complete(true, {}, {}, {});
    });
    return true;
}

Fetch::Engine::NetworkLoader::OnHeadersReceived adding_content_security_policy(Fetch::Engine::NetworkLoader::OnHeadersReceived on_headers_received, ByteString policy)
{
    return [on_headers_received = move(on_headers_received), policy = move(policy)](Fetch::Engine::NetworkTransportHandle* network_transport, HTTP::HeaderList const& response_headers, Optional<u32> status_code, Optional<String> const& reason_phrase, Requests::CacheState cache_state) {
        auto headers = HTTP::HeaderList::create(response_headers.headers());
        // NB: A response may carry several policies, and a resource must satisfy each of them.
        headers->append({ "Content-Security-Policy"sv, policy });
        on_headers_received(network_transport, *headers, move(status_code), reason_phrase, cache_state);
    };
}

}
