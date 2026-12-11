/*
 * Copyright (c) 2021, Andreas Kling <andreas@ladybird.org>
 * Copyright (c) 2025, Tim Ledbetter <tim.ledbetter@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <AK/AtomicRefCounted.h>
#include <AK/ByteString.h>
#include <AK/Error.h>
#include <AK/Noncopyable.h>
#include <AK/String.h>
#include <AK/Utf16FlyString.h>
#include <AK/Utf16String.h>
#include <AK/kmalloc.h>
#include <LibFetch/Export.h>
#include <LibFetch/Fetch/Engine/NetworkLoader.h>
#include <LibFetch/Fetch/Infrastructure/HTTP/Requests.h>
#include <LibURL/URL.h>
#include <LibWebCommon/Fetch/Engine/NetworkInterception.h>

namespace Web {

class FETCH_API ContentBlocker : public AtomicRefCounted<ContentBlocker> {
    AK_MAKE_NONCOPYABLE(ContentBlocker);
    AK_MAKE_NONMOVABLE(ContentBlocker);

public:
    AK_ALLOC_WITH_KMALLOC;

    // Whether a list may use the resources that only trusted lists may use, such as uBlock Origin's trusted scriptlets.
    enum class FilterListTrust : u8 {
        Untrusted,
        Trusted,
    };

    struct FilterList {
        ReadonlyBytes rules;
        FilterListTrust trust { FilterListTrust::Untrusted };
    };

    // What the content blocker decides for a request: it continues, fails, loads the neutered resource that a
    // `$redirect` rule names in place of the real one (a provided response), or loads from the URL that `$removeparam`
    // rules leave (a modified request).
    struct NetworkVerdict {
        Fetch::Engine::NetworkDecision decision { Fetch::Engine::ContinueFetch {} };
        // Whether an `$important` rule decided it, which no exception undoes.
        bool important { false };
        // What `$csp` rules add to the `Content-Security-Policy` of the response of a document or subdocument request
        // that continues.
        Optional<ByteString> content_security_policy;
    };

    // What the content blocker runs in a document: the scripts of the scriptlets that `+js(...)` rules inject, for the
    // page's own world and for an isolated world whose globals the page's scripts cannot reach, and the procedural
    // cosmetic filters that CSS cannot express, as a JSON array. Each is empty where there is nothing to run.
    struct DocumentScripts {
        String main_world_scriptlets;
        String isolated_world_scriptlets;
        String procedural_filters;

        bool is_empty() const { return main_world_scriptlets.is_empty() && isolated_world_scriptlets.is_empty() && procedural_filters.is_empty(); }
    };

    enum class ResourceType : u8 {
        Document,
        Font,
        Image,
        Media,
        Object,
        Other,
        Ping,
        Script,
        Stylesheet,
        Subdocument,
        WebSocket,
        XMLHttpRequest,
    };

    static ContentBlocker& the();
    static NonnullRefPtr<ContentBlocker> create();
    ~ContentBlocker();

    bool has_rules() const { return m_engine.load(AK::MemoryOrder::memory_order_relaxed) != nullptr; }
    bool has_cosmetic_rules() const { return m_has_cosmetic_rules.load(AK::MemoryOrder::memory_order_relaxed); }

    NetworkVerdict check_request(URL::URL const&, URL::URL const& source_url, ResourceType) const;
    NetworkVerdict check_request(URL::URL const&, URL::URL const& source_url, Optional<Fetch::Infrastructure::Request::Destination> const&, Optional<Fetch::Infrastructure::Request::InitiatorType> const&, Fetch::Infrastructure::Request::Mode) const;

    // Builds an engine from the rules of the lists and the `$redirect` and scriptlet resources that `resources`
    // describes, either as adblock-rust's list of resources or as uBlock Origin's resources that Ghostery publishes.
    // Resources that do not parse leave the engine without any, so a `$redirect` rule blocks instead.
    ErrorOr<void> set_rules(ReadonlySpan<FilterList>, ReadonlyBytes resources = {});
    // The rules of one untrusted list, one per pattern.
    ErrorOr<void> set_patterns(ReadonlySpan<String>);

    // The engine as bytes from which `set_serialized_rules` makes the same engine, which are empty where there are no
    // rules. Building an engine of uBlock Origin's default lists costs hundreds of milliseconds and making one of these
    // bytes a few, so a process that built an engine gives these to the others.
    ErrorOr<ByteBuffer> serialize() const;
    // Makes the engine that `serialize` gave the bytes of, with the resources that `resources` describes.
    ErrorOr<void> set_serialized_rules(ReadonlyBytes, ReadonlyBytes resources = {});
    static bool resources_are_valid(ReadonlyBytes);

    // What the content blocker runs in a document at the URL, which a document whose URL is about:blank or about:srcdoc
    // gives as the URL of the document that created it.
    DocumentScripts document_scripts_for_url(URL::URL const&) const;

    Utf16String cosmetic_style_sheet_for_url(URL::URL const&) const;
    Utf16String cosmetic_style_sheet_for_url(URL::URL const&, ReadonlySpan<Utf16FlyString> classes, ReadonlySpan<Utf16FlyString> ids) const;
    bool has_generic_cosmetic_selectors_for_url(URL::URL const&, ReadonlySpan<Utf16FlyString> classes, ReadonlySpan<Utf16FlyString> ids) const;

    static ResourceType resource_type_from_fetch_metadata(Optional<Fetch::Infrastructure::Request::Destination> const&, Optional<Fetch::Infrastructure::Request::InitiatorType> const&, Fetch::Infrastructure::Request::Mode);
    static URL::URL source_url_for_matching(URL::URL const&);

private:
    ContentBlocker();

    // Agents on any thread ask, and the engine is not one that several threads can use at once. The atomics let a check
    // for no rules at all skip the lock.
    mutable Mutex m_mutex;
    Atomic<bool> m_has_cosmetic_rules { false };
    Atomic<void*> m_engine { nullptr };
};

// Answers a load with what the content blocker decided in place of loading the request, once the event loop next turns,
// unless it decided the request continues. Returns whether it answered. A modified request is answered with a redirect
// to its new URL, as a server that redirects it would, so that a navigation shows the URL it loads.
FETCH_API bool answer_load_in_place_of_request(Fetch::Engine::NetworkDecision, Fetch::Engine::NetworkLoadRequest const&, Fetch::Engine::NetworkLoader::OnHeadersReceived&, Fetch::Engine::NetworkLoader::OnDataReceived&, Fetch::Engine::NetworkLoader::OnComplete&);

// Adds the policy to the `Content-Security-Policy` of the response whose headers the callback receives.
FETCH_API Fetch::Engine::NetworkLoader::OnHeadersReceived adding_content_security_policy(Fetch::Engine::NetworkLoader::OnHeadersReceived, ByteString policy);

}
