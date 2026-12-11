/*
 * Copyright (c) 2025, Tim Ledbetter <tim.ledbetter@ladybird.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/Array.h>
#include <LibFetch/Loader/ContentBlocker.h>
#include <LibTest/TestCase.h>
#include <LibURL/Parser.h>
#include <LibURL/URL.h>

namespace Web {

static ContentBlocker& make_blocker(Vector<String> rules)
{
    auto& blocker = ContentBlocker::the();
    MUST(blocker.set_patterns(rules));
    return blocker;
}

static URL::URL url(StringView string)
{
    auto result = URL::Parser::basic_parse(string);
    EXPECT(result.has_value());
    return result.release_value();
}

static ErrorOr<void> set_rules(ContentBlocker& blocker, StringView rules, StringView resources = {}, ContentBlocker::FilterListTrust trust = ContentBlocker::FilterListTrust::Untrusted)
{
    ContentBlocker::FilterList list { .rules = rules.bytes(), .trust = trust };
    return blocker.set_rules({ &list, 1 }, resources.bytes());
}

static bool is_blocked(ContentBlocker const& blocker, URL::URL const& url, URL::URL const& source_url, ContentBlocker::ResourceType resource_type)
{
    return blocker.check_request(url, source_url, resource_type).decision.has<Fetch::Engine::FailFetch>();
}

static bool is_blocked(ContentBlocker const& blocker, URL::URL const& url)
{
    return is_blocked(blocker, url, url, ContentBlocker::ResourceType::Other);
}

static bool is_blocked(ContentBlocker const& blocker, URL::URL const& url, URL::URL const& source_url, Optional<Fetch::Infrastructure::Request::Destination> const& destination, Optional<Fetch::Infrastructure::Request::InitiatorType> const& initiator_type, Fetch::Infrastructure::Request::Mode mode)
{
    return blocker.check_request(url, source_url, destination, initiator_type, mode).decision.has<Fetch::Engine::FailFetch>();
}

TEST_CASE(empty_pattern_list)
{
    auto& blocker = make_blocker({});

    EXPECT(!is_blocked(blocker, url("https://anything.com"sv)));
    EXPECT(!is_blocked(blocker, url("data:text/plain,hi"sv)));
}

TEST_CASE(basic_blocking)
{
    Vector<String> rules = {
        "||ads.example.com^"_string,
        "/banner.js"_string,
    };

    auto& blocker = make_blocker(move(rules));
    auto source_url = url("https://example.com/"sv);

    EXPECT(is_blocked(blocker, url("https://ads.example.com/script.js"sv), source_url, ContentBlocker::ResourceType::Script));
    EXPECT(is_blocked(blocker, url("https://static.example.com/banner.js"sv), source_url, ContentBlocker::ResourceType::Script));
    EXPECT(!is_blocked(blocker, url("https://example.com/page.html"sv), source_url, ContentBlocker::ResourceType::Document));
}

TEST_CASE(data_urls_exempt)
{
    Vector<String> rules = {
        { "data:"_string },
        { "||evil.com^"_string }
    };

    auto& blocker = make_blocker(move(rules));
    auto source_url = url("https://example.com/"sv);

    EXPECT(!is_blocked(blocker, url("data:text/plain,hello"sv)));
    EXPECT(!is_blocked(blocker, url("data:image/png;base64,abc123"sv)));
    EXPECT(is_blocked(blocker, url("https://evil.com/script.js"sv), source_url, ContentBlocker::ResourceType::Script));
}

TEST_CASE(invalid_filter_bytes_keep_previous_rules)
{
    Vector<String> rules = {
        { "||ads.example.com^"_string },
    };

    auto& blocker = make_blocker(move(rules));
    auto source_url = url("https://example.com/"sv);

    EXPECT(is_blocked(blocker, url("https://ads.example.com/script.js"sv), source_url, ContentBlocker::ResourceType::Script));

    Array<u8, 1> invalid_utf8 { 0xff };
    ContentBlocker::FilterList invalid_list { .rules = invalid_utf8.span() };
    auto result = blocker.set_rules({ &invalid_list, 1 });
    EXPECT(result.is_error());

    EXPECT(is_blocked(blocker, url("https://ads.example.com/script.js"sv), source_url, ContentBlocker::ResourceType::Script));
}

TEST_CASE(empty_rules_clear_previous_rules)
{
    Vector<String> rules = {
        { "||ads.example.com^"_string },
    };

    auto& blocker = make_blocker(move(rules));
    auto source_url = url("https://example.com/"sv);

    EXPECT(blocker.has_rules());
    EXPECT(is_blocked(blocker, url("https://ads.example.com/script.js"sv), source_url, ContentBlocker::ResourceType::Script));

    MUST(blocker.set_rules({}));

    EXPECT(!blocker.has_rules());
    EXPECT(!is_blocked(blocker, url("https://ads.example.com/script.js"sv), source_url, ContentBlocker::ResourceType::Script));
}

TEST_CASE(fetch_metadata_maps_to_resource_type)
{
    using Request = Fetch::Infrastructure::Request;
    using ResourceType = ContentBlocker::ResourceType;

    auto resource_type = [](Optional<Request::Destination> destination, Optional<Request::InitiatorType> initiator_type, Request::Mode mode = Request::Mode::NoCORS) {
        return ContentBlocker::resource_type_from_fetch_metadata(destination, initiator_type, mode);
    };

    EXPECT(resource_type(Request::Destination::Document, {}) == ResourceType::Document);
    EXPECT(resource_type(Request::Destination::Font, Request::InitiatorType::CSS) == ResourceType::Font);
    EXPECT(resource_type(Request::Destination::Image, Request::InitiatorType::CSS) == ResourceType::Image);
    EXPECT(resource_type(Request::Destination::Style, {}) == ResourceType::Stylesheet);
    EXPECT(resource_type(Request::Destination::IFrame, {}) == ResourceType::Subdocument);
    EXPECT(resource_type({}, Request::InitiatorType::Fetch) == ResourceType::XMLHttpRequest);
    EXPECT(resource_type({}, Request::InitiatorType::Ping) == ResourceType::Ping);
    EXPECT(resource_type({}, {}, Request::Mode::WebSocket) == ResourceType::WebSocket);
}

TEST_CASE(resource_type_options)
{
    using Request = Fetch::Infrastructure::Request;

    Vector<String> rules = {
        { "||example.com/ad^$image"_string },
        { "||example.com/font^$font"_string },
        { "||example.com/document^$document"_string },
        { "||example.com/fetch^$xmlhttprequest"_string },
    };

    auto& blocker = make_blocker(move(rules));
    auto source_url = url("https://example.com/"sv);

    EXPECT(is_blocked(blocker, url("https://example.com/ad"sv), source_url, ContentBlocker::ResourceType::Image));
    EXPECT(!is_blocked(blocker, url("https://example.com/ad"sv), source_url, ContentBlocker::ResourceType::Script));
    EXPECT(is_blocked(blocker,
        url("https://example.com/ad"sv),
        source_url,
        Request::Destination::Image,
        Request::InitiatorType::CSS,
        Request::Mode::NoCORS));
    EXPECT(is_blocked(blocker,
        url("https://example.com/font"sv),
        source_url,
        Request::Destination::Font,
        Request::InitiatorType::CSS,
        Request::Mode::NoCORS));
    EXPECT(is_blocked(blocker,
        url("https://example.com/document"sv),
        source_url,
        Request::Destination::Document,
        Optional<Request::InitiatorType> {},
        Request::Mode::Navigate));
    EXPECT(is_blocked(blocker,
        url("https://example.com/fetch"sv),
        source_url,
        Optional<Request::Destination> {},
        Request::InitiatorType::Fetch,
        Request::Mode::CORS));
}

TEST_CASE(file_scheme_fallback)
{
    Vector<String> rules = {
        { "secret"_string },
    };

    auto& blocker = make_blocker(move(rules));

    EXPECT(is_blocked(blocker, url("file:///home/user/secret.txt"sv)));
    EXPECT(!is_blocked(blocker, url("file:///home/user/public.txt"sv)));
}

TEST_CASE(third_party_option)
{
    Vector<String> rules = {
        { "||tracker.example^$third-party"_string },
    };

    auto& blocker = make_blocker(move(rules));

    EXPECT(is_blocked(blocker, url("https://tracker.example/pixel.gif"sv), url("https://site.example/"sv), ContentBlocker::ResourceType::Image));
    EXPECT(!is_blocked(blocker, url("https://tracker.example/pixel.gif"sv), url("https://www.tracker.example/"sv), ContentBlocker::ResourceType::Image));
}

TEST_CASE(blob_source_url_uses_embedded_url)
{
    Vector<String> rules = {
        { "||tracker.example/third-party.gif$third-party"_string },
        { "||tracker.example/first-party.gif$first-party"_string },
        { "||ads.example/domain.js$domain=www.tracker.example"_string },
    };

    auto& blocker = make_blocker(move(rules));
    auto same_site_blob_source = url("blob:https://www.tracker.example/4dd3d7ea-8bd7-4fe0-a121-79c18e2be4b2"sv);
    auto cross_site_blob_source = url("blob:https://site.example/4dd3d7ea-8bd7-4fe0-a121-79c18e2be4b2"sv);

    EXPECT(!is_blocked(blocker, url("https://tracker.example/third-party.gif"sv), same_site_blob_source, ContentBlocker::ResourceType::Image));
    EXPECT(is_blocked(blocker, url("https://tracker.example/first-party.gif"sv), same_site_blob_source, ContentBlocker::ResourceType::Image));
    EXPECT(is_blocked(blocker, url("https://tracker.example/third-party.gif"sv), cross_site_blob_source, ContentBlocker::ResourceType::Image));
    EXPECT(!is_blocked(blocker, url("https://tracker.example/first-party.gif"sv), cross_site_blob_source, ContentBlocker::ResourceType::Image));
    EXPECT(is_blocked(blocker, url("https://ads.example/domain.js"sv), same_site_blob_source, ContentBlocker::ResourceType::Script));
    EXPECT(!is_blocked(blocker, url("https://ads.example/domain.js"sv), cross_site_blob_source, ContentBlocker::ResourceType::Script));
}

TEST_CASE(document_navigation_is_first_party_to_itself)
{
    Vector<String> rules = {
        { "||localhost^$third-party,document"_string },
    };

    auto& blocker = make_blocker(move(rules));
    auto target_url = url("http://localhost:1234/content-blocker-target"sv);

    EXPECT(is_blocked(blocker, target_url, url("https://source.example/"sv), ContentBlocker::ResourceType::Document));
    EXPECT(!is_blocked(blocker, target_url, target_url, ContentBlocker::ResourceType::Document));
}

TEST_CASE(exception_rules)
{
    Vector<String> rules = {
        { "||ads.example.com^"_string },
        { "@@||ads.example.com/allowed.js"_string },
    };

    auto& blocker = make_blocker(move(rules));
    auto source_url = url("https://example.com/"sv);

    EXPECT(is_blocked(blocker, url("https://ads.example.com/blocked.js"sv), source_url, ContentBlocker::ResourceType::Script));
    EXPECT(!is_blocked(blocker, url("https://ads.example.com/allowed.js"sv), source_url, ContentBlocker::ResourceType::Script));
}

TEST_CASE(cosmetic_style_sheet)
{
    Vector<String> rules = {
        { "example.com##.ad-banner"_string },
        { "example.com###sponsor"_string },
        { "example.com##.styled-sponsor:style(visibility: hidden)"_string },
        { "##.generic-ad"_string },
        { "###generic-sponsor"_string },
    };

    auto& blocker = make_blocker(move(rules));
    Vector<Utf16FlyString> classes = { "generic-ad"_utf16_fly_string };
    Vector<Utf16FlyString> ids = { "generic-sponsor"_utf16_fly_string };

    auto style_sheet = blocker.cosmetic_style_sheet_for_url(url("https://example.com/"sv), classes, ids);

    EXPECT(style_sheet.contains(".ad-banner { display: none !important; }"sv));
    EXPECT(style_sheet.contains("#sponsor { display: none !important; }"sv));
    EXPECT(style_sheet.contains(".styled-sponsor { visibility: hidden; }"sv));
    EXPECT(style_sheet.contains(".generic-ad { display: none !important; }"sv));
    EXPECT(style_sheet.contains("#generic-sponsor { display: none !important; }"sv));
}

TEST_CASE(generic_cosmetic_selector_lists_match_later_selectors)
{
    Vector<String> rules = {
        { "##.first-ad-class, .second-ad-class"_string },
        { "##.first-ad-id, #second-ad-id"_string },
        { "##.class-keyed-arm, [data-ad]"_string },
        { "##.class-keyed-arm, div.sponsor"_string },
    };

    auto& blocker = make_blocker(move(rules));
    Vector<Utf16FlyString> classes = { "second-ad-class"_utf16_fly_string };
    Vector<Utf16FlyString> ids = { "second-ad-id"_utf16_fly_string };
    Vector<Utf16FlyString> no_classes;
    Vector<Utf16FlyString> no_ids;

    auto style_sheet = blocker.cosmetic_style_sheet_for_url(url("https://example.com/"sv), classes, ids);
    auto style_sheet_without_class_or_id_hints = blocker.cosmetic_style_sheet_for_url(url("https://example.com/"sv), no_classes, no_ids);

    EXPECT(style_sheet.contains(".first-ad-class, .second-ad-class { display: none !important; }"sv));
    EXPECT(style_sheet.contains(".first-ad-id, #second-ad-id { display: none !important; }"sv));
    EXPECT(style_sheet_without_class_or_id_hints.contains(".class-keyed-arm, [data-ad] { display: none !important; }"sv));
    EXPECT(style_sheet_without_class_or_id_hints.contains(".class-keyed-arm, div.sponsor { display: none !important; }"sv));
}

TEST_CASE(cosmetic_rule_detection)
{
    auto& blocker_without_cosmetics = make_blocker({ "||example.com/ad^"_string });
    EXPECT(!blocker_without_cosmetics.has_cosmetic_rules());
    EXPECT(blocker_without_cosmetics.cosmetic_style_sheet_for_url(url("https://example.com/"sv), {}, {}).is_empty());

    auto& blocker_with_cosmetics = make_blocker({ "example.com##.ad-banner"_string });
    EXPECT(blocker_with_cosmetics.has_cosmetic_rules());
}

// A tiny stand-in for uBlock Origin's resources, in adblock-rust's format: noop.js, and a scriptlet that only trusted
// lists may inject.
static constexpr auto resources = R"~~~([
    { "name": "noop.js", "aliases": ["noopjs"], "kind": { "mime": "application/javascript" }, "content": "KGZ1bmN0aW9uKCl7fSkoKTs=" },
    { "name": "trusted-log.js", "kind": { "mime": "application/javascript" }, "content": "ZnVuY3Rpb24gdHJ1c3RlZExvZygpIHt9", "permission": 1 }
])~~~"sv;

TEST_CASE(block_verdict_fails_the_fetch)
{
    auto& blocker = ContentBlocker::the();
    MUST(set_rules(blocker, "||ads.example^"sv));

    auto verdict = blocker.check_request(url("https://ads.example/a.js"sv), url("https://site.example/"sv), ContentBlocker::ResourceType::Script);
    EXPECT(verdict.decision.has<Fetch::Engine::FailFetch>());
    EXPECT(!verdict.important);
    EXPECT(!verdict.content_security_policy.has_value());

    verdict = blocker.check_request(url("https://site.example/a.js"sv), url("https://site.example/"sv), ContentBlocker::ResourceType::Script);
    EXPECT(verdict.decision.has<Fetch::Engine::ContinueFetch>());
}

TEST_CASE(redirect_verdict_provides_the_resource)
{
    auto& blocker = ContentBlocker::the();
    MUST(set_rules(blocker, "||ads.example/a.js$script,redirect=noop.js"sv, resources));

    auto verdict = blocker.check_request(url("https://ads.example/a.js"sv), url("https://site.example/"sv), ContentBlocker::ResourceType::Script);
    EXPECT(verdict.decision.has<Fetch::Engine::ProvideResponse>());
    auto const& provided = verdict.decision.get<Fetch::Engine::ProvideResponse>();
    EXPECT_EQ(provided.response.status.value(), 200);
    EXPECT(provided.response.headers.has_value());
    EXPECT_EQ(provided.response.headers->size(), 1u);
    EXPECT_EQ(provided.response.headers->first().name, "Content-Type"sv);
    EXPECT_EQ(provided.response.headers->first().value, "application/javascript"sv);
    EXPECT_EQ(StringView { provided.body.value() }, "(function(){})();"sv);

    // The rule names the resource for scripts only.
    verdict = blocker.check_request(url("https://ads.example/a.js"sv), url("https://site.example/"sv), ContentBlocker::ResourceType::Image);
    EXPECT(verdict.decision.has<Fetch::Engine::ContinueFetch>());
}

TEST_CASE(redirect_without_resources_blocks)
{
    auto& blocker = ContentBlocker::the();
    auto request_url = url("https://ads.example/a.js"sv);
    auto source_url = url("https://site.example/"sv);

    MUST(set_rules(blocker, "||ads.example/a.js$script,redirect=noop.js"sv));
    EXPECT(blocker.check_request(request_url, source_url, ContentBlocker::ResourceType::Script).decision.has<Fetch::Engine::FailFetch>());

    MUST(set_rules(blocker, "||ads.example/a.js$script,redirect=noop.js"sv, "{ not json"sv));
    EXPECT(blocker.check_request(request_url, source_url, ContentBlocker::ResourceType::Script).decision.has<Fetch::Engine::FailFetch>());

    // A redirect to a resource that the resources lack blocks too.
    MUST(set_rules(blocker, "||ads.example/a.js$script,redirect=missing.js"sv, resources));
    EXPECT(blocker.check_request(request_url, source_url, ContentBlocker::ResourceType::Script).decision.has<Fetch::Engine::FailFetch>());
}

TEST_CASE(removeparam_verdict_modifies_the_url)
{
    auto& blocker = ContentBlocker::the();
    MUST(set_rules(blocker, "$removeparam=utm_source"sv));

    auto verdict = blocker.check_request(url("https://site.example/page?utm_source=feed&id=1#top"sv), url("https://site.example/"sv), ContentBlocker::ResourceType::Document);
    EXPECT(verdict.decision.has<Fetch::Engine::ModifyRequest>());
    auto const& modified = verdict.decision.get<Fetch::Engine::ModifyRequest>();
    EXPECT_EQ(modified.url->serialize(), "https://site.example/page?id=1#top"sv);
    EXPECT(!modified.method.has_value());
    EXPECT(!modified.headers.has_value());

    verdict = blocker.check_request(url("https://site.example/page?id=1"sv), url("https://site.example/"sv), ContentBlocker::ResourceType::Document);
    EXPECT(verdict.decision.has<Fetch::Engine::ContinueFetch>());
}

TEST_CASE(removeparam_keeps_a_local_file_url)
{
    auto& blocker = ContentBlocker::the();
    MUST(set_rules(blocker, "$removeparam=utm_source"sv));

    auto verdict = blocker.check_request(url("file:///tmp/page.html?utm_source=feed&id=1"sv), url("file:///tmp/"sv), ContentBlocker::ResourceType::XMLHttpRequest);
    EXPECT(verdict.decision.has<Fetch::Engine::ModifyRequest>());
    EXPECT_EQ(verdict.decision.get<Fetch::Engine::ModifyRequest>().url->serialize(), "file:///tmp/page.html?id=1"sv);
}

TEST_CASE(important_beats_an_exception)
{
    auto& blocker = ContentBlocker::the();
    auto request_url = url("https://ads.example/a.js"sv);
    auto source_url = url("https://site.example/"sv);

    MUST(set_rules(blocker, "||ads.example^\n@@||ads.example^"sv));
    auto verdict = blocker.check_request(request_url, source_url, ContentBlocker::ResourceType::Script);
    EXPECT(verdict.decision.has<Fetch::Engine::ContinueFetch>());

    MUST(set_rules(blocker, "||ads.example^$important\n@@||ads.example^"sv));
    verdict = blocker.check_request(request_url, source_url, ContentBlocker::ResourceType::Script);
    EXPECT(verdict.decision.has<Fetch::Engine::FailFetch>());
    EXPECT(verdict.important);
}

TEST_CASE(csp_verdict_adds_a_policy_to_documents)
{
    auto& blocker = ContentBlocker::the();
    MUST(set_rules(blocker, "||site.example^$csp=script-src 'none'"sv));
    auto source_url = url("https://site.example/"sv);

    auto verdict = blocker.check_request(url("https://site.example/"sv), source_url, ContentBlocker::ResourceType::Document);
    EXPECT(verdict.decision.has<Fetch::Engine::ContinueFetch>());
    EXPECT_EQ(verdict.content_security_policy.value_or({}), "script-src 'none'"sv);

    verdict = blocker.check_request(url("https://site.example/frame"sv), source_url, ContentBlocker::ResourceType::Subdocument);
    EXPECT_EQ(verdict.content_security_policy.value_or({}), "script-src 'none'"sv);

    verdict = blocker.check_request(url("https://site.example/a.js"sv), source_url, ContentBlocker::ResourceType::Script);
    EXPECT(!verdict.content_security_policy.has_value());
}

TEST_CASE(only_trusted_lists_use_resources_that_need_trust)
{
    auto& blocker = ContentBlocker::the();
    auto page_url = url("https://site.example/"sv);

    MUST(set_rules(blocker, "site.example##+js(trusted-log)"sv, resources, ContentBlocker::FilterListTrust::Trusted));
    EXPECT(blocker.document_scripts_for_url(page_url).main_world_scriptlets.contains("trustedLog"sv));

    MUST(set_rules(blocker, "site.example##+js(trusted-log)"sv, resources, ContentBlocker::FilterListTrust::Untrusted));
    EXPECT(!blocker.document_scripts_for_url(page_url).main_world_scriptlets.contains("trustedLog"sv));

    // Each list keeps its own trust when they make one engine.
    auto trusted_rules = "site.example##+js(trusted-log)"sv;
    auto untrusted_rules = "other.example##+js(trusted-log)"sv;
    Array lists {
        ContentBlocker::FilterList { .rules = trusted_rules.bytes(), .trust = ContentBlocker::FilterListTrust::Trusted },
        ContentBlocker::FilterList { .rules = untrusted_rules.bytes(), .trust = ContentBlocker::FilterListTrust::Untrusted },
    };
    MUST(blocker.set_rules(lists, resources.bytes()));
    EXPECT(blocker.document_scripts_for_url(page_url).main_world_scriptlets.contains("trustedLog"sv));
    EXPECT(!blocker.document_scripts_for_url(url("https://other.example/"sv)).main_world_scriptlets.contains("trustedLog"sv));
}

TEST_CASE(document_scripts_run_scriptlets_in_their_world)
{
    static constexpr auto ublock_origin_resources = R"~~~({
        "redirects": [],
        "scriptlets": [
            { "name": "main-mark.js", "aliases": [], "body": "function mainMark() {}", "dependencies": [] },
            { "name": "isolated-mark.js", "aliases": [], "body": "function isolatedMark() {}", "dependencies": [], "executionWorld": "ISOLATED" }
        ]
    })~~~"sv;

    auto& blocker = ContentBlocker::the();
    MUST(set_rules(blocker, "site.example##+js(main-mark)\nsite.example##+js(isolated-mark)\nsite.example##.card:has-text(Sponsored)"sv, ublock_origin_resources));

    auto scripts = blocker.document_scripts_for_url(url("https://site.example/page"sv));
    EXPECT(scripts.main_world_scriptlets.contains("mainMark()"sv));
    EXPECT(!scripts.main_world_scriptlets.contains("isolatedMark"sv));
    EXPECT(scripts.isolated_world_scriptlets.contains("isolatedMark()"sv));
    EXPECT(!scripts.isolated_world_scriptlets.contains("mainMark"sv));
    EXPECT_EQ(scripts.procedural_filters, R"~~~([{"selector":[{"type":"css-selector","arg":".card"},{"type":"has-text","arg":"Sponsored"}]}])~~~"sv);

    EXPECT(blocker.document_scripts_for_url(url("https://other.example/"sv)).is_empty());
}

TEST_CASE(document_scripts_match_a_local_file_as_a_local_file_host)
{
    auto& blocker = ContentBlocker::the();
    MUST(set_rules(blocker, "local-file.invalid##.card:has-text(Sponsored)"sv));

    EXPECT(!blocker.document_scripts_for_url(url("file:///tmp/page.html"sv)).procedural_filters.is_empty());
    EXPECT(blocker.document_scripts_for_url(url("https://site.example/"sv)).is_empty());
}

TEST_CASE(resources_validity)
{
    EXPECT(ContentBlocker::resources_are_valid(resources.bytes()));
    EXPECT(ContentBlocker::resources_are_valid(R"~~~({ "redirects": [], "scriptlets": [] })~~~"sv.bytes()));
    EXPECT(!ContentBlocker::resources_are_valid("{ not json"sv.bytes()));
    EXPECT(!ContentBlocker::resources_are_valid(R"~~~({ "redirects": [] })~~~"sv.bytes()));
}

TEST_CASE(separate_blockers_keep_separate_rules)
{
    auto blocker = ContentBlocker::create();
    MUST(set_rules(*blocker, "||ads.example^"sv));
    MUST(set_rules(ContentBlocker::the(), ""sv));

    EXPECT(is_blocked(*blocker, url("https://ads.example/a.js"sv), url("https://site.example/"sv), ContentBlocker::ResourceType::Script));
    EXPECT(!is_blocked(ContentBlocker::the(), url("https://ads.example/a.js"sv), url("https://site.example/"sv), ContentBlocker::ResourceType::Script));
}

TEST_CASE(a_serialized_blocker_decides_as_the_blocker_did)
{
    auto blocker = ContentBlocker::create();
    auto trusted_rules = "site.example##+js(trusted-log)"sv;
    auto untrusted_rules = "||ads.example^\nother.example##+js(trusted-log)\nsite.example##.ad-banner"sv;
    Array lists {
        ContentBlocker::FilterList { .rules = trusted_rules.bytes(), .trust = ContentBlocker::FilterListTrust::Trusted },
        ContentBlocker::FilterList { .rules = untrusted_rules.bytes(), .trust = ContentBlocker::FilterListTrust::Untrusted },
    };
    MUST(blocker->set_rules(lists, resources.bytes()));
    auto serialized = MUST(blocker->serialize());

    auto copy = ContentBlocker::create();
    MUST(copy->set_serialized_rules(serialized, resources.bytes()));
    EXPECT(copy->has_rules());
    EXPECT(copy->has_cosmetic_rules());
    EXPECT(is_blocked(*copy, url("https://ads.example/a.js"sv), url("https://site.example/"sv), ContentBlocker::ResourceType::Script));
    EXPECT(!is_blocked(*copy, url("https://cdn.example/a.js"sv), url("https://site.example/"sv), ContentBlocker::ResourceType::Script));
    EXPECT(copy->cosmetic_style_sheet_for_url(url("https://site.example/"sv)).contains(".ad-banner"sv));
    EXPECT(copy->document_scripts_for_url(url("https://site.example/"sv)).main_world_scriptlets.contains("trustedLog"sv));
    EXPECT(!copy->document_scripts_for_url(url("https://other.example/"sv)).main_world_scriptlets.contains("trustedLog"sv));

    // A blocker without rules gives no bytes, and no bytes leave a blocker without rules.
    MUST(blocker->set_rules({}, {}));
    EXPECT(MUST(blocker->serialize()).is_empty());
    MUST(copy->set_serialized_rules({}, {}));
    EXPECT(!copy->has_rules());
    EXPECT(!copy->has_cosmetic_rules());

    EXPECT(copy->set_serialized_rules("\x01not an engine"sv.bytes(), {}).is_error());
}

}
