/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <AK/JsonObject.h>
#include <AK/LexicalPath.h>
#include <LibCore/File.h>
#include <LibCore/StandardPaths.h>
#include <LibCore/System.h>
#include <LibFileSystem/FileSystem.h>
#include <LibTest/TestCase.h>
#include <LibURL/Parser.h>
#include <LibWebView/Settings.h>

static ByteString settings_path()
{
    return LexicalPath::join(Core::StandardPaths::tempfile_directory(), ByteString::formatted("test-background-networking-{}.json", Core::System::getpid())).string();
}

static void remove_settings_file()
{
    if (FileSystem::exists(settings_path()))
        MUST(FileSystem::remove(settings_path(), FileSystem::RecursionMode::Disallowed));
}

static void write_settings_file(StringView contents)
{
    auto file = MUST(Core::File::open(settings_path(), Core::File::OpenMode::Write));
    MUST(file->write_until_depleted(contents.bytes()));
}

TEST_CASE(content_blocker_list_registry)
{
    remove_settings_file();
    auto settings = WebView::Settings::create(settings_path());
    auto const& definitions = settings.content_blocker_lists();
    EXPECT_EQ(definitions.size(), 34u);

    for (size_t i = 0; i < definitions.size(); ++i) {
        auto const& definition = definitions[i];
        EXPECT(!definition.identifier.is_empty());
        EXPECT(!definition.name.is_empty());
        EXPECT(!definition.description.is_empty());
        auto const& url = definition.url;
        EXPECT(url.has_value());
        EXPECT(url->scheme() == "https"sv);

        for (size_t j = i + 1; j < definitions.size(); ++j)
            EXPECT(definition.identifier != definitions[j].identifier);
    }
}

// uBlock Origin's own lists and the lists that it turns on by default, as uBlock Origin's assets.json gives them.
static constexpr Array lists_on_by_default {
    "ublockFilters"sv,
    "ublockPrivacy"sv,
    "ublockBadware"sv,
    "ublockQuickFixes"sv,
    "ublockUnbreak"sv,
    "easyList"sv,
    "easyPrivacy"sv,
    "urlhaus"sv,
    "peterLowe"sv,
};

TEST_CASE(content_blocker_lists_on_by_default)
{
    remove_settings_file();
    auto settings = WebView::Settings::create(settings_path());
    for (auto const& list : settings.content_blocker_lists())
        EXPECT_EQ(list.enabled, lists_on_by_default.contains_slow(list.identifier));
}

TEST_CASE(only_ublock_origins_own_lists_are_trusted)
{
    remove_settings_file();
    auto settings = WebView::Settings::create(settings_path());
    for (auto const& list : settings.content_blocker_lists())
        EXPECT_EQ(list.trusted, list.identifier.starts_with_bytes("ublock"sv));
    EXPECT(settings.content_blocker_list("ublockFilters"sv)->trusted);
    EXPECT(!settings.content_blocker_list("easyList"sv)->trusted);

    auto subscription = settings.add_content_blocker_list("https://example.com/filters.txt"_string, URL::Parser::basic_parse("https://example.com/filters.txt"sv));
    EXPECT(!settings.content_blocker_list(subscription)->trusted);
    auto reloaded = WebView::Settings::create(settings_path());
    EXPECT(!reloaded.content_blocker_list(subscription)->trusted);
    EXPECT(reloaded.content_blocker_list("ublockFilters"sv)->trusted);
    remove_settings_file();
}

TEST_CASE(content_blocker_lists_of_older_settings)
{
    // Settings from before the lists were on by default kept every list, off unless someone turned it on.
    auto settings_from_before = [](bool content_blocking_enabled) {
        return WebView::Settings::create_from_json(MUST(JsonValue::from_string(ByteString::formatted(R"({{
            "contentBlockers": {{
                "enabled": {},
                "builtInLists": {{ "easyList": false, "easyPrivacy": true, "fanboySocial": true, "ruAdList": false }}
            }}
        }})", content_blocking_enabled))));
    };

    // Where content blocking stayed off, a list kept off was off by default.
    auto blocking_was_off = settings_from_before(false);
    EXPECT(blocking_was_off.content_blocker_list("easyList"sv)->enabled);
    EXPECT(blocking_was_off.content_blocker_list("easyPrivacy"sv)->enabled);
    EXPECT(blocking_was_off.content_blocker_list("fanboySocial"sv)->enabled);
    EXPECT(blocking_was_off.content_blocker_list("ublockFilters"sv)->enabled);
    EXPECT(!blocking_was_off.content_blocker_list("ruAdList"sv)->enabled);

    // Where content blocking was on, a list kept off was turned off, and a list that is new is on by default.
    auto blocking_was_on = settings_from_before(true);
    EXPECT(!blocking_was_on.content_blocker_list("easyList"sv)->enabled);
    EXPECT(blocking_was_on.content_blocker_list("easyPrivacy"sv)->enabled);
    EXPECT(blocking_was_on.content_blocker_list("ublockFilters"sv)->enabled);

    // Settings of this revision keep each list as they were saved.
    auto current = WebView::Settings::create_from_json(MUST(JsonValue::from_string(R"({
        "contentBlockers": {
            "enabled": false,
            "defaultListsRevision": 1,
            "builtInLists": { "easyList": false, "ublockFilters": false }
        }
    })"sv)));
    EXPECT(!current.content_blocker_list("easyList"sv)->enabled);
    EXPECT(!current.content_blocker_list("ublockFilters"sv)->enabled);
    EXPECT(current.content_blocker_list("ublockPrivacy"sv)->enabled);

    // Older settings are saved as settings of this revision, so a list turned off later stays off.
    auto saved = blocking_was_off.serialize_json();
    EXPECT_EQ(saved.as_object().get_object("contentBlockers"sv)->get_u32("defaultListsRevision"sv), 1u);
    saved.as_object().get_object("contentBlockers"sv)->get_object("builtInLists"sv)->set("easyList"sv, false);
    EXPECT(!WebView::Settings::create_from_json(saved).content_blocker_list("easyList"sv)->enabled);
}

TEST_CASE(feature_policy)
{
    remove_settings_file();
    auto settings = WebView::Settings::create(settings_path());

    EXPECT(!settings.automatic_filter_list_updates_allowed());

    settings.set_filter_list_updates_enabled(true);
    EXPECT(settings.automatic_filter_list_updates_allowed());

    settings.set_background_networking_enabled(false);
    EXPECT(!settings.automatic_filter_list_updates_allowed());
    EXPECT(settings.filter_list_updates_enabled());

    settings.set_background_networking_enabled(true);
    EXPECT(settings.automatic_filter_list_updates_allowed());

    settings.set_filter_list_updates_enabled(false);
    EXPECT(!settings.automatic_filter_list_updates_allowed());
    remove_settings_file();
}

#if defined(LADYBIRD_HAS_UPDATE_CHECK)
TEST_CASE(update_check_policy)
{
    remove_settings_file();
    auto settings = WebView::Settings::create(settings_path());

    EXPECT(settings.update_checks_enabled());
    EXPECT(settings.automatic_update_checks_allowed());

    settings.set_background_networking_enabled(false);
    EXPECT(!settings.automatic_update_checks_allowed());
    EXPECT(settings.update_checks_enabled());

    settings.set_background_networking_enabled(true);
    settings.set_update_checks_enabled(false);
    EXPECT(!settings.automatic_update_checks_allowed());

    auto reloaded = WebView::Settings::create(settings_path());
    EXPECT(!reloaded.update_checks_enabled());
    EXPECT(reloaded.automatic_update_checks_allowed() == false);
    EXPECT_EQ(reloaded.config_variable_as_integer<u32>(WebView::ConfigVariableID::UpdateCheckInterval), 240u);

    reloaded.set_config_variable(WebView::ConfigVariableID::UpdateCheckInterval, JsonValue { 4 });
    EXPECT_EQ(reloaded.config_variable_as_integer<u32>(WebView::ConfigVariableID::UpdateCheckInterval), 240u);
    reloaded.set_config_variable(WebView::ConfigVariableID::UpdateCheckInterval, JsonValue { 5 });
    EXPECT_EQ(reloaded.config_variable_as_integer<u32>(WebView::ConfigVariableID::UpdateCheckInterval), 5u);
    remove_settings_file();
}
#endif

TEST_CASE(settings_are_persistent)
{
    remove_settings_file();

    {
        auto settings = WebView::Settings::create(settings_path());
        settings.set_filter_list_updates_enabled(false);
        settings.set_background_networking_enabled(false);
    }

    auto settings = WebView::Settings::create(settings_path());
    EXPECT(!settings.filter_list_updates_enabled());
    EXPECT(!settings.background_networking_enabled());
    remove_settings_file();
}

TEST_CASE(content_blocker_list_settings_are_persistent)
{
    remove_settings_file();

    String subscription_identifier;
    String local_identifier;
    {
        auto settings = WebView::Settings::create(settings_path());
        EXPECT(settings.content_blocker_list("easyList"sv)->enabled);
        EXPECT(!settings.content_blocker_list("fanboySocial"sv)->enabled);

        settings.set_content_blocker_list_enabled("easyList"sv, false);
        settings.set_content_blocker_list_enabled("fanboySocial"sv, true);
        subscription_identifier = settings.add_content_blocker_list("https://example.com/filters.txt"_string, URL::Parser::basic_parse("https://example.com/filters.txt"sv));
        settings.set_content_blocker_list_enabled(subscription_identifier, false);
        local_identifier = settings.add_content_blocker_list("my-filters.txt"_string);
        settings.set_content_blocker_list_enabled(local_identifier, false);
        settings.set_custom_content_blocker_filters("example.com##.advertisement"_string);
    }

    auto settings = WebView::Settings::create(settings_path());
    EXPECT(!settings.content_blocker_list("easyList"sv)->enabled);
    EXPECT(settings.content_blocker_list("fanboySocial"sv)->enabled);
    EXPECT_EQ(settings.content_blocker_lists().size(), 34u + 2);
    auto const& subscription = settings.content_blocker_list(subscription_identifier).value();
    EXPECT_EQ(subscription.url->serialize(), "https://example.com/filters.txt"sv);
    EXPECT(!subscription.enabled);
    auto const& local = settings.content_blocker_list(local_identifier).value();
    EXPECT_EQ(local.name, "my-filters.txt"sv);
    EXPECT(!local.url.has_value());
    EXPECT(!local.enabled);
    EXPECT_EQ(settings.custom_content_blocker_filters(), "example.com##.advertisement"sv);

    EXPECT(!settings.remove_content_blocker_list("easyList"sv));
    EXPECT(!settings.remove_content_blocker_list("unknown"sv));
    EXPECT(settings.remove_content_blocker_list(subscription_identifier));
    EXPECT(settings.remove_content_blocker_list(local_identifier));
    EXPECT_EQ(settings.content_blocker_lists().size(), 34u);

    remove_settings_file();
}

TEST_CASE(content_blocker_list_settings_reject_built_in_identifiers)
{
    remove_settings_file();
    write_settings_file(R"({
        "contentBlockers": {
            "customSubscriptions": [
                { "identifier": "easyList", "url": "https://example.com/reserved.txt", "enabled": true },
                { "identifier": "custom-list", "url": "https://example.com/custom.txt", "enabled": true }
            ],
            "localLists": [
                { "identifier": "easyPrivacy", "name": "reserved.txt", "enabled": true },
                { "identifier": "local-list", "name": "local.txt", "enabled": true }
            ]
        }
    })"sv);

    auto settings = WebView::Settings::create(settings_path());
    EXPECT_EQ(settings.content_blocker_lists().size(), 34u + 2);
    EXPECT(settings.content_blocker_list("custom-list"sv).has_value());
    EXPECT(settings.content_blocker_list("local-list"sv).has_value());
    EXPECT(settings.content_blocker_list("easyList"sv)->built_in);
    EXPECT(settings.content_blocker_list("easyPrivacy"sv)->built_in);
    remove_settings_file();
}

// The browser's window process keeps a copy of the settings, which the switch of the site settings popover changes, and
// sends each change to the process that keeps the settings. That process must tell its observers, which give the new
// policy to every page and to the network loader.
TEST_CASE(turning_content_blocking_off_for_a_site_reaches_the_settings_process)
{
    remove_settings_file();
    auto settings = WebView::Settings::create(settings_path());

    struct Observer final : public WebView::SettingsObserver {
        explicit Observer(WebView::Settings& settings)
            : SettingsObserver(settings)
        {
        }
        virtual void content_blocker_settings_changed() override { ++changes; }
        size_t changes { 0 };
    } observer { settings };

    auto window_copy = WebView::Settings::create_from_json(settings.serialize_json());
    auto last_known = settings.serialize_json().as_object();
    auto send_changes = [&](JsonValue const& copy) {
        auto changes = WebView::Settings::changes_between(last_known, copy.as_object());
        last_known = copy.as_object();
        auto updated = settings.serialize_json();
        WebView::Settings::apply_changes(updated.as_object(), changes);
        settings.replace_with_json(updated, WebView::Settings::PersistChange::Yes);
    };
    window_copy.on_persist = [&](JsonValue const& copy) { send_changes(copy); };

    MUST(window_copy.set_content_blocker_enabled_for_site("www.Example.com"sv, false));
    EXPECT(!settings.content_blocker_enabled_for_site("www.example.com"sv));
    EXPECT(settings.content_blocker_enabled_for_site("example.org"sv));
    EXPECT_EQ(observer.changes, 1u);

    // It stays off for the site when the browser starts again.
    EXPECT(!WebView::Settings::create(settings_path()).content_blocker_enabled_for_site("www.example.com"sv));

    MUST(window_copy.set_content_blocker_enabled_for_site("www.example.com"sv, true));
    EXPECT(settings.content_blocker_enabled_for_site("www.example.com"sv));
    EXPECT_EQ(observer.changes, 2u);
    EXPECT(WebView::Settings::create(settings_path()).content_blocker_enabled_for_site("www.example.com"sv));
    remove_settings_file();
}
