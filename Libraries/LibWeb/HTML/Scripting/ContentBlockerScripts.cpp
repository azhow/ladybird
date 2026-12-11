/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <LibFetch/Loader/ContentBlocker.h>
#include <LibWeb/Bindings/MainThreadVM.h>
#include <LibWeb/DOM/Document.h>
#include <LibWeb/DOM/ElementFactory.h>
#include <LibWeb/HTML/HTMLOrSVGScriptElement.h>
#include <LibWeb/HTML/Scripting/Agent.h>
#include <LibWeb/HTML/Scripting/ClassicScript.h>
#include <LibWeb/HTML/Scripting/ContentBlockerScripts.h>
#include <LibWeb/HTML/Scripting/Environments.h>
#include <LibWeb/HTML/TagNames.h>
#include <LibWeb/HTML/Window.h>
#include <LibWeb/Namespace.h>

namespace Web::HTML {

// The function of Libraries/LibWeb/HTML/Scripting/ContentBlockerProceduralFilters.js, which applies the procedural
// filters that it is called with.
extern String const& content_blocker_procedural_filters_source;

// The wrapper world that the content blocker runs the scripts in that the page must not see.
static Utf16String const& content_blocker_world_name()
{
    static auto const name = "content-blocker"_utf16;
    return name;
}

static void run_script(DOM::Document& document, ByteString filename, StringView source, GC::Ptr<GC::Cell> world_realm)
{
    auto& settings = document.relevant_settings_object();
    // NB: The script is the user agent's, not the page's, so it is no element of the page, the page's Content Security
    //     Policy does not apply to it, and the page hears of none of its errors.
    auto script = ClassicScript::create(move(filename), Utf16String::from_utf8(source), settings, settings.api_base_url(), 1, ClassicScript::MutedErrors::No, ScriptRegistry::IsInlineSource::No, world_realm);
    if (!script->run_without_reporting_errors())
        dbgln("Content blocker script '{}' for {} failed", script->filename(), document.url());
}

static void run_scriptlets(DOM::Document& document, ByteString filename, StringView source, GC::Ptr<GC::Cell> world_realm)
{
    // NB: uBlock Origin's scriptlets tell their own reads from the page's by the document's current script as they start:
    //     set-constant, for one, gives its own reads one value and the page's another. uBlock Origin runs them from a
    //     script element, which only their own reads have as the current script. These run from none, and with no
    //     current script, they would take the reads of every callback, timer and module script for their own. So they
    //     get a script element of their own, which is in no tree, and which is the current script only while they run.
    auto script_element = MUST(DOM::create_element(document, TagNames::script, Namespace::HTML));
    HTMLOrSVGScriptElement::run_with_current_script(document, script_element, [&] {
        run_script(document, move(filename), source, world_realm);
    });
}

void run_content_blocker_scripts(DOM::Document& document)
{
    // OPTIMIZATION: The rules that a document runs scripts for are cosmetic rules, which most configurations have, but
    //               telling that there are none costs nothing.
    auto& blocker = ContentBlocker::the();
    if (!blocker.has_cosmetic_rules())
        return;

    if (document.is_decoded_svg() || !document.content_blocking_enabled())
        return;

    auto window = document.window();
    if (!window)
        return;

    // NB: The fallback base URL of an about:blank or about:srcdoc document is that of the document that created it, as
    //     with uBlock Origin's `match_about_blank`. A page that makes such a frame to escape the scriptlets, for example
    //     to call a fetch() that they did not wrap, then does not.
    auto scripts = blocker.document_scripts_for_url(document.fallback_base_url());
    if (scripts.is_empty())
        return;

    if (!scripts.main_world_scriptlets.is_empty())
        run_scriptlets(document, "content-blocker-scriptlets"sv, scripts.main_world_scriptlets, {});

    if (scripts.isolated_world_scriptlets.is_empty() && scripts.procedural_filters.is_empty())
        return;

    auto& world = relevant_agent(*window).extension_world(content_blocker_world_name());
    auto world_realm = Bindings::realm_of_wrapper_world_for_window(*window, world);

    if (!scripts.isolated_world_scriptlets.is_empty())
        run_scriptlets(document, "content-blocker-isolated-scriptlets"sv, scripts.isolated_world_scriptlets, world_realm);

    if (!scripts.procedural_filters.is_empty()) {
        // NB: The block keeps the engine's binding out of the wrapper world's global scope, which the next document of
        //     the same Window may share.
        auto source = MUST(String::formatted("{{\nconst applyProceduralFilters = {}\napplyProceduralFilters({});\n}}\n",
            content_blocker_procedural_filters_source, scripts.procedural_filters));
        run_script(document, "content-blocker-procedural-filters"sv, source, world_realm);
    }
}

}
