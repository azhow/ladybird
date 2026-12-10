/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#pragma once

#include <LibWeb/Forward.h>

namespace Web::HTML {

// Runs what the content blocker runs in the document, before any of the document's own scripts may run: the scriptlets
// that `+js(...)` rules inject, in the page's own world or in the content blocker's isolated world, and the procedural
// cosmetic filters that CSS cannot express, which apply in the isolated world as the document changes. A document whose
// URL is about:blank or about:srcdoc gets what the document that created it would.
void run_content_blocker_scripts(DOM::Document&);

}
