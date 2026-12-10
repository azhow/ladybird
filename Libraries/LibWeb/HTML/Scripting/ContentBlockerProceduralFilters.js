/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

// Applies a document's procedural cosmetic filters, the ones that CSS cannot express, which adblock-rust gives as a JSON
// array. A filter's selector is a list of operators. The first one chooses elements of the document, and each later one
// chooses elements from those that the one before it chose. The filter's action applies to the elements that the last
// operator chooses, and hides them where the filter has none.
//
// This runs in the content blocker's wrapper world, so the page's scripts can neither see it nor change the functions
// that it calls. It applies the filters again as the document changes, at most once in a while.
(function (filters) {
    "use strict";

    // NB: A burst of changes costs one pass, and a document that keeps changing costs at most one pass this often.
    const minimumMillisecondsBetweenPasses = 50;

    // A regular expression for an argument of the form `/pattern/flags`, or null.
    function regexFromArgument(argument) {
        const match = /^\/(.+)\/([a-z]*)$/s.exec(argument);
        if (match === null) return null;
        try {
            // NB: A global or sticky expression would remember where it last matched.
            return new RegExp(match[1], match[2].replace(/[gy]/g, ""));
        } catch {
            return null;
        }
    }

    // Whether a value matches an argument that is a regular expression, or contains it as text.
    function containsMatcher(argument) {
        const regex = regexFromArgument(argument);
        if (regex !== null) return value => regex.test(value);
        return value => value.includes(argument);
    }

    // Whether a value matches an argument that is a regular expression, or is it as text.
    function equalsMatcher(argument) {
        const regex = regexFromArgument(argument);
        if (regex !== null) return value => regex.test(value);
        return value => value === argument;
    }

    function unquoted(text) {
        if (text.length >= 2 && (text[0] === '"' || text[0] === "'") && text.at(-1) === text[0])
            return text.slice(1, -1);
        return text;
    }

    // The name and the value of `name<separator>value`, where the name may be a regular expression that has the separator
    // in it. The value is null where there is no separator.
    function nameAndValue(argument, separator) {
        for (let index = argument.indexOf(separator); index !== -1; index = argument.indexOf(separator, index + 1)) {
            const name = argument.slice(0, index).trim();
            if (!name.startsWith("/") || /^\/.+\/[a-z]*$/s.test(name))
                return [unquoted(name), unquoted(argument.slice(index + separator.length).trim())];
        }
        return [unquoted(argument.trim()), null];
    }

    function querySelectorAll(scope, selector) {
        try {
            return Array.from(scope.querySelectorAll(selector));
        } catch {
            return [];
        }
    }

    function matches(element, selector) {
        try {
            return element.matches(selector);
        } catch {
            return false;
        }
    }

    // The elements that a CSS selector chooses from an element that a procedural operator chose. The selector starts with
    // a combinator, or continues the compound selector that the element matched.
    function chooseRelatively(element, selector) {
        const combinatorAndRest = selector.trimStart();
        if (combinatorAndRest.startsWith("+")) {
            const sibling = element.nextElementSibling;
            return sibling !== null && matches(sibling, combinatorAndRest.slice(1)) ? [sibling] : [];
        }
        if (combinatorAndRest.startsWith("~")) {
            const siblings = [];
            for (let sibling = element.nextElementSibling; sibling !== null; sibling = sibling.nextElementSibling) {
                if (matches(sibling, combinatorAndRest.slice(1))) siblings.push(sibling);
            }
            return siblings;
        }
        if (combinatorAndRest !== selector || combinatorAndRest.startsWith(">"))
            return querySelectorAll(element, `:scope ${combinatorAndRest}`);
        return matches(element, selector) ? [element] : [];
    }

    function textOf(element) {
        return element.textContent ?? "";
    }

    function ancestor(element, generations) {
        let current = element;
        for (let i = 0; i < generations && current !== null; ++i) current = current.parentElement;
        return current;
    }

    function computedStyleMatcher(argument, pseudoElement) {
        const [property, value] = nameAndValue(argument, ":");
        if (value === null) return null;
        const valueMatches = equalsMatcher(value);
        return element => valueMatches(getComputedStyle(element, pseudoElement).getPropertyValue(property));
    }

    // A step of a filter for each operator: a function from the elements that the operators before it chose, or null
    // for the document itself, to the elements that it chooses. Null where the filter's operator is not one of these.
    function stepForOperator(operator) {
        const argument = operator.arg;
        const filterElements = predicate => elements => (elements ?? querySelectorAll(document, "*")).filter(predicate);

        switch (operator.type) {
            case "css-selector":
                return elements => {
                    if (elements === null) return querySelectorAll(document, argument.trim());
                    return elements.flatMap(element => chooseRelatively(element, argument));
                };
            case "has-text": {
                const textMatches = containsMatcher(argument);
                return filterElements(element => textMatches(textOf(element)));
            }
            case "min-text-length": {
                const length = Number.parseInt(argument, 10);
                if (Number.isNaN(length)) return null;
                return filterElements(element => textOf(element).length >= length);
            }
            case "matches-attr": {
                const [name, value] = nameAndValue(argument, "=");
                const nameMatches = equalsMatcher(name);
                const valueMatches = value === null ? () => true : equalsMatcher(value);
                return filterElements(element =>
                    Array.from(element.attributes).some(
                        attribute => nameMatches(attribute.name) && valueMatches(attribute.value)
                    )
                );
            }
            case "matches-css":
            case "matches-css-before":
            case "matches-css-after": {
                const pseudoElement = {
                    "matches-css": null,
                    "matches-css-before": "::before",
                    "matches-css-after": "::after",
                }[operator.type];
                const styleMatches = computedStyleMatcher(argument, pseudoElement);
                if (styleMatches === null) return null;
                return filterElements(styleMatches);
            }
            case "matches-path": {
                const pathMatches = containsMatcher(argument);
                return elements => (pathMatches(location.pathname + location.search) ? elements : []);
            }
            case "upward": {
                if (/^\d+$/.test(argument)) {
                    const generations = Number.parseInt(argument, 10);
                    if (generations < 1 || generations > 255) return null;
                    return elements =>
                        (elements ?? [])
                            .map(element => ancestor(element, generations))
                            .filter(element => element !== null);
                }
                return elements =>
                    (elements ?? [])
                        .map(element => {
                            try {
                                return element.parentElement?.closest(argument) ?? null;
                            } catch {
                                return null;
                            }
                        })
                        .filter(element => element !== null);
            }
            case "xpath":
                return elements =>
                    (elements ?? [document]).flatMap(context => {
                        try {
                            const result = document.evaluate(
                                argument,
                                context,
                                null,
                                XPathResult.ORDERED_NODE_SNAPSHOT_TYPE,
                                null
                            );
                            const chosen = [];
                            for (let i = 0; i < result.snapshotLength; ++i) {
                                const node = result.snapshotItem(i);
                                if (node.nodeType === Node.ELEMENT_NODE) chosen.push(node);
                            }
                            return chosen;
                        } catch {
                            return [];
                        }
                    });
            default:
                return null;
        }
    }

    function hide(element) {
        if (
            element.style.getPropertyValue("display") === "none" &&
            element.style.getPropertyPriority("display") === "important"
        )
            return;
        element.style.setProperty("display", "none", "important");
    }

    // The function that applies a filter's action to an element, or null where the filter's action is not one of these.
    function applierForAction(action) {
        if (action === undefined) return hide;

        switch (action.type) {
            case "remove":
                return element => element.remove();
            case "remove-attr":
                return element => {
                    if (element.hasAttribute(action.arg)) element.removeAttribute(action.arg);
                };
            case "remove-class":
                return element => {
                    if (element.classList.contains(action.arg)) element.classList.remove(action.arg);
                };
            case "style": {
                const declarations = document.createElement("div").style;
                declarations.cssText = action.arg;
                const properties = Array.from({ length: declarations.length }, (_, i) => declarations.item(i));
                return element => {
                    for (const property of properties) {
                        const value = declarations.getPropertyValue(property);
                        const priority = declarations.getPropertyPriority(property);
                        if (
                            element.style.getPropertyValue(property) !== value ||
                            element.style.getPropertyPriority(property) !== priority
                        )
                            element.style.setProperty(property, value, priority);
                    }
                };
            }
            default:
                return null;
        }
    }

    const compiledFilters = [];
    for (const filter of filters) {
        const steps = filter.selector.map(stepForOperator);
        const apply = applierForAction(filter.action);
        if (steps.length === 0 || steps.includes(null) || apply === null) continue;
        compiledFilters.push({ steps, apply });
    }
    if (compiledFilters.length === 0) return;

    function applyFilters() {
        for (const { steps, apply } of compiledFilters) {
            try {
                let elements = null;
                for (const step of steps) {
                    elements = step(elements);
                    if (elements !== null && elements.length === 0) break;
                }
                // NB: Operators may choose an element more than once.
                for (const element of new Set(elements ?? [])) apply(element);
            } catch {
                // NB: A filter that fails leaves the others to apply.
            }
        }
    }

    let passIsScheduled = false;
    let lastPassTime = -Infinity;

    function runPass() {
        passIsScheduled = false;
        lastPassTime = performance.now();
        applyFilters();
    }

    function schedulePass() {
        if (passIsScheduled) return;
        passIsScheduled = true;
        setTimeout(runPass, Math.max(0, lastPassTime + minimumMillisecondsBetweenPasses - performance.now()));
    }

    // NB: The filters choose elements by what the document has in it and by text, so a change to an attribute alone does
    //     not apply them again. The actions change attributes and remove elements, which then applies them once more to no
    //     effect.
    new MutationObserver(schedulePass).observe(document, { childList: true, characterData: true, subtree: true });
    document.addEventListener("DOMContentLoaded", runPass);
    schedulePass();
});
