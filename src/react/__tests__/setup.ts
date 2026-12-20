/*
 * Copyright (c) 2025-2026 Datalayer, Inc.
 *
 * BSD 3-Clause License
 */

/*
 * Primer announces through `@primer/live-region-element`, whose `<live-region>`
 * custom element it expects the document to define. jsdom defines none, so
 * `announceFromElement` is undefined and every announcement throws. Nothing
 * here has a screen reader: the element only has to exist and do nothing
 * (as agent-runtimes' test setup does).
 */
if (typeof customElements !== 'undefined' && !customElements.get('live-region')) {
  class LiveRegionStub extends HTMLElement {
    announce() {
      return { cancel() {} };
    }
    announceFromElement() {
      return { cancel() {} };
    }
    clear() {}
    getMessage() {
      return '';
    }
  }
  customElements.define('live-region', LiveRegionStub);
}

// Primer's SegmentedControl asks the viewport's width; jsdom has no `matchMedia`. No query matches here.
if (typeof window !== 'undefined' && !window.matchMedia) {
  window.matchMedia = (query: string) =>
    ({
      matches: false,
      media: query,
      onchange: null,
      addListener() {},
      removeListener() {},
      addEventListener() {},
      removeEventListener() {},
      dispatchEvent: () => false
    }) as MediaQueryList;
}
