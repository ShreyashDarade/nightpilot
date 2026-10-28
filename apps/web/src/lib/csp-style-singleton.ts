import { useEffect, type FC } from 'react';

/**
 * Drop-in replacement for `react-style-singleton` (used by react-remove-scroll inside Radix dialogs/menus).
 * The original injects a <style> element, which a strict `style-src 'self'` CSP blocks. Constructable
 * stylesheets are CSSOM, not markup, so CSP allows them. Falls back to a <style> tag where unsupported.
 */
const constructable = (() => {
  try {
    return typeof document !== 'undefined' && 'adoptedStyleSheets' in document && typeof CSSStyleSheet !== 'undefined' && typeof new CSSStyleSheet().replaceSync === 'function';
  } catch {
    return false;
  }
})();

export const stylesheetSingleton = () => {
  let counter = 0;
  let sheet: CSSStyleSheet | null = null;
  let tag: HTMLStyleElement | null = null;
  return {
    add(style: string) {
      if (counter === 0) {
        if (constructable) {
          sheet = new CSSStyleSheet();
          sheet.replaceSync(style);
          document.adoptedStyleSheets = [...document.adoptedStyleSheets, sheet];
        } else if (typeof document !== 'undefined') {
          tag = document.createElement('style');
          tag.appendChild(document.createTextNode(style));
          document.head.appendChild(tag);
        }
      }
      counter++;
    },
    remove() {
      counter--;
      if (counter) return;
      if (sheet) {
        const s = sheet;
        document.adoptedStyleSheets = document.adoptedStyleSheets.filter((x) => x !== s);
        sheet = null;
      }
      tag?.parentNode?.removeChild(tag);
      tag = null;
    },
  };
};

export const styleHookSingleton = () => {
  const sheet = stylesheetSingleton();
  return (styles: string, isDynamic?: boolean) => {
    // eslint-disable-next-line react-hooks/exhaustive-deps
    useEffect(() => {
      sheet.add(styles);
      return () => sheet.remove();
    }, [styles && isDynamic]);
  };
};

export const styleSingleton = () => {
  const useStyle = styleHookSingleton();
  const Sheet: FC<{ styles: string; dynamic?: boolean }> = ({ styles, dynamic }) => {
    useStyle(styles, dynamic);
    return null;
  };
  return Sheet;
};
