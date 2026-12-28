// Vendored by xites. A Lockr reference is a signed file request. Only
// ordinary image URLs can fall back to the browser on older nodes.
(function (root) {
  "use strict";
  var bindings = new WeakMap();
  var caches = new WeakMap();
  var MAX_THUMBNAILS = 96;
  var THUMBNAIL_TTL_MS = 5 * 60 * 1000;
  var capabilities = new WeakMap();

  var profileAddress = "epix1da5w4e578naeam55ww0uz4mfm0qplh9khr0vdff4et43ag0rykaqaza802";
  var profileRoot = "epix://" + profileAddress + "/data/users/";
  var profilePath = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\.epix\/avatar\.png\?sha512=[a-f0-9]{64}$/;
  var MAX_PICTURE_BYTES = 256 * 1024;

  function isLockr(source) {
    // Never pass even a malformed Epix URL to an image tag or CSS.
    return typeof source === "string" && /^epix:/i.test(source.replaceAll(/\p{Cc}/gu, "").trimStart());
  }

  function isProfilePicture(source) {
    return typeof source === "string" && source.startsWith(profileRoot) &&
      profilePath.test(source.slice(profileRoot.length));
  }

  function profilePng(value) {
    if (typeof value !== "string" || value.length > 4 * Math.ceil(MAX_PICTURE_BYTES / 3)) return null;
    try {
      // The node verifies the signed digest. Bound the decoder's input and
      // pixel allocation independently before giving it to the browser.
      var bytes = atob(value);
      if (bytes.length > MAX_PICTURE_BYTES || !bytes.startsWith("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")) return null;
      var dimensions = new DataView(Uint8Array.from(bytes.slice(16, 24), ch => ch.codePointAt(0)).buffer);
      var width = dimensions.getUint32(0);
      if (!width || width > 256 || width !== dimensions.getUint32(4)) return null;
      return "data:image/png;base64," + value;
    } catch {
      return null;
    }
  }

  function requestPicture(frame, source) {
    return new Promise(function (resolve) {
      var timer = setTimeout(() => resolve(null), 30000);
      function finish(value) {
        clearTimeout(timer);
        resolve(profilePng(value));
      }
      try {
        var result = frame.cmd("publicFileGet", {url: source}, finish);
        result?.then?.(finish, () => finish(null));
      } catch {
        finish(null);
      }
    });
  }

  function eligible(source, size) {
    if (typeof source !== "string" || source.length > 2048 || !Number.isInteger(size) || size < 1 || size > 128) return false;
    try {
      var url = new URL(source);
      return /^https?:$/.test(url.protocol) && !url.username && !url.password;
    } catch {
      // Relative and legacy image paths use the existing display path.
      return false;
    }
  }

  function displayUrl(source, size) {
    if (!eligible(source, size)) return source;
    var url = new URL(source);
    if (!/(^|\.)gravatar\.com$/i.test(url.hostname) ||
        !/^\/avatar\/(?:[a-f\d]{32}|[a-f\d]{64})(?:\.jpg)?\/?$/i.test(url.pathname)) return source;
    url.searchParams.delete("size");
    url.searchParams.set("s", String(size));
    return url.href;
  }

  function wrapperOrigin(info) {
    if (info?.version !== 1 || typeof info.origin !== "string") return null;
    try {
      var url = new URL(info.origin);
      return /^https?:$/.test(url.protocol) && info.origin === url.origin ? url.origin : null;
    } catch {
      // Invalid or missing capability metadata selects ordinary image display.
      return null;
    }
  }

  function wrapperFor(frame) {
    if (capabilities.has(frame)) return capabilities.get(frame);
    var check = new Promise(function (resolve) {
      var timer = setTimeout(function () { capabilities.delete(frame); resolve(null); }, 900);
      function reply(info) { clearTimeout(timer); resolve(wrapperOrigin(info)); }
      try {
        var result = frame.cmd("wrapperAvatarThumbnailVersion", {}, reply);
        if (result && typeof result.then === "function") result.then(reply, function () { reply(null); });
      } catch {
        // A disconnected or legacy bridge may throw before invoking its callback.
        reply(null);
      }
    });
    capabilities.set(frame, check);
    return check;
  }

  function identity(frame) {
    return frame?.user_identity_generation ?? frame?.site_info?.auth_address;
  }

  // Remounting a card can reuse a successful thumbnail. Swapping maps
  // isolates replies still in flight at an account change.
  function cacheFor(frame) {
    var cache = caches.get(frame);
    var generation = identity(frame);
    if (!cache || cache.generation !== generation) {
      cache = {generation, pending: new Map(), ready: new Map()};
      caches.set(frame, cache);
    }
    return cache;
  }

  function get(source, size, frame) {
    frame = frame || root.Page;
    if (root.parent === root || typeof frame?.cmd !== "function") return Promise.resolve(null);
    var picture = isProfilePicture(source);
    if (!picture && !eligible(source, size)) return Promise.resolve(null);
    var {pending, ready} = cacheFor(frame);
    // A Lockr picture is already a bounded square. Different display sizes
    // share one read of that exact revision.
    var key = picture ? source : JSON.stringify([source, size]);
    var cached = ready.get(key);
    ready.delete(key);
    if (cached?.expires > Date.now()) {
      ready.set(key, cached);
      return Promise.resolve(cached.thumbnail);
    }
    if (pending.has(key)) return pending.get(key);
    var read = picture ? requestPicture(frame, source) : requestThumbnail(frame, source, size);
    var request = read.then(function (thumbnail) {
      if (thumbnail) {
        if (ready.size >= MAX_THUMBNAILS) ready.delete(ready.keys().next().value);
        ready.set(key, {thumbnail: thumbnail, expires: Date.now() + THUMBNAIL_TTL_MS});
      }
      return thumbnail;
    }).finally(function () { pending.delete(key); });
    pending.set(key, request);
    return request;
  }

  function requestThumbnail(frame, source, size) {
    return wrapperFor(frame).then(function (origin) {
      if (!origin || typeof MessageChannel !== "function") return null;
      return new Promise(function (resolve) {
        // WindowProxy survives navigation. A transferred port delivers the
        // image only to the document that actually asked for it.
        var channel = new MessageChannel();
        function finish(png) {
          clearTimeout(timer);
          channel.port1.close();
          resolve(typeof png === "string" && png.length <= 100000 &&
            /^data:image\/png;base64,[A-Za-z0-9+/]+=*$/.test(png) ? png : null);
        }
        var timer = setTimeout(function () { finish(null); }, 16000);
        channel.port1.onmessage = function (event) { finish(event.data?.thumbnail); };
        try {
          root.parent.postMessage({cmd: "wrapperGetAvatarThumbnail", id: 0,
            wrapper_nonce: frame.wrapper_nonce, params: {url: source, size: size}}, origin, [channel.port2]);
        } catch { channel.port2.close(); finish(null); }
      });
    });
  }

  function paint(element, source, background) {
    if (background) {
      // Serialize a single CSS string even for legacy relative URLs.
      var escaped = source.replaceAll(/["\\\p{Cc}]/gu, function (ch) {
        return "\\" + ch.codePointAt(0).toString(16) + " ";
      });
      element.style.backgroundImage = source ? 'url("' + escaped + '")' : "";
    } else if (source) {
      element.setAttribute("referrerpolicy", "no-referrer");
      element.setAttribute("src", source);
    } else {
      element.removeAttribute("src");
    }
  }

  // The browser only sees the decoded preview. Keep its copy action tied to
  // the verified revision, including avatars painted as CSS backgrounds.
  function preview(element, binding) {
    return binding.background ? element.style.backgroundImage : element.getAttribute?.("src");
  }

  function displayedPicture(element) {
    var binding = bindings.get(element);
    return binding?.picture && binding.generation === identity(binding.frame) &&
      element.isConnected && preview(element, binding) === binding.picture;
  }

  async function copyAddress(doc, source) {
    // Embedded Xites may lack clipboard-write permission. A user-initiated
    // copy event works inside the frame without extending that permission.
    var handled = false;
    function write(event) {
      if (!event.clipboardData) return;
      event.clipboardData.setData("text/plain", source);
      event.preventDefault();
      handled = true;
    }
    doc.addEventListener("copy", write, true);
    try {
      if (doc.execCommand?.("copy") && handled) return true;
    } catch { /* Try the async clipboard below. */ }
    finally { doc.removeEventListener("copy", write, true); }
    try {
      await root.navigator.clipboard.writeText(source);
      return true;
    } catch { return false; }
  }

  function addressMenu() {
    var doc = root.document;
    var menu = doc.createElement("div");
    var button = doc.createElement("button");
    var hint = doc.createElement("div");
    menu.style.cssText = "position:fixed;inset:auto;margin:0;z-index:2147483647;padding:5px;border-radius:10px;" +
      "background:Canvas;color:CanvasText;border:1px solid #8886;box-shadow:0 5px 20px #0003;" +
      "font:14px/1.4 system-ui,sans-serif;max-width:calc(100vw - 12px);box-sizing:border-box";
    button.type = "button";
    button.textContent = "Copy image address";
    button.style.cssText = "display:block;width:100%;border:0;border-radius:6px;padding:8px 10px;color:inherit;" +
      "font:inherit;text-align:left;background:#80808020;cursor:pointer;outline:1px solid #80808044";
    hint.textContent = "Shift + right-click for browser menu";
    hint.style.cssText = "padding:6px 10px 3px;font-size:12px;opacity:.8";
    menu.append(button, hint);
    return {menu, button, hint};
  }

  function offerSelection(menu, button, hint, source) {
    var field = root.document.createElement("input");
    field.readOnly = true;
    field.value = source;
    field.style.cssText = "box-sizing:border-box;width:100%;user-select:text";
    field.setAttribute("aria-label", "Lockr image address");
    hint.textContent = "Copy the selected address manually";
    menu.prepend(field);
    field.focus();
    field.select();
    button.remove();
  }

  function showAddressMenu(event) {
    if (event.shiftKey || event.defaultPrevented) return;
    var element = event.composedPath().find(displayedPicture);
    if (!element) return;
    event.preventDefault();
    event.stopPropagation();
    var binding = bindings.get(element);
    var {menu, button, hint} = addressMenu();
    function close() {
      // Removing a focused button can itself fire focusout.
      if (binding.dismiss !== close) return;
      binding.dismiss = null;
      menu.remove();
    }
    binding.dismiss?.();
    binding.dismiss = close;
    menu.onkeydown = key => {
      if (key.key === "Escape") {
        key.stopPropagation();
        close();
      }
    };
    menu.addEventListener("focusout", change => {
      if (!menu.contains(change.relatedTarget)) close();
    });
    button.onclick = async action => {
      if (!action.isTrusted || !displayedPicture(element) || bindings.get(element) !== binding) return close();
      var copied = await copyAddress(root.document, binding.source);
      if (!menu.isConnected) return;
      if (!copied) return offerSelection(menu, button, hint, binding.source);
      button.setAttribute("aria-live", "polite");
      button.textContent = "Address copied";
      setTimeout(close, 900);
    };
    root.document.body.append(menu);
    menu.style.left = Math.max(4, Math.min(event.clientX, root.innerWidth - menu.offsetWidth - 8)) + "px";
    menu.style.top = Math.max(4, Math.min(event.clientY, root.innerHeight - menu.offsetHeight - 8)) + "px";
    button.focus({preventScroll: true});
  }

  // Some Xites open the account switcher on mousedown, before contextmenu.
  root.document?.addEventListener?.("mousedown", event => {
    if (event.button === 2 && event.composedPath().some(displayedPicture)) event.stopPropagation();
  }, true);
  root.document?.addEventListener?.("contextmenu", showAddressMenu, true);

  function visible(element, binding) {
    if (!root.IntersectionObserver) return Promise.resolve(element.isConnected !== false);
    return new Promise(function (resolve) {
      var observer = new root.IntersectionObserver(function (entries) {
        if (element.isConnected === false) finish(false);
        else if (entries.some(entry => entry.isIntersecting)) finish(true);
      });
      function finish(ready) {
        observer.disconnect();
        binding.cancel = null;
        resolve(ready);
      }
      binding.cancel = () => finish(false);
      observer.observe(element);
    });
  }

  async function render(element, binding) {
    var {source, size, frame, generation, background} = binding;
    var current = () => bindings.get(element) === binding && identity(frame) === generation;
    var lockr = isLockr(source);
    if (lockr && !isProfilePicture(source)) return unavailable(element, background);
    if (lockr && !(await visible(element, binding))) return;
    if (!current()) return;
    var thumbnail = await get(source, size, frame);
    if (!current()) return;
    if (lockr && !thumbnail) return unavailable(element, background);
    paint(element, thumbnail || displayUrl(source, size), background);
    if (lockr) binding.picture = preview(element, binding);
  }

  function unavailable(element, background) {
    if (background) element.setAttribute?.("data-avatar-missing", "");
    else if (element.dispatchEvent) element.dispatchEvent(new Event("error"));
  }

  function bind(element, source, size, options) {
    source = typeof source === "string" ? source : "";
    var background = !!options?.background;
    var frame = options?.frame || root.Page;
    var generation = identity(frame);
    var previous = bindings.get(element);
    if (previous && previous.frame === frame && previous.generation === generation &&
        previous.source === source && previous.size === size && previous.background === background) return previous.done;
    previous?.cancel?.();
    previous?.dismiss?.();
    if (previous?.background) element.removeAttribute?.("data-avatar-missing");
    var current = {source, size, background, frame, generation};
    bindings.set(element, current);
    if (previous || !source) paint(element, "", previous?.background ?? background);
    if (!source) { current.done = Promise.resolve(); return current.done; }
    current.done = render(element, current);
    return current.done;
  }

  root.EpixAvatar = {get, bind, isLockr, isProfilePicture, profileAddress};
})(window);
