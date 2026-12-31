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

  function isLockr(source) {
    // Never pass even a malformed Epix URL to an image tag or CSS.
    return typeof source === "string" && /^epix:/i.test(source.replaceAll(/\p{Cc}/gu, "").trimStart());
  }

  function isProfilePicture(source) {
    return typeof source === "string" && source.startsWith(profileRoot) &&
      profilePath.test(source.slice(profileRoot.length));
  }

  // A native image URL makes the browser's image actions work. Derive it
  // from the trusted wrapper origin and the exact, validated Lockr path.
  function pictureUrl(origin, source) {
    if (!origin) return null;
    var node = new URL(origin);
    var path = source.slice(("epix://" + profileAddress).length);
    if (node.hostname.endsWith(".epix")) {
      node.hostname = profileAddress + ".epix";
      return node.origin + path;
    }
    return node.origin + "/" + profileAddress + path;
  }

  async function requestPicture(frame, source) {
    // Prepare only this signed file. The HTTP read verifies the revision
    // again, even if the owner changes the picture between the two requests.
    var ready = await new Promise(function (resolve) {
      var timer = setTimeout(() => resolve(false), 30000);
      function finish(value) {
        clearTimeout(timer);
        resolve(value === true);
      }
      try {
        var result = frame.cmd("publicFileGet", {url: source, prepare_only: true}, finish);
        result?.then?.(finish, () => finish(false));
      } catch {
        finish(false);
      }
    });
    return ready ? pictureUrl(await wrapperFor(frame), source) : null;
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
    if (lockr) element.removeAttribute("crossorigin");
    paint(element, thumbnail || displayUrl(source, size), background);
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
