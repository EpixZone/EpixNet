
/* ---- Class.coffee ---- */


(function() {
  var Class,
    slice = [].slice;

  Class = (function() {
    function Class() {}

    Class.prototype.trace = true;

    Class.prototype.log = function() {
      var args;
      args = 1 <= arguments.length ? slice.call(arguments, 0) : [];
      if (!this.trace) {
        return;
      }
      if (typeof console === 'undefined') {
        return;
      }
      args.unshift("[" + this.constructor.name + "]");
      console.log.apply(console, args);
      return this;
    };

    Class.prototype.logStart = function() {
      var args, name;
      name = arguments[0], args = 2 <= arguments.length ? slice.call(arguments, 1) : [];
      if (!this.trace) {
        return;
      }
      this.logtimers || (this.logtimers = {});
      this.logtimers[name] = +(new Date);
      if (args.length > 0) {
        this.log.apply(this, ["" + name].concat(slice.call(args), ["(started)"]));
      }
      return this;
    };

    Class.prototype.logEnd = function() {
      var args, ms, name;
      name = arguments[0], args = 2 <= arguments.length ? slice.call(arguments, 1) : [];
      ms = +(new Date) - this.logtimers[name];
      this.log.apply(this, ["" + name].concat(slice.call(args), ["(Done in " + ms + "ms)"]));
      return this;
    };

    return Class;

  })();

  window.Class = Class;

}).call(this);

/* ---- Pull-down console ---- */

(function() {
  const filters = {All: "", Info: "INFO", Warning: "WARNING", Error: "ERROR"};
  const limit = 300; // Matches the node's recent-log capacity.

  function parseLine(raw) {
    const match = /^\[([^\]]+)\]\s+(\S+)\s+(\S+)\s+([\s\S]*)$/.exec(raw);
    return match ? {time: match[1], level: match[2], source: match[3], message: match[4], raw}
                 : {time: "", level: "", source: "", message: raw, raw};
  }

  function matchesLevel(level, choice) {
    return !choice || level === choice || (level === "CRITICAL" && choice === "ERROR") ||
           (level === "WARN" && choice === "WARNING");
  }

  function span(className, text) {
    const node = document.createElement("span");
    node.className = className;
    node.textContent = text;
    return node;
  }

  class Console extends Class {
    constructor(sidebar) {
      super();
      this.sidebar = sidebar;
      this.wrapper = sidebar.wrapper;
      this.container = this.tag = null;
      this.opened = false;
      this.view = "logs";
      this.filter = "All";
      this.paused = false;
      this.lines = [];
      this.revision = 0;
      this.streamId = null;
      const previous = this.wrapper.handleMessageWebsocket.bind(this.wrapper);
      this.wrapper.handleMessageWebsocket = message => {
        if (message.cmd === "logLineAdd") {
          // A delayed event from a retired stream also belongs only to this console.
          if (this.streamId != null && message.params.stream_id === this.streamId) this.append(message.params.lines);
          return;
        }
        return previous(message);
      };
      const socket = this.wrapper.ws;
      const opened = socket.onOpen, closed = socket.onClose;
      socket.onOpen = event => {
        if (opened) opened.call(socket, event);
        if (this.container && this.view === "logs" && !this.paused && !this.loading) this.startStream();
      };
      socket.onClose = event => {
        if (closed) closed.call(socket, event);
        this.streamId = null; // The server releases the stream with its connection.
        this.stopStream();
        if (this.container) this.updateToolbar();
      };
      this.wrapper.event_xite_info?.done(() => {
        if (this.container && this.view === "evx") this.select("evx", this.filter);
      });
      const navigate = () => {
        if (/^#EpixNet:Console(?:$|:)/.test(window.location.hash)) {
          if (this.opened) this.selectFromHash();
          else this.open();
        }
      };
      window.addEventListener("hashchange", navigate);
      if (window.location.hash.startsWith("#EpixNet:Console")) setTimeout(navigate, 10);
    }

    createHtmltag() {
      if (this.container) {
        clearTimeout(this.cleanupTimer);
        this.selectFromHash();
        return;
      }
      this.container = $('<div class="console-container"><section class="console" aria-label="Node console">' +
        '<div class="console-top"><header class="console-bar"><div class="console-brand"><img src="/uimedia/img/logo.svg" alt="">EpixNet</div>' +
        '<span class="console-bar-title">Node console</span><button type="button" class="console-close" aria-label="Close console">' +
        '<span aria-hidden="true">×</span> Close</button></header><div class="console-workspace">' +
        '<div class="console-head"><div><h1>Node console</h1><p class="console-context"></p></div>' +
        '<nav class="console-tabs" aria-label="Console views"><a href="#EpixNet:Console:All" data-view="logs">Logs</a>' +
        '<a href="#EpixNet:Console:EVX" data-view="evx">EVX</a></nav></div>' +
        '<section class="console-logs" aria-label="Node logs"><div class="console-log-list"><div class="console-tools">' +
        '<div class="console-tool-title"><h2>Log entries</h2><span class="console-live"></span></div>' +
        '<div class="console-searchbar"><input class="console-search" type="search" aria-label="Filter log text" placeholder="Filter log text">' +
        '<button class="console-pause" type="button" aria-pressed="false">Pause</button></div>' +
        '<div class="console-filters" role="group" aria-label="Log severity"></div></div>' +
        '<div class="console-text" aria-label="Recent log entries"></div><p class="console-empty" role="status"></p>' +
        '<p class="console-count"></p></div><aside class="console-log-detail" aria-label="Log entry details"></aside></section>' +
        '<section class="console-evx" aria-label="EVX" hidden></section></div></div></section></div>');
      this.container.appendTo(this.wrapper.chrome.element);
      this.tag = this.container.find(".console");
      this.text = this.container.find(".console-text")[0];
      this.empty = this.container.find(".console-empty")[0];
      this.detail = this.container.find(".console-log-detail")[0];
      this.query = "";
      this.container.on("input", ".console-search", event => {
        this.query = event.currentTarget.value.trim().toLowerCase();
        this.renderRows();
      }).on("click", ".console-row", event => this.selectEntry(event.currentTarget, true))
        .on("keydown", ".console-row", event => {
          const row = event.currentTarget;
          const next = {ArrowDown:row.nextElementSibling, ArrowUp:row.previousElementSibling,
            Home:this.text.firstElementChild, End:this.text.lastElementChild}[event.key];
          if (next) {
            event.preventDefault();
            next.focus();
            this.selectEntry(next, false);
          }
        });
      for (const name of Object.keys(filters)) {
        $("<button>", {type:"button", "data-filter":name}).text(name).appendTo(this.container.find(".console-filters"));
      }
      this.container.on("click", "[data-view]", event => {
        event.preventDefault();
        const view = event.currentTarget.dataset.view;
        this.select(view, this.filter);
        this.setHash(view === "evx" ? "EVX" : this.filter);
      }).on("click", "[data-filter]", event => {
        this.select("logs", event.currentTarget.dataset.filter);
        this.setHash(this.filter);
      }).on("click", ".console-pause", () => {
        this.paused = !this.paused;
        if (this.paused) this.stopStream();
        else this.startStream();
        this.updateToolbar();
      }).on("click", ".console-close", () => this.close())
        .on("keydown", event => {
          if (event.key === "Escape" && !event.isDefaultPrevented()) {
            event.preventDefault();
            if (this.container.hasClass("console-show-detail") && this.detail.querySelector(".console-back")?.offsetWidth) this.showList();
            else this.close();
          }
        }).on("click", event => { if (event.target === this.container[0]) this.close(); });
      this.selectFromHash();
    }

    setHash(suffix) {
      const hash = "#EpixNet:Console:" + suffix;
      if (window.location.hash !== hash) window.history.replaceState(window.history.state, "", hash);
    }

    selectFromHash() {
      const name = window.location.hash.split(":")[2];
      this.select(name === "EVX" ? "evx" : "logs", Object.hasOwn(filters, name) ? name : this.filter);
    }

    select(view, filter) {
      const changed = this.view !== view;
      const filterChanged = this.filter !== filter;
      this.view = view;
      this.filter = filter;
      this.container.find("[data-view]").each((_, el) => {
        if (el.dataset.view === view) el.setAttribute("aria-current", "page");
        else el.removeAttribute("aria-current");
      });
      this.container.find(".console-logs").prop("hidden", view !== "logs");
      this.container.find(".console-evx").prop("hidden", view !== "evx");
      const info = this.wrapper.xite_info;
      this.container.find(".console-context").text(view === "logs" ? "Local node · Times in UTC" : (info?.content?.title || info?.address || "Current xite"));
      if (view === "evx") {
        if (changed) this.stopStream();
        if (!this.evx) this.evx = new window.EvxConsoleView(this.wrapper, this.container.find(".console-evx")[0]);
        this.evx.show();
      } else {
        if (this.evx) this.evx.hide();
        this.updateToolbar();
        if (changed || filterChanged || !this.text.childElementCount) this.renderRows();
        if (!this.paused && this.streamId == null && !this.loading) this.startStream();
      }
    }

    updateToolbar() {
      this.container.find("[data-filter]").each((_, el) => el.setAttribute("aria-pressed", String(el.dataset.filter === this.filter)));
      this.container.find(".console-pause").text(this.paused ? "Resume" : "Pause")
        .attr("aria-pressed", String(this.paused));
      const status = this.paused ? "Paused" : !this.wrapper.ws.connected ? "Disconnected" :
        this.streamId != null ? "Live view" : this.loading ? "Connecting…" : "Offline";
      this.container.find(".console-live").text(status).toggleClass("is-paused", status !== "Live view");
    }

    stopStream() {
      ++this.revision;
      this.loading = false;
      if (this.streamId != null) this.wrapper.ws.cmd("consoleLogStreamRemove", {stream_id:this.streamId});
      this.streamId = null;
    }

    startStream() {
      this.stopStream();
      if (!this.wrapper.ws.connected) return;
      const generation = this.revision;
      this.loading = true;
      this.updateToolbar();
      const ws = this.wrapper.ws;
      ws.cmd("consoleLogRead", {filter:"", read_size:32768}, snapshot => {
        if (generation !== this.revision) return;
        if (!snapshot || !Array.isArray(snapshot.lines)) {
          this.loading = false;
          this.empty.textContent = "Could not read the node log.";
          this.updateToolbar();
          return;
        }
        const selected = this.selectedRow;
        this.lines = snapshot.lines.slice(-limit).map(parseLine);
        this.selectedRow = selected && (this.lines.find(row => row.raw === selected.raw) || selected);
        this.renderRows();
        ws.cmd("consoleLogStream", {filter:""}, stream => {
          if (generation !== this.revision) {
            if (stream?.stream_id != null) ws.cmd("consoleLogStreamRemove", {stream_id:stream.stream_id});
            return;
          }
          this.loading = false;
          this.streamId = stream?.stream_id ?? null;
          this.updateToolbar();
          this.updateList();
        });
      });
    }

    matches(row) {
      return matchesLevel(row.level, filters[this.filter]) && (!this.query || row.raw.toLowerCase().includes(this.query));
    }

    append(lines) {
      if (this.view !== "logs" || this.paused || !this.container || !Array.isArray(lines)) return;
      const wasAtTop = this.text.scrollTop < 4;
      const batch = document.createDocumentFragment();
      for (const raw of lines) {
        const row = parseLine(raw);
        this.lines.push(row);
        if (this.matches(row)) batch.prepend(this.rowElement(row));
      }
      this.text.prepend(batch);
      for (const row of this.lines.splice(0, Math.max(0, this.lines.length - limit))) {
        if (this.matches(row)) this.text.lastElementChild?.remove();
      }
      if (wasAtTop) this.text.scrollTop = 0;
      this.updateList();
    }

    renderRows() {
      const selected = this.selectedRow;
      const rows = this.lines.filter(row => this.matches(row)).reverse();
      this.text.replaceChildren(...rows.map(row => this.rowElement(row)));
      if (selected && !this.matches(selected)) this.clearDetail();
      this.updateList();
    }

    updateList() {
      const count = this.text.childElementCount;
      this.container.find(".console-count").text(count + (count === 1 ? " entry" : " entries") + " shown. Times in UTC.");
      this.empty.textContent = count ? "" : this.loading ? "Loading logs…" :
        this.query || this.filter !== "All" ? "No matching log entries." : "No log entries yet.";
      if (!count && !this.selectedRow) this.clearDetail();
      if (!count) return;
      const current = this.text.querySelector('[aria-current="true"]');
      if (current) current.tabIndex = 0;
      else if (!this.selectedRow) this.selectEntry(this.text.firstElementChild, false);
      else this.text.firstElementChild.tabIndex = 0;
    }

    rowElement(row) {
      const element = document.createElement("button");
      element.type = "button";
      element.className = "console-row";
      element.logEntry = row;
      element.dataset.level = row.level.toUpperCase();
      element.tabIndex = -1;
      if (this.selectedRow === row) element.setAttribute("aria-current", "true");
      element.append(span("console-row-level", this.levelLabel(row)), span("console-row-time", row.time),
        span("console-row-message", row.message));
      return element;
    }

    levelLabel(row) {
      return row.level ? row.level[0].toUpperCase() + row.level.slice(1).toLowerCase() : "Log";
    }

    selectEntry(element, userSelected) {
      const row = element.logEntry;
      const previous = this.text.querySelector('[aria-current="true"]');
      if (previous) { previous.removeAttribute("aria-current"); previous.tabIndex = -1; }
      element.setAttribute("aria-current", "true");
      element.tabIndex = 0;
      this.selectedRow = row;
      const header = document.createElement("div");
      header.className = "console-detail-head";
      const back = document.createElement("button");
      back.type = "button";
      back.className = "console-back";
      back.textContent = "‹ Back";
      back.addEventListener("click", () => this.showList());
      const title = document.createElement("h2");
      title.textContent = "Log details";
      const copy = document.createElement("button");
      copy.type = "button";
      copy.className = "console-copy";
      copy.textContent = "Copy entry";
      copy.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(row.raw);
          copy.textContent = "Copied";
        } catch {
          const range = document.createRange();
          range.selectNodeContents(original);
          const selection = window.getSelection();
          selection.removeAllRanges();
          selection.addRange(range);
          copy.textContent = "Text selected";
        }
      });
      header.append(back, title, copy);
      const level = span("console-detail-level", this.levelLabel(row));
      level.dataset.level = row.level.toUpperCase();
      const message = document.createElement("h3");
      message.textContent = row.message;
      const fields = document.createElement("dl");
      for (const [label, value] of [["Time (UTC)", row.time], ["Source", row.source]]) {
        if (!value) continue;
        const group = document.createElement("div"), key = document.createElement("dt"), item = document.createElement("dd");
        key.textContent = label;
        item.textContent = value;
        group.append(key, item);
        fields.append(group);
      }
      const originalTitle = document.createElement("h4");
      originalTitle.textContent = "Original entry";
      const original = document.createElement("pre");
      original.textContent = row.raw;
      this.detail.replaceChildren(header, level, message, fields, originalTitle, original);
      if (userSelected) {
        this.container.addClass("console-show-detail");
        if (back.offsetWidth) back.focus({preventScroll:true});
      }
    }

    showList() {
      this.container.removeClass("console-show-detail");
      const target = this.text.querySelector('[aria-current="true"]') || this.text.firstElementChild || this.container.find(".console-search")[0];
      target.focus({preventScroll:true});
    }

    clearDetail() {
      this.selectedRow = null;
      this.container.removeClass("console-show-detail");
      this.detail.replaceChildren(span("console-detail-empty", "Select a log entry to see its details."));
    }

    open() {
      if (this.opened) return;
      this.sidebar.startDrag();
      this.sidebar.moved("y");
      this.sidebar.fixbutton_targety = this.sidebar.page_height - this.sidebar.fixbutton_inity - this.sidebar.fixbutton_bottom;
      this.sidebar.stopDrag();
    }

    close() {
      if (!this.opened) return;
      if (location.hash.startsWith("#EpixNet:Console")) history.replaceState(history.state, "", location.pathname + location.search);
      this.sidebar.move_lock = "y";
      this.sidebar.startDrag();
      this.sidebar.stopDrag();
    }

    onOpened() {
      this.sidebar.onClosed();
      this.container.find('[data-view][aria-current="page"]')[0].focus({preventScroll:true});
    }

    onClosed() {
      $(document.body).removeClass("body-console");
      this.stopStream();
      if (this.evx) this.evx.hide();
      if (this.container && this.container[0].contains(document.activeElement)) {
        this.sidebar.fixbutton.find(".fixbutton-bg")[0].focus({preventScroll:true});
      }
    }

    cleanup() {
      if (this.evx) this.evx.destroy();
      this.evx = null;
      if (this.container) this.container.remove();
      this.container = this.tag = null;
      this.lines = [];
      this.selectedRow = null;
      this.paused = false;
    }

    stopDragY() {
      if (!this.tag) return;
      const opened = this.sidebar.fixbutton_targety !== this.sidebar.fixbutton_inity;
      const y = opened ? this.sidebar.fixbutton_targety - this.sidebar.fixbutton_inity : 0;
      this.opened = opened;
      if (opened) this.onOpened();
      else this.onClosed();
      this.tag.css({transition:"transform 0.3s ease-out", transform:"translateY(" + y + "px)"});
      clearTimeout(this.cleanupTimer);
      if (!opened) this.cleanupTimer = setTimeout(() => { if (!this.opened) this.cleanup(); }, 315);
    }
  }
  window.Console = Console;
})();

/* ---- Menu.coffee ---- */


(function() {
  var Menu,
    slice = [].slice;

  Menu = (function() {
    function Menu(button, chrome) {
      this.button = button;
      this.chrome = chrome;
      this.elem = $(".menu.template").clone().removeClass("template");
      this.elem.appendTo(this.chrome.element);
      this.items = [];
    }

    Menu.prototype.show = function() {
      if (window.visible_menu && window.visible_menu.button[0] === this.button[0]) {
        window.visible_menu.hide();
        return this.hide();
      } else {
        const compact = this.chrome.element.classList.contains("controls-compact-menu");
        const position = this.chrome.position(this.button[0]);
        this.elem.css({
          "top": position.top + this.button.outerHeight(),
          "left": compact ? "" : position.left
        });
        this.button.addClass("menu-active");
        this.elem.addClass("visible");
        if (!compact && this.chrome.position(this.elem[0]).left + this.elem.width() + 20 > this.chrome.width) {
          this.elem.css("left", this.chrome.width - this.elem.width() - 20);
        }
        if (window.visible_menu) {
          window.visible_menu.hide();
        }
        return window.visible_menu = this;
      }
    };

    Menu.prototype.hide = function() {
      this.elem.removeClass("visible");
      this.button.removeClass("menu-active");
      return window.visible_menu = null;
    };

    Menu.prototype.addItem = function(title, cb) {
      var item;
      item = $(".menu-item.template", this.elem).clone().removeClass("template");
      item.html(title);
      item.on("click", (function(_this) {
        return function() {
          if (!cb(item)) {
            _this.hide();
          }
          return false;
        };
      })(this));
      item.appendTo(this.elem);
      this.items.push(item);
      return item;
    };

    Menu.prototype.log = function() {
      var args;
      args = 1 <= arguments.length ? slice.call(arguments, 0) : [];
      return console.log.apply(console, ["[Menu]"].concat(slice.call(args)));
    };

    return Menu;

  })();

  window.Menu = Menu;

  $("body").on("click", function(e) {
    if (window.visible_menu && e.target !== window.visible_menu.button[0] && $(e.target).parent()[0] !== window.visible_menu.elem[0]) {
      return window.visible_menu.hide();
    }
  });

}).call(this);

/* ---- Prototypes.coffee ---- */


(function() {
  String.prototype.startsWith = function(s) {
    return this.slice(0, s.length) === s;
  };

  String.prototype.endsWith = function(s) {
    return s === '' || this.slice(-s.length) === s;
  };

  String.prototype.capitalize = function() {
    if (this.length) {
      return this[0].toUpperCase() + this.slice(1);
    } else {
      return "";
    }
  };

  String.prototype.repeat = function(count) {
    return new Array(count + 1).join(this);
  };

  window.isEmpty = function(obj) {
    var key;
    for (key in obj) {
      return false;
    }
    return true;
  };

}).call(this);

/* ---- RateLimit.coffee ---- */


(function() {
  var call_after_interval, limits;

  limits = {};

  call_after_interval = {};

  window.RateLimit = function(interval, fn) {
    if (!limits[fn]) {
      call_after_interval[fn] = false;
      fn();
      return limits[fn] = setTimeout((function() {
        if (call_after_interval[fn]) {
          fn();
        }
        delete limits[fn];
        return delete call_after_interval[fn];
      }), interval);
    } else {
      return call_after_interval[fn] = true;
    }
  };

}).call(this);

/* ---- Scrollable.js ---- */


/* via http://jsfiddle.net/elGrecode/00dgurnn/ */

window.initScrollable = function (chrome) {

    var scrollContainer = document.querySelector('.scrollable'),
        scrollContentWrapper = document.querySelector('.scrollable .content-wrapper'),
        scrollContent = document.querySelector('.scrollable .content'),
        contentPosition = 0,
        scrollerBeingDragged = false,
        scroller,
        topPosition,
        normalizedPosition,
        scrollerHeight;

    function calculateScrollerHeight() {
        // *Calculation of how tall scroller should be
        var visibleRatio = scrollContainer.offsetHeight / scrollContentWrapper.scrollHeight;
        if (visibleRatio == 1)
            scroller.style.display = "none";
        else
            scroller.style.display = "block";
        return visibleRatio * scrollContainer.offsetHeight;
    }

    function moveScroller(evt) {
        // Move Scroll bar to top offset
        var scrollPercentage = evt.target.scrollTop / scrollContentWrapper.scrollHeight;
        topPosition = scrollPercentage * (scrollContainer.offsetHeight - 5); // 5px arbitrary offset so scroll bar doesn't move too far beyond content wrapper bounding box
        scroller.style.top = topPosition + 'px';
    }

    function startDrag(evt) {
        normalizedPosition = chrome.point(evt.pageX, evt.pageY).top;
        contentPosition = scrollContentWrapper.scrollTop;
        scrollerBeingDragged = true;
        window.addEventListener('mousemove', scrollBarScroll);
        return false;
    }

    function stopDrag(evt) {
        scrollerBeingDragged = false;
        window.removeEventListener('mousemove', scrollBarScroll);
    }

    function scrollBarScroll(evt) {
        if (scrollerBeingDragged === true) {
            evt.preventDefault();
            var mouseDifferential = chrome.point(evt.pageX, evt.pageY).top - normalizedPosition;
            var scrollEquivalent = mouseDifferential * (scrollContentWrapper.scrollHeight / scrollContainer.offsetHeight);
            scrollContentWrapper.scrollTop = contentPosition + scrollEquivalent;
        }
    }

    function updateHeight() {
        scrollerHeight = calculateScrollerHeight() - 10;
        scroller.style.height = scrollerHeight + 'px';
    }

    function createScroller() {
        // *Creates scroller element and appends to '.scrollable' div
        // create scroller element
        scroller = document.createElement("div");
        scroller.className = 'scroller';

        // determine how big scroller should be based on content
        scrollerHeight = calculateScrollerHeight() - 10;

        if (scrollerHeight / scrollContainer.offsetHeight < 1) {
            // *If there is a need to have scroll bar based on content size
            scroller.style.height = scrollerHeight + 'px';

            // append scroller to scrollContainer div
            scrollContainer.appendChild(scroller);

            // show scroll path divot
            scrollContainer.className += ' showScroll';

            // attach related draggable listeners
            scroller.addEventListener('mousedown', startDrag);
            window.addEventListener('mouseup', stopDrag);
        }

    }

    createScroller();


    // *** Listeners ***
    scrollContentWrapper.addEventListener('scroll', moveScroller);

    return updateHeight;
};

/* ---- Sidebar.coffee ---- */


(function() {
  var Sidebar, wrapper,
    bind = function(fn, me){ return function(){ return fn.apply(me, arguments); }; },
    extend = function(child, parent) { for (var key in parent) { if (hasProp.call(parent, key)) child[key] = parent[key]; } function ctor() { this.constructor = child; } ctor.prototype = parent.prototype; child.prototype = new ctor(); child.__super__ = parent.prototype; return child; },
    hasProp = {}.hasOwnProperty,
    indexOf = [].indexOf || function(item) { for (var i = 0, l = this.length; i < l; i++) { if (i in this && this[i] === item) return i; } return -1; };

  // These controllers live in the wrapper. Only native code builds a manifest
  // or uses a local key. The xite cannot initiate any of these commands.
  const epixWalletChain = "epix_1916-1";
  const walletHex = bytes => "0x" + Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");

  class PublishingPanel {
    constructor(sidebar, root, prefix) {
      this.sidebar = sidebar;
      this.wrapper = sidebar.wrapper;
      this.root = root;
      // A .epix serving alias and its signed root have the same owner.
      this.address = this.currentAddress();
      this.t = text => sidebar.t(text);
      this.get = id => root.querySelector("#" + id);
      this.statusText = this.get(prefix + "-status");
      this.retry = this.get(prefix + "-publish");
      this.get(prefix + "-refresh").onclick = () => this.refresh();
      this.retry.onclick = () => this.run(() => {
        this.checkContext();
        if (this.state?.revision !== this.lastSigned) throw new Error(this.t("Refresh before publishing."));
        return this.publish(this.lastSigned, this.lastPath);
      });
    }

    status(message, error = false) {
      this.queuedRoot = false;
      const status = this.statusText;
      status.textContent = this.t(message);
      status.classList.toggle("error", error);
      if (this.sidebar.scrollable) this.sidebar.scrollable();
      if (error && this.state && this.sidebar.opened && this.sidebar.properties_tab === "manage") {
        status.scrollIntoView({block: "nearest"});
      }
    }

    currentAddress() {
      const info = this.wrapper.xite_info;
      return (info.content && info.content.address) || info.address;
    }

    checkContext() {
      if (window.ui_restrict || this.root.hidden || !this.root.isConnected || !this.sidebar.opened || this.sidebar.properties_tab !== "manage" ||
          this.address !== this.currentAddress()) {
        throw new Error(this.t("The active xite changed. Open Manage and try again."));
      }
    }

    request(command, params) {
      const socket = this.wrapper.ws.ws;
      return new Promise((resolve, reject) => {
        const disconnected = () => reject(new Error(this.t("Connection interrupted. Refresh to check the latest xite state.")));
        if (!socket || socket.readyState !== WebSocket.OPEN) return disconnected();
        socket.addEventListener("close", disconnected, {once: true});
        this.wrapper.ws.cmd(command, params, result => {
          socket.removeEventListener("close", disconnected);
          if (result && !result.error) resolve(result);
          else reject(new Error(result && result.error || this.t("The request failed. Try again.")));
        });
      });
    }

    async run(operation) {
      if (this.busy) return;
      this.busy = true;
      this.root.setAttribute("aria-busy", "true");
      for (const el of this.root.querySelectorAll("button,input,textarea,select")) el.disabled = true;
      this.status("");
      try {
        await operation();
      } catch (error) {
        this.status(error.message || "Operation cancelled. Refresh to check the current signers.", true);
      } finally {
        this.busy = false;
        this.root.setAttribute("aria-busy", "false");
        for (const el of this.root.querySelectorAll("button,input,textarea,select")) el.disabled = false;
      }
    }

    async copyText(id, copied, fallback) {
      const output = this.get(id);
      try {
        await navigator.clipboard.writeText(output.value);
        this.status(copied);
      } catch {
        output.select();
        this.status(fallback);
      }
    }

    async confirm(address, message, caption, directory) {
      this.checkContext();
      const escape = value => this.sidebar.escapeText(value);
      let body = escape(this.t(message)) + "<br><br>" + escape(this.t("Xite")) +
        "<code>" + escape(this.address) + "</code>";
      if (directory) {
        body += escape(this.t("Directory")) + "<code>" + escape(directory) + "/</code>";
      }
      if (address) body += escape(this.t(directory ? "ML-DSA-65 fingerprint" : "Signer")) + "<code>" + escape(address) + "</code>";
      const style = directory ? "signer-confirm directory-confirm" : "signer-confirm";
      body = "<span class='" + style + "'>" + body + "</span>";
      const prompt = directory ? "directory-publisher" : "xite-signer";
      const choice = await new Promise(resolve => this.wrapper.displayChoice(prompt, body, [
        {value: "cancel", caption: this.t("Cancel"), safe: true},
        {value: "confirm", caption: this.t(caption)}
      ], resolve));
      this.checkContext();
      return choice === "confirm";
    }

    async publish(revision, path = "content.json", initialPath) {
      this.checkContext();
      this.lastSigned = revision;
      this.lastPath = path;
      this.retry.hidden = false;
      this.retry.textContent = this.t("Retry publishing");
      this.status("Signed locally. Publishing to peers…");
      // Reuse the signed manifest. Asking sitePublish to sign again would use a
      // different credential and could include other edits.
      // Offer the root grant first. An offline owner needs the signed
      // directory edition queued too, without granting inbox cleanup.
      let queued = false, legacy = false;
      for (const inner_path of initialPath ? [path, initialPath] : [path]) {
        this.checkContext();
        const result = await this.request("sitePublish", {inner_path, sign: false, publish_status: true});
        if (result === "ok") {
          legacy = true;
          continue;
        }
        if (result.published === true) continue;
        if (result.published !== false || result.queued !== true) {
          throw new Error(this.t("Signed locally. Retry publishing when peers are available."));
        }
        queued = true;
      }
      if (queued) {
        this.lastSigned = null;
        this.retry.hidden = true;
        this.status("Signed locally. EpixNet queued the update for automatic retry.");
        this.queuedRoot = path === "content.json" && !initialPath;
        return;
      }
      this.retry.textContent = this.t("Publish again");
      this.status(legacy ? "Signed locally. Check the publish notification for peer delivery." : "Changes published.");
    }
  }

  class XiteSigners extends PublishingPanel {
    constructor(sidebar, root) {
      super(sidebar, root, "signers");
      this.get("form-addsigner").onsubmit = event => {
        event.preventDefault();
        this.change("add", this.get("signer-address").value.trim());
      };
      this.get("signer-address").oninput = () => {
        if (this.state && this.adding !== !!this.get("signer-address").value.trim()) this.renderApprovals(this.state);
      };
      this.get("signers-required").onchange = event => {
        this.get("signers-apply").hidden = this.adding || Number(event.target.value) === this.state.signs_required;
      };
      this.get("signers-apply").onclick = () => this.changeThreshold();
      this.get("signers-load").onclick = () => this.loadApproval();
      this.get("signers-copy").onclick = () => this.copyText("signers-bundle",
        "Approval copied. Send it to the next signer.", "Copy the selected approval and send it to the next signer.");
      this.get("signers-clear").onclick = () => {
        this.sidebar.signerApproval = null;
        this.refresh();
      };
      this.get("signer-owner-sign").onclick = () => this.sign("owner", true);
      this.get("signer-local-sign").onclick = () => this.sign("local", true);
      this.get("signer-wallet-sign").onclick = () => this.sign("wallet", true);
      this.get("signer-wallet-connect").onclick = () => this.connectWallet();
      for (const method of ["local", "wallet"]) {
        this.get("signer-" + method + "-copy").onclick = async () => {
          const address = this.get("signer-" + method + "-address").textContent;
          try {
            await navigator.clipboard.writeText(address);
            this.status("Signing address copied.");
          } catch {
            this.status("Select the signing address and copy it manually.", true);
          }
        };
      }
    }

    refresh() {
      return this.run(async () => {
        this.get("signers-content").hidden = true;
        this.get("signers-publish").hidden = true;
        this.state = null;
        this.status("Checking delegated addresses…");
        const state = await this.request("siteSignerList", {});
        const saved = this.sidebar.signerApproval;
        if (saved?.owner === state.owner && saved.revision === state.revision) state.pending = saved.pending;
        this.render(state);
        this.status("");
      });
    }

    get native() {
      return this.wrapper.xite_info?.content?.epix_publisher?.v === 2;
    }

    eligible(address) {
      const {owner, signers, legacy_evx, pending} = this.state;
      return !!address && !pending?.approved.includes(address) &&
        (address === owner || (!legacy_evx && (pending?.signers || signers).includes(address)));
    }

    walletAllowed() {
      return this.eligible(this.wallet?.address);
    }

    policySummary(state) {
      const pending = state.pending;
      if (!pending.policy) return this.t("Local file update");
      const changes = [this.t("New signing rules") + " · " + pending.signs_required + " " +
        this.t("of") + " " + (pending.signers.length + 1)];
      for (const signer of pending.signers) {
        if (!state.signers.includes(signer)) changes.push(this.t("Add") + " " + signer);
      }
      for (const signer of state.signers) {
        if (!pending.signers.includes(signer)) changes.push(this.t("Remove") + " " + signer);
      }
      return changes.join("\n");
    }

    policy(state, manage) {
      if (this.native) return "Co-signers can help meet the root signature threshold. Every root update still requires both owner keys.";
      if (state.pending) return "";
      if (state.legacy_evx) return "The owner must remove and re-add earlier delegates to allow EVX updates.";
      if (state.signs_required > 1) return "Any combination of eligible addresses can sign the same update. Only the owner can change the list or threshold.";
      if (manage) return "Delegates can publish updates, including EVX code. Only the owner can change this list.";
      if (state.can_sign) return "";
      if (state.identity) return "Share your signing address with the owner to request access.";
      return "Select an identity in Overview or connect a wallet to get your signing address.";
    }

    renderApprovals(state) {
      const {pending, signers, signs_required: required} = state;
      const total = signers.length + 1;
      this.adding = !!this.get("signer-address").value.trim();
      const choices = total + Number(this.adding);
      const edit = state.can_manage && !pending && choices > 1 && !state.legacy && !state.legacy_evx;
      this.get("signers-threshold").querySelector("label").textContent =
        this.t(this.adding ? "Signatures required after adding" : "Signatures required");
      this.get("signers-threshold").hidden = !edit;
      const select = this.get("signers-required");
      select.replaceChildren();
      if (edit) {
        for (let i = this.adding ? required : 1; i <= choices; i++) {
          const label = i + " " + this.t("of") + " " + choices + " " + this.t("including owner");
          select.add(new Option(label, String(i), false, i === required));
        }
      }
      this.get("signers-apply").hidden = true;
      this.get("signers-count").hidden = edit || total === 1;
      this.get("signers-count").textContent = this.t(pending?.policy ? "Current threshold" : "Signatures required") + " · " + required +
        " " + this.t("of") + " " + total + " " + this.t("including owner");
      this.get("signers-transfer").hidden = !!pending || (total === 1 && state.can_manage) || !!state.legacy;
      this.get("signers-pending").hidden = !pending;
      this.get("signers-bundle").value = pending?.bundle || "";
      this.sidebar.signerApproval = pending ? {owner: state.owner, revision: state.revision, pending} : null;
      if (pending) {
        this.get("signers-progress").textContent = pending.approved.length + " " +
          this.t("of") + " " + pending.signs_required + " " + this.t("signed");
        this.get("signers-update").textContent = this.policySummary(state) + "\n" +
          this.t("Signed by") + " " + pending.approved.join("\n");
        this.get("signers-digest").textContent = "SHA-256 " + pending.digest;
      }
    }

    render(state) {
      if (state.owner !== this.address || !Array.isArray(state.signers) || !state.revision) {
        throw new Error(this.t("Could not verify the xite owner. Refresh and try again."));
      }
      this.state = state;
      this.renderApprovals(state);
      const manage = state.can_manage && !state.pending;
      const list = this.get("signers-list");
      list.replaceChildren();
      for (const address of state.signers) {
        const row = document.createElement("div"), key = document.createElement("code");
        row.className = "signer-row";
        key.dir = "ltr";
        key.textContent = address;
        row.append(key);
        if (manage) {
          const remove = document.createElement("button");
          remove.type = "button";
          remove.className = "link-right signer-remove";
          remove.textContent = this.t("Remove");
          remove.setAttribute("aria-label", this.t("Remove address") + " " + address);
          remove.onclick = () => this.change("remove", address);
          row.append(remove);
        } else if (address === state.identity) {
          const label = document.createElement("span");
          label.textContent = this.t("You");
          row.append(label);
        }
        list.append(row);
      }
      this.get("form-addsigner").hidden = !manage;
      const local = state.pending ? this.eligible(state.identity) : state.can_sign;
      this.root.querySelector("h2").textContent = this.t(this.native ? "Root co-signers" : "Delegated addresses");
      this.get("signers-policy").textContent = this.t(this.policy(state, manage));
      this.get("signer-local").hidden = state.can_manage || !!local || !state.identity;
      this.get("signer-local-address").textContent = state.identity || "";
      this.get("signer-local-sign").hidden = !local;
      this.get("signer-owner-sign").hidden = !state.can_manage || state.signs_required === 1 || !this.eligible(state.owner);
      const final = (state.pending?.approved.length || 0) + 1 >= (state.pending?.signs_required || state.signs_required);
      for (const id of ["signer-local-sign", "signer-wallet-sign"]) {
        this.get(id).textContent = this.t(final ? "Sign and publish" : "Sign update");
      }
      this.get("signer-wallet").hidden = false;
      this.get("signer-wallet-account").hidden = !this.wallet;
      this.get("signer-wallet-address").textContent = this.wallet ? this.wallet.address : "";
      this.get("signer-wallet-sign").hidden = !this.walletAllowed();
      this.get("signer-wallet-name").textContent = this.wallet?.name || "";
      this.get("signer-wallet-connect").textContent = this.t(this.wallet ? "Change wallet" : "Connect wallet");
      this.get("signers-content").hidden = false;
      this.get("signers-publish").hidden = !!state.pending || this.lastSigned !== state.revision;
    }

    loadApproval() {
      return this.run(async () => {
        this.checkContext();
        const input = this.get("signers-import");
        const bundle = input.value.trim();
        if (!bundle) throw new Error(this.t("Paste an approval from another signer."));
        const next = await this.request("siteSignerReview", {revision: this.state.revision, bundle});
        this.checkContext();
        this.render(next);
        input.value = "";
        this.get("signers-transfer").open = false;
        this.status("Approval verified. Review the update before signing.");
      });
    }

    async finish(next, publish = true) {
      this.render(next);
      if (next.pending) {
        this.status("Waiting for another signature. The published Xite is unchanged.");
        this.get("signers-progress").scrollIntoView({block: "nearest"});
      } else if (publish) await this.publish(next.revision);
      else this.status("Xite updates signed locally.");
    }

    changeThreshold() {
      return this.run(async () => {
        const state = this.state, required = Number(this.get("signers-required").value);
        if (!state.can_manage || state.pending || required === state.signs_required) return;
        const count = required + " " + this.t("of") + " " + (state.signers.length + 1);
        const message = this.t("Require") + " " + count + " " + this.t("signatures for Xite updates, including EVX code?") +
          " " + this.t("The owner counts as one signer and can change the threshold.") +
          " " + this.t(this.native ? "Both owner keys are always required." :
            required > 1 ? "The new rule takes effect once enough signers approve it." :
            "Each signer will be able to publish independently.");
        if (!await this.confirm(state.owner, message, "Set threshold")) return;
        await this.finish(await this.request("siteSignerChange", {action: "threshold", required, revision: state.revision}));
      });
    }

    change(action, signer) {
      return this.run(async () => {
        const state = this.state, add = action === "add";
        if (!state.can_manage || state.pending) throw new Error(this.t("The saved owner key is required."));
        if (!/^epix1[023456789acdefghjklmnpqrstuvwxyz]{38}$/.test(signer)) throw new Error(this.t("Enter a complete epix1 signing address."));
        if (signer === state.owner) throw new Error(this.t("The owner is always a signer."));
        if (add === state.signers.includes(signer)) throw new Error(this.t(add ? "This address is already a signer." : "Refresh the signer list."));
        if (!add && state.signs_required > state.signers.length) {
          throw new Error(this.t("Lower the signature threshold before removing this signer."));
        }
        const required = add ? Number(this.get("signers-required").value) || state.signs_required : state.signs_required;
        const raising = required > state.signs_required;
        const multiple = required > 1;
        const message = this.signerMessage(add, raising, required, state.signers.length);
        if (!await this.confirm(signer, message, multiple ? "Sign change" : add ? "Add and publish" : "Remove and publish")) return;
        const next = await this.request("siteSignerChange", {action, signer, revision: state.revision,
          ...(raising ? {required} : {})});
        if (add) this.get("signer-address").value = "";
        await this.finish(next);
      });
    }

    signerMessage(add, raising, required, signerCount) {
      if (this.native) {
        const operation = this.t(add ? "Add this root co-signer?" : "Remove this root co-signer?");
        const count = raising ? " " + this.t("New threshold") + " " + required + " " + this.t("of") + " " + (signerCount + 2) + "." : "";
        return operation + count + " " + this.t("Every root update still requires both owner keys.");
      }
      return raising ? this.t("Add this address and require") + " " + required + " " +
          this.t("of") + " " + (signerCount + 2) + " " +
          this.t("signatures for Xite updates, including EVX code? Both changes take effect together.") : required > 1 ? (add ?
          "Add this address as a signer for Xite updates, including EVX code? The threshold stays the same." :
          "Remove this address? The remaining signers must approve the change.") : add ?
          "This address can independently sign and publish all updates, including EVX code. Only the owner can add or remove addresses. Publish this list without pending file edits?" :
          "Remove signing access for this address and publish the list without pending file edits?";
    }

    // Only the trusted top frame may choose a provider or approve signing.
    async selectWallet() {
      const epix = window.keplr;
      const wallets = [];
      if (epix && ["enable", "getKey", "signEthereum"].every(key => typeof epix[key] === "function")) {
        wallets.push({name: "Epix Wallet", provider: epix, native: true});
        if (!this.wallet && !this.chooseNext) return wallets[0];
      }

      // Discovery only. The wrapper handles selection and never switches
      // networks or automatically requests access to a remembered account.
      const kit = sidebarEpixKit();
      for (const {provider, rdns, name} of await kit.getWallets()) {
        if (typeof provider?.request !== "function") continue;
        const isEpix = rdns === kit.EPIX_WALLET_RDNS || provider.isEpixWallet === true;
        if (wallets[0]?.native && (isEpix || provider === epix.ethereum)) continue;
        wallets.push({provider, name: isEpix ? "Epix Wallet" : name || this.t("Web3 wallet"), isEpix});
      }
      this.checkContext();
      if (!wallets.length) throw new Error(this.t("Open this xite with Epix Wallet or a Web3 wallet that supports message signing."));
      const preferred = wallets.find(wallet => wallet.isEpix);
      if (preferred && !this.wallet && !this.chooseNext) return preferred;
      if (wallets.length === 1) return wallets[0];
      const choices = wallets.map((wallet, i) => ({value: "wallet-" + i, caption: wallet.name}));
      const choice = await new Promise(resolve => this.wrapper.displayChoice("xite-wallet",
        this.sidebar.escapeText(this.t("Choose a wallet")), [
          {value: "cancel", caption: this.t("Cancel"), safe: true}, ...choices
        ], resolve));
      return wallets[choices.findIndex(item => item.value === choice)];
    }

    async walletAccount({native, provider}, connect = false) {
      let account, address;
      if (native) {
        if (connect) await provider.enable(epixWalletChain);
        const key = await provider.getKey(epixWalletChain);
        account = walletHex(key.address);
        address = key.bech32Address;
      } else {
        const accounts = await provider.request({method: connect ? "eth_requestAccounts" : "eth_accounts"});
        account = accounts?.[0];
      }
      if (!/^0x[0-9a-f]{40}$/i.test(account)) throw new Error(this.t("Select a wallet account and reconnect."));
      return {account: account.toLowerCase(), address};
    }

    connectWallet() {
      return this.run(async () => {
        this.checkContext();
        const selected = await this.selectWallet();
        if (!selected) return;
        this.checkContext();
        this.wallet = null;
        this.render(this.state);
        // A denial ends the request. Offer alternatives on the next click.
        this.chooseNext = true;
        const key = await this.walletAccount(selected, true);
        this.checkContext();
        const address = await this.request("siteSignerAddress", {account: key.account});
        this.checkContext();
        if (selected.native && key.address !== address) {
          throw new Error(this.t("The signing address does not match your Epix Wallet account."));
        }
        this.wallet = {...selected, account: key.account, address};
        this.render(this.state);
        this.status(this.walletAllowed() ? "Wallet authorized to sign." :
          this.state.legacy_evx && this.state.signers.includes(address) ? "Ask the owner to renew your signing access." :
          "Share this wallet signing address with the xite owner.");
      });
    }

    async walletSign(revision, identity) {
      const wallet = this.wallet;
      const {native, provider, account} = wallet;
      const check = async () => {
        const key = await this.walletAccount(wallet);
        if (wallet !== this.wallet || key.account !== account || (native && key.address !== identity)) {
          throw new Error(this.t("Wallet account changed. Reconnect the wallet and try again."));
        }
        this.checkContext();
      };
      await check();
      const prepared = await this.request("siteSignerPrepare", {account, revision, ...this.approval()});
      const prefix = "EpixNet Xite update v1\nXite: " + this.address + "\nSigner: " + identity + "\nSHA-256: ";
      if (prepared.revision !== revision || prepared.identity !== identity || !Number.isFinite(prepared.modified) ||
          typeof prepared.payload !== "string" || !prepared.payload.startsWith(prefix) ||
          !/^[0-9a-f]{64}$/.test(prepared.payload.slice(prefix.length))) {
        throw new Error(this.t("The prepared message does not match this xite and signer."));
      }
      await check();
      const message = new TextEncoder().encode(prepared.payload);
      const signature = native
        ? walletHex(await provider.signEthereum(epixWalletChain, identity, message, "message"))
        : await provider.request({method: "personal_sign", params: [walletHex(message), account]});
      await check();
      return this.request("siteSignerComplete", {account, revision, modified: prepared.modified, signature});
    }

    approval() {
      return this.state.pending ? {bundle: this.state.pending.bundle} : {};
    }

    sign(method, publish) {
      return this.run(async () => {
        const state = this.state, wallet = method === "wallet";
        const identity = wallet ? this.wallet?.address : method === "owner" ? state.owner : state.identity;
        if (!state || !this.eligible(identity)) {
          throw new Error(this.t("This signer is unavailable. Refresh to check signing access."));
        }
        const final = publish && (state.pending?.approved.length || 0) + 1 ===
          (state.pending?.signs_required || state.signs_required);
        const message = state.pending ? this.policySummary(state) + " · SHA-256 " + state.pending.digest +
          " " + this.t(final ? "Sign and publish this update?" : "Sign this update?") :
          final ? "Sign and publish all local changes to this xite?" : "Sign all local changes to this xite?";
        if (!await this.confirm(identity, message, final ? "Sign and publish" : "Sign update")) return;
        const next = wallet ? await this.walletSign(state.revision, identity) :
          await this.request("siteSignerSign", {identity, revision: state.revision, ...this.approval()});
        await this.finish(next, publish);
      });
    }
  }

  class DirectoryPublishing extends PublishingPanel {
    constructor(sidebar, root) {
      super(sidebar, root, "directory");
      this.form = this.get("form-directory-grant");
      this.form.onsubmit = event => {
        event.preventDefault();
        this.grant();
      };
      this.get("directory-copy").onclick = () => this.copyText("directory-key",
        "Public key copied.", "Copy the selected public key and send it to the Xite owner.");
    }

    refresh() {
      return this.run(async () => {
        this.state = null;
        this.get("directory-content").hidden = true;
        this.retry.hidden = true;
        this.get("directory-target").textContent = "";
        this.root.hidden = false;
        this.status("Checking directory access…");
        const state = await this.request("siteDirectoryList", {});
        this.checkContext();
        this.root.hidden = !state.available;
        if (state.available) this.render(state);
        this.status("");
      });
    }

    render(state) {
      if (state.owner !== this.address || !state.revision || !Array.isArray(state.directories)) {
        throw new Error(this.t("Could not verify the xite owner. Refresh and try again."));
      }
      this.state = state;
      this.form.hidden = !state.can_manage;
      this.get("directory-policy").textContent = state.manage_error || this.t(state.can_manage ?
        "Let a publisher update one directory while you keep control of the Xite root." :
        "You can publish updates to directories that list your key.");
      this.get("directory-share").hidden = !state.public_key;
      this.get("directory-key").value = state.public_key || "";
      this.get("directory-fingerprint").textContent = state.fingerprint || "";
      const list = this.get("directory-list");
      list.replaceChildren();
      for (const entry of state.directories) list.append(this.directoryRow(entry));
      this.retry.hidden = this.lastSigned !== state.revision || this.lastKey !== state.fingerprint ||
        this.lastManaged !== state.can_manage;
      this.get("directory-target").textContent = this.retry.hidden ? "" : this.lastPath;
      this.get("directory-content").hidden = false;
    }

    directoryRow({directory, delegates, can_sign}) {
      const group = document.createElement("div"), path = document.createElement("code");
      group.className = "directory-row";
      path.dir = "ltr";
      path.textContent = directory + "/";
      group.append(path);
      for (const {fingerprint, local} of delegates) {
        const row = document.createElement("div"), key = document.createElement("code");
        row.className = "directory-publisher";
        key.dir = "ltr";
        key.textContent = fingerprint;
        const label = document.createElement("span");
        label.textContent = this.t(local ? "Your key fingerprint" : "Key fingerprint");
        row.append(label);
        if (this.state.can_manage) {
          const revoke = document.createElement("button");
          revoke.className = "link-right directory-revoke";
          revoke.type = "button";
          revoke.textContent = this.t("Revoke");
          revoke.setAttribute("aria-label", this.t("Revoke") + " " + fingerprint + " · " + directory + "/");
          revoke.onclick = () => this.revoke(directory, fingerprint);
          row.append(revoke);
        }
        row.append(key);
        group.append(row);
      }
      if (!delegates.length) {
        const empty = document.createElement("p");
        empty.className = "sidebar-help";
        empty.textContent = this.t("Only the owner can publish here.");
        group.append(empty);
      }
      const actions = document.createElement("div");
      actions.className = "sidebar-publish-actions";
      if (can_sign) actions.append(this.signButton(directory, false));
      if (this.state.can_manage) actions.append(this.signButton(directory, true));
      group.append(actions);
      return group;
    }

    signButton(directory, owner) {
      const sign = document.createElement("button");
      sign.className = owner ? "button directory-owner-sign" : "button directory-sign";
      sign.type = "button";
      sign.textContent = this.t(owner ? "Sign as owner" : "Sign and publish");
      sign.setAttribute("aria-label", sign.textContent + " " + directory + "/");
      sign.onclick = () => this.sign(directory, owner);
      return sign;
    }

    grant() {
      return this.run(async () => {
        this.checkContext();
        const directory = this.get("directory-path").value.trim().replace(/\/$/, "");
        const public_key = this.get("directory-public-key").value.trim();
        // Show exactly the relative path submitted for approval.
        if (directory.split("/").some(part => part === "." || part === ".." || !/^[a-zA-Z0-9_.-]+$/.test(part))) {
          throw new Error(this.t("Enter a relative directory path such as web or web/images."));
        }
        // An ML-DSA-65 public key encodes 1952 bytes. Reject unrelated
        // credentials here before asking the wrapper to validate the key.
        if (!/^[a-zA-Z0-9+/]{2603}=$/.test(public_key)) {
          throw new Error(this.t("Paste a complete ML-DSA-65 public key."));
        }
        const fingerprint = await this.request("siteDirectoryFingerprint", {public_key});
        if (!/^[a-f0-9]{64}$/.test(fingerprint)) throw new Error(this.t("Invalid public key fingerprint."));
        const message = "Allow this key to publish in this directory? HTML and JavaScript can run as this Xite. Verify the fingerprint with the publisher before granting access.";
        if (!await this.confirm(fingerprint, message, "Grant and publish", directory)) return;
        await this.change({action: "grant", directory, public_key});
      });
    }

    revoke(directory, fingerprint) {
      return this.run(async () => {
        const message = "Revoke access to this directory? Peers apply the change after syncing the root. If this key signed the current version, you or another publisher must sign it again to keep it available.";
        if (!await this.confirm(fingerprint, message, "Revoke and publish", directory)) return;
        await this.change({action: "revoke", directory, fingerprint});
      });
    }

    async change(params) {
      const state = await this.request("siteDirectoryChange", {...params, revision: this.state.revision});
      this.checkContext();
      this.render(state);
      if (params.action === "grant") this.form.reset();
      this.initialPath = state.initial_path;
      await this.publish(state.revision);
    }

    sign(directory, owner) {
      return this.run(async () => {
        const {revision, fingerprint} = this.state;
        const message = owner ?
          "Sign the local files in this directory with both owner keys and publish them? Review the files before signing." :
          "Sign and publish all local files in this directory?";
        if (!await this.confirm(owner ? null : fingerprint, message, "Sign and publish", directory)) return;
        const params = {directory, revision};
        if (owner) params.as_owner = true;
        const result = await this.request("siteDirectorySign", params);
        if (result !== "ok") throw new Error(this.t("Signing failed"));
        await this.publish(revision, directory + "/content.json");
      });
    }

    publish(revision, path = "content.json") {
      this.lastKey = this.state.fingerprint;
      this.lastManaged = this.state.can_manage;
      if (path !== "content.json") this.initialPath = null;
      this.get("directory-target").textContent = this.initialPath ? path + " · " + this.initialPath : path;
      return super.publish(revision, path, this.initialPath);
    }
  }

  Sidebar = (function(superClass) {
    extend(Sidebar, superClass);

    function Sidebar(wrapper1) {
      this.wrapper = wrapper1;
      this.unloadGlobe = bind(this.unloadGlobe, this);
      this.displayGlobe = bind(this.displayGlobe, this);
      this.loadGlobe = bind(this.loadGlobe, this);
      this.animDrag = bind(this.animDrag, this);
      this.setHtmlTag = bind(this.setHtmlTag, this);
      this.waitMove = bind(this.waitMove, this);
      this.resized = bind(this.resized, this);
      this.tag = null;
      this.container = null;
      this.opened = false;
      this.width = 420;
      this.console = new Console(this);
      this.fixbutton = $(".fixbutton");
      this.fixbutton_addx = 0;
      this.fixbutton_addy = 0;
      this.fixbutton_initx = 0;
      this.fixbutton_inity = 15;
      this.fixbutton_targetx = 0;
      this.move_lock = null;
      this.page_width = this.wrapper.chrome.width;
      this.page_height = this.wrapper.chrome.height;
      this.frame = $("#inner-iframe");
      this.fileManager = this.frame[0]?.hasAttribute("data-file-manager");
      this.initFixbutton();
      this.dragStarted = 0;
      this.globe = null;
      this.preload_html = null;
      this.optional_expanded = false;
      this.optional_poll = null;
      this.properties_tab = "overview";
      this.properties_scroll = {};
      this.property_drafts = {};
      this.peer_feedback = "";
      this.peer_map_open = null;
      this.peer_map_saving = false;
      this.sign_publish_menu = null;
      this.pending_actions = {};
      this.translations = {};
      this.update_requested = false;
      this.original_set_xite_info = this.wrapper.setXiteInfo;
      if (window.top.location.hash === "#EpixNet:OpenSidebar") this.openProperties();
    }

    Sidebar.prototype.openProperties = function() {
      if (this.opened) return;
      this.startDrag();
      this.moved("x");
      this.fixbutton_targetx = this.fixbutton_initx - this.width;
      this.stopDrag();
    };

    Sidebar.prototype.initFixbutton = function() {
      const link = this.fixbutton.find(".fixbutton-bg");
      if (this.fileManager) {
        link.attr("aria-label", "Open Xite").attr("title", "Open Xite or drag sideways for properties");
      }
      const keys = this.fileManager ? "ArrowLeft ArrowRight ArrowDown" : "ArrowDown";
      link.attr("aria-keyshortcuts", keys).on("keydown", event => {
        if (event.altKey || event.ctrlKey || event.metaKey) return;
        if (event.key === "ArrowDown") {
          event.preventDefault();
          this.console.open();
        } else if (this.fileManager && (event.key === "ArrowRight" || event.key === "ArrowLeft")) {
          event.preventDefault();
          this.openProperties();
        }
      });
      this.resized();
      $(window).on("epixchromechange.sidebar", this.resized);
      if (this.fileManager) return this.bindFileManagerDrag(link[0]);
      this.fixbutton.on("mousedown touchstart", (function(_this) {
        return function(e) {
          if (e.button > 0) {
            return;
          }
          e.preventDefault();
          _this.fixbutton.off("click touchend touchcancel");
          _this.dragStarted = +(new Date);
          $(".drag-bg").remove();
          $("<div class='drag-bg'></div>").appendTo(_this.wrapper.chrome.element);
          return $("body").one("mousemove touchmove", function(e) {
            var pointer = _this.pointer(e), position = _this.wrapper.chrome.position(_this.fixbutton[0]);
            _this.fixbutton_addx = position.left - pointer.left;
            _this.fixbutton_addy = position.top - pointer.top;
            return _this.startDrag();
          });
        };
      })(this));
      this.fixbutton.parent().on("click touchend touchcancel", (function(_this) {
        return function(e) {
          if ((+(new Date)) - _this.dragStarted < 100) {
            window.top.location = _this.fixbutton.find(".fixbutton-bg").attr("href");
          }
          return _this.stopDrag();
        };
      })(this));
    };

    // The file list links to a page that may immediately redirect. Capture
    // the pointer across the frame and suppress only the click after a drag.
    Sidebar.prototype.bindFileManagerDrag = function(link) {
      let press = null, dragged = false;
      link.draggable = false;
      link.addEventListener("pointerdown", event => {
        if (!event.isPrimary || event.button !== 0) return;
        if (event.pointerType === "touch" && window.Fixbutton.outsideCircle(link, event)) return;
        dragged = false;
        press = {id: event.pointerId, ...this.pointer(event)};
        link.setPointerCapture(event.pointerId);
      });
      const move = event => {
        if (press?.id !== event.pointerId) return;
        const point = this.pointer(event);
        const dx = point.left - press.left, dy = point.top - press.top;
        if (!dragged) {
          if (Math.max(Math.abs(dx), Math.abs(dy)) < 8) return;
          dragged = true;
          const origin = this.wrapper.chrome.position(this.fixbutton[0]);
          this.fixbutton_addx = origin.left - press.left;
          this.fixbutton_addy = origin.top - press.top;
          this.startDrag();
          this.moved(Math.abs(dx) > Math.abs(dy) ? "x" : "y");
        }
        if (!this.move_lock) return;
        this.animDrag(event);
        // There are only a few pixels between this handle and the right
        // edge. A short outward pull should open the same drawer.
        if (this.move_lock === "x" && !this.opened && dx >= 14) {
          this.fixbutton_targetx = this.fixbutton_initx - this.width;
        }
      };
      link.addEventListener("pointermove", move);
      link.addEventListener("pointerup", event => {
        if (press?.id !== event.pointerId) return;
        move(event);
        press = null;
        if (dragged) this.stopDrag();
      });
      const cancel = event => {
        if (press?.id !== event.pointerId) return;
        press = null;
        if (!dragged) return;
        this.fixbutton_targetx = this.opened ? this.fixbutton_initx - this.width : this.fixbutton_initx;
        this.fixbutton_targety = this.console.opened ? this.page_height - this.fixbutton_inity - this.fixbutton_bottom : this.fixbutton_inity;
        this.stopDrag();
      };
      link.addEventListener("pointercancel", cancel);
      link.addEventListener("lostpointercapture", cancel);
      link.addEventListener("click", event => {
        if (dragged && event.detail) event.preventDefault();
      });
    };

    Sidebar.prototype.pointer = function(e) {
      var event = e.originalEvent || e;
      var pointer = event.touches && event.touches.length ? event.touches[0] : e;
      return this.wrapper.chrome.point(pointer.pageX, pointer.pageY);
    };

    Sidebar.prototype.resized = function() {
      this.page_width = this.wrapper.chrome.width;
      this.page_height = this.wrapper.chrome.height;
      this.width = this.page_width <= 640 ? this.page_width : 420;
      var buttonScale = this.wrapper.chrome.fixbuttonScale || 1;
      this.fixbutton_initx = this.page_width - 75 * buttonScale;
      this.fixbutton_inity = 15 * buttonScale;
      this.fixbutton_bottom = 50 * buttonScale;
      // A resize can change both the responsive drawer width and the current
      // console height. Keep the panel translation and handle in the same space.
      if (this.fixbutton.hasClass("dragging")) this.stopDrag();
      this.fixbutton_targetx = this.opened ? this.fixbutton_initx - this.width : this.fixbutton_initx;
      this.fixbutton_targety = this.console.opened ? this.page_height - this.fixbutton_inity - this.fixbutton_bottom : this.fixbutton_inity;
      this.fixbutton.stop().css({left: this.fixbutton_targetx, top: this.fixbutton_targety});
      if (this.tag) this.tag.css("transform", "translateX(-" + (this.opened ? this.width : 0) + "px)");
      if (this.console.tag) this.console.tag.css("transform", "translateY(" + (this.console.opened ? this.fixbutton_targety - this.fixbutton_inity : 0) + "px)");
      if (this.scrollable && this.container) this.scrollable();
      if (this.globe && this.peer_map_open) this.globe.resize();
      if (window.visible_menu) window.visible_menu.hide();
    };

    Sidebar.prototype.startDrag = function() {
      this.log("startDrag", this.fixbutton_initx, this.fixbutton_inity);
      this.fixbutton_targetx = this.fixbutton_initx;
      this.fixbutton_targety = this.fixbutton_inity;
      this.fixbutton.addClass("dragging");
      if (this.fileManager) return;
      if (navigator.userAgent.indexOf('MSIE') !== -1 || navigator.appVersion.indexOf('Trident/') > 0) {
        this.fixbutton.css("pointer-events", "none");
      }
      this.fixbutton.one("click", (function(_this) {
        return function(e) {
          var moved_x, moved_y;
          _this.stopDrag();
          _this.fixbutton.removeClass("dragging");
          moved_x = Math.abs(_this.wrapper.chrome.position(_this.fixbutton[0]).left - _this.fixbutton_initx);
          moved_y = Math.abs(_this.wrapper.chrome.position(_this.fixbutton[0]).top - _this.fixbutton_inity);
          if (moved_x > 5 || moved_y > 10) {
            return e.preventDefault();
          }
        };
      })(this));
      this.fixbutton.parents().on("mousemove touchmove", this.animDrag);
      this.fixbutton.parents().on("mousemove touchmove", this.waitMove);
      return this.fixbutton.parents().one("mouseup.sidebarDrag touchend.sidebarDrag touchcancel.sidebarDrag", (function(_this) {
        return function(e) {
          e.preventDefault();
          return _this.stopDrag();
        };
      })(this));
    };

    Sidebar.prototype.waitMove = function(e) {
      var moved_x, moved_y;
      moved_x = Math.abs(parseInt(this.fixbutton[0].style.left) - this.fixbutton_targetx);
      moved_y = Math.abs(parseInt(this.fixbutton[0].style.top) - this.fixbutton_targety);
      if (moved_x > 5 && (+(new Date)) - this.dragStarted + moved_x > 50) {
        this.moved("x");
        this.fixbutton.stop().animate({
          "top": this.fixbutton_inity
        }, 1000);
        return this.fixbutton.parents().off("mousemove touchmove", this.waitMove);
      } else if (moved_y > 5 && (+(new Date)) - this.dragStarted + moved_y > 50) {
        this.moved("y");
        return this.fixbutton.parents().off("mousemove touchmove", this.waitMove);
      }
    };

    Sidebar.prototype.moved = function(direction) {
      var img;
      this.log("Moved", direction);
      this.move_lock = direction;
      if (direction === "y") {
        $(document.body).addClass("body-console");
        return this.console.createHtmltag();
      }
      this.createHtmltag();
      $(document.body).addClass("body-sidebar");
      this.container.on("mousedown touchend touchcancel", (function(_this) {
        return function(e) {
          if (e.target !== e.currentTarget) {
            return true;
          }
          _this.log("closing");
          if ($(document.body).hasClass("body-sidebar")) {
            _this.close();
            return true;
          }
        };
      })(this));
      this.wrapper.setXiteInfo = (function(_this) {
        return function(xite_info) {
          _this.setXiteInfo(xite_info);
          return _this.original_set_xite_info.apply(_this.wrapper, arguments);
        };
      })(this);
      img = new Image();
      return img.src = "/uimedia/globe/world.jpg";
    };

    Sidebar.prototype.setXiteInfo = function(xite_info) {
      // Only the root has a siteInfo flag. Do not clear an independent
      // directory notice when that root is delivered or superseded.
      if (xite_info.address === this.wrapper.xite_info?.address && xite_info.publish_pending === false) {
        for (const panel of [this.signers, this.directories]) {
          if (panel?.queuedRoot) panel.status("");
        }
      }
      if (this.update_requested && xite_info.update_request_id === this.update_request_id && xite_info.address === this.wrapper.xite_info.address && xite_info.event && xite_info.event[0] === "updated") {
        this.update_requested = false;
        this.setActionBusy("#button-update", false);
        if (xite_info.content_updated === false) this.notify("siteUpdate", "error", "Update failed. No changes were applied.");
        else this.notify("siteUpdate", "done", xite_info.update_applied ? "Xite updated!" : "Xite is already up to date.");
      }
      RateLimit(1500, (function(_this) {
        return function() {
          return _this.updateHtmlTag();
        };
      })(this));
      return RateLimit(30000, (function(_this) {
        return function() {
          return _this.displayGlobe();
        };
      })(this));
    };

    Sidebar.prototype.createHtmltag = function() {
      this.when_loaded = $.Deferred();
      if (!this.container) {
        this.container = $("<div class=\"sidebar-container\"><div class=\"sidebar scrollable\"><div class=\"content-wrapper\"><div class=\"content\">\n</div></div></div></div>");
        this.container.appendTo(this.wrapper.chrome.element);
        this.tag = this.container.find(".sidebar");
        this.updateHtmlTag();
        return this.scrollable = window.initScrollable(this.wrapper.chrome);
      }
    };

    Sidebar.prototype.updateHtmlTag = function() {
      if (this.preload_html) {
        this.setHtmlTag(this.preload_html);
        return this.preload_html = null;
      } else {
        return this.wrapper.ws.cmd("sidebarGetHtmlTag", {}, this.setHtmlTag);
      }
    };

    Sidebar.prototype.setHtmlTag = function(res) {
      if (!this.tag) return;
      if (typeof res !== "string") {
        this.notifyError("properties-load", "Could not load properties", res);
        return;
      }
      var firstRender = this.tag.find(".content").children().length === 0;
      var scroll = this.tag.find(".content-wrapper").scrollTop();
      var focused = document.activeElement;
      var focusedId = focused && this.tag[0].contains(focused) ? focused.id : null;
      var selection = focusedId && typeof focused.selectionStart === "number" ? [focused.selectionStart, focused.selectionEnd] : null;
      if (this.tag.find(".content").children().length === 0) {
        this.log("Creating content");
        this.container.addClass("loaded");
        morphdom(this.tag.find(".content")[0], '<div class="content">' + res + '</div>');
      } else {
        morphdom(this.tag.find(".content")[0], '<div class="content">' + res + '</div>', {
          onBeforeMorphEl: function(from_el, to_el) {
            if (from_el.tagName === "DETAILS") to_el.open = from_el.open;
            // A user-toggled checkbox no longer follows its HTML attribute.
            // Apply the acknowledged server value, including coupled switches
            // and rollbacks after a rejected change. Text drafts stay separate.
            if (from_el.tagName === "INPUT" && from_el.type === "checkbox") from_el.checked = to_el.checked;
            if (from_el.classList.contains("globe") || from_el.className.indexOf("noupdate") >= 0) {
              return false;
            } else {
              return true;
            }
          }
        });
      }
      if (this.tag[0]) {
        var root = this.tag[0].querySelector(".sidebar-properties");
        try { this.translations = JSON.parse(root && root.getAttribute("data-i18n") || "{}"); }
        catch (error) { this.translations = {}; }
      }
      // Keep the server's current-xite URL. On a .epix origin the address
      // lives in the hostname, so rebuilding this link from pathname loses it.
      this.updateOptionalProgress();
      this.applyProperties();
      if (this.opened) this.onOpened();
      if (focusedId) {
        var restored = this.tag[0].querySelector("#" + focusedId);
        if (restored && !restored.closest("[hidden]")) {
          if (document.activeElement !== restored) restored.focus({preventScroll: true});
          if (selection) restored.setSelectionRange(selection[0], selection[1]);
        }
      }
      this.tag.find(".content-wrapper").scrollTop(scroll || 0);
      if (firstRender) this.when_loaded.resolve();
      return this.tag.find("#browse-files");
    };

    Sidebar.prototype.updateContentSelection = function() {
      var path = this.tag.find("#input-contents").val();
      this.wrapper.hybridSigning.refresh();
      this.tag.find(".contents-content").each(function() {
        var selected = this.getAttribute("data-content-path") === path;
        this.setAttribute("aria-pressed", String(selected));
        this.classList.toggle("selected", selected);
      });
    };

    Sidebar.prototype.refreshPublishingPanel = function(name, selector, Controller, enabled, force) {
      const panel = this.tag[0].querySelector(selector);
      if (!panel) return;
      const info = this.wrapper.xite_info;
      if (!enabled || !info) {
        panel.hidden = true;
        return;
      }
      let controller = this[name];
      const created = !controller || controller.root !== panel || controller.address !== controller.currentAddress();
      if (created) {
        controller = new Controller(this, panel);
        this[name] = controller;
      }
      const source = [controller.address, info.auth_address, info.privatekey, info.content?.modified].join("/");
      if (created || force || source !== controller.source) {
        panel.hidden = false;
        controller.source = source;
        controller.refresh();
      }
    };

    Sidebar.prototype.selectPropertiesTab = function(tab, rememberScroll) {
      if (["overview", "files", "manage"].indexOf(tab) < 0) tab = "overview";
      var scroll = this.tag.find(".content-wrapper");
      if (rememberScroll) this.properties_scroll[this.properties_tab] = scroll.scrollTop();
      this.properties_tab = tab;
      this.tag.find(".sidebar-tab").each(function() {
        var selected = this.getAttribute("data-tab") === tab;
        this.setAttribute("aria-selected", String(selected));
        this.tabIndex = selected ? 0 : -1;
      });
      this.tag.find(".sidebar-panel").each(function() {
        this.hidden = this.getAttribute("data-panel") !== tab;
      });
      if (tab === "manage") {
        const native = this.wrapper.xite_info?.content?.epix_publisher?.v === 2;
        this.refreshPublishingPanel("directories", "#directory-publishing", DirectoryPublishing, native && !window.ui_restrict, rememberScroll);
        this.refreshPublishingPanel("signers", "#xite-signers", XiteSigners, !window.ui_restrict, rememberScroll);
      }
      if (rememberScroll) scroll.scrollTop(this.properties_scroll[tab] || 0);
      if (this.scrollable) this.scrollable();
      if (rememberScroll && window.visible_menu) window.visible_menu.hide();
    };

    Sidebar.prototype.savePeerMapPreference = function() {
      if (this.peer_map_saving) return;
      this.peer_map_saving = true;
      var sidebar = this, value = this.peer_map_open;
      this.wrapper.ws.cmd("userSetGlobalSettings", [{sidebar_peer_map_open: value}], function(result) {
        sidebar.peer_map_saving = false;
        if (sidebar.peer_map_open !== value) {
          sidebar.savePeerMapPreference();
        } else if (result !== "ok") {
          sidebar.notifyError("peer-map-setting", "Could not save the peer map preference. Try again.", result);
        }
      });
    };

    Sidebar.prototype.setPeerMapOpen = function(open, save) {
      var changed = this.peer_map_open !== open;
      this.peer_map_open = open;
      if (this.tag) {
        this.tag.find("#sidebar-peer-map-toggle").attr("aria-expanded", String(open));
        this.tag.find(".sidebar-peer-map-state").text(this.t(open ? "Hide" : "Show"));
        this.tag.find("#sidebar-peer-map-panel").prop("hidden", !open);
        if (this.scrollable) this.scrollable();
      }
      if (this.globe) {
        if (open) { this.globe.resize(); this.globe.resume(); if (changed && this.opened) this.displayGlobe(); }
        else this.globe.pause();
      } else if (open && this.opened) {
        this.loadGlobe();
      }
      if (save) this.savePeerMapPreference();
    };

    Sidebar.prototype.applyProperties = function() {
      var sidebar = this;
      if (this.peer_map_open === null) this.peer_map_open = this.tag.find(".sidebar-peer-map").attr("data-open") !== "false";
      this.property_drafts = this.property_drafts || {};
      Object.keys(this.property_drafts).forEach(function(id) {
        sidebar.tag.find("#" + id).val(sidebar.property_drafts[id]);
      });
      Object.keys(this.pending_actions || {}).forEach(function(selector) { sidebar.setActionBusy(selector, true); });
      this.selectPropertiesTab(this.properties_tab || "overview", false);
      this.setPeerMapOpen(this.peer_map_open, false);
      this.updateContentSelection();
      this.tag.find("#form-addpeer button[type=submit]").prop("disabled", !!this.addingPeer).text(this.t(this.addingPeer ? "Adding…" : "Add peer"));
      this.tag.find("#peer-add-status").text(this.peer_feedback || "");
      this.tag.off(".properties").on("click.properties", ".sidebar-tab", function() {
        sidebar.selectPropertiesTab(this.getAttribute("data-tab"), true);
      }).on("keydown.properties", ".sidebar-tab", function(event) {
        var tabs = sidebar.tag.find(".sidebar-tab"), index = tabs.index(this), next;
        if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
        else if (event.key === "ArrowLeft") next = (index + tabs.length - 1) % tabs.length;
        else if (event.key === "Home") next = 0;
        else if (event.key === "End") next = tabs.length - 1;
        else return;
        event.preventDefault();
        sidebar.selectPropertiesTab(tabs[next].getAttribute("data-tab"), true);
        tabs[next].focus();
      }).on("click.properties", "#sidebar-peer-map-toggle", function() {
        sidebar.setPeerMapOpen(!sidebar.peer_map_open, true);
      }).on("input.properties", "#peer-endpoint, #input-peer-limit, #input-xitelimit, #input-autodownload_bigfile_size_limit, #input-contents, #settings-title, #settings-description, #settings-xid-name", function() {
        sidebar.property_drafts[this.id] = this.value;
        if (this.id === "peer-endpoint") { sidebar.peer_feedback = ""; sidebar.tag.find("#peer-add-status").text(""); }
        if (this.id === "input-contents") sidebar.updateContentSelection();
      });
    };

    // Live optional-download panel: keep the collapsible file list's expanded
    // state across morphdom refreshes, wire its toggle, and self-poll the
    // sidebar HTML while a download is in flight (per-file pushes can be sparse
    // for a single big file, so a light timer keeps the bar/spinner moving).
    Sidebar.prototype.updateOptionalProgress = function() {
      var _this = this;
      var list = this.tag.find("#optional-file-list");
      var toggle = this.tag.find("#optional-files-toggle");
      var active = this.tag.find(".optional-progress").length > 0;
      if (active) {
        if (this.optional_expanded) {
          list.addClass("expanded");
          toggle.addClass("expanded");
        }
        toggle.text(this.t(this.optional_expanded ? "Hide files" : "Show files") + " (" + list.children().length + ")");
        toggle.off("click touchend").on("click", function(e) {
          e.preventDefault();
          _this.optional_expanded = !_this.optional_expanded;
          list.toggleClass("expanded", _this.optional_expanded);
          toggle.toggleClass("expanded", _this.optional_expanded);
          toggle.text(_this.t(_this.optional_expanded ? "Hide files" : "Show files") + " (" + list.children().length + ")");
          return false;
        });
        // Only self-poll while the panel is actually on screen; opening the
        // sidebar re-fetches the HTML on its own.
        if (this.opened && !this.optional_poll) {
          this.optional_poll = setTimeout(function() {
            _this.optional_poll = null;
            if (_this.opened) {
              _this.updateHtmlTag();
            }
          }, 1200);
        }
      } else {
        this.optional_expanded = false;
        if (this.optional_poll) {
          clearTimeout(this.optional_poll);
          this.optional_poll = null;
        }
      }
    };

    Sidebar.prototype.animDrag = function(e) {
      var mousex, mousey, overdrag, overdrag_percent, targetx, targety;
      var pointer = this.pointer(e);
      mousex = pointer.left;
      mousey = pointer.top;
      overdrag = this.fixbutton_initx - this.width - mousex;
      if (overdrag > 0) {
        overdrag_percent = 1 + overdrag / 300;
        mousex = (mousex + (this.fixbutton_initx - this.width) * overdrag_percent) / (1 + overdrag_percent);
      }
      targetx = this.fixbutton_initx - mousex - this.fixbutton_addx;
      targety = this.fixbutton_inity - mousey - this.fixbutton_addy;
      if (this.move_lock === "x") {
        targety = this.fixbutton_inity;
      } else if (this.move_lock === "y") {
        targetx = this.fixbutton_initx;
      }
      if (!this.move_lock || this.move_lock === "x") {
        this.fixbutton[0].style.left = (mousex + this.fixbutton_addx) + "px";
        if (this.tag) {
          this.tag[0].style.transform = "translateX(" + (0 - targetx) + "px)";
        }
      }
      if (!this.move_lock || this.move_lock === "y") {
        this.fixbutton[0].style.top = (mousey + this.fixbutton_addy) + "px";
        if (this.console.tag) {
          this.console.tag[0].style.transform = "translateY(" + (0 - targety) + "px)";
        }
      }
      if ((!this.opened && targetx > this.width / 3) || (this.opened && targetx > this.width * 0.9)) {
        this.fixbutton_targetx = this.fixbutton_initx - this.width;
      } else {
        this.fixbutton_targetx = this.fixbutton_initx;
      }
      if ((!this.console.opened && 0 - targety > this.page_height / 10) || (this.console.opened && 0 - targety > this.page_height * 0.8)) {
        return this.fixbutton_targety = this.page_height - this.fixbutton_inity - this.fixbutton_bottom;
      } else {
        return this.fixbutton_targety = this.fixbutton_inity;
      }
    };

    Sidebar.prototype.stopDrag = function() {
      var left, top;
      // A programmatic open ends the drag without a touchend. Leaving its
      // one-shot handler armed would swallow the first tap on a control.
      if (!this.fileManager) {
        this.fixbutton.parents().off("mousemove touchmove .sidebarDrag");
        this.fixbutton.off("mousemove touchmove");
        this.fixbutton.css("pointer-events", "");
        $(".drag-bg").remove();
      }
      if (!this.fixbutton.hasClass("dragging")) {
        return;
      }
      this.fixbutton.removeClass("dragging");
      if (this.fileManager || this.fixbutton_targetx !== this.wrapper.chrome.position(this.fixbutton[0]).left || this.fixbutton_targety !== this.wrapper.chrome.position(this.fixbutton[0]).top) {
        if (this.move_lock === "y") {
          top = this.fixbutton_targety;
          left = this.fixbutton_initx;
        }
        if (this.move_lock === "x") {
          top = this.fixbutton_inity;
          left = this.fixbutton_targetx;
        }
        this.fixbutton.stop().animate({
          "left": left,
          "top": top
        }, 500, "easeOutBack", (function(_this) {
          return function() {
            if (_this.fixbutton_targetx === _this.fixbutton_initx) {
              _this.fixbutton.css("left", "auto");
            } else {
              _this.fixbutton.css("left", left);
            }
            return $(".fixbutton-bg").trigger("mouseout");
          };
        })(this));
        this.stopDragX();
        this.console.stopDragY();
      }
      return this.move_lock = null;
    };

    Sidebar.prototype.stopDragX = function() {
      var targetx;
      if (this.fixbutton_targetx === this.fixbutton_initx || this.move_lock === "y") {
        targetx = 0;
        this.opened = false;
      } else {
        targetx = this.width;
        if (this.opened) {
          this.onOpened();
        } else {
          this.when_loaded.done((function(_this) {
            return function() {
              return _this.onOpened();
            };
          })(this));
        }
        this.opened = true;
      }
      if (this.tag) {
        this.tag.css("transition", "0.4s ease-out");
        this.tag.css("transform", "translateX(-" + targetx + "px)").one(transitionEnd, (function(_this) {
          return function() {
            _this.tag.css("transition", "");
            if (!_this.opened) {
              _this.container.remove();
              _this.container = null;
              if (_this.tag) {
                _this.tag.remove();
                return _this.tag = null;
              }
            }
          };
        })(this));
      }
      this.log("stopdrag", "opened:", this.opened);
      if (!this.opened) {
        return this.onClosed();
      }
    };

    Sidebar.prototype.t = function(message) {
      return this.translations && this.translations[message] || message;
    };

    Sidebar.prototype.escapeText = function(value) {
      return String(value).replace(/[&<>"']/g, function(character) {
        return {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[character];
      });
    };

    Sidebar.prototype.notify = function(id, type, message, detail) {
      var text = this.t(message);
      if (detail) text += ": " + detail;
      return this.wrapper.notifications.add(id, type, this.escapeText(text), type === "error" ? 10000 : 5000);
    };

    Sidebar.prototype.notifyError = function(id, message, response) {
      var detail = response && typeof response.error === "string" ? response.error :
        typeof response === "string" ? response : this.t("The request failed. Try again.");
      return this.notify(id, "error", message, detail);
    };

    Sidebar.prototype.setActionBusy = function(selector, busy) {
      this.pending_actions = this.pending_actions || {};
      if (busy) this.pending_actions[selector] = true;
      else delete this.pending_actions[selector];
      if (this.tag) this.tag.find(selector).toggleClass("loading", busy).attr("aria-busy", String(busy)).prop("disabled", busy);
    };

    Sidebar.prototype.runAction = function(selector, command, params, options) {
      options = options || {};
      if (this.pending_actions && this.pending_actions[selector]) return false;
      var sidebar = this;
      this.setActionBusy(selector, true);
      if (options.pending) this.notify(command, "info", options.pending);
      this.wrapper.ws.cmd(command, params, function(response) {
        sidebar.setActionBusy(selector, false);
        var ok = options.accept ? options.accept(response) : response === "ok";
        if (!ok) {
          if (options.failed) options.failed(response);
          sidebar.notifyError(command, options.error || "Action failed", response);
        } else {
          var message = typeof options.success === "function" ? options.success(response) : options.success;
          if (message) sidebar.notify(command, options.type || "done", message);
          if (options.done) options.done(response);
        }
        if (options.refresh !== false && sidebar.tag) sidebar.updateHtmlTag();
      });
      return false;
    };

    Sidebar.prototype.startSigning = function(inner_path, publish) {
      const hybrid = this.wrapper.hybridSigning;
      if (hybrid.busy || this.signing_key_pending || this.pending_actions?.["#button-sign-publish"]) return;
      if (inner_path === "content.json" && hybrid.requested) {
        return hybrid.start(publish, () => { if (this.tag) this.updateHtmlTag(); });
      }
      this.withSigningKey(inner_path, key => {
        if (publish) this.publish(inner_path, key);
        else this.sign(inner_path, key);
      });
    };

    Sidebar.prototype.sign = function(inner_path, privatekey) {
      if (this.pending_actions && this.pending_actions["#button-sign-publish"]) return;
      if (inner_path === "content.json" && privatekey === null && this.signers) return this.signers.sign("local", false);
      var sidebar = this;
      this.setActionBusy("#button-sign-publish", true);
      this.wrapper.displayProgress("sign", this.escapeText(this.t("Signing") + ": " + inner_path), 0);
      this.wrapper.ws.cmd("siteSign", {privatekey: privatekey, inner_path: inner_path, update_changed_files: true}, function(res) {
        sidebar.setActionBusy("#button-sign-publish", false);
        if (res === "ok") {
          sidebar.wrapper.displayProgress("sign", sidebar.escapeText(inner_path + ": " + sidebar.t("Signed")), 100);
          if (sidebar.tag) sidebar.updateHtmlTag();
        } else {
          sidebar.wrapper.displayProgress("sign", sidebar.escapeText(sidebar.t("Signing failed")), -1);
          sidebar.notifyError("sign-error", "Signing failed", res);
        }
      });
    };

    Sidebar.prototype.publish = function(inner_path, privatekey, sign) {
      if (inner_path === "content.json" && privatekey === null && sign !== false && this.signers) return this.signers.sign("local", true);
      // The node sends one notification for each outcome, including a
      // manual retry if the queue could not be saved. Only command errors
      // need a separate notice here.
      return this.runAction("#button-sign-publish", "sitePublish", {
        privatekey, inner_path, sign: sign !== false, update_changed_files: true, publish_status: true
      }, {
        accept: result => result === "ok" || (!result?.error && typeof result?.published === "boolean"),
        error: "Publishing failed"
      });
    };

    Sidebar.prototype.withSigningKey = function(inner_path, action) {
      if (this.signing_key_pending || (this.pending_actions && this.pending_actions["#button-sign-publish"])) return;
      this.signing_key_pending = true;
      var sidebar = this;
      function proceed(key) { sidebar.signing_key_pending = false; action(key); }
      this.wrapper.ws.cmd("fileRules", {inner_path: inner_path}, function(rules) {
        if (!rules || !Array.isArray(rules.signers)) {
          sidebar.signing_key_pending = false;
          sidebar.notifyError("sign-rules", "Could not read signing rules", rules);
          return;
        }
        if (inner_path === "content.json" && Number(rules.signers_required) > 1) {
          sidebar.signing_key_pending = false;
          sidebar.notifyError("sign-rules", "Use Delegated addresses in Manage to collect the required signatures.");
          return;
        }
        if (rules.signers.indexOf(sidebar.wrapper.xite_info.auth_address) >= 0) proceed(null);
        else if (sidebar.wrapper.xite_info.privatekey) proceed("stored");
        else {
          // Closing a wrapper prompt does not invoke its callback. Release
          // the lookup guard so dismissing it never strands signing.
          sidebar.signing_key_pending = false;
          sidebar.wrapper.displayPrompt(sidebar.t("Enter your private key:"), "password", sidebar.t("Sign"), "", function(privatekey) {
            if (privatekey) action(privatekey);
          });
        }
      });
    };

    Sidebar.prototype.saveSettings = function() {
      if (this.pending_actions && this.pending_actions["#button-settings"]) return false;
      var sidebar = this, submitted = {};
      ["settings-title", "settings-description", "settings-xid-name"].forEach(function(id) { submitted[id] = sidebar.tag.find("#" + id).val(); });
      this.setActionBusy("#button-settings", true);
      this.wrapper.ws.cmd("fileGet", "content.json", function(original) {
        var data;
        try {
          if (typeof original !== "string") throw new Error(original && original.error || "content.json is unavailable");
          data = JSON.parse(original);
          if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("content.json must contain an object");
        } catch (error) {
          sidebar.setActionBusy("#button-settings", false);
          sidebar.notifyError("file-write", "Could not read xite settings", {error: error.message});
          return;
        }
        data.title = submitted["settings-title"];
        data.description = submitted["settings-description"];
        var name = submitted["settings-xid-name"].trim();
        if (name) data.domain = name; else delete data.domain;
        var encoded = btoa(unescape(encodeURIComponent(JSON.stringify(data, null, "\t"))));
        var signed = !!sidebar.wrapper.xite_info.privatekey;
        // Root metadata uses fileWrite followed by siteSign. fileWriteSign is
        // reserved for child data files and cannot sign a root manifest.
        sidebar.wrapper.ws.cmd("fileWrite", ["content.json", encoded, true], function(response) {
          if (response !== "ok") {
            sidebar.setActionBusy("#button-settings", false);
            sidebar.notifyError("file-write", "Could not save xite settings", response);
            return;
          }
          function finished(signResult) {
            sidebar.setActionBusy("#button-settings", false);
            if (signed && signResult !== "ok") {
              sidebar.notifyError("file-write", "Settings saved, but signing failed. Sign again before publishing.", signResult);
              return;
            }
            Object.keys(submitted).forEach(function(id) { if (sidebar.property_drafts[id] === submitted[id]) delete sidebar.property_drafts[id]; });
            sidebar.notify("file-write", "done", signed ? "Xite settings saved and signed." : "Settings saved. Sign and publish to share changes.");
            if (sidebar.tag) sidebar.updateHtmlTag();
          }
          if (signed) sidebar.wrapper.ws.cmd("siteSign", {inner_path: "content.json", privatekey: "stored", update_changed_files: true}, finished);
          else finished();
        });
      });
      return false;
    };

    Sidebar.prototype.handleXiteDeleteClick = function() {
      var sidebar = this;
      var hasKey = this.wrapper.xite_info.privatekey;
      var question = this.escapeText(this.t("Are you sure?"));
      if (hasKey) question += "<br>" + this.escapeText(this.t("This xite has a saved private key"));
      var options = hasKey ? [this.t("Forget private key and delete xite")] : [this.t("Delete this xite"), this.t("Blacklist")];
      function leaveXite() {
        document.location = sidebar.fileManager ? sidebar.frame[0].dataset.dashboard || "/" : $(".fixbutton-bg").attr("href");
      }
      function remove() {
        sidebar.runAction("#button-delete", "siteDelete", sidebar.wrapper.xite_info.address, {
          refresh: false, error: "Could not delete xite", done: leaveXite
        });
      }
      this.wrapper.displayConfirm(question, options, function(confirmed) {
        if (confirmed === 1) remove();
        else if (confirmed === 2) sidebar.wrapper.displayPrompt(sidebar.t("Blacklist this xite"), "text", sidebar.t("Blacklist"), sidebar.t("Reason"), function(reason) {
          if (reason === null || reason === false) return;
          // The node asks separately whether to delete the files. A successful
          // block also returns "ok" when the user chose to keep them.
          sidebar.runAction("#button-delete", "siteblockAdd", [sidebar.wrapper.xite_info.address, reason], {
            refresh: false, error: "Could not blacklist xite", done: leaveXite
          });
        });
      });
    };

    Sidebar.prototype.addPeer = function() {
      var input = this.tag.find("#peer-endpoint");
      var peer = input.val().trim();
      if (!peer || this.addingPeer) return;
      this.addingPeer = true;
      this.peer_feedback = "";
      this.tag.find("#form-addpeer button[type=submit]").prop("disabled", true).text(this.t("Adding…"));
      this.tag.find("#peer-add-status").text("");
      var sidebar = this;
      this.wrapper.ws.cmd("peerAdd", {
        peer: peer,
        site_address: this.wrapper.xite_info.address
      }, function(res) {
        sidebar.addingPeer = false;
        if (sidebar.tag) sidebar.tag.find("#form-addpeer button[type=submit]").prop("disabled", false).text(sidebar.t("Add peer"));
        if (res === "updated") {
          if (input.val().trim() === peer && (!Object.prototype.hasOwnProperty.call(sidebar.property_drafts, "peer-endpoint") || sidebar.property_drafts["peer-endpoint"].trim() === peer)) {
            input.val("");
            delete sidebar.property_drafts["peer-endpoint"];
          }
          sidebar.peer_feedback = sidebar.t("Peer added.");
          if (sidebar.tag) sidebar.tag.find("#peer-add-status").text(sidebar.peer_feedback);
          sidebar.notify("peer-add", "done", "Peer added");
          sidebar.updateHtmlTag();
        } else {
          var detail = res && typeof res.error === "string" ? res.error : sidebar.t("Could not add this peer");
          sidebar.peer_feedback = detail;
          if (sidebar.tag) sidebar.tag.find("#peer-add-status").text(detail);
          sidebar.notify("peer-add", "error", detail);
        }
      });
    };

    Sidebar.prototype.onOpened = function() {
      var menu;
      this.log("Opened");
      this.scrollable();
      this.tag.find("#checkbox-owned, #checkbox-autodownloadoptional").off("click touchend").on("click", (function(_this) {
        return function() {
          return setTimeout((function() {
            return _this.scrollable();
          }), 300);
        };
      })(this));
      var sidebar = this;
      function bind(selector, command, params, options) {
        sidebar.tag.find(selector).off("click touchend").on("click", function() {
          if (sidebar.pending_actions && sidebar.pending_actions[selector]) return false;
          return sidebar.runAction(selector, command, typeof params === "function" ? params() : params, options);
        });
      }
      this.tag.find("#button-xitelimit").off("click").on("click", function() {
        var value = sidebar.tag.find("#input-xitelimit").val();
        return sidebar.runAction("#button-xitelimit", "siteSetLimit", value, {
          success: "Xite storage limit modified!", error: "Could not save storage limit", done: function() {
            if (sidebar.property_drafts["input-xitelimit"] === value) delete sidebar.property_drafts["input-xitelimit"];
          }
        });
      });
      this.tag.find("#button-autodownload_bigfile_size_limit").off("click touchend").on("click", function() {
        var value = sidebar.tag.find("#input-autodownload_bigfile_size_limit").val();
        return sidebar.runAction("#button-autodownload_bigfile_size_limit", "siteSetAutodownloadBigfileLimit", {limit: value}, {
          success: "Automatic download limit saved", error: "Could not save automatic download limit", done: function() {
            if (sidebar.property_drafts["input-autodownload_bigfile_size_limit"] === value) delete sidebar.property_drafts["input-autodownload_bigfile_size_limit"];
          }
        });
      });
      this.tag.find(".cancel-download").off("click").on("click", function() {
        return sidebar.runAction("#" + this.id, "sidebarCancelOptionalDownload", {
          inner_path: this.getAttribute("data-path")
        }, {error: "Could not cancel download"});
      });
      bind("#button-autodownload_previous", "siteDownloadOptionalPrevious", {}, {
        error: "Could not download previous files", type: "info", accept: function(res) { return res && (res.status === "started" || res.status === "complete"); },
        success: function(res) { return res.status === "complete" ? "All eligible optional files are already downloaded." : "Optional file download started."; }
      });
      bind("#button-dbreload", "dbReload", [], {success: "Database schema reloaded!", error: "Could not reload database schema"});
      bind("#button-dbrebuild", "dbRebuild", [], {pending: "Rebuilding database", success: "Database rebuilt!", error: "Could not rebuild database"});
      bind("#button-update", "siteUpdate", function() {
        sidebar.update_requested = true;
        sidebar.update_request_id = "sidebar-" + Date.now() + "-" + Math.random().toString(36).slice(2);
        return {address: sidebar.wrapper.xite_info.address, update_request_id: sidebar.update_request_id};
      }, {
        refresh: false, type: "info", success: function() { return sidebar.update_requested ? "Checking for updates" : null; }, error: "Could not start update",
        accept: function(res) { return res === "Updated" || res === "ok"; }, failed: function() { sidebar.update_requested = false; },
        done: function() { sidebar.setActionBusy("#button-update", sidebar.update_requested); }
      });
      [["#button-pause", "sitePause"], ["#button-resume", "siteResume"],
       ["#button-favourite", "siteFavourite"], ["#button-unfavourite", "siteUnfavourite"]].forEach(function(item) {
        bind(item[0], item[1], function() { return sidebar.wrapper.xite_info.address; }, {error: "Could not change xite settings"});
      });
      this.tag.find("#button-delete").off("click touchend").on("click", function() { sidebar.handleXiteDeleteClick(); return false; });
      this.tag.find("#checkbox-owned").off("click touchend change").on("change", function() {
        var owned = this.checked;
        sidebar.runAction("#checkbox-owned", "siteSetOwned", [owned], {error: "Could not change ownership", done: function() {
          if (!owned || sidebar.wrapper.xite_info.privatekey) return;
          sidebar.runAction("#privatekey-add", "siteRecoverPrivatekey", [], {
            success: "Private key recovered from master seed", error: "Private key could not be recovered. Add a signing key to publish."
          });
        }});
        setTimeout(function() { if (sidebar.tag) sidebar.scrollable(); }, 300);
      });
      [["#checkbox-autodownloadoptional", "siteSetAutodownloadoptional"], ["#checkbox-downloadoptional", "siteSetDownloadoptional"]].forEach(function(item) {
        sidebar.tag.find(item[0]).off("click touchend change").on("change", function() {
          sidebar.runAction(item[0], item[1], [this.checked], {error: "Could not change optional download settings"});
        });
      });
      bind("#button-identity", "certXid", {}, {error: "Could not change identity", accept: function(res) { return res === "ok" || res === "Not changed"; }});
      bind("#button-revoke-channel", "permissionRemove", ["PRIVATE_CHANNELS"], {
        success: "Private message permission revoked", error: "Could not revoke private message permission"
      });
      bind("#button-cert-disconnect", "certSet", [""], {success: "Certificate disconnected", error: "Could not disconnect identity"});
      this.tag.find("#privatekey-add").off("click touchend").on("click", function() {
        sidebar.wrapper.displayPrompt(sidebar.t("Enter your private key:"), "password", sidebar.t("Save"), "", function(key) {
          if (!key) return;
          sidebar.runAction("#privatekey-add", "userSetSitePrivatekey", [key], {success: "Private key saved for xite signing", error: "Private key not saved"});
        });
        return false;
      });
      this.tag.find("#privatekey-forget").off("click touchend").on("click", function() {
        sidebar.wrapper.displayConfirm(sidebar.t("Remove saved private key for this xite?"), sidebar.t("Forget"), function(confirmed) {
          if (confirmed) sidebar.runAction("#privatekey-forget", "userSetSitePrivatekey", [""], {success: "Saved private key removed", error: "Could not forget private key"});
        });
        return false;
      });
      this.tag.find("#button-settings").off("click touchend").on("click", function() { return sidebar.saveSettings(); });
      bind("#link-directory", "serverShowdirectory", function() { return ["xite", sidebar.wrapper.xite_info.address]; }, {refresh: false, error: "Could not open directory"});
      this.tag.find("#form-peer-limit").off("submit").on("submit", function(event) {
        event.preventDefault();
        var input = sidebar.tag.find("#input-peer-limit")[0];
        var value = input.value;
        var params = {peer_limit: value === "" ? null : input.valueAsNumber};
        return sidebar.runAction("#button-peer-limit", "siteSetPeerLimit", params, {
          success: value === "" ? "Using the default peer limit" : "Peer limit saved",
          error: "Could not save peer limit",
          done: function() {
            if (sidebar.property_drafts["input-peer-limit"] === value) delete sidebar.property_drafts["input-peer-limit"];
          }
        });
      });
      this.tag.find("#form-addpeer").off("submit").on("submit", (function(_this) {
        return function(e) {
          e.preventDefault();
          _this.addPeer();
          return false;
        };
      })(this));
      this.tag.find("#link-copypeers").off("click touchend").on("click", function(event) {
        var text = event.currentTarget.href;
        var hasPeers = new URL(text).searchParams.get("epixnet_peers");
        function copied() { sidebar.notify("copy", "done", hasPeers ? "Xite address with peers copied to your clipboard" : "Xite link copied. No shareable peers are available."); }
        function fallback() {
          var copiedText = false;
          function handler(event) {
            if (!event.clipboardData) return;
            event.clipboardData.setData("text/plain", text);
            event.preventDefault();
            copiedText = true;
          }
          document.addEventListener("copy", handler, true);
          try { document.execCommand("copy"); }
          catch (error) { copiedText = false; }
          finally { document.removeEventListener("copy", handler, true); }
          if (copiedText) copied();
          else sidebar.notify("copy", "error", "Could not copy the link. Check clipboard permissions.");
        }
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(copied, fallback);
        else fallback();
        return false;
      });
      $(document).off("click.sidebarPublish").on("click.sidebarPublish", (function(_this) {
        return function() {
          var ref, ref1;
          if ((ref = _this.tag) != null) {
            ref.find("#button-sign-publish-menu").removeClass("visible");
          }
          return (ref1 = _this.tag) != null ? ref1.find(".contents + .flex").removeClass("sign-publish-flex") : void 0;
        };
      })(this));
      this.tag.find(".contents-content").off("click touchend").on("click", (function(_this) {
        return function(e) {
          var path = e.currentTarget.getAttribute("data-content-path") || e.currentTarget.textContent;
          _this.tag.find("#input-contents").val(path);
          _this.property_drafts["input-contents"] = path;
          _this.updateContentSelection();
          return false;
        };
      })(this));
      menu = this.sign_publish_menu;
      if (!menu || menu.button[0] !== this.tag.find("#menu-sign-publish")[0]) {
        if (menu) { menu.hide(); menu.elem.remove(); }
        menu = this.sign_publish_menu = new Menu(this.tag.find("#menu-sign-publish"), this.wrapper.chrome);
      }
      menu.elem.css("margin-top", "-130px");
      if (!menu.items.length) {
      menu.addItem(this.t("Sign"), (function(_this) {
        return function() {
          var inner_path;
          inner_path = _this.tag.find("#input-contents").val();
          _this.startSigning(inner_path, false);
          _this.tag.find(".contents + .flex").removeClass("active");
          return menu.hide();
        };
      })(this));
      menu.addItem(this.t("Publish"), (function(_this) {
        return function() {
          var inner_path;
          inner_path = _this.tag.find("#input-contents").val();
          _this.publish(inner_path, null, false);
          _this.tag.find(".contents + .flex").removeClass("active");
          return menu.hide();
        };
      })(this));
      }
      this.tag.find("#menu-sign-publish").off("click touchend").on("click", (function(_this) {
        return function() {
          if (window.visible_menu === menu) {
            _this.tag.find(".contents + .flex").removeClass("active");
            menu.hide();
          } else {
            _this.tag.find(".contents + .flex").addClass("active");
            menu.show();
          }
          return false;
        };
      })(this));
      $("body").off("click.sidebarPublish").on("click.sidebarPublish", (function(_this) {
        return function() {
          if (_this.tag) {
            return _this.tag.find(".contents + .flex").removeClass("active");
          }
        };
      })(this));
      this.tag.find("#button-sign-publish").off("click touchend").on("click", (function(_this) {
        return function() {
          var inner_path;
          inner_path = _this.tag.find("#input-contents").val();
          _this.startSigning(inner_path, true);
          return false;
        };
      })(this));
      this.tag.find(".close").off("click touchend").on("click", (function(_this) {
        return function(e) {
          _this.close();
          return false;
        };
      })(this));
      return this.loadGlobe();
    };

    Sidebar.prototype.close = function() {
      this.move_lock = "x";
      this.startDrag();
      return this.stopDrag();
    };

    Sidebar.prototype.onClosed = function() {
      if (this.sign_publish_menu) {
        this.sign_publish_menu.hide();
        this.sign_publish_menu.elem.remove();
        this.sign_publish_menu = null;
      }
      $(document).off(".sidebarPublish");
      $("body").off(".sidebarPublish");
      $(document.body).css("transition", "0.6s ease-in-out").removeClass("body-sidebar").on(transitionEnd, (function(_this) {
        return function(e) {
          if (e.target === document.body && !$(document.body).hasClass("body-sidebar") && !$(document.body).hasClass("body-console")) {
            $(document.body).css("height", "auto").css("perspective", "").css("will-change", "").css("transition", "").off(transitionEnd);
            return _this.unloadGlobe();
          }
        };
      })(this));
      return this.wrapper.setXiteInfo = this.original_set_xite_info;
    };

    Sidebar.prototype.loadGlobe = function() {
      if (!this.tag || !this.peer_map_open || !this.tag.find(".globe").length) return;
      if (this.globe) { this.globe.resize(); this.globe.resume(); return; }
      if (!this.globe_script_loading) {
        return setTimeout(((function(_this) {
          return function() {
            var script_tag;
            if (!_this.tag || !_this.opened || !_this.peer_map_open || _this.globe_script_loading) return;
            if (typeof DAT === "undefined") {
              _this.globe_script_loading = true;
              script_tag = $("<script>");
              script_tag.attr("nonce", _this.wrapper.script_nonce);
              script_tag.attr("src", "/uimedia/globe/all.js");
              script_tag.on("load", function() { _this.globe_script_loading = false; _this.displayGlobe(); });
              script_tag.on("error", function() {
                _this.globe_script_loading = false;
                if (_this.tag) _this.tag.find(".globe").removeClass("loading").addClass("error").text("The peer map could not be loaded.");
              });
              return document.head.appendChild(script_tag[0]);
            } else {
              return _this.displayGlobe();
            }
          };
        })(this)), 150);
      }
    };

    Sidebar.prototype.displayGlobe = function() {
      var _this = this;
      if (!this.tag || !this.opened || !this.peer_map_open) return;
      // Draw the sphere first, then drop peer points in when they arrive, so the
      // globe appears immediately instead of waiting on the sidebarGetPeers round
      // trip. The texture (world.jpg) is loaded once, by three.js, not twice.
      var addPeers = function() {
        return _this.wrapper.ws.cmd("sidebarGetPeers", [], function(globe_data) {
          var ref;
          if (!_this.globe) {
            return;
          }
          try {
            if (_this.globe.points) {
              _this.globe.scene.remove(_this.globe.points);
              _this.globe.points.geometry.dispose();
              _this.globe.points.material.dispose();
              _this.globe._baseGeometry = null;
            }
            _this.globe.addData(globe_data, {
              format: 'magnitude',
              name: "hello",
              animated: false
            });
            _this.globe.createPoints();
          } catch (error) {
            console.log("globe data error", error);
          }
          return (ref = _this.tag) != null ? ref.find(".globe").removeClass("loading") : void 0;
        });
      };
      if (this.globe) {
        return addPeers();
      }
      if (typeof DAT === "undefined") {
        return;
      }
      try {
        this.globe = new DAT.Globe(this.tag.find(".globe")[0], {
          "imgDir": "/uimedia/globe/",
          "controls": this.tag.find(".sidebar-peer-map")[0]
        });
        this.globe.animate();
      } catch (error) {
        console.log("WebGL error", error);
        if (this.tag != null) {
          this.tag.find(".globe").addClass("error").text("WebGL not supported");
        }
        return;
      }
      this.tag.find(".globe").removeClass("loading");
      return addPeers();
    };

    Sidebar.prototype.unloadGlobe = function() {
      if (!this.globe) {
        return false;
      }
      this.globe.unload();
      return this.globe = null;
    };

    return Sidebar;

  })(Class);

  wrapper = window.wrapper;

  setTimeout((function() {
    return window.sidebar = new Sidebar(wrapper);
  }), 500);

  window.transitionEnd = 'transitionend webkitTransitionEnd oTransitionEnd otransitionend';

}).call(this);


/* ---- morphdom.js ---- */


(function(f){if(typeof exports==="object"&&typeof module!=="undefined"){module.exports=f()}else if(typeof define==="function"&&define.amd){define([],f)}else{var g;if(typeof window!=="undefined"){g=window}else if(typeof global!=="undefined"){g=global}else if(typeof self!=="undefined"){g=self}else{g=this}g.morphdom = f()}})(function(){var define,module,exports;return (function e(t,n,r){function s(o,u){if(!n[o]){if(!t[o]){var a=typeof require=="function"&&require;if(!u&&a)return a(o,!0);if(i)return i(o,!0);var f=new Error("Cannot find module '"+o+"'");throw f.code="MODULE_NOT_FOUND",f}var l=n[o]={exports:{}};t[o][0].call(l.exports,function(e){var n=t[o][1][e];return s(n?n:e)},l,l.exports,e,t,n,r)}return n[o].exports}var i=typeof require=="function"&&require;for(var o=0;o<r.length;o++)s(r[o]);return s})({1:[function(require,module,exports){
var specialElHandlers = {
    /**
     * Needed for IE. Apparently IE doesn't think
     * that "selected" is an attribute when reading
     * over the attributes using selectEl.attributes
     */
    OPTION: function(fromEl, toEl) {
        if ((fromEl.selected = toEl.selected)) {
            fromEl.setAttribute('selected', '');
        } else {
            fromEl.removeAttribute('selected', '');
        }
    },
    /**
     * The "value" attribute is special for the <input> element
     * since it sets the initial value. Changing the "value"
     * attribute without changing the "value" property will have
     * no effect since it is only used to the set the initial value.
     * Similar for the "checked" attribute.
     */
    /*INPUT: function(fromEl, toEl) {
        fromEl.checked = toEl.checked;
        fromEl.value = toEl.value;

        if (!toEl.hasAttribute('checked')) {
            fromEl.removeAttribute('checked');
        }

        if (!toEl.hasAttribute('value')) {
            fromEl.removeAttribute('value');
        }
    }*/
};

function noop() {}

/**
 * Loop over all of the attributes on the target node and make sure the
 * original DOM node has the same attributes. If an attribute
 * found on the original node is not on the new node then remove it from
 * the original node
 * @param  {HTMLElement} fromNode
 * @param  {HTMLElement} toNode
 */
function morphAttrs(fromNode, toNode) {
    var attrs = toNode.attributes;
    var i;
    var attr;
    var attrName;
    var attrValue;
    var foundAttrs = {};

    for (i=attrs.length-1; i>=0; i--) {
        attr = attrs[i];
        if (attr.specified !== false) {
            attrName = attr.name;
            attrValue = attr.value;
            foundAttrs[attrName] = true;

            if (fromNode.getAttribute(attrName) !== attrValue) {
                fromNode.setAttribute(attrName, attrValue);
            }
        }
    }

    // Delete any extra attributes found on the original DOM element that weren't
    // found on the target element.
    attrs = fromNode.attributes;

    for (i=attrs.length-1; i>=0; i--) {
        attr = attrs[i];
        if (attr.specified !== false) {
            attrName = attr.name;
            if (!foundAttrs.hasOwnProperty(attrName)) {
                fromNode.removeAttribute(attrName);
            }
        }
    }
}

/**
 * Copies the children of one DOM element to another DOM element
 */
function moveChildren(from, to) {
    var curChild = from.firstChild;
    while(curChild) {
        var nextChild = curChild.nextSibling;
        to.appendChild(curChild);
        curChild = nextChild;
    }
    return to;
}

function morphdom(fromNode, toNode, options) {
    if (!options) {
        options = {};
    }

    if (typeof toNode === 'string') {
        var newBodyEl = document.createElement('body');
        newBodyEl.innerHTML = toNode;
        toNode = newBodyEl.childNodes[0];
    }

    var savedEls = {}; // Used to save off DOM elements with IDs
    var unmatchedEls = {};
    var onNodeDiscarded = options.onNodeDiscarded || noop;
    var onBeforeMorphEl = options.onBeforeMorphEl || noop;
    var onBeforeMorphElChildren = options.onBeforeMorphElChildren || noop;

    function removeNodeHelper(node, nestedInSavedEl) {
        var id = node.id;
        // If the node has an ID then save it off since we will want
        // to reuse it in case the target DOM tree has a DOM element
        // with the same ID
        if (id) {
            savedEls[id] = node;
        } else if (!nestedInSavedEl) {
            // If we are not nested in a saved element then we know that this node has been
            // completely discarded and will not exist in the final DOM.
            onNodeDiscarded(node);
        }

        if (node.nodeType === 1) {
            var curChild = node.firstChild;
            while(curChild) {
                removeNodeHelper(curChild, nestedInSavedEl || id);
                curChild = curChild.nextSibling;
            }
        }
    }

    function walkDiscardedChildNodes(node) {
        if (node.nodeType === 1) {
            var curChild = node.firstChild;
            while(curChild) {


                if (!curChild.id) {
                    // We only want to handle nodes that don't have an ID to avoid double
                    // walking the same saved element.

                    onNodeDiscarded(curChild);

                    // Walk recursively
                    walkDiscardedChildNodes(curChild);
                }

                curChild = curChild.nextSibling;
            }
        }
    }

    function removeNode(node, parentNode, alreadyVisited) {
        parentNode.removeChild(node);

        if (alreadyVisited) {
            if (!node.id) {
                onNodeDiscarded(node);
                walkDiscardedChildNodes(node);
            }
        } else {
            removeNodeHelper(node);
        }
    }

    function morphEl(fromNode, toNode, alreadyVisited) {
        if (toNode.id) {
            // If an element with an ID is being morphed then it is will be in the final
            // DOM so clear it out of the saved elements collection
            delete savedEls[toNode.id];
        }

        if (onBeforeMorphEl(fromNode, toNode) === false) {
            return;
        }

        morphAttrs(fromNode, toNode);

        if (onBeforeMorphElChildren(fromNode, toNode) === false) {
            return;
        }

        var curToNodeChild = toNode.firstChild;
        var curFromNodeChild = fromNode.firstChild;
        var curToNodeId;

        var fromNextSibling;
        var toNextSibling;
        var savedEl;
        var unmatchedEl;

        outer: while(curToNodeChild) {
            toNextSibling = curToNodeChild.nextSibling;
            curToNodeId = curToNodeChild.id;

            while(curFromNodeChild) {
                var curFromNodeId = curFromNodeChild.id;
                fromNextSibling = curFromNodeChild.nextSibling;

                if (!alreadyVisited) {
                    if (curFromNodeId && (unmatchedEl = unmatchedEls[curFromNodeId])) {
                        unmatchedEl.parentNode.replaceChild(curFromNodeChild, unmatchedEl);
                        morphEl(curFromNodeChild, unmatchedEl, alreadyVisited);
                        curFromNodeChild = fromNextSibling;
                        continue;
                    }
                }

                var curFromNodeType = curFromNodeChild.nodeType;

                if (curFromNodeType === curToNodeChild.nodeType) {
                    var isCompatible = false;

                    if (curFromNodeType === 1) { // Both nodes being compared are Element nodes
                        if (curFromNodeChild.tagName === curToNodeChild.tagName) {
                            // We have compatible DOM elements
                            if (curFromNodeId || curToNodeId) {
                                // If either DOM element has an ID then we handle
                                // those differently since we want to match up
                                // by ID
                                if (curToNodeId === curFromNodeId) {
                                    isCompatible = true;
                                }
                            } else {
                                isCompatible = true;
                            }
                        }

                        if (isCompatible) {
                            // We found compatible DOM elements so add a
                            // task to morph the compatible DOM elements
                            morphEl(curFromNodeChild, curToNodeChild, alreadyVisited);
                        }
                    } else if (curFromNodeType === 3) { // Both nodes being compared are Text nodes
                        isCompatible = true;
                        curFromNodeChild.nodeValue = curToNodeChild.nodeValue;
                    }

                    if (isCompatible) {
                        curToNodeChild = toNextSibling;
                        curFromNodeChild = fromNextSibling;
                        continue outer;
                    }
                }

                // No compatible match so remove the old node from the DOM
                removeNode(curFromNodeChild, fromNode, alreadyVisited);

                curFromNodeChild = fromNextSibling;
            }

            if (curToNodeId) {
                if ((savedEl = savedEls[curToNodeId])) {
                    morphEl(savedEl, curToNodeChild, true);
                    curToNodeChild = savedEl; // We want to append the saved element instead
                } else {
                    // The current DOM element in the target tree has an ID
                    // but we did not find a match in any of the corresponding
                    // siblings. We just put the target element in the old DOM tree
                    // but if we later find an element in the old DOM tree that has
                    // a matching ID then we will replace the target element
                    // with the corresponding old element and morph the old element
                    unmatchedEls[curToNodeId] = curToNodeChild;
                }
            }

            // If we got this far then we did not find a candidate match for our "to node"
            // and we exhausted all of the children "from" nodes. Therefore, we will just
            // append the current "to node" to the end
            fromNode.appendChild(curToNodeChild);

            curToNodeChild = toNextSibling;
            curFromNodeChild = fromNextSibling;
        }

        // We have processed all of the "to nodes". If curFromNodeChild is non-null then
        // we still have some from nodes left over that need to be removed
        while(curFromNodeChild) {
            fromNextSibling = curFromNodeChild.nextSibling;
            removeNode(curFromNodeChild, fromNode, alreadyVisited);
            curFromNodeChild = fromNextSibling;
        }

        var specialElHandler = specialElHandlers[fromNode.tagName];
        if (specialElHandler) {
            specialElHandler(fromNode, toNode);
        }
    }

    var morphedNode = fromNode;
    var morphedNodeType = morphedNode.nodeType;
    var toNodeType = toNode.nodeType;

    // Handle the case where we are given two DOM nodes that are not
    // compatible (e.g. <div> --> <span> or <div> --> TEXT)
    if (morphedNodeType === 1) {
        if (toNodeType === 1) {
            if (morphedNode.tagName !== toNode.tagName) {
                onNodeDiscarded(fromNode);
                morphedNode = moveChildren(morphedNode, document.createElement(toNode.tagName));
            }
        } else {
            // Going from an element node to a text node
            return toNode;
        }
    } else if (morphedNodeType === 3) { // Text node
        if (toNodeType === 3) {
            morphedNode.nodeValue = toNode.nodeValue;
            return morphedNode;
        } else {
            onNodeDiscarded(fromNode);
            // Text node to something else
            return toNode;
        }
    }

    morphEl(morphedNode, toNode, false);

    // Fire the "onNodeDiscarded" event for any saved elements
    // that never found a new home in the morphed DOM
    for (var savedElId in savedEls) {
        if (savedEls.hasOwnProperty(savedElId)) {
            var savedEl = savedEls[savedElId];
            onNodeDiscarded(savedEl);
            walkDiscardedChildNodes(savedEl);
        }
    }

    if (morphedNode !== fromNode && fromNode.parentNode) {
        fromNode.parentNode.replaceChild(morphedNode, fromNode);
    }

    return morphedNode;
}

module.exports = morphdom;
},{}]},{},[1])(1)
});
