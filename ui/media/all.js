
/* ---- lib/00-jquery.min.js ---- */


/*! jQuery v3.3.1 | (c) JS Foundation and other contributors | jquery.org/license */
!function (e, t) { "use strict"; "object" == typeof module && "object" == typeof module.exports ? module.exports = e.document ? t(e, !0) : function (e) { if (!e.document) throw new Error("jQuery requires a window with a document"); return t(e) } : t(e) }("undefined" != typeof window ? window : this, function (e, t) { "use strict"; var n = [], r = e.document, i = Object.getPrototypeOf, o = n.slice, a = n.concat, s = n.push, u = n.indexOf, l = {}, c = l.toString, f = l.hasOwnProperty, p = f.toString, d = p.call(Object), h = {}, g = function e(t) { return "function" == typeof t && "number" != typeof t.nodeType }, y = function e(t) { return null != t && t === t.window }, v = { type: !0, src: !0, noModule: !0 }; function m(e, t, n) { var i, o = (t = t || r).createElement("script"); if (o.text = e, n) for (i in v) n[i] && (o[i] = n[i]); t.head.appendChild(o).parentNode.removeChild(o) } function x(e) { return null == e ? e + "" : "object" == typeof e || "function" == typeof e ? l[c.call(e)] || "object" : typeof e } var b = "3.3.1", w = function (e, t) { return new w.fn.init(e, t) }, T = /^[\s\uFEFF\xA0]+|[\s\uFEFF\xA0]+$/g; w.fn = w.prototype = { jquery: "3.3.1", constructor: w, length: 0, toArray: function () { return o.call(this) }, get: function (e) { return null == e ? o.call(this) : e < 0 ? this[e + this.length] : this[e] }, pushStack: function (e) { var t = w.merge(this.constructor(), e); return t.prevObject = this, t }, each: function (e) { return w.each(this, e) }, map: function (e) { return this.pushStack(w.map(this, function (t, n) { return e.call(t, n, t) })) }, slice: function () { return this.pushStack(o.apply(this, arguments)) }, first: function () { return this.eq(0) }, last: function () { return this.eq(-1) }, eq: function (e) { var t = this.length, n = +e + (e < 0 ? t : 0); return this.pushStack(n >= 0 && n < t ? [this[n]] : []) }, end: function () { return this.prevObject || this.constructor() }, push: s, sort: n.sort, splice: n.splice }, w.extend = w.fn.extend = function () { var e, t, n, r, i, o, a = arguments[0] || {}, s = 1, u = arguments.length, l = !1; for ("boolean" == typeof a && (l = a, a = arguments[s] || {}, s++), "object" == typeof a || g(a) || (a = {}), s === u && (a = this, s--); s < u; s++)if (null != (e = arguments[s])) for (t in e) n = a[t], a !== (r = e[t]) && (l && r && (w.isPlainObject(r) || (i = Array.isArray(r))) ? (i ? (i = !1, o = n && Array.isArray(n) ? n : []) : o = n && w.isPlainObject(n) ? n : {}, a[t] = w.extend(l, o, r)) : void 0 !== r && (a[t] = r)); return a }, w.extend({ expando: "jQuery" + ("3.3.1" + Math.random()).replace(/\D/g, ""), isReady: !0, error: function (e) { throw new Error(e) }, noop: function () { }, isPlainObject: function (e) { var t, n; return !(!e || "[object Object]" !== c.call(e)) && (!(t = i(e)) || "function" == typeof (n = f.call(t, "constructor") && t.constructor) && p.call(n) === d) }, isEmptyObject: function (e) { var t; for (t in e) return !1; return !0 }, globalEval: function (e) { m(e) }, each: function (e, t) { var n, r = 0; if (C(e)) { for (n = e.length; r < n; r++)if (!1 === t.call(e[r], r, e[r])) break } else for (r in e) if (!1 === t.call(e[r], r, e[r])) break; return e }, trim: function (e) { return null == e ? "" : (e + "").replace(T, "") }, makeArray: function (e, t) { var n = t || []; return null != e && (C(Object(e)) ? w.merge(n, "string" == typeof e ? [e] : e) : s.call(n, e)), n }, inArray: function (e, t, n) { return null == t ? -1 : u.call(t, e, n) }, merge: function (e, t) { for (var n = +t.length, r = 0, i = e.length; r < n; r++)e[i++] = t[r]; return e.length = i, e }, grep: function (e, t, n) { for (var r, i = [], o = 0, a = e.length, s = !n; o < a; o++)(r = !t(e[o], o)) !== s && i.push(e[o]); return i }, map: function (e, t, n) { var r, i, o = 0, s = []; if (C(e)) for (r = e.length; o < r; o++)null != (i = t(e[o], o, n)) && s.push(i); else for (o in e) null != (i = t(e[o], o, n)) && s.push(i); return a.apply([], s) }, guid: 1, support: h }), "function" == typeof Symbol && (w.fn[Symbol.iterator] = n[Symbol.iterator]), w.each("Boolean Number String Function Array Date RegExp Object Error Symbol".split(" "), function (e, t) { l["[object " + t + "]"] = t.toLowerCase() }); function C(e) { var t = !!e && "length" in e && e.length, n = x(e); return !g(e) && !y(e) && ("array" === n || 0 === t || "number" == typeof t && t > 0 && t - 1 in e) } var E = function (e) { var t, n, r, i, o, a, s, u, l, c, f, p, d, h, g, y, v, m, x, b = "sizzle" + 1 * new Date, w = e.document, T = 0, C = 0, E = ae(), k = ae(), S = ae(), D = function (e, t) { return e === t && (f = !0), 0 }, N = {}.hasOwnProperty, A = [], j = A.pop, q = A.push, L = A.push, H = A.slice, O = function (e, t) { for (var n = 0, r = e.length; n < r; n++)if (e[n] === t) return n; return -1 }, P = "checked|selected|async|autofocus|autoplay|controls|defer|disabled|hidden|ismap|loop|multiple|open|readonly|required|scoped", M = "[\\x20\\t\\r\\n\\f]", R = "(?:\\\\.|[\\w-]|[^\0-\\xa0])+", I = "\\[" + M + "*(" + R + ")(?:" + M + "*([*^$|!~]?=)" + M + "*(?:'((?:\\\\.|[^\\\\'])*)'|\"((?:\\\\.|[^\\\\\"])*)\"|(" + R + "))|)" + M + "*\\]", W = ":(" + R + ")(?:\\((('((?:\\\\.|[^\\\\'])*)'|\"((?:\\\\.|[^\\\\\"])*)\")|((?:\\\\.|[^\\\\()[\\]]|" + I + ")*)|.*)\\)|)", $ = new RegExp(M + "+", "g"), B = new RegExp("^" + M + "+|((?:^|[^\\\\])(?:\\\\.)*)" + M + "+$", "g"), F = new RegExp("^" + M + "*," + M + "*"), _ = new RegExp("^" + M + "*([>+~]|" + M + ")" + M + "*"), z = new RegExp("=" + M + "*([^\\]'\"]*?)" + M + "*\\]", "g"), X = new RegExp(W), U = new RegExp("^" + R + "$"), V = { ID: new RegExp("^#(" + R + ")"), CLASS: new RegExp("^\\.(" + R + ")"), TAG: new RegExp("^(" + R + "|[*])"), ATTR: new RegExp("^" + I), PSEUDO: new RegExp("^" + W), CHILD: new RegExp("^:(only|first|last|nth|nth-last)-(child|of-type)(?:\\(" + M + "*(even|odd|(([+-]|)(\\d*)n|)" + M + "*(?:([+-]|)" + M + "*(\\d+)|))" + M + "*\\)|)", "i"), bool: new RegExp("^(?:" + P + ")$", "i"), needsContext: new RegExp("^" + M + "*[>+~]|:(even|odd|eq|gt|lt|nth|first|last)(?:\\(" + M + "*((?:-\\d)?\\d*)" + M + "*\\)|)(?=[^-]|$)", "i") }, G = /^(?:input|select|textarea|button)$/i, Y = /^h\d$/i, Q = /^[^{]+\{\s*\[native \w/, J = /^(?:#([\w-]+)|(\w+)|\.([\w-]+))$/, K = /[+~]/, Z = new RegExp("\\\\([\\da-f]{1,6}" + M + "?|(" + M + ")|.)", "ig"), ee = function (e, t, n) { var r = "0x" + t - 65536; return r !== r || n ? t : r < 0 ? String.fromCharCode(r + 65536) : String.fromCharCode(r >> 10 | 55296, 1023 & r | 56320) }, te = /([\0-\x1f\x7f]|^-?\d)|^-$|[^\0-\x1f\x7f-\uFFFF\w-]/g, ne = function (e, t) { return t ? "\0" === e ? "\ufffd" : e.slice(0, -1) + "\\" + e.charCodeAt(e.length - 1).toString(16) + " " : "\\" + e }, re = function () { p() }, ie = me(function (e) { return !0 === e.disabled && ("form" in e || "label" in e) }, { dir: "parentNode", next: "legend" }); try { L.apply(A = H.call(w.childNodes), w.childNodes), A[w.childNodes.length].nodeType } catch (e) { L = { apply: A.length ? function (e, t) { q.apply(e, H.call(t)) } : function (e, t) { var n = e.length, r = 0; while (e[n++] = t[r++]); e.length = n - 1 } } } function oe(e, t, r, i) { var o, s, l, c, f, h, v, m = t && t.ownerDocument, T = t ? t.nodeType : 9; if (r = r || [], "string" != typeof e || !e || 1 !== T && 9 !== T && 11 !== T) return r; if (!i && ((t ? t.ownerDocument || t : w) !== d && p(t), t = t || d, g)) { if (11 !== T && (f = J.exec(e))) if (o = f[1]) { if (9 === T) { if (!(l = t.getElementById(o))) return r; if (l.id === o) return r.push(l), r } else if (m && (l = m.getElementById(o)) && x(t, l) && l.id === o) return r.push(l), r } else { if (f[2]) return L.apply(r, t.getElementsByTagName(e)), r; if ((o = f[3]) && n.getElementsByClassName && t.getElementsByClassName) return L.apply(r, t.getElementsByClassName(o)), r } if (n.qsa && !S[e + " "] && (!y || !y.test(e))) { if (1 !== T) m = t, v = e; else if ("object" !== t.nodeName.toLowerCase()) { (c = t.getAttribute("id")) ? c = c.replace(te, ne) : t.setAttribute("id", c = b), s = (h = a(e)).length; while (s--) h[s] = "#" + c + " " + ve(h[s]); v = h.join(","), m = K.test(e) && ge(t.parentNode) || t } if (v) try { return L.apply(r, m.querySelectorAll(v)), r } catch (e) { } finally { c === b && t.removeAttribute("id") } } } return u(e.replace(B, "$1"), t, r, i) } function ae() { var e = []; function t(n, i) { return e.push(n + " ") > r.cacheLength && delete t[e.shift()], t[n + " "] = i } return t } function se(e) { return e[b] = !0, e } function ue(e) { var t = d.createElement("fieldset"); try { return !!e(t) } catch (e) { return !1 } finally { t.parentNode && t.parentNode.removeChild(t), t = null } } function le(e, t) { var n = e.split("|"), i = n.length; while (i--) r.attrHandle[n[i]] = t } function ce(e, t) { var n = t && e, r = n && 1 === e.nodeType && 1 === t.nodeType && e.sourceIndex - t.sourceIndex; if (r) return r; if (n) while (n = n.nextSibling) if (n === t) return -1; return e ? 1 : -1 } function fe(e) { return function (t) { return "input" === t.nodeName.toLowerCase() && t.type === e } } function pe(e) { return function (t) { var n = t.nodeName.toLowerCase(); return ("input" === n || "button" === n) && t.type === e } } function de(e) { return function (t) { return "form" in t ? t.parentNode && !1 === t.disabled ? "label" in t ? "label" in t.parentNode ? t.parentNode.disabled === e : t.disabled === e : t.isDisabled === e || t.isDisabled !== !e && ie(t) === e : t.disabled === e : "label" in t && t.disabled === e } } function he(e) { return se(function (t) { return t = +t, se(function (n, r) { var i, o = e([], n.length, t), a = o.length; while (a--) n[i = o[a]] && (n[i] = !(r[i] = n[i])) }) }) } function ge(e) { return e && "undefined" != typeof e.getElementsByTagName && e } n = oe.support = {}, o = oe.isXML = function (e) { var t = e && (e.ownerDocument || e).documentElement; return !!t && "HTML" !== t.nodeName }, p = oe.setDocument = function (e) { var t, i, a = e ? e.ownerDocument || e : w; return a !== d && 9 === a.nodeType && a.documentElement ? (d = a, h = d.documentElement, g = !o(d), w !== d && (i = d.defaultView) && i.top !== i && (i.addEventListener ? i.addEventListener("unload", re, !1) : i.attachEvent && i.attachEvent("onunload", re)), n.attributes = ue(function (e) { return e.className = "i", !e.getAttribute("className") }), n.getElementsByTagName = ue(function (e) { return e.appendChild(d.createComment("")), !e.getElementsByTagName("*").length }), n.getElementsByClassName = Q.test(d.getElementsByClassName), n.getById = ue(function (e) { return h.appendChild(e).id = b, !d.getElementsByName || !d.getElementsByName(b).length }), n.getById ? (r.filter.ID = function (e) { var t = e.replace(Z, ee); return function (e) { return e.getAttribute("id") === t } }, r.find.ID = function (e, t) { if ("undefined" != typeof t.getElementById && g) { var n = t.getElementById(e); return n ? [n] : [] } }) : (r.filter.ID = function (e) { var t = e.replace(Z, ee); return function (e) { var n = "undefined" != typeof e.getAttributeNode && e.getAttributeNode("id"); return n && n.value === t } }, r.find.ID = function (e, t) { if ("undefined" != typeof t.getElementById && g) { var n, r, i, o = t.getElementById(e); if (o) { if ((n = o.getAttributeNode("id")) && n.value === e) return [o]; i = t.getElementsByName(e), r = 0; while (o = i[r++]) if ((n = o.getAttributeNode("id")) && n.value === e) return [o] } return [] } }), r.find.TAG = n.getElementsByTagName ? function (e, t) { return "undefined" != typeof t.getElementsByTagName ? t.getElementsByTagName(e) : n.qsa ? t.querySelectorAll(e) : void 0 } : function (e, t) { var n, r = [], i = 0, o = t.getElementsByTagName(e); if ("*" === e) { while (n = o[i++]) 1 === n.nodeType && r.push(n); return r } return o }, r.find.CLASS = n.getElementsByClassName && function (e, t) { if ("undefined" != typeof t.getElementsByClassName && g) return t.getElementsByClassName(e) }, v = [], y = [], (n.qsa = Q.test(d.querySelectorAll)) && (ue(function (e) { h.appendChild(e).innerHTML = "<a id='" + b + "'></a><select id='" + b + "-\r\\' msallowcapture=''><option selected=''></option></select>", e.querySelectorAll("[msallowcapture^='']").length && y.push("[*^$]=" + M + "*(?:''|\"\")"), e.querySelectorAll("[selected]").length || y.push("\\[" + M + "*(?:value|" + P + ")"), e.querySelectorAll("[id~=" + b + "-]").length || y.push("~="), e.querySelectorAll(":checked").length || y.push(":checked"), e.querySelectorAll("a#" + b + "+*").length || y.push(".#.+[+~]") }), ue(function (e) { e.innerHTML = "<a href='' disabled='disabled'></a><select disabled='disabled'><option/></select>"; var t = d.createElement("input"); t.setAttribute("type", "hidden"), e.appendChild(t).setAttribute("name", "D"), e.querySelectorAll("[name=d]").length && y.push("name" + M + "*[*^$|!~]?="), 2 !== e.querySelectorAll(":enabled").length && y.push(":enabled", ":disabled"), h.appendChild(e).disabled = !0, 2 !== e.querySelectorAll(":disabled").length && y.push(":enabled", ":disabled"), e.querySelectorAll("*,:x"), y.push(",.*:") })), (n.matchesSelector = Q.test(m = h.matches || h.webkitMatchesSelector || h.mozMatchesSelector || h.oMatchesSelector || h.msMatchesSelector)) && ue(function (e) { n.disconnectedMatch = m.call(e, "*"), m.call(e, "[s!='']:x"), v.push("!=", W) }), y = y.length && new RegExp(y.join("|")), v = v.length && new RegExp(v.join("|")), t = Q.test(h.compareDocumentPosition), x = t || Q.test(h.contains) ? function (e, t) { var n = 9 === e.nodeType ? e.documentElement : e, r = t && t.parentNode; return e === r || !(!r || 1 !== r.nodeType || !(n.contains ? n.contains(r) : e.compareDocumentPosition && 16 & e.compareDocumentPosition(r))) } : function (e, t) { if (t) while (t = t.parentNode) if (t === e) return !0; return !1 }, D = t ? function (e, t) { if (e === t) return f = !0, 0; var r = !e.compareDocumentPosition - !t.compareDocumentPosition; return r || (1 & (r = (e.ownerDocument || e) === (t.ownerDocument || t) ? e.compareDocumentPosition(t) : 1) || !n.sortDetached && t.compareDocumentPosition(e) === r ? e === d || e.ownerDocument === w && x(w, e) ? -1 : t === d || t.ownerDocument === w && x(w, t) ? 1 : c ? O(c, e) - O(c, t) : 0 : 4 & r ? -1 : 1) } : function (e, t) { if (e === t) return f = !0, 0; var n, r = 0, i = e.parentNode, o = t.parentNode, a = [e], s = [t]; if (!i || !o) return e === d ? -1 : t === d ? 1 : i ? -1 : o ? 1 : c ? O(c, e) - O(c, t) : 0; if (i === o) return ce(e, t); n = e; while (n = n.parentNode) a.unshift(n); n = t; while (n = n.parentNode) s.unshift(n); while (a[r] === s[r]) r++; return r ? ce(a[r], s[r]) : a[r] === w ? -1 : s[r] === w ? 1 : 0 }, d) : d }, oe.matches = function (e, t) { return oe(e, null, null, t) }, oe.matchesSelector = function (e, t) { if ((e.ownerDocument || e) !== d && p(e), t = t.replace(z, "='$1']"), n.matchesSelector && g && !S[t + " "] && (!v || !v.test(t)) && (!y || !y.test(t))) try { var r = m.call(e, t); if (r || n.disconnectedMatch || e.document && 11 !== e.document.nodeType) return r } catch (e) { } return oe(t, d, null, [e]).length > 0 }, oe.contains = function (e, t) { return (e.ownerDocument || e) !== d && p(e), x(e, t) }, oe.attr = function (e, t) { (e.ownerDocument || e) !== d && p(e); var i = r.attrHandle[t.toLowerCase()], o = i && N.call(r.attrHandle, t.toLowerCase()) ? i(e, t, !g) : void 0; return void 0 !== o ? o : n.attributes || !g ? e.getAttribute(t) : (o = e.getAttributeNode(t)) && o.specified ? o.value : null }, oe.escape = function (e) { return (e + "").replace(te, ne) }, oe.error = function (e) { throw new Error("Syntax error, unrecognized expression: " + e) }, oe.uniqueSort = function (e) { var t, r = [], i = 0, o = 0; if (f = !n.detectDuplicates, c = !n.sortStable && e.slice(0), e.sort(D), f) { while (t = e[o++]) t === e[o] && (i = r.push(o)); while (i--) e.splice(r[i], 1) } return c = null, e }, i = oe.getText = function (e) { var t, n = "", r = 0, o = e.nodeType; if (o) { if (1 === o || 9 === o || 11 === o) { if ("string" == typeof e.textContent) return e.textContent; for (e = e.firstChild; e; e = e.nextSibling)n += i(e) } else if (3 === o || 4 === o) return e.nodeValue } else while (t = e[r++]) n += i(t); return n }, (r = oe.selectors = { cacheLength: 50, createPseudo: se, match: V, attrHandle: {}, find: {}, relative: { ">": { dir: "parentNode", first: !0 }, " ": { dir: "parentNode" }, "+": { dir: "previousSibling", first: !0 }, "~": { dir: "previousSibling" } }, preFilter: { ATTR: function (e) { return e[1] = e[1].replace(Z, ee), e[3] = (e[3] || e[4] || e[5] || "").replace(Z, ee), "~=" === e[2] && (e[3] = " " + e[3] + " "), e.slice(0, 4) }, CHILD: function (e) { return e[1] = e[1].toLowerCase(), "nth" === e[1].slice(0, 3) ? (e[3] || oe.error(e[0]), e[4] = +(e[4] ? e[5] + (e[6] || 1) : 2 * ("even" === e[3] || "odd" === e[3])), e[5] = +(e[7] + e[8] || "odd" === e[3])) : e[3] && oe.error(e[0]), e }, PSEUDO: function (e) { var t, n = !e[6] && e[2]; return V.CHILD.test(e[0]) ? null : (e[3] ? e[2] = e[4] || e[5] || "" : n && X.test(n) && (t = a(n, !0)) && (t = n.indexOf(")", n.length - t) - n.length) && (e[0] = e[0].slice(0, t), e[2] = n.slice(0, t)), e.slice(0, 3)) } }, filter: { TAG: function (e) { var t = e.replace(Z, ee).toLowerCase(); return "*" === e ? function () { return !0 } : function (e) { return e.nodeName && e.nodeName.toLowerCase() === t } }, CLASS: function (e) { var t = E[e + " "]; return t || (t = new RegExp("(^|" + M + ")" + e + "(" + M + "|$)")) && E(e, function (e) { return t.test("string" == typeof e.className && e.className || "undefined" != typeof e.getAttribute && e.getAttribute("class") || "") }) }, ATTR: function (e, t, n) { return function (r) { var i = oe.attr(r, e); return null == i ? "!=" === t : !t || (i += "", "=" === t ? i === n : "!=" === t ? i !== n : "^=" === t ? n && 0 === i.indexOf(n) : "*=" === t ? n && i.indexOf(n) > -1 : "$=" === t ? n && i.slice(-n.length) === n : "~=" === t ? (" " + i.replace($, " ") + " ").indexOf(n) > -1 : "|=" === t && (i === n || i.slice(0, n.length + 1) === n + "-")) } }, CHILD: function (e, t, n, r, i) { var o = "nth" !== e.slice(0, 3), a = "last" !== e.slice(-4), s = "of-type" === t; return 1 === r && 0 === i ? function (e) { return !!e.parentNode } : function (t, n, u) { var l, c, f, p, d, h, g = o !== a ? "nextSibling" : "previousSibling", y = t.parentNode, v = s && t.nodeName.toLowerCase(), m = !u && !s, x = !1; if (y) { if (o) { while (g) { p = t; while (p = p[g]) if (s ? p.nodeName.toLowerCase() === v : 1 === p.nodeType) return !1; h = g = "only" === e && !h && "nextSibling" } return !0 } if (h = [a ? y.firstChild : y.lastChild], a && m) { x = (d = (l = (c = (f = (p = y)[b] || (p[b] = {}))[p.uniqueID] || (f[p.uniqueID] = {}))[e] || [])[0] === T && l[1]) && l[2], p = d && y.childNodes[d]; while (p = ++d && p && p[g] || (x = d = 0) || h.pop()) if (1 === p.nodeType && ++x && p === t) { c[e] = [T, d, x]; break } } else if (m && (x = d = (l = (c = (f = (p = t)[b] || (p[b] = {}))[p.uniqueID] || (f[p.uniqueID] = {}))[e] || [])[0] === T && l[1]), !1 === x) while (p = ++d && p && p[g] || (x = d = 0) || h.pop()) if ((s ? p.nodeName.toLowerCase() === v : 1 === p.nodeType) && ++x && (m && ((c = (f = p[b] || (p[b] = {}))[p.uniqueID] || (f[p.uniqueID] = {}))[e] = [T, x]), p === t)) break; return (x -= i) === r || x % r == 0 && x / r >= 0 } } }, PSEUDO: function (e, t) { var n, i = r.pseudos[e] || r.setFilters[e.toLowerCase()] || oe.error("unsupported pseudo: " + e); return i[b] ? i(t) : i.length > 1 ? (n = [e, e, "", t], r.setFilters.hasOwnProperty(e.toLowerCase()) ? se(function (e, n) { var r, o = i(e, t), a = o.length; while (a--) e[r = O(e, o[a])] = !(n[r] = o[a]) }) : function (e) { return i(e, 0, n) }) : i } }, pseudos: { not: se(function (e) { var t = [], n = [], r = s(e.replace(B, "$1")); return r[b] ? se(function (e, t, n, i) { var o, a = r(e, null, i, []), s = e.length; while (s--) (o = a[s]) && (e[s] = !(t[s] = o)) }) : function (e, i, o) { return t[0] = e, r(t, null, o, n), t[0] = null, !n.pop() } }), has: se(function (e) { return function (t) { return oe(e, t).length > 0 } }), contains: se(function (e) { return e = e.replace(Z, ee), function (t) { return (t.textContent || t.innerText || i(t)).indexOf(e) > -1 } }), lang: se(function (e) { return U.test(e || "") || oe.error("unsupported lang: " + e), e = e.replace(Z, ee).toLowerCase(), function (t) { var n; do { if (n = g ? t.lang : t.getAttribute("xml:lang") || t.getAttribute("lang")) return (n = n.toLowerCase()) === e || 0 === n.indexOf(e + "-") } while ((t = t.parentNode) && 1 === t.nodeType); return !1 } }), target: function (t) { var n = e.location && e.location.hash; return n && n.slice(1) === t.id }, root: function (e) { return e === h }, focus: function (e) { return e === d.activeElement && (!d.hasFocus || d.hasFocus()) && !!(e.type || e.href || ~e.tabIndex) }, enabled: de(!1), disabled: de(!0), checked: function (e) { var t = e.nodeName.toLowerCase(); return "input" === t && !!e.checked || "option" === t && !!e.selected }, selected: function (e) { return e.parentNode && e.parentNode.selectedIndex, !0 === e.selected }, empty: function (e) { for (e = e.firstChild; e; e = e.nextSibling)if (e.nodeType < 6) return !1; return !0 }, parent: function (e) { return !r.pseudos.empty(e) }, header: function (e) { return Y.test(e.nodeName) }, input: function (e) { return G.test(e.nodeName) }, button: function (e) { var t = e.nodeName.toLowerCase(); return "input" === t && "button" === e.type || "button" === t }, text: function (e) { var t; return "input" === e.nodeName.toLowerCase() && "text" === e.type && (null == (t = e.getAttribute("type")) || "text" === t.toLowerCase()) }, first: he(function () { return [0] }), last: he(function (e, t) { return [t - 1] }), eq: he(function (e, t, n) { return [n < 0 ? n + t : n] }), even: he(function (e, t) { for (var n = 0; n < t; n += 2)e.push(n); return e }), odd: he(function (e, t) { for (var n = 1; n < t; n += 2)e.push(n); return e }), lt: he(function (e, t, n) { for (var r = n < 0 ? n + t : n; --r >= 0;)e.push(r); return e }), gt: he(function (e, t, n) { for (var r = n < 0 ? n + t : n; ++r < t;)e.push(r); return e }) } }).pseudos.nth = r.pseudos.eq; for (t in { radio: !0, checkbox: !0, file: !0, password: !0, image: !0 }) r.pseudos[t] = fe(t); for (t in { submit: !0, reset: !0 }) r.pseudos[t] = pe(t); function ye() { } ye.prototype = r.filters = r.pseudos, r.setFilters = new ye, a = oe.tokenize = function (e, t) { var n, i, o, a, s, u, l, c = k[e + " "]; if (c) return t ? 0 : c.slice(0); s = e, u = [], l = r.preFilter; while (s) { n && !(i = F.exec(s)) || (i && (s = s.slice(i[0].length) || s), u.push(o = [])), n = !1, (i = _.exec(s)) && (n = i.shift(), o.push({ value: n, type: i[0].replace(B, " ") }), s = s.slice(n.length)); for (a in r.filter) !(i = V[a].exec(s)) || l[a] && !(i = l[a](i)) || (n = i.shift(), o.push({ value: n, type: a, matches: i }), s = s.slice(n.length)); if (!n) break } return t ? s.length : s ? oe.error(e) : k(e, u).slice(0) }; function ve(e) { for (var t = 0, n = e.length, r = ""; t < n; t++)r += e[t].value; return r } function me(e, t, n) { var r = t.dir, i = t.next, o = i || r, a = n && "parentNode" === o, s = C++; return t.first ? function (t, n, i) { while (t = t[r]) if (1 === t.nodeType || a) return e(t, n, i); return !1 } : function (t, n, u) { var l, c, f, p = [T, s]; if (u) { while (t = t[r]) if ((1 === t.nodeType || a) && e(t, n, u)) return !0 } else while (t = t[r]) if (1 === t.nodeType || a) if (f = t[b] || (t[b] = {}), c = f[t.uniqueID] || (f[t.uniqueID] = {}), i && i === t.nodeName.toLowerCase()) t = t[r] || t; else { if ((l = c[o]) && l[0] === T && l[1] === s) return p[2] = l[2]; if (c[o] = p, p[2] = e(t, n, u)) return !0 } return !1 } } function xe(e) { return e.length > 1 ? function (t, n, r) { var i = e.length; while (i--) if (!e[i](t, n, r)) return !1; return !0 } : e[0] } function be(e, t, n) { for (var r = 0, i = t.length; r < i; r++)oe(e, t[r], n); return n } function we(e, t, n, r, i) { for (var o, a = [], s = 0, u = e.length, l = null != t; s < u; s++)(o = e[s]) && (n && !n(o, r, i) || (a.push(o), l && t.push(s))); return a } function Te(e, t, n, r, i, o) { return r && !r[b] && (r = Te(r)), i && !i[b] && (i = Te(i, o)), se(function (o, a, s, u) { var l, c, f, p = [], d = [], h = a.length, g = o || be(t || "*", s.nodeType ? [s] : s, []), y = !e || !o && t ? g : we(g, p, e, s, u), v = n ? i || (o ? e : h || r) ? [] : a : y; if (n && n(y, v, s, u), r) { l = we(v, d), r(l, [], s, u), c = l.length; while (c--) (f = l[c]) && (v[d[c]] = !(y[d[c]] = f)) } if (o) { if (i || e) { if (i) { l = [], c = v.length; while (c--) (f = v[c]) && l.push(y[c] = f); i(null, v = [], l, u) } c = v.length; while (c--) (f = v[c]) && (l = i ? O(o, f) : p[c]) > -1 && (o[l] = !(a[l] = f)) } } else v = we(v === a ? v.splice(h, v.length) : v), i ? i(null, a, v, u) : L.apply(a, v) }) } function Ce(e) { for (var t, n, i, o = e.length, a = r.relative[e[0].type], s = a || r.relative[" "], u = a ? 1 : 0, c = me(function (e) { return e === t }, s, !0), f = me(function (e) { return O(t, e) > -1 }, s, !0), p = [function (e, n, r) { var i = !a && (r || n !== l) || ((t = n).nodeType ? c(e, n, r) : f(e, n, r)); return t = null, i }]; u < o; u++)if (n = r.relative[e[u].type]) p = [me(xe(p), n)]; else { if ((n = r.filter[e[u].type].apply(null, e[u].matches))[b]) { for (i = ++u; i < o; i++)if (r.relative[e[i].type]) break; return Te(u > 1 && xe(p), u > 1 && ve(e.slice(0, u - 1).concat({ value: " " === e[u - 2].type ? "*" : "" })).replace(B, "$1"), n, u < i && Ce(e.slice(u, i)), i < o && Ce(e = e.slice(i)), i < o && ve(e)) } p.push(n) } return xe(p) } function Ee(e, t) { var n = t.length > 0, i = e.length > 0, o = function (o, a, s, u, c) { var f, h, y, v = 0, m = "0", x = o && [], b = [], w = l, C = o || i && r.find.TAG("*", c), E = T += null == w ? 1 : Math.random() || .1, k = C.length; for (c && (l = a === d || a || c); m !== k && null != (f = C[m]); m++) { if (i && f) { h = 0, a || f.ownerDocument === d || (p(f), s = !g); while (y = e[h++]) if (y(f, a || d, s)) { u.push(f); break } c && (T = E) } n && ((f = !y && f) && v--, o && x.push(f)) } if (v += m, n && m !== v) { h = 0; while (y = t[h++]) y(x, b, a, s); if (o) { if (v > 0) while (m--) x[m] || b[m] || (b[m] = j.call(u)); b = we(b) } L.apply(u, b), c && !o && b.length > 0 && v + t.length > 1 && oe.uniqueSort(u) } return c && (T = E, l = w), x }; return n ? se(o) : o } return s = oe.compile = function (e, t) { var n, r = [], i = [], o = S[e + " "]; if (!o) { t || (t = a(e)), n = t.length; while (n--) (o = Ce(t[n]))[b] ? r.push(o) : i.push(o); (o = S(e, Ee(i, r))).selector = e } return o }, u = oe.select = function (e, t, n, i) { var o, u, l, c, f, p = "function" == typeof e && e, d = !i && a(e = p.selector || e); if (n = n || [], 1 === d.length) { if ((u = d[0] = d[0].slice(0)).length > 2 && "ID" === (l = u[0]).type && 9 === t.nodeType && g && r.relative[u[1].type]) { if (!(t = (r.find.ID(l.matches[0].replace(Z, ee), t) || [])[0])) return n; p && (t = t.parentNode), e = e.slice(u.shift().value.length) } o = V.needsContext.test(e) ? 0 : u.length; while (o--) { if (l = u[o], r.relative[c = l.type]) break; if ((f = r.find[c]) && (i = f(l.matches[0].replace(Z, ee), K.test(u[0].type) && ge(t.parentNode) || t))) { if (u.splice(o, 1), !(e = i.length && ve(u))) return L.apply(n, i), n; break } } } return (p || s(e, d))(i, t, !g, n, !t || K.test(e) && ge(t.parentNode) || t), n }, n.sortStable = b.split("").sort(D).join("") === b, n.detectDuplicates = !!f, p(), n.sortDetached = ue(function (e) { return 1 & e.compareDocumentPosition(d.createElement("fieldset")) }), ue(function (e) { return e.innerHTML = "<a href='#'></a>", "#" === e.firstChild.getAttribute("href") }) || le("type|href|height|width", function (e, t, n) { if (!n) return e.getAttribute(t, "type" === t.toLowerCase() ? 1 : 2) }), n.attributes && ue(function (e) { return e.innerHTML = "<input/>", e.firstChild.setAttribute("value", ""), "" === e.firstChild.getAttribute("value") }) || le("value", function (e, t, n) { if (!n && "input" === e.nodeName.toLowerCase()) return e.defaultValue }), ue(function (e) { return null == e.getAttribute("disabled") }) || le(P, function (e, t, n) { var r; if (!n) return !0 === e[t] ? t.toLowerCase() : (r = e.getAttributeNode(t)) && r.specified ? r.value : null }), oe }(e); w.find = E, w.expr = E.selectors, w.expr[":"] = w.expr.pseudos, w.uniqueSort = w.unique = E.uniqueSort, w.text = E.getText, w.isXMLDoc = E.isXML, w.contains = E.contains, w.escapeSelector = E.escape; var k = function (e, t, n) { var r = [], i = void 0 !== n; while ((e = e[t]) && 9 !== e.nodeType) if (1 === e.nodeType) { if (i && w(e).is(n)) break; r.push(e) } return r }, S = function (e, t) { for (var n = []; e; e = e.nextSibling)1 === e.nodeType && e !== t && n.push(e); return n }, D = w.expr.match.needsContext; function N(e, t) { return e.nodeName && e.nodeName.toLowerCase() === t.toLowerCase() } var A = /^<([a-z][^\/\0>:\x20\t\r\n\f]*)[\x20\t\r\n\f]*\/?>(?:<\/\1>|)$/i; function j(e, t, n) { return g(t) ? w.grep(e, function (e, r) { return !!t.call(e, r, e) !== n }) : t.nodeType ? w.grep(e, function (e) { return e === t !== n }) : "string" != typeof t ? w.grep(e, function (e) { return u.call(t, e) > -1 !== n }) : w.filter(t, e, n) } w.filter = function (e, t, n) { var r = t[0]; return n && (e = ":not(" + e + ")"), 1 === t.length && 1 === r.nodeType ? w.find.matchesSelector(r, e) ? [r] : [] : w.find.matches(e, w.grep(t, function (e) { return 1 === e.nodeType })) }, w.fn.extend({ find: function (e) { var t, n, r = this.length, i = this; if ("string" != typeof e) return this.pushStack(w(e).filter(function () { for (t = 0; t < r; t++)if (w.contains(i[t], this)) return !0 })); for (n = this.pushStack([]), t = 0; t < r; t++)w.find(e, i[t], n); return r > 1 ? w.uniqueSort(n) : n }, filter: function (e) { return this.pushStack(j(this, e || [], !1)) }, not: function (e) { return this.pushStack(j(this, e || [], !0)) }, is: function (e) { return !!j(this, "string" == typeof e && D.test(e) ? w(e) : e || [], !1).length } }); var q, L = /^(?:\s*(<[\w\W]+>)[^>]*|#([\w-]+))$/; (w.fn.init = function (e, t, n) { var i, o; if (!e) return this; if (n = n || q, "string" == typeof e) { if (!(i = "<" === e[0] && ">" === e[e.length - 1] && e.length >= 3 ? [null, e, null] : L.exec(e)) || !i[1] && t) return !t || t.jquery ? (t || n).find(e) : this.constructor(t).find(e); if (i[1]) { if (t = t instanceof w ? t[0] : t, w.merge(this, w.parseHTML(i[1], t && t.nodeType ? t.ownerDocument || t : r, !0)), A.test(i[1]) && w.isPlainObject(t)) for (i in t) g(this[i]) ? this[i](t[i]) : this.attr(i, t[i]); return this } return (o = r.getElementById(i[2])) && (this[0] = o, this.length = 1), this } return e.nodeType ? (this[0] = e, this.length = 1, this) : g(e) ? void 0 !== n.ready ? n.ready(e) : e(w) : w.makeArray(e, this) }).prototype = w.fn, q = w(r); var H = /^(?:parents|prev(?:Until|All))/, O = { children: !0, contents: !0, next: !0, prev: !0 }; w.fn.extend({ has: function (e) { var t = w(e, this), n = t.length; return this.filter(function () { for (var e = 0; e < n; e++)if (w.contains(this, t[e])) return !0 }) }, closest: function (e, t) { var n, r = 0, i = this.length, o = [], a = "string" != typeof e && w(e); if (!D.test(e)) for (; r < i; r++)for (n = this[r]; n && n !== t; n = n.parentNode)if (n.nodeType < 11 && (a ? a.index(n) > -1 : 1 === n.nodeType && w.find.matchesSelector(n, e))) { o.push(n); break } return this.pushStack(o.length > 1 ? w.uniqueSort(o) : o) }, index: function (e) { return e ? "string" == typeof e ? u.call(w(e), this[0]) : u.call(this, e.jquery ? e[0] : e) : this[0] && this[0].parentNode ? this.first().prevAll().length : -1 }, add: function (e, t) { return this.pushStack(w.uniqueSort(w.merge(this.get(), w(e, t)))) }, addBack: function (e) { return this.add(null == e ? this.prevObject : this.prevObject.filter(e)) } }); function P(e, t) { while ((e = e[t]) && 1 !== e.nodeType); return e } w.each({ parent: function (e) { var t = e.parentNode; return t && 11 !== t.nodeType ? t : null }, parents: function (e) { return k(e, "parentNode") }, parentsUntil: function (e, t, n) { return k(e, "parentNode", n) }, next: function (e) { return P(e, "nextSibling") }, prev: function (e) { return P(e, "previousSibling") }, nextAll: function (e) { return k(e, "nextSibling") }, prevAll: function (e) { return k(e, "previousSibling") }, nextUntil: function (e, t, n) { return k(e, "nextSibling", n) }, prevUntil: function (e, t, n) { return k(e, "previousSibling", n) }, siblings: function (e) { return S((e.parentNode || {}).firstChild, e) }, children: function (e) { return S(e.firstChild) }, contents: function (e) { return N(e, "iframe") ? e.contentDocument : (N(e, "template") && (e = e.content || e), w.merge([], e.childNodes)) } }, function (e, t) { w.fn[e] = function (n, r) { var i = w.map(this, t, n); return "Until" !== e.slice(-5) && (r = n), r && "string" == typeof r && (i = w.filter(r, i)), this.length > 1 && (O[e] || w.uniqueSort(i), H.test(e) && i.reverse()), this.pushStack(i) } }); var M = /[^\x20\t\r\n\f]+/g; function R(e) { var t = {}; return w.each(e.match(M) || [], function (e, n) { t[n] = !0 }), t } w.Callbacks = function (e) { e = "string" == typeof e ? R(e) : w.extend({}, e); var t, n, r, i, o = [], a = [], s = -1, u = function () { for (i = i || e.once, r = t = !0; a.length; s = -1) { n = a.shift(); while (++s < o.length) !1 === o[s].apply(n[0], n[1]) && e.stopOnFalse && (s = o.length, n = !1) } e.memory || (n = !1), t = !1, i && (o = n ? [] : "") }, l = { add: function () { return o && (n && !t && (s = o.length - 1, a.push(n)), function t(n) { w.each(n, function (n, r) { g(r) ? e.unique && l.has(r) || o.push(r) : r && r.length && "string" !== x(r) && t(r) }) }(arguments), n && !t && u()), this }, remove: function () { return w.each(arguments, function (e, t) { var n; while ((n = w.inArray(t, o, n)) > -1) o.splice(n, 1), n <= s && s-- }), this }, has: function (e) { return e ? w.inArray(e, o) > -1 : o.length > 0 }, empty: function () { return o && (o = []), this }, disable: function () { return i = a = [], o = n = "", this }, disabled: function () { return !o }, lock: function () { return i = a = [], n || t || (o = n = ""), this }, locked: function () { return !!i }, fireWith: function (e, n) { return i || (n = [e, (n = n || []).slice ? n.slice() : n], a.push(n), t || u()), this }, fire: function () { return l.fireWith(this, arguments), this }, fired: function () { return !!r } }; return l }; function I(e) { return e } function W(e) { throw e } function $(e, t, n, r) { var i; try { e && g(i = e.promise) ? i.call(e).done(t).fail(n) : e && g(i = e.then) ? i.call(e, t, n) : t.apply(void 0, [e].slice(r)) } catch (e) { n.apply(void 0, [e]) } } w.extend({ Deferred: function (t) { var n = [["notify", "progress", w.Callbacks("memory"), w.Callbacks("memory"), 2], ["resolve", "done", w.Callbacks("once memory"), w.Callbacks("once memory"), 0, "resolved"], ["reject", "fail", w.Callbacks("once memory"), w.Callbacks("once memory"), 1, "rejected"]], r = "pending", i = { state: function () { return r }, always: function () { return o.done(arguments).fail(arguments), this }, "catch": function (e) { return i.then(null, e) }, pipe: function () { var e = arguments; return w.Deferred(function (t) { w.each(n, function (n, r) { var i = g(e[r[4]]) && e[r[4]]; o[r[1]](function () { var e = i && i.apply(this, arguments); e && g(e.promise) ? e.promise().progress(t.notify).done(t.resolve).fail(t.reject) : t[r[0] + "With"](this, i ? [e] : arguments) }) }), e = null }).promise() }, then: function (t, r, i) { var o = 0; function a(t, n, r, i) { return function () { var s = this, u = arguments, l = function () { var e, l; if (!(t < o)) { if ((e = r.apply(s, u)) === n.promise()) throw new TypeError("Thenable self-resolution"); l = e && ("object" == typeof e || "function" == typeof e) && e.then, g(l) ? i ? l.call(e, a(o, n, I, i), a(o, n, W, i)) : (o++, l.call(e, a(o, n, I, i), a(o, n, W, i), a(o, n, I, n.notifyWith))) : (r !== I && (s = void 0, u = [e]), (i || n.resolveWith)(s, u)) } }, c = i ? l : function () { try { l() } catch (e) { w.Deferred.exceptionHook && w.Deferred.exceptionHook(e, c.stackTrace), t + 1 >= o && (r !== W && (s = void 0, u = [e]), n.rejectWith(s, u)) } }; t ? c() : (w.Deferred.getStackHook && (c.stackTrace = w.Deferred.getStackHook()), e.setTimeout(c)) } } return w.Deferred(function (e) { n[0][3].add(a(0, e, g(i) ? i : I, e.notifyWith)), n[1][3].add(a(0, e, g(t) ? t : I)), n[2][3].add(a(0, e, g(r) ? r : W)) }).promise() }, promise: function (e) { return null != e ? w.extend(e, i) : i } }, o = {}; return w.each(n, function (e, t) { var a = t[2], s = t[5]; i[t[1]] = a.add, s && a.add(function () { r = s }, n[3 - e][2].disable, n[3 - e][3].disable, n[0][2].lock, n[0][3].lock), a.add(t[3].fire), o[t[0]] = function () { return o[t[0] + "With"](this === o ? void 0 : this, arguments), this }, o[t[0] + "With"] = a.fireWith }), i.promise(o), t && t.call(o, o), o }, when: function (e) { var t = arguments.length, n = t, r = Array(n), i = o.call(arguments), a = w.Deferred(), s = function (e) { return function (n) { r[e] = this, i[e] = arguments.length > 1 ? o.call(arguments) : n, --t || a.resolveWith(r, i) } }; if (t <= 1 && ($(e, a.done(s(n)).resolve, a.reject, !t), "pending" === a.state() || g(i[n] && i[n].then))) return a.then(); while (n--) $(i[n], s(n), a.reject); return a.promise() } }); var B = /^(Eval|Internal|Range|Reference|Syntax|Type|URI)Error$/; w.Deferred.exceptionHook = function (t, n) { e.console && e.console.warn && t && B.test(t.name) && e.console.warn("jQuery.Deferred exception: " + t.message, t.stack, n) }, w.readyException = function (t) { e.setTimeout(function () { throw t }) }; var F = w.Deferred(); w.fn.ready = function (e) { return F.then(e)["catch"](function (e) { w.readyException(e) }), this }, w.extend({ isReady: !1, readyWait: 1, ready: function (e) { (!0 === e ? --w.readyWait : w.isReady) || (w.isReady = !0, !0 !== e && --w.readyWait > 0 || F.resolveWith(r, [w])) } }), w.ready.then = F.then; function _() { r.removeEventListener("DOMContentLoaded", _), e.removeEventListener("load", _), w.ready() } "complete" === r.readyState || "loading" !== r.readyState && !r.documentElement.doScroll ? e.setTimeout(w.ready) : (r.addEventListener("DOMContentLoaded", _), e.addEventListener("load", _)); var z = function (e, t, n, r, i, o, a) { var s = 0, u = e.length, l = null == n; if ("object" === x(n)) { i = !0; for (s in n) z(e, t, s, n[s], !0, o, a) } else if (void 0 !== r && (i = !0, g(r) || (a = !0), l && (a ? (t.call(e, r), t = null) : (l = t, t = function (e, t, n) { return l.call(w(e), n) })), t)) for (; s < u; s++)t(e[s], n, a ? r : r.call(e[s], s, t(e[s], n))); return i ? e : l ? t.call(e) : u ? t(e[0], n) : o }, X = /^-ms-/, U = /-([a-z])/g; function V(e, t) { return t.toUpperCase() } function G(e) { return e.replace(X, "ms-").replace(U, V) } var Y = function (e) { return 1 === e.nodeType || 9 === e.nodeType || !+e.nodeType }; function Q() { this.expando = w.expando + Q.uid++ } Q.uid = 1, Q.prototype = { cache: function (e) { var t = e[this.expando]; return t || (t = {}, Y(e) && (e.nodeType ? e[this.expando] = t : Object.defineProperty(e, this.expando, { value: t, configurable: !0 }))), t }, set: function (e, t, n) { var r, i = this.cache(e); if ("string" == typeof t) i[G(t)] = n; else for (r in t) i[G(r)] = t[r]; return i }, get: function (e, t) { return void 0 === t ? this.cache(e) : e[this.expando] && e[this.expando][G(t)] }, access: function (e, t, n) { return void 0 === t || t && "string" == typeof t && void 0 === n ? this.get(e, t) : (this.set(e, t, n), void 0 !== n ? n : t) }, remove: function (e, t) { var n, r = e[this.expando]; if (void 0 !== r) { if (void 0 !== t) { n = (t = Array.isArray(t) ? t.map(G) : (t = G(t)) in r ? [t] : t.match(M) || []).length; while (n--) delete r[t[n]] } (void 0 === t || w.isEmptyObject(r)) && (e.nodeType ? e[this.expando] = void 0 : delete e[this.expando]) } }, hasData: function (e) { var t = e[this.expando]; return void 0 !== t && !w.isEmptyObject(t) } }; var J = new Q, K = new Q, Z = /^(?:\{[\w\W]*\}|\[[\w\W]*\])$/, ee = /[A-Z]/g; function te(e) { return "true" === e || "false" !== e && ("null" === e ? null : e === +e + "" ? +e : Z.test(e) ? JSON.parse(e) : e) } function ne(e, t, n) { var r; if (void 0 === n && 1 === e.nodeType) if (r = "data-" + t.replace(ee, "-$&").toLowerCase(), "string" == typeof (n = e.getAttribute(r))) { try { n = te(n) } catch (e) { } K.set(e, t, n) } else n = void 0; return n } w.extend({ hasData: function (e) { return K.hasData(e) || J.hasData(e) }, data: function (e, t, n) { return K.access(e, t, n) }, removeData: function (e, t) { K.remove(e, t) }, _data: function (e, t, n) { return J.access(e, t, n) }, _removeData: function (e, t) { J.remove(e, t) } }), w.fn.extend({ data: function (e, t) { var n, r, i, o = this[0], a = o && o.attributes; if (void 0 === e) { if (this.length && (i = K.get(o), 1 === o.nodeType && !J.get(o, "hasDataAttrs"))) { n = a.length; while (n--) a[n] && 0 === (r = a[n].name).indexOf("data-") && (r = G(r.slice(5)), ne(o, r, i[r])); J.set(o, "hasDataAttrs", !0) } return i } return "object" == typeof e ? this.each(function () { K.set(this, e) }) : z(this, function (t) { var n; if (o && void 0 === t) { if (void 0 !== (n = K.get(o, e))) return n; if (void 0 !== (n = ne(o, e))) return n } else this.each(function () { K.set(this, e, t) }) }, null, t, arguments.length > 1, null, !0) }, removeData: function (e) { return this.each(function () { K.remove(this, e) }) } }), w.extend({ queue: function (e, t, n) { var r; if (e) return t = (t || "fx") + "queue", r = J.get(e, t), n && (!r || Array.isArray(n) ? r = J.access(e, t, w.makeArray(n)) : r.push(n)), r || [] }, dequeue: function (e, t) { t = t || "fx"; var n = w.queue(e, t), r = n.length, i = n.shift(), o = w._queueHooks(e, t), a = function () { w.dequeue(e, t) }; "inprogress" === i && (i = n.shift(), r--), i && ("fx" === t && n.unshift("inprogress"), delete o.stop, i.call(e, a, o)), !r && o && o.empty.fire() }, _queueHooks: function (e, t) { var n = t + "queueHooks"; return J.get(e, n) || J.access(e, n, { empty: w.Callbacks("once memory").add(function () { J.remove(e, [t + "queue", n]) }) }) } }), w.fn.extend({ queue: function (e, t) { var n = 2; return "string" != typeof e && (t = e, e = "fx", n--), arguments.length < n ? w.queue(this[0], e) : void 0 === t ? this : this.each(function () { var n = w.queue(this, e, t); w._queueHooks(this, e), "fx" === e && "inprogress" !== n[0] && w.dequeue(this, e) }) }, dequeue: function (e) { return this.each(function () { w.dequeue(this, e) }) }, clearQueue: function (e) { return this.queue(e || "fx", []) }, promise: function (e, t) { var n, r = 1, i = w.Deferred(), o = this, a = this.length, s = function () { --r || i.resolveWith(o, [o]) }; "string" != typeof e && (t = e, e = void 0), e = e || "fx"; while (a--) (n = J.get(o[a], e + "queueHooks")) && n.empty && (r++, n.empty.add(s)); return s(), i.promise(t) } }); var re = /[+-]?(?:\d*\.|)\d+(?:[eE][+-]?\d+|)/.source, ie = new RegExp("^(?:([+-])=|)(" + re + ")([a-z%]*)$", "i"), oe = ["Top", "Right", "Bottom", "Left"], ae = function (e, t) { return "none" === (e = t || e).style.display || "" === e.style.display && w.contains(e.ownerDocument, e) && "none" === w.css(e, "display") }, se = function (e, t, n, r) { var i, o, a = {}; for (o in t) a[o] = e.style[o], e.style[o] = t[o]; i = n.apply(e, r || []); for (o in t) e.style[o] = a[o]; return i }; function ue(e, t, n, r) { var i, o, a = 20, s = r ? function () { return r.cur() } : function () { return w.css(e, t, "") }, u = s(), l = n && n[3] || (w.cssNumber[t] ? "" : "px"), c = (w.cssNumber[t] || "px" !== l && +u) && ie.exec(w.css(e, t)); if (c && c[3] !== l) { u /= 2, l = l || c[3], c = +u || 1; while (a--) w.style(e, t, c + l), (1 - o) * (1 - (o = s() / u || .5)) <= 0 && (a = 0), c /= o; c *= 2, w.style(e, t, c + l), n = n || [] } return n && (c = +c || +u || 0, i = n[1] ? c + (n[1] + 1) * n[2] : +n[2], r && (r.unit = l, r.start = c, r.end = i)), i } var le = {}; function ce(e) { var t, n = e.ownerDocument, r = e.nodeName, i = le[r]; return i || (t = n.body.appendChild(n.createElement(r)), i = w.css(t, "display"), t.parentNode.removeChild(t), "none" === i && (i = "block"), le[r] = i, i) } function fe(e, t) { for (var n, r, i = [], o = 0, a = e.length; o < a; o++)(r = e[o]).style && (n = r.style.display, t ? ("none" === n && (i[o] = J.get(r, "display") || null, i[o] || (r.style.display = "")), "" === r.style.display && ae(r) && (i[o] = ce(r))) : "none" !== n && (i[o] = "none", J.set(r, "display", n))); for (o = 0; o < a; o++)null != i[o] && (e[o].style.display = i[o]); return e } w.fn.extend({ show: function () { return fe(this, !0) }, hide: function () { return fe(this) }, toggle: function (e) { return "boolean" == typeof e ? e ? this.show() : this.hide() : this.each(function () { ae(this) ? w(this).show() : w(this).hide() }) } }); var pe = /^(?:checkbox|radio)$/i, de = /<([a-z][^\/\0>\x20\t\r\n\f]+)/i, he = /^$|^module$|\/(?:java|ecma)script/i, ge = { option: [1, "<select multiple='multiple'>", "</select>"], thead: [1, "<table>", "</table>"], col: [2, "<table><colgroup>", "</colgroup></table>"], tr: [2, "<table><tbody>", "</tbody></table>"], td: [3, "<table><tbody><tr>", "</tr></tbody></table>"], _default: [0, "", ""] }; ge.optgroup = ge.option, ge.tbody = ge.tfoot = ge.colgroup = ge.caption = ge.thead, ge.th = ge.td; function ye(e, t) { var n; return n = "undefined" != typeof e.getElementsByTagName ? e.getElementsByTagName(t || "*") : "undefined" != typeof e.querySelectorAll ? e.querySelectorAll(t || "*") : [], void 0 === t || t && N(e, t) ? w.merge([e], n) : n } function ve(e, t) { for (var n = 0, r = e.length; n < r; n++)J.set(e[n], "globalEval", !t || J.get(t[n], "globalEval")) } var me = /<|&#?\w+;/; function xe(e, t, n, r, i) { for (var o, a, s, u, l, c, f = t.createDocumentFragment(), p = [], d = 0, h = e.length; d < h; d++)if ((o = e[d]) || 0 === o) if ("object" === x(o)) w.merge(p, o.nodeType ? [o] : o); else if (me.test(o)) { a = a || f.appendChild(t.createElement("div")), s = (de.exec(o) || ["", ""])[1].toLowerCase(), u = ge[s] || ge._default, a.innerHTML = u[1] + w.htmlPrefilter(o) + u[2], c = u[0]; while (c--) a = a.lastChild; w.merge(p, a.childNodes), (a = f.firstChild).textContent = "" } else p.push(t.createTextNode(o)); f.textContent = "", d = 0; while (o = p[d++]) if (r && w.inArray(o, r) > -1) i && i.push(o); else if (l = w.contains(o.ownerDocument, o), a = ye(f.appendChild(o), "script"), l && ve(a), n) { c = 0; while (o = a[c++]) he.test(o.type || "") && n.push(o) } return f } !function () { var e = r.createDocumentFragment().appendChild(r.createElement("div")), t = r.createElement("input"); t.setAttribute("type", "radio"), t.setAttribute("checked", "checked"), t.setAttribute("name", "t"), e.appendChild(t), h.checkClone = e.cloneNode(!0).cloneNode(!0).lastChild.checked, e.innerHTML = "<textarea>x</textarea>", h.noCloneChecked = !!e.cloneNode(!0).lastChild.defaultValue }(); var be = r.documentElement, we = /^key/, Te = /^(?:mouse|pointer|contextmenu|drag|drop)|click/, Ce = /^([^.]*)(?:\.(.+)|)/; function Ee() { return !0 } function ke() { return !1 } function Se() { try { return r.activeElement } catch (e) { } } function De(e, t, n, r, i, o) { var a, s; if ("object" == typeof t) { "string" != typeof n && (r = r || n, n = void 0); for (s in t) De(e, s, n, r, t[s], o); return e } if (null == r && null == i ? (i = n, r = n = void 0) : null == i && ("string" == typeof n ? (i = r, r = void 0) : (i = r, r = n, n = void 0)), !1 === i) i = ke; else if (!i) return e; return 1 === o && (a = i, (i = function (e) { return w().off(e), a.apply(this, arguments) }).guid = a.guid || (a.guid = w.guid++)), e.each(function () { w.event.add(this, t, i, r, n) }) } w.event = { global: {}, add: function (e, t, n, r, i) { var o, a, s, u, l, c, f, p, d, h, g, y = J.get(e); if (y) { n.handler && (n = (o = n).handler, i = o.selector), i && w.find.matchesSelector(be, i), n.guid || (n.guid = w.guid++), (u = y.events) || (u = y.events = {}), (a = y.handle) || (a = y.handle = function (t) { return "undefined" != typeof w && w.event.triggered !== t.type ? w.event.dispatch.apply(e, arguments) : void 0 }), l = (t = (t || "").match(M) || [""]).length; while (l--) d = g = (s = Ce.exec(t[l]) || [])[1], h = (s[2] || "").split(".").sort(), d && (f = w.event.special[d] || {}, d = (i ? f.delegateType : f.bindType) || d, f = w.event.special[d] || {}, c = w.extend({ type: d, origType: g, data: r, handler: n, guid: n.guid, selector: i, needsContext: i && w.expr.match.needsContext.test(i), namespace: h.join(".") }, o), (p = u[d]) || ((p = u[d] = []).delegateCount = 0, f.setup && !1 !== f.setup.call(e, r, h, a) || e.addEventListener && e.addEventListener(d, a)), f.add && (f.add.call(e, c), c.handler.guid || (c.handler.guid = n.guid)), i ? p.splice(p.delegateCount++, 0, c) : p.push(c), w.event.global[d] = !0) } }, remove: function (e, t, n, r, i) { var o, a, s, u, l, c, f, p, d, h, g, y = J.hasData(e) && J.get(e); if (y && (u = y.events)) { l = (t = (t || "").match(M) || [""]).length; while (l--) if (s = Ce.exec(t[l]) || [], d = g = s[1], h = (s[2] || "").split(".").sort(), d) { f = w.event.special[d] || {}, p = u[d = (r ? f.delegateType : f.bindType) || d] || [], s = s[2] && new RegExp("(^|\\.)" + h.join("\\.(?:.*\\.|)") + "(\\.|$)"), a = o = p.length; while (o--) c = p[o], !i && g !== c.origType || n && n.guid !== c.guid || s && !s.test(c.namespace) || r && r !== c.selector && ("**" !== r || !c.selector) || (p.splice(o, 1), c.selector && p.delegateCount--, f.remove && f.remove.call(e, c)); a && !p.length && (f.teardown && !1 !== f.teardown.call(e, h, y.handle) || w.removeEvent(e, d, y.handle), delete u[d]) } else for (d in u) w.event.remove(e, d + t[l], n, r, !0); w.isEmptyObject(u) && J.remove(e, "handle events") } }, dispatch: function (e) { var t = w.event.fix(e), n, r, i, o, a, s, u = new Array(arguments.length), l = (J.get(this, "events") || {})[t.type] || [], c = w.event.special[t.type] || {}; for (u[0] = t, n = 1; n < arguments.length; n++)u[n] = arguments[n]; if (t.delegateTarget = this, !c.preDispatch || !1 !== c.preDispatch.call(this, t)) { s = w.event.handlers.call(this, t, l), n = 0; while ((o = s[n++]) && !t.isPropagationStopped()) { t.currentTarget = o.elem, r = 0; while ((a = o.handlers[r++]) && !t.isImmediatePropagationStopped()) t.rnamespace && !t.rnamespace.test(a.namespace) || (t.handleObj = a, t.data = a.data, void 0 !== (i = ((w.event.special[a.origType] || {}).handle || a.handler).apply(o.elem, u)) && !1 === (t.result = i) && (t.preventDefault(), t.stopPropagation())) } return c.postDispatch && c.postDispatch.call(this, t), t.result } }, handlers: function (e, t) { var n, r, i, o, a, s = [], u = t.delegateCount, l = e.target; if (u && l.nodeType && !("click" === e.type && e.button >= 1)) for (; l !== this; l = l.parentNode || this)if (1 === l.nodeType && ("click" !== e.type || !0 !== l.disabled)) { for (o = [], a = {}, n = 0; n < u; n++)void 0 === a[i = (r = t[n]).selector + " "] && (a[i] = r.needsContext ? w(i, this).index(l) > -1 : w.find(i, this, null, [l]).length), a[i] && o.push(r); o.length && s.push({ elem: l, handlers: o }) } return l = this, u < t.length && s.push({ elem: l, handlers: t.slice(u) }), s }, addProp: function (e, t) { Object.defineProperty(w.Event.prototype, e, { enumerable: !0, configurable: !0, get: g(t) ? function () { if (this.originalEvent) return t(this.originalEvent) } : function () { if (this.originalEvent) return this.originalEvent[e] }, set: function (t) { Object.defineProperty(this, e, { enumerable: !0, configurable: !0, writable: !0, value: t }) } }) }, fix: function (e) { return e[w.expando] ? e : new w.Event(e) }, special: { load: { noBubble: !0 }, focus: { trigger: function () { if (this !== Se() && this.focus) return this.focus(), !1 }, delegateType: "focusin" }, blur: { trigger: function () { if (this === Se() && this.blur) return this.blur(), !1 }, delegateType: "focusout" }, click: { trigger: function () { if ("checkbox" === this.type && this.click && N(this, "input")) return this.click(), !1 }, _default: function (e) { return N(e.target, "a") } }, beforeunload: { postDispatch: function (e) { void 0 !== e.result && e.originalEvent && (e.originalEvent.returnValue = e.result) } } } }, w.removeEvent = function (e, t, n) { e.removeEventListener && e.removeEventListener(t, n) }, w.Event = function (e, t) { if (!(this instanceof w.Event)) return new w.Event(e, t); e && e.type ? (this.originalEvent = e, this.type = e.type, this.isDefaultPrevented = e.defaultPrevented || void 0 === e.defaultPrevented && !1 === e.returnValue ? Ee : ke, this.target = e.target && 3 === e.target.nodeType ? e.target.parentNode : e.target, this.currentTarget = e.currentTarget, this.relatedTarget = e.relatedTarget) : this.type = e, t && w.extend(this, t), this.timeStamp = e && e.timeStamp || Date.now(), this[w.expando] = !0 }, w.Event.prototype = { constructor: w.Event, isDefaultPrevented: ke, isPropagationStopped: ke, isImmediatePropagationStopped: ke, isSimulated: !1, preventDefault: function () { var e = this.originalEvent; this.isDefaultPrevented = Ee, e && !this.isSimulated && e.preventDefault() }, stopPropagation: function () { var e = this.originalEvent; this.isPropagationStopped = Ee, e && !this.isSimulated && e.stopPropagation() }, stopImmediatePropagation: function () { var e = this.originalEvent; this.isImmediatePropagationStopped = Ee, e && !this.isSimulated && e.stopImmediatePropagation(), this.stopPropagation() } }, w.each({ altKey: !0, bubbles: !0, cancelable: !0, changedTouches: !0, ctrlKey: !0, detail: !0, eventPhase: !0, metaKey: !0, pageX: !0, pageY: !0, shiftKey: !0, view: !0, "char": !0, charCode: !0, key: !0, keyCode: !0, button: !0, buttons: !0, clientX: !0, clientY: !0, offsetX: !0, offsetY: !0, pointerId: !0, pointerType: !0, screenX: !0, screenY: !0, targetTouches: !0, toElement: !0, touches: !0, which: function (e) { var t = e.button; return null == e.which && we.test(e.type) ? null != e.charCode ? e.charCode : e.keyCode : !e.which && void 0 !== t && Te.test(e.type) ? 1 & t ? 1 : 2 & t ? 3 : 4 & t ? 2 : 0 : e.which } }, w.event.addProp), w.each({ mouseenter: "mouseover", mouseleave: "mouseout", pointerenter: "pointerover", pointerleave: "pointerout" }, function (e, t) { w.event.special[e] = { delegateType: t, bindType: t, handle: function (e) { var n, r = this, i = e.relatedTarget, o = e.handleObj; return i && (i === r || w.contains(r, i)) || (e.type = o.origType, n = o.handler.apply(this, arguments), e.type = t), n } } }), w.fn.extend({ on: function (e, t, n, r) { return De(this, e, t, n, r) }, one: function (e, t, n, r) { return De(this, e, t, n, r, 1) }, off: function (e, t, n) { var r, i; if (e && e.preventDefault && e.handleObj) return r = e.handleObj, w(e.delegateTarget).off(r.namespace ? r.origType + "." + r.namespace : r.origType, r.selector, r.handler), this; if ("object" == typeof e) { for (i in e) this.off(i, t, e[i]); return this } return !1 !== t && "function" != typeof t || (n = t, t = void 0), !1 === n && (n = ke), this.each(function () { w.event.remove(this, e, n, t) }) } }); var Ne = /<(?!area|br|col|embed|hr|img|input|link|meta|param)(([a-z][^\/\0>\x20\t\r\n\f]*)[^>]*)\/>/gi, Ae = /<script|<style|<link/i, je = /checked\s*(?:[^=]|=\s*.checked.)/i, qe = /^\s*<!(?:\[CDATA\[|--)|(?:\]\]|--)>\s*$/g; function Le(e, t) { return N(e, "table") && N(11 !== t.nodeType ? t : t.firstChild, "tr") ? w(e).children("tbody")[0] || e : e } function He(e) { return e.type = (null !== e.getAttribute("type")) + "/" + e.type, e } function Oe(e) { return "true/" === (e.type || "").slice(0, 5) ? e.type = e.type.slice(5) : e.removeAttribute("type"), e } function Pe(e, t) { var n, r, i, o, a, s, u, l; if (1 === t.nodeType) { if (J.hasData(e) && (o = J.access(e), a = J.set(t, o), l = o.events)) { delete a.handle, a.events = {}; for (i in l) for (n = 0, r = l[i].length; n < r; n++)w.event.add(t, i, l[i][n]) } K.hasData(e) && (s = K.access(e), u = w.extend({}, s), K.set(t, u)) } } function Me(e, t) { var n = t.nodeName.toLowerCase(); "input" === n && pe.test(e.type) ? t.checked = e.checked : "input" !== n && "textarea" !== n || (t.defaultValue = e.defaultValue) } function Re(e, t, n, r) { t = a.apply([], t); var i, o, s, u, l, c, f = 0, p = e.length, d = p - 1, y = t[0], v = g(y); if (v || p > 1 && "string" == typeof y && !h.checkClone && je.test(y)) return e.each(function (i) { var o = e.eq(i); v && (t[0] = y.call(this, i, o.html())), Re(o, t, n, r) }); if (p && (i = xe(t, e[0].ownerDocument, !1, e, r), o = i.firstChild, 1 === i.childNodes.length && (i = o), o || r)) { for (u = (s = w.map(ye(i, "script"), He)).length; f < p; f++)l = i, f !== d && (l = w.clone(l, !0, !0), u && w.merge(s, ye(l, "script"))), n.call(e[f], l, f); if (u) for (c = s[s.length - 1].ownerDocument, w.map(s, Oe), f = 0; f < u; f++)l = s[f], he.test(l.type || "") && !J.access(l, "globalEval") && w.contains(c, l) && (l.src && "module" !== (l.type || "").toLowerCase() ? w._evalUrl && w._evalUrl(l.src) : m(l.textContent.replace(qe, ""), c, l)) } return e } function Ie(e, t, n) { for (var r, i = t ? w.filter(t, e) : e, o = 0; null != (r = i[o]); o++)n || 1 !== r.nodeType || w.cleanData(ye(r)), r.parentNode && (n && w.contains(r.ownerDocument, r) && ve(ye(r, "script")), r.parentNode.removeChild(r)); return e } w.extend({ htmlPrefilter: function (e) { return e.replace(Ne, "<$1></$2>") }, clone: function (e, t, n) { var r, i, o, a, s = e.cloneNode(!0), u = w.contains(e.ownerDocument, e); if (!(h.noCloneChecked || 1 !== e.nodeType && 11 !== e.nodeType || w.isXMLDoc(e))) for (a = ye(s), r = 0, i = (o = ye(e)).length; r < i; r++)Me(o[r], a[r]); if (t) if (n) for (o = o || ye(e), a = a || ye(s), r = 0, i = o.length; r < i; r++)Pe(o[r], a[r]); else Pe(e, s); return (a = ye(s, "script")).length > 0 && ve(a, !u && ye(e, "script")), s }, cleanData: function (e) { for (var t, n, r, i = w.event.special, o = 0; void 0 !== (n = e[o]); o++)if (Y(n)) { if (t = n[J.expando]) { if (t.events) for (r in t.events) i[r] ? w.event.remove(n, r) : w.removeEvent(n, r, t.handle); n[J.expando] = void 0 } n[K.expando] && (n[K.expando] = void 0) } } }), w.fn.extend({ detach: function (e) { return Ie(this, e, !0) }, remove: function (e) { return Ie(this, e) }, text: function (e) { return z(this, function (e) { return void 0 === e ? w.text(this) : this.empty().each(function () { 1 !== this.nodeType && 11 !== this.nodeType && 9 !== this.nodeType || (this.textContent = e) }) }, null, e, arguments.length) }, append: function () { return Re(this, arguments, function (e) { 1 !== this.nodeType && 11 !== this.nodeType && 9 !== this.nodeType || Le(this, e).appendChild(e) }) }, prepend: function () { return Re(this, arguments, function (e) { if (1 === this.nodeType || 11 === this.nodeType || 9 === this.nodeType) { var t = Le(this, e); t.insertBefore(e, t.firstChild) } }) }, before: function () { return Re(this, arguments, function (e) { this.parentNode && this.parentNode.insertBefore(e, this) }) }, after: function () { return Re(this, arguments, function (e) { this.parentNode && this.parentNode.insertBefore(e, this.nextSibling) }) }, empty: function () { for (var e, t = 0; null != (e = this[t]); t++)1 === e.nodeType && (w.cleanData(ye(e, !1)), e.textContent = ""); return this }, clone: function (e, t) { return e = null != e && e, t = null == t ? e : t, this.map(function () { return w.clone(this, e, t) }) }, html: function (e) { return z(this, function (e) { var t = this[0] || {}, n = 0, r = this.length; if (void 0 === e && 1 === t.nodeType) return t.innerHTML; if ("string" == typeof e && !Ae.test(e) && !ge[(de.exec(e) || ["", ""])[1].toLowerCase()]) { e = w.htmlPrefilter(e); try { for (; n < r; n++)1 === (t = this[n] || {}).nodeType && (w.cleanData(ye(t, !1)), t.innerHTML = e); t = 0 } catch (e) { } } t && this.empty().append(e) }, null, e, arguments.length) }, replaceWith: function () { var e = []; return Re(this, arguments, function (t) { var n = this.parentNode; w.inArray(this, e) < 0 && (w.cleanData(ye(this)), n && n.replaceChild(t, this)) }, e) } }), w.each({ appendTo: "append", prependTo: "prepend", insertBefore: "before", insertAfter: "after", replaceAll: "replaceWith" }, function (e, t) { w.fn[e] = function (e) { for (var n, r = [], i = w(e), o = i.length - 1, a = 0; a <= o; a++)n = a === o ? this : this.clone(!0), w(i[a])[t](n), s.apply(r, n.get()); return this.pushStack(r) } }); var We = new RegExp("^(" + re + ")(?!px)[a-z%]+$", "i"), $e = function (t) { var n = t.ownerDocument.defaultView; return n && n.opener || (n = e), n.getComputedStyle(t) }, Be = new RegExp(oe.join("|"), "i"); !function () { function t() { if (c) { l.style.cssText = "position:absolute;left:-11111px;width:60px;margin-top:1px;padding:0;border:0", c.style.cssText = "position:relative;display:block;box-sizing:border-box;overflow:scroll;margin:auto;border:1px;padding:1px;width:60%;top:1%", be.appendChild(l).appendChild(c); var t = e.getComputedStyle(c); i = "1%" !== t.top, u = 12 === n(t.marginLeft), c.style.right = "60%", s = 36 === n(t.right), o = 36 === n(t.width), c.style.position = "absolute", a = 36 === c.offsetWidth || "absolute", be.removeChild(l), c = null } } function n(e) { return Math.round(parseFloat(e)) } var i, o, a, s, u, l = r.createElement("div"), c = r.createElement("div"); c.style && (c.style.backgroundClip = "content-box", c.cloneNode(!0).style.backgroundClip = "", h.clearCloneStyle = "content-box" === c.style.backgroundClip, w.extend(h, { boxSizingReliable: function () { return t(), o }, pixelBoxStyles: function () { return t(), s }, pixelPosition: function () { return t(), i }, reliableMarginLeft: function () { return t(), u }, scrollboxSize: function () { return t(), a } })) }(); function Fe(e, t, n) { var r, i, o, a, s = e.style; return (n = n || $e(e)) && ("" !== (a = n.getPropertyValue(t) || n[t]) || w.contains(e.ownerDocument, e) || (a = w.style(e, t)), !h.pixelBoxStyles() && We.test(a) && Be.test(t) && (r = s.width, i = s.minWidth, o = s.maxWidth, s.minWidth = s.maxWidth = s.width = a, a = n.width, s.width = r, s.minWidth = i, s.maxWidth = o)), void 0 !== a ? a + "" : a } function _e(e, t) { return { get: function () { if (!e()) return (this.get = t).apply(this, arguments); delete this.get } } } var ze = /^(none|table(?!-c[ea]).+)/, Xe = /^--/, Ue = { position: "absolute", visibility: "hidden", display: "block" }, Ve = { letterSpacing: "0", fontWeight: "400" }, Ge = ["Webkit", "Moz", "ms"], Ye = r.createElement("div").style; function Qe(e) { if (e in Ye) return e; var t = e[0].toUpperCase() + e.slice(1), n = Ge.length; while (n--) if ((e = Ge[n] + t) in Ye) return e } function Je(e) { var t = w.cssProps[e]; return t || (t = w.cssProps[e] = Qe(e) || e), t } function Ke(e, t, n) { var r = ie.exec(t); return r ? Math.max(0, r[2] - (n || 0)) + (r[3] || "px") : t } function Ze(e, t, n, r, i, o) { var a = "width" === t ? 1 : 0, s = 0, u = 0; if (n === (r ? "border" : "content")) return 0; for (; a < 4; a += 2)"margin" === n && (u += w.css(e, n + oe[a], !0, i)), r ? ("content" === n && (u -= w.css(e, "padding" + oe[a], !0, i)), "margin" !== n && (u -= w.css(e, "border" + oe[a] + "Width", !0, i))) : (u += w.css(e, "padding" + oe[a], !0, i), "padding" !== n ? u += w.css(e, "border" + oe[a] + "Width", !0, i) : s += w.css(e, "border" + oe[a] + "Width", !0, i)); return !r && o >= 0 && (u += Math.max(0, Math.ceil(e["offset" + t[0].toUpperCase() + t.slice(1)] - o - u - s - .5))), u } function et(e, t, n) { var r = $e(e), i = Fe(e, t, r), o = "border-box" === w.css(e, "boxSizing", !1, r), a = o; if (We.test(i)) { if (!n) return i; i = "auto" } return a = a && (h.boxSizingReliable() || i === e.style[t]), ("auto" === i || !parseFloat(i) && "inline" === w.css(e, "display", !1, r)) && (i = e["offset" + t[0].toUpperCase() + t.slice(1)], a = !0), (i = parseFloat(i) || 0) + Ze(e, t, n || (o ? "border" : "content"), a, r, i) + "px" } w.extend({ cssHooks: { opacity: { get: function (e, t) { if (t) { var n = Fe(e, "opacity"); return "" === n ? "1" : n } } } }, cssNumber: { animationIterationCount: !0, columnCount: !0, fillOpacity: !0, flexGrow: !0, flexShrink: !0, fontWeight: !0, lineHeight: !0, opacity: !0, order: !0, orphans: !0, widows: !0, zIndex: !0, zoom: !0 }, cssProps: {}, style: function (e, t, n, r) { if (e && 3 !== e.nodeType && 8 !== e.nodeType && e.style) { var i, o, a, s = G(t), u = Xe.test(t), l = e.style; if (u || (t = Je(s)), a = w.cssHooks[t] || w.cssHooks[s], void 0 === n) return a && "get" in a && void 0 !== (i = a.get(e, !1, r)) ? i : l[t]; "string" == (o = typeof n) && (i = ie.exec(n)) && i[1] && (n = ue(e, t, i), o = "number"), null != n && n === n && ("number" === o && (n += i && i[3] || (w.cssNumber[s] ? "" : "px")), h.clearCloneStyle || "" !== n || 0 !== t.indexOf("background") || (l[t] = "inherit"), a && "set" in a && void 0 === (n = a.set(e, n, r)) || (u ? l.setProperty(t, n) : l[t] = n)) } }, css: function (e, t, n, r) { var i, o, a, s = G(t); return Xe.test(t) || (t = Je(s)), (a = w.cssHooks[t] || w.cssHooks[s]) && "get" in a && (i = a.get(e, !0, n)), void 0 === i && (i = Fe(e, t, r)), "normal" === i && t in Ve && (i = Ve[t]), "" === n || n ? (o = parseFloat(i), !0 === n || isFinite(o) ? o || 0 : i) : i } }), w.each(["height", "width"], function (e, t) { w.cssHooks[t] = { get: function (e, n, r) { if (n) return !ze.test(w.css(e, "display")) || e.getClientRects().length && e.getBoundingClientRect().width ? et(e, t, r) : se(e, Ue, function () { return et(e, t, r) }) }, set: function (e, n, r) { var i, o = $e(e), a = "border-box" === w.css(e, "boxSizing", !1, o), s = r && Ze(e, t, r, a, o); return a && h.scrollboxSize() === o.position && (s -= Math.ceil(e["offset" + t[0].toUpperCase() + t.slice(1)] - parseFloat(o[t]) - Ze(e, t, "border", !1, o) - .5)), s && (i = ie.exec(n)) && "px" !== (i[3] || "px") && (e.style[t] = n, n = w.css(e, t)), Ke(e, n, s) } } }), w.cssHooks.marginLeft = _e(h.reliableMarginLeft, function (e, t) { if (t) return (parseFloat(Fe(e, "marginLeft")) || e.getBoundingClientRect().left - se(e, { marginLeft: 0 }, function () { return e.getBoundingClientRect().left })) + "px" }), w.each({ margin: "", padding: "", border: "Width" }, function (e, t) { w.cssHooks[e + t] = { expand: function (n) { for (var r = 0, i = {}, o = "string" == typeof n ? n.split(" ") : [n]; r < 4; r++)i[e + oe[r] + t] = o[r] || o[r - 2] || o[0]; return i } }, "margin" !== e && (w.cssHooks[e + t].set = Ke) }), w.fn.extend({ css: function (e, t) { return z(this, function (e, t, n) { var r, i, o = {}, a = 0; if (Array.isArray(t)) { for (r = $e(e), i = t.length; a < i; a++)o[t[a]] = w.css(e, t[a], !1, r); return o } return void 0 !== n ? w.style(e, t, n) : w.css(e, t) }, e, t, arguments.length > 1) } }); function tt(e, t, n, r, i) { return new tt.prototype.init(e, t, n, r, i) } w.Tween = tt, tt.prototype = { constructor: tt, init: function (e, t, n, r, i, o) { this.elem = e, this.prop = n, this.easing = i || w.easing._default, this.options = t, this.start = this.now = this.cur(), this.end = r, this.unit = o || (w.cssNumber[n] ? "" : "px") }, cur: function () { var e = tt.propHooks[this.prop]; return e && e.get ? e.get(this) : tt.propHooks._default.get(this) }, run: function (e) { var t, n = tt.propHooks[this.prop]; return this.options.duration ? this.pos = t = w.easing[this.easing](e, this.options.duration * e, 0, 1, this.options.duration) : this.pos = t = e, this.now = (this.end - this.start) * t + this.start, this.options.step && this.options.step.call(this.elem, this.now, this), n && n.set ? n.set(this) : tt.propHooks._default.set(this), this } }, tt.prototype.init.prototype = tt.prototype, tt.propHooks = { _default: { get: function (e) { var t; return 1 !== e.elem.nodeType || null != e.elem[e.prop] && null == e.elem.style[e.prop] ? e.elem[e.prop] : (t = w.css(e.elem, e.prop, "")) && "auto" !== t ? t : 0 }, set: function (e) { w.fx.step[e.prop] ? w.fx.step[e.prop](e) : 1 !== e.elem.nodeType || null == e.elem.style[w.cssProps[e.prop]] && !w.cssHooks[e.prop] ? e.elem[e.prop] = e.now : w.style(e.elem, e.prop, e.now + e.unit) } } }, tt.propHooks.scrollTop = tt.propHooks.scrollLeft = { set: function (e) { e.elem.nodeType && e.elem.parentNode && (e.elem[e.prop] = e.now) } }, w.easing = { linear: function (e) { return e }, swing: function (e) { return .5 - Math.cos(e * Math.PI) / 2 }, _default: "swing" }, w.fx = tt.prototype.init, w.fx.step = {}; var nt, rt, it = /^(?:toggle|show|hide)$/, ot = /queueHooks$/; function at() { rt && (!1 === r.hidden && e.requestAnimationFrame ? e.requestAnimationFrame(at) : e.setTimeout(at, w.fx.interval), w.fx.tick()) } function st() { return e.setTimeout(function () { nt = void 0 }), nt = Date.now() } function ut(e, t) { var n, r = 0, i = { height: e }; for (t = t ? 1 : 0; r < 4; r += 2 - t)i["margin" + (n = oe[r])] = i["padding" + n] = e; return t && (i.opacity = i.width = e), i } function lt(e, t, n) { for (var r, i = (pt.tweeners[t] || []).concat(pt.tweeners["*"]), o = 0, a = i.length; o < a; o++)if (r = i[o].call(n, t, e)) return r } function ct(e, t, n) { var r, i, o, a, s, u, l, c, f = "width" in t || "height" in t, p = this, d = {}, h = e.style, g = e.nodeType && ae(e), y = J.get(e, "fxshow"); n.queue || (null == (a = w._queueHooks(e, "fx")).unqueued && (a.unqueued = 0, s = a.empty.fire, a.empty.fire = function () { a.unqueued || s() }), a.unqueued++, p.always(function () { p.always(function () { a.unqueued--, w.queue(e, "fx").length || a.empty.fire() }) })); for (r in t) if (i = t[r], it.test(i)) { if (delete t[r], o = o || "toggle" === i, i === (g ? "hide" : "show")) { if ("show" !== i || !y || void 0 === y[r]) continue; g = !0 } d[r] = y && y[r] || w.style(e, r) } if ((u = !w.isEmptyObject(t)) || !w.isEmptyObject(d)) { f && 1 === e.nodeType && (n.overflow = [h.overflow, h.overflowX, h.overflowY], null == (l = y && y.display) && (l = J.get(e, "display")), "none" === (c = w.css(e, "display")) && (l ? c = l : (fe([e], !0), l = e.style.display || l, c = w.css(e, "display"), fe([e]))), ("inline" === c || "inline-block" === c && null != l) && "none" === w.css(e, "float") && (u || (p.done(function () { h.display = l }), null == l && (c = h.display, l = "none" === c ? "" : c)), h.display = "inline-block")), n.overflow && (h.overflow = "hidden", p.always(function () { h.overflow = n.overflow[0], h.overflowX = n.overflow[1], h.overflowY = n.overflow[2] })), u = !1; for (r in d) u || (y ? "hidden" in y && (g = y.hidden) : y = J.access(e, "fxshow", { display: l }), o && (y.hidden = !g), g && fe([e], !0), p.done(function () { g || fe([e]), J.remove(e, "fxshow"); for (r in d) w.style(e, r, d[r]) })), u = lt(g ? y[r] : 0, r, p), r in y || (y[r] = u.start, g && (u.end = u.start, u.start = 0)) } } function ft(e, t) { var n, r, i, o, a; for (n in e) if (r = G(n), i = t[r], o = e[n], Array.isArray(o) && (i = o[1], o = e[n] = o[0]), n !== r && (e[r] = o, delete e[n]), (a = w.cssHooks[r]) && "expand" in a) { o = a.expand(o), delete e[r]; for (n in o) n in e || (e[n] = o[n], t[n] = i) } else t[r] = i } function pt(e, t, n) { var r, i, o = 0, a = pt.prefilters.length, s = w.Deferred().always(function () { delete u.elem }), u = function () { if (i) return !1; for (var t = nt || st(), n = Math.max(0, l.startTime + l.duration - t), r = 1 - (n / l.duration || 0), o = 0, a = l.tweens.length; o < a; o++)l.tweens[o].run(r); return s.notifyWith(e, [l, r, n]), r < 1 && a ? n : (a || s.notifyWith(e, [l, 1, 0]), s.resolveWith(e, [l]), !1) }, l = s.promise({ elem: e, props: w.extend({}, t), opts: w.extend(!0, { specialEasing: {}, easing: w.easing._default }, n), originalProperties: t, originalOptions: n, startTime: nt || st(), duration: n.duration, tweens: [], createTween: function (t, n) { var r = w.Tween(e, l.opts, t, n, l.opts.specialEasing[t] || l.opts.easing); return l.tweens.push(r), r }, stop: function (t) { var n = 0, r = t ? l.tweens.length : 0; if (i) return this; for (i = !0; n < r; n++)l.tweens[n].run(1); return t ? (s.notifyWith(e, [l, 1, 0]), s.resolveWith(e, [l, t])) : s.rejectWith(e, [l, t]), this } }), c = l.props; for (ft(c, l.opts.specialEasing); o < a; o++)if (r = pt.prefilters[o].call(l, e, c, l.opts)) return g(r.stop) && (w._queueHooks(l.elem, l.opts.queue).stop = r.stop.bind(r)), r; return w.map(c, lt, l), g(l.opts.start) && l.opts.start.call(e, l), l.progress(l.opts.progress).done(l.opts.done, l.opts.complete).fail(l.opts.fail).always(l.opts.always), w.fx.timer(w.extend(u, { elem: e, anim: l, queue: l.opts.queue })), l } w.Animation = w.extend(pt, { tweeners: { "*": [function (e, t) { var n = this.createTween(e, t); return ue(n.elem, e, ie.exec(t), n), n }] }, tweener: function (e, t) { g(e) ? (t = e, e = ["*"]) : e = e.match(M); for (var n, r = 0, i = e.length; r < i; r++)n = e[r], pt.tweeners[n] = pt.tweeners[n] || [], pt.tweeners[n].unshift(t) }, prefilters: [ct], prefilter: function (e, t) { t ? pt.prefilters.unshift(e) : pt.prefilters.push(e) } }), w.speed = function (e, t, n) { var r = e && "object" == typeof e ? w.extend({}, e) : { complete: n || !n && t || g(e) && e, duration: e, easing: n && t || t && !g(t) && t }; return w.fx.off ? r.duration = 0 : "number" != typeof r.duration && (r.duration in w.fx.speeds ? r.duration = w.fx.speeds[r.duration] : r.duration = w.fx.speeds._default), null != r.queue && !0 !== r.queue || (r.queue = "fx"), r.old = r.complete, r.complete = function () { g(r.old) && r.old.call(this), r.queue && w.dequeue(this, r.queue) }, r }, w.fn.extend({ fadeTo: function (e, t, n, r) { return this.filter(ae).css("opacity", 0).show().end().animate({ opacity: t }, e, n, r) }, animate: function (e, t, n, r) { var i = w.isEmptyObject(e), o = w.speed(t, n, r), a = function () { var t = pt(this, w.extend({}, e), o); (i || J.get(this, "finish")) && t.stop(!0) }; return a.finish = a, i || !1 === o.queue ? this.each(a) : this.queue(o.queue, a) }, stop: function (e, t, n) { var r = function (e) { var t = e.stop; delete e.stop, t(n) }; return "string" != typeof e && (n = t, t = e, e = void 0), t && !1 !== e && this.queue(e || "fx", []), this.each(function () { var t = !0, i = null != e && e + "queueHooks", o = w.timers, a = J.get(this); if (i) a[i] && a[i].stop && r(a[i]); else for (i in a) a[i] && a[i].stop && ot.test(i) && r(a[i]); for (i = o.length; i--;)o[i].elem !== this || null != e && o[i].queue !== e || (o[i].anim.stop(n), t = !1, o.splice(i, 1)); !t && n || w.dequeue(this, e) }) }, finish: function (e) { return !1 !== e && (e = e || "fx"), this.each(function () { var t, n = J.get(this), r = n[e + "queue"], i = n[e + "queueHooks"], o = w.timers, a = r ? r.length : 0; for (n.finish = !0, w.queue(this, e, []), i && i.stop && i.stop.call(this, !0), t = o.length; t--;)o[t].elem === this && o[t].queue === e && (o[t].anim.stop(!0), o.splice(t, 1)); for (t = 0; t < a; t++)r[t] && r[t].finish && r[t].finish.call(this); delete n.finish }) } }), w.each(["toggle", "show", "hide"], function (e, t) { var n = w.fn[t]; w.fn[t] = function (e, r, i) { return null == e || "boolean" == typeof e ? n.apply(this, arguments) : this.animate(ut(t, !0), e, r, i) } }), w.each({ slideDown: ut("show"), slideUp: ut("hide"), slideToggle: ut("toggle"), fadeIn: { opacity: "show" }, fadeOut: { opacity: "hide" }, fadeToggle: { opacity: "toggle" } }, function (e, t) { w.fn[e] = function (e, n, r) { return this.animate(t, e, n, r) } }), w.timers = [], w.fx.tick = function () { var e, t = 0, n = w.timers; for (nt = Date.now(); t < n.length; t++)(e = n[t])() || n[t] !== e || n.splice(t--, 1); n.length || w.fx.stop(), nt = void 0 }, w.fx.timer = function (e) { w.timers.push(e), w.fx.start() }, w.fx.interval = 13, w.fx.start = function () { rt || (rt = !0, at()) }, w.fx.stop = function () { rt = null }, w.fx.speeds = { slow: 600, fast: 200, _default: 400 }, w.fn.delay = function (t, n) { return t = w.fx ? w.fx.speeds[t] || t : t, n = n || "fx", this.queue(n, function (n, r) { var i = e.setTimeout(n, t); r.stop = function () { e.clearTimeout(i) } }) }, function () { var e = r.createElement("input"), t = r.createElement("select").appendChild(r.createElement("option")); e.type = "checkbox", h.checkOn = "" !== e.value, h.optSelected = t.selected, (e = r.createElement("input")).value = "t", e.type = "radio", h.radioValue = "t" === e.value }(); var dt, ht = w.expr.attrHandle; w.fn.extend({ attr: function (e, t) { return z(this, w.attr, e, t, arguments.length > 1) }, removeAttr: function (e) { return this.each(function () { w.removeAttr(this, e) }) } }), w.extend({ attr: function (e, t, n) { var r, i, o = e.nodeType; if (3 !== o && 8 !== o && 2 !== o) return "undefined" == typeof e.getAttribute ? w.prop(e, t, n) : (1 === o && w.isXMLDoc(e) || (i = w.attrHooks[t.toLowerCase()] || (w.expr.match.bool.test(t) ? dt : void 0)), void 0 !== n ? null === n ? void w.removeAttr(e, t) : i && "set" in i && void 0 !== (r = i.set(e, n, t)) ? r : (e.setAttribute(t, n + ""), n) : i && "get" in i && null !== (r = i.get(e, t)) ? r : null == (r = w.find.attr(e, t)) ? void 0 : r) }, attrHooks: { type: { set: function (e, t) { if (!h.radioValue && "radio" === t && N(e, "input")) { var n = e.value; return e.setAttribute("type", t), n && (e.value = n), t } } } }, removeAttr: function (e, t) { var n, r = 0, i = t && t.match(M); if (i && 1 === e.nodeType) while (n = i[r++]) e.removeAttribute(n) } }), dt = { set: function (e, t, n) { return !1 === t ? w.removeAttr(e, n) : e.setAttribute(n, n), n } }, w.each(w.expr.match.bool.source.match(/\w+/g), function (e, t) { var n = ht[t] || w.find.attr; ht[t] = function (e, t, r) { var i, o, a = t.toLowerCase(); return r || (o = ht[a], ht[a] = i, i = null != n(e, t, r) ? a : null, ht[a] = o), i } }); var gt = /^(?:input|select|textarea|button)$/i, yt = /^(?:a|area)$/i; w.fn.extend({ prop: function (e, t) { return z(this, w.prop, e, t, arguments.length > 1) }, removeProp: function (e) { return this.each(function () { delete this[w.propFix[e] || e] }) } }), w.extend({ prop: function (e, t, n) { var r, i, o = e.nodeType; if (3 !== o && 8 !== o && 2 !== o) return 1 === o && w.isXMLDoc(e) || (t = w.propFix[t] || t, i = w.propHooks[t]), void 0 !== n ? i && "set" in i && void 0 !== (r = i.set(e, n, t)) ? r : e[t] = n : i && "get" in i && null !== (r = i.get(e, t)) ? r : e[t] }, propHooks: { tabIndex: { get: function (e) { var t = w.find.attr(e, "tabindex"); return t ? parseInt(t, 10) : gt.test(e.nodeName) || yt.test(e.nodeName) && e.href ? 0 : -1 } } }, propFix: { "for": "htmlFor", "class": "className" } }), h.optSelected || (w.propHooks.selected = { get: function (e) { var t = e.parentNode; return t && t.parentNode && t.parentNode.selectedIndex, null }, set: function (e) { var t = e.parentNode; t && (t.selectedIndex, t.parentNode && t.parentNode.selectedIndex) } }), w.each(["tabIndex", "readOnly", "maxLength", "cellSpacing", "cellPadding", "rowSpan", "colSpan", "useMap", "frameBorder", "contentEditable"], function () { w.propFix[this.toLowerCase()] = this }); function vt(e) { return (e.match(M) || []).join(" ") } function mt(e) { return e.getAttribute && e.getAttribute("class") || "" } function xt(e) { return Array.isArray(e) ? e : "string" == typeof e ? e.match(M) || [] : [] } w.fn.extend({ addClass: function (e) { var t, n, r, i, o, a, s, u = 0; if (g(e)) return this.each(function (t) { w(this).addClass(e.call(this, t, mt(this))) }); if ((t = xt(e)).length) while (n = this[u++]) if (i = mt(n), r = 1 === n.nodeType && " " + vt(i) + " ") { a = 0; while (o = t[a++]) r.indexOf(" " + o + " ") < 0 && (r += o + " "); i !== (s = vt(r)) && n.setAttribute("class", s) } return this }, removeClass: function (e) { var t, n, r, i, o, a, s, u = 0; if (g(e)) return this.each(function (t) { w(this).removeClass(e.call(this, t, mt(this))) }); if (!arguments.length) return this.attr("class", ""); if ((t = xt(e)).length) while (n = this[u++]) if (i = mt(n), r = 1 === n.nodeType && " " + vt(i) + " ") { a = 0; while (o = t[a++]) while (r.indexOf(" " + o + " ") > -1) r = r.replace(" " + o + " ", " "); i !== (s = vt(r)) && n.setAttribute("class", s) } return this }, toggleClass: function (e, t) { var n = typeof e, r = "string" === n || Array.isArray(e); return "boolean" == typeof t && r ? t ? this.addClass(e) : this.removeClass(e) : g(e) ? this.each(function (n) { w(this).toggleClass(e.call(this, n, mt(this), t), t) }) : this.each(function () { var t, i, o, a; if (r) { i = 0, o = w(this), a = xt(e); while (t = a[i++]) o.hasClass(t) ? o.removeClass(t) : o.addClass(t) } else void 0 !== e && "boolean" !== n || ((t = mt(this)) && J.set(this, "__className__", t), this.setAttribute && this.setAttribute("class", t || !1 === e ? "" : J.get(this, "__className__") || "")) }) }, hasClass: function (e) { var t, n, r = 0; t = " " + e + " "; while (n = this[r++]) if (1 === n.nodeType && (" " + vt(mt(n)) + " ").indexOf(t) > -1) return !0; return !1 } }); var bt = /\r/g; w.fn.extend({ val: function (e) { var t, n, r, i = this[0]; { if (arguments.length) return r = g(e), this.each(function (n) { var i; 1 === this.nodeType && (null == (i = r ? e.call(this, n, w(this).val()) : e) ? i = "" : "number" == typeof i ? i += "" : Array.isArray(i) && (i = w.map(i, function (e) { return null == e ? "" : e + "" })), (t = w.valHooks[this.type] || w.valHooks[this.nodeName.toLowerCase()]) && "set" in t && void 0 !== t.set(this, i, "value") || (this.value = i)) }); if (i) return (t = w.valHooks[i.type] || w.valHooks[i.nodeName.toLowerCase()]) && "get" in t && void 0 !== (n = t.get(i, "value")) ? n : "string" == typeof (n = i.value) ? n.replace(bt, "") : null == n ? "" : n } } }), w.extend({ valHooks: { option: { get: function (e) { var t = w.find.attr(e, "value"); return null != t ? t : vt(w.text(e)) } }, select: { get: function (e) { var t, n, r, i = e.options, o = e.selectedIndex, a = "select-one" === e.type, s = a ? null : [], u = a ? o + 1 : i.length; for (r = o < 0 ? u : a ? o : 0; r < u; r++)if (((n = i[r]).selected || r === o) && !n.disabled && (!n.parentNode.disabled || !N(n.parentNode, "optgroup"))) { if (t = w(n).val(), a) return t; s.push(t) } return s }, set: function (e, t) { var n, r, i = e.options, o = w.makeArray(t), a = i.length; while (a--) ((r = i[a]).selected = w.inArray(w.valHooks.option.get(r), o) > -1) && (n = !0); return n || (e.selectedIndex = -1), o } } } }), w.each(["radio", "checkbox"], function () { w.valHooks[this] = { set: function (e, t) { if (Array.isArray(t)) return e.checked = w.inArray(w(e).val(), t) > -1 } }, h.checkOn || (w.valHooks[this].get = function (e) { return null === e.getAttribute("value") ? "on" : e.value }) }), h.focusin = "onfocusin" in e; var wt = /^(?:focusinfocus|focusoutblur)$/, Tt = function (e) { e.stopPropagation() }; w.extend(w.event, { trigger: function (t, n, i, o) { var a, s, u, l, c, p, d, h, v = [i || r], m = f.call(t, "type") ? t.type : t, x = f.call(t, "namespace") ? t.namespace.split(".") : []; if (s = h = u = i = i || r, 3 !== i.nodeType && 8 !== i.nodeType && !wt.test(m + w.event.triggered) && (m.indexOf(".") > -1 && (m = (x = m.split(".")).shift(), x.sort()), c = m.indexOf(":") < 0 && "on" + m, t = t[w.expando] ? t : new w.Event(m, "object" == typeof t && t), t.isTrigger = o ? 2 : 3, t.namespace = x.join("."), t.rnamespace = t.namespace ? new RegExp("(^|\\.)" + x.join("\\.(?:.*\\.|)") + "(\\.|$)") : null, t.result = void 0, t.target || (t.target = i), n = null == n ? [t] : w.makeArray(n, [t]), d = w.event.special[m] || {}, o || !d.trigger || !1 !== d.trigger.apply(i, n))) { if (!o && !d.noBubble && !y(i)) { for (l = d.delegateType || m, wt.test(l + m) || (s = s.parentNode); s; s = s.parentNode)v.push(s), u = s; u === (i.ownerDocument || r) && v.push(u.defaultView || u.parentWindow || e) } a = 0; while ((s = v[a++]) && !t.isPropagationStopped()) h = s, t.type = a > 1 ? l : d.bindType || m, (p = (J.get(s, "events") || {})[t.type] && J.get(s, "handle")) && p.apply(s, n), (p = c && s[c]) && p.apply && Y(s) && (t.result = p.apply(s, n), !1 === t.result && t.preventDefault()); return t.type = m, o || t.isDefaultPrevented() || d._default && !1 !== d._default.apply(v.pop(), n) || !Y(i) || c && g(i[m]) && !y(i) && ((u = i[c]) && (i[c] = null), w.event.triggered = m, t.isPropagationStopped() && h.addEventListener(m, Tt), i[m](), t.isPropagationStopped() && h.removeEventListener(m, Tt), w.event.triggered = void 0, u && (i[c] = u)), t.result } }, simulate: function (e, t, n) { var r = w.extend(new w.Event, n, { type: e, isSimulated: !0 }); w.event.trigger(r, null, t) } }), w.fn.extend({ trigger: function (e, t) { return this.each(function () { w.event.trigger(e, t, this) }) }, triggerHandler: function (e, t) { var n = this[0]; if (n) return w.event.trigger(e, t, n, !0) } }), h.focusin || w.each({ focus: "focusin", blur: "focusout" }, function (e, t) { var n = function (e) { w.event.simulate(t, e.target, w.event.fix(e)) }; w.event.special[t] = { setup: function () { var r = this.ownerDocument || this, i = J.access(r, t); i || r.addEventListener(e, n, !0), J.access(r, t, (i || 0) + 1) }, teardown: function () { var r = this.ownerDocument || this, i = J.access(r, t) - 1; i ? J.access(r, t, i) : (r.removeEventListener(e, n, !0), J.remove(r, t)) } } }); var Ct = e.location, Et = Date.now(), kt = /\?/; w.parseXML = function (t) { var n; if (!t || "string" != typeof t) return null; try { n = (new e.DOMParser).parseFromString(t, "text/xml") } catch (e) { n = void 0 } return n && !n.getElementsByTagName("parsererror").length || w.error("Invalid XML: " + t), n }; var St = /\[\]$/, Dt = /\r?\n/g, Nt = /^(?:submit|button|image|reset|file)$/i, At = /^(?:input|select|textarea|keygen)/i; function jt(e, t, n, r) { var i; if (Array.isArray(t)) w.each(t, function (t, i) { n || St.test(e) ? r(e, i) : jt(e + "[" + ("object" == typeof i && null != i ? t : "") + "]", i, n, r) }); else if (n || "object" !== x(t)) r(e, t); else for (i in t) jt(e + "[" + i + "]", t[i], n, r) } w.param = function (e, t) { var n, r = [], i = function (e, t) { var n = g(t) ? t() : t; r[r.length] = encodeURIComponent(e) + "=" + encodeURIComponent(null == n ? "" : n) }; if (Array.isArray(e) || e.jquery && !w.isPlainObject(e)) w.each(e, function () { i(this.name, this.value) }); else for (n in e) jt(n, e[n], t, i); return r.join("&") }, w.fn.extend({ serialize: function () { return w.param(this.serializeArray()) }, serializeArray: function () { return this.map(function () { var e = w.prop(this, "elements"); return e ? w.makeArray(e) : this }).filter(function () { var e = this.type; return this.name && !w(this).is(":disabled") && At.test(this.nodeName) && !Nt.test(e) && (this.checked || !pe.test(e)) }).map(function (e, t) { var n = w(this).val(); return null == n ? null : Array.isArray(n) ? w.map(n, function (e) { return { name: t.name, value: e.replace(Dt, "\r\n") } }) : { name: t.name, value: n.replace(Dt, "\r\n") } }).get() } }); var qt = /%20/g, Lt = /#.*$/, Ht = /([?&])_=[^&]*/, Ot = /^(.*?):[ \t]*([^\r\n]*)$/gm, Pt = /^(?:about|app|app-storage|.+-extension|file|res|widget):$/, Mt = /^(?:GET|HEAD)$/, Rt = /^\/\//, It = {}, Wt = {}, $t = "*/".concat("*"), Bt = r.createElement("a"); Bt.href = Ct.href; function Ft(e) { return function (t, n) { "string" != typeof t && (n = t, t = "*"); var r, i = 0, o = t.toLowerCase().match(M) || []; if (g(n)) while (r = o[i++]) "+" === r[0] ? (r = r.slice(1) || "*", (e[r] = e[r] || []).unshift(n)) : (e[r] = e[r] || []).push(n) } } function _t(e, t, n, r) { var i = {}, o = e === Wt; function a(s) { var u; return i[s] = !0, w.each(e[s] || [], function (e, s) { var l = s(t, n, r); return "string" != typeof l || o || i[l] ? o ? !(u = l) : void 0 : (t.dataTypes.unshift(l), a(l), !1) }), u } return a(t.dataTypes[0]) || !i["*"] && a("*") } function zt(e, t) { var n, r, i = w.ajaxSettings.flatOptions || {}; for (n in t) void 0 !== t[n] && ((i[n] ? e : r || (r = {}))[n] = t[n]); return r && w.extend(!0, e, r), e } function Xt(e, t, n) { var r, i, o, a, s = e.contents, u = e.dataTypes; while ("*" === u[0]) u.shift(), void 0 === r && (r = e.mimeType || t.getResponseHeader("Content-Type")); if (r) for (i in s) if (s[i] && s[i].test(r)) { u.unshift(i); break } if (u[0] in n) o = u[0]; else { for (i in n) { if (!u[0] || e.converters[i + " " + u[0]]) { o = i; break } a || (a = i) } o = o || a } if (o) return o !== u[0] && u.unshift(o), n[o] } function Ut(e, t, n, r) { var i, o, a, s, u, l = {}, c = e.dataTypes.slice(); if (c[1]) for (a in e.converters) l[a.toLowerCase()] = e.converters[a]; o = c.shift(); while (o) if (e.responseFields[o] && (n[e.responseFields[o]] = t), !u && r && e.dataFilter && (t = e.dataFilter(t, e.dataType)), u = o, o = c.shift()) if ("*" === o) o = u; else if ("*" !== u && u !== o) { if (!(a = l[u + " " + o] || l["* " + o])) for (i in l) if ((s = i.split(" "))[1] === o && (a = l[u + " " + s[0]] || l["* " + s[0]])) { !0 === a ? a = l[i] : !0 !== l[i] && (o = s[0], c.unshift(s[1])); break } if (!0 !== a) if (a && e["throws"]) t = a(t); else try { t = a(t) } catch (e) { return { state: "parsererror", error: a ? e : "No conversion from " + u + " to " + o } } } return { state: "success", data: t } } w.extend({ active: 0, lastModified: {}, etag: {}, ajaxSettings: { url: Ct.href, type: "GET", isLocal: Pt.test(Ct.protocol), global: !0, processData: !0, async: !0, contentType: "application/x-www-form-urlencoded; charset=UTF-8", accepts: { "*": $t, text: "text/plain", html: "text/html", xml: "application/xml, text/xml", json: "application/json, text/javascript" }, contents: { xml: /\bxml\b/, html: /\bhtml/, json: /\bjson\b/ }, responseFields: { xml: "responseXML", text: "responseText", json: "responseJSON" }, converters: { "* text": String, "text html": !0, "text json": JSON.parse, "text xml": w.parseXML }, flatOptions: { url: !0, context: !0 } }, ajaxSetup: function (e, t) { return t ? zt(zt(e, w.ajaxSettings), t) : zt(w.ajaxSettings, e) }, ajaxPrefilter: Ft(It), ajaxTransport: Ft(Wt), ajax: function (t, n) { "object" == typeof t && (n = t, t = void 0), n = n || {}; var i, o, a, s, u, l, c, f, p, d, h = w.ajaxSetup({}, n), g = h.context || h, y = h.context && (g.nodeType || g.jquery) ? w(g) : w.event, v = w.Deferred(), m = w.Callbacks("once memory"), x = h.statusCode || {}, b = {}, T = {}, C = "canceled", E = { readyState: 0, getResponseHeader: function (e) { var t; if (c) { if (!s) { s = {}; while (t = Ot.exec(a)) s[t[1].toLowerCase()] = t[2] } t = s[e.toLowerCase()] } return null == t ? null : t }, getAllResponseHeaders: function () { return c ? a : null }, setRequestHeader: function (e, t) { return null == c && (e = T[e.toLowerCase()] = T[e.toLowerCase()] || e, b[e] = t), this }, overrideMimeType: function (e) { return null == c && (h.mimeType = e), this }, statusCode: function (e) { var t; if (e) if (c) E.always(e[E.status]); else for (t in e) x[t] = [x[t], e[t]]; return this }, abort: function (e) { var t = e || C; return i && i.abort(t), k(0, t), this } }; if (v.promise(E), h.url = ((t || h.url || Ct.href) + "").replace(Rt, Ct.protocol + "//"), h.type = n.method || n.type || h.method || h.type, h.dataTypes = (h.dataType || "*").toLowerCase().match(M) || [""], null == h.crossDomain) { l = r.createElement("a"); try { l.href = h.url, l.href = l.href, h.crossDomain = Bt.protocol + "//" + Bt.host != l.protocol + "//" + l.host } catch (e) { h.crossDomain = !0 } } if (h.data && h.processData && "string" != typeof h.data && (h.data = w.param(h.data, h.traditional)), _t(It, h, n, E), c) return E; (f = w.event && h.global) && 0 == w.active++ && w.event.trigger("ajaxStart"), h.type = h.type.toUpperCase(), h.hasContent = !Mt.test(h.type), o = h.url.replace(Lt, ""), h.hasContent ? h.data && h.processData && 0 === (h.contentType || "").indexOf("application/x-www-form-urlencoded") && (h.data = h.data.replace(qt, "+")) : (d = h.url.slice(o.length), h.data && (h.processData || "string" == typeof h.data) && (o += (kt.test(o) ? "&" : "?") + h.data, delete h.data), !1 === h.cache && (o = o.replace(Ht, "$1"), d = (kt.test(o) ? "&" : "?") + "_=" + Et++ + d), h.url = o + d), h.ifModified && (w.lastModified[o] && E.setRequestHeader("If-Modified-Since", w.lastModified[o]), w.etag[o] && E.setRequestHeader("If-None-Match", w.etag[o])), (h.data && h.hasContent && !1 !== h.contentType || n.contentType) && E.setRequestHeader("Content-Type", h.contentType), E.setRequestHeader("Accept", h.dataTypes[0] && h.accepts[h.dataTypes[0]] ? h.accepts[h.dataTypes[0]] + ("*" !== h.dataTypes[0] ? ", " + $t + "; q=0.01" : "") : h.accepts["*"]); for (p in h.headers) E.setRequestHeader(p, h.headers[p]); if (h.beforeSend && (!1 === h.beforeSend.call(g, E, h) || c)) return E.abort(); if (C = "abort", m.add(h.complete), E.done(h.success), E.fail(h.error), i = _t(Wt, h, n, E)) { if (E.readyState = 1, f && y.trigger("ajaxSend", [E, h]), c) return E; h.async && h.timeout > 0 && (u = e.setTimeout(function () { E.abort("timeout") }, h.timeout)); try { c = !1, i.send(b, k) } catch (e) { if (c) throw e; k(-1, e) } } else k(-1, "No Transport"); function k(t, n, r, s) { var l, p, d, b, T, C = n; c || (c = !0, u && e.clearTimeout(u), i = void 0, a = s || "", E.readyState = t > 0 ? 4 : 0, l = t >= 200 && t < 300 || 304 === t, r && (b = Xt(h, E, r)), b = Ut(h, b, E, l), l ? (h.ifModified && ((T = E.getResponseHeader("Last-Modified")) && (w.lastModified[o] = T), (T = E.getResponseHeader("etag")) && (w.etag[o] = T)), 204 === t || "HEAD" === h.type ? C = "nocontent" : 304 === t ? C = "notmodified" : (C = b.state, p = b.data, l = !(d = b.error))) : (d = C, !t && C || (C = "error", t < 0 && (t = 0))), E.status = t, E.statusText = (n || C) + "", l ? v.resolveWith(g, [p, C, E]) : v.rejectWith(g, [E, C, d]), E.statusCode(x), x = void 0, f && y.trigger(l ? "ajaxSuccess" : "ajaxError", [E, h, l ? p : d]), m.fireWith(g, [E, C]), f && (y.trigger("ajaxComplete", [E, h]), --w.active || w.event.trigger("ajaxStop"))) } return E }, getJSON: function (e, t, n) { return w.get(e, t, n, "json") }, getScript: function (e, t) { return w.get(e, void 0, t, "script") } }), w.each(["get", "post"], function (e, t) { w[t] = function (e, n, r, i) { return g(n) && (i = i || r, r = n, n = void 0), w.ajax(w.extend({ url: e, type: t, dataType: i, data: n, success: r }, w.isPlainObject(e) && e)) } }), w._evalUrl = function (e) { return w.ajax({ url: e, type: "GET", dataType: "script", cache: !0, async: !1, global: !1, "throws": !0 }) }, w.fn.extend({ wrapAll: function (e) { var t; return this[0] && (g(e) && (e = e.call(this[0])), t = w(e, this[0].ownerDocument).eq(0).clone(!0), this[0].parentNode && t.insertBefore(this[0]), t.map(function () { var e = this; while (e.firstElementChild) e = e.firstElementChild; return e }).append(this)), this }, wrapInner: function (e) { return g(e) ? this.each(function (t) { w(this).wrapInner(e.call(this, t)) }) : this.each(function () { var t = w(this), n = t.contents(); n.length ? n.wrapAll(e) : t.append(e) }) }, wrap: function (e) { var t = g(e); return this.each(function (n) { w(this).wrapAll(t ? e.call(this, n) : e) }) }, unwrap: function (e) { return this.parent(e).not("body").each(function () { w(this).replaceWith(this.childNodes) }), this } }), w.expr.pseudos.hidden = function (e) { return !w.expr.pseudos.visible(e) }, w.expr.pseudos.visible = function (e) { return !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length) }, w.ajaxSettings.xhr = function () { try { return new e.XMLHttpRequest } catch (e) { } }; var Vt = { 0: 200, 1223: 204 }, Gt = w.ajaxSettings.xhr(); h.cors = !!Gt && "withCredentials" in Gt, h.ajax = Gt = !!Gt, w.ajaxTransport(function (t) { var n, r; if (h.cors || Gt && !t.crossDomain) return { send: function (i, o) { var a, s = t.xhr(); if (s.open(t.type, t.url, t.async, t.username, t.password), t.xhrFields) for (a in t.xhrFields) s[a] = t.xhrFields[a]; t.mimeType && s.overrideMimeType && s.overrideMimeType(t.mimeType), t.crossDomain || i["X-Requested-With"] || (i["X-Requested-With"] = "XMLHttpRequest"); for (a in i) s.setRequestHeader(a, i[a]); n = function (e) { return function () { n && (n = r = s.onload = s.onerror = s.onabort = s.ontimeout = s.onreadystatechange = null, "abort" === e ? s.abort() : "error" === e ? "number" != typeof s.status ? o(0, "error") : o(s.status, s.statusText) : o(Vt[s.status] || s.status, s.statusText, "text" !== (s.responseType || "text") || "string" != typeof s.responseText ? { binary: s.response } : { text: s.responseText }, s.getAllResponseHeaders())) } }, s.onload = n(), r = s.onerror = s.ontimeout = n("error"), void 0 !== s.onabort ? s.onabort = r : s.onreadystatechange = function () { 4 === s.readyState && e.setTimeout(function () { n && r() }) }, n = n("abort"); try { s.send(t.hasContent && t.data || null) } catch (e) { if (n) throw e } }, abort: function () { n && n() } } }), w.ajaxPrefilter(function (e) { e.crossDomain && (e.contents.script = !1) }), w.ajaxSetup({ accepts: { script: "text/javascript, application/javascript, application/ecmascript, application/x-ecmascript" }, contents: { script: /\b(?:java|ecma)script\b/ }, converters: { "text script": function (e) { return w.globalEval(e), e } } }), w.ajaxPrefilter("script", function (e) { void 0 === e.cache && (e.cache = !1), e.crossDomain && (e.type = "GET") }), w.ajaxTransport("script", function (e) { if (e.crossDomain) { var t, n; return { send: function (i, o) { t = w("<script>").prop({ charset: e.scriptCharset, src: e.url }).on("load error", n = function (e) { t.remove(), n = null, e && o("error" === e.type ? 404 : 200, e.type) }), r.head.appendChild(t[0]) }, abort: function () { n && n() } } } }); var Yt = [], Qt = /(=)\?(?=&|$)|\?\?/; w.ajaxSetup({ jsonp: "callback", jsonpCallback: function () { var e = Yt.pop() || w.expando + "_" + Et++; return this[e] = !0, e } }), w.ajaxPrefilter("json jsonp", function (t, n, r) { var i, o, a, s = !1 !== t.jsonp && (Qt.test(t.url) ? "url" : "string" == typeof t.data && 0 === (t.contentType || "").indexOf("application/x-www-form-urlencoded") && Qt.test(t.data) && "data"); if (s || "jsonp" === t.dataTypes[0]) return i = t.jsonpCallback = g(t.jsonpCallback) ? t.jsonpCallback() : t.jsonpCallback, s ? t[s] = t[s].replace(Qt, "$1" + i) : !1 !== t.jsonp && (t.url += (kt.test(t.url) ? "&" : "?") + t.jsonp + "=" + i), t.converters["script json"] = function () { return a || w.error(i + " was not called"), a[0] }, t.dataTypes[0] = "json", o = e[i], e[i] = function () { a = arguments }, r.always(function () { void 0 === o ? w(e).removeProp(i) : e[i] = o, t[i] && (t.jsonpCallback = n.jsonpCallback, Yt.push(i)), a && g(o) && o(a[0]), a = o = void 0 }), "script" }), h.createHTMLDocument = function () { var e = r.implementation.createHTMLDocument("").body; return e.innerHTML = "<form></form><form></form>", 2 === e.childNodes.length }(), w.parseHTML = function (e, t, n) { if ("string" != typeof e) return []; "boolean" == typeof t && (n = t, t = !1); var i, o, a; return t || (h.createHTMLDocument ? ((i = (t = r.implementation.createHTMLDocument("")).createElement("base")).href = r.location.href, t.head.appendChild(i)) : t = r), o = A.exec(e), a = !n && [], o ? [t.createElement(o[1])] : (o = xe([e], t, a), a && a.length && w(a).remove(), w.merge([], o.childNodes)) }, w.fn.load = function (e, t, n) { var r, i, o, a = this, s = e.indexOf(" "); return s > -1 && (r = vt(e.slice(s)), e = e.slice(0, s)), g(t) ? (n = t, t = void 0) : t && "object" == typeof t && (i = "POST"), a.length > 0 && w.ajax({ url: e, type: i || "GET", dataType: "html", data: t }).done(function (e) { o = arguments, a.html(r ? w("<div>").append(w.parseHTML(e)).find(r) : e) }).always(n && function (e, t) { a.each(function () { n.apply(this, o || [e.responseText, t, e]) }) }), this }, w.each(["ajaxStart", "ajaxStop", "ajaxComplete", "ajaxError", "ajaxSuccess", "ajaxSend"], function (e, t) { w.fn[t] = function (e) { return this.on(t, e) } }), w.expr.pseudos.animated = function (e) { return w.grep(w.timers, function (t) { return e === t.elem }).length }, w.offset = { setOffset: function (e, t, n) { var r, i, o, a, s, u, l, c = w.css(e, "position"), f = w(e), p = {}; "static" === c && (e.style.position = "relative"), s = f.offset(), o = w.css(e, "top"), u = w.css(e, "left"), (l = ("absolute" === c || "fixed" === c) && (o + u).indexOf("auto") > -1) ? (a = (r = f.position()).top, i = r.left) : (a = parseFloat(o) || 0, i = parseFloat(u) || 0), g(t) && (t = t.call(e, n, w.extend({}, s))), null != t.top && (p.top = t.top - s.top + a), null != t.left && (p.left = t.left - s.left + i), "using" in t ? t.using.call(e, p) : f.css(p) } }, w.fn.extend({ offset: function (e) { if (arguments.length) return void 0 === e ? this : this.each(function (t) { w.offset.setOffset(this, e, t) }); var t, n, r = this[0]; if (r) return r.getClientRects().length ? (t = r.getBoundingClientRect(), n = r.ownerDocument.defaultView, { top: t.top + n.pageYOffset, left: t.left + n.pageXOffset }) : { top: 0, left: 0 } }, position: function () { if (this[0]) { var e, t, n, r = this[0], i = { top: 0, left: 0 }; if ("fixed" === w.css(r, "position")) t = r.getBoundingClientRect(); else { t = this.offset(), n = r.ownerDocument, e = r.offsetParent || n.documentElement; while (e && (e === n.body || e === n.documentElement) && "static" === w.css(e, "position")) e = e.parentNode; e && e !== r && 1 === e.nodeType && ((i = w(e).offset()).top += w.css(e, "borderTopWidth", !0), i.left += w.css(e, "borderLeftWidth", !0)) } return { top: t.top - i.top - w.css(r, "marginTop", !0), left: t.left - i.left - w.css(r, "marginLeft", !0) } } }, offsetParent: function () { return this.map(function () { var e = this.offsetParent; while (e && "static" === w.css(e, "position")) e = e.offsetParent; return e || be }) } }), w.each({ scrollLeft: "pageXOffset", scrollTop: "pageYOffset" }, function (e, t) { var n = "pageYOffset" === t; w.fn[e] = function (r) { return z(this, function (e, r, i) { var o; if (y(e) ? o = e : 9 === e.nodeType && (o = e.defaultView), void 0 === i) return o ? o[t] : e[r]; o ? o.scrollTo(n ? o.pageXOffset : i, n ? i : o.pageYOffset) : e[r] = i }, e, r, arguments.length) } }), w.each(["top", "left"], function (e, t) { w.cssHooks[t] = _e(h.pixelPosition, function (e, n) { if (n) return n = Fe(e, t), We.test(n) ? w(e).position()[t] + "px" : n }) }), w.each({ Height: "height", Width: "width" }, function (e, t) { w.each({ padding: "inner" + e, content: t, "": "outer" + e }, function (n, r) { w.fn[r] = function (i, o) { var a = arguments.length && (n || "boolean" != typeof i), s = n || (!0 === i || !0 === o ? "margin" : "border"); return z(this, function (t, n, i) { var o; return y(t) ? 0 === r.indexOf("outer") ? t["inner" + e] : t.document.documentElement["client" + e] : 9 === t.nodeType ? (o = t.documentElement, Math.max(t.body["scroll" + e], o["scroll" + e], t.body["offset" + e], o["offset" + e], o["client" + e])) : void 0 === i ? w.css(t, n, s) : w.style(t, n, i, s) }, t, a ? i : void 0, a) } }) }), w.each("blur focus focusin focusout resize scroll click dblclick mousedown mouseup mousemove mouseover mouseout mouseenter mouseleave change select submit keydown keypress keyup contextmenu".split(" "), function (e, t) { w.fn[t] = function (e, n) { return arguments.length > 0 ? this.on(t, null, e, n) : this.trigger(t) } }), w.fn.extend({ hover: function (e, t) { return this.mouseenter(e).mouseleave(t || e) } }), w.fn.extend({ bind: function (e, t, n) { return this.on(e, null, t, n) }, unbind: function (e, t) { return this.off(e, null, t) }, delegate: function (e, t, n, r) { return this.on(t, e, n, r) }, undelegate: function (e, t, n) { return 1 === arguments.length ? this.off(e, "**") : this.off(t, e || "**", n) } }), w.proxy = function (e, t) { var n, r, i; if ("string" == typeof t && (n = e[t], t = e, e = n), g(e)) return r = o.call(arguments, 2), i = function () { return e.apply(t || this, r.concat(o.call(arguments))) }, i.guid = e.guid = e.guid || w.guid++, i }, w.holdReady = function (e) { e ? w.readyWait++ : w.ready(!0) }, w.isArray = Array.isArray, w.parseJSON = JSON.parse, w.nodeName = N, w.isFunction = g, w.isWindow = y, w.camelCase = G, w.type = x, w.now = Date.now, w.isNumeric = function (e) { var t = w.type(e); return ("number" === t || "string" === t) && !isNaN(e - parseFloat(e)) }, "function" == typeof define && define.amd && define("jquery", [], function () { return w }); var Jt = e.jQuery, Kt = e.$; return w.noConflict = function (t) { return e.$ === w && (e.$ = Kt), t && e.jQuery === w && (e.jQuery = Jt), w }, t || (e.jQuery = e.$ = w), w });


/* ---- lib/RateLimit.coffee ---- */


(function () {
  var call_after_interval, limits;

  limits = {};

  call_after_interval = {};

  window.RateLimit = function (interval, fn) {
    if (!limits[fn]) {
      call_after_interval[fn] = false;
      fn();
      return limits[fn] = setTimeout((function () {
        if (call_after_interval[fn]) {
          // Run the most recent suppressed call, not the first one of the
          // window (closures with identical source share one key here).
          call_after_interval[fn]();
        }
        delete limits[fn];
        return delete call_after_interval[fn];
      }), interval);
    } else {
      return call_after_interval[fn] = fn;
    }
  };

}).call(this);

/* ---- lib/Translate.coffee ---- */


(function () {
  window._ = function (s) {
    return s;
  };

}).call(this);

/* ---- lib/EpixWebsocket.coffee ---- */


(function () {
  var EpixWebsocket,
    bind = function (fn, me) { return function () { return fn.apply(me, arguments); }; },
    slice = [].slice;

  EpixWebsocket = (function () {
    function EpixWebsocket(url) {
      this.onCloseWebsocket = bind(this.onCloseWebsocket, this);
      this.onErrorWebsocket = bind(this.onErrorWebsocket, this);
      this.onOpenWebsocket = bind(this.onOpenWebsocket, this);
      this.log = bind(this.log, this);
      this.response = bind(this.response, this);
      this.route = bind(this.route, this);
      this.onMessage = bind(this.onMessage, this);
      this.url = url;
      this.next_message_id = 1;
      this.waiting_cb = {};
      this.init();
    }

    EpixWebsocket.prototype.init = function () {
      return this;
    };

    EpixWebsocket.prototype.connect = function () {
      var _this = this;
      if (this.reconnect_timer) {
        clearTimeout(this.reconnect_timer);
        this.reconnect_timer = null;
      }
      var socket = this.ws = new WebSocket(this.url);
      // Refresh liveness on ANY inbound frame, before dispatching it. The
      // dispatcher is replaceable (the wrapper installs its own onMessage), so
      // the refresh has to live out here or it silently stops happening and
      // only ping replies count as signs of life.
      this.ws.onmessage = function (e) {
        if (_this.ws !== socket) return;
        _this.visibility_probe = null;
        _this.last_pong_time = Date.now();
        return _this.onMessage(e);
      };
      this.ws.onopen = this.onOpenWebsocket;
      this.ws.onerror = this.onErrorWebsocket;
      this.ws.onclose = this.onCloseWebsocket;
      this.connected = false;
      this.startKeepalive();
      this.watchVisibility();
      return this.message_queue = [];
    };

    // A socket can die without ever firing onclose (the node suspended, the
    // process paused): sends vanish, callbacks never fire, and a page mid-boot
    // freezes forever. Actively ping the node (cheap: the handler answers in
    // microseconds); two missed pongs mean the connection is dead-open, so
    // close it and let the normal reconnect path recover - reconnection
    // already re-announces wrapperOpenedWebsocket, which re-runs page boot.
    EpixWebsocket.prototype.startKeepalive = function () {
      var _this = this;
      var interval = 20000;
      if (this.keepalive_timer) {
        clearInterval(this.keepalive_timer);
      }
      this.last_pong_time = Date.now();
      this.last_tick_time = Date.now();
      return this.keepalive_timer = setInterval(function () {
        var now = Date.now();
        var since_tick = now - _this.last_tick_time;
        _this.last_tick_time = now;
        if (!_this.connected) {
          return;
        }
        // Silence only means the socket is dead if we were awake to hear it.
        // A backgrounded tab has its timers throttled to roughly one wake-up a
        // minute (and the machine can sleep with the tab in front), so a gap
        // wider than the deadline proves the timer stalled, not the node. Both
        // cases re-arm from now instead of killing a connection that is almost
        // certainly fine - checkAlive() settles it for real, in seconds, the
        // moment the tab is looked at again.
        if (document.hidden || since_tick > interval * 2) {
          _this.last_pong_time = now;
        } else if (now - _this.last_pong_time > 45000) {
          _this.log("No pong for 45s: connection is dead, closing it");
          return _this.forceClose();
        }
        return _this.ping();
      }, interval);
    };

    EpixWebsocket.prototype.ping = function () {
      var _this = this;
      var id = this.next_message_id;
      this.next_message_id += 1;
      return this.send({ "cmd": "ping", "params": {}, "id": id }, function () {
        delete _this.waiting_cb[id];
        _this.last_pong_time = Date.now();
      });
    };

    // Returning to a backgrounded tab is the one moment the connection state is
    // both unknown and about to matter, so settle it here rather than waiting
    // for throttled timers to catch up: a socket that closed while we were away
    // reconnects immediately instead of sitting dead behind a retry timer, and
    // an open one has to answer a ping within the grace window.
    EpixWebsocket.prototype.watchVisibility = function () {
      var _this = this;
      if (this.visibility_hooked) {
        return;
      }
      this.visibility_hooked = true;
      return document.addEventListener("visibilitychange", function () {
        if (document.hidden) {
          return;
        }
        return _this.checkAlive();
      });
    };

    EpixWebsocket.prototype.checkAlive = function () {
      var _this = this;
      var state = this.ws ? this.ws.readyState : 3;
      if (state === 2 || state === 3) {
        if (!this.connected) {
          this.log("Visible again on a closed socket: reconnecting now");
          this.scheduleReconnect(0);
        }
        return;
      }
      if (state !== 1 || !this.connected) {
        return;
      }
      this.last_pong_time = Date.now();
      this.last_tick_time = Date.now();
      // Any frame on this socket clears the probe, even a pong received
      // in the same millisecond. A later foreground check supersedes it.
      var probe = this.visibility_probe = { socket: this.ws };
      this.ping();
      return setTimeout(function () {
        if (_this.visibility_probe === probe && _this.ws === probe.socket &&
            _this.connected && !document.hidden) {
          _this.log("No pong after returning to the tab: connection is dead, closing it");
          _this.forceClose();
        }
      }, 10000);
    };

    // Close a dead-open socket. If the engine never delivers onclose for it,
    // run the close handler once ourselves so the reconnect timer starts.
    EpixWebsocket.prototype.forceClose = function () {
      var _this = this;
      if (this.force_closing) {
        return;
      }
      this.force_closing = true;
      var dead = this.ws;
      try {
        dead.close();
      } catch (err) { }
      return setTimeout(function () {
        _this.force_closing = false;
        // Only when nothing has replaced the dead socket meanwhile: a
        // reconnect that already succeeded must not be torn down here.
        if (_this.ws === dead && _this.connected) {
          _this.connected = false;
          _this.onCloseWebsocket(null);
        }
      }, 8000);
    };

    EpixWebsocket.prototype.onMessage = function (e) {
      var cmd, message;
      // Any inbound traffic proves the connection is alive.
      this.last_pong_time = Date.now();
      message = JSON.parse(e.data);
      cmd = message.cmd;
      if (cmd === "response") {
        if (this.waiting_cb[message.to] != null) {
          return this.waiting_cb[message.to](message.result);
        } else {
          return this.log("Websocket callback not found:", message);
        }
      } else if (cmd === "ping") {
        return this.response(message.id, "pong");
      } else {
        return this.route(cmd, message);
      }
    };

    EpixWebsocket.prototype.route = function (cmd, message) {
      return this.log("Unknown command", message);
    };

    EpixWebsocket.prototype.response = function (to, result) {
      return this.send({
        "cmd": "response",
        "to": to,
        "result": result
      });
    };

    EpixWebsocket.prototype.cmd = function (cmd, params, cb) {
      if (params == null) {
        params = {};
      }
      if (cb == null) {
        cb = null;
      }
      return this.send({
        "cmd": cmd,
        "params": params
      }, cb);
    };

    EpixWebsocket.prototype.send = function (message, cb) {
      if (cb == null) {
        cb = null;
      }
      if (message.id == null) {
        message.id = this.next_message_id;
        this.next_message_id += 1;
      }
      if (this.connected) {
        this.ws.send(JSON.stringify(message));
      } else {
        this.log("Not connected, adding message to queue");
        this.message_queue.push(message);
      }
      if (cb) {
        return this.waiting_cb[message.id] = cb;
      }
    };

    EpixWebsocket.prototype.log = function () {
      var args;
      args = 1 <= arguments.length ? slice.call(arguments, 0) : [];
      return console.log.apply(console, ["[EpixWebsocket]"].concat(slice.call(args)));
    };

    EpixWebsocket.prototype.onOpenWebsocket = function (e) {
      var i, len, message, ref;
      this.log("Open");
      this.connected = true;
      ref = this.message_queue;
      for (i = 0, len = ref.length; i < len; i++) {
        message = ref[i];
        this.ws.send(JSON.stringify(message));
      }
      this.message_queue = [];
      if (this.onOpen != null) {
        return this.onOpen(e);
      }
    };

    EpixWebsocket.prototype.onErrorWebsocket = function (e) {
      this.log("Error", e);
      if (this.onError != null) {
        return this.onError(e);
      }
    };

    EpixWebsocket.prototype.onCloseWebsocket = function (e, reconnect) {
      if (reconnect == null) {
        reconnect = 10000;
      }
      this.log("Closed", e);
      this.connected = false;
      if (e && e.code === 1000 && e.wasClean === false) {
        this.log("Server error, please reload the page", e.wasClean);
      } else {
        this.scheduleReconnect(reconnect);
      }
      if (this.onClose != null) {
        return this.onClose(e);
      }
    };

    // One retry timer, replaceable: a close that lands while another retry is
    // already pending must not leave two of them racing to open two sockets.
    EpixWebsocket.prototype.scheduleReconnect = function (delay) {
      var _this = this;
      if (this.reconnect_timer) {
        clearTimeout(this.reconnect_timer);
      }
      return this.reconnect_timer = setTimeout(function () {
        _this.reconnect_timer = null;
        _this.log("Reconnecting...");
        return _this.connect();
      }, delay);
    };

    return EpixWebsocket;

  })();

  window.EpixWebsocket = EpixWebsocket;

}).call(this);

/* ---- lib/jquery.cssanim.js ---- */


jQuery.cssHooks['scale'] = {
  get: function (elem, computed) {
    var match = window.getComputedStyle(elem)[transform_property].match("[0-9\.]+")
    if (match) {
      var scale = parseFloat(match[0])
      return scale
    } else {
      return 1.0
    }
  },
  set: function (elem, val) {
    //var transforms = $(elem).css("transform").match(/[0-9\.]+/g)
    var transforms = window.getComputedStyle(elem)[transform_property].match(/[0-9\.]+/g)
    if (transforms) {
      transforms[0] = val
      transforms[3] = val
      //$(elem).css("transform", 'matrix('+transforms.join(", ")+")")
      elem.style[transform_property] = 'matrix(' + transforms.join(", ") + ')'
    } else {
      elem.style[transform_property] = "scale(" + val + ")"
    }
  }
}

jQuery.fx.step.scale = function (fx) {
  jQuery.cssHooks['scale'].set(fx.elem, fx.now)
};


if (window.getComputedStyle(document.body).transform) {
  transform_property = "transform"
} else {
  transform_property = "webkitTransform"
}


/* ---- lib/jquery.csslater.coffee ---- */


(function () {
  jQuery.fn.readdClass = function (class_name) {
    var elem;
    elem = this;
    elem.removeClass(class_name);
    setTimeout((function () {
      return elem.addClass(class_name);
    }), 1);
    return this;
  };

  jQuery.fn.removeLater = function (time) {
    var elem;
    if (time == null) {
      time = 500;
    }
    elem = this;
    setTimeout((function () {
      return elem.remove();
    }), time);
    return this;
  };

  jQuery.fn.hideLater = function (time) {
    var elem;
    if (time == null) {
      time = 500;
    }
    elem = this;
    setTimeout((function () {
      // Read the target opacity, not an intermediate transition frame.
      if (elem[0] && elem[0].style.opacity === "0") {
        return elem.css("display", "none");
      }
    }), time);
    return this;
  };

  jQuery.fn.addClassLater = function (class_name, time) {
    var elem;
    if (time == null) {
      time = 5;
    }
    elem = this;
    setTimeout((function () {
      return elem.addClass(class_name);
    }), time);
    return this;
  };

  jQuery.fn.cssLater = function (name, val, time) {
    var elem;
    if (time == null) {
      time = 500;
    }
    elem = this;
    setTimeout((function () {
      return elem.css(name, val);
    }), time);
    return this;
  };

}).call(this);

/* ---- lib/jquery.easing.js ---- */


/*
 * jQuery Easing v1.4.1 - http://gsgd.co.uk/sandbox/jquery/easing/
 * Open source under the BSD License.
 * Copyright © 2008 George McGinley Smith
 * All rights reserved.
 * https://raw.github.com/gdsmith/jquery-easing/master/LICENSE
*/

(function (factory) {
  if (typeof define === "function" && define.amd) {
    define(['jquery'], function ($) {
      return factory($);
    });
  } else if (typeof module === "object" && typeof module.exports === "object") {
    exports = factory(require('jquery'));
  } else {
    factory(jQuery);
  }
})(function ($) {

  // Preserve the original jQuery "swing" easing as "jswing"
  if (typeof $.easing !== 'undefined') {
    $.easing['jswing'] = $.easing['swing'];
  }

  var pow = Math.pow,
    sqrt = Math.sqrt,
    sin = Math.sin,
    cos = Math.cos,
    PI = Math.PI,
    c1 = 1.70158,
    c2 = c1 * 1.525,
    c3 = c1 + 1,
    c4 = (2 * PI) / 3,
    c5 = (2 * PI) / 4.5;

  // x is the fraction of animation progress, in the range 0..1
  function bounceOut(x) {
    var n1 = 7.5625,
      d1 = 2.75;
    if (x < 1 / d1) {
      return n1 * x * x;
    } else if (x < 2 / d1) {
      return n1 * (x -= (1.5 / d1)) * x + .75;
    } else if (x < 2.5 / d1) {
      return n1 * (x -= (2.25 / d1)) * x + .9375;
    } else {
      return n1 * (x -= (2.625 / d1)) * x + .984375;
    }
  }

  $.extend($.easing,
    {
      def: 'easeOutQuad',
      swing: function (x) {
        return $.easing[$.easing.def](x);
      },
      easeInQuad: function (x) {
        return x * x;
      },
      easeOutQuad: function (x) {
        return 1 - (1 - x) * (1 - x);
      },
      easeInOutQuad: function (x) {
        return x < 0.5 ?
          2 * x * x :
          1 - pow(-2 * x + 2, 2) / 2;
      },
      easeInCubic: function (x) {
        return x * x * x;
      },
      easeOutCubic: function (x) {
        return 1 - pow(1 - x, 3);
      },
      easeInOutCubic: function (x) {
        return x < 0.5 ?
          4 * x * x * x :
          1 - pow(-2 * x + 2, 3) / 2;
      },
      easeInQuart: function (x) {
        return x * x * x * x;
      },
      easeOutQuart: function (x) {
        return 1 - pow(1 - x, 4);
      },
      easeInOutQuart: function (x) {
        return x < 0.5 ?
          8 * x * x * x * x :
          1 - pow(-2 * x + 2, 4) / 2;
      },
      easeInQuint: function (x) {
        return x * x * x * x * x;
      },
      easeOutQuint: function (x) {
        return 1 - pow(1 - x, 5);
      },
      easeInOutQuint: function (x) {
        return x < 0.5 ?
          16 * x * x * x * x * x :
          1 - pow(-2 * x + 2, 5) / 2;
      },
      easeInSine: function (x) {
        return 1 - cos(x * PI / 2);
      },
      easeOutSine: function (x) {
        return sin(x * PI / 2);
      },
      easeInOutSine: function (x) {
        return -(cos(PI * x) - 1) / 2;
      },
      easeInExpo: function (x) {
        return x === 0 ? 0 : pow(2, 10 * x - 10);
      },
      easeOutExpo: function (x) {
        return x === 1 ? 1 : 1 - pow(2, -10 * x);
      },
      easeInOutExpo: function (x) {
        return x === 0 ? 0 : x === 1 ? 1 : x < 0.5 ?
          pow(2, 20 * x - 10) / 2 :
          (2 - pow(2, -20 * x + 10)) / 2;
      },
      easeInCirc: function (x) {
        return 1 - sqrt(1 - pow(x, 2));
      },
      easeOutCirc: function (x) {
        return sqrt(1 - pow(x - 1, 2));
      },
      easeInOutCirc: function (x) {
        return x < 0.5 ?
          (1 - sqrt(1 - pow(2 * x, 2))) / 2 :
          (sqrt(1 - pow(-2 * x + 2, 2)) + 1) / 2;
      },
      easeInElastic: function (x) {
        return x === 0 ? 0 : x === 1 ? 1 :
          -pow(2, 10 * x - 10) * sin((x * 10 - 10.75) * c4);
      },
      easeOutElastic: function (x) {
        return x === 0 ? 0 : x === 1 ? 1 :
          pow(2, -10 * x) * sin((x * 10 - 0.75) * c4) + 1;
      },
      easeInOutElastic: function (x) {
        return x === 0 ? 0 : x === 1 ? 1 : x < 0.5 ?
          -(pow(2, 20 * x - 10) * sin((20 * x - 11.125) * c5)) / 2 :
          pow(2, -20 * x + 10) * sin((20 * x - 11.125) * c5) / 2 + 1;
      },
      easeInBack: function (x) {
        return c3 * x * x * x - c1 * x * x;
      },
      easeOutBack: function (x) {
        return 1 + c3 * pow(x - 1, 3) + c1 * pow(x - 1, 2);
      },
      easeInOutBack: function (x) {
        return x < 0.5 ?
          (pow(2 * x, 2) * ((c2 + 1) * 2 * x - c2)) / 2 :
          (pow(2 * x - 2, 2) * ((c2 + 1) * (x * 2 - 2) + c2) + 2) / 2;
      },
      easeInBounce: function (x) {
        return 1 - bounceOut(1 - x);
      },
      easeOutBounce: bounceOut,
      easeInOutBounce: function (x) {
        return x < 0.5 ?
          (1 - bounceOut(1 - 2 * x)) / 2 :
          (1 + bounceOut(2 * x - 1)) / 2;
      }
    });

});


/* Wrapper controls use their own coordinates. Compensate the xite's initial
   viewport scale, while leaving subsequent user pinch zoom intact. */
(function () {
  function WrapperChrome() {
    this.element = document.getElementById("wrapper-controls");
    this.baseline = this.metrics().scale;
    this.scale = this.baseline;
    this.viewport = this.viewportContent();
    this.physicalWidth = 0;
    this.frame = null;
    this.pendingViewport = 0;
    this.update = this.update.bind(this);
    this.schedule = this.schedule.bind(this);
    window.addEventListener("resize", this.schedule);
    if (window.visualViewport) {
      window.visualViewport.addEventListener("resize", this.schedule);
      window.visualViewport.addEventListener("scroll", this.schedule);
    }
    this.update();
  }

  WrapperChrome.prototype.viewportContent = function () {
    var tags = document.querySelectorAll('meta[name="viewport"]');
    return tags.length ? tags[tags.length - 1].content : "";
  };

  WrapperChrome.prototype.metrics = function () {
    var viewport = window.visualViewport;
    return {
      scale: viewport && viewport.scale > 0 ? viewport.scale : 1,
      width: viewport ? viewport.width : document.documentElement.clientWidth,
      height: viewport ? viewport.height : document.documentElement.clientHeight,
      left: viewport ? viewport.pageLeft : window.pageXOffset,
      top: viewport ? viewport.pageTop : window.pageYOffset
    };
  };

  WrapperChrome.prototype.beforeViewportChange = function (content) {
    var before = this.metrics(), generation = ++this.pendingViewport, self = this;
    this.viewport = content;
    // Layout responds asynchronously to meta changes. Ordinary resize/scroll
    // events must never adopt the user's current pinch as the author baseline.
    requestAnimationFrame(function () {
      requestAnimationFrame(function () {
        if (generation !== self.pendingViewport) return;
        var after = self.metrics();
        // Desktop browsers can ignore viewport directives altogether. Keep the
        // existing baseline when an edit has no observable viewport effect.
        if (Math.abs(after.scale - before.scale) > 0.001) {
          self.baseline = after.scale;
        }
        self.pendingViewport = 0;
        self.physicalWidth = after.width * after.scale;
        self.update();
      });
    });
  };

  WrapperChrome.prototype.schedule = function () {
    if (this.frame !== null) return;
    this.frame = requestAnimationFrame(this.update);
  };

  WrapperChrome.prototype.update = function () {
    this.frame = null;
    var viewport = this.metrics(), physicalWidth = viewport.width * viewport.scale;
    // A numeric width with no initial scale fits the page again on rotation.
    // Follow the browser's actual scale change, including its clamps. Desktop
    // browsers that ignore the directive keep their scale. Keyboard height
    // changes and pinch/pan do not change the physical viewport width.
    if (!this.pendingViewport && this.physicalWidth > 0 && Math.abs(physicalWidth - this.physicalWidth) > 1 &&
        /(?:^|[,;\s])width\s*=\s*\d/i.test(this.viewport) &&
        !/(?:^|[,;\s])initial-scale\s*=/i.test(this.viewport)) {
      this.baseline *= viewport.scale / this.scale;
    }
    this.scale = viewport.scale;
    // The navigation handle stays finger-sized even when panel text and the
    // xite are magnified. Its offsets use this same local coordinate scale.
    this.fixbuttonScale = this.baseline / this.scale;
    this.physicalWidth = physicalWidth;
    this.width = viewport.width * this.baseline;
    this.height = viewport.height * this.baseline;
    this.left = viewport.left;
    this.top = viewport.top;
    var offsetLeft = this.left - window.pageXOffset, offsetTop = this.top - window.pageYOffset;
    var signature = [this.width, this.height, this.left, this.top, offsetLeft, offsetTop, this.baseline, this.fixbuttonScale].join(",");
    if (signature === this.signature) return;
    this.signature = signature;
    var style = this.element.style;
    style.width = this.width + "px";
    style.height = this.height + "px";
    style.transform = "translate(" + offsetLeft + "px," + offsetTop + "px) scale(" + (1 / this.baseline) + ")";
    style.setProperty("--controls-width", this.width + "px");
    style.setProperty("--controls-height", this.height + "px");
    style.setProperty("--fixbutton-scale", this.fixbuttonScale);
    this.element.classList.toggle("controls-narrow", this.width <= 640);
    this.element.classList.toggle("controls-compact-menu", this.width <= 800);
    window.dispatchEvent(new Event("epixchromechange"));
  };

  WrapperChrome.prototype.point = function (pageX, pageY) {
    return {left: (pageX - this.left) * this.baseline, top: (pageY - this.top) * this.baseline};
  };

  WrapperChrome.prototype.position = function (element) {
    var bounds = element.getBoundingClientRect();
    return this.point(bounds.left + window.pageXOffset, bounds.top + window.pageYOffset);
  };

  window.WrapperChrome = WrapperChrome;
})();

/* ---- Fixbutton.coffee ---- */


(function () {
  var Fixbutton;

  Fixbutton = (function () {
    function Fixbutton() {
      this.dragging = false;
      $(".fixbutton-bg").on("mouseover", function () {
        $(".fixbutton-bg").stop().animate({
          "scale": 0.7
        }, 800, "easeOutElastic");
        $(".fixbutton-burger").stop().animate({
          "opacity": 1.5,
          "left": 0
        }, 800, "easeOutElastic");
        return $(".fixbutton-text").stop().animate({
          "opacity": 0,
          "left": 20
        }, 300, "easeOutCubic");
      });
      $(".fixbutton-bg").on("mouseout", function () {
        if ($(".fixbutton").hasClass("dragging")) {
          return true;
        }
        $(".fixbutton-bg").stop().animate({
          "scale": 0.6
        }, 300, "easeOutCubic");
        $(".fixbutton-burger").stop().animate({
          "opacity": 0,
          "left": -20
        }, 300, "easeOutCubic");
        return $(".fixbutton-text").stop().animate({
          "opacity": 0.9,
          "left": 0
        }, 300, "easeOutBack");
      });

      /*$(".fixbutton-bg").on "click", ->
            return false
       */
      $(".fixbutton-bg").on("mousedown", function () { });
      $(".fixbutton-bg").on("mouseup", function () { });
      var button = document.querySelector(".fixbutton");
      if (button) {
        button.addEventListener("touchstart", Fixbutton.guardTouch, { capture: true, passive: false });
      }
    }

    // A touch that starts outside the drawn circle is not the button's.
    // Chromium moves a finger's touch onto a nearby link (touch adjustment),
    // so taps up to about 10 px below the logo went to the button and opened
    // the Dashboard over the page the person was tapping. The browser has
    // already given that touch to the wrapper, so the page under it cannot
    // get it: cancel it before the button acts on it. Only the fingers that
    // just touched count (changedTouches; touches also holds fingers that
    // were resting on the screen already).
    Fixbutton.SLACK = 2;
    Fixbutton.outsideCircle = function (logo, touch) {
      var box = logo.getBoundingClientRect(), radius = box.width / 2 + Fixbutton.SLACK;
      var dx = touch.clientX - (box.left + box.width / 2), dy = touch.clientY - (box.top + box.height / 2);
      return dx * dx + dy * dy > radius * radius;
    };
    Fixbutton.guardTouch = function (e) {
      var logo = e.currentTarget.querySelector(".fixbutton-bg"), landed = e.changedTouches;
      if (!logo || !landed || !landed.length) {
        return;
      }
      for (var i = 0; i < landed.length; i++) {
        if (!Fixbutton.outsideCircle(logo, landed[i])) {
          return;
        }
      }
      e.preventDefault();
      e.stopImmediatePropagation();
    };

    return Fixbutton;

  })();

  window.Fixbutton = Fixbutton;

}).call(this);

/* ---- Infopanel.coffee ---- */


(function () {
  var Infopanel,
    bind = function (fn, me) { return function () { return fn.apply(me, arguments); }; };

  Infopanel = (function () {
    function Infopanel(elem) {
      this.elem = elem;
      this.setAction = bind(this.setAction, this);
      this.setClosedNum = bind(this.setClosedNum, this);
      this.setTitle = bind(this.setTitle, this);
      this.open = bind(this.open, this);
      this.close = bind(this.close, this);
      this.hide = bind(this.hide, this);
      this.updateEvents = bind(this.updateEvents, this);
      this.unfold = bind(this.unfold, this);
      this.show = bind(this.show, this);
      this.visible = false;
    }

    Infopanel.prototype.show = function (closed) {
      if (closed == null) {
        closed = false;
      }
      this.elem.parent().addClass("visible");
      if (closed) {
        return this.close();
      } else {
        return this.open();
      }
    };

    Infopanel.prototype.unfold = function () {
      this.elem.toggleClass("unfolded");
      return false;
    };

    Infopanel.prototype.updateEvents = function () {
      this.elem.off("click");
      this.elem.find(".close").off("click");
      this.elem.find(".line").off("click");
      this.elem.find(".line").on("click", this.unfold);
      if (this.elem.hasClass("closed")) {
        return this.elem.on("click", (function (_this) {
          return function () {
            _this.onOpened();
            return _this.open();
          };
        })(this));
      } else {
        return this.elem.find(".close").on("click", (function (_this) {
          return function () {
            _this.onClosed();
            return _this.close();
          };
        })(this));
      }
    };

    Infopanel.prototype.hide = function () {
      return this.elem.parent().removeClass("visible");
    };

    Infopanel.prototype.close = function () {
      this.elem.addClass("closed");
      this.updateEvents();
      return false;
    };

    Infopanel.prototype.open = function () {
      this.elem.removeClass("closed");
      this.updateEvents();
      return false;
    };

    Infopanel.prototype.setTitle = function (line1, line2) {
      this.elem.find(".line-1").text(line1);
      return this.elem.find(".line-2").text(line2);
    };

    Infopanel.prototype.setClosedNum = function (num) {
      return this.elem.find(".closed-num").text(num);
    };

    Infopanel.prototype.setAction = function (title, func) {
      const button = this.elem.find(".button").off("click").toggle(!!title);
      if (title) button.text(title).on("click", func);
    };

    return Infopanel;

  })();

  window.Infopanel = Infopanel;

}).call(this);

/* ---- Loading.coffee ---- */


(function () {
  var Loading,
    slice = [].slice;

  Loading = (function () {
    function Loading(wrapper) {
      this.wrapper = wrapper;
      this.watchdog_timer = null;
      this.pre_stage = null;
      this.tor_waiting = false;
      this.retry_timer = null;
      this.clone_status = null;
      if (window.show_loadingscreen) {
        this.showScreen();
      }
      this.timer_hide = null;
      this.timer_set = null;
    }

    Loading.prototype.setProgress = function (percent) {
      var _this = this;
      if (this.timer_hide) {
        clearTimeout(this.timer_hide);
        this.timer_hide = null;
      }
      if (percent < (this.progress_percent || 0)) {
        return; // never step backwards (events can arrive out of order)
      }
      this.progress_percent = percent;
      this.progress_hidden = false;
      return this.timer_set = RateLimit(500, function () {
        if (_this.progress_hidden) {
          return;
        }
        return $(".progressbar").css({
          "transform": "scaleX(" + (parseInt(_this.progress_percent * 100) / 100) + ")"
        }).css("opacity", "1").css("display", "block");
      });
    };

    Loading.prototype.hideProgress = function () {
      if (this.progress_hidden !== false) return;
      this.log("hideProgress");
      // Leave the RateLimit timer alone; the pending call checks this flag.
      this.progress_hidden = true;
      this.progress_percent = 0;
      return this.timer_hide = setTimeout(((function (_this) {
        return function () {
          return $(".progressbar").css({
            "transform": "scaleX(1)"
          }).css("opacity", "0").hideLater(1000);
        };
      })(this)), 300);
    };

    Loading.STAGES = ["Finding this xite", "Getting xite information", "Downloading the xite", "Opening your xite"];

    // The centered stage ticker: previous action faded above, the current one
    // big in the middle with a live detail line, the next faded below.
    Loading.prototype.setStage = function (index, detail, is_error) {
      if (index < (this.stage_index || 0)) {
        return; // never step backwards (events can arrive out of order)
      }
      if (this.pre_stage && index === (this.stage_index || 0)) {
        // A pre-stage ("Connecting to Tor") stands in for this stage: keep
        // its label and only refresh the detail line.
        return this.renderStage(this.pre_stage, detail, "next: " + Loading.STAGES[index], is_error, "");
      }
      if (index !== this.stage_index) {
        // A real stage replaces any pre-stage, and peers or files arriving
        // means the Tor wait is over whether or not the node said so.
        this.pre_stage = null;
        this.tor_waiting = false;
      }
      this.stage_index = index;
      return this.renderStageIndex(index, detail, is_error);
    };

    Loading.prototype.renderStageIndex = function (index, detail, is_error) {
      var stages = Loading.STAGES;
      return this.renderStage(stages[index], detail, index + 1 < stages.length ? "next: " + stages[index + 1] : "", is_error, index > 0 ? stages[index - 1] : "");
    };

    // Writes the ticker. The label only pops in when it changes. Nothing is
    // named above the first stage (there is no earlier step), and "next:" is
    // dropped while an error is showing.
    Loading.prototype.renderStage = function (label, detail, next, is_error, prev) {
      var current;
      if (!this.stage_el || this.stage_el.length === 0) {
        this.stage_el = $(
          "<div class='loading-stage' role='status' aria-live='polite' aria-atomic='true'>" +
          "<div class='stage stage-prev' aria-hidden='true'></div>" +
          "<h1 class='stage stage-current'></h1>" +
          "<p class='stage stage-detail'></p>" +
          "<div class='stage stage-next'></div>" +
          "</div>"
        ).insertBefore(".loading-card .loading-steps");
        $(".loadingscreen").addClass("staged");
      }
      current = this.stage_el.find(".stage-current");
      this.stage_el.find(".stage-prev").text(prev || "");
      this.stage_el.find(".stage-next").text(is_error ? "" : (next || ""));
      if (current.text() !== label) {
        current.text(label);
        // Re-trigger the pop animation.
        current.removeClass("pop");
        void current[0].offsetWidth;
        current.addClass("pop");
      }
      current.toggleClass("error", !!is_error);
      $(".loading-card").toggleClass("needs-attention", !!is_error);
      var index = this.stage_index || 0;
      for (var step = 0; step < 4; step++) {
        $(".loading-step-" + step).toggleClass("current", step === index)
          .toggleClass("complete", step < index).attr("aria-current", step === index ? "step" : null);
      }
      return this.stage_el.find(".stage-detail").text(detail || "");
    };

    // A step before "Searching for peers": the name lookup in resolving mode,
    // or the Tor wait. Same ticker, same element, so the page reload after a
    // lookup does not visibly restart the screen.
    Loading.prototype.setPreStage = function (label, detail, is_error) {
      if (label !== this.pre_stage) {
        // The label can carry the name being looked up, which comes from the
        // address bar. It is set as text and never parsed as markup.
        var line = this.printLine("<span class='console-label'></span>", is_error ? "error" : "normal");
        if (line) line.find(".console-label").text(label);
      }
      this.pre_stage = label;
      return this.renderStage(label, detail, "next: " + Loading.STAGES[this.stage_index || 0], is_error, "");
    };

    // Back to the numbered stage the pre-stage stood in for.
    Loading.prototype.clearPreStage = function (detail) {
      this.pre_stage = null;
      this.stage_index = this.stage_index || 0;
      return this.renderStageIndex(this.stage_index, detail, false);
    };

    // ["waiting_tor", status]: the clone is parked until Tor is up. The peer
    // watchdog pauses meanwhile, since no peer can turn up before the wait
    // ends.
    Loading.prototype.setTorWait = function (status) {
      var detail;
      if (status === "Bootstrapping") {
        detail = "Tor may take a few minutes on a slow connection. This page will continue when it is ready.";
      } else if (status === "Failed" || status === "Recovering") {
        detail = "Tor is reconnecting. Waiting for an available route to the xite.";
      } else {
        return this.endTorWait(""); // OK, Always or Disabled: the wait is over
      }
      this.tor_waiting = true;
      this.clearWatchdog();
      return this.setPreStage("Connecting to Tor", detail);
    };

    Loading.prototype.endTorWait = function (detail) {
      if (!this.tor_waiting) {
        return;
      }
      this.tor_waiting = false;
      this.clearPreStage(detail);
      return this.startWatchdog();
    };

    // Silence is normal for rare xites. Keep explaining a long wait without
    // diagnosing a broken connection or creating a separate retry schedule.
    Loading.prototype.startWatchdog = function () {
      var _this = this;
      this.clearWatchdog();
      if (window.resolving_host || this.tor_waiting || !this.screen_visible || this.stage_index === 3) {
        return;
      }
      return this.watchdog_timer = setTimeout(function () {
        _this.watchdog_timer = null;
        if (_this.tor_waiting || !_this.screen_visible) return;
        if (!_this.clone_status || (_this.clone_status.state !== "waiting" && _this.clone_status.state !== "paused")) {
          var detail = (_this.stage_index || 0) < 2
            ? "Still searching. Rare xites can take longer to find. You can leave this tab open."
            : "Waiting for the next files. Downloaded files are kept while peers reconnect.";
          _this.setStage(_this.stage_index || 0, detail);
        }
        _this.startWatchdog();
      }, 30000);
    };

    Loading.prototype.clearWatchdog = function () {
      if (this.watchdog_timer) {
        clearTimeout(this.watchdog_timer);
        this.watchdog_timer = null;
      }
    };

    // A peer or file event restarts the quiet-wait timer.
    Loading.prototype.noteProgress = function () {
      this.clearWatchdog();
      return this.startWatchdog();
    };

    // Plain-language reason for a failed download, from the node's reason
    // code. Null when the code is unknown, so the caller keeps its old text.
    Loading.prototype.failureText = function (reason, tor_status) {
      var text;
      if (reason === "no_peers") {
        text = "No reachable peer has been found yet. Less common xites can take longer to find.";
        if (tor_status === "Failed") {
          text += " Tor is reconnecting. EpixNet will keep looking for an available route.";
        }
        return text;
      } else if (reason === "private_unavailable" || reason === "tor_unavailable") {
        return "Waiting for a private route. Direct peer connections are disabled.";
      } else if (reason === "offline" || reason === "offline_policy") {
        return "EpixNet is in offline mode.";
      } else if (reason === "files_unavailable") {
        return "Waiting for peers that have the remaining files. Files already downloaded are kept.";
      } else if (reason === "content_unverified") {
        return "The xite's files didn't verify. EpixNet will try again automatically.";
      }
      return null;
    };

    Loading.prototype.stopRetryCountdown = function () {
      if (this.retry_timer) clearInterval(this.retry_timer);
      this.retry_timer = null;
      $(".loading-retry-note").text("");
    };

    Loading.prototype.renderRetryCountdown = function () {
      var status = this.clone_status;
      if (!status || status.state !== "waiting" || !this.screen_visible) return;
      var deadline = status.next_retry_at;
      var text = "EpixNet will try again automatically. You can leave this tab open.";
      if (typeof deadline === "number" && isFinite(deadline) && deadline > 0) {
        var seconds = Math.max(0, Math.ceil(deadline - Date.now() / 1000));
        text = seconds > 0 ? "Next automatic attempt in " + seconds + "s" : "Waiting for the next automatic attempt…";
      }
      $(".loading-retry-note").text(text);
    };

    Loading.prototype.showCloneStatus = function (status) {
      if (!status || !this.screen_visible) return;
      if (this.clone_status && status.attempt < this.clone_status.attempt) return;
      var previous = this.clone_status;
      this.clone_status = status;
      this.stopRetryCountdown();
      $(".loading-retry-status").attr("data-state", status.state);
      $(".loading-auto-label").text("Automatic retries are on");
      $(".loading-auto-help").text("EpixNet keeps trying until this xite is ready or you remove it.");
      // The last worker snapshot can disappear at commit. Only the node's
      // verified completion lets us finish a previously measured file count.
      if (status.state === "complete" && this.files_total > 0 && this.files_done < this.files_total) {
        this.setTransfer(this.files_total, this.files_total, 0);
      }
      if (status.state !== "downloading") {
        $(".transfer-peers").text(status.state === "complete" ? "Ready to open" : "Downloaded files are kept");
      }
      var attempt = status.attempt || 1;
      var attemptLabel = attempt > 1 ? "Attempt " + attempt : "First connection";
      if ($(".loading-attempt").text() !== attemptLabel) $(".loading-attempt").text(attemptLabel);
      // The final file can arrive before the node finishes registering
      // the xite. Keep real failures and scheduled retries visible.
      var filesReceived = this.files_total > 0 && this.files_done === this.files_total;
      var privateWait = status.reason === "private_bootstrapping";
      var routeWait = privateWait || status.reason === "tor_bootstrapping";
      if (filesReceived && (status.state === "downloading" ||
          (status.state === "waiting" && !status.next_retry_at && (!status.reason || routeWait)))) {
        this.clearWatchdog();
        this.pre_stage = null;
        this.tor_waiting = false;
        $(".transfer-peers").text("Files received");
        $(".loading-auto-label").text("Preparing the page");
        $(".loading-auto-help").text("The page will open automatically.");
        this.renderStage("Finishing the download", "EpixNet is preparing the downloaded files.", "", false, "");
      } else if (status.state === "waiting" && privateWait) {
        this.tor_waiting = true;
        this.clearWatchdog();
        this.setPreStage("Connecting privately", "This xite will use the first available private route.");
      } else if (status.state === "waiting" && routeWait) {
        this.setTorWait("Bootstrapping");
      } else if (status.state === "waiting") {
        this.clearWatchdog();
        this.pre_stage = null;
        this.tor_waiting = false;
        this.renderStage("Waiting for a peer", this.failureText(status.reason) ||
          "This xite is taking a little longer to reach. Files already downloaded are kept.", "", false, "");
        this.renderRetryCountdown();
        var _this = this;
        if (typeof status.next_retry_at === "number") {
          this.retry_timer = setInterval(function () { _this.renderRetryCountdown(); }, 1000);
        }
      } else if (status.state === "paused") {
        this.clearWatchdog();
        var offline = status.reason === "offline" || status.reason === "offline_policy";
        $(".loading-auto-label").text(offline ? "Downloads are paused" : "Waiting for a connection");
        $(".loading-retry-note").text(offline
          ? "Turn off offline mode in Connection settings to continue."
          : "Downloads continue automatically when a route is available.");
        $(".loading-auto-help").text(offline ? "Your downloaded files are kept."
          : "You can review your connection settings while you wait.");
        this.renderStage(offline ? "Offline mode" : "Connection paused",
          this.failureText(status.reason) || "Check Connection settings to continue.", "", true, "");
      } else if (status.state === "complete") {
        $(".loading-auto-label").text("Your xite is ready");
        $(".loading-auto-help").text("Opening the downloaded page…");
        this.setStage(3, "The files are ready. Opening the page…");
        this.clearWatchdog();
      } else if (status.state === "discovering" || status.state === "downloading") {
        if (!previous || attempt > (previous.attempt || 1) || previous.state === "waiting" || previous.state === "paused") {
          this.stage_index = status.state === "downloading" ? 2 : 0;
          this.pre_stage = null;
          this.tor_waiting = false;
        }
        if (status.state === "downloading") {
          $(".loading-auto-label").text("Downloading automatically");
          $(".loading-retry-note").text("Progress is saved as files arrive.");
          this.setStage(2, "Downloading the files needed to open this xite.");
        } else {
          $(".loading-retry-note").text(attempt > 1
            ? "Searching again automatically. Your progress is kept."
            : "No action needed. EpixNet will keep looking.");
          var foundPeers = status.peers > 0;
          this.setStage(foundPeers ? Math.max(1, this.stage_index || 0) : (this.stage_index || 0), foundPeers
            ? "Requesting xite information from peers."
            : "Looking for people sharing this xite. Rare xites may take longer.");
        }
        this.startWatchdog();
      }
    };

    Loading.prototype.setTransfer = function (done, total, peers) {
      if (!(total > 0)) return;
      done = Math.max(0, Math.min(total, done));
      if (done < (this.files_done || 0)) return;
      this.files_done = done;
      this.files_total = total;
      $(".loading-transfer").prop("hidden", false);
      $(".transfer-count").text(done + " of " + total + " files");
      $(".transfer-peers").text(peers > 0 ? peers + (peers === 1 ? " peer sending files" : " peers sending files") : "Downloaded files are kept");
      $(".transfer-track").attr("aria-valuenow", done).attr("aria-valuemax", total)
        .attr("aria-valuetext", done + " of " + total + " files downloaded");
      $(".transfer-fill").css("width", (done / total * 100) + "%");
    };

    // Seconds spent in the current lookup state. The node's `since` is a
    // unix time; it is used when it is sane (same device, usually), else a
    // local clock from the first sighting of the state stands in.
    Loading.prototype.stateElapsed = function (status) {
      var now = Date.now() / 1000;
      if (status.state !== this.resolve_state) {
        this.resolve_state = status.state;
        this.resolve_state_since = now;
      }
      if (typeof status.since === "number" && status.since > 0 && status.since <= now) {
        return now - status.since;
      }
      return now - this.resolve_state_since;
    };

    Loading.TRUST_LABEL = "Checking the Epix name registry";

    // Why the registry check is waiting, by the node's trust_cause.
    Loading.TRUST_WAIT = {
      sources: {
        label: "Waiting for the name registry",
        detail: "The Epix name servers are slow to answer. EpixNet keeps trying and gives them more time."
      },
      disagreement: {
        label: Loading.TRUST_LABEL,
        detail: "The Epix name servers gave different answers. EpixNet is checking again and will not open a name it cannot verify."
      },
      storage: {
        label: Loading.TRUST_LABEL,
        detail: "EpixNet could not update its registry checkpoint in its data folder. If the folder is writable and the disk is not full, open Connection activity for the reason."
      },
      route: {
        label: "Connecting privately",
        detail: "The name registry is checked as soon as the private route is ready."
      }
    };

    // " Reached 1 of 4 name servers." once the node has counted them.
    Loading.prototype.sourcesReachedText = function (status) {
      if (typeof status.sources_total !== "number") return "";
      return " Reached " + (status.sources_reachable || 0) + " of " + status.sources_total + " name servers.";
    };

    // A rounded size for the node's clock offset in seconds, such as
    // "about 3 minutes". The offset includes up to a minute of normal lag, so
    // it is never shown exactly. Hours are rounded to the half hour, the step
    // that time zones differ by. With `at_least` the offset is a lower bound
    // (the node sends one only above 90 seconds) and is rounded down, as in
    // "at least 49 minutes". Empty when the node sent no number.
    Loading.prototype.clockOffsetText = function (seconds, at_least) {
      if (typeof seconds !== "number" || !isFinite(seconds)) return "";
      var size = Math.abs(seconds);
      var lead = at_least ? "at least " : "about ";
      var whole = at_least ? Math.floor : Math.round;
      if (size < 120) return lead + "a minute";
      if (size < 5400) return lead + whole(size / 60) + " minutes";
      if (size < 172800) return lead + whole(size / 1800) / 2 + " hours";
      if (size < 31536000) return lead + whole(size / 86400) + " days";
      return "more than a year";
    };

    // Whether a clock offset looks like a wrong time zone. Nearly all zones
    // differ by whole or half hours. The few on a 45-minute step keep the
    // plain advice: a quarter-hour rule would match twice as many unrelated
    // offsets. A device on the wrong zone whose time was set by hand shows
    // the right local time, so its owner sees nothing to correct. True within
    // three minutes of such a step (the offset carries up to a minute of
    // normal lag), up to 23 hours: a gap of a whole day is a wrong date.
    Loading.prototype.clockOffsetLooksLikeTimeZone = function (seconds) {
      if (typeof seconds !== "number" || !isFinite(seconds)) return false;
      var size = Math.abs(seconds);
      var rest = size % 1800;
      return size >= 1620 && size <= 82980 && (rest <= 180 || rest >= 1620);
    };

    // The fixed label, detail and note for a registry check that is waiting
    // on a known cause. Null when the node named none: the caller keeps its
    // default text. A wrong clock outranks every other cause. A slow clock
    // "looks" slow: the number is a measurement, not a fact. A fast clock is
    // not asserted at all, because a paused chain reads exactly the same, so
    // that text is true in both cases and tells the user when to do nothing.
    // An offset on an hour step adds the time zone to the advice. A slow
    // offset that the node marks as a floor was measured against its stored
    // pin: the real gap is larger, so the size is "at least" and says nothing
    // about time zones.
    Loading.prototype.trustWaitText = function (status) {
      if (status.clock === "slow" || status.clock === "fast") {
        var floor = status.clock === "slow" && status.clock_offset_floor === true;
        var size = this.clockOffsetText(status.clock_offset_secs, floor);
        var zone = !floor && this.clockOffsetLooksLikeTimeZone(status.clock_offset_secs);
        if (status.clock === "fast") {
          return {
            label: "Check this device's clock",
            detail: (size
                ? "The newest registry data is " + size + " old by this device's clock, which is more than EpixNet allows. "
                : "The newest registry data is older than this device's clock allows. ") +
              "Either the clock is fast or the Epix network has paused. " +
              (zone
                ? "If the date, time and time zone are right there is nothing to do. "
                : "If the date and time are right there is nothing to do. ") +
              "EpixNet keeps checking.",
            note: zone
              ? "If the clock is wrong, check the time zone and turn on automatic date and time in the system settings."
              : "If the clock is wrong, turn on automatic date and time in the system settings."
          };
        }
        return {
          label: "Check this device's clock",
          detail: "This device's clock looks " + (size ? size + " " : "") + "slow. " +
            (zone
              ? "A gap this close to a whole or half hour usually means the time zone is set wrong, " +
                "even when the time shown looks right. "
              : "") +
            "The name registry can only be checked when the date and time are right. " +
            "EpixNet continues by itself once the clock is corrected.",
          note: zone
            ? "Check the time zone and turn on automatic date and time in the system settings. " +
              "If the time shown is then wrong, change the time zone, not the time."
            : "Turn on automatic date and time in the system settings."
        };
      }
      var cause = status.trust_cause;
      if (typeof cause !== "string" || !Object.prototype.hasOwnProperty.call(Loading.TRUST_WAIT, cause)) {
        return null;
      }
      var text = Loading.TRUST_WAIT[cause];
      return {
        label: text.label,
        detail: text.detail + (cause === "sources" ? this.sourcesReachedText(status) : ""),
        note: null
      };
    };

    // One console line with the node's own words for the registry wait, for
    // bug reports. It prints once per explanation, since the detail changes
    // on every retry. The detail can carry server text, so it is set as text
    // and never parsed as markup.
    Loading.prototype.noteTrustDetail = function (status) {
      var key = (status.clock || "") + "/" + (status.trust_cause || "");
      if (key !== this.trust_note_key) {
        this.trust_note_key = key;
        this.trust_note_printed = false;
      }
      var detail = status.detail;
      if (this.trust_note_printed || typeof detail !== "string" || detail === "") return;
      var line = this.printLine("Name registry detail: <span class='console-detail'></span>");
      if (!line) return;
      this.trust_note_printed = true;
      line.find(".console-detail").text(detail.length > 300 ? detail.slice(0, 300) + "\u2026" : detail);
    };

    // Resolving mode: the name is still being looked up, so the ticker shows
    // the lookup steps in place of the peer stages. The texts live here; the
    // node's own detail string is only a last resort, and always under a
    // label.
    Loading.prototype.showResolveStatus = function (status) {
      var host = window.resolving_host;
      var state = status.state;
      var reason = status.reason;
      var label = "Looking up " + host;
      var detail = "EpixNet is checking the name registry automatically.";
      var is_error = false;
      var paused = false;
      var note = "The page opens automatically when the name is found.";
      if (state === "waiting_network") {
        label = "Waiting for the name registry";
        detail = "The Epix name servers haven't answered yet. EpixNet will keep checking automatically.";
      } else if (state === "establishing_trust") {
        var elapsed = this.stateElapsed(status);
        var wait = this.trustWaitText(status) || {
          label: Loading.TRUST_LABEL,
          detail: "This can take a few minutes the first time. EpixNet will continue automatically." +
            (elapsed >= 45 ? this.sourcesReachedText(status) : "")
        };
        label = wait.label;
        detail = wait.detail;
        note = wait.note || note;
      } else if (state === "failed") {
        if (reason === "not_found") {
          label = "Waiting for this name";
          detail = "No xite is registered under this name yet. EpixNet will keep checking. You can also check the spelling.";
        } else if (reason === "offline_policy") {
          label = "Offline mode";
          detail = "EpixNet is in offline mode, so only xites already on this device open.";
          note = "Change offline mode in Connection settings to continue.";
          paused = true;
        } else if (reason === "tor_required") {
          label = "Connecting to Tor";
          detail = "The name lookup will continue when Tor is available.";
          if (status.tor_status === "Failed") {
            detail = "Tor is reconnecting. The name lookup will continue when it is available.";
          }
        } else if (reason === "mistyped_address") {
          label = "Mistyped address";
          detail = host + " looks like an epix1 address, but its checksum does not match.";
          note = "Check the address to continue.";
          paused = true;
          is_error = true;
        } else {
          label = "Waiting for the name registry";
          detail = status.detail || "The name lookup hasn't completed yet.";
          detail += " EpixNet will try again automatically.";
        }
      } else if (reason === "rpc_error") {
        detail = "The Epix name service didn't answer. Trying again automatically.";
      } else if (reason === "bad_answer") {
        detail = "A name server returned an invalid answer. Checking another one automatically.";
      }
      $(".loading-retry-status").attr("data-state", paused ? "paused" : "discovering");
      $(".loading-auto-label").text(paused ? "Connection paused" : "Automatic lookup is on");
      $(".loading-attempt").text(status.attempts > 1 ? "Attempt " + status.attempts : "First lookup");
      $(".loading-retry-note").text(note);
      $(".loading-auto-help").text(paused ? "" : "You can leave this tab open while EpixNet keeps checking.");
      var rendered = this.setPreStage(label, detail, is_error);
      if (state === "establishing_trust") {
        this.noteTrustDetail(status);
      }
      return rendered;
    };

    Loading.prototype.showScreen = function () {
      $(".loadingscreen").css("display", "block").addClassLater("ready");
      this.screen_visible = true;
      // The floating home button would only reload this same page while the
      // homepage (or a name still resolving) is loading.
      if (window.is_homepage || window.resolving_host) {
        $(".fixbutton").addClass("fixbutton-hidden");
      }
      $(".loading-address").text(window.resolving_host || window.address || "Opening a xite");
      $(".loading-details").on("toggle", function () {
        var log = $(this).find(".console")[0];
        if (this.open && log) log.scrollTop = log.scrollHeight;
      });
      this.printLine("Connecting to EpixNet…");
      if (window.resolving_host) {
        return this.showResolveStatus({state: "idle"});
      }
      this.setStage(0, "Looking for people sharing this xite. Rare xites may take longer.");
      return this.startWatchdog();
    };

    Loading.prototype.showTooLarge = function (xite_info) {
      var button, line;
      this.log("Displaying large xite confirmation");
      $(".loading-details").prop("open", true);
      if ($(".console .button-setlimit").length === 0) {
        line = this.printLine("Xite size: <b>" + (parseInt(xite_info.settings.size / 1024 / 1024)) + "MB</b> is larger than default allowed " + (parseInt(xite_info.size_limit)) + "MB", "warning");
        button = $("<a href='#Set+limit' class='button button-setlimit'>" + ("Open xite and set size limit to " + xite_info.next_size_limit + "MB") + "</a>");
        button.on("click", (function (_this) {
          return function () {
            button.addClass("loading");
            return _this.wrapper.setSizeLimit(xite_info.next_size_limit);
          };
        })(this));
        line.after(button);
        return setTimeout(((function (_this) {
          return function () {
            return _this.printLine('Ready.');
          };
        })(this)), 100);
      }
    };

    Loading.prototype.showTrackerTorBridge = function (server_info) {
      var button, line;
      $(".loading-details").prop("open", true);
      if ($(".console .button-settrackerbridge").length === 0 && !server_info.tor_use_meek_bridges) {
        line = this.printLine("Tracker connection error detected.", "error");
        button = $("<a href='#Enable+Tor+bridges' class='button button-settrackerbridge'>" + "Use Tor meek bridges for tracker connections" + "</a>");
        button.on("click", (function (_this) {
          return function () {
            button.addClass("loading");
            _this.wrapper.ws.cmd("configSet", ["tor_use_bridges", ""]);
            _this.wrapper.ws.cmd("configSet", ["trackers_proxy", "tor"]);
            _this.wrapper.ws.cmd("siteUpdate", {
              address: _this.wrapper.xite_info.address,
              announce: true
            });
            _this.wrapper.reloadIframe();
            return false;
          };
        })(this));
        line.after(button);
        if (!server_info.tor_has_meek_bridges) {
          button.addClass("disabled");
          return this.printLine("No meek bridge support in your client, please <a href='https://github.com/HelloEpixNet/EpixNet#how-to-join'>download the latest bundle</a>.", "warning");
        }
      }
    };

    Loading.prototype.hideScreen = function () {
      this.log("hideScreen");
      this.clearWatchdog();
      this.stopRetryCountdown();
      $(".fixbutton").removeClass("fixbutton-hidden");
      if (!$(".loadingscreen").hasClass("done")) {
        if (this.screen_visible) {
          $(".loadingscreen").addClass("done").removeLater(2000);
        } else {
          $(".loadingscreen").remove();
        }
      }
      return this.screen_visible = false;
    };

    Loading.prototype.print = function (text, type) {
      var last_line;
      if (type == null) {
        type = "normal";
      }
      if (!this.screen_visible) {
        return false;
      }
      $(".loadingscreen .console .cursor").remove();
      last_line = $(".loadingscreen .console .console-line:last-child");
      if (type === "error") {
        text = "<span class='console-error'>" + text + "</span>";
      }
      return last_line.html(last_line.html() + text);
    };

    Loading.prototype.printLine = function (text, type) {
      var line;
      if (type == null) {
        type = "normal";
      }
      if (!this.screen_visible) {
        return false;
      }
      $(".loadingscreen .console .cursor").remove();
      if (type === "error") {
        text = "<span class='console-error'>" + text + "</span>";
      } else {
        text = text + "<span class='cursor'> </span>";
      }
      var activity = $(".loadingscreen .console")[0];
      var follow = activity && activity.scrollHeight - activity.scrollTop - activity.clientHeight < 24;
      line = $("<div class='console-line'>" + text + "</div>").appendTo(".loadingscreen .console");
      if (follow) activity.scrollTop = activity.scrollHeight;
      if (type === "warning") {
        line.addClass("console-warning");
      }
      return line;
    };

    Loading.prototype.log = function () {
      var args;
      args = 1 <= arguments.length ? slice.call(arguments, 0) : [];
      return console.log.apply(console, ["[Loading]"].concat(slice.call(args)));
    };

    return Loading;

  })();

  window.Loading = Loading;

}).call(this);

/* ---- Notifications.coffee ---- */


(function () {
  var Notifications,
    slice = [].slice;

  Notifications = (function () {
    function Notifications(elem1) {
      this.elem = elem1;
      this;
    }

    Notifications.prototype.test = function () {
      setTimeout(((function (_this) {
        return function () {
          _this.add("connection", "error", "Connection lost to <b>UiServer</b> on <b>localhost</b>!");
          return _this.add("message-Anyone", "info", "New  from <b>Anyone</b>.");
        };
      })(this)), 1000);
      return setTimeout(((function (_this) {
        return function () {
          return _this.add("connection", "done", "<b>UiServer</b> connection recovered.", 5000);
        };
      })(this)), 3000);
    };

    Notifications.prototype.add = function (id, type, body, timeout) {
      var elem, i, len, ref, width;
      if (timeout == null) {
        timeout = 0;
      }
      id = id.replace(/[^A-Za-z0-9-]/g, "");
      ref = $(".notification-" + id);
      for (i = 0, len = ref.length; i < len; i++) {
        elem = $(ref[i]);
        // This toast takes the older one's place. A dialog still open there
        // can never be answered any more: it ends as if dismissed, so whoever
        // waits on it stops waiting. One already closing has its answer.
        if (!elem.data("closing")) {
          elem.triggerHandler("displaced");
        }
        this.close(elem);
      }
      elem = $(".notification.template", this.elem).clone().removeClass("template");
      elem.addClass("notification-" + type).addClass("notification-" + id);
      if (type === "progress") {
        elem.addClass("notification-done");
      }
      if (type === "error") {
        $(".notification-icon", elem).html("!");
      } else if (type === "done") {
        $(".notification-icon", elem).html("<div class='icon-success'></div>");
      } else if (type === "progress") {
        $(".notification-icon", elem).html("<div class='icon-success'></div>");
      } else if (type === "ask") {
        $(".notification-icon", elem).html("?");
      } else {
        $(".notification-icon", elem).html("i");
      }
      if (typeof body === "string") {
        $(".body", elem).html("<div class='message'><span class='multiline'>" + body + "</span></div>");
      } else {
        $(".body", elem).html("").append(body);
      }
      elem.appendTo(this.elem);
      if (timeout) {
        $(".close", elem).remove();
        setTimeout(((function (_this) {
          return function () {
            return _this.close(elem);
          };
        })(this)), timeout);
      }
      width = Math.min(elem.outerWidth() + 50, 580);
      if (!timeout) {
        width += 20;
      }
      if (elem.outerHeight() > 55) {
        elem.addClass("long");
      }
      elem.css({
        "width": "50px",
        "transform": "scale(0.01)"
      });
      elem.animate({
        "scale": 1
      }, 800, "easeOutElastic");
      elem.animate({
        "width": width
      }, 700, "easeInOutCubic");
      $(".body", elem).css({
        "width": width - 50
      });
      $(".body", elem).cssLater("box-shadow", "0px 0px 5px rgba(0,0,0,0.1)", 1000);
      $(".close, .button", elem).on("click", (function (_this) {
        return function () {
          _this.close(elem);
          return false;
        };
      })(this));
      $(".select", elem).on("click", (function (_this) {
        return function () {
          return _this.close(elem);
        };
      })(this));
      $("input", elem).on("keyup", (function (_this) {
        return function (e) {
          if (e.keyCode === 13) {
            return _this.close(elem);
          }
        };
      })(this));
      return elem;
    };

    Notifications.prototype.close = function (elem) {
      elem.data("closing", true);
      elem.stop().animate({
        "width": 0,
        "opacity": 0
      }, 700, "easeInOutCubic");
      return elem.slideUp(300, (function () {
        return elem.remove();
      }));
    };

    Notifications.prototype.log = function () {
      var args;
      args = 1 <= arguments.length ? slice.call(arguments, 0) : [];
      return console.log.apply(console, ["[Notifications]"].concat(slice.call(args)));
    };

    return Notifications;

  })();

  window.Notifications = Notifications;

}).call(this);

/* ---- Wrapper.coffee ---- */


(function () {
  var Wrapper, cmdError, origin, page_id, proto, ws_url,
    bind = function (fn, me) { return function () { return fn.apply(me, arguments); }; },
    indexOf = [].indexOf || function (item) { for (var i = 0, l = this.length; i < l; i++) { if (i in this && this[i] === item) return i; } return -1; },
    slice = [].slice;

  // A failed command comes back as a result of {error: "..."} (a top-level
  // `error` is dropped by callback-mode ws.cmd), so that is where the reason
  // lives. Anything else unexpected is still worth showing verbatim.
  cmdError = function (res) {
    if (res && res.error) {
      return res.error;
    }
    if (typeof res === "string") {
      return res;
    }
    return "unknown error";
  };

  // Both signing surfaces share one choice for the bound root. Never derive
  // enrollment from an editable file, a checkbox or a publish acknowledgement.
  class HybridSigning {
    constructor(wrapper) {
      this.wrapper = wrapper;
      this.locked = false;
      this.native = false;
      this.requested = false;
      this.busy = false;
    }

    refresh() {
      const info = this.wrapper.xite_info;
      if (!info) return;
      const root = info.content || {};
      const publisher = root.epix_publisher;
      if (publisher && publisher.ml_dsa_65) {
        this.locked = true;
        if (publisher.v === 2) this.native = true;
      }
      const quorum = Number(root.signs_required) > 1;
      if (this.locked || quorum || window.ui_restrict) this.requested = false;
      const path = document.getElementById("input-contents");
      this.render("checkbox-hybrid", !path || path.value !== "content.json", quorum);
      this.render("infopanel-hybrid", !!this.wrapper.queued_notice, quorum);
    }

    render(id, hidden, quorum) {
      const input = document.getElementById(id);
      if (!input) return;
      const section = input.closest(".hybrid-signing");
      section.hidden = hidden || !!window.ui_restrict;
      input.checked = this.locked || this.requested;
      input.disabled = this.locked || this.busy || quorum;
      input.onchange = () => {
        if (!input.disabled) this.requested = input.checked;
        this.refresh();
      };
      // Enrollment is a choice only while the root has no publisher.
      input.closest("label").hidden = this.locked;
      const status = section.querySelector(".hybrid-status");
      status.hidden = !this.locked;
      const mode = status.querySelector(".hybrid-mode");
      const text = this.native ? "Built in" : "Enabled";
      if (mode.textContent !== text) mode.textContent = text;
      section.querySelector(".hybrid-hint").textContent = this.hint(quorum);
    }

    plain(value) {
      return $("<span>").text(String(value)).html();
    }

    hint(quorum) {
      if (this.native) return "This address requires both secp256k1 and post-quantum ML-DSA-65 signatures on every root update.";
      if (this.locked) return "Every root update requires both secp256k1 and post-quantum ML-DSA-65 signatures.";
      if (quorum) return "Enrollment requires a single owner approval.";
      return "Adds a post-quantum signature. Permanent after signing.";
    }

    // Ask before using even a saved key. A dismissed dialog, failed request
    // or old node must never fall through to an ordinary sign and publish.
    start(publish, refreshSidebar) {
      if (window.ui_restrict || this.busy || this.locked || !this.requested) return;
      this.busy = true;
      this.refresh();
      const wrapper = this.wrapper;
      const address = this.plain(wrapper.xite_info.address);
      wrapper.displayChoice("hybrid-signing",
        "<b>Enable hybrid signing permanently?</b><code class='hybrid-address'>" + address + "</code>" +
        "Back up your node master seed and Xite private key first. " +
        "Once signed, this Xite will require both signatures even if publishing fails. " +
        "Older clients cannot verify these updates.",
        [{caption: "Cancel", value: "cancel", safe: true}, {caption: "Enable and sign", value: "enable-hybrid"}],
        choice => {
          if (choice !== "enable-hybrid" || !this.requested) return this.finish();
          this.withOwnerKey(key => this.sign(key, publish, refreshSidebar));
        });
    }

    withOwnerKey(sign) {
      if (this.wrapper.xite_info.privatekey) return sign("stored");
      let answered = false;
      const answer = key => {
        if (answered) return;
        answered = true;
        if (key && this.requested) sign(key);
        else this.finish();
      };
      this.wrapper.displayPrompt("Enter your Xite private key", "password", "Sign", "",
        answer, () => answer(null), "hybrid-owner-key");
    }

    finish() {
      this.busy = false;
      this.refresh();
    }

    sign(key, publish, refreshSidebar) {
      const wrapper = this.wrapper;
      wrapper.displayProgress("sign", "Signing with both keys…", 0);
      wrapper.ws.cmd("siteSignHybrid", {
        inner_path: "content.json", privatekey: key, update_changed_files: true, keep_missing: true
      }, result => {
        if (result !== "hybrid-v1") {
          this.finish();
          wrapper.displayProgress("sign", "Hybrid signing failed", -1);
          const reason = result === "ok" ? "The node did not confirm hybrid signing." : cmdError(result);
          wrapper.notifications.add("hybrid-error", "error", this.plain(reason));
          return;
        }
        this.locked = true;
        this.finish();
        wrapper.displayProgress("sign", "Hybrid signing enabled", 100);
        if (refreshSidebar) refreshSidebar();
        // Publish the exact root just signed. A publish failure cannot undo
        // local enrollment and retrying publication needs no private key.
        if (publish) wrapper.sitePublish("content.json", response => {
          wrapper.notifications.add("hybrid-publish", "error",
            "Hybrid signing is enabled. Publishing failed. " + this.plain(cmdError(response)));
        });
      });
    }
  }

  // Only the node's session-scoped event can update these cards. A page's
  // request ID, response or notification never identifies a download.
  class PrerequisiteDownloads {
    constructor() {
      this.entries = new Map();
    }

    create({address, title, required}) {
      const card = document.createElement("aside");
      card.className = "notification notification-info prerequisite-download";
      card.innerHTML = `
        <div class="sync-heading"><strong></strong><span class="sync-count"></span></div>
        <bdi></bdi>
        <div class="sync-track" aria-hidden="true"><i></i><i></i><i></i></div>
        <progress hidden></progress>
        <div class="sync-detail"><span role="status"></span><span class="counts"></span></div>
        <button type="button" aria-label="Hide download status" title="Hide download status">×</button>`;
      const name = title.replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "").trim();
      card.querySelector("strong").textContent = required ? "Required Xite" : "Optional Xite";
      card.querySelector("bdi").textContent = name || address;
      const id = card.querySelector(".sync-count");
      id.textContent = address.slice(0, 10) + "…" + address.slice(-6);
      id.title = address;
      card.querySelector("progress").setAttribute("aria-label", "Files downloaded for " + (name || address));
      const entry = { card };
      card.querySelector("button").onclick = () => {
        card.remove();
        entry.card = null; // Keep the dismissal across polling updates.
      };
      document.querySelector(".notifications").appendChild(card);
      this.entries.set(address, entry);
      return entry;
    }

    update(data) {
      if (!data || typeof data.address !== "string" || typeof data.title !== "string" ||
          typeof data.required !== "boolean") return;
      const {address, status} = data;
      let entry = this.entries.get(address);
      if (!entry && status !== "downloading") return;
      if (!entry) entry = this.create(data);
      const remove = () => {
        if (entry.card) entry.card.remove();
        this.entries.delete(address);
      };
      const ready = status === "ready";
      if (ready && entry.ready) return;
      entry.ready = ready;
      clearTimeout(entry.timer);
      if (!ready && status !== "downloading") return remove();
      // Polling stops if the requesting page goes away or its wait expires.
      entry.timer = setTimeout(remove, ready ? 2500 : 15000);
      if (!entry.card) return;
      const info = data.clone_status || {};
      const [stage, label] = this.stage(info, ready);
      const card = entry.card;
      card.classList.toggle("notification-done", ready);
      const text = card.querySelector('[role="status"]');
      if (text.textContent !== label) text.textContent = label;
      const track = card.querySelector(".sync-track");
      Array.from(track.children).forEach((bar, index) => {
        bar.className = index < stage ? "done" : index === stage ? "active" : "";
      });
      this.transfer(card, track, info, ready);
    }

    stage(info, ready) {
      if (ready) return [3, "Ready"];
      if (info.state === "paused") return [0, info.reason === "offline_policy" ? "Offline mode" : "Download paused"];
      if (info.state === "waiting") {
        if (info.reason === "files_unavailable") return [2, "Waiting for remaining files"];
        if (info.reason === "content_unverified") return [1, "Verification failed. Retrying"];
        if (["tor_bootstrapping", "private_bootstrapping", "private_unavailable"].includes(info.reason)) {
          return [0, "Waiting for a private connection"];
        }
        return [0, "Waiting for a peer"];
      }
      if (info.state === "complete") return [2, "Finishing download"];
      if (info.state === "downloading") return [2, "Downloading"];
      if (info.peers > 0) return [1, "Requesting Xite information"];
      return [0, info.state === "discovering" ? "Finding peers" : "Preparing download"];
    }

    transfer(card, track, info, ready) {
      const progress = card.querySelector("progress");
      const counts = [];
      const total = info.started_task_num;
      const left = Math.max(info.tasks, info.bad_files || 0);
      const measured = !ready && Number.isSafeInteger(total) && total > 0 &&
        Number.isSafeInteger(info.tasks) && left >= 0 && left <= total;
      progress.hidden = !measured;
      track.hidden = measured;
      if (measured) {
        progress.max = total;
        progress.value = total - left;
        counts.push(progress.value + " of " + total + (total === 1 ? " file" : " files"));
      }
      const peers = info.peers_serving;
      if (info.state === "downloading" && Number.isSafeInteger(peers) && peers > 0) {
        counts.push(peers + (peers === 1 ? " peer" : " peers"));
      }
      if (info.state === "waiting" && Number.isSafeInteger(info.next_retry_at)) {
        const seconds = Math.ceil(info.next_retry_at - Date.now() / 1000);
        if (seconds > 0) counts.push("Retry in " + seconds + "s");
      }
      card.querySelector(".counts").textContent = counts.length ? " · " + counts.join(" · ") : "";
    }
  }

  Wrapper = (function () {
    function Wrapper(ws_url) {
      this.reloadIframe = bind(this.reloadIframe, this);
      this.setSizeLimit = bind(this.setSizeLimit, this);
      this.updateModifiedPanel = bind(this.updateModifiedPanel, this);
      this.sitePublish = bind(this.sitePublish, this);
      this.siteSign = bind(this.siteSign, this);
      this.onWrapperLoad = bind(this.onWrapperLoad, this);
      this.onPageLoad = bind(this.onPageLoad, this);
      this.updateXiteLinks = bind(this.updateXiteLinks, this);
      this.onCloseWebsocket = bind(this.onCloseWebsocket, this);
      this.onOpenWebsocket = bind(this.onOpenWebsocket, this);
      this.handleMessage = bind(this.handleMessage, this);
      this.cmd = bind(this.cmd, this);
      this.onMessageInner = bind(this.onMessageInner, this);
      this.handleMessageWebsocket = bind(this.handleMessageWebsocket, this);
      this.onMessageWebsocket = bind(this.onMessageWebsocket, this);
      this.verifyEvent = bind(this.verifyEvent, this);
      this.log("Created!");
      this.loading = new Loading(this);
      this.sync_panel = document.getElementById("sync-status");
      this.sync_badge = document.querySelector(".fixbutton-signal");
      if (this.sync_badge) {
        document.addEventListener("visibilitychange", () => this.pollConnectionStatus());
      }
      if (this.sync_panel) {
        if (window.ResizeObserver) {
          new ResizeObserver(function (entries) {
            var height = entries[0].target.offsetHeight;
            if (height > 0) document.body.style.setProperty("--sync-height", height + "px");
          }).observe(this.sync_panel);
        }
        this.sync_panel.querySelector("button").addEventListener("click", (function (_this) {
          return function () {
            _this.sync_dismissed = true;
            _this.sync_panel.hidden = true;
            _this.renderSyncStatus();
          };
        })(this));
      }
      this.notifications = new Notifications($(".notifications"));
      this.infopanel = new Infopanel($(".infopanel"));
      this.hybridSigning = new HybridSigning(this);
      document.addEventListener("visibilitychange", () => this.pollModifiedFiles());
      window.addEventListener("focus", () => this.pollModifiedFiles());
      this.infopanel.onClosed = (function (_this) {
        return function () {
          _this.xite_info.settings.modified_files_notification = false;
          return _this.ws.cmd("siteSetSettingsValue", ["modified_files_notification", false]);
        };
      })(this);
      this.infopanel.onOpened = (function (_this) {
        return function () {
          _this.xite_info.settings.modified_files_notification = true;
          return _this.ws.cmd("siteSetSettingsValue", ["modified_files_notification", true]);
        };
      })(this);
      this.chrome = new WrapperChrome();
      this.fixbutton = new Fixbutton();
      const frame = document.getElementById("inner-iframe");
      this.fileManager = frame.hasAttribute("data-file-manager");
      // The built-in directory has no scripts or Xite message bridge.
      if (!this.fileManager) window.addEventListener("message", this.onMessageInner, false);
      this.inner = frame.contentWindow;
      this.ws = new EpixWebsocket(ws_url);
      this.ws.next_message_id = 1000000;
      this.ws.onOpen = this.onOpenWebsocket;
      this.ws.onClose = this.onCloseWebsocket;
      this.ws.onMessage = this.onMessageWebsocket;
      this.ws.connect();
      this.ws_error = null;
      this.ws_lost_timer = null;
      this.resolve_poll_timer = null;
      this.resolve_inflight = null;
      this.resolve_done = false;
      this.next_cmd_message_id = -1;
      this.xite_info = null;
      this.server_info = null;
      this.event_xite_info = $.Deferred();
      this.inner_loaded = false;
      this.inner_ready = false;
      this.wrapperWsInited = false;
      // Per inner document, see newInnerDocument.
      this.inner_generation = 0;
      this.inner_load_state = null;
      this.inner_probe_id = 0;
      this.inner_probe_counter = 0;
      this.iframe_reload_request = null;
      this.iframe_recovery_pending = false;
      this.xite_error = null;
      this.address = null;
      this.opener_tested = false;
      this.announcer_line = null;
      this.web_notifications = {};
      this.is_title_changed = this.fileManager;
      this.is_viewport_changed = this.fileManager;
      this.allowed_event_constructors = [window.MouseEvent, window.KeyboardEvent, window.PointerEvent];
      window.onload = this.onPageLoad;
      document.getElementById("inner-iframe").addEventListener("load", this.onPageLoad);
      document.getElementById("inner-iframe").addEventListener("load", this.updateXiteLinks);
      this.updateXiteLinks();
      window.onhashchange = (function (_this) {
        return function (e) {
          var src;
          _this.log("Hashchange", window.location.hash);
          if (window.location.hash) {
            src = $("#inner-iframe").attr("src").replace(/#.*/, "") + window.location.hash;
            return $("#inner-iframe").attr("src", src);
          }
        };
      })(this);
      window.onpopstate = (function (_this) {
        return function (e) {
          return _this.sendInner({
            "cmd": "wrapperPopState",
            "params": {
              "href": document.location.href,
              "state": e.state
            }
          });
        };
      })(this);
      $("#inner-iframe").focus();
    }

    Wrapper.prototype.verifyEvent = function (allowed_target, e) {
      var ref;
      if (!e.originalEvent.isTrusted) {
        throw "Event not trusted";
      }
      if (ref = e.originalEvent.constructor, indexOf.call(this.allowed_event_constructors, ref) < 0) {
        throw "Invalid event constructor: " + e.constructor + " not in " + (JSON.stringify(this.allowed_event_constructors));
      }
      if (e.originalEvent.currentTarget !== allowed_target[0]) {
        throw "Invalid event target: " + e.originalEvent.currentTarget + " != " + allowed_target[0];
      }
    };

    Wrapper.prototype.onMessageWebsocket = function (e) {
      var message;
      message = JSON.parse(e.data);
      return this.handleMessageWebsocket(message);
    };

    Wrapper.prototype.handleMessageWebsocket = function (message) {
      var answer, cmd, id, ref, script_tag, type;
      cmd = message.cmd;
      if (cmd === "response") {
        if (this.ws.waiting_cb[message.to] != null) {
          return this.ws.waiting_cb[message.to](message.result);
        } else if (typeof message.to === "number" && message.to >= 1000000) {
          // An answer to one of this chrome's own commands (ids from 1000000
          // up) whose callback was released, such as a recovery nonce request
          // a newer document superseded. It can carry chrome secrets and is
          // nobody's business: never the page's.
          return this.log("Dropping orphaned chrome response", message.to);
        } else {
          return this.sendInner(message);
        }
      } else if (cmd === "notification") {
        type = message.params[0];
        id = "notification-ws-" + message.id;
        if (indexOf.call(message.params[0], "-") >= 0) {
          ref = message.params[0].split("-"), id = ref[0], type = ref[1];
        }
        return this.notifications.add(id, type, message.params[1], message.params[2]);
      } else if (cmd === "progress") {
        return this.actionProgress(message);
      } else if (cmd === "prompt") {
        answer = this.nodeDialogAnswer(message);
        return this.displayPrompt(message.params[0], message.params[1], message.params[2], message.params[3], answer, function () {
          return answer(null);
        });
      } else if (cmd === "confirm") {
        answer = this.nodeDialogAnswer(message);
        return this.displayConfirm(message.params[0], message.params[1], answer, void 0, function () {
          return answer(false);
        });
      } else if (cmd === "setTorProgress") {
        if (this.server_info && this.server_info.tor_status === "Bootstrapping") {
          this.server_info.tor_bootstrap_percent = message.params;
          this.renderSyncStatus();
        }
        return;
      } else if (cmd === "setPrerequisite") {
        if (!this.prerequisites) this.prerequisites = new PrerequisiteDownloads();
        return this.prerequisites.update(message.params);
      } else if (cmd === "setSyncStep") {
        if (this.sync_info && message.params.address === (this.address || window.address) &&
            this.sync_info.address === message.params.address) {
          this.sync_info.sync_step = message.params.step;
          // The node enters checking after authenticating this Xite's peer.
          if (message.params.step === "checking" || message.params.step === "receiving") {
            this.connection_probe = null;
            this.peer_connected = true;
          }
          this.renderSyncStatus();
        }
        return;
      } else if (cmd === "setSiteInfo") {
        this.sendInner(message);
        if (message.params.address === (this.address || window.address)) {
          this.setXiteInfo(message.params);
        }
        return this.updateProgress(message.params);
      } else if (cmd === "setServerInfo") {
        this.setServerInfo(message.params);
        return this.sendInner(message);
      } else if (cmd === "setAnnouncerInfo") {
        this.sendInner(message);
        if (message.params.address === (this.address || window.address)) {
          this.setAnnouncerInfo(message.params);
        }
        return this.updateProgress(message.params);
      } else if (cmd === "error") {
        return this.notifications.add("notification-" + message.id, "error", message.params, 0);
      } else if (cmd === "updating") {
        this.log("Updating: Closing websocket");
        this.ws.ws.close();
        return this.ws.onCloseWebsocket(null, 4000);
      } else if (cmd === "redirect") {
        return window.top.location = message.params;
      } else if (cmd === "injectHtml") {
        return $("body").append(message.params);
      } else if (cmd === "injectScript") {
        script_tag = $("<script>");
        script_tag.attr("nonce", this.script_nonce);
        script_tag.html(message.params);
        return document.head.appendChild(script_tag[0]);
      } else {
        return this.sendInner(message);
      }
    };

    // The answer to a dialog the node pushed (`confirm`/`prompt`). The node
    // keeps waiting for it while this page is open, so closing the dialog
    // with its close cross answers too, as a decline, instead of leaving the
    // node waiting on a dialog that is gone. Sent once, whichever way the
    // dialog ends first, and always from this chrome's own socket: the node
    // takes a dialog's answer only from the chrome's elevated ids.
    Wrapper.prototype.nodeDialogAnswer = function (message) {
      var answered;
      answered = false;
      return (function (_this) {
        return function (res) {
          if (answered) {
            return false;
          }
          answered = true;
          return _this.ws.response(message.id, res);
        };
      })(this);
    };

    Wrapper.prototype.expectedInnerOrigin = function () {
      var frame, sandbox, configured;
      frame = document.getElementById("inner-iframe");
      if (!frame) return null;
      sandbox = frame.getAttribute("sandbox");
      if (typeof sandbox !== "string") return null;
      if (sandbox.split(/\s+/).indexOf("allow-same-origin") === -1) return "null";
      // The configured URL comes from the trusted wrapper render. Never use
      // an incoming message, or a frame's later navigation, as its identity.
      if (typeof window.iframe_src !== "string" || !window.iframe_src) return null;
      try {
        configured = new URL(window.iframe_src, window.location.href);
        if (configured.protocol !== "http:" && configured.protocol !== "https:") return null;
        return configured.origin;
      } catch (error) {
        return null;
      }
    };

    // A user click inside an isolated frame also activates its parent. Let
    // the top-level browser own the native chooser on hosts which cannot
    // open it inside a subframe. The File stays in the browser.
    Wrapper.prototype.canPickFile = function () {
      var input = window.HTMLInputElement && window.HTMLInputElement.prototype;
      var origin = this.expectedInnerOrigin();
      return !!(window.isSecureContext && !window.ui_restrict && origin && origin !== "null" &&
        origin !== window.location.origin &&
        window.navigator && window.navigator.userActivation && input &&
        typeof input.showPicker === "function" && "oncancel" in input);
    };

    Wrapper.prototype.actionPickFile = function (port, multiple) {
      var input;
      function finish(result) {
        if (input) {
          input.onchange = input.oncancel = null;
          input.remove();
        }
        try {
          port.postMessage(result);
        } finally {
          port.close();
        }
      }

      // A port is scoped to the requesting document. A later navigation
      // cannot receive the selection through the iframe's WindowProxy.
      var frame = document.getElementById("inner-iframe");
      if (!this.canPickFile() || !window.navigator.userActivation.isActive ||
          !frame || document.activeElement !== frame) {
        return finish({error: "unavailable"});
      }
      input = document.createElement("input");
      input.type = "file";
      input.hidden = true;
      input.multiple = multiple;
      input.onchange = function () {
        finish(multiple ? {files: Array.from(input.files)} : {file: input.files[0] || null});
      };
      input.oncancel = function () { finish(multiple ? {files: []} : {file: null}); };
      document.body.append(input);
      try {
        input.showPicker();
      } catch (error) {
        finish({error: "unavailable"});
      }
    };

    // Only wrapper chrome may introduce a caller to another Xite. Each
    // side derives its own identity from the node's initial render.
    function pickerAddress(address) {
      return typeof address === "string" && (address.length === 43 || address.length === 63) &&
        Wrapper.prototype.xiteOrigin(address) === address + ".epix";
    }

    function pickerHost(url) {
      return url.protocol === "https:" && url.hostname !== "content.epix" &&
        /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.epix$/.test(url.hostname);
    }

    Wrapper.prototype.xitePickerMode = function () {
      if (!window.isSecureContext || window.ui_restrict || window.top !== window ||
          !window.MessageChannel || !window.navigator.userActivation ||
          !window.wrapper_nonce || !pickerAddress(window.address)) return null;
      const frame = document.getElementById("inner-iframe");
      if (!frame || frame.contentWindow !== this.inner) return null;
      const url = new URL(window.location.href);
      if (["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)) {
        // Native addresses already fill a DNS label.
        const prefix = window.address.length === 63 ? "" : "epix-";
        url.hostname = prefix + window.address + ".localhost";
        return this.expectedInnerOrigin() === url.origin ? "loopback" : null;
      }
      if (!pickerHost(url)) return null;
      url.hostname = url.hostname.replace(/\.epix$/, ".content.epix");
      return this.expectedInnerOrigin() === url.origin ? "host" : null;
    };

    function pickerUrl(mode, address) {
      const url = new URL("/", window.location.origin);
      if (mode === "host") url.hostname = address + ".epix";
      else url.pathname = "/" + address + "/";
      url.search = "?pick=1";
      return url;
    }

    function pickerPage(mode) {
      if (!mode) return false;
      const url = pickerUrl(mode, window.address);
      const page = window.location;
      return url.origin === page.origin && url.pathname === page.pathname && url.search === page.search;
    }

    function pickerGesture() {
      return window.navigator.userActivation.isActive && document.hasFocus() &&
        document.activeElement === document.getElementById("inner-iframe");
    }

    function pickerFailure(port) {
      port.postMessage({type: "unavailable"});
      port.close();
    }

    Wrapper.prototype.actionOpenXitePicker = function (message, port) {
      const mode = this.xitePickerMode();
      const address = message.address;
      if (!mode || this.releasePicker || message.wrapper_nonce !== window.wrapper_nonce ||
          !pickerAddress(address) || !pickerGesture()) return pickerFailure(port);

      // Sever the opener before any provider code can run. This wrapper
      // retains the fresh proxy and always uses its exact destination origin.
      const url = pickerUrl(mode, address);
      let popup;
      try {
        popup = window.open("", "_blank", "popup,width=900,height=760");
        if (!popup) return pickerFailure(port);
        popup.opener = null;
        popup.location.replace(url.href);
      } catch (_) {
        if (popup) popup.close();
        return pickerFailure(port);
      }
      connectPicker(this, port, popup, url, address);
    };

    // A relay keeps cancellation bound to the requesting document, even
    // when the user closes the popup without the provider sending a result.
    function connectPicker(wrapper, caller, popup, url, address) {
      const offer = {cmd: "wrapperPickerOffer", address, caller: window.address};
      const nonce = window.wrapper_nonce;
      const current = () => nonce === window.wrapper_nonce &&
        offer.caller === window.address && wrapper.xitePickerMode();
      let provider;
      const stop = (type = "cancel") => {
        if (wrapper.releasePicker !== stop) return;
        wrapper.releasePicker = null;
        window.clearTimeout(timeout);
        window.clearInterval(watch);
        window.removeEventListener("message", receive);
        window.removeEventListener("pagehide", leave);
        if (type) caller.postMessage({type});
        caller.close();
        if (provider) provider.close();
        if (!popup.closed) {
          // With no opener a cross-origin tab must close itself. Only
          // the same provider wrapper can receive this control message.
          popup.postMessage({cmd: "wrapperPickerFinish", address}, url.origin);
          if (!provider && url.origin === window.location.origin) popup.close();
        }
      };
      const leave = () => stop();
      function check() {
        if (!current() || popup.closed) return stop();
        if (!provider) popup.postMessage(offer, url.origin);
      }
      function receive(event) {
        if (event.source !== popup || event.origin !== url.origin ||
            !event.data || event.data.address !== address) return;
        if (!current() || event.data.cmd === "wrapperPickerClosed") return stop();
        if (provider || event.data.cmd !== "wrapperPickerConnected" ||
            event.ports.length !== 1) return;
        provider = event.ports[0];
        provider.onmessage = event => {
          // A navigated content frame may never receive its port. Only
          // a message from the endpoint proves the handoff succeeded.
          window.clearTimeout(timeout);
          relay(event, caller);
        };
        provider.onmessageerror = leave;
      }
      function relay(event, destination) {
        if (!current()) return stop();
        const type = event.data && event.data.type;
        if (event.ports.length) return stop("unavailable");
        if (type === "focus" && destination !== caller) {
          if (pickerGesture()) popup.focus();
          return;
        }
        try {
          if (destination) destination.postMessage(event.data);
        } catch (_) {
          return stop("unavailable");
        }
        if (type === "cancel" || type === "done" || type === "unavailable") stop(null);
        else if (!destination) stop("unavailable");
      }

      wrapper.releasePicker = stop;
      const timeout = window.setTimeout(() => stop("unavailable"), 90000);
      const watch = window.setInterval(check, 400);
      window.addEventListener("message", receive);
      window.addEventListener("pagehide", leave);
      caller.onmessage = event => relay(event, provider);
      caller.onmessageerror = leave;
    }

    function trustedPickerCaller(event, mode) {
      if (!event.source || event.source === window || event.source !== event.source.top ||
          event.ports.length || !pickerAddress(event.data.caller)) return false;
      if (mode === "loopback") return event.origin === window.location.origin;
      if (mode !== "host" || typeof event.origin !== "string" ||
          !event.origin.startsWith("https://")) return false;
      let url;
      try { url = new URL(event.origin); } catch (_) { return false; }
      if (url.origin !== event.origin || !pickerHost(url) || url.port !== window.location.port) return false;
      const label = url.hostname.slice(0, -5);
      return !pickerAddress(label) || label === event.data.caller;
    }

    Wrapper.prototype.acceptXitePicker = function (event) {
      const mode = this.xitePickerMode();
      if (!mode || window.opener || event.data.address !== window.address) return;
      const {source, origin} = event;
      if (this.pickerSource && (source !== this.pickerSource.window ||
          origin !== this.pickerSource.origin)) return;
      if (event.data.cmd === "wrapperPickerFinish") {
        if (this.pickerSource) window.close();
        return;
      }
      // An already connected app can change its route while the user
      // browses. Only the initial offer needs the exact picker URL.
      if (!pickerPage(mode) || !trustedPickerCaller(event, mode)) return;
      if (this.pickerSource && this.pickerSource.caller !== event.data.caller) return;
      this.pickerSource = {window: source, origin, caller: event.data.caller};
      if (this.pickerReady !== window.wrapper_nonce || this.releasePicker) return;
      this.pickerReady = null;
      const address = window.address;
      const channel = new window.MessageChannel();
      this.inner.postMessage({cmd: "wrapperPicker", address: event.data.caller},
        this.expectedInnerOrigin(), [channel.port1]);
      source.postMessage({cmd: "wrapperPickerConnected", address}, origin, [channel.port2]);
      const release = () => {
        window.removeEventListener("pagehide", release);
        this.releasePicker = null;
        source.postMessage({cmd: "wrapperPickerClosed", address}, origin);
      };
      this.releasePicker = release;
      window.addEventListener("pagehide", release);
    };

    Wrapper.prototype.onMessageInner = function (e) {
      var message;
      if (e.source !== this.inner && e.data &&
          (e.data.cmd === "wrapperPickerOffer" || e.data.cmd === "wrapperPickerFinish")) {
        return this.acceptXitePicker(e);
      }
      if (!window.postmessage_nonce_security && this.opener_tested === false) {
        if (window.opener && window.opener !== window) {
          this.log("Opener present", window.opener);
          this.displayOpenerDialog();
          return false;
        } else {
          this.opener_tested = true;
        }
      }
      message = e.data;
      // Only the inner frame commands this chrome. Any other window that
      // holds a reference to it (a page that framed or opened the wrapper)
      // could otherwise forward page commands as the bound xite or raise
      // its dialogs. A nested frame inside the xite talks to its own parent.
      if (e.source !== this.inner) {
        this.log("Ignoring message from a window that is not the inner frame");
        return false;
      }
      if (typeof e.origin !== "string" || e.origin !== this.expectedInnerOrigin()) {
        this.log("Ignoring message from a different content origin");
        return false;
      }
      // Only the identity manager announces completed links. This shortcut
      // uses an elevated wrapper id and would otherwise let any page silently
      // switch to another identity already linked on this node.
      if (message && typeof message === "object" && message.type === "xid-identity-linked") {
        if (window.is_xid_xite === true && !window.ui_restrict && typeof message.address === "string") {
          this.ws.cmd("identityLinkComplete", { "auth_address": message.address });
        }
        return false;
      }
      // The command name must be a plain string: handleMessage tells the
      // commands this chrome answers itself (permissionAdd, the EVX grants,
      // response) from the ones it forwards by strict comparison, and a
      // String object, which postMessage delivers intact, equals none of them.
      if (!message || typeof message !== "object" || typeof message.cmd !== "string" || !message.cmd) {
        this.log("Invalid message:", message);
        return false;
      }
      if (window.postmessage_nonce_security && message.wrapper_nonce !== window.wrapper_nonce) {
        this.log("Message nonce error:", message.wrapper_nonce, '!=', window.wrapper_nonce);
        return;
      }
      if (message.cmd === "innerReady" && e.source !== this.inner) {
        return;
      }
      if (message.cmd === "wrapperGetAvatarThumbnail" && e.ports && e.ports.length === 1) {
        return this.actionGetAvatarThumbnail(message, e.ports[0]);
      }
      // The id is the page's to choose, and on this chrome's socket the id is
      // what tells the node a page command from the chrome's own (ids from
      // 1000000 up, see handleMessage). So a page id is a plain integer below
      // that range or it is nothing: `null` compares below 1000000 and the
      // socket then stamps the message with the chrome's next id, and a
      // negative id is one of this chrome's own cmd() callbacks. A message
      // with no id at all is fine for what the chrome handles itself (the
      // node's waiting page sends none) and is never forwarded.
      if (message.id !== undefined && !(Number.isSafeInteger(message.id) && message.id >= 0 && message.id < 1000000)) {
        this.log("Invalid inner message id");
        return false;
      }
      if (message.cmd === "wrapperOpenPicker") {
        if (!e.ports || e.ports.length !== 1) return false;
        return this.actionOpenXitePicker(message, e.ports[0]);
      }
      if (message.cmd === "wrapperPickerReady") {
        if (message.wrapper_nonce === window.wrapper_nonce && e.ports && !e.ports.length &&
            pickerPage(this.xitePickerMode())) this.pickerReady = window.wrapper_nonce;
        return;
      }
      if (message.cmd.startsWith("wrapperPicker")) return false;
      if (message.cmd === "wrapperPickFile") {
        if (!e.ports || e.ports.length !== 1) return false;
        return this.actionPickFile(e.ports[0], message.multiple === true);
      }
      return this.handleMessage(message);
    };

    Wrapper.prototype.cmd = function (cmd, params, cb) {
      var message;
      if (params == null) {
        params = {};
      }
      if (cb == null) {
        cb = null;
      }
      message = {};
      message.cmd = cmd;
      message.params = params;
      message.id = this.next_cmd_message_id;
      if (cb) {
        this.ws.waiting_cb[message.id] = cb;
      }
      this.next_cmd_message_id -= 1;
      return this.handleMessage(message);
    };

    Wrapper.prototype.handleMessage = function (message) {
      var cmd, query, ref;
      cmd = message.cmd;
      if (cmd === "innerReady") {
        return this.innerIsReady(true);
      } else if (cmd === "innerLoaded" || cmd === "wrapperInnerLoaded") {
        if (window.location.hash) {
          $("#inner-iframe")[0].src += window.location.hash;
          return this.log("Added hash to location", $("#inner-iframe")[0].src);
        }
      } else if (cmd === "wrapperNotification") {
        return this.actionNotification(message);
      } else if (cmd === "wrapperConfirm") {
        return this.actionConfirm(message);
      } else if (cmd === "wrapperPrompt") {
        return this.actionPrompt(message);
      } else if (cmd === "wrapperProgress") {
        return this.actionProgress(message);
      } else if (cmd === "wrapperSetViewport") {
        return this.actionSetViewport(message);
      } else if (cmd === "wrapperSetTitle") {
        this.log("wrapperSetTitle", message.params);
        $("head title").text(message.params);
        return this.is_title_changed = true;
      } else if (cmd === "wrapperReload") {
        return this.actionReload(message);
      } else if (cmd === "wrapperAvatarThumbnailVersion") {
        return this.sendInner({cmd: "response", to: message.id, result: {version: 1, origin: window.location.origin}});
      } else if (cmd === "wrapperGetAvatarThumbnail" || cmd === "avatarCacheGet" || cmd === "avatarCachePut") {
        // A xite can ask to display an avatar, never supply pixels for
        // another xite to display or inspect the node's cache directly.
        return this.sendInner({cmd: "response", to: message.id, result: null});
      } else if (cmd === "wrapperGetLocalStorage") {
        return this.actionGetLocalStorage(message);
      } else if (cmd === "wrapperSetLocalStorage") {
        return this.actionSetLocalStorage(message);
      } else if (cmd === "wrapperPushState") {
        query = this.toRelativeQuery(message.params[2]);
        return window.history.pushState(message.params[0], message.params[1], query);
      } else if (cmd === "wrapperReplaceState") {
        query = this.toRelativeQuery(message.params[2]);
        return window.history.replaceState(message.params[0], message.params[1], query);
      } else if (cmd === "wrapperGetState") {
        return this.sendInner({
          "cmd": "response",
          "to": message.id,
          "result": window.history.state
        });
      } else if (cmd === "wrapperGetAjaxKey") {
        return this.sendInner({
          "cmd": "response",
          "to": message.id,
          "result": window.ajax_key
        });
      } else if (cmd === "wrapperOpenWindow") {
        return this.actionOpenWindow(message.params);
      } else if (cmd === "wrapperCreatorSign" || cmd === "wrapperPurchase") {
        return this.actionWalletRequest(message);
      } else if (cmd === "wrapperPermissionAdd") {
        return this.actionPermissionAdd(message);
      } else if (cmd === "permissionAdd") {
        // A page may only ask; the grant is the user's decision in this
        // chrome. Route a raw permissionAdd through the same prompt instead of
        // forwarding it (the node refuses it from a page id regardless).
        return this.actionPermissionAdd(message);
      } else if (cmd === "evxCompile" || cmd === "evxSource" || cmd === "evxVerify") {
        if (!Number.isSafeInteger(message.id)) return false;
        var respond = (result) => {
          if (message.id >= 0) return this.sendInner({cmd: "response", to: message.id, result: result});
          var callback = this.ws.waiting_cb[message.id];
          delete this.ws.waiting_cb[message.id];
          if (callback) callback(result);
        };
        return window.EvxSource.cmd(this, cmd, message.params).then(respond, (error) => respond({error: error.message}));
      } else if (cmd === "evxRequest") {
        return this.actionEvxRequest(message);
      } else if (cmd === "evxResumeTerminal") {
        return this.actionEvxResumeTerminal(message);
      } else if (cmd === "evxRecoverWorkspace" || cmd === "evxRequestRevoke") {
        return this.actionEvxManage(message);
      } else if (cmd === "evxGrant" || cmd === "evxRunOnce") {
        // A page may only ask for EVX; granting it, or running one of its
        // programs once, is the user's decision in this chrome. Route the raw
        // wrapper-only command through the same consent prompt instead of
        // forwarding it (the node refuses it from a page id regardless).
        return this.actionEvxRequest(message);
      } else if (cmd === "evxRevoke" || cmd === "evxSetLimits" || cmd === "evxCheckBuild" || cmd === "evxSetSourcePolicy" ||
                 cmd === "creatorSign" || cmd === "creatorPrepare" ||
                 cmd === "purchasePrepare" || cmd === "purchaseRegister" || cmd === "purchaseSync" ||
                 cmd === "multi" || cmd === "multiCall" || cmd === "multiCmd" || cmd === "batch" ||
                 cmd === "siteSignHybrid" || cmd === "siteSignerList" || cmd === "siteSignerReview" || cmd === "siteSignerChange" || cmd === "siteSignerSign" ||
                 cmd === "siteSignerAddress" || cmd === "siteSignerPrepare" || cmd === "siteSignerComplete") {
        // Only the trusted wrapper can manage grants, change root signers
        // or request signing with an identity or external wallet.
        this.log("Dropping wrapper-only command from the page:", cmd);
        return this.sendInner({
          "cmd": "response",
          "to": message.id,
          "result": {"error": cmd + " is not available to a page"}
        });
      } else if (cmd === "response") {
        if (this.inner_probe_id && message.to === this.inner_probe_id && message.result === "pong") {
          // The document answered this chrome's own probe (see probeInner).
          return this.innerIsReady(false);
        }
        // Answers to the node's confirm/prompt dialogs come from this chrome
        // over its own socket, never from the page.
        return this.log("Ignoring inner response message");
      } else if (cmd === "innerLoadState") {
        return this.setInnerLoadState(message.params);
      } else if (cmd === "wrapperRequestFullscreen") {
        return this.actionRequestFullscreen();
      } else if (cmd === "wrapperWebNotification") {
        return this.actionWebNotification(message);
      } else if (cmd === "wrapperCloseWebNotification") {
        return this.actionCloseWebNotification(message);
      } else {
        // Forwarded to the node as the page's command. Only a real integer
        // below the chrome's own range goes out (a loose `<` let `null`
        // through, which the socket restamps with the chrome's next id), and
        // as a frame built here: the name, the params, that id, and the
        // `page` mark that tells the node whose command it is whatever its
        // id. Nothing else the page put on the message reaches the socket.
        if (typeof cmd === "string" && Number.isSafeInteger(message.id) && message.id < 1000000) {
          if (message.cmd === "fileWrite" && !this.modified_panel_updater_timer && (typeof xite_info !== "undefined" && xite_info !== null ? (ref = xite_info.settings) != null ? ref.own : void 0 : void 0)) {
            this.modified_panel_updater_timer = setTimeout(((function (_this) {
              return function () {
                _this.updateModifiedPanel();
                return _this.modified_panel_updater_timer = null;
              };
            })(this)), 1000);
          }
          return this.ws.send({"cmd": cmd, "params": message.params, "id": message.id, "page": true});
        } else {
          return this.log("Invalid inner message id");
        }
      }
    };

    // A page may nominate a revision, never the wallet, account, message
    // bytes or signature method. Rebuild the request from scalar fields.
    function creatorRequest(params) {
      const {kind, xid, author} = params || {};
      const {source, scope, id, revision} = params?.subject || {};
      const valid = (value, pattern) => typeof value === "string" && pattern.test(value);
      if (!pickerAddress(source) || !valid(scope, /^[a-z0-9][a-z0-9._-]{0,63}$/) ||
          !valid(id, /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/) || !valid(revision, /^[a-f0-9]{64}$/)) return null;
      const subject = {source, scope, id, revision};
      if (kind === "wallet") return {kind, subject};
      if (kind !== "xid" || !valid(xid, /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\.epix$/) ||
          !pickerAddress(author) || author.length !== 43) return null;
      return {kind, subject, xid, author};
    }

    const creatorChain = "epix_1916-1";
    const creatorTimeout = 110000;
    const creatorHex = bytes => "0x" + Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");

    class CreatorSigning {
      constructor(wrapper, request, timeout = creatorTimeout) {
        this.timeout = timeout;
        this.wrapper = wrapper;
        this.request = request;
        this.generation = wrapper.inner_generation;
        this.caller = wrapper.xite_info?.content?.address || wrapper.xite_info?.address;
        this.origin = wrapper.expectedInnerOrigin();
        this.nonce = window.wrapper_nonce;
        this.socket = wrapper.ws.ws;
        this.deadline = Date.now() + timeout;
        this.stopped = new Promise(resolve => {
          this.cancel = () => {
            this.cancelled = true;
            resolve();
          };
        });
      }

      // A provider may never settle, even after its UI disappears. Bound
      // the entire request and invalidate its continuations before retrying.
      async run() {
        this.check();
        const leave = () => {
          this.left = true;
          this.cancel();
        };
        const timer = window.setTimeout(this.cancel, this.timeout);
        window.addEventListener("pagehide", leave);
        this.socket.addEventListener("close", this.cancel);
        try {
          return await Promise.race([this.sign(), this.stopped]);
        } finally {
          window.clearTimeout(timer);
          window.removeEventListener("pagehide", leave);
          this.socket.removeEventListener("close", this.cancel);
          this.prompt?.remove();
        }
      }

      sameDocument() {
        const frame = document.getElementById("inner-iframe");
        return !this.left && frame && frame.contentWindow === this.wrapper.inner &&
          this.generation === this.wrapper.inner_generation && this.nonce === window.wrapper_nonce &&
          this.origin === this.wrapper.expectedInnerOrigin();
      }

      check() {
        const {kind, xid, author} = this.request;
        const site = this.wrapper.xite_info;
        // Timers may be throttled while the wallet has focus.
        if (this.cancelled || this.wrapper.creatorSigning !== this || Date.now() >= this.deadline ||
            !this.sameDocument() || window.top !== window || window.ui_restrict ||
            !this.origin || this.origin === "null" || this.origin === window.location.origin ||
            !this.wrapper.ws.connected || this.socket?.readyState !== 1 || this.socket !== this.wrapper.ws.ws ||
            !pickerAddress(this.caller) || (site?.content?.address || site?.address) !== this.caller ||
            (kind === "xid" && (site.auth_address !== author || site.xid_directory !== xid))) {
          throw new Error("Creator signing context changed");
        }
      }

      async command(cmd, params) {
        this.check();
        const ws = this.wrapper.ws;
        const id = ws.next_message_id;
        let done;
        try {
          const response = new Promise(resolve => {
            done = resolve;
            ws.cmd(cmd, params, done);
          });
          return await Promise.race([response, this.stopped]);
        } finally {
          if (ws.waiting_cb?.[id] === done) delete ws.waiting_cb[id];
        }
      }

      choice(title, options) {
        this.check();
        return new Promise(resolve => {
          this.prompt = this.wrapper.displayChoice("creator-sign", title, [
            {caption: "Cancel", value: "cancel", safe: true}, ...options
          ], answer => {
            this.prompt = null;
            resolve(answer);
          });
        });
      }

      review() {
        const {kind, subject, xid, author} = this.request;
        // Only validated ASCII identifiers and addresses enter this prompt.
        // File names and other page-supplied descriptions stay in the Xite.
        const field = (label, value) => "<div>" + label + ": <bdi>" + value + "</bdi></div>\n";
        const signer = kind === "xid" ? xid : "your wallet address";
        return "<section class='creator-review'><b>Sign as creator?</b>" +
          "<p>The Xite can show <strong>" + signer + "</strong> as the creator of this version. Signing sends no transaction.</p>" +
          field("Source Xite", subject.source) +
          (this.caller === subject.source ? "" : field("Requested by", this.caller)) +
          "<details><summary>Details</summary>" +
          field("Scope", subject.scope) + field("Item", subject.id) + field("Revision SHA-256", subject.revision) +
          (kind === "xid" ? field("Linked key", author) : "") +
          "</details></section>";
      }

      async sign() {
        const {kind, xid, author} = this.request;
        const consent = await this.choice(this.review(), [{caption: "Sign", value: "sign"}]);
        if (consent !== "sign") return {error: "cancelled"};
        this.check();
        if (kind === "wallet") return this.signWallet();
        const proof = await this.command("creatorSign", this.request);
        if (proof?.v !== 2 || proof.kind !== kind || proof.xid !== xid || proof.author !== author ||
            typeof proof.signature !== "string" || !proof.signature) throw new Error("Invalid creator proof");
        return proof;
      }

      async selectWallet(web3Only = false) {
        const native = window.keplr;
        const wallets = [];
        if (!web3Only && native && ["enable", "getKey", "signEthereum"].every(key => typeof native[key] === "function")) {
          wallets.push({name: "Epix Wallet / Keplr", native: true, provider: native});
        }
        const kit = typeof sidebarEpixKit === "function" && sidebarEpixKit();
        const fallback = [{provider: window.ethereum || native?.ethereum}];
        // A failed extension discovery must not hide a directly injected wallet.
        const discovered = kit ? await kit.getWallets().catch(() => fallback) : fallback;
        for (const {provider, name, rdns} of discovered) {
          if (typeof provider?.request !== "function" || wallets.some(w => w.provider === provider)) continue;
          const isEpix = provider.isEpixWallet || (kit && rdns === kit.EPIX_WALLET_RDNS);
          if (wallets[0]?.native && provider === native.ethereum) continue;
          wallets.push({name: isEpix ? "Epix Wallet" : name, provider});
        }
        if (wallets.length < 2) return wallets[0] || {};
        const choices = wallets.map((w, i) => ({caption: w.name || "Web3 wallet", value: "wallet-" + i}));
        const selected = await this.choice("Choose a wallet", choices);
        return wallets[choices.findIndex(choice => choice.value === selected)];
      }

      async account({native, provider}, connect) {
        this.check();
        if (!native) {
          const accounts = await provider.request({method: connect ? "eth_requestAccounts" : "eth_accounts"});
          if (typeof accounts?.[0] !== "string") throw new Error("No account");
          return {account: accounts[0].toLowerCase()};
        }
        if (connect) await provider.enable(creatorChain);
        this.check();
        const key = await provider.getKey(creatorChain);
        return {account: creatorHex(key.address), identity: key.bech32Address};
      }

      async signWallet() {
        const wallet = await this.selectWallet();
        if (!wallet) return {error: "cancelled"};
        if (!wallet.provider) return {error: "Open this Xite with Epix Wallet or a Web3 wallet."};
        const {account, identity} = await this.account(wallet, true);
        if (!/^0x[0-9a-f]{40}$/.test(account) || /^0x0+$/.test(account)) throw new Error("Invalid wallet address");
        const {kind, subject} = this.request;
        const prepared = await this.command("creatorPrepare", {kind, account, subject});
        const payload = "EpixNet creator proof v2\nSource: " + subject.source + "\nScope: " + subject.scope +
          "\nItem: " + subject.id + "\nRevision SHA-256: " + subject.revision + "\nWallet: " + account;
        if (prepared?.account !== account || prepared.payload !== payload ||
            !pickerAddress(prepared.identity) || prepared.identity.length !== 43 ||
            (wallet.native && prepared.identity !== identity)) throw new Error("Unexpected wallet message");
        const confirmAccount = async () => {
          const active = await this.account(wallet, false);
          this.check();
          if (active.account !== account || active.identity !== identity) throw new Error("Wallet account changed");
        };
        await confirmAccount();
        this.check();
        const message = new TextEncoder().encode(payload);
        const signature = wallet.native
          ? creatorHex(await wallet.provider.signEthereum(creatorChain, identity, message, "message"))
          : await wallet.provider.request({method: "personal_sign", params: [creatorHex(message), account]});
        if (typeof signature !== "string" || !/^0x[0-9a-fA-F]{130}$/.test(signature)) throw new Error("Invalid signature");
        await confirmAccount();
        const proof = {v: 2, kind, account, signature: signature.toLowerCase()};
        if (await this.command("creatorVerify", {subject, proof}) !== true) throw new Error("Unverified proof");
        return proof;
      }
    }

    // The page supplies a sale intent, never a provider, a caller account,
    // a contract address or transaction bytes. Only the native host chooses
    // the network and constructs a transaction against the pinned contract.
    const saleText = (s, pattern) => typeof s === "string" && pattern.test(s);
    const saleHash = s => saleText(s, /^0x[0-9a-f]{64}$/);
    const saleDigest = s => saleText(s, /^[0-9a-f]{64}$/);
    const saleAddress = s => saleText(s, /^0x[0-9a-f]{40}$/) && s !== "0x" + "0".repeat(40);
    const saleAmount = s => saleText(s, /^[1-9]\d{0,38}$/) && BigInt(s) < (1n << 128n);

    function purchaseProof(subject, proof) {
      if (proof?.v !== 2 || !creatorRequest({...proof, subject})) return null;
      const {v, kind, xid, author, account, signature} = proof;
      if (kind === "wallet") {
        return saleAddress(account) && saleText(signature, /^0x[0-9a-f]{130}$/) ? {v, kind, account, signature} : null;
      }
      return saleText(signature, /^[A-Za-z0-9+/]{87}=$/) ? {v, kind, xid, author, signature} : null;
    }

    function purchaseIntent({wrapper_nonce, params}) {
      if (!window.wrapper_nonce || wrapper_nonce !== window.wrapper_nonce) return null;
      const {action, item, id, recipient} = params || {};
      if (action === "create") {
        const {digest, price, payout, single, secret} = params;
        const proof = purchaseProof(params.subject, params.proof);
        if (!proof || !saleDigest(digest) || !saleAmount(price) || typeof single !== "boolean" ||
            !(payout === "" || saleAddress(payout)) || !saleText(secret, /^[A-Za-z0-9+/]{43}=$/)) return null;
        const {source, scope, id, revision} = params.subject;
        return {action, subject: {source, scope, id, revision}, proof, digest, price, payout, single, secret};
      }
      if (!saleHash(id) || !saleText(item, /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/)) return null;
      if (action === "close") return {action, item, id};
      if (action !== "buy" || !saleText(recipient, /^[A-Za-z0-9+/]{1622}==$/)) return null;
      return {action, item, id, recipient};
    }

    class PurchaseError extends Error {}

    function purchaseCheck(ok, message = "Unexpected sale details. Check the offer and network.") {
      if (!ok) throw new PurchaseError(message);
    }

    function validatePurchaseIntent(request, account, sale) {
      if (request.action !== "buy") purchaseCheck(sale.seller === account);
      if (request.action !== "create") {
        purchaseCheck(request.id === sale.id && request.item === sale.subject.id);
        return;
      }
      purchaseCheck(request.price === sale.price && request.single === sale.single &&
        (request.payout || account) === sale.payout && request.digest === sale.digest);
      purchaseCheck(Object.entries(request.subject).every(([key, value]) => sale.subject[key] === value));
      purchaseCheck(Object.entries(request.proof).every(([key, value]) => sale.proof[key] === value));
    }

    function validatePurchase(request, account, caller, prepared) {
      const {sale, value, data} = prepared || {};
      purchaseCheck(sale && saleHash(sale.id) && saleDigest(sale.digest) && saleAmount(sale.price) &&
        typeof sale.single === "boolean" && saleText(sale.chain, /^0x[1-9a-f][0-9a-f]{0,15}$/));
      purchaseCheck(saleAddress(sale.contract) && saleAddress(sale.seller) && saleAddress(sale.payout));
      purchaseCheck(sale.subject?.source === caller && purchaseProof(sale.subject, sale.proof));
      purchaseCheck(sale.proof.kind !== "wallet" || sale.proof.account === sale.seller);
      validatePurchaseIntent(request, account, sale);
      const methods = {create: /^0xa0104e7f[0-9a-f]{256}$/, buy: /^0x9b6ec0db[0-9a-f]{2624}$/, close: /^0x39c79e0c[0-9a-f]{64}$/};
      purchaseCheck(saleText(data, methods[request.action]));
      purchaseCheck(request.action === "create" || data.slice(10, 74) === sale.id.slice(2));
      purchaseCheck(value === (request.action === "buy" ? "0x" + BigInt(sale.price).toString(16) : "0x0"));
      return {from: account, to: sale.contract, chainId: sale.chain, data, value};
    }

    function purchasePrice(price) {
      const decimals = price.slice(-18).padStart(18, "0");
      let digits = decimals.length;
      while (digits && decimals[digits - 1] === "0") digits--;
      return (price.slice(0, -18) || "0") + (digits ? "." + decimals.slice(0, digits) : "") + " EPIX";
    }

    function purchaseReview(action, prepared, account, xid) {
      const {sale} = prepared;
      const amount = purchasePrice(sale.price);
      const title = {create: "Create sale?", close: "Close sale?", buy: "Pay " + amount + "?"};
      const warning = {
        create: "The creator proof, digest and terms become public. EpixNet will store the delivery secret locally and EVX can send it encrypted to paying buyers.",
        buy: "Your linked public encryption key will be public on chain. Payment is immediate. Delivery requires the seller’s node. No automatic refunds.",
        close: "This stops further payments. Buyers keep their existing access."
      };
      const field = (label, value) => {
        const plain = value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
        return "<div>" + label + ": <bdi>" + plain + "</bdi></div>";
      };
      return "<section class='creator-review purchase-review'><b>" + title[action] + "</b>" +
        "<p>" + warning[action] + " Network fees apply.</p>" +
        field("Price per purchase", amount) + field("Limit", sale.single ? "One buyer" : "Unlimited buyers") +
        (action === "buy" ? field("Deliver to", xid) : "") +
        field("Creator", sale.proof.kind === "wallet" ? sale.proof.account : sale.proof.xid) + field("Item", sale.subject.id) +
        field("Your wallet", account) + field("Seller", sale.seller) + field("Payout", sale.payout) +
        field("Contract", sale.contract) + field("Chain ID", sale.chain) +
        "<details><summary>Details</summary>" + field("Source Xite", sale.subject.source) +
        field("Scope", sale.subject.scope) + field("Revision", sale.subject.revision) +
        field("Digest", sale.digest) + field("Offer", sale.id) + "</details></section>";
    }

    class PurchaseSigning extends CreatorSigning {
      constructor(wrapper, request) {
        super(wrapper, request, 240000);
        this.xid = wrapper.xite_info?.xid_directory;
        this.signer = wrapper.xite_info?.auth_address;
      }

      check() {
        super.check();
        const {action, subject, proof} = this.request;
        const site = this.wrapper.xite_info;
        purchaseCheck(site.auth_address === this.signer && site.xid_directory === this.xid);
        if (action === "buy") purchaseCheck(pickerAddress(this.signer) &&
          saleText(this.xid, /^[a-z0-9][a-z0-9-]{0,63}\.epix$/), "Select a linked xID before purchasing.");
        if (action === "create") {
          purchaseCheck(subject.source === this.caller);
          purchaseCheck(proof.kind !== "xid" || (proof.author === this.signer && proof.xid === this.xid));
        }
      }

      async confirmWallet() {
        const active = await this.account(this.wallet, false);
        this.check();
        purchaseCheck(active.account === this.accountId, "The wallet account changed.");
        const chain = await this.wallet.provider.request({method: "eth_chainId"});
        this.check();
        purchaseCheck(chain === this.tx.chainId, "Select the sales network in your wallet.");
      }

      async prepare() {
        const {account} = await this.account(this.wallet, true);
        purchaseCheck(saleAddress(account));
        this.accountId = account;
        const prepared = await this.command("purchasePrepare", {...this.request, account});
        this.tx = validatePurchase(this.request, account, this.caller, prepared);
        if (this.request.action === "buy") {
          const {subject, proof} = prepared.sale;
          purchaseCheck(await this.command("creatorVerify", {subject, proof}) === true, "This creator could not be verified.");
        }
        await this.confirmWallet();
        return prepared;
      }

      async register(prepared) {
        const params = {...this.request, account: this.accountId, id: prepared.sale.id};
        const result = await this.command("purchaseRegister", params);
        purchaseCheck(JSON.stringify(result) === JSON.stringify(prepared), "Sale registration changed. Check the offer.");
        await this.confirmWallet();
      }

      async pause() {
        let timer;
        const wait = new Promise(resolve => { timer = window.setTimeout(resolve, 1500); });
        try { await Promise.race([wait, this.stopped]); }
        finally { window.clearTimeout(timer); }
        this.check();
      }

      async receipt(hash) {
        while (Date.now() < this.deadline) {
          this.check();
          const receipt = await this.wallet.provider.request({method: "eth_getTransactionReceipt", params: [hash]});
          if (receipt) {
            purchaseCheck(receipt.transactionHash === hash);
            purchaseCheck(receipt.status === "0x1", "Transaction failed. Check the receipt and network fees in your wallet.");
            return;
          }
          await this.pause();
        }
        throw new PurchaseError("Confirmation delayed. Check your wallet before sending another transaction.");
      }

      async sync(id) {
        // A successful receipt may precede finality. The persisted EVX
        // permit also covers a closed browser or delayed confirmation.
        const until = Date.now() + 35000;
        do {
          if (await this.command("purchaseSync", {id}) === true) return;
          await this.pause();
        } while (Date.now() < until);
      }

      async sign() {
        const connect = await this.choice("Connect a wallet to review a sale for <bdi>" + this.caller +
          "</bdi>? A transaction needs a separate approval.", [{caption: "Connect wallet", value: "connect"}]);
        if (connect !== "connect") return {error: "cancelled"};
        this.check();
        this.wallet = await this.selectWallet(true);
        if (!this.wallet) return {error: "cancelled"};
        purchaseCheck(this.wallet.provider, "Open this Xite with a Web3 wallet.");
        const prepared = await this.prepare();
        const action = this.request.action;
        const title = purchaseReview(action, prepared, this.accountId, this.xid);
        const consent = await this.choice(title, [{caption: "Continue to wallet", value: "submit"}]);
        if (consent !== "submit") return {error: "cancelled"};
        await this.confirmWallet();
        if (action === "create") await this.register(prepared);
        this.check();
        this.submitting = true;
        const hash = await this.wallet.provider.request({method: "eth_sendTransaction", params: [this.tx]});
        purchaseCheck(saleHash(hash), "Check your wallet for this transaction before trying again.");
        await this.receipt(hash);
        if (action === "create") await this.sync(prepared.sale.id);
        return {hash};
      }

      failure(error) {
        if (error instanceof PurchaseError) return error.message;
        if (error?.code === 4001 && !this.submitting) return "cancelled";
        if (this.submitting) return "Confirmation unavailable. Check your wallet before sending another transaction.";
        return "Could not prepare the transaction. Check the sale, wallet and network.";
      }
    }

    Wrapper.prototype.actionWalletRequest = async function (message) {
      if (!Number.isSafeInteger(message.id) || message.id < 0 || message.id >= 1000000) return false;
      const reply = result => this.sendInner({cmd: "response", to: message.id, result});
      const purchase = message.cmd === "wrapperPurchase";
      const request = purchase ? purchaseIntent(message) : creatorRequest(message.params);
      if (!request || this.creatorSigning) return reply({error: "Invalid or pending wallet request."});
      const Signing = purchase ? PurchaseSigning : CreatorSigning;
      const signing = this.creatorSigning = new Signing(this, request);
      let result;
      try {
        result = await signing.run();
        signing.check();
      } catch (error) {
        // Provider errors may carry private account details.
        if (purchase) result = {error: signing.failure(error)};
        else if (Date.now() >= signing.deadline) result = {error: "Signing timed out. Start again."};
        else if (signing.cancelled || error?.code === 4001) result = {error: "cancelled"};
        else result = {error: "Could not sign this revision. Check your selected identity or wallet."};
      } finally {
        this.creatorSigning = null;
      }
      if (signing.sameDocument()) return reply(result);
    };

    Wrapper.prototype.toRelativeQuery = function (query) {
      var back, m, resolved;
      if (query == null) {
        query = null;
      }
      if (query === null) {
        query = window.location.search;
      }
      back = window.location.pathname;
      if (back.match(/^\/[^\/]+$/)) {
        back += "/";
      }
      if (query.startsWith("#")) {
        back = query;
      } else if (query.startsWith("/")) {
        // Xite-relative path: keep the address segment, replace the rest, so
        // a page can put itself in the address bar (refresh + direct links).
        m = window.location.pathname.match(/^\/[^\/]+/);
        back = (m ? m[0] : "") + query;
        // On a shared origin that segment is all the address bar says about
        // which xite this is, and the browser folds dot segments (plain,
        // percent-encoded or behind a backslash) when it resolves the URL:
        // `/../other.epix/` or `/../Config` would show another xite's or the
        // node's own address over this page's content. Judge the path the
        // browser will actually use, and leave the address bar alone when it
        // is not under this xite's segment.
        if (m) {
          try {
            resolved = new URL(back, window.location.href).pathname;
          } catch (error) {
            resolved = null;
          }
          if (resolved === null || !resolved.startsWith(m[0] + "/")) {
            this.log("Refusing a state URL outside this xite's path:", query);
            return window.location.pathname + window.location.search + (window.location.hash || "");
          }
        }
      } else if (query.replace("?", "")) {
        back += "?" + query.replace("?", "");
      }
      return back;
    };

    Wrapper.prototype.displayOpenerDialog = function () {
      var elem;
      elem = $("<div class='opener-overlay'><div class='dialog'>You have opened this page by clicking on a link. Please, confirm if you want to load this xite.<a href='?' target='_blank' class='button'>Open xite</a></div></div>");
      elem.find('a').on("click", function () {
        window.open("?", "_blank");
        window.close();
        return false;
      });
      return $("body").prepend(elem);
    };

    Wrapper.prototype.actionOpenWindow = function (params) {
      var w;
      if (typeof params === "string") {
        w = window.open();
        w.opener = null;
        return w.location = params;
      } else {
        w = window.open(null, params[1], params[2]);
        w.opener = null;
        return w.location = params[0];
      }
    };

    Wrapper.prototype.actionRequestFullscreen = function () {
      var elem, request_fullscreen;
      elem = document.getElementById("inner-iframe");
      request_fullscreen = elem.requestFullScreen || elem.webkitRequestFullscreen || elem.mozRequestFullScreen || elem.msRequestFullScreen;
      return request_fullscreen.call(elem);
    };

    Wrapper.prototype.actionWebNotification = function (message) {
      return $.when(this.event_xite_info).done((function (_this) {
        return function () {
          var res;
          if (Notification.permission === "granted") {
            return _this.displayWebNotification(message);
          } else if (Notification.permission === "denied") {
            res = {
              "error": "Web notifications are disabled by the user"
            };
            return _this.sendInner({
              "cmd": "response",
              "to": message.id,
              "result": res
            });
          } else {
            return Notification.requestPermission().then(function (permission) {
              if (permission === "granted") {
                return _this.displayWebNotification(message);
              }
            });
          }
        };
      })(this));
    };

    Wrapper.prototype.actionCloseWebNotification = function (message) {
      return $.when(this.event_xite_info).done((function (_this) {
        return function () {
          var id;
          id = message.params[0];
          return _this.web_notifications[id].close();
        };
      })(this));
    };

    Wrapper.prototype.displayWebNotification = function (message) {
      var id, notification, options, title;
      title = message.params[0];
      id = message.params[1];
      options = message.params[2];
      notification = new Notification(title, options);
      this.web_notifications[id] = notification;
      notification.onshow = (function (_this) {
        return function () {
          return _this.sendInner({
            "cmd": "response",
            "to": message.id,
            "result": "ok"
          });
        };
      })(this);
      notification.onclick = (function (_this) {
        return function (e) {
          if (!options.focus_tab) {
            e.preventDefault();
          }
          return _this.sendInner({
            "cmd": "webNotificationClick",
            "params": {
              "id": id
            }
          });
        };
      })(this);
      return notification.onclose = (function (_this) {
        return function () {
          _this.sendInner({
            "cmd": "webNotificationClose",
            "params": {
              "id": id
            }
          });
          return delete _this.web_notifications[id];
        };
      })(this);
    };

    Wrapper.prototype.actionPermissionAdd = function (message) {
      var answer, answer_granted, answered, permission;
      permission = message.params;
      // EpixFrame's requestPermission sends [permission] and awaits the
      // answer, and a raw permissionAdd was always answered by the node, so
      // both are answered even when the permission is already granted. Only
      // the legacy bare-string wrapperPermissionAdd keeps its silence there
      // (see below).
      answer_granted = Array.isArray(permission) || message.cmd === "permissionAdd";
      if (Array.isArray(permission)) {
        permission = permission[0];
      }
      answered = false;
      answer = (function (_this) {
        return function (result) {
          if (answered) {
            return false;
          }
          answered = true;
          return _this.sendInner({
            "cmd": "response",
            "to": message.id,
            "result": result
          });
        };
      })(this);
      return $.when(this.event_xite_info).done((function (_this) {
        return function () {
          var dismissed, grant;
          if (indexOf.call(_this.xite_info.settings.permissions, permission) >= 0) {
            if (answer_granted) {
              return answer("ok");
            }
            // Already granted, legacy bare-string form: nothing was refused,
            // so there is nothing for the page to re-sync. Deliberately no
            // answer - the dashboard builds already out there run their grant
            // callback as if the user had just tapped Grant, before their
            // settings have loaded.
            return false;
          }
          if (window.ui_restrict) {
            // A public gateway grants nothing to anyone (the node refuses
            // every grant that is not the operator's), so a dialog here could
            // only dead-end. Tell the page and show nothing.
            return answer({"error": "Permissions cannot be granted on a public gateway"});
          }
          grant = function () {
            return _this.ws.cmd("permissionAdd", permission, function (res) {
              return answer(res);
            });
          };
          // The user closed the prompt without granting: answer, so a page
          // awaiting the request does not wait forever.
          dismissed = function () {
            return answer({"error": "cancelled"});
          };
          if (permission === "ADMIN" && window.is_homepage) {
            // The node's own control panel asking to manage the node: no
            // "trust the developer" warning for that.
            return _this.displayConfirm("The dashboard needs permission to manage this EpixNet node.", "Allow", grant, void 0, dismissed);
          }
          return _this.ws.cmd("permissionDetails", permission, function (permission_details) {
            // No Grant button if the node rejected the request, e.g. when
            // private channels are disabled or this xite has no active pool.
            if (typeof permission_details !== "string" || !permission_details) {
              return answer(permission_details && permission_details.error ? permission_details :
                {"error": "Permission unavailable"});
            }
            return _this.displayConfirm("This xite requests permission:" + (" <b>" + (_this.toHtmlSafe(permission)) + "</b>") + ("<br><small style='color: #4F4F4F'>" + permission_details + "</small>"), "Grant", grant, void 0, dismissed);
          });
        };
      })(this));
    };

    // The page asked for EVX (an inner `evxRequest`, or a raw wrapper-only
    // command routed here). The node is asked to inspect, never to compile:
    // `evxInspect` is inert, and what it returns is what the user is shown.
    // Only a tap on Enable or Allow once sends anything that grants, from
    // this chrome's own socket (its ids are elevated, so the node accepts
    // them as the user's), and always with the inspected payload's
    // `declaration_digest`, so a declaration that changes between the prompt
    // and the tap is refused by the node's expected-version check rather
    // than silently covered. An enable grant also carries what the dialog
    // showed of the bound closure (`evxShown`), so a re-sign that changes
    // only the `files` manifest while the dialog is open is refused too
    // rather than granting more than the text said. Deny, dismissal and
    // every failure answer the page and send nothing. The answer closure
    // settles once: the dialog's close cross and its buttons both route
    // through it.
    Wrapper.prototype.evxTerminalTickets = function (xite, ticket) {
      var key = "evx-terminal:" + xite;
      var tickets = [];
      for (var name of ["sessionStorage", "localStorage"]) {
        try {
          var storage = window[name];
          if (ticket === null) storage.removeItem(key);
          else if (typeof ticket === "string") storage.setItem(key, ticket);
          else {
            var saved = storage.getItem(key);
            if (saved && !tickets.includes(saved)) tickets.push(saved);
          }
        } catch (error) {}
      }
      return tickets;
    };

    Wrapper.prototype.actionEvxResumeTerminal = function (message) {
      var wrapper = this;
      var settled = false;
      var answer = function (result) {
        if (settled) return;
        settled = true;
        return wrapper.sendInner({cmd: "response", to: message.id, result: result});
      };
      if (window.ui_restrict) return answer(null);
      return $.when(this.event_xite_info).done(function () {
        var xite = wrapper.xite_info.address;
        var tickets = wrapper.evxTerminalTickets(xite);
        var sendTerminal = function (result, ticket) {
          wrapper.evxTerminalTickets(xite, result.resume_key || ticket);
          return answer({
            terminal: result.terminal,
            wall_seconds: result.wall_seconds,
            unlimited_runtime: result.unlimited_runtime === true,
            persistent_storage: result.persistent_storage === true,
            guest_ram_bytes: result.guest_ram_bytes,
            resource_limits: result.resource_limits,
            output: result.output
          });
        };
        var reconnect = function () {
          var ticket = tickets.shift();
          return wrapper.ws.cmd("evxResumeTerminal", ticket ? {resume_key: ticket} : {}, function (result) {
            if (!result) {
              wrapper.evxTerminalTickets(xite, null);
              return answer(null);
            }
            if (result.error) return answer(result);
            if (result.terminal) return sendTerminal(result, ticket);
            if (tickets.length) return reconnect();
            if (!result.running || !message.params || message.params.recover !== true) {
              return answer(result.running ? {running: true} : null);
            }
            wrapper.evx_prompt_count = (wrapper.evx_prompt_count || 0) + 1;
            var chosen = false;
            return wrapper.displayChoice("evx-resume-" + wrapper.evx_prompt_count,
              "<b>Reconnect to the running terminal?</b><br>This Xite can read its existing output and send input.",
              [{caption: "Reconnect", value: "reconnect"}, {caption: "Cancel", value: "deny", safe: true}],
              function (choice) {
                if (chosen || settled) return;
                chosen = true;
                if (choice !== "reconnect") return answer({running: true});
                return wrapper.ws.cmd("evxResumeTerminal", {recover: true}, function (recovered) {
                  return recovered && recovered.terminal ? sendTerminal(recovered) : answer(recovered);
                });
              });
          });
        };
        return reconnect();
      });
    };

    // Keep the budget for this invocation separate from the permission saved
    // on the node. Lowering one setting must not discard prior approvals.
    Wrapper.prototype.evxTerminalResources = function (payload, program, request, saved, preferences) {
      var decl = this.evxDeclaration(payload), entry = decl.programs[program];
      var session = this.evxSessionConsent(entry);
      var supported = payload.host && payload.host.terminal_resources === true &&
        session && !session.binary && payload.effective && !payload.effective.allow_background &&
        !Object.keys(decl.jobs || {}).length && !(decl.unsupported || []).length &&
        Object.values(decl.programs).every(function (candidate) {
          var other = this.evxSessionConsent(candidate);
          return other && !other.binary && candidate.allow_run_once === true && candidate.effective_limits &&
            JSON.stringify(other.scopes) === JSON.stringify(session.scopes) &&
            candidate.capabilities.every(function (api) {
              return ["terminal.io", "terminal.storage", "program.read", "network.ping",
                "network.tcp", "network.udp", "network.http", "epix.connect"].includes(api);
            });
        }, this);
      var custom = request && (request.resource_limits !== undefined || request.guest_ram_bytes !== undefined);
      if (!supported) return custom ? {error: "This terminal does not support custom resource limits."} : null;
      var MiB = 1048576;
      var previous = saved && Object.assign({}, saved);
      if (previous && previous.storage_bytes === 0 && preferences.persistent_storage === true) {
        previous.storage_bytes = 2 * MiB; // Legacy permission for terminal snapshots.
      }
      var persistent = request && request.persistent_storage === true;
      var ram = custom ? request.guest_ram_bytes : 32 * MiB;
      var approvedRam = Number.isSafeInteger(preferences.guest_ram_bytes) ? preferences.guest_ram_bytes : 32 * MiB;
      var budget = Object.assign({}, previous || entry.effective_limits);
      if (!persistent) budget.storage_bytes = 0;
      else if (!budget.storage_bytes) budget.storage_bytes = 2 * MiB;
      var fields = ["memory_bytes", "process_cpu_seconds", "storage_bytes", "wall_seconds",
        "process_rss_bytes", "host_calls", "host_call_seconds", "fuel"];
      if (custom) {
        var values = request.resource_limits;
        if (!values || Object.keys(values).length !== fields.length ||
            !fields.every(function (key) {
              var n = values[key];
              return Number.isFinite(n) && n >= (key === "storage_bytes" ? 0 : 0.05) &&
                (key.endsWith("_seconds") || Number.isSafeInteger(n)) &&
                entry.host_ceiling && n <= entry.host_ceiling[key];
            }) || values.wall_seconds < 0.1 || values.process_rss_bytes < 16 * MiB ||
            values.host_call_seconds > values.wall_seconds ||
            (persistent ? values.storage_bytes === 0 : values.storage_bytes !== 0) ||
            !Number.isSafeInteger(ram) || ram % MiB || ram < 32 * MiB || ram > 128 * MiB ||
            values.memory_bytes < ram + MiB) {
          return {error: "The requested resources are outside this node’s limits."};
        }
        budget = Object.fromEntries(fields.map(function (key) { return [key, values[key]]; }));
      }
      var remembered = Object.assign({}, budget);
      var increases = [];
      if (previous) {
        for (var key of fields) {
          if (budget[key] > previous[key]) increases.push(key);
          remembered[key] = Math.max(previous[key], budget[key]);
        }
        if (ram > approvedRam) increases.push("guest_ram_bytes");
        if (request && request.unlimited_runtime === true && !preferences.unlimited_runtime) increases.push("unlimited_runtime");
      }
      return {custom: custom, budget: budget, remembered: remembered, previous: previous,
        increases: increases, ram: ram, approvedRam: approvedRam, session: session};
    };

    Wrapper.prototype.actionEvxRequest = function (message, chromeReply) {
      var answer, chosen, program, prompt_id, settled, sessionOptions;
      settled = false;
      chosen = false;
      // The dialog's notification id comes from a chrome-private counter,
      // never from the page's message id: a page notification, confirm or
      // progress cannot name it, so it can neither close the open consent
      // dialog nor stage a decoy in its slot (page ids are prefixed `page-`).
      this.evx_prompt_count = (this.evx_prompt_count || 0) + 1;
      prompt_id = "evx-prompt-" + this.evx_prompt_count;
      answer = (function (_this) {
        return function (result) {
          if (settled) {
            return false;
          }
          settled = true;
          if (typeof chromeReply === "function") { return chromeReply(result); }
          return _this.sendInner({
            "cmd": "response",
            "to": message.id,
            "result": result
          });
        };
      })(this);
      // The program the page wants run once, if it named one. Only a string
      // id is a request; anything else is no program, not a guess.
      program = message.params && typeof message.params === "object" && typeof message.params.program === "string" ? message.params.program : null;
      var requestedOptions = message.params && message.params.terminal_options;
      var bootClick = !chromeReply && message.cmd === "evxRequest" &&
        message.params && message.params.boot_intent === true &&
        window.navigator && window.navigator.userActivation && window.navigator.userActivation.isActive;
      var bootClickDeadline = bootClick ? Date.now() + 2500 : 0;
      if (!chromeReply && requestedOptions && typeof requestedOptions === "object") {
        sessionOptions = {
          unlimited_runtime: requestedOptions.unlimited_runtime === true,
          persistent_storage: requestedOptions.persistent_storage === true
        };
      }
      if (window.ui_restrict) {
        // A public gateway grants nothing to anyone (every grant is the
        // operator's), so a dialog here could only dead-end. Show nothing.
        return answer({"error": "EVX cannot be enabled on a public gateway"});
      }
      return $.when(this.event_xite_info).done((function (_this) {
        return function () {
          var xite;
          xite = _this.xite_info.address;
          return _this.ws.cmd("evxInspect", {"xite": xite}, function (payload) {
            var choices, digest, enable, once, onceTracker, shown, tracker, session, openSession;
            if (!payload || typeof payload !== "object" || typeof payload.declaration_digest !== "string" || !payload.declaration_digest) {
              // Without the digest nothing can be granted at all, so there
              // is no dialog to show: the page learns why and that is all.
              _this.log("evxInspect returned no declaration digest:", payload);
              return answer({"error": payload && typeof payload.error === "string" ? payload.error : "EVX inspection returned no declaration digest"});
            }
            digest = payload.declaration_digest;
            // The declaration can remain identical across new signed builds.
            // Tie every decision, including a later token spend, to this view.
            var sourceDigest = payload.source_digest;
            function bindSource(params) {
              if (sourceDigest) params.source_digest = sourceDigest;
              return params;
            }
            var programs = _this.evxDeclaration(payload).programs || {};
            // Enable covers all usable programs, including ones the page
            // didn't select. Never ask for a grant with an undisclosed scope.
            for (var entry of Object.values(programs)) {
              var consent = _this.evxSessionConsent(entry);
              if (consent && consent.error) return answer({error: consent.error});
            }
            tracker = _this.evxTrackerConsent(payload);
            var mobile = payload.host && payload.host.mobile_interpreter === true;
            enable = !tracker || tracker.canEnable;
            once = program !== null && _this.evxRunnableOnce(payload, program);
            if (once) {
              var caps = programs[program].capabilities;
              session = !chromeReply && _this.evxSessionConsent(programs[program]);
              onceTracker = Array.isArray(caps) && caps.indexOf("trackers.refresh") !== -1;
              once = !onceTracker || (tracker && tracker.ready);
            }
            var mobileSession = mobile && session && payload.host.mobile_interactive === true;
            if (mobile && sessionOptions && sessionOptions.unlimited_runtime) {
              return answer({error: "Choose a timed session on this phone."});
            }
            if (sessionOptions && (sessionOptions.unlimited_runtime || sessionOptions.persistent_storage)) {
              if (!session || !payload.host || payload.host.terminal_options !== true || (mobile && !mobileSession)) {
                return answer({error: "This EpixNet node does not support the selected session options."});
              }
              if (sessionOptions.persistent_storage && !programs[program].capabilities.includes("terminal.storage")) {
                return answer({error: "The signed program does not support persistent storage."});
              }
              if (mobileSession && sessionOptions.persistent_storage) {
                var budget = programs[program].effective_limits;
                if (!budget || !Number.isSafeInteger(budget.storage_bytes) || budget.storage_bytes <= 0) {
                  return answer({error: "Could not verify this program’s storage limit."});
                }
              }
            }
            // Capture what this prompt shows before the decision. A subsequent
            // inspection or page message cannot substitute another destination.
            shown = _this.evxShown(payload, tracker);
            var preferencesKey = "evx-session-options:" + xite;
            var grant = payload.grant;
            var preferences;
            try {
              preferences = JSON.parse(window.localStorage.getItem(preferencesKey) || "null");
            } catch (error) {}
            if (!preferences || preferences.digest !== digest || !grant || preferences.generation !== grant.generation) {
              preferences = {};
            }
            // A phone's terminal requires a fresh token. Other programs in
            // the same declaration can still have a durable grant.
            if (mobile) {
              enable = enable && !session && shown.programs.length > 0;
              if (!enable && !once && !tracker) {
                return answer({error: "Choose a program to run once on this phone."});
              }
            }
            var saved = !mobile && session && !tracker &&
              payload.integrity === "verified" &&
              grant && grant.enabled === true && grant.expired === false &&
              grant.allow_run_once === true && grant.covers_declaration === true && grant.limits &&
              (grant.limits.storage_bytes === 0 || (payload.host && payload.host.terminal_resources === true &&
                payload.requested.capabilities.includes("terminal.storage")));
            if (!saved) preferences = {};
            var resources = !mobile && session && !tracker && _this.evxTerminalResources(payload, program,
              requestedOptions, saved && grant.limits, preferences);
            if (!resources && sessionOptions && (requestedOptions.resource_limits !== undefined || requestedOptions.guest_ram_bytes !== undefined)) {
              return answer({error: "This program does not support custom terminal resources."});
            }
            if (resources && resources.error) return answer({error: resources.error});
            if (resources && resources.custom) {
              sessionOptions.resource_limits = resources.budget;
              sessionOptions.guest_ram_bytes = resources.ram;
            }
            var needsOptions = sessionOptions &&
              ((sessionOptions.unlimited_runtime && preferences.unlimited_runtime !== true) ||
               (sessionOptions.persistent_storage && preferences.persistent_storage !== true));
            openSession = function (mode, token, saveOptionsGeneration) {
              var start = {xite: xite, program: program, terminal_digest: digest};
              if (token) start.token = token;
              if (sessionOptions) start.terminal_options = sessionOptions;
              return _this.ws.cmd("evxRunOnce", bindSource(start), function (result) {
                if (!result || !result.terminal) {
                  return answer({granted: true, mode: mode, error: (result && result.error) || "EVX session unavailable"});
                }
                if (typeof result.resume_key === "string" && result.resume_key) {
                  _this.evxTerminalTickets(xite, result.resume_key);
                }
                if (Number.isSafeInteger(saveOptionsGeneration) && (sessionOptions || resources)) {
                  try {
                    window.localStorage.setItem(preferencesKey, JSON.stringify({
                      digest: digest,
                      generation: saveOptionsGeneration,
                      guest_ram_bytes: resources ? Math.max(resources.ram, resources.approvedRam) : undefined,
                      unlimited_runtime: preferences.unlimited_runtime === true || !!(sessionOptions && sessionOptions.unlimited_runtime),
                      persistent_storage: preferences.persistent_storage === true || !!(sessionOptions && sessionOptions.persistent_storage)
                    }));
                  } catch (error) {}
                }
                var reply = {granted: true, mode: mode, terminal: result.terminal, wall_seconds: result.wall_seconds};
                if (result.binary === true) reply.binary = true;
                if (result.resource_limits) reply.resource_limits = result.resource_limits;
                if (result.guest_ram_bytes) reply.guest_ram_bytes = result.guest_ram_bytes;
                if (result.unlimited_runtime === true) reply.unlimited_runtime = true;
                if (result.persistent_storage === true) reply.persistent_storage = true;
                return answer(reply);
              });
            };
            // A browser-verified click can use a covering grant. A page
            // without a click can ask the trusted wrapper to confirm.
            if (resources && resources.increases.length) saved = false;
            var needsVerification = saved && payload.require_verified_source === true &&
              (!programs[program].source || programs[program].source.status !== "verified");
            if (saved && !needsOptions && !needsVerification && bootClickDeadline > Date.now()) return openSession("enable");
            var review = {payload:payload, xite:xite, program:program, saved:saved, session:!!session};
            if (saved) {
              var actions = [{"caption":needsOptions ? "Allow and start" : "Start session", "value":"start"}, {"caption":"Cancel", "value":"deny", "safe":true}];
              return _this.displayChoice(prompt_id, _this.evxPromptBody(payload, program, once, tracker, grant.limits, sessionOptions, resources), actions, function (choice) {
                if (settled || chosen) return false;
                chosen = true;
                if (choice === "start") return openSession("enable", null, needsOptions ? grant.generation : undefined);
                return answer({"granted": false});
              }, review);
            }
            choices = enable ? [{"caption": resources ? "Allow and remember" : session ? "Enable and start" : "Enable EVX for this xite", "value": "enable"}] : [];
            if (once) {
              // Allow once is offered only when it could do something: a
              // named program that is usable and declared run-once. A button
              // that could only fail would teach the user to tap through.
              choices.push({"caption": "Allow once", "value": "once"});
            }
            // Deny is the only button that may take keyboard focus: a
            // keystroke the user is already typing can at worst deny.
            choices.push({"caption": "Deny", "value": "deny", "safe": true});
            return _this.displayChoice(prompt_id, _this.evxPromptBody(payload, program, once, tracker, undefined, sessionOptions, resources), choices, function (choice) {
              if (settled || chosen) {
                // One choice per request: a dialog that fires again (or a
                // caller that does), even while the first grant is still in
                // flight, grants nothing more.
                return false;
              }
              chosen = true;
              if (choice === "enable" && enable) {
                var approval = {xite:xite, declaration_digest:digest, mode:"enable", shown:shown};
                if (resources) approval.limits = resources.remembered;
                return _this.ws.cmd("evxGrant", bindSource(approval), function (res) {
                  if (session && res && res.granted === true) {
                    return openSession("enable", null, res.grant && res.grant.generation);
                  }
                  return answer(_this.evxGrantOutcome(res, "enable"));
                });
              } else if (choice === "once" && once) {
                var params = {"xite": xite, "declaration_digest": digest, "mode": "once", "program": program};
                if (onceTracker) params.shown = shown;
                // Bind only the selected program's inspected scopes and the
                // snapshot choice shown on this launch to the one-shot token.
                if (mobileSession) {
                  params.allow_network = session.scopes.length > 0;
                  params.persistent_storage = !!(sessionOptions && sessionOptions.persistent_storage);
                }
                // A new option can require consent even when the user kept
                // the operator's limits. Bind that exact budget to the token.
                if (resources && (resources.custom || resources.previous)) {
                  params.limits = resources.budget;
                  sessionOptions.resource_limits = resources.budget;
                }
                return _this.ws.cmd("evxGrant", bindSource(params), function (res) {
                  var outcome;
                  outcome = _this.evxGrantOutcome(res, "once");
                  if (!outcome.granted) {
                    return answer(outcome);
                  }
                  if (typeof res.token !== "string" || !res.token) {
                    // Granted without the one-shot token is a node bug; say
                    // so instead of running without one.
                    return answer({"granted": false, "mode": "once", "error": "evxGrant returned no allow-once token"});
                  }
                  // The token is consumed here and never shown to the page:
                  // the page asked for a run, not for a credential.
                  if (session) return openSession("once", res.token);
                  return _this.ws.cmd("evxRunOnce", bindSource({"xite": xite, "program": program, "token": res.token}), function (result) {
                    if (result && typeof result === "object" && result.error !== void 0 && result.error !== null) {
                      // The grant happened; the run did not. Say both, so
                      // the page never takes a refusal for a result.
                      return answer({"granted": true, "mode": "once", "result": null, "error": typeof result.error === "string" ? result.error : String(result.error)});
                    }
                    return answer({"granted": true, "mode": "once", "result": result});
                  });
                });
              }
              // Deny, or the dialog dismissed (null): nothing is sent.
              return answer({"granted": false});
            }, review);
          });
        };
      })(this));
    };

    // Only a choice in the wrapper can authorize either operation. The page
    // supplies no address, confirmation text, dialog identifier or target.
    Wrapper.prototype.actionEvxManage = function (message, chromeReply) {
      var settled, chosen, prompt_id, answer, revoke;
      revoke = message.cmd === "evxRequestRevoke";
      settled = false;
      chosen = false;
      this.evx_prompt_count = (this.evx_prompt_count || 0) + 1;
      prompt_id = "evx-prompt-" + this.evx_prompt_count;
      answer = (function (_this) {
        return function (result) {
          if (settled) { return false; }
          settled = true;
          if (typeof chromeReply === "function") { return chromeReply(result); }
          return _this.sendInner({"cmd": "response", "to": message.id, "result": result});
        };
      })(this);
      if (window.ui_restrict) {
        return answer({"error": "EVX management is unavailable on a public gateway"});
      }
      return $.when(this.event_xite_info).done((function (_this) {
        return function () {
          var xite, label;
          xite = _this.xite_info.address;
          // Escape as plain text without the wrapper's small tag allowlist.
          label = String(xite).slice(0, 200).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
          return _this.displayChoice(prompt_id,
            revoke ? "Turn off EVX for <b>" + label + "</b> on this node? Scheduled jobs stop and the xite loses its local EVX grant." :
              "Recover interrupted EVX workspace writes for <b>" + label + "</b>?<br>" +
              "This checks pending files against their previously authorized contents. It does not run a program, grant permissions or resume jobs. Unknown contents remain blocked.",
            [revoke ? {"caption": "Turn off EVX", "value": "revoke"} : {"caption": "Recover workspace", "value": "recover"},
              {"caption": "Cancel", "value": "cancel", "safe": true}],
            function (choice) {
              if (settled || chosen) { return false; }
              chosen = true;
              if (choice !== (revoke ? "revoke" : "recover")) {
                return answer(revoke ? {"revoked": false} : {"recovered": false});
              }
              return _this.ws.cmd(revoke ? "evxRevoke" : "evxRecoverWorkspace", {"xite": xite}, function (result) { return answer(result); });
            });
        };
      })(this));
    };

    // What this dialog showed of the bound closure, sent with an enable grant
    // so the node can refuse one whose consent would be wider than the text
    // the user read: the digest covers the `evx` object only, and which
    // programs bind (so which jobs are usable, whether run-once is asked
    // and whether background work is granted) also depends on the signed
    // `files` manifest, which a re-sign can change while the dialog is
    // open. Taken from the very payload the dialog was rendered from, in
    // the node's own words: `requested.programs` and `requested.jobs` (the
    // usable ones) and the two `effective` bits, exactly `true` or not.
    Wrapper.prototype.evxShown = function (payload, tracker) {
      var effective, ids, requested;
      requested = payload && typeof payload.requested === "object" && payload.requested ? payload.requested : {};
      effective = payload && typeof payload.effective === "object" && payload.effective ? payload.effective : {};
      ids = function (value) {
        var k, n, out;
        out = [];
        if (Array.isArray(value)) {
          for (k = 0, n = value.length; k < n; k++) {
            if (typeof value[k] === "string") {
              out.push(value[k]);
            }
          }
        }
        return out;
      };
      var shown = {
        "programs": ids(requested.programs),
        "jobs": ids(requested.jobs),
        "allow_run_once": effective.allow_run_once === true,
        "allow_background": effective.allow_background === true
      };
      if (typeof payload.tracker_signer === "string") { shown.tracker_signer = payload.tracker_signer; }
      if (tracker === void 0) tracker = this.evxTrackerConsent(payload);
      if (tracker && tracker.feeds) shown.tracker_feeds = tracker.feeds;
      return shown;
    };

    // Whether the inspect payload lets `program` run once: it must be a
    // declared, usable program that the publisher marked run-once. Own
    // properties only, so an id such as `constructor` names nothing.
    // The inspect payload's declaration part: the node nests the parsed
    // summary under `declaration` (programs, jobs, unsupported) and the
    // host's effective limits under `effective.limits`.
    Wrapper.prototype.evxDeclaration = function (payload) {
      var decl = payload && typeof payload.declaration === "object" && payload.declaration ? payload.declaration : payload;
      return decl && typeof decl === "object" ? decl : {};
    };

    // Only the node's inspected program can name a mode and destinations.
    // The original network.ping capability implicitly allowed all echo targets.
    Wrapper.prototype.evxSessionConsent = function (entry) {
      if (!entry || entry.usable !== true || !Array.isArray(entry.capabilities)) return null;
      var caps = entry.capabilities;
      var binary = caps.includes("session.binary"), text = caps.includes("terminal.io");
      var scopes = [], destinations = entry.destinations || {};
      for (var api of ["network.ping", "network.tcp", "network.udp", "network.http", "epix.connect"]) {
        if (!caps.includes(api)) continue;
        var targets = destinations[api];
        if (api === "network.ping" && targets === undefined) targets = ["*"];
        if (!Array.isArray(targets) || !targets.length || targets.length > 16 ||
            (targets.includes("*") && targets.length !== 1) || !targets.every(function (target) {
          return typeof target === "string" && /^[!-~]+$/.test(target);
        })) {
          return {error: "Cannot verify EVX network destinations. Inspect the signed declaration again."};
        }
        scopes.push({api:api, targets:targets});
      }
      if (!text && !binary && !scopes.length) return null;
      if (text === binary) return {error: "An interactive EVX program must use either text or binary input and output."};
      return {binary:binary, scopes:scopes};
    };

    // Render each program's complete destinations as inert, selectable text.
    // Unlike descriptive fields, destinations must never be shortened.
    Wrapper.prototype.evxSessionHtml = function (session, host) {
      if (!session) return "";
      if (session.error) return "<b>Session permissions unavailable</b>";
      var html = "<span class='evx-session-consent'>";
      html += session.binary
        ? "The xite can send and receive binary data through its own controls."
        : "The xite can read and send terminal text through its own controls.";
      html += " Keep passwords and private keys out of this session.";
      var mobile = host && host.mobile_interpreter === true;
      if (mobile) {
        html += " Each session requires Allow once.";
        if (host.mobile_interactive !== true) return html + " Guest network access is blocked on this phone.</span>";
      }
      var labels = {"network.ping":"ping", "network.tcp":"TCP", "network.udp":"UDP",
        "network.http":"HTTP and HTTPS", "epix.connect":"EpixNet peer messages"};
      var internet = false;
      for (var scope of session.scopes) {
        var wildcard = scope.targets.includes("*");
        html += "<span class='evx-session-scope'><b>" +
          (wildcard ? "Wildcard network access (*) for " : "Destinations for ") + labels[scope.api] + "</b>";
        for (var target of scope.targets) {
          if (target === "*") continue;
          var escaped = target.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
          html += "<code class='evx-session-target' dir='ltr'>" + escaped + "</code>";
        }
        if (scope.api === "network.ping") {
          html += wildcard ? "<br>The program can ping public Internet hosts and EpixNet addresses. " : "<br>";
          if (mobile) html += "Ping availability depends on this phone. ";
          html += "Direct DNS and ICMP can reveal your IP address. While running, an owned xite can sign EpixNet ping replies with its key.";
        } else if (scope.api === "epix.connect") {
          html += "<br>Both sides can send requests and replies. Peers learn this xite’s address. Discovery may use trackers and the DHT.";
        } else {
          internet = true;
        }
        html += "</span>";
      }
      if (internet) {
        html += "<span class='evx-session-scope'>These connections can send data to public Internet hosts and reveal your IP address. Local addresses are blocked. They share a limit of 4 open sockets, 32 connections and 1 MiB per session.</span>";
      }
      if (session.scopes.length) html += "<small>Changes to the signed EVX declaration, including destinations, require new network approval.</small>";
      return html + "</span>";
    };

    // Only an inspected, signed configuration can name download destinations.
    // Keep the exact normalized strings and fallback order the node returned.
    Wrapper.prototype.evxTrackerConsent = function (payload) {
      var declared = this.evxDeclaration(payload).programs || {};
      var requested = payload.requested && payload.requested.capabilities;
      var usable = Object.values(declared).filter(function (program) { return program && program.usable === true; });
      var asks = Array.isArray(requested) ? requested.indexOf("trackers.refresh") !== -1 : usable.some(function (program) {
        return Array.isArray(program.capabilities) && program.capabilities.indexOf("trackers.refresh") !== -1;
      });
      if (!asks && !Object.prototype.hasOwnProperty.call(payload, "tracker_feeds") && !payload.tracker_signer) return null;
      var groups = payload.tracker_feeds;
      function isUrl(text) { return typeof text === "string" && text.startsWith("https://") && !/[\s\u0000-\u001f\u007f]/.test(text); }
      var valid = Array.isArray(groups) && groups.length > 0 && groups.every(function (group) {
        return group && isUrl(group.url) && Array.isArray(group.mirrors) && group.mirrors.every(isUrl);
      });
      var feeds = valid ? groups.map(function (group) { return {url:group.url, mirrors:group.mirrors.slice()}; }) : null;
      var grant = payload.grant;
      var previous = grant && grant.enabled === true && !grant.expired ? grant : null;
      var approved = previous ? new Set(Array.isArray(previous.tracker_urls) ? previous.tracker_urls : []) : null;
      var legacy = !!previous && !Array.isArray(previous.tracker_urls) && Array.isArray(previous.capabilities) && previous.capabilities.indexOf("trackers.refresh") !== -1;
      var review = !!approved && !!feeds && feeds.some(function (group) {
        return !approved.has(group.url) || group.mirrors.some(function (url) { return !approved.has(url); });
      });
      var signer = typeof payload.tracker_signer === "string" && !!payload.tracker_signer;
      var error = !valid ? payload.tracker_feeds_error || "The node could not verify the signed feed URLs." :
        !signer ? "Select a linked signing identity to approve tracker updates." : null;
      // Unusable tracker programs are excluded from the effective grant. A
      // separate program in the same declaration can still be enabled.
      var ready = valid && signer;
      return {feeds:feeds, approved:approved, legacy:legacy, review:review, ready:ready,
        canEnable:asks ? ready : usable.length > 0, error:error};
    };

    // Shared by the trusted consent dialog and Console. Dynamic text is never
    // placed into an attribute, link, or resource URL, and feed paths stay whole.
    Wrapper.prototype.evxTrackerFeedHtml = function (tracker) {
      if (!tracker) return "";
      function text(value) {
        return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
      }
      var html = "<span class='evx-feed-consent'><b>Tracker feed URLs</b>";
      if (tracker.legacy) html += "<span class='evx-feed-note'>Your previous grant did not record feed URLs. Review these destinations to resume tracker updates.</span>";
      else if (tracker.review) html += "<span class='evx-feed-note'>Tracker updates need approval for the new URLs below.</span>";
      if (tracker.error) html += "<span class='evx-feed-note'>" + text(tracker.error) + "</span>";
      function endpoint(label, url) {
        var fresh = tracker.approved && !tracker.approved.has(url) && !tracker.legacy;
        return "<span class='evx-feed-endpoint'><span class='evx-feed-label'>" + label +
          (fresh ? " <strong class='evx-feed-new'>New URL</strong>" : "") + "</span><code class='evx-feed-url' dir='ltr'>" + text(url) + "</code></span>";
      }
      if (tracker.feeds) {
        html += "<span role='list' class='evx-feed-list'>";
        tracker.feeds.forEach(function (group, i) {
          html += "<span role='listitem' class='evx-feed-group'>" + endpoint("Primary feed " + (i + 1), group.url);
          group.mirrors.forEach(function (url, j) { html += endpoint("Fallback " + (j + 1), url); });
          html += "</span>";
        });
        html += "</span><span class='evx-feed-note'>Adding a feed or fallback URL requires your approval.</span>";
      }
      return html + "</span>";
    };

    Wrapper.prototype.evxRunnableOnce = function (payload, program) {
      var entry, programs;
      programs = this.evxDeclaration(payload).programs;
      if (!programs || typeof programs !== "object" || !Object.prototype.hasOwnProperty.call(programs, program)) {
        return false;
      }
      entry = programs[program];
      return !!entry && typeof entry === "object" && entry.usable === true && entry.allow_run_once === true;
    };

    // The page's view of an `evxGrant` answer: granted or not, the mode it
    // asked for, and the node's reason when it refused. The token and every
    // other field stay in the chrome.
    Wrapper.prototype.evxGrantOutcome = function (res, mode) {
      var outcome;
      if (res && typeof res === "object" && res.granted === true) {
        return {"granted": true, "mode": mode};
      }
      outcome = {"granted": false, "mode": mode};
      if (res && typeof res === "object" && typeof res.error === "string") {
        outcome.error = res.error;
      }
      return outcome;
    };

    // Programs sharing an identical, inspected network scope can be reviewed
    // together. Keep differing scopes on the per-program consent screen.
    Wrapper.prototype.evxTerminalPrompt = function (payload, program, resources, options, saved, esc, file) {
      var programs = this.evxDeclaration(payload).programs;
      var names = saved ? [program] : Object.keys(programs).sort();
      var budget = resources.budget, previous = resources.previous, changes = resources.increases;
      var values = {
        guest_ram_bytes: "Guest RAM", process_cpu_seconds: "CPU time",
        wall_seconds: "Runtime", storage_bytes: "Storage",
        memory_bytes: "Wasm memory", process_rss_bytes: "Process memory",
        host_calls: "Host calls", host_call_seconds: "Per call", fuel: "Instruction fuel"
      };
      function amount(key, n) {
        if (key === "storage_bytes" && n === 0) return "Temporary";
        if (key.endsWith("_bytes")) return n % 1048576 === 0 ? (n / 1048576) + " MiB" : n.toLocaleString("en-US") + " bytes";
        if (key === "wall_seconds" && n % 60 === 0) return (n / 60) + " min";
        if (key.endsWith("_seconds")) return String(n) + " s";
        if (key === "fuel" && n % 1000000000 === 0) return (n / 1000000000) + " billion";
        return n.toLocaleString("en-US");
      }
      function field(key, value) {
        var raised = changes.includes(key) || (key === "wall_seconds" && changes.includes("unlimited_runtime"));
        var before = key === "guest_ram_bytes" ? resources.approvedRam : previous && previous[key];
        var label = value || amount(key, budget[key]);
        if (raised) label = "<span class='evx-before'>" + amount(key, before) + " → </span>" + label;
        return "<span" + (raised ? " class='evx-raised'" : "") + ">" + values[key] + "<strong>" + label + "</strong></span>";
      }
      var html = "<section class='evx-review'><header><span class='evx-label'>" +
        "<svg width='16' height='16' viewBox='0 0 24 24' aria-hidden='true' fill='none' stroke='currentColor' stroke-width='2' stroke-linejoin='round'><path d='M12 2 3 6v5c0 6 5 9 9 11 4-2 9-5 9-11V6z'/><path d='m8 12 3 3 5-6'/></svg>" +
        "EpixNet &nbsp; / &nbsp; EVX permissions</span><h2 id='evx-review-title'>" +
        (changes.length ? "Allow higher limits?" : saved ? "Start this session?" : "Allow a terminal session?") + "</h2>" +
        "<bdi>" + esc(program) + "</bdi> &middot; <bdi>" + esc(payload.xite) + "</bdi></header>";
      html += "<div class='evx-budget'>" +
        (resources.custom ? field("guest_ram_bytes", amount("guest_ram_bytes", resources.ram)) : field("memory_bytes")) +
        field("process_cpu_seconds") + field("wall_seconds", options.unlimited_runtime ? "Infinite" : "") +
        field("storage_bytes", options.persistent_storage ? "" : "Temporary") + "</div>";
      var advanced = ["process_rss_bytes", "host_calls", "host_call_seconds", "fuel"];
      if (resources.custom) advanced.unshift("memory_bytes");
      html += "<details" + (advanced.some(function (key) { return changes.includes(key); }) ? " open" : "") +
        "><summary>EVX limits</summary><div class='evx-budget evx-advanced'>";
      for (var key of advanced) html += field(key);
      html += "</div></details>";
      if (options.unlimited_runtime) html += "<p>No wall-clock limit. CPU limits still apply. Timed sessions allow " + amount("wall_seconds", budget.wall_seconds) + ".</p>";
      if (options.persistent_storage) html += "<p>Up to " + amount("storage_bytes", budget.storage_bytes) + " of persistent terminal storage.</p>";
      html += "<div class='evx-permissions'><b>Terminal access</b><p>The Xite can read and send terminal text. Keep passwords and private keys out of the session.</p>";
      var scopes = resources.session.scopes;
      if (scopes.length) {
        var wildcard = scopes.every(function (scope) { return scope.targets[0] === "*"; });
        var labels = {"network.ping":"ping", "network.tcp":"TCP", "network.udp":"UDP",
          "network.http":"HTTP and HTTPS", "epix.connect":"EpixNet peer messages"};
        html += "<b>" + (wildcard ? "Wildcard network access (*)" : "Network destinations") + "</b><div class='evx-network-scopes'>";
        for (var scope of scopes) {
          html += "<span>" + labels[scope.api] + "</span>";
          if (!wildcard) {
            for (var target of scope.targets) {
              html += "<code class='evx-session-target' dir='ltr'>" + target.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;") + "</code>";
            }
          }
        }
        html += "</div>";
        var internet = scopes.some(function (scope) { return ["network.tcp", "network.udp", "network.http"].includes(scope.api); });
        var ping = scopes.some(function (scope) { return scope.api === "network.ping"; });
        if (internet || ping) {
          var access = internet && ping ? "Public connections, DNS and ping" : internet ? "Public connections" : "DNS and ping";
          html += "<p>" + access + " can reveal your IP address. Local addresses are blocked.";
          if (internet) html += " Each session allows 4 open sockets, 32 connections and 1 MiB of traffic.";
          html += "</p>";
        }
        if (ping) html += "<p>An owned Xite can sign EpixNet ping replies with its key.</p>";
        if (scopes.some(function (scope) { return scope.api === "epix.connect"; })) {
          html += "<p>EpixNet signs peer connections with the Xite’s key. Peers can exchange messages and see this Xite’s address. Discovery may use trackers and the DHT.</p>";
        }
      }
      html += "</div><details><summary>Signed programs and publisher</summary><p>Publisher <bdi>" + esc(payload.publisher) +
        "</bdi><br>Integrity " + esc(payload.integrity) + " &middot; Declaration " + esc(payload.declaration_digest.slice(0, 16)) + "…</p>";
      for (var id of names) {
        var entry = programs[id], files = entry.files || entry;
        html += "<p><b>" + esc(id) + "</b> &middot; " + esc(entry.runtime_profile) + "<br>" +
          entry.capabilities.map(esc).join(", ") + "<br>" + file(files.entry);
        for (var dep of files.dependencies || []) html += "<br>" + file(dep);
        html += "</p>";
      }
      html += "</details>";
      if (!saved) {
        html += "<p class='evx-note'><b>Allow and remember</b> covers " + names.map(esc).join(", ") +
          " from this publisher. " + (previous ? "Existing higher approvals stay in place. " : "") +
          "Higher limits or changes to the signed permissions need approval.</p>";
      }
      return html + "</section>";
    };

    Wrapper.prototype.evxMobileTerminalPrompt = function (payload, program, entry, options, esc, file) {
      var budget = entry.effective_limits || payload.effective.limits;
      var files = entry.files || entry;
      var persistent = options && options.persistent_storage;
      var session = this.evxSessionConsent(entry);
      var body = "<section class='evx-review'><header><span class='evx-label'>EpixNet &nbsp; / &nbsp; EVX permissions</span>" +
        "<h2 id='evx-review-title'>" + (persistent ? "Start a terminal with saved data?" : "Start a temporary terminal?") +
        "</h2><bdi>" + esc(program) + "</bdi> &middot; <bdi>" + esc(payload.xite) + "</bdi></header>" +
        "<p>Run once for up to " + esc(budget.wall_seconds) + " seconds. Leaving EpixNet stops the session.</p>";
      if (persistent) {
        var bytes = budget.storage_bytes;
        var amount = bytes % 1048576 === 0 ? (bytes / 1048576) + " MiB" : bytes.toLocaleString("en-US") + " bytes";
        body += "<p><b>Persistent storage</b><br>This program can read and replace its saved snapshot on this phone. Up to " +
          esc(amount) + " can remain after the session ends." +
          (session.scopes.length ? " The program can send saved data to approved destinations." : "") + "</p>";
      } else {
        body += "<p>Files are temporary. This session cannot access saved snapshots.</p>";
      }
      body += "<div class='evx-permissions'>" + this.evxSessionHtml(session, payload.host) +
        (entry.capabilities.includes("program.read") ? "<p>The program can read its signed files.</p>" : "") + "</div>" +
        "<p>Only allow publishers you trust. The Wasm interpreter runs inside EpixNet. A flaw could expose your node or wallet.</p>" +
        "<small>Publisher <bdi>" + esc(payload.publisher) + "</bdi> &middot; " + esc(payload.integrity) +
        "<br>" + esc(budget.memory_bytes / 1048576) + " MiB Wasm memory &middot; " +
        esc(budget.process_cpu_seconds) + " seconds of active execution</small>" +
        "<details><summary>Signed files and limits</summary><small>Declaration " + esc(payload.declaration_digest) + "<br>" + file(files.entry);
      for (var dep of files.dependencies || []) body += "<br>" + file(dep);
      return body + "<br>Requested APIs " + entry.capabilities.map(esc).join(", ") +
        "<br>" + esc(budget.host_calls) + " host calls of up to " + esc(budget.host_call_seconds) +
        " seconds each. Fuel limit " + esc(budget.fuel) + ".</small></details></section>";
    };

    Wrapper.prototype.evxPurchaseConsent = function (decl, names) {
      if (names.some(function (name) {
        var declared = decl.programs[name];
        return declared && declared.usable && Array.isArray(declared.capabilities) &&
          declared.capabilities.includes("purchases.fulfill");
      })) {
        return "<br><br><b>Deliver purchases in the background</b><br>" +
          "EpixNet can check payments for offers you approve on this Xite and publish encrypted access for buyers, even after you close this page.";
      }
      return "";
    };

    // The consent text, built only from the inspect payload and escaped
    // field by field with a strict local escaper (not toHtmlSafe, which
    // re-enables <br>, <b>, <u>, <i> and <small>), so a publisher-chosen
    // string in an id, a path, a limit key, a schedule value or an
    // unsupported reason is shown as literal text and never rendered, and
    // cannot restyle or hide the chrome's own lines. Descriptive fields
    // are capped at 200 characters. Destinations stay intact. Lists the
    // xite and its publisher, each program with its entry hash prefix,
    // capabilities and limits, the declared triggers, what this node cannot
    // honour, and that enabling also covers the publisher's authenticated
    // updates within these scopes. When the declaration has at least one
    // usable job, a paragraph of its own says that enabling also lets those
    // jobs run in the background with no page open (docs/evx-milestone-3.md
    // section 3): that is the `allow_background` authority `evxGrant`
    // mode "enable" confers for such a declaration, so the user must read
    // it before granting; a declaration without a usable job confers none
    // and the paragraph is absent, not empty.
    Wrapper.prototype.evxPromptBody = function (payload, program, once, tracker, savedLimits, sessionOptions, resources) {
      var background, body, cadence, decl, effective, entry, esc, file, grant, i, id, ids, j, job, len, limits, lines, list, max, schedule;
      max = 200;
      esc = function (value) {
        var text;
        text = value === void 0 || value === null ? "unknown" : String(value);
        if (text.length > max) {
          text = text.slice(0, max) + "\u2026";
        }
        return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
      };
      // A list of payload strings, each escaped and capped on its own.
      list = function (values, separator) {
        var k, n, parts;
        parts = [];
        for (k = 0, n = values.length; k < n; k++) {
          parts.push(esc(values[k]));
        }
        return parts.join(separator);
      };
      // A pinned file is a path and its hash; a bare path is shown as such.
      file = function (value) {
        if (typeof value === "string") {
          return esc(value);
        }
        if (value && typeof value === "object" && typeof value.path === "string") {
          if (typeof value.sha512 === "string" && value.sha512) {
            return esc(value.path) + " (sha512 " + esc(value.sha512.slice(0, 16)) + "\u2026)";
          }
          return esc(value.path);
        }
        return "unknown";
      };
      limits = function (value) {
        var k, key, keys, n, parts;
        if (!value || typeof value !== "object") {
          return "unknown";
        }
        keys = Object.keys(value).sort();
        parts = [];
        for (k = 0, n = keys.length; k < n; k++) {
          key = keys[k];
          parts.push(esc(key) + " " + esc(value[key]));
        }
        return parts.length ? parts.join(", ") : "none";
      };
      ids = function (value) {
        return value && typeof value === "object" ? Object.keys(value).sort() : [];
      };
      // How often a job runs, from its signed schedule. Any other
      // shape in the payload is named by its type so the user still sees
      // what was declared rather than a line that silently says nothing.
      // Shared by the trigger line and the background paragraph so the two
      // never disagree about a job's cadence.
      cadence = function (value) {
        if (value && typeof value === "object" && value.type === "interval") {
          return "every " + esc(value.seconds) + " s";
        }
        if (value && value.type === "daily_utc" && Number.isInteger(value.minute) && value.minute >= 0 && value.minute < 1440) {
          return "daily at " + String(Math.floor(value.minute / 60)).padStart(2, "0") + ":" + String(value.minute % 60).padStart(2, "0") + " UTC";
        }
        return "on a " + esc(value && typeof value === "object" ? value.type : value) + " schedule";
      };
      decl = this.evxDeclaration(payload);
      if (resources) return this.evxTerminalPrompt(payload, program, resources, sessionOptions || {}, savedLimits, esc, file);
      if (once && payload.host && payload.host.mobile_interpreter === true &&
          this.evxSessionConsent(decl.programs[program])) {
        return this.evxMobileTerminalPrompt(payload, program, decl.programs[program], sessionOptions, esc, file);
      }
      // Starting with saved permissions runs only the selected program.
      // New grants for multiple programs still disclose the full declaration.
      var names = ids(decl.programs), selectedId = savedLimits ? program : names.length === 1 && names[0];
      var selected = selectedId && decl.programs[selectedId];
      var session = this.evxSessionConsent(selected);
      var selectedOptions = "";
      if (sessionOptions && sessionOptions.unlimited_runtime) selectedOptions += "No wall-clock limit. ";
      if (sessionOptions && sessionOptions.persistent_storage) selectedOptions += "Up to 2 MiB of persistent terminal storage.";
      if (savedLimits || (session &&
          !ids(decl.jobs).length && !(decl.unsupported || []).length && !tracker &&
          payload.effective && payload.effective.limits && !payload.effective.allow_background)) {
        var budget = savedLimits || payload.effective.limits;
        body = savedLimits ? "<b>Start an interactive session with your saved EVX permissions?</b>" :
          "<b>Allow an interactive EVX session?</b>";
        body += "<br><b>" + esc(selectedId) + "</b> &middot; " + esc(payload.integrity) + " &middot; " +
          esc(selected.runtime_profile) + this.evxSessionHtml(session);
        var runtime = sessionOptions && sessionOptions.unlimited_runtime
          ? "No wall-clock limit, " : esc(budget.wall_seconds) + " s of run time, ";
        var storage = sessionOptions && sessionOptions.persistent_storage
          ? " Up to 2 MiB of persistent terminal storage." : " No workspace storage.";
        body += "<b>Session limits</b><br>" + runtime +
          esc(budget.process_cpu_seconds) + " s of CPU time<br>" +
          esc(budget.memory_bytes / 1048576) + " MiB Wasm memory, " +
          esc(budget.process_rss_bytes / 1048576) + " MiB process memory<br>" +
          "<small>" + esc(budget.host_calls) + " host calls, up to " + esc(budget.host_call_seconds) +
          " s each. Fuel limit " + esc(budget.fuel) + "." + storage + "</small>";
        body += "<br><small>Publisher " + esc(payload.publisher) +
          "<br>" + file(selected.files && selected.files.entry || selected.entry) + "<br>" +
          list(selected.capabilities, ", ") + "</small>";
        body += "<details><summary>Signed files and declaration</summary><small>";
        if (payload.publisher !== payload.xite) body += "Xite " + esc(payload.xite) + "<br>";
        body += "Declaration " + esc(String(payload.declaration_digest).slice(0, 16)) + "…";
        var dependencies = selected.files && selected.files.dependencies || selected.dependencies;
        if (Array.isArray(dependencies)) {
          for (var dep of dependencies) body += "<br>" + file(dep);
        }
        body += "</small></details>";
        if (!savedLimits) body += "<br><small>Enable saves these permissions for this publisher." + (once ? " Allow once applies to this session only." : "") + "</small>";
        return body;
      }
      body = "This xite asks to run EVX programs on this node." + (selectedOptions ? "<p>" + selectedOptions + "</p>" : "");
      if (payload.host && payload.host.mobile_interpreter === true) {
        body += "<br><br><b>Mobile execution</b><br>Only allow publishers you trust. Programs run in a bounded Wasm interpreter inside this app. A flaw in the interpreter could expose your node or wallet. Memory limits apply to the guest, not the entire app.";
        if (payload.effective && payload.effective.allow_background === true) {
          body += "<br>The phone controls when jobs wake. A job waits for a live EpixNet peer before it runs.";
        }
      }
      body += "<br><small>Xite: <b>" + esc(payload.xite) + "</b> &middot; Publisher: " + esc(payload.publisher) + "</small>";
      body += "<br><small>Integrity: " + esc(payload.integrity) + " &middot; Declaration: " + esc(String(payload.declaration_digest).slice(0, 16)) + "\u2026</small>";
      body += this.evxPurchaseConsent(decl, names);
      if (tracker === void 0) tracker = this.evxTrackerConsent(payload);
      if (tracker) {
        body += this.evxTrackerFeedHtml(tracker);
        if (typeof payload.tracker_signer === "string" && payload.tracker_signer) {
          body += "<br><small>Tracker signing identity: " + esc(payload.tracker_signer) + "</small>";
          body += "<br><small>The node signs <code>data/users/" + esc(payload.tracker_signer) + "/trackers.txt</code> and shares it with peers.</small>";
        }
      }
      grant = payload.grant;
      if (grant && typeof grant === "object") {
        body += "<br><small>Current grant: " + (grant.expired === true ? "expired" : grant.enabled === true ? "enabled" : "disabled") + " (generation " + esc(grant.generation) + ")</small>";
      }
      var keepLimits = payload.effective && payload.effective.retains_tracker_limits === true;
      if (keepLimits) {
        body += "<br><br><b>Current resource limits</b><br><small>Choosing Enable EVX keeps the limits saved on this node.</small>";
        var saved = grant && grant.limits || {};
        [
          ["memory_bytes", "Wasm memory", "bytes"],
          ["storage_bytes", "Workspace storage", "bytes"],
          ["process_rss_bytes", "Process memory", "bytes"],
          ["wall_seconds", "Run time", "s"],
          ["process_cpu_seconds", "CPU time", "s"],
          ["host_call_seconds", "Host call time", "s"],
          ["fuel", "Instruction fuel", ""],
          ["host_calls", "Host calls", ""]
        ].forEach(function (field) {
          var value = saved[field[0]], unit = field[2];
          if (typeof value !== "number" || !Number.isFinite(value)) return;
          if (unit === "bytes" && value % 1048576 === 0) {
            value /= 1048576;
            unit = "MiB";
          }
          body += "<br><small>" + field[1] + ": " + esc(value) + (unit ? " " + unit : "") + "</small>";
        });
        if (once) body += "<br><small>Allow once uses the selected program's signed limits within the host ceiling.</small>";
      }
      decl = this.evxDeclaration(payload);
      body += "<br><br><b>Programs</b>";
      var hasNetworkSession = false;
      lines = ids(decl.programs);
      if (!lines.length) {
        body += "<br>&bull; none declared";
      }
      for (i = 0, len = lines.length; i < len; i++) {
        id = lines[i];
        entry = decl.programs[id];
        if (!entry || typeof entry !== "object") {
          continue;
        }
        body += "<br>&bull; <b>" + esc(id) + "</b>";
        if (entry.usable !== true) {
          body += " &mdash; unsupported: " + (Array.isArray(entry.reasons) && entry.reasons.length ? list(entry.reasons, "; ") : "no reason given");
          continue;
        }
        var interactive = this.evxSessionConsent(entry);
        if (interactive && payload.host && payload.host.mobile_interpreter === true) {
          body += " &mdash; excluded from Enable. Each terminal session requires Allow once.";
          continue;
        }
        body += " &mdash; entry " + file(entry.files && entry.files.entry ? entry.files.entry : entry.entry);
        if (Array.isArray(entry.dependencies) && entry.dependencies.length) {
          body += "; depends on ";
          for (j = 0; j < entry.dependencies.length; j++) {
            body += (j ? ", " : "") + file(entry.dependencies[j]);
          }
        }
        body += "<br><small>capabilities: " + (Array.isArray(entry.capabilities) && entry.capabilities.length ? list(entry.capabilities, ", ") : "none");
        body += " &middot; limits: " + limits(entry.limits);
        body += " &middot; run once: " + (entry.allow_run_once === true ? "allowed" : "not allowed") + "</small>";
        if (interactive && interactive.scopes && interactive.scopes.length) hasNetworkSession = true;
        body += this.evxSessionHtml(interactive);
      }
      body += "<br><br><b>Triggers</b>";
      background = [];
      lines = ids(decl.jobs);
      if (!lines.length) {
        body += "<br>&bull; none declared";
      }
      for (i = 0, len = lines.length; i < len; i++) {
        id = lines[i];
        job = decl.jobs[id];
        if (!job || typeof job !== "object") {
          continue;
        }
        body += "<br>&bull; <b>" + esc(id) + "</b>";
        if (job.usable !== true) {
          body += " &mdash; unsupported: " + (Array.isArray(job.reasons) && job.reasons.length ? list(job.reasons, "; ") : "no reason given");
          continue;
        }
        schedule = job.schedule;
        background.push(esc(id) + " runs " + esc(job.program) + " " + cadence(schedule));
        body += " runs " + esc(job.program) + " " + cadence(schedule);
        if (schedule && typeof schedule === "object" && schedule.type === "interval") {
          body += " from " + esc(schedule.anchor) + ", missed: " + esc(schedule.missed);
        } else if (schedule && schedule.type === "daily_utc") {
          body += ", missed: " + esc(schedule.missed);
        }
        body += ", concurrency " + esc(job.max_concurrency);
      }
      if (Array.isArray(decl.unsupported) && decl.unsupported.length) {
        body += "<br><br><b>Not supported on this node</b>";
        for (i = 0, len = decl.unsupported.length; i < len; i++) {
          entry = decl.unsupported[i];
          if (!entry || typeof entry !== "object") {
            continue;
          }
          body += "<br>&bull; " + esc(entry.path) + ": " + esc(entry.reason);
        }
      }
      effective = payload.effective && typeof payload.effective === "object" ? payload.effective.limits : payload.effective_limits;
      if (!keepLimits && effective && typeof effective === "object") {
        body += "<br><br><small>Effective limits on this node: " + limits(effective) + "</small>";
      }
      // The paragraph follows the node's word, not this listing: the node
      // computes `effective.allow_background` as "at least one usable, bound
      // job", which is exactly what an enable grant records, so what the
      // user is warned about and what the grant then allows cannot differ.
      // Only that exact value counts; a payload without it grants no
      // background authority and gets no paragraph. The jobs named are the
      // ones the node called usable, which is the same set.
      if (payload.effective && typeof payload.effective === "object" && payload.effective.allow_background === true) {
        if (background.length) {
          body += "<br><br>This xite also declares " + background.length + " scheduled job(s): " + background.join(", ") + ". Enabling lets them run in the background on this node, even when no page of this xite is open.";
        } else {
          body += "<br><br>This xite also declares scheduled jobs. Enabling lets them run in the background on this node, even when no page of this xite is open.";
        }
      }
      if (hasNetworkSession) {
        body += "<br><br><small>Enable saves the listed permissions for this publisher.</small>";
      } else {
        body += "<br><br><small>Enabling also covers authenticated updates to this xite from the same publisher within these capabilities and limits, without another prompt. Nothing beyond them runs until you are asked again.</small>";
      }
      if (program !== null) {
        if (once) {
          body += "<br><small>Allow once runs <b>" + esc(program) + "</b> one time now and grants nothing further.</small>";
        } else if (!this.evxRunnableOnce(payload, program)) {
          body += "<br><small>The page asked to run <b>" + esc(program) + "</b> once, which this declaration does not allow on this node.</small>";
        }
      }
      return body;
    };

    Wrapper.prototype.actionNotification = function (message) {
      var body;
      message.params = this.toHtmlSafe(message.params);
      body = $("<span class='message'>" + message.params[1] + "</span>");
      return this.notifications.add(this.pageNotificationId(message.id), message.params[0], body, message.params[2]);
    };

    // The notification id for something the page asked to show, under a
    // `page-` prefix. Chrome-owned ids (the EVX consent dialog's `evx-prompt-N`)
    // never carry it, so no page-chosen id or progress type can address one.
    Wrapper.prototype.pageNotificationId = function (id) {
      return "notification-page-" + id;
    };

    // `id` is optional: the chrome's own confirms are keyed by their caption.
    // `dismissed`, when given, runs if the user closes the dialog with its
    // close cross instead of choosing a button, or if a newer dialog with the
    // same caption takes its place.
    Wrapper.prototype.displayConfirm = function (body, captions, cb, id, dismissed) {
      var button, buttons, caption, elem, fn, i, j, len;
      body = $("<span class='message-outer'><span class='message'>" + body + "</span></span>");
      buttons = $("<span class='buttons'></span>");
      if (!(captions instanceof Array)) {
        captions = [captions];
      }
      fn = (function (_this) {
        return function (button) {
          return button.on("click", function (e) {
            _this.verifyEvent(button, e);
            cb(parseInt(e.currentTarget.dataset.value));
            return false;
          });
        };
      })(this);
      for (i = j = 0, len = captions.length; j < len; i = ++j) {
        caption = captions[i];
        button = $("<a></a>", {
          href: "#" + caption,
          "class": "button button-confirm button-" + caption + " button-" + (i + 1),
          "data-value": i + 1
        });
        button.text(caption);
        fn(button);
        buttons.append(button);
      }
      body.append(buttons);
      elem = this.notifications.add(id != null ? id : "notification-" + caption, "ask", body);
      if (dismissed) {
        $(".close", elem).on("click", function () {
          dismissed();
        });
        // A newer dialog of the same caption took its place.
        elem.on("displaced", function () {
          dismissed();
        });
      }
      buttons.first().focus();
      return $(".notification").scrollLeft(0);
    };

    // displayConfirm with named choices instead of numbered captions: each
    // button carries a closed `value` the caller switches on, the close
    // cross reports `null`, and the callback runs at most once however the
    // dialog ends. Clicks must be trusted user events (verifyEvent), as for
    // every grant made from this chrome.
    //
    // Keyboard focus never lands on a granting button: only a choice marked
    // `safe` (Deny) may take it, otherwise focus stays where it was, so a
    // keystroke the user is already typing into the page cannot activate a
    // grant. For the first CHOICE_GUARD_MS after the dialog appears every
    // button activation is ignored and the dialog stays open (the
    // notification's own close-on-click is stopped too): a page that
    // prompts on a keystroke cannot have the next one, or its auto-repeat,
    // land on a button that has only just appeared.
    Wrapper.prototype.CHOICE_GUARD_MS = 500;

    Wrapper.prototype.displayChoice = function (id, body, choices, cb, review) {
      var answered, button, buttons, choice, elem, fn, i, j, len, outer, safe, settle, shown;
      outer = $("<span class='message-outer'><span class='message'>" + body + "</span></span>");
      buttons = $("<span class='buttons'></span>");
      answered = false;
      shown = Date.now();
      settle = function (value) {
        if (answered) {
          return false;
        }
        answered = true;
        return cb(value);
      };
      fn = (function (_this) {
        return function (button, value) {
          return button.on("click", function (e) {
            _this.verifyEvent(button, e);
            if (button[0].ariaDisabled === "true" || Date.now() - shown < _this.CHOICE_GUARD_MS) {
              e.stopImmediatePropagation();
              return false;
            }
            settle(value);
            return false;
          });
        };
      })(this);
      safe = null;
      for (i = j = 0, len = choices.length; j < len; i = ++j) {
        choice = choices[i];
        button = $("<a></a>", {
          href: "#" + choice.value,
          "class": "button button-confirm button-choice-" + choice.value + " button-" + (i + 1)
        });
        button.text(choice.caption);
        fn(button, choice.value);
        buttons.append(button);
        if (choice.safe === true) {
          safe = button;
        }
      }
      outer.append(buttons);
      if (review && window.EvxSourcePrompt) {
        window.EvxSourcePrompt(this, review, outer[0].querySelector(".evx-review") || outer[0].querySelector(".message"), buttons[0], function () {
          // Loading source or finishing verification can move these buttons.
          shown = Date.now();
        });
      }
      if (typeof body === "string" && body.startsWith("<section class='evx-review'>") && window.HTMLDialogElement) {
        // Keep terminal consent in the trusted top layer. Cancel takes focus
        // before the browser can focus any of the granting controls.
        if (document.querySelector("dialog.evx-approval[open]")) return settle(null);
        elem = $("<dialog class='evx-approval' aria-labelledby='evx-review-title'></dialog>").append(outer);
        if (safe) safe.attr("autofocus", "");
        buttons.find("a").on("click", function () { elem[0].close(); });
        elem.on("close", function () { elem.remove(); settle(null); });
        elem.appendTo(document.body);
        elem[0].showModal();
        outer.find(".message").scrollTop(0);
        return elem;
      }
      elem = this.notifications.add("notification-" + id, "ask", outer);
      $(".close", elem).on("click", function () {
        return settle(null);
      });
      if (safe) {
        if (elem[0] && elem[0].querySelector(".evx-feed-consent, .evx-session-consent, .evx-console-source-prompt")) {
          // Keep Deny as the keyboard default while opening a long list at
          // its beginning, where the operator can read each destination.
          safe[0].focus({preventScroll:true});
          this.notifications.elem.scrollTop(elem[0].offsetTop);
        } else {
          safe.focus();
        }
      }
      $(".notification").scrollLeft(0);
      return elem;
    };

    // A page's confirm and prompt each get their own toast, keyed by the
    // page's request id. Sharing one by caption (or one for every prompt)
    // let a newer dialog close an older one that then never answered the
    // page. Answering it for the user is not safe either: many pages run
    // the action in a callback that ignores the result.
    Wrapper.prototype.actionConfirm = function (message, cb) {
      var caption;
      if (cb == null) {
        cb = false;
      }
      message.params = this.toHtmlSafe(message.params);
      if (message.params[1]) {
        caption = message.params[1];
      } else {
        caption = "ok";
      }
      return this.displayConfirm(message.params[0], caption, (function (_this) {
        return function (res) {
          _this.sendInner({
            "cmd": "response",
            "to": message.id,
            "result": res
          });
          return false;
        };
      })(this), this.pageNotificationId("confirm-" + message.id));
    };

    // `dismissed`, when given, runs if the user closes the prompt with its
    // close cross instead of submitting it, or if a newer prompt takes its
    // place. `id` is optional: the node's prompts share one toast.
    Wrapper.prototype.displayPrompt = function (message, type, caption, placeholder, cb, dismissed, id) {
      var body, button, elem, input;
      body = $("<span class='message'></span>").html(message);
      if (placeholder == null) {
        placeholder = "";
      }
      input = $("<input/>", {
        type: type,
        "class": "input button-" + type,
        placeholder: placeholder
      });
      input.on("keyup", (function (_this) {
        return function (e) {
          _this.verifyEvent(input, e);
          if (e.keyCode === 13) {
            return cb(input.val());
          }
        };
      })(this));
      body.append(input);
      button = $("<a></a>", {
        href: "#" + caption,
        "class": "button button-" + caption
      }).text(caption);
      button.on("click", (function (_this) {
        return function (e) {
          _this.verifyEvent(button, e);
          cb(input.val());
          return false;
        };
      })(this));
      body.append(button);
      elem = this.notifications.add(id != null ? id : "notification-" + message.id, "ask", body);
      if (dismissed) {
        $(".close", elem).on("click", function () {
          dismissed();
        });
        // A newer prompt took its place.
        elem.on("displaced", function () {
          dismissed();
        });
      }
      input.focus();
      return $(".notification").scrollLeft(0);
    };

    Wrapper.prototype.actionPrompt = function (message) {
      var caption, placeholder, type;
      message.params = this.toHtmlSafe(message.params);
      if (message.params[1]) {
        type = message.params[1];
      } else {
        type = "text";
      }
      caption = message.params[2] ? message.params[2] : "OK";
      if (message.params[3] != null) {
        placeholder = message.params[3];
      } else {
        placeholder = "";
      }
      return this.displayPrompt(message.params[0], type, caption, placeholder, (function (_this) {
        return function (res) {
          return _this.sendInner({
            "cmd": "response",
            "to": message.id,
            "result": res
          });
        };
      })(this), void 0, this.pageNotificationId("prompt-" + message.id));
    };

    Wrapper.prototype.displayProgress = function (type, body, percent) {
      var circle, elem, offset, width;
      percent = Math.min(100, percent) / 100;
      offset = 75 - (percent * 75);
      circle = "<div class=\"circle\"><svg class=\"circle-svg\" width=\"30\" height=\"30\" viewport=\"0 0 30 30\" version=\"1.1\" xmlns=\"http://www.w3.org/2000/svg\">\n  				<circle r=\"12\" cx=\"15\" cy=\"15\" fill=\"transparent\" class=\"circle-bg\"></circle>\n  				<circle r=\"12\" cx=\"15\" cy=\"15\" fill=\"transparent\" class=\"circle-fg\" style=\"stroke-dashoffset: " + offset + "\"></circle>\n</svg></div>";
      body = "<span class='message'>" + body + "</span>" + circle;
      // The type is a name, chosen by the page for its own toasts, and must
      // never work as a selector: `x,.notification-ask` would match every
      // dialog this chrome shows (a permission request, a node confirm, the
      // EVX consent) and let the page rewrite its text or close it. Reduce
      // it to the id Notifications.add gives the toast, and look only for a
      // progress toast in the notification area, which is all a progress
      // update may ever touch.
      type = String(type).replace(/[^A-Za-z0-9-]/g, "");
      elem = $(".notification-progress.notification-" + type, this.notifications.elem);
      if (elem.length) {
        width = $(".body .message", elem).outerWidth();
        $(".body .message", elem).html(body);
        if ($(".body .message", elem).css("width") === "") {
          $(".body .message", elem).css("width", width);
        }
        $(".body .circle-fg", elem).css("stroke-dashoffset", offset);
      } else {
        elem = this.notifications.add(type, "progress", $(body));
      }
      if (percent > 0) {
        $(".body .circle-bg", elem).css({
          "animation-play-state": "paused",
          "stroke-dasharray": "180px"
        });
      }
      if ($(".notification-icon", elem).data("done")) {
        return false;
      } else if (percent >= 1) {
        $(".circle-fg", elem).css("transition", "all 0.3s ease-in-out");
        setTimeout((function () {
          $(".notification-icon", elem).css({
            transform: "scale(1)",
            opacity: 1
          });
          return $(".notification-icon .icon-success", elem).css({
            transform: "rotate(45deg) scale(1)"
          });
        }), 300);
        setTimeout(((function (_this) {
          return function () {
            return _this.notifications.close(elem);
          };
        })(this)), 3000);
        return $(".notification-icon", elem).data("done", true);
      } else if (percent < 0) {
        $(".body .circle-fg", elem).css("stroke", "#F0224B").css("transition", "transition: all 0.3s ease-in-out");
        setTimeout(((function (_this) {
          return function () {
            $(".notification-icon", elem).css({
              transform: "scale(1)",
              opacity: 1
            });
            elem.removeClass("notification-done").addClass("notification-error");
            return $(".notification-icon .icon-success", elem).removeClass("icon-success").html("!");
          };
        })(this)), 300);
        return $(".notification-icon", elem).data("done", true);
      }
    };

    Wrapper.prototype.actionProgress = function (message) {
      var body, params;
      if (Array.isArray(message.params) && message.params[3] === true) {
        // Plain-text progress preserves publisher-chosen names literally.
        // Escape once, then add only the line breaks supplied by the sender.
        body = String(message.params[1]).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;").replace(/\r\n|\r|\n/g, "<br>");
        params = this.toHtmlSafe([message.params[0], message.params[2]]);
        return this.displayProgress("page-" + params[0], body, params[1]);
      }
      message.params = this.toHtmlSafe(message.params);
      // The progress type is the notification id: namespaced like every
      // other page-chosen id (displayProgress adds the `notification-` part).
      return this.displayProgress("page-" + message.params[0], message.params[1], message.params[2]);
    };

    Wrapper.prototype.actionSetViewport = function (message) {
      this.log("actionSetViewport", message);
      this.is_viewport_changed = true;
      return this.setViewport(String(this.toHtmlSafe(message.params)));
    };

    Wrapper.prototype.setViewport = function (viewport) {
      var element = $("#viewport");
      if (!element.length) {
        if (this.chrome) this.chrome.beforeViewportChange(viewport);
        return $('<meta name="viewport" id="viewport">').attr("content", viewport).appendTo("head");
      } else if (element.attr("content") !== viewport) {
        // Repeated download progress must not reset the user's zoom.
        if (this.chrome) this.chrome.beforeViewportChange(viewport);
        return element.attr("content", viewport);
      }
    };

    Wrapper.prototype.actionReload = function (message) {
      return this.reload(message.params[0]);
    };

    Wrapper.prototype.reload = function (url_post) {
      var current_url;
      if (url_post == null) {
        url_post = "";
      }
      this.log("Reload");
      current_url = window.location.toString().replace(/#.*/g, "");
      if (url_post) {
        if (current_url.indexOf("?") > 0) {
          return window.location = current_url + "&" + url_post;
        } else {
          return window.location = current_url + "?" + url_post;
        }
      } else {
        return window.location.reload();
      }
    };

    function avatarCacheCommand(ws, cmd, params) {
      if (!ws.connected || !ws.ws || ws.ws.readyState !== 1) return Promise.resolve(null);
      return new Promise(function (resolve) {
        var id = ws.next_message_id++;
        function finish(value) {
          clearTimeout(timer);
          if (ws.waiting_cb[id] === finish) delete ws.waiting_cb[id];
          resolve(value);
        }
        var timer = setTimeout(function () { finish(null); }, 2500);
        try { ws.send({cmd: cmd, id: id, params: params}, finish); }
        catch (_) { finish(null); }
      });
    }

    // The browser fetches in an opaque origin using its current routing
    // policy. The parent accepts pixels only from its own static processor.
    function processAvatar(url, size, timeout) {
      return new Promise(function (resolve) {
        var frame = document.createElement("iframe"), port;
        var random = crypto.getRandomValues(new Uint8Array(16));
        var token = Array.from(random, function (n) { return n.toString(16).padStart(2, "0"); }).join("");
        function finish(value) {
          clearTimeout(timer);
          window.removeEventListener("message", ready);
          if (port) port.close();
          frame.remove();
          resolve(value);
        }
        function ready(event) {
          if (event.source !== frame.contentWindow || event.origin !== "null" ||
              !event.data || event.data.epixAvatarProcessor !== token || event.ports.length !== 1) return;
          window.removeEventListener("message", ready);
          port = event.ports[0];
          port.onmessage = function (reply) {
            var data = reply.data;
            if (!data || !Number.isInteger(data.width) || data.width < 1 || data.width > size ||
                !(data.rgba instanceof ArrayBuffer) || data.rgba.byteLength !== data.width * data.width * 4) return finish(null);
            var binary = "";
            for (var byte of new Uint8Array(data.rgba)) binary += String.fromCharCode(byte);
            finish({width: data.width, rgba: btoa(binary)});
          };
          port.postMessage({url: url, size: size});
        }
        var timer = setTimeout(function () { finish(null); }, timeout);
        frame.hidden = true;
        frame.setAttribute("sandbox", "allow-scripts");
        frame.setAttribute("referrerpolicy", "no-referrer");
        frame.src = "/uimedia/avatar-processor.html#" + token;
        window.addEventListener("message", ready);
        document.body.appendChild(frame);
      });
    }

    Wrapper.prototype.actionGetAvatarThumbnail = function (message, replyPort) {
      var wrapper = this, args = message.params || {};
      var source = args.url, size = args.size, generation = this.inner_generation;
      var transport = this.ws.ws;
      function sameContext() {
        return wrapper.inner_generation === generation && wrapper.ws.ws === transport;
      }
      function reply(thumbnail) {
        replyPort.postMessage({thumbnail: sameContext() ? thumbnail : null});
        replyPort.close();
      }
      if (!Number.isSafeInteger(message.id) || message.id < 0 || message.id >= 1000000) return reply(null);
      if (typeof source !== "string" || source.length > 2048 || !Number.isInteger(size) ||
          size < 1 || size > 128 || window.ui_restrict) return reply(null);
      var scope = this.avatar_job_scope;
      if (!scope || scope.generation !== generation || scope.transport !== transport) {
        scope = this.avatar_job_scope = {generation: generation, transport: transport, jobs: new Map()};
      }
      var jobs = scope.jobs;
      var key = JSON.stringify([source, size]);
      if (jobs.has(key)) return jobs.get(key).then(reply);
      if (jobs.size >= 96) return reply(null);
      var deadline = Date.now() + 12000;
      async function obtain() {
        var cached = await avatarCacheCommand(wrapper.ws, "avatarCacheGet", {url: source, size: size});
        // Only a recognised, eligible miss can cause a browser fetch.
        if (!cached || cached.error || !Object.prototype.hasOwnProperty.call(cached, "thumbnail")) return null;
        if (cached.thumbnail !== null) return cached.thumbnail;
        if (!wrapper.avatar_slots) wrapper.avatar_slots = [Promise.resolve(), Promise.resolve(), Promise.resolve()];
        var slot = wrapper.avatar_slots.shift();
        var next = slot.then(async function () {
          var left = deadline - Date.now();
          if (left <= 0 || !sameContext()) return null;
          var pixels = await processAvatar(source, size, Math.min(left, 9000));
          if (!pixels || !sameContext()) return null;
          var saved = await avatarCacheCommand(wrapper.ws, "avatarCachePut", {
            url: source, size: size, width: pixels.width, rgba: pixels.rgba
          });
          return saved && saved.thumbnail || null;
        });
        wrapper.avatar_slots.push(next.then(function () {}, function () {}));
        return next;
      }
      var job = obtain().catch(function () { return null; }).finally(function () { jobs.delete(key); });
      jobs.set(key, job);
      return job.then(reply);
    };

    // Per-xite, per-identity storage key. An anonymous xite (no identity
    // selected) gets a stable "anon" slot instead of a "null" one.
    Wrapper.prototype.localStorageKey = function () {
      return "xite." + this.xite_info.address + "." + (this.xite_info.auth_address || "anon");
    };

    Wrapper.prototype.actionGetLocalStorage = function (message) {
      return $.when(this.event_xite_info).done((function (_this) {
        return function () {
          var data;
          data = localStorage.getItem(_this.localStorageKey());
          if (!data) {
            // Legacy keys, newest first: the "site."-prefixed auth_address
            // key, then the pre-auth_address global one. Both migrate forward
            // to the "xite." prefix so no stored data is lost on the rename.
            data = localStorage.getItem("site." + _this.xite_info.address + "." + _this.xite_info.auth_address) || localStorage.getItem("site." + _this.xite_info.address);
            if (data) {
              localStorage.setItem(_this.localStorageKey(), data);
              localStorage.removeItem("site." + _this.xite_info.address + "." + _this.xite_info.auth_address);
              localStorage.removeItem("site." + _this.xite_info.address);
              _this.log("Migrated LocalStorage to the xite. prefix");
            }
          }
          if (data) {
            data = JSON.parse(data);
          }
          return _this.sendInner({
            "cmd": "response",
            "to": message.id,
            "result": data
          });
        };
      })(this));
    };

    Wrapper.prototype.actionSetLocalStorage = function (message) {
      return $.when(this.event_xite_info).done((function (_this) {
        return function () {
          var back;
          back = localStorage.setItem(_this.localStorageKey(), JSON.stringify(message.params));
          return _this.sendInner({
            "cmd": "response",
            "to": message.id,
            "result": back
          });
        };
      })(this));
    };

    Wrapper.prototype.onOpenWebsocket = function (e) {
      this.pending_socket_close = null;
      if (this.ws_lost_timer) {
        clearTimeout(this.ws_lost_timer);
        this.ws_lost_timer = null;
      }
      if (this.ws_error) {
        this.notifications.add("connection", "done", "Connected to EpixNet again.", 6000);
        this.ws_error = null;
      }
      if (window.resolving_host) {
        // Resolving mode: the socket is bound to nothing and there is no
        // address to join, fetch or poll for. Only the name lookup is
        // followed; the reload on "resolved" comes back through the normal
        // path below.
        return this.startResolvePoll();
      }
      if (window.show_loadingscreen) {
        this.ws.cmd("channelJoin", {
          "channels": ["siteChanged", "serverChanged", "announcerChanged"]
        });
      } else {
        this.ws.cmd("channelJoin", {
          "channels": ["siteChanged", "serverChanged"]
        });
      }
      this.announceWebsocket();
      this.ws.cmd("serverInfo", [], (function (_this) {
        return function (server_info) {
          return _this.setServerInfo(server_info);
        };
      })(this));
      if (window.show_loadingscreen) {
        this.ws.cmd("announcerInfo", [], (function (_this) {
          return function (announcer_info) {
            return _this.setAnnouncerInfo(announcer_info);
          };
        })(this));
      }
      // A waiting/error iframe is not loaded, but still needs the initial
      // retry snapshot immediately (and again after reconnecting).
      this.reloadXiteInfo();
      // Nav-icon / tab notification badge: fetch the current unread total now
      // and keep it fresh on a light timer (the count is cheap on the node).
      this.pollNotificationCount();
      if (this.sync_badge) this.pollConnectionStatus();
      if (!this.notif_poll_timer) {
        this.notif_poll_timer = setInterval(((function (_this) {
          return function () {
            if (_this.sync_badge) _this.pollConnectionStatus();
            _this.pollModifiedFiles();
            return _this.pollNotificationCount();
          };
        })(this)), 5000);
      }
      setTimeout(((function (_this) {
        return function () {
          if (!_this.xite_info) {
            return _this.reloadXiteInfo();
          }
        };
      })(this)), 2000);
    };

    // Recheck the node's authenticated connections after a foreground wake
    // or a missed serverChanged event, independently of this Xite's hosts.
    Wrapper.prototype.pollConnectionStatus = function () {
      if (document.hidden || window.resolving_host || !this.ws || !this.ws.connected ||
          !this.ws.ws || this.ws.ws.readyState !== 1) return;
      var probe = this.connection_probe = {};
      this.ws.cmd("connectionStatus", [], (result) => {
        if (this.connection_probe !== probe || !result || typeof result.connected !== "boolean") return;
        this.peer_connected = result.connected;
        this.renderSyncStatus();
      });
    };

    Wrapper.prototype.renderSyncStatus = function () {
      // Per-file events contain only a partial snapshot.
      var snapshot = this.xite_info;
      if (snapshot && typeof snapshot.initial_sync === "boolean" && snapshot !== this.sync_info) {
        this.sync_info = snapshot;
        if (snapshot.address === (this.address || window.address) && !this.sync_complete &&
            !(this.server_info && Number.isInteger(this.server_info.connected_peers)) &&
            (snapshot.sync_step === "checking" || snapshot.sync_step === "receiving")) {
          this.connection_probe = null;
          this.peer_connected = true;
        }
      }
      var panel = this.sync_panel, info = this.sync_info, server = this.server_info;
      var badge = this.sync_badge;
      if (!panel || !server) return;
      var tor = server.tor_status, percent = server.tor_bootstrap_percent;
      var network = server.network_status || {}, i2p = network.i2p || {};
      var i2pReady = i2p.enabled && i2p.phase === "Ready";
      var i2pStarting = i2p.enabled && /^Starting/.test(i2p.phase);
      var torReady = tor === "Always" || tor === "OK";
      var booting = !i2pReady && tor === "Bootstrapping";
      var measured = booting && Number.isInteger(percent) && percent > 0 && percent < 100;
      var waitingI2p = !torReady && i2pStarting;
      var needsRoute = !i2pReady && (booting || waitingI2p || tor === "Failed" || tor === "Recovering");
      var offline = server.offline || (this.ws && !this.ws.connected && !this.pending_socket_close);
      // Tor can be optional. A different route may still have live peers.
      if (offline || (needsRoute && !Number.isInteger(server.connected_peers))) {
        this.connection_probe = null;
        this.peer_connected = false;
      }
      // Only finish a dialog that was already showing progress. Remember a
      // warm connection even if serverInfo arrives before the Xite snapshot.
      var connected = this.peer_connected;
      if (connected && panel.hidden) this.sync_complete = true;
      if (this.loading.screen_visible) {
        // A first visit already has a full-screen download indicator.
        panel.hidden = true;
        if (badge) badge.hidden = true;
        var meter = document.querySelector(".loading-tor");
        if (meter) {
          meter.hidden = !booting || !this.loading.tor_waiting;
          if (!meter.hidden) {
            meter.querySelector("span").textContent = measured ? percent + "%" : "";
            var bar = meter.querySelector("progress");
            if (measured) bar.value = percent;
            else bar.removeAttribute("value");
          }
        }
        return;
      }
      if (!info || info.address !== (this.address || window.address) || window.resolving_host ||
          !info.settings || !info.settings.serving || info.update_phase === "deleting") {
        panel.hidden = true;
        if (badge) badge.hidden = true;
        return;
      }
      var step = info.sync_step;
      var withRoute = needsRoute || tor === "Always" || i2pReady;
      if (badge) {
        var trying = booting || waitingI2p || tor === "Recovering" || step === "connecting" || step === "verifying" ||
          (info.initial_sync && info.sync_status === "waiting" && !this.sync_complete);
        var failed = tor === "Failed" && !i2pReady && !waitingI2p;
        var state = connected ? "connected" : !offline && !failed && trying ? "connecting" : "offline";
        badge.hidden = !!connected;
        if (badge.dataset.state !== state) {
          badge.dataset.state = state;
          var label = state === "connecting" ? "Connecting to the network" : "No peers connected";
          if (!connected) badge.setAttribute("aria-label", label);
          badge.parentElement.title = connected ? "" : label;
        }
      }
      // Once connected, or manually collapsed, keep subsequent background
      // checks and reconnects in the signal alone. Never wait for files.
      if (this.sync_complete || this.sync_dismissed || (!info.initial_sync && panel.hidden)) {
        if (!connected || this.sync_dismissed) panel.hidden = true;
        return;
      }
      var title, detail, index, count;
      if (connected) {
        step = "complete";
        title = "Connected";
        detail = "Peer verified.";
        count = "100%";
        index = 3;
        this.sync_complete = true;
        setTimeout(function () { panel.hidden = true; }, 1000);
      } else if (offline) {
        step = "offline";
        title = "Offline mode";
        detail = "Showing saved content.";
        index = 0;
      } else if (needsRoute) {
        step = booting ? "tor" : waitingI2p ? "private" : "retry";
        title = waitingI2p ? "Connecting privately" : booting ? "Connecting to Tor" : "Reconnecting to Tor";
        detail = "Showing saved content until a peer responds.";
        if (measured) count = "Tor " + percent + "%";
        index = 0;
      } else if (!step && info.sync_status === "failed") {
        step = "retry";
        title = "Waiting to retry";
        detail = "No peer responded. Showing saved content.";
        index = 1;
      } else if (step === "verifying") {
        title = "Verifying a peer";
        detail = "Checking the peer’s identity.";
        index = 2;
      } else if (step === "connecting" || (withRoute && info.sync_status === "waiting")) {
        step = "connecting";
        title = "Connecting to peers";
        detail = i2pReady && !torReady ? "I2P is ready. Waiting for a peer." :
          tor === "Always" ? "Tor is ready. Waiting for a peer." : "Showing saved content while peers respond.";
        index = 1;
      } else {
        panel.hidden = true;
        return;
      }
      var first = withRoute || index === 0 ? 0 : 1;
      var heading = panel.querySelector("strong");
      if (heading.textContent !== title) heading.textContent = title;
      panel.querySelector(".sync-detail").textContent = detail;
      panel.querySelector(".sync-count").textContent = count ||
        (step === "retry" || step === "offline" ? "" : "Step " + (index + 1 - first) + " of " + (3 - first));
      panel.querySelectorAll("i").forEach(function (bar, i) {
        bar.hidden = i < first;
        bar.className = i < index ? "done" : i === index ? "active" : "";
      });
      panel.dataset.step = step;
      panel.hidden = false;
    };

    Wrapper.prototype.setServerInfo = function (server_info) {
      if (!server_info || typeof server_info !== "object" || Array.isArray(server_info) || server_info.error) {
        return;
      }
      this.server_info = server_info;
      // A busy dashboard and a Xite with no hosts share the same node.
      if (Number.isInteger(server_info.connected_peers) && server_info.connected_peers >= 0) {
        this.connection_probe = null;
        this.peer_connected = server_info.connected_peers > 0;
      }
      if (this.sync_panel) this.renderSyncStatus();
      return this.updateTheme();
    };

    Wrapper.prototype.updateTheme = function () {
      var settings = this.server_info && this.server_info.user_settings;
      if (!settings || (settings.theme !== "light" && settings.theme !== "dark") || !document.body) {
        return;
      }
      if (!this.theme_media && window.matchMedia) {
        this.theme_media = window.matchMedia("(prefers-color-scheme: dark)");
        var _this = this;
        var onThemeChange = function () { _this.updateTheme(); };
        if (this.theme_media.addEventListener) {
          this.theme_media.addEventListener("change", onThemeChange);
        } else {
          this.theme_media.addListener(onThemeChange);
        }
      }
      var theme = settings.theme === "dark" ? "dark" : "light";
      if (settings.use_system_theme !== false && this.theme_media) {
        theme = this.theme_media.matches ? "dark" : "light";
      }
      // Preserve open panels, drafts and the live globe while repainting chrome.
      document.body.classList.toggle("theme-light", theme === "light");
      document.body.classList.toggle("theme-dark", theme === "dark");
    };

    Wrapper.prototype.onCloseWebsocket = function (e) {
      this.creatorSigning?.cancel();
      var pending = this.pending_socket_close = {};
      this.modified_scan = null;
      this.modified_scan_due = 0;
      this.publish_probe = null;
      if (this.publishing_root) this.retry_root = !this.xite_info?.publish_pending;
      this.publishing_root = null;
      this.connection_probe = null;
      if (this.sync_panel) this.sync_panel.hidden = true;
      this.wrapperWsInited = false;
      this.clearIframeReload();
      this.iframe_recovery_pending = false;
      return setTimeout(((function (_this) {
        return function () {
          // The delay keeps a blip from flashing a banner, but a throttled
          // background tab can fire it long after the socket already came
          // back. Announcing a loss then is both wrong and sticky (the banner
          // has no timeout), and it makes the following open report a recovery
          // from an outage the user never saw. Reconnected means nothing to
          // report.
          if (_this.ws.connected || _this.pending_socket_close !== pending) {
            return;
          }
          _this.pending_socket_close = null;
          _this.peer_connected = false;
          // A departing page closes its local socket while the node stays
          // connected. Show loss only if this page outlives the socket grace
          // period. Explicit peer losses still render on the first update.
          if (_this.sync_badge) _this.renderSyncStatus();
          _this.sendInner({
            "cmd": "wrapperClosedWebsocket"
          });
          if (e && e.code === 1000 && e.wasClean === false) {
            return _this.ws_error = _this.notifications.add("connection", "error", "UiServer Websocket error, please reload the page.");
          } else if (e && e.code === 1001 && e.wasClean === true) {

          } else if (!_this.ws_error) {
            _this.ws_error = _this.notifications.add("connection", "error", "Reconnecting to EpixNet...");
            // Thirty seconds is past any reconnect delay: by then the app
            // itself is most likely gone, and only a restart brings it back.
            if (_this.ws_lost_timer) {
              clearTimeout(_this.ws_lost_timer);
            }
            _this.ws_lost_timer = setTimeout(function () {
              _this.ws_lost_timer = null;
              if (_this.ws.connected || !_this.ws_error) {
                return;
              }
              return _this.ws_error = _this.notifications.add("connection", "error", "Reconnecting to EpixNet...<br>EpixNet isn't answering. Close and reopen the app.");
            }, 30000);
            return _this.ws_error;
          }
        };
      })(this)), 1000);
    };

    // Resolving mode: follow the node's name lookup once a second. One poll
    // in flight at a time, and none while the socket is down, so a reconnect
    // does not flush a backlog of stale polls.
    Wrapper.prototype.startResolvePoll = function () {
      var _this = this;
      if (!this.resolve_poll_timer) {
        this.resolve_poll_timer = setInterval(function () {
          return _this.pollResolveStatus(false);
        }, 1000);
      }
      return this.pollResolveStatus(true);
    };

    Wrapper.prototype.pollResolveStatus = function (force) {
      var _this = this;
      if (!this.ws.connected || this.resolve_done) {
        return;
      }
      if (!force && this.resolve_inflight && Date.now() - this.resolve_inflight < 5000) {
        return;
      }
      this.resolve_inflight = Date.now();
      return this.ws.cmd("resolveStatus", {
        host: window.resolving_host
      }, function (status) {
        _this.resolve_inflight = null;
        return _this.setResolveStatus(status);
      });
    };

    Wrapper.prototype.setResolveStatus = function (status) {
      if (this.resolve_done) {
        return;
      }
      if (!status || typeof status !== "object" || status.error) {
        return this.log("resolveStatus returned nothing usable:", status);
      }
      if (status.state === "resolved") {
        this.resolve_done = true;
        if (this.resolve_poll_timer) {
          clearInterval(this.resolve_poll_timer);
          this.resolve_poll_timer = null;
        }
        this.log("Resolved " + window.resolving_host + " to " + status.address + ", reloading");
        // Show the first real stage before reloading: the reloaded page
        // starts on that same stage, so the ticker reads as continuing.
        this.loading.clearPreStage("");
        return window.location.replace(window.location.href);
      }
      return this.loading.showResolveStatus(status);
    };

    Wrapper.prototype.xiteOrigin = function (reference) {
      var dotted = /\.epix$/i.test(reference);
      var label = dotted ? reference.slice(0, -5) : reference;
      var folded = label.toLowerCase();
      var charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
      // Legacy addresses allow uniform case. The 32-byte Bech32m format
      // is lowercase with four zero padding bits in its final data word.
      var native = label.length === 63;
      var canonicalCase = label === folded || (!native && label === label.toUpperCase());
      if ((native || label.length === 43) && canonicalCase &&
          /^epix1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+$/i.test(label) &&
          (!native || "qs".includes(label.at(-7)))) {
        var values = [3, 3, 3, 3, 0, 5, 16, 9, 24];
        for (var i = 5; i < folded.length; i++) values.push(charset.indexOf(folded[i]));
        var checksum = 1;
        var generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
        for (var value of values) {
          var high = checksum >>> 25;
          checksum = ((checksum & 0x1ffffff) << 5) ^ value;
          for (var bit = 0; bit < 5; bit++) {
            if ((high >>> bit) & 1) checksum ^= generators[bit];
          }
        }
        if (checksum === (native ? 0x2bc830a3 : 1)) return folded + ".epix";
      }
      // Address-shaped labels are never xID names, including bad checksums.
      if (/^epix1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{20,}$/.test(folded)) return null;
      if (dotted && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(folded)) return folded + ".epix";
      return null;
    };

    // Legacy path-form xite links already redirect when followed. Give native
    // hover, copy and open-in-new-tab actions that same destination beforehand.
    // The server still validates navigation and enforces origin permissions.
    Wrapper.prototype.canonicalXiteLink = function (href, base, documentUrl, target) {
      const xiteOrigin = Wrapper.prototype.xiteOrigin;
      if (typeof href !== "string" || !href || href !== href.trim() ||
          /^[?#]/.test(href) || /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(href) ||
          /[\x00-\x1f\x7f\\]/.test(href)) return null;
      try {
        var doc = new URL(documentUrl);
        var url = new URL(href, base);
        if ((doc.protocol !== "https:" && doc.protocol !== "http:") ||
            url.origin !== doc.origin || url.username || url.password ||
            url.searchParams.has("wrapper_nonce")) return null;
        var path = url.pathname.slice(1);
        var first = path.split("/")[0];
        var origin = xiteOrigin(first);
        // href retains empty query/fragment delimiters as well as encoded bytes.
        var suffix = url.href.slice(url.origin.length + url.pathname.length);
        if (xiteOrigin(doc.hostname)) {
          if (!origin) return null;
          return doc.protocol + "//" + origin + "/" + path.slice(first.length + 1) + suffix;
        }
        // Invalid proxy hosts must not fall through to the node's path mode.
        if (/\.epix$/i.test(doc.hostname) ||
            (/^epix1/i.test(doc.hostname) && doc.hostname.length > 20 && doc.hostname.indexOf(".") < 0)) return null;
        var source = xiteOrigin(doc.pathname.split("/")[1]);
        if (!source || origin !== source) return null;
        path = path.slice(first.length + 1);
        first = path.split("/")[0];
        origin = xiteOrigin(first);
        if (!origin) return null;
        var rest = path.slice(first.length + 1);
        // An iframe HTML file stays in its current wrapper. Only a root or
        // directory, or an HTML document opened outside the iframe, redirects.
        var topLevel = /^(?:_top|_parent|_blank)$/i.test(target || "");
        if (rest && !rest.endsWith("/") && !(topLevel && /\.html?$/.test(rest))) return null;
        return doc.origin + "/" + origin + "/" + rest + suffix;
      } catch (_) {
        return null;
      }
    };

    Wrapper.prototype.updateXiteLinks = function () {
      var doc = null;
      try {
        var candidate = document.getElementById("inner-iframe").contentDocument;
        if (candidate && candidate.location.origin === window.location.origin &&
            /^(?:https?:)$/.test(candidate.location.protocol)) doc = candidate;
      } catch (_) {} // A navigated cross-origin frame is outside this wrapper.
      if (this.xite_link_document === doc) return;
      if (this.xite_link_observer) this.xite_link_observer.disconnect();
      if (this.xite_link_cleanup) this.xite_link_cleanup();
      this.xite_link_document = doc;
      this.xite_link_observer = null;
      this.xite_link_cleanup = null;
      if (!doc) return;
      var wrapper = this;
      var rewritten = new WeakMap();
      function normalize(anchor) {
        if (!anchor.matches || !anchor.matches("a[href],area[href]")) return;
        var current = anchor.getAttribute("href");
        var previous = rewritten.get(anchor);
        var raw = previous && current === previous.canonical ? previous.raw : current;
        var canonical = null;
        if (!anchor.hasAttribute("download") && !anchor.closest("[contenteditable]")) {
          var baseTarget = doc.querySelector("base[target]");
          var target = anchor.hasAttribute("target") ? anchor.getAttribute("target") :
            (baseTarget ? baseTarget.getAttribute("target") : "");
          canonical = wrapper.canonicalXiteLink(raw, anchor.baseURI, doc.location.href, target);
        }
        if (canonical && canonical !== raw) {
          rewritten.set(anchor, { raw: raw, canonical: canonical });
          if (current !== canonical) anchor.setAttribute("href", canonical);
        } else {
          rewritten.delete(anchor);
          if (current !== raw) anchor.setAttribute("href", raw);
        }
      }
      function scan(node) {
        normalize(node);
        if (node.querySelectorAll) node.querySelectorAll("a[href],area[href]").forEach(normalize);
      }
      function hasBase(node) {
        return node.nodeType === 1 &&
          (node.localName === "base" || !!node.querySelector("base"));
      }
      scan(doc);
      var lastBase = doc.baseURI;
      var lastLocation = doc.location.href;
      function revalidate(event) {
        // History navigation can change relative URL resolution without any
        // DOM mutation. Refresh before the browser previews or follows a link.
        if (doc.baseURI !== lastBase || doc.location.href !== lastLocation) {
          lastBase = doc.baseURI;
          lastLocation = doc.location.href;
          scan(doc);
        } else if (event.type !== "pointermove") {
          var node = event.target;
          if (node && !node.closest) node = node.parentElement;
          var anchor = node && node.closest && node.closest("a[href],area[href]");
          if (anchor) normalize(anchor);
        }
      }
      var interactions = ["pointerover", "pointermove", "focusin", "click", "auxclick", "contextmenu", "dragstart"];
      interactions.forEach(function (type) { doc.addEventListener(type, revalidate, true); });
      this.xite_link_cleanup = function () {
        interactions.forEach(function (type) { doc.removeEventListener(type, revalidate, true); });
      };
      this.xite_link_observer = new window.MutationObserver(function (changes) {
        // A changed base affects every relative link. Otherwise inspect only
        // changed links and subtrees, including editors entering/leaving edit mode.
        var baseChanged = changes.some(function (change) {
          return change.target.localName === "base" ||
            (change.type === "childList" &&
              (Array.from(change.addedNodes).some(hasBase) || Array.from(change.removedNodes).some(hasBase)));
        });
        if (baseChanged) return scan(doc);
        changes.forEach(function (change) {
          if (change.type === "attributes") {
            if (change.attributeName === "contenteditable") scan(change.target);
            else normalize(change.target);
          } else {
            change.addedNodes.forEach(scan);
          }
        });
      });
      this.xite_link_observer.observe(doc, {
        subtree: true, childList: true, attributes: true,
        attributeFilter: ["href", "target", "download", "contenteditable"]
      });
    };

    // The inner frame is an opaque origin (in host mode, another origin), so
    // the chrome can neither read its document nor tell one document from
    // the next by identity, and the frame's `load` event is no help: a
    // missing subresource can hold a document's load event back for minutes
    // while the user reloads, and Chromium fires it for the chrome's own
    // fragment-only src writes on the same document. What identifies a
    // document is its own word: the frame library introduces a document
    // once, at construction (`innerReady`). Readiness, the socket
    // announcement, the placeholder state and the probe belong to one
    // document and start over here, so a replacement (an in-frame reload
    // keeps the WindowProxy and may keep the URL) is told the socket is
    // open and inherits nothing the old one reported. A pending nonce
    // recovery was the old document's: released, so its late reply cannot
    // navigate the new one.
    Wrapper.prototype.newInnerDocument = function () {
      this.creatorSigning?.cancel();
      if (this.releasePicker) this.releasePicker();
      this.pickerReady = null;
      this.inner_generation = (this.inner_generation || 0) + 1;
      this.inner_ready = false;
      this.wrapperWsInited = false;
      this.inner_probe_id = 0;
      this.inner_load_state = null;
      this.inner_loaded = false;
      if (this.iframe_reload_request) {
        this.clearIframeReload();
        this.iframe_recovery_pending = false;
      }
    };

    // What a document's word means. `introduced` is an innerReady: from a
    // document that already introduced itself it can only be a replacement,
    // whether or not the old document's load event ever arrived. A `pong`
    // answers this chrome's own probe and never starts a document: it only
    // confirms the current one.
    Wrapper.prototype.innerIsReady = function (introduced) {
      if (introduced) {
        if (this.inner_ready) {
          this.newInnerDocument();
          // The document that speaks is up, whatever its load event does:
          // a legacy page with two frame instances gets none after this.
          this.inner_loaded = this.loadingDocumentReady();
        } else if (this.iframe_reload_request) {
          // The real document arrived on its own (the placeholder's refresh)
          // while a recovery reload was still waiting for its nonce: that
          // reload was for the placeholder this document replaced.
          this.clearIframeReload();
          this.iframe_recovery_pending = false;
        }
      }
      this.inner_ready = true;
      this.inner_probe_id = 0;
      // The node's waiting placeholder never speaks the frame protocol: a
      // document that does is the xite, whatever the last one reported.
      this.inner_load_state = null;
      this.dismissLoadingScreen(this.xite_info);
      return this.announceWebsocket();
    };

    // Ask a document that has not spoken whether its frame library is up.
    // The first document can start before this chrome listens (script_init
    // navigates the frame before all.js runs), so its innerReady can be
    // missed; every later document starts after the chrome listens and
    // needs no probe. The library answers a ping with `pong` on the chrome's
    // own message id, which only the latest probe accepts. `wrapperReady`
    // would make it repeat innerReady, and a repeated innerReady cannot be
    // told from a new document introducing itself.
    Wrapper.prototype.probeInner = function () {
      this.inner_probe_counter = (this.inner_probe_counter || 0) - 1;
      this.inner_probe_id = this.inner_probe_counter;
      return this.sendInner({ "cmd": "ping", "id": this.inner_probe_id });
    };

    Wrapper.prototype.announceWebsocket = function () {
      if (this.inner_ready && this.ws.ws && this.ws.ws.readyState === 1 && !this.wrapperWsInited) {
        // Marked before posting: a page that answers the announcement with
        // another innerReady is not announced to twice.
        this.wrapperWsInited = true;
        return this.sendInner({
          cmd: "wrapperOpenedWebsocket",
          filePicker: this.canPickFile(),
          multipleFiles: this.canPickFile(),
          xitePicker: !!this.xitePickerMode()
        });
      }
    };

    Wrapper.prototype.loadingDocumentReady = function () {
      // The inner frame is an opaque origin (the sandbox has no
      // allow-same-origin), so its document cannot be read from here. A frame
      // still on about:blank is not the xite; the placeholder the node serves
      // while a xite is not ready announces itself from inside the frame
      // (`innerLoadState`, see setInnerLoadState) and is not the xite either.
      var frame = document.getElementById("inner-iframe");
      var src = (frame && frame.getAttribute && frame.getAttribute("src")) || "";
      if (!src || src === "about:blank") return false;
      if (this.inner_load_state) return false;
      return true;
    };

    // A slow subresource can hold the frame's load event indefinitely.
    // Once the node verifies the clone, EpixFrame's handshake also proves
    // the real document has replaced the waiting page. Either can arrive first.
    Wrapper.prototype.dismissLoadingScreen = function (info) {
      if (!this.loading.screen_visible || window.resolving_host || !info || !info.settings) return;
      if (!this.inner_loaded && this.inner_ready && info.clone_status && info.clone_status.state === "complete") {
        this.inner_loaded = this.loadingDocumentReady();
      }
      if (this.inner_loaded && info.settings.size > 0 && info.settings.size <= info.size_limit * 1024 * 1024) {
        this.loading.hideScreen();
      }
    };

    Wrapper.prototype.setInnerLoadState = function (state) {
      // The node's waiting placeholder reports "waiting" from inside the
      // frame. It is not the xite: keep the loading screen up and, once the
      // clone is complete, load the real document in its place (once).
      // The placeholder never introduces itself: a document that did is the
      // xite, and its "waiting" would only make this chrome reload the frame
      // (and ask the node for a nonce) on a page's say-so.
      if (this.inner_ready) {
        return;
      }
      this.inner_load_state = state === "waiting" ? "waiting" : null;
      if (!this.inner_load_state) {
        return;
      }
      this.inner_loaded = false;
      var status = this.xite_info && this.xite_info.clone_status;
      if (status && status.state === "complete" && !this.iframe_recovery_pending) {
        this.iframe_recovery_pending = true;
        return this.reloadIframe();
      }
    };

    Wrapper.prototype.onPageLoad = function (e) {
      var ref;
      this.log("onPageLoad");
      // Bound to the inner frame's `load` and to this window's own `load`.
      // A load starts no document (see newInnerDocument): a new document
      // introduces itself, and one that could not is probed below.
      this.inner_loaded = this.loadingDocumentReady();
      // A recovery reload made for the waiting placeholder outlives the
      // placeholder's own load event, which follows its announcement within
      // milliseconds. Any other load while a reload awaits its nonce means
      // the frame moved on: the reply must not navigate it back.
      if (this.iframe_reload_request && this.inner_load_state !== "waiting") {
        this.clearIframeReload();
      }
      this.iframe_recovery_pending = false;
      if (window.resolving_host) {
        return; // the iframe is blank; there is no xite to ask about yet
      }
      this.dismissLoadingScreen(this.xite_info);
      if (!this.fileManager && !this.inner_ready) {
        this.probeInner();
      }
      if (this.ws.ws.readyState === 1 && !this.xite_info) {
        return this.reloadXiteInfo();
      } else if (this.xite_info && (ref = this.xite_info.content) && typeof ref.title === "string" && ref.title.trim() && !this.is_title_changed) {
        window.document.title = this.xite_info.content.title + " - EpixNet";
        return this.log("Setting title to", window.document.title);
      }
    };

    Wrapper.prototype.onWrapperLoad = function () {
      this.script_nonce = window.script_nonce;
      this.wrapper_key = window.wrapper_key;
      delete window.wrapper;
      delete window.wrapper_key;
      delete window.script_nonce;
      return $("#script_init").remove();
    };

    Wrapper.prototype.pollNotificationCount = function () {
      if (!this.ws || !this.ws.ws || this.ws.ws.readyState !== 1) {
        return;
      }
      return this.ws.cmd("notificationCount", [], (function (_this) {
        return function (res) {
          if (res && typeof res.count === "number") {
            _this.updateNotificationBadge(res.count);
          }
        };
      })(this));
    };

    Wrapper.prototype.updateNotificationBadge = function (count) {
      count = count || 0;
      var changed = count !== (this.notif_count || 0);
      this.notif_count = count;
      // Re-applied every poll (cheap) so the count survives a xite setting its
      // own document.title between polls.
      this.applyTitleBadge();
      if (changed) {
        this.applyFixbuttonBadge();
        this.applyFaviconBadge();
      }
    };

    Wrapper.prototype.applyFixbuttonBadge = function () {
      var count = this.notif_count || 0;
      var fixbutton = document.querySelector(".fixbutton");
      if (!fixbutton) {
        return;
      }
      var badge = fixbutton.querySelector(".fixbutton-badge");
      if (count <= 0) {
        if (badge) {
          badge.style.display = "none";
        }
        return;
      }
      if (!badge) {
        badge = document.createElement("span");
        badge.className = "fixbutton-badge";
        fixbutton.appendChild(badge);
      }
      badge.textContent = count > 99 ? "99+" : String(count);
      badge.style.display = "";
    };

    Wrapper.prototype.applyTitleBadge = function () {
      var count = this.notif_count || 0;
      var title = window.document.title || "";
      // Strip only the exact prefix we added last time, so a xite's own
      // "(2) ..." title is never clobbered.
      var prev = this._title_badge || "";
      if (prev && title.indexOf(prev) === 0) {
        title = title.slice(prev.length);
      }
      var next = count > 0 ? "(" + (count > 99 ? "99+" : count) + ") " : "";
      this._title_badge = next;
      window.document.title = next + title;
    };

    Wrapper.prototype.setXiteFavicon = function (path) {
      var root = window.xite_root;
      var icon;
      try {
        icon = new URL(path, window.location.origin + root);
      } catch (_) {
        return;
      }
      // A manifest names a file relative to this xite, including on deep links.
      if (icon.origin !== window.location.origin || !icon.pathname.startsWith(root) ||
          icon.pathname === root || icon.href === this._orig_favicon) return;
      this._orig_favicon = icon.href;
      if (!this.notif_count) this.applyFaviconBadge();
    };

    Wrapper.prototype.applyFaviconBadge = function () {
      try {
        var count = this.notif_count || 0;
        // Share one link with the server-rendered icon. A manifest arriving
        // during a badge changes only the icon to restore when it clears.
        var link = document.querySelector("link[rel~='icon']");
        if (this._orig_favicon === undefined) {
          this._orig_favicon = (link && link.href) ? link.href : "/uimedia/img/favicon.ico";
        }
        if (!link) {
          link = document.createElement("link");
          link.rel = "icon";
          document.head.appendChild(link);
        }
        if (count <= 0) {
          if (link.href !== this._orig_favicon) {
            link.href = this._orig_favicon;
          }
          return;
        }
        var size = 32;
        var canvas = document.createElement("canvas");
        canvas.width = canvas.height = size;
        var ctx = canvas.getContext("2d");
        ctx.fillStyle = "#F0224B";
        ctx.beginPath();
        ctx.arc(size / 2, size / 2, size / 2, 0, 2 * Math.PI);
        ctx.fill();
        var label = count > 99 ? "99+" : String(count);
        ctx.fillStyle = "#ffffff";
        ctx.font = "bold " + (label.length > 2 ? 14 : 20) + "px sans-serif";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(label, size / 2, size / 2 + 1);
        link.href = canvas.toDataURL("image/png");
      } catch (e) {
        // Canvas unsupported: the nav-icon and title badges still work.
      }
    };

    Wrapper.prototype.sendInner = function (message) {
      var origin = this.expectedInnerOrigin();
      if (origin === null) return false;
      // A frame keeps its WindowProxy when it navigates. Pending replies and
      // events must not follow it to another xite's real origin.
      return this.inner.postMessage(message, origin === "null" ? "*" : origin);
    };

    Wrapper.prototype.reloadXiteInfo = function () {
      var params;
      if (this.loading.screen_visible) {
        params = {
          "file_status": window.file_inner_path
        };
      } else {
        params = {};
      }
      return this.ws.cmd("siteInfo", params, (function (_this) {
        return function (xite_info) {
          var ref;
          if (!xite_info || !xite_info.settings) {
            // No xite behind this session (an unbound socket, or a xite that
            // is gone): nothing to render, and throwing here would stop the
            // rest of the boot.
            _this.log("siteInfo returned nothing usable:", xite_info);
            return;
          }
          _this.address = xite_info.address;
          _this.setXiteInfo(xite_info);
          _this.updateProgress(xite_info);
          if (xite_info.settings.size > xite_info.size_limit * 1024 * 1024 && !_this.loading.screen_visible) {
            _this.displayConfirm("Xite is larger than allowed: " + ((xite_info.settings.size / 1024 / 1024).toFixed(1)) + "MB/" + xite_info.size_limit + "MB", "Set limit to " + xite_info.next_size_limit + "MB", function () {
              return _this.ws.cmd("siteSetLimit", [xite_info.next_size_limit], function (res) {
                if (res === "ok") {
                  return _this.notifications.add("size_limit", "done", "Xite storage limit modified!", 5000);
                }
              });
            });
          }
          if ((ref = xite_info.content) && typeof ref.title === "string" && ref.title.trim() && !_this.is_title_changed) {
            window.document.title = xite_info.content.title + " - EpixNet";
            return _this.log("Setting title to", window.document.title);
          }
        };
      })(this));
    };

    // Only the node's verified reverse mapping may rename an address visit.
    // The serving identity and active download remain keyed by the address.
    Wrapper.prototype.applyCanonicalDomain = function (xite_info) {
      var address = this.address || window.address;
      var domain = xite_info.canonical_domain;
      if (this.canonical_domain_applied || xite_info.address !== address ||
          typeof domain !== "string" ||
          !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.epix$/.test(domain)) return;
      var url = new URL(window.location.href);
      if (url.protocol !== "http:" && url.protocol !== "https:") return;
      // Keep the exact origin and address path the picker caller pinned.
      if (url.search === "?pick=1") return;
      if (url.hostname === address || url.hostname === address + ".epix") {
        // Different origins cannot use replaceState. Replace this history
        // entry once; the new wrapper joins the same node download.
        url.hostname = domain;
        if (url.href === window.location.href) return;
        this.canonical_domain_applied = true;
        window.location.replace(url.href);
      } else if (["127.0.0.1", "localhost", "[::1]"].indexOf(url.hostname) !== -1) {
        var first = url.pathname.split("/")[1];
        if (first !== address && first !== address + ".epix") return;
        // Mobile shells display this same-origin URL through their normal
        // location observer. Keep the iframe, progress, query and fragment.
        url.pathname = "/" + domain + url.pathname.slice(first.length + 1);
        this.canonical_domain_applied = true;
        window.history.replaceState(window.history.state, "", url.href);
      }
    };

    Wrapper.prototype.setXiteInfo = function (xite_info) {
      var ref, ref1, ref2, ref3;
      // On a first network visit, the manifest can arrive after the wrapper
      // was rendered. Apply its hints only for the active xite.
      if (!this.fileManager && xite_info.address === (this.address || window.address) && xite_info.content) {
        var viewport = xite_info.content.viewport;
        if (!this.is_viewport_changed && typeof viewport === "string" && viewport.trim()) {
          this.setViewport(viewport);
        }
        var favicon = xite_info.content.favicon;
        if (typeof favicon === "string" && favicon.trim()) this.setXiteFavicon(favicon);
      }
      // Clone progress carries only settings.size, not an authoritative
      // permissions/identity snapshot. Preserve fields from the latest full
      // snapshot so progress cannot erase a grant or switch local storage to
      // the anonymous identity. Full snapshots still replace revoked grants.
      if (!Array.isArray(xite_info.settings && xite_info.settings.permissions) && this.xite_info) {
        xite_info = $.extend({}, this.xite_info, xite_info, {
          settings: $.extend({}, this.xite_info.settings, xite_info.settings),
          content: $.extend({}, this.xite_info.content, xite_info.content)
        });
      }
      // A final worker callback can arrive after the node verified the
      // clone. Keep the verified state for this attempt while still applying
      // any other settings (including changed permissions) in the snapshot.
      var previous = this.xite_info && this.xite_info.clone_status;
      var status = xite_info.clone_status;
      if (previous && status && (status.attempt < previous.attempt ||
          (status.attempt === previous.attempt && previous.state === "complete" && status.state !== "complete"))) {
        xite_info = $.extend({}, xite_info, {clone_status: previous});
      }
      // Discovery only advances the search. Only actual file senders get a
      // count. A legacy snapshot includes this node in its saved peer list.
      var peersAdded = xite_info.event && xite_info.event[0] === "peers_added";
      if (peersAdded || (this.loading.screen_visible && !this.xite_info)) {
        var candidates = xite_info.clone_status && xite_info.clone_status.peers;
        var foundPeers = typeof candidates === "number" ? candidates > 0 : xite_info.peers > (peersAdded ? 0 : 1);
        this.loading.printLine(foundPeers ? "Peers found" : "Searching for peers...");
        if (peersAdded) {
          this.loading.noteProgress();
          if (foundPeers) this.loading.setStage(1, "Requesting xite information from peers.");
        }
      }
      if (xite_info.event != null) {
        if (xite_info.event[0] === "file_added" && xite_info.bad_files) {
          // Only the required core downloads before the page loads. The
          // optional set is deliberately NOT mentioned here: "+ 1,157 optional
          // files (234.3 GB)" on a first-visit screen reads as what is about
          // to be downloaded, when those files only ever fetch on demand. The
          // sidebar still shows the full size breakdown for whoever asks.
          var fmtSize = function (bytes) {
            if (!bytes && bytes !== 0) return "";
            if (bytes >= 1024 * 1024 * 1024) return (bytes / 1024 / 1024 / 1024).toFixed(1) + " GB";
            if (bytes >= 1024 * 1024) return (bytes / 1024 / 1024).toFixed(1) + " MB";
            return Math.max(1, Math.round(bytes / 1024)) + " KB";
          };
          var needed_line = xite_info.bad_files + " files needed to load";
          if (xite_info.size_needed) needed_line = xite_info.bad_files + " files (" + fmtSize(xite_info.size_needed) + ") needed to load";
          this.loading.noteProgress();
          this.loading.printLine(needed_line);
          this.loading.setTransfer(0, xite_info.bad_files, 0);
          this.loading.setStage(2, "Downloading the files needed to open this xite.");
        } else if (xite_info.event[0] === "file_done") {
          this.loading.noteProgress();
          this.loading.printLine(xite_info.event[1] + " downloaded");
          if (xite_info.started_task_num > 0 && xite_info.event[1] !== "content.json") {
            // peers_serving is how many peers the files are actually coming
            // from, which is not xite_info.peers (how many were discovered).
            var serving = xite_info.peers_serving || 0;
            var files_done = xite_info.started_task_num - xite_info.tasks;
            // Never step backwards (events can arrive out of order).
            if (files_done >= (this.max_files_done || 0)) {
              this.max_files_done = files_done;
              this.loading.setTransfer(files_done, xite_info.started_task_num, serving);
              this.loading.setStage(2, "Receiving the files needed to open this xite.");
            }
          }
          if (xite_info.event[1] === window.file_inner_path) {
            if ((xite_info.clone_status && xite_info.clone_status.state === "complete") ||
                (!xite_info.clone_status && xite_info.tasks === 0 && xite_info.bad_files === 0)) {
              this.loading.setStage(3, "Waiting for the page to finish opening…");
            }
            if (!this.xite_info) {
              this.reloadXiteInfo();
            }
            if (xite_info.content && typeof xite_info.content.title === "string" && xite_info.content.title.trim() && !this.is_title_changed) {
              window.document.title = xite_info.content.title + " - EpixNet";
              this.log("Required file " + window.file_inner_path + " done, setting title to", window.document.title);
            }
            if (!window.show_loadingscreen) {
              this.notifications.add("modified", "info", "New version of this page has just released.<br>Reload to see the modified content.");
            }
          }
        } else if (xite_info.event[0] === "file_failed") {
          this.xite_error = xite_info.event[1];
          if (xite_info.settings.size > xite_info.size_limit * 1024 * 1024) {
            this.loading.showTooLarge(xite_info);
          } else {
            this.loading.printLine("Waiting for " + xite_info.event[1]);
            // The node says why when it can. Older nodes only send the peer
            // count, where one peer or fewer means there was nobody to
            // fetch from.
            var reason = xite_info.reason;
            if (!reason && xite_info.peers <= 1) {
              reason = "no_peers";
            }
            var detail = this.loading.failureText(reason, xite_info.tor_status);
            if (reason === "no_peers") {
              // Only show "No peers found" after a file download has failed
              this.xite_error = "No reachable peers yet";
              this.loading.printLine("No reachable peer found in this attempt");
            }
            this.loading.setStage(this.loading.stage_index || 0, detail || "Waiting for the remaining files.", reason === "content_unverified");
            this.loading.clearWatchdog();
          }
        } else if (xite_info.event[0] === "waiting_tor") {
          this.loading.setTorWait(xite_info.tor_status || xite_info.event[1]);
        } else if (xite_info.event[0] === "tor_skipped") {
          this.loading.printLine("Tor couldn't start. Trying without it...");
          this.loading.endTorWait("Tor couldn't start. Trying without it...");
        }
      }
      // Reconnects and newly opened tabs receive snapshots rather than the
      // earlier file_done stream. Restore their actual saved progress too.
      if (this.loading.screen_visible && xite_info.started_task_num > 0) {
        var total = xite_info.started_task_num;
        var done = total - Math.max(xite_info.tasks || 0, xite_info.bad_files || 0);
        // The startup updater can fetch this manifest while the clone waits
        // for it. The retained clone counters then stay at zero until commit.
        // Only use a matching file batch. A checking pass counts peers.
        var batch = xite_info.progress;
        if (xite_info.update_phase === "updating" && batch && batch.total === total &&
            Number.isInteger(batch.done) && batch.done >= 0 && batch.done <= total) {
          done = Math.max(done, batch.done);
        }
        this.loading.setTransfer(done, total, xite_info.peers_serving || 0);
      }
      if (xite_info.clone_status) {
        this.loading.showCloneStatus(xite_info.clone_status);
        if (xite_info.clone_status.state === "complete" && this.loading.screen_visible && !this.inner_loaded) {
          if (this.inner_load_state === "waiting" && !this.iframe_recovery_pending) {
            this.iframe_recovery_pending = true;
            this.reloadIframe();
          }
        }
      }
      if (!this.xite_info && !this.loading.screen_visible && $("#inner-iframe").attr("src").replace("?wrapper=False", "").replace(/\?wrapper_nonce=[A-Za-z0-9]+/, "").indexOf("?") === -1) {
        if (xite_info.size_limit * 1.1 < xite_info.next_size_limit) {
          this.displayConfirm("Running out of size limit (" + ((xite_info.settings.size / 1024 / 1024).toFixed(1)) + "MB/" + xite_info.size_limit + "MB)", "Set limit to " + xite_info.next_size_limit + "MB", (function (_this) {
            return function () {
              _this.ws.cmd("siteSetLimit", [xite_info.next_size_limit], function (res) {
                if (res === "ok") {
                  return _this.notifications.add("size_limit", "done", "Xite storage limit modified!", 5000);
                }
              });
              return false;
            };
          })(this));
        }
      }
      if (this.inner_loaded || this.inner_ready) this.dismissLoadingScreen(xite_info);
      var now_own = (ref = xite_info.settings) != null ? ref.own : void 0;
      var prev_settings = (ref1 = this.xite_info) != null ? ref1.settings : void 0;
      var was_own = prev_settings != null ? prev_settings.own : void 0;
      var modified_changed = ((ref2 = xite_info.settings) != null ? ref2.modified : void 0) !== (prev_settings != null ? prev_settings.modified : void 0);
      // Refresh the "modified files - sign them" panel when the content
      // changed OR when the user just claimed the xite ("This is my xite"),
      // so the sign prompt appears immediately instead of after a refresh.
      const wasPending = this.xite_info?.publish_pending === true;
      this.xite_info = xite_info;
      if (now_own && !window.ui_restrict && wasPending !== (xite_info.publish_pending === true)) {
        this.setPublishPending(xite_info.publish_pending === true);
      }
      if (now_own && (modified_changed || !was_own)) {
        this.updateModifiedPanel();
      } else if (!now_own && was_own) {
        this.modified_scan = null;
        this.modified_result = null;
        this.publish_probe = null;
        this.publishing_root = null;
        this.retry_root = false;
        this.queued_notice = false;
        this.infopanel.hide();
      }
      if (this.loading.screen_visible && xite_info.settings.size > xite_info.size_limit * 1024 * 1024) {
        this.log("Xite too large");
        this.loading.showTooLarge(xite_info);
      }
      if (!this.fileManager && xite_info.canonical_domain) this.applyCanonicalDomain(xite_info);
      if (this.sync_panel) this.renderSyncStatus();
      if (this.hybridSigning) this.hybridSigning.refresh();
      // Progress can arrive before the first siteInfo response. Permission
      // requests and identity storage must wait for actual settings.
      if (Array.isArray(xite_info.settings.permissions)) {
        return this.event_xite_info.resolve();
      }
    };

    Wrapper.prototype.siteSign = function (inner_path, cb) {
      var onSigned, plain;
      // The toast renders as markup; the path and the node's reason (which
      // can quote a file name or what a page sent) are text.
      plain = function (value) {
        return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
      };
      // Shared by both branches below. A key that is malformed, or valid but
      // for a different xite, fails server-side; without a notification here
      // the prompt just closes and nothing at all tells the user why.
      onSigned = (function (_this) {
        return function (res) {
          if (res === "ok") {
            if (typeof cb === "function") {
              cb(true);
            }
          } else {
            _this.notifications.add("sign", "error", "Signing " + plain(inner_path) + " failed: " + plain(cmdError(res)));
            if (typeof cb === "function") {
              cb(false);
            }
          }
          return _this.infopanel.elem.find(".button").removeClass("loading");
        };
      })(this);
      if (this.xite_info.privatekey) {
        this.infopanel.elem.find(".button").addClass("loading");
        return this.ws.cmd("siteSign", {
          privatekey: "stored",
          inner_path: inner_path,
          keep_missing: true,
          update_changed_files: true
        }, onSigned);
      } else {
        return this.displayPrompt("Enter your private key:", "password", "Sign", "", (function (_this) {
          return function (privatekey) {
            _this.infopanel.elem.find(".button").addClass("loading");
            return _this.ws.cmd("siteSign", {
              privatekey: privatekey,
              inner_path: inner_path,
              keep_missing: true,
              update_changed_files: true
            }, onSigned);
          };
        })(this));
      }
    };

    Wrapper.prototype.sitePublish = function (inner_path, onFailure) {
      if (this.publishing_root || window.ui_restrict || !this.xite_info.settings.own) return false;
      const request = this.publishing_root = {};
      // Discard a scan of the old draft. Keep any newer edits found while
      // waiting for the publish response.
      this.modified_scan = null;
      this.publish_probe = null;
      this.retry_root = false;
      if (this.xite_info.publish_pending === true) this.xite_info.publish_pending = false;
      this.renderModifiedFiles({modified_files: []});
      this.ws.cmd("sitePublish", {inner_path, sign: false}, result => {
        if (this.publishing_root !== request) return;
        this.publishing_root = null;
        if (result === "ok" && request.queued) this.xite_info.publish_pending = false;
        this.retry_root = result !== "ok" && !request.queued && !this.xite_info.publish_pending;
        this.modified_scan_due = 0;
        if (this.retry_root) {
          const failed = () => { if (this.retry_root && onFailure) onFailure(result); };
          if (this.xite_info.publish_pending === false) this.refreshPublishStatus(failed);
          else failed();
        }
        this.renderModifiedFiles(this.modified_result);
      });
      return false;
    };

    // The node owns the retry, including across browser and node restarts.
    // A confirmation may arrive before the original command returns.
    Wrapper.prototype.setPublishPending = function (pending) {
      this.publish_probe = null;
      this.xite_info.publish_pending = pending;
      this.retry_root = false;
      if (pending && this.publishing_root) this.publishing_root.queued = true;
      this.renderModifiedFiles(this.modified_result || {modified_files: []});
    };

    Wrapper.prototype.refreshPublishStatus = function (onUnavailable) {
      if ((document.hidden && !onUnavailable) || window.ui_restrict || !this.ws?.connected ||
          !this.xite_info?.settings?.own || this.publish_probe || this.publishing_root) return;
      const probe = this.publish_probe = {id: this.ws.next_message_id};
      const reply = info => {
        if (this.ws.waiting_cb?.[probe.id] === reply) delete this.ws.waiting_cb[probe.id];
        if (this.publish_probe !== probe) return;
        this.publish_probe = null;
        // Read only the queue flag. Never replay a stale siteInfo over a
        // newer permissions snapshot, another Xite or a new publication.
        if (window.ui_restrict || !this.xite_info.settings.own) return;
        if (info?.settings?.own && info.address === this.xite_info.address &&
            typeof info.publish_pending === "boolean" && info.publish_pending !== this.xite_info.publish_pending) {
          this.setPublishPending(info.publish_pending);
        }
        if (onUnavailable && !this.xite_info.publish_pending) {
          this.renderModifiedFiles(this.modified_result);
          onUnavailable();
        }
      };
      this.ws.cmd("siteInfo", {}, reply);
    };

    // Reuse the five-second status timer. One request at a time, with
    // extra time between scans on large Xites or slow drives.
    Wrapper.prototype.pollModifiedFiles = function () {
      if (this.xite_info?.publish_pending === true) this.refreshPublishStatus();
      if (Date.now() >= (this.modified_scan_due || 0)) this.updateModifiedPanel();
    };

    Wrapper.prototype.updateModifiedPanel = function () {
      if (document.hidden || window.ui_restrict || !this.ws?.connected ||
          !this.xite_info?.settings?.own || this.modified_scan) return;
      const scan = this.modified_scan = { started: Date.now() };
      this.ws.cmd("siteListModifiedFiles", { include_new: true }, result => {
        if (this.modified_scan !== scan) return;
        this.modified_scan = null;
        const now = Date.now();
        this.modified_scan_due = now + Math.min(60000, Math.max(1000, (now - scan.started) * 5));
        if (!this.xite_info.settings.own || window.ui_restrict) return this.infopanel.hide();
        if (!Array.isArray(result?.modified_files)) {
          this.modified_result = {modified_files: []};
          if (this.publishing_root || this.xite_info.publish_pending) this.renderModifiedFiles(this.modified_result);
          else this.infopanel.hide();
          return;
        }
        this.renderModifiedFiles(result);
      });
    };

    Wrapper.prototype.renderModifiedFiles = function (result) {
      if (window.ui_restrict || !this.xite_info.settings.own) return this.infopanel.hide();
      this.modified_result = result;
      const files = result.modified_files;
      const queued = !files.length && !this.publishing_root && this.xite_info.publish_pending === true;
      if (queued !== !!this.queued_notice) {
        this.queued_notice = queued;
        this.hybridSigning.refresh();
      }
      if (queued) {
        this.infopanel.setTitle("Signed and saved locally", "EpixNet retries automatically.");
        this.infopanel.setClosedNum("…");
        this.infopanel.setAction(null);
        this.infopanel.show(this.xite_info.settings.modified_files_notification === false);
        return;
      }
      // A failed queue write still needs a manual retry of the signed root.
      if (this.publishing_root || (!files.length && this.retry_root)) {
        const waiting = !!this.publishing_root || !!this.publish_probe;
        this.infopanel.setTitle(waiting ? "Waiting for a peer" : "Publication unconfirmed",
          "Changes are signed and saved on this device.");
        this.infopanel.setClosedNum("…");
        this.infopanel.show(this.xite_info.settings.modified_files_notification === false);
        this.infopanel.setAction(waiting ? "Publishing…" : "Retry publish",
          () => !waiting && this.retry_root && !this.modified_result?.modified_files.length
            ? this.sitePublish("content.json") : false);
        return;
      }
      if (!files.length) return this.infopanel.hide();
      const added = new Set(result.new_files || []);
      const deleted = new Set(result.deleted_files || []);
      const labels = files.map(path => {
        if (added.has(path)) return "New · " + path;
        if (deleted.has(path)) return "Removed · " + path;
        return "Changed · " + path;
      });
      const summary = [
        [added.size, "new"], [files.length - added.size - deleted.size, "changed"],
        [deleted.size, "removed"]
      ].filter(([count]) => count).map(([count, kind]) => count + " " + kind);
      // Infopanel renders both fields as text, including arbitrary filenames.
      const title = summary.join(" · ") + (summary.length === 1 ? (files.length === 1 ? " file" : " files") : "");
      this.infopanel.setTitle(title, labels.join("\n"));
      this.infopanel.setClosedNum(files.length);
      this.infopanel.show(this.xite_info.settings.modified_files_notification === false);
      this.infopanel.setAction("Sign & Publish", () => {
        if (!this.xite_info.settings.own || window.ui_restrict || this.hybridSigning.busy) return false;
        if (this.hybridSigning.requested) {
          this.hybridSigning.start(true);
          return false;
        }
        this.siteSign("content.json", ok => {
          if (ok) this.sitePublish("content.json");
        });
        return false;
      });
    };

    Wrapper.prototype.setAnnouncerInfo = function (announcer_info) {
      var key, ref, status_db, status_line, val;
      status_db = {
        announcing: [],
        error: [],
        announced: []
      };
      ref = announcer_info.stats;
      for (key in ref) {
        val = ref[key];
        if (val.status) {
          status_db[val.status].push(val);
        }
      }
      status_line = "Epix trackers - announcing: " + status_db.announcing.length + ", done: " + status_db.announced.length + (status_db.error.length ? ", failed: " + status_db.error.length : "");
      if (this.announcer_line) {
        this.announcer_line.text(status_line);
      } else {
        this.announcer_line = this.loading.printLine(status_line);
      }
      if (status_db.error.length > (status_db.announced.length + status_db.announcing.length) && status_db.announced.length < 3 && !this.tracker_error_line) {
        this.tracker_error_line = this.loading.printLine("Tracker connections failing - still searching via peer exchange and local discovery.", "warning");
      }
    };

    Wrapper.prototype.updateProgress = function (xite_info) {
      // Every bound session hears the whole channel, so another xite's
      // events arrive here too; only this page's address may move the bar.
      // window.address covers the first seconds before siteInfo has answered.
      var address = this.address || window.address;
      if (!xite_info || !address || xite_info.address !== address) {
        return;
      }
      // Completion can retain the last clone counts or reset the total
      // to zero. Only live workers indicate a separate, later transfer.
      var status = this.xite_info && this.xite_info.clone_status;
      if (status && status.state === "complete" && !(xite_info.workers > 0)) {
        return this.loading.hideProgress();
      }
      if (!(xite_info.started_task_num > 0)) {
        // Events with no task info (peer additions, announces) say nothing
        // about download progress - leave the bar where it is.
        return;
      }
      if (xite_info.tasks > 0) {
        return this.loading.setProgress(1 - (Math.max(xite_info.tasks, xite_info.bad_files || 0) / xite_info.started_task_num));
      } else {
        return this.loading.hideProgress();
      }
    };

    Wrapper.prototype.toHtmlSafe = function (values) {
      var i, j, len, value;
      if (!(values instanceof Array)) {
        values = [values];
      }
      for (i = j = 0, len = values.length; j < len; i = ++j) {
        value = values[i];
        if (value instanceof Array) {
          value = this.toHtmlSafe(value);
        } else {
          value = String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;');
          value = value.replace(/&lt;([\/]{0,1}(br|b|u|i|small))&gt;/g, "<$1>");
        }
        values[i] = value;
      }
      return values;
    };

    Wrapper.prototype.setSizeLimit = function (size_limit, reload) {
      if (reload == null) {
        reload = true;
      }
      this.log("setSizeLimit: " + size_limit + ", reload: " + reload);
      this.inner_loaded = false;
      this.ws.cmd("siteSetLimit", [size_limit], (function (_this) {
        return function (res) {
          if (res !== "ok") {
            return false;
          }
          _this.loading.printLine(res);
          _this.inner_loaded = false;
          if (reload) {
            return _this.reloadIframe();
          }
        };
      })(this));
      return false;
    };

    Wrapper.prototype.clearIframeReload = function () {
      var request = this.iframe_reload_request;
      this.iframe_reload_request = null;
      // The transport keeps callbacks; release only this request's captured document.
      if (request && this.ws.waiting_cb[request.id] === request.callback) {
        delete this.ws.waiting_cb[request.id];
      }
    };

    Wrapper.prototype.reloadIframe = function () {
      this.clearIframeReload();
      this.iframe_recovery_pending = false;
      // The reconnect snapshot retries waiting pages. Do not queue a nonce on a lost socket.
      if (!this.ws.ws || this.ws.ws.readyState !== 1) return;
      var frame = document.getElementById("inner-iframe");
      var src = frame && frame.getAttribute("src");
      if (!frame || typeof src !== "string") {
        this.iframe_recovery_pending = false;
        return;
      }
      // The frame's document cannot be read: the request is bound to the
      // frame element, its src and the document generation it was made for.
      var request = { generation: this.inner_generation || 0, src: src, id: this.ws.next_message_id };
      this.ws.next_message_id += 1;
      this.iframe_reload_request = request;
      this.iframe_recovery_pending = true;
      request.callback = (function (_this) {
        return function (result) {
          if (_this.iframe_reload_request !== request) return;
          _this.clearIframeReload();
          if (document.getElementById("inner-iframe") !== frame ||
              frame.getAttribute("src") !== request.src || (_this.inner_generation || 0) !== request.generation) {
            _this.iframe_recovery_pending = false;
            return;
          }
          var nonce = typeof result === "string" ? result : result && result.wrapper_nonce;
          if ((result && result.error) || typeof nonce !== "string" || !nonce || /[^A-Za-z0-9]/.test(nonce)) {
            _this.iframe_recovery_pending = false;
            _this.log("Invalid wrapper nonce response");
            return;
          }
          // Replace only the nonce field; legacy routes can depend on exact query bytes.
          var hashAt = src.indexOf("#");
          var hash = hashAt < 0 ? "" : src.slice(hashAt);
          src = hashAt < 0 ? src : src.slice(0, hashAt);
          var queryAt = src.indexOf("?");
          var query = queryAt < 0 ? "" : src.slice(queryAt + 1);
          src = queryAt < 0 ? src : src.slice(0, queryAt);
          var replaced = false;
          query = query.replace(/(^|&)wrapper_nonce(?:=[^&]*)?(?=&|$)/g, function (_, separator) {
            replaced = true;
            return separator + "wrapper_nonce=" + nonce;
          });
          if (!replaced) query += (query && !/&$/.test(query) ? "&" : "") + "wrapper_nonce=" + nonce;
          src += "?" + query + hash;
          _this.log("Reloading iframe using url", src);
          // Nonce-secured xites sign their inner messages with the nonce in
          // their URL; the new document carries the new one.
          window.wrapper_nonce = nonce;
          // A new document is coming: forget what the old one reported.
          _this.newInnerDocument();
          return frame.setAttribute("src", src);
        };
      })(this);
      return this.ws.send({ "cmd": "serverGetWrapperNonce", "params": [], "id": request.id }, request.callback);
    };

    Wrapper.prototype.log = function () {
      var args;
      args = 1 <= arguments.length ? slice.call(arguments, 0) : [];
      return console.log.apply(console, ["[Wrapper]"].concat(slice.call(args)));
    };

    return Wrapper;

  })();

  origin = window.server_url || window.location.href.replace(/(\:\/\/.*?)\/.*/, "$1");

  if (origin.indexOf("https:") === 0) {
    proto = {
      ws: 'wss',
      http: 'https'
    };
  } else {
    proto = {
      ws: 'ws',
      http: 'http'
    };
  }

  // This load of the wrapper page, named once: every reconnect of its socket
  // sends the same id and a reload sends a new one. The node keeps a dialog
  // asked on this tab waiting only while this page can still answer it.
  page_id = (function () {
    var bytes, i, id;
    try {
      bytes = new Uint8Array(16);
      window.crypto.getRandomValues(bytes);
      id = "";
      for (i = 0; i < bytes.length; i++) {
        id += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
      }
      return id;
    } catch (err) {
      return Date.now().toString(16) + Math.random().toString(16).slice(2);
    }
  })();

  ws_url = proto.ws + ":" + origin.replace(proto.http + ":", "") + "/EpixNet-Internal/Websocket?wrapper_key=" + window.wrapper_key + "&page=" + page_id;

  window.wrapper = new Wrapper(ws_url);

}).call(this);


/* ---- WrapperEpixFrame.coffee ---- */


(function () {
  var WrapperEpixFrame,
    bind = function (fn, me) { return function () { return fn.apply(me, arguments); }; };

  WrapperEpixFrame = (function () {
    function WrapperEpixFrame(wrapper) {
      this.certSelectGotoXite = bind(this.certSelectGotoXite, this);
      this.response = bind(this.response, this);
      this.cmd = bind(this.cmd, this);
      this.wrapperCmd = wrapper.cmd;
      this.wrapperResponse = wrapper.ws.response;
      console.log("WrapperEpixFrame", wrapper);
    }

    WrapperEpixFrame.prototype.cmd = function (cmd, params, cb) {
      if (params == null) {
        params = {};
      }
      if (cb == null) {
        cb = null;
      }
      return this.wrapperCmd(cmd, params, cb);
    };

    WrapperEpixFrame.prototype.response = function (to, result) {
      return this.wrapperResponse(to, result);
    };

    WrapperEpixFrame.prototype.isProxyRequest = function () {
      return window.location.pathname === "/";
    };

    WrapperEpixFrame.prototype.certSelectGotoXite = function (elem) {
      var href;
      href = $(elem).attr("href");
      if (this.isProxyRequest()) {
        return $(elem).attr("href", "http://epix" + href);
      }
    };

    return WrapperEpixFrame;

  })();

  window.epixframe = new WrapperEpixFrame(window.wrapper);

}).call(this);
