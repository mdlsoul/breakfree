#!/bin/sh
# End-to-end LuCI UI click-through smoke test using agent-browser.
# Visits all 6 views, switches every subtab, opens every modal (Add / Edit / Import /
# Manage / Share QR), toggles key selects/inputs, and fails on any uncaught JS error,
# unhandledrejection, missing modal, or unexpected log error.
#
# Usage:
#   sh tests/ui/smoke.sh --url http://127.0.0.1:18189 --password demo

set -eu

BASE_URL="http://127.0.0.1:18189"
PASSWORD="demo"
SESSION="bf-ui-smoke-$$"

while [ "$#" -gt 0 ]; do
	case "$1" in
		--url) BASE_URL="${2%/}"; shift ;;
		--password) PASSWORD="$2"; shift ;;
		*) echo "Unknown arg: $1" >&2; exit 2 ;;
	esac
	shift
done

command -v agent-browser >/dev/null 2>&1 || { echo "agent-browser not found in PATH" >&2; exit 1; }

cleanup() {
	agent-browser --session "$SESSION" close >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

PASS=0
FAIL=0

ab() {
	agent-browser --session "$SESSION" "$@"
}

assert_eval() {
	label="$1"
	expr="$2"
	out=$(ab eval "$expr" | tr -d '\r' | tail -n 1)
	case "$out" in
		'"OK"'|'"OK:'*)
			printf 'PASS  %s (%s)\n' "$label" "$out"
			PASS=$((PASS + 1))
			;;
		*)
			printf 'FAIL  %s -> %s\n' "$label" "$out" >&2
			FAIL=$((FAIL + 1))
			;;
	esac
}

install_err_hooks() {
	ab eval '
	(() => {
		window.__bfErrs = [];
		window.addEventListener("error", (e) => window.__bfErrs.push("ERR:" + e.message + "@" + e.filename + ":" + e.lineno));
		window.addEventListener("unhandledrejection", (e) => window.__bfErrs.push("REJ:" + (e.reason?.message || e.reason)));
		return "OK";
	})()
	' >/dev/null
}

check_no_errs() {
	label="$1"
	assert_eval "$label" '(window.__bfErrs || []).length === 0 ? "OK" : ("ERRORS:" + window.__bfErrs.join(" | "))'
}

close_modal() {
	ab eval '
	(() => {
		const btn = Array.from(document.querySelectorAll(".modal button")).find((b) => /Cancel|Close|Отмена|Закрыть/.test(b.textContent));
		if (btn) btn.click();
		return "OK";
	})()
	' >/dev/null
	ab wait 150 >/dev/null
}

ab set viewport 1280 860 >/dev/null

# 1. Login & Overview
ab open "${BASE_URL}/cgi-bin/luci/admin/services/breakfree/status" >/dev/null
ab wait --load networkidle >/dev/null
ab eval "
(() => {
	const pw = document.querySelector('input[name=luci_password]');
	if (!pw) return 'already_in';
	pw.focus(); pw.value = '${PASSWORD}';
	pw.dispatchEvent(new Event('input', { bubbles: true }));
	document.querySelector('button.cbi-button-positive, button.important, .modal button')?.click();
	return 'clicked';
})()
" >/dev/null
ab wait --load networkidle >/dev/null
ab wait ".bf-stats" >/dev/null
install_err_hooks

assert_eval "Overview renders stats and checker" '
(() => {
	const stats = document.querySelectorAll(".bf-stat").length;
	const inp = document.querySelector(".bf-checker-row input");
	return (stats >= 3 && inp) ? "OK:stats=" + stats : "missing_overview_elements";
})()
'
ab eval '
(() => {
	const inp = document.querySelector(".bf-checker-row input");
	const btn = document.querySelector(".bf-checker-row button");
	inp.value = "claude.ai";
	inp.dispatchEvent(new Event("input", { bubbles: true }));
	btn.click();
	return "OK";
})()
' >/dev/null
ab wait ".bf-verdict-main" >/dev/null
assert_eval "Overview connection checker verdict renders" 'document.querySelector(".bf-verdict-main") ? "OK" : "no_verdict"'
check_no_errs "Overview zero JS errors"

# 2. Routing: Rules, Add Rule, Edit Rule, Manage Profiles, Lists (Add list), Devices (Add device)
assert_eval "Overview shows six numbers, without a raw Zapret2 packet count" '
(() => {
	const stats = [...document.querySelectorAll(".bf-stats .bf-stat")].filter((x) => x.style.display !== "none");
	const mem = document.querySelectorAll(".bf-stats .bf-stat")[4]?.innerText || "";
	if (stats.length < 6 || stats.length > 7) return "stats: " + stats.length;
	if (/nfqws2/.test(document.querySelector(".bf-stats").innerText)) return "Zapret2 counter";
	return /[0-9] MB[^]*[0-9] MB/.test(mem) ? "OK" : "memory: " + mem;
})()
'

assert_eval "Overview: Active devices count button is enabled with blue chevron and dialog semantics" '
(() => {
	const btn = document.querySelector(".bf-stats button.bf-stat-val.bf-stat-btn");
	if (!btn) return "missing_stat_btn";
	if (btn.getAttribute("aria-haspopup") !== "dialog") return "missing_aria_haspopup";
	if (btn.disabled) return "button_disabled";
	const aria = btn.getAttribute("aria-label") || "";
	if (!/^(View active devices|Открыть активные устройства)$/.test(aria)) return "bad_aria_label:" + aria;
	const chev = btn.querySelector(".bf-stat-chevron");
	if (!chev || chev.hidden || chev.getAttribute("aria-hidden") !== "true") return "bad_chevron";
	return "OK";
})()
'

ab eval 'document.querySelector(".bf-stats button.bf-stat-val.bf-stat-btn")?.click(); "OK"' >/dev/null
ab wait '.modal.bf-dialog .bf-active-devices button[aria-disabled="false"]' >/dev/null
assert_eval "Overview: Active devices modal renders without overflow, focuses dialog, and isolates Close in .right" '
(() => {
	const dlg = document.querySelector(".modal.bf-dialog");
	const body = dlg?.querySelector(".bf-active-devices");
	if (!dlg || !body) return "missing_modal";
	if (dlg.scrollWidth > dlg.clientWidth + 1) return "modal_overflow:" + dlg.scrollWidth + ">" + dlg.clientWidth;
	const rightBtns = Array.from(dlg.querySelectorAll(".right button"));
	if (rightBtns.length !== 1 || !/Close|Закрыть/.test(rightBtns[0].textContent)) return "bad_right_container:" + rightBtns.length;
	const hasRefresh = Array.from(body.querySelectorAll("button")).some((b) => /Refresh|Обновить/.test(b.textContent));
	if (!hasRefresh) return "missing_refresh";
	const focusedInside = dlg === document.activeElement || dlg.contains(document.activeElement);
	if (!focusedInside) return "focus_not_in_modal";
	return "OK";
})()
'

# Mobile viewport check inside Active devices modal
ab set viewport 375 812 >/dev/null
ab wait 150 >/dev/null
assert_eval "Overview: Active devices modal has zero horizontal overflow at 375px mobile width" '
(() => {
	const dlg = document.querySelector(".modal.bf-dialog");
	if (!dlg) return "missing_modal";
	return (dlg.scrollWidth <= dlg.clientWidth + 1 && document.documentElement.scrollWidth <= document.documentElement.clientWidth + 1)
		? "OK"
		: ("overflow:dlg=" + dlg.scrollWidth + "/" + dlg.clientWidth + ",doc=" + document.documentElement.scrollWidth + "/" + document.documentElement.clientWidth);
})()
'
ab set viewport 1280 860 >/dev/null
ab wait 150 >/dev/null

# Refresh inside Active devices modal must stay focusable while loading and keep focus inside modal so Escape still works
assert_eval "Overview: Refresh keeps focus on button via aria-disabled while loading" '
(() => {
	const btn = Array.from(document.querySelectorAll(".modal.bf-dialog .bf-active-devices button"))
		.find((b) => /Refresh|Обновить/.test(b.textContent));
	if (!btn) return "missing_refresh";
	btn.focus();
	btn.click();
	if (btn.disabled) return "refresh_natively_disabled";
	if (btn.getAttribute("aria-disabled") !== "true") return "missing_aria_disabled";
	if (document.activeElement !== btn) return "focus_lost_while_loading:" + (document.activeElement?.tagName || "none");
	return "OK";
})()
'
ab wait '.modal.bf-dialog .bf-active-devices button[aria-disabled="false"]' >/dev/null
assert_eval "Overview: Refresh keeps focus inside Active devices modal after response" '
(() => {
	const dlg = document.querySelector(".modal.bf-dialog");
	if (!dlg || !document.body.classList.contains("modal-overlay-active")) return "modal_not_open";
	return (dlg === document.activeElement || dlg.contains(document.activeElement))
		? "OK"
		: ("focus_escaped=" + (document.activeElement?.tagName || "none"));
})()
'

# Escape after Refresh closes Active devices modal and restores focus to the Active devices count button
ab press Escape >/dev/null
ab wait 250 >/dev/null
assert_eval "Overview: Escape after Refresh dismisses Active devices modal and restores focus to the count button" '
(() => {
	if (document.body.classList.contains("modal-overlay-active")) return "modal_still_open";
	const btn = document.querySelector(".bf-stats button.bf-stat-val.bf-stat-btn");
	return document.activeElement === btn ? "OK" : ("focus=" + (document.activeElement?.tagName || "none"));
})()
'

# Show more with >50 devices (mixed rule types): verify desktop column alignment, responsive widths (320/375/768/1280), focus & Escape
ab eval '
(() => {
	window.__bfOrigRequest = L.Request.request;
	const devs = Array.from({ length: 55 }, (_, i) => {
		const h = (i + 1).toString(16).padStart(2, "0");
		const mac = "02:00:5e:00:00:" + h;
		if (i === 0) return { mac, hostname: "MacBook-Pro", ipv4: ["192.168.1.101"], ipv6: ["2001:db8::101"], age_s: 39, rule: null, mixed: false };
		if (i === 1) return { mac, hostname: "Work-Laptop", ipv4: ["192.168.1.102"], ipv6: [], age_s: 5, rule: { id: "acl_1", name: "Work", match_type: "mac", target: mac, action: "proxy", limited_ports: true, fail_closed: false }, mixed: false };
		if (i === 2) return { mac, hostname: "Guest-Phone", ipv4: ["192.168.1.140"], ipv6: [], age_s: 65, rule: { id: "acl_2", name: "Guest", match_type: "cidr", target: "192.168.1.128/25", action: "direct", limited_ports: false, fail_closed: false }, mixed: false };
		if (i === 3) return { mac, hostname: "Dual-Host", ipv4: ["192.168.1.141"], ipv6: ["2001:db8::141"], age_s: 120, rule: null, mixed: true };
		return {
			mac,
			hostname: "smoke-dev-" + (i + 1),
			ipv4: ["192.168.1." + (100 + i)],
			ipv6: [],
			age_s: i + 1,
			rule: null,
			mixed: false
		};
	});
	L.Request.request = function(target, options) {
		const raw = options && options.content;
		let parsed = raw;
		if (typeof raw === "string") {
			try { parsed = JSON.parse(raw); } catch (e) { parsed = null; }
		}
		const reqs = Array.isArray(parsed) ? parsed : (parsed ? [parsed] : []);
		const ids = new Set(reqs
			.filter((r) => Array.isArray(r?.params) && r.params[1] === "luci.breakfree" && r.params[2] === "active_devices")
			.map((r) => r.id));
		return window.__bfOrigRequest.call(this, target, options).then((res) => {
			if (!ids.size) return res;
			const origJson = res.json.bind(res);
			const patch = (item) => (item && ids.has(item.id))
				? Object.assign({}, item, { result: [0, { ok: true, rules_known: true, devices: devs }] })
				: item;
			const apply = (body) => Array.isArray(body) ? body.map(patch) : patch(body);
			res.json = () => {
				const body = origJson();
				return (body && typeof body.then === "function") ? body.then(apply) : apply(body);
			};
			return res;
		});
	};
	document.querySelector(".bf-stats button.bf-stat-val.bf-stat-btn")?.click();
	return "OK";
})()
' >/dev/null
ab wait '.modal.bf-dialog .bf-active-devices .bf-pagination button' >/dev/null
assert_eval "Overview: Active devices desktop columns align cleanly with natural right-aligned buttons and concise copy" '
(() => {
	const dlg = document.querySelector(".modal.bf-dialog");
	if (!dlg) return "missing_modal";
	if (dlg.scrollWidth > dlg.clientWidth + 1) return "desktop_overflow:" + dlg.scrollWidth + ">" + dlg.clientWidth;
	const rows = Array.from(dlg.querySelectorAll(".bf-active-devices .bf-item")).slice(0, 4);
	if (rows.length < 4) return "too_few_rows:" + rows.length;
	const midLefts = rows.map((r) => Math.round(r.querySelector(".bf-item-mid").getBoundingClientRect().left));
	if (Math.max(...midLefts) - Math.min(...midLefts) > 1) return "misaligned_mid:" + midLefts.join(",");
	const btnRects = rows.map((r) => r.querySelector(".bf-item-actions .btn").getBoundingClientRect());
	const cellRects = rows.map((r) => r.querySelector(".bf-item-actions").getBoundingClientRect());
	const btnRights = btnRects.map((b) => Math.round(b.right));
	if (Math.max(...btnRights) - Math.min(...btnRights) > 1) return "misaligned_btn_right:" + btnRights.join(",");
	for (let i = 0; i < btnRects.length; i++) {
		if (btnRects[i].left < cellRects[i].left - 1 || btnRects[i].right > cellRects[i].right + 1)
			return "btn_overflow_track:" + i + ":" + Math.round(btnRects[i].width) + ">" + Math.round(cellRects[i].width);
	}
	const btnWidths = btnRects.map((b) => Math.round(b.width));
	if (Math.min(...btnWidths) >= 120)
		return "buttons_stretched:" + btnWidths.join(",");
	const btnHeights = btnRects.map((b) => Math.round(b.height));
	if (Math.max(...btnHeights) > 34) return "wrapped_btn:" + btnHeights.join(",");
	const r0Mid = rows[0].querySelector(".bf-item-mid").textContent;
	const r0Btn = rows[0].querySelector(".bf-item-actions .btn").textContent.trim();
	if (!/Profile rules|По правилам профиля/.test(r0Mid)) return "missing_profile_rules:" + r0Mid;
	if (!/^(Add rule|Добавить правило)$/.test(r0Btn)) return "bad_add_btn:" + r0Btn;
	const r1Mid = rows[1].querySelector(".bf-item-mid").textContent;
	const r1Btn = rows[1].querySelector(".bf-item-actions .btn").textContent.trim();
	if (!/Selected ports|Выбранные порты/.test(r1Mid)) return "missing_selected_ports:" + r1Mid;
	if (!/^(Edit rule|Редактировать правило)$/.test(r1Btn)) return "bad_edit_btn:" + r1Btn;
	const r2Pill = rows[2].querySelector(".bf-item-mid .bf-pill")?.textContent.trim() || "";
	const r2Sub = rows[2].querySelector(".bf-item-mid .bf-item-sub")?.textContent || "";
	const r2Btn = rows[2].querySelector(".bf-item-actions .btn").textContent.trim();
	if (r2Pill.includes("/25") || !/^(Direct|Напрямую)$/.test(r2Pill)) return "bad_subnet_pill:" + r2Pill;
	if (!r2Sub.includes("192.168.1.128/25")) return "missing_subnet_sub:" + r2Sub;
	if (!/^(View rules|К правилам)$/.test(r2Btn)) return "bad_view_btn:" + r2Btn;
	return "OK";
})()
'
for vw in 768 375 320; do
	ab set viewport "$vw" 812 >/dev/null
	ab wait 120 >/dev/null
	assert_eval "Overview: Active devices populated modal stacks cleanly with zero overflow at ${vw}px" '
	(() => {
		const dlg = document.querySelector(".modal.bf-dialog");
		if (!dlg) return "missing_modal";
		if (dlg.scrollWidth > dlg.clientWidth + 1 || document.documentElement.scrollWidth > document.documentElement.clientWidth + 1)
			return "overflow:dlg=" + dlg.scrollWidth + "/" + dlg.clientWidth + ",doc=" + document.documentElement.scrollWidth + "/" + document.documentElement.clientWidth;
		const row = dlg.querySelector(".bf-active-devices .bf-item");
		const mainR = row.querySelector(".bf-item-main").getBoundingClientRect();
		const midR = row.querySelector(".bf-item-mid").getBoundingClientRect();
		const btnR = row.querySelector(".bf-item-actions .btn").getBoundingClientRect();
		const rowR = row.getBoundingClientRect();
		if (midR.top < mainR.bottom - 2) return "not_stacked_mid";
		if (btnR.width > rowR.width * 0.8) return "mobile_btn_stretched:" + Math.round(btnR.width) + "/" + Math.round(rowR.width);
		return "OK";
	})()
	'
done
ab set viewport 1280 860 >/dev/null
ab wait 150 >/dev/null
assert_eval "Overview: Show more keeps focus inside modal across rebuild and removal" '
(() => {
	const dlg = document.querySelector(".modal.bf-dialog");
	const btn1 = dlg?.querySelector(".bf-active-devices .bf-pagination button");
	if (!dlg || !btn1) return "missing_show_more_1";
	if (dlg.querySelectorAll(".bf-active-devices .bf-item-wrap").length !== 25) return "bad_initial_count";
	btn1.focus();
	btn1.click();
	const btn2 = dlg.querySelector(".bf-active-devices .bf-pagination button");
	if (!btn2 || btn2 === btn1) return "missing_show_more_2";
	if (dlg.querySelectorAll(".bf-active-devices .bf-item-wrap").length !== 50) return "bad_second_count";
	if (document.activeElement !== btn2) return "focus_lost_after_first_show_more:" + (document.activeElement?.tagName || "none");
	btn2.click();
	if (dlg.querySelector(".bf-active-devices .bf-pagination button")) return "show_more_not_removed";
	if (dlg.querySelectorAll(".bf-active-devices .bf-item-wrap").length !== 55) return "bad_final_count";
	if (document.activeElement !== dlg && !dlg.contains(document.activeElement))
		return "focus_lost_after_final_show_more:" + (document.activeElement?.tagName || "none");
	return "OK";
})()
'
ab eval 'if (window.__bfOrigRequest) { L.Request.request = window.__bfOrigRequest; delete window.__bfOrigRequest; } "OK"' >/dev/null
ab press Escape >/dev/null
ab wait 250 >/dev/null
assert_eval "Overview: Escape after Show more dismisses modal and restores focus to the count button" '
(() => {
	if (document.body.classList.contains("modal-overlay-active")) return "modal_still_open";
	const btn = document.querySelector(".bf-stats button.bf-stat-val.bf-stat-btn");
	return document.activeElement === btn ? "OK" : ("focus=" + (document.activeElement?.tagName || "none"));
})()
'

# Routing handoff via #devices/open consumes sessionStorage intent, strips /open, and prefills Add device
ab eval '
(() => {
	window.sessionStorage.setItem("breakfree.deviceIntent.v1", JSON.stringify({
		kind: "add",
		mac: "02:00:5e:aa:bb:cc",
		hostname: "smoke-device",
		sid: "",
		target: "02:00:5e:aa:bb:cc",
		createdAt: Date.now()
	}));
	return "OK";
})()
' >/dev/null
ab open "${BASE_URL}/cgi-bin/luci/admin/services/breakfree/rules#devices/open" >/dev/null
ab wait --load networkidle >/dev/null
ab wait ".modal.bf-dialog" >/dev/null
ab wait 400 >/dev/null
assert_eval "Routing: #devices/open consumes intent, replaces hash with #devices, and prefills Add device modal" '
(() => {
	if (window.location.hash !== "#devices") return "bad_hash:" + window.location.hash;
	if (window.sessionStorage.getItem("breakfree.deviceIntent.v1") !== null) return "intent_not_consumed";
	const m = document.querySelector(".modal.bf-dialog");
	if (!m) return "no_device_modal";
	const vals = Array.from(m.querySelectorAll("input[type=text]")).map((i) => i.value);
	if (!vals.includes("smoke-device") || !vals.includes("02:00:5e:aa:bb:cc"))
		return "missing_prefill:" + JSON.stringify(vals);
	return "OK";
})()
'
close_modal

ab open "${BASE_URL}/cgi-bin/luci/admin/services/breakfree/rules" >/dev/null
ab wait --load networkidle >/dev/null
ab wait ".bf-subtabs" >/dev/null
install_err_hooks

ab eval 'Array.from(document.querySelectorAll("button")).find((b) => /Add rule|Добавить правило/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait ".modal.bf-dialog" >/dev/null
assert_eval "Routing: Add rule modal opens with Route via proxy and searchable combobox" '
(() => {
	const m = document.querySelector(".modal.bf-dialog");
	const hasProxy = m && Array.from(m.querySelectorAll("option")).some((o) => /Route via proxy|Через прокси/.test(o.textContent));
	const hasCombo = Boolean(m && m.querySelector(".bf-combo .bf-combo-btn"));
	return (m && hasProxy && hasCombo) ? "OK" : ("missing:proxy=" + hasProxy + ",combo=" + hasCombo);
})()
'
close_modal

if [ "$(ab eval 'document.querySelectorAll(".bf-item input[type=checkbox]").length >= 3' | tr -d '\r' | tail -n 1)" = "true" ]; then
	ab eval '
	(() => {
		const getCbs = () => Array.from(document.querySelectorAll(".bf-item input[type=checkbox]")).slice(0, 3);
		const cbs = getCbs();
		window.__bfBefore = cbs.map((c) => c.checked);
		cbs[0].click();
		setTimeout(() => getCbs()[1]?.click(), 30);
		setTimeout(() => getCbs()[2]?.click(), 60);
		return "OK";
	})()
	' >/dev/null
	ab wait 900 >/dev/null
	assert_eval "Routing: rapid sequential toggles stage all 3 edits without dropping any" '
	(() => {
		const bar = document.querySelector(".bf-pending-bar");
		const cbs = Array.from(document.querySelectorAll(".bf-item input[type=checkbox]")).slice(0, 3);
		const after = cbs.map((c) => c.checked);
		const allFlipped = window.__bfBefore.every((v, i) => after[i] === !v);
		return (bar && !bar.hidden && allFlipped && /\(3\)/.test(bar.textContent)) ? "OK" : ("drop:before=" + JSON.stringify(window.__bfBefore) + ",after=" + JSON.stringify(after) + ",bar=" + (bar?.textContent || ""));
	})()
	'
	ab eval 'Array.from(document.querySelectorAll(".bf-pending-bar button")).find((b) => /Discard|Сбросить/.test(b.textContent))?.click(); "OK"' >/dev/null
	ab wait 600 >/dev/null
	assert_eval "Routing: Discard clears pending bar cleanly" '
	(() => {
		const bar = document.querySelector(".bf-pending-bar");
		return (bar && bar.hidden) ? "OK" : "pending_bar_still_visible";
	})()
	'
fi

if [ "$(ab eval 'Boolean(Array.from(document.querySelectorAll(".bf-item button")).find((b) => /^Edit$|^Редактировать$/.test(b.textContent.trim())))' | tr -d '\r' | tail -n 1)" = "true" ]; then
	ab eval 'Array.from(document.querySelectorAll(".bf-item button")).find((b) => /^Edit$|^Редактировать$/.test(b.textContent.trim()))?.click(); "OK"' >/dev/null
	ab wait ".modal.bf-dialog" >/dev/null
	assert_eval "Routing: Edit rule modal opens" 'document.querySelector(".modal.bf-dialog") ? "OK" : "no_edit_rule_modal"'
	close_modal
fi

ab eval 'Array.from(document.querySelectorAll("button")).find((b) => /Manage profiles|Управление профилями/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait ".modal.bf-dialog" >/dev/null
assert_eval "Routing: Manage profiles modal opens" 'document.querySelector(".modal.bf-dialog") ? "OK" : "no_profiles_modal"'
close_modal

ab eval 'Array.from(document.querySelectorAll(".bf-subtab")).find((b) => /Lists|Списки/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait 200 >/dev/null
ab eval 'Array.from(document.querySelectorAll("button")).find((b) => /Add list|Добавить список/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait ".modal.bf-dialog" >/dev/null
assert_eval "Routing: Add list modal opens" 'document.querySelector(".modal.bf-dialog") ? "OK" : "no_add_list_modal"'
close_modal

ab eval 'Array.from(document.querySelectorAll(".bf-subtab")).find((b) => /Devices|Устройства/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait 200 >/dev/null
ab eval 'Array.from(document.querySelectorAll("button")).find((b) => /Add device|Добавить устройство/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait ".modal.bf-dialog" >/dev/null
assert_eval "Routing: Add device modal opens" 'document.querySelector(".modal.bf-dialog") ? "OK" : "no_add_device_modal"'
close_modal
check_no_errs "Routing zero JS errors"

# 3. Nodes: Add node, Edit node, Import a link or config, Balancers (Add / Edit with URL presets), Subscriptions (Add)
ab open "${BASE_URL}/cgi-bin/luci/admin/services/breakfree/nodes" >/dev/null
ab wait --load networkidle >/dev/null
ab wait ".bf-subtabs" >/dev/null
install_err_hooks

ab eval 'Array.from(document.querySelectorAll("button")).find((b) => /Add node|Добавить ноду/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait ".modal.bf-dialog" >/dev/null
assert_eval "Nodes: Add node modal opens cleanly and Hysteria2 hides security/REALITY (B10 regression)" '
(() => {
	const m = document.querySelector(".modal.bf-dialog");
	if (!m) return "no_modal";
	const proto = m.querySelector("select");
	if (proto) {
		proto.value = "hysteria2";
		proto.dispatchEvent(new Event("change", { bubbles: true }));
		const secSel = Array.from(m.querySelectorAll("select")).find((s) => Array.from(s.options).some((o) => o.value === "reality"));
		const secHidden = secSel && getComputedStyle(secSel.closest(".bf-field")).display === "none";
		if (!secHidden) return "hy2_sec_not_hidden";
		proto.value = "vless";
		proto.dispatchEvent(new Event("change", { bubbles: true }));
	}
	return window.__bfErrs.length === 0 ? "OK" : ("ERR:" + window.__bfErrs.join("|"));
})()
'
close_modal

if [ "$(ab eval 'Boolean(document.querySelector(".bf-nodes-table tbody .bf-icon-btn:not(.bf-star-btn)"))' | tr -d '\r' | tail -n 1)" = "true" ]; then
	assert_eval "Nodes: row has default star button and bulk selection bar toggles" '
	(() => {
		const hasStar = Boolean(document.querySelector(".bf-nodes-table tbody .bf-star-btn"));
		const cb = document.querySelector(".bf-nodes-table tbody input[type=checkbox]");
		if (!hasStar || !cb) return "missing_star_or_cb";
		cb.click();
		const hasBulk = Boolean(document.querySelector(".bf-bulk-bar"));
		cb.click();
		return hasBulk ? "OK" : "missing_bulk_bar";
	})()
	'
	ab eval 'document.querySelector(".bf-nodes-table tbody .bf-icon-btn:not(.bf-star-btn)")?.click(); "OK"' >/dev/null
	ab wait ".modal.bf-dialog" >/dev/null
	assert_eval "Nodes: Edit node icon button opens modal" 'document.querySelector(".modal.bf-dialog") ? "OK" : "no_edit_node_modal"'
	close_modal
fi

ab eval 'Array.from(document.querySelectorAll("button")).find((b) => /Import a link or config|Импорт ссылки или конфига/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait ".modal.bf-dialog" >/dev/null
assert_eval "Nodes: Import a link or config modal opens" 'document.querySelector(".modal.bf-dialog") ? "OK" : "no_import_modal"'
close_modal

ab eval 'Array.from(document.querySelectorAll("button")).find((b) => /Add WARP|Добавить WARP/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait ".modal.bf-dialog" >/dev/null
assert_eval "Nodes: Add WARP modal toggles Own parameters textarea and validates non-empty input" '
(() => {
	const m = document.querySelector(".modal.bf-dialog");
	if (!m) return "no_warp_modal";
	const sel = m.querySelector("select");
	const ta = m.querySelector("textarea.bf-mono");
	const cb = m.querySelector("input[type=checkbox]");
	const add = m.querySelector("button.cbi-button-action");
	if (!sel || !ta || !cb || !add) return "missing_warp_controls";
	const hasCustom = Array.from(sel.options).some((o) => o.value === "custom");
	if (!hasCustom) return "missing_custom_option";
	const initiallyHidden = (getComputedStyle(ta.closest(".bf-field")).display === "none");
	if (!initiallyHidden) return "params_should_be_hidden_initially";
	cb.click();
	sel.value = "custom";
	sel.dispatchEvent(new Event("change", { bubbles: true }));
	const revealed = (getComputedStyle(ta.closest(".bf-field")).display !== "none");
	if (!revealed || !add.disabled) return "custom_empty_state_wrong:rev=" + revealed + ",dis=" + add.disabled;
	ta.value = "Jc = 4\nJmin = 40\nJmax = 70";
	ta.dispatchEvent(new Event("input", { bubbles: true }));
	return !add.disabled ? "OK" : "add_still_disabled_with_params";
})()
'
close_modal

ab eval 'Array.from(document.querySelectorAll(".bf-subtab")).find((b) => /Balancers|Балансировщики/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait 200 >/dev/null
ab eval 'Array.from(document.querySelectorAll("button")).find((b) => /Add balancer|Добавить балансировщик/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait ".modal.bf-dialog" >/dev/null
assert_eval "Nodes: Add balancer modal hides custom URL until Custom is picked" '
(() => {
	const m = document.querySelector(".modal.bf-dialog");
	if (!m) return "no_modal";
	const sel = Array.from(m.querySelectorAll("select")).find((s) => Array.from(s.options).some((o) => o.value === "cloudflare"));
	const urlInp = m.querySelector("input[type=url]");
	if (!sel || !urlInp) return "bad_balancer_ui";
	const initiallyHidden = (getComputedStyle(urlInp.closest(".bf-field")).display === "none");
	if (!initiallyHidden) return "custom_url_should_be_hidden_initially";
	sel.value = "custom";
	sel.dispatchEvent(new Event("change", { bubbles: true }));
	const revealed = (getComputedStyle(urlInp.closest(".bf-field")).display !== "none");
	return revealed ? "OK" : "custom_url_not_revealed";
})()
'
close_modal

ab eval 'Array.from(document.querySelectorAll(".bf-subtab")).find((b) => /Subscriptions|Подписки/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait 200 >/dev/null
ab eval 'Array.from(document.querySelectorAll("button")).find((b) => /Add subscription|Добавить подписку/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait ".modal.bf-dialog" >/dev/null
assert_eval "Nodes: Add subscription modal shows core fields and collapsible advanced blocks" '
(() => {
	const m = document.querySelector(".modal.bf-dialog");
	if (!m) return "sub_modal_missing";
	const uaVisible = Array.from(m.querySelectorAll("select")).some((s) => !s.closest("details") && Array.from(s.options).some((o) => o.value === "auto"));
	const detCount = m.querySelectorAll("details").length;
	const lvSel = Array.from(m.querySelectorAll("select")).find((s) => Array.from(s.options).some((o) => o.value === "urltest"));
	if (!lvSel || lvSel.value !== "off") return "bad_liveness_default:" + (lvSel ? lvSel.value : "missing");
	const helps = lvSel.closest(".bf-field") ? lvSel.closest(".bf-field").querySelectorAll(".bf-help") : [];
	if (helps.length < 2 || !helps[1].hidden) return "bad_liveness_help_off";
	const offHint = helps[0].textContent;
	lvSel.value = "tcp";
	lvSel.dispatchEvent(new Event("change", { bubbles: true }));
	if (helps[1].hidden || helps[0].textContent === offHint) return "liveness_hint_did_not_update";
	return (uaVisible && detCount >= 3) ? "OK" : ("bad_sub_modal:ua=" + uaVisible + ",det=" + detCount);
})()
'
close_modal
check_no_errs "Nodes zero JS errors"

# 4. Servers: Add server, Edit server, Add client, Edit client, Share / QR
ab open "${BASE_URL}/cgi-bin/luci/admin/services/breakfree/servers" >/dev/null
ab wait --load networkidle >/dev/null
ab wait ".bf-page-head" >/dev/null
install_err_hooks

ab eval 'Array.from(document.querySelectorAll("button")).find((b) => /Add server|Добавить сервер/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait ".modal.bf-dialog" >/dev/null
assert_eval "Servers: Add server modal opens cleanly" '
(() => {
	const m = document.querySelector(".modal.bf-dialog");
	if (!m) return "no_modal";
	const proto = m.querySelector("select");
	if (proto) {
		proto.value = "vless";
		proto.dispatchEvent(new Event("change", { bubbles: true }));
		proto.value = "hysteria2";
		proto.dispatchEvent(new Event("change", { bubbles: true }));
	}
	return window.__bfErrs.length === 0 ? "OK" : ("ERR:" + window.__bfErrs.join("|"));
})()
'
close_modal

if [ "$(ab eval 'Boolean(document.querySelector(".bf-item .bf-icon-btn"))' | tr -d '\r' | tail -n 1)" = "true" ]; then
	ab eval 'document.querySelector(".bf-item .bf-icon-btn")?.click(); "OK"' >/dev/null
	ab wait ".modal.bf-dialog" >/dev/null
	assert_eval "Servers: Edit server icon button opens modal" 'document.querySelector(".modal.bf-dialog") ? "OK" : "no_edit_server_modal"'
	close_modal
fi

ab eval 'Array.from(document.querySelectorAll("button")).find((b) => /Add client|Добавить клиента/.test(b.textContent))?.click(); "OK"' >/dev/null
ab wait ".modal.bf-dialog" >/dev/null
assert_eval "Servers: Add client modal opens" 'document.querySelector(".modal.bf-dialog") ? "OK" : "no_add_client_modal"'
close_modal

if [ "$(ab eval 'Boolean(Array.from(document.querySelectorAll(".bf-item-actions button")).find((b) => /QR/.test(b.textContent)))' | tr -d '\r' | tail -n 1)" = "true" ]; then
	ab eval 'Array.from(document.querySelectorAll(".bf-item-actions button")).find((b) => /QR/.test(b.textContent))?.click(); "OK"' >/dev/null
	ab wait ".modal.bf-dialog" >/dev/null
	assert_eval "Servers: Share / QR modal opens" 'document.querySelector(".modal.bf-dialog") ? "OK" : "no_qr_modal"'
	close_modal
fi
check_no_errs "Servers zero JS errors"

# 5. Diagnostics: no spoilers, core log clean (no tail: can't open error)
ab open "${BASE_URL}/cgi-bin/luci/admin/services/breakfree/diagnostics" >/dev/null
ab wait --load networkidle >/dev/null
ab wait ".bf-log" >/dev/null
install_err_hooks

assert_eval "Diagnostics has no hidden <details> spoilers and no global Save & Apply footer" '
(() => {
	const sp = document.querySelectorAll("details.bf-details").length;
	const footer = document.querySelector(".cbi-page-actions .cbi-button-apply");
	return (sp === 0 && !footer) ? "OK" : ("spoilers=" + sp + ",footer=" + Boolean(footer));
})()
'
ab eval '
(() => {
	const sel = Array.from(document.querySelectorAll("select")).find((s) => Array.from(s.options).some((o) => o.value === "core"));
	if (sel) {
		sel.value = "core";
		sel.dispatchEvent(new Event("change", { bubbles: true }));
	}
	return "OK";
})()
' >/dev/null
ab wait 600 >/dev/null
assert_eval "Diagnostics core log shows no tail error" '
(() => {
	const txt = document.querySelector(".bf-log")?.textContent || "";
	return /tail:.*can'\''t open/i.test(txt) ? ("TAIL_ERR:" + txt) : "OK";
})()
'
check_no_errs "Diagnostics zero JS errors"

# 6. Settings: walk all 7 subtabs cleanly
ab open "${BASE_URL}/cgi-bin/luci/admin/services/breakfree/settings#protection" >/dev/null
ab wait --load networkidle >/dev/null
ab wait ".bf-subtabs" >/dev/null
install_err_hooks

assert_eval "Settings all 7 subtabs switch cleanly with no spoilers" '
(() => {
	const ids = ["bf-tab-protection", "bf-tab-proxy", "bf-tab-dns", "bf-tab-network", "bf-tab-geodata", "bf-tab-dpi", "bf-tab-updates"];
	for (const id of ids) {
		const tab = document.getElementById(id);
		if (!tab) return "missing_tab:" + id;
		tab.click();
	}
	return document.querySelectorAll("details.bf-details").length === 0 ? "OK" : "has_spoilers";
})()
'

# Regression test for B1: clicking Save & Apply in Settings must NEVER unset main.enabled / killswitch.enabled
ab eval 'document.getElementById("bf-tab-protection")?.click(); "OK"' >/dev/null
ab wait 150 >/dev/null
ab eval '
(() => {
	const cb = document.querySelector("[data-section-id=\"killswitch\"] .cbi-value[data-name=\"flush_conntrack\"] input[type=\"checkbox\"]");
	if (cb) { cb.click(); cb.dispatchEvent(new Event("change", { bubbles: true })); }
	return "OK";
})()
' >/dev/null
ab wait 200 >/dev/null
ab eval 'document.querySelector(".cbi-page-actions .cbi-button-apply")?.click(); "OK"' >/dev/null
ab wait 2500 >/dev/null
assert_eval "Settings Save & Apply keeps proxy and IP leak protection enabled (B1 regression)" '
(() => {
	const ks = document.querySelector("[data-section-id=\"killswitch\"] .cbi-value[data-name=\"enabled\"] input[type=\"checkbox\"]");
	const pr = document.querySelector("[data-section-id=\"main\"] .cbi-value[data-name=\"enabled\"] input[type=\"checkbox\"]");
	const fd = document.querySelector("[data-section-id=\"main\"] .cbi-value[data-name=\"fakedns_enabled\"] input[type=\"checkbox\"]");
	if (!ks || !pr || !fd) return "missing_checkboxes";
	return (ks.checked && pr.checked && fd.checked) ? "OK" : ("disabled:ks=" + ks.checked + ",pr=" + pr.checked + ",fd=" + fd.checked);
})()
'
# Wait for LuCI's "Applying configuration changes" modal to close, then restore flush_conntrack
for _i in 1 2 3 4 5 6 7 8 9 10; do
	[ "$(ab eval 'Boolean(document.querySelector(".modal"))' | tr -d '\r' | tail -n 1)" = "false" ] && break
	ab wait 1000 >/dev/null
done
ab eval '
(() => {
	const cb = document.querySelector("[data-section-id=\"killswitch\"] .cbi-value[data-name=\"flush_conntrack\"] input[type=\"checkbox\"]");
	if (cb) { cb.click(); cb.dispatchEvent(new Event("change", { bubbles: true })); }
	return "OK";
})()
' >/dev/null
ab wait 200 >/dev/null
ab eval 'document.querySelector(".cbi-page-actions .cbi-button-apply")?.click(); "OK"' >/dev/null
ab wait 2000 >/dev/null
for _i in 1 2 3 4 5 6 7 8 9 10; do
	[ "$(ab eval 'Boolean(document.querySelector(".modal"))' | tr -d '\r' | tail -n 1)" = "false" ] && break
	ab wait 1000 >/dev/null
done
check_no_errs "Settings zero JS errors"

echo ""
echo "UI E2E Summary: ${PASS} passed, ${FAIL} failed"
[ "$FAIL" -eq 0 ]
