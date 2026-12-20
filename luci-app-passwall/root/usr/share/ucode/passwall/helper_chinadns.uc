'use strict';

import * as api from 'passwall.api';
import * as fs from 'fs';
import { truth as ltruth, to_number as tonumber, lua_quote, gmatch, lines_of, lua_or as lua_or_str } from 'passwall.text';
let exec_pair, read_lines, is_file_nonzero, insert_unique, merge_array, insert_array_before, insert_array_after, tail_after_colon, geosite_file, get_geosite, write_lines, main;

exec_pair = function(cmd) {
	let ret = api.exec_call(cmd);
	if (type(ret) == "array")
		return [ret[0], ret[1]];
	if (type(ret) == "object" && ret != null)
		return [ret.code ?? ret[0], ret.out ?? ret.stdout ?? ret[1]];
	return [ret, ""];
};

read_lines = function(path) {
	return lines_of(api.fs.readfile(path));
};

is_file_nonzero = function(path) {
	if (type(path) != "string" || length(path) <= 1)
		return null;
	let size = api.fs.stat(path, "size");
	if (type(size) != "int" && type(size) != "double")
		return null;
	if (size <= 0)
		return null;
	return true;
};

insert_unique = function(dest_table, value, lookup_table) {
	if (!lookup_table[value]) {
		push(dest_table, value);
		lookup_table[value] = true;
	}
};

merge_array = function(array1, array2) {
	for (let line in array2)
		push(array1, line);
};

insert_array_before = function(array1, array2, target) {
	for (let i = 0; i < length(array1); i++) {
		if (array1[i] == target) {
			for (let j = length(array2) - 1; j >= 0; j--)
				splice(array1, i, 0, array2[j]);
			return;
		}
	}
	merge_array(array1, array2);
};

insert_array_after = function(array1, array2, target) {
	for (let i = 0; i < length(array1); i++) {
		if (array1[i] == target) {
			for (let j = 0; j < length(array2); j++)
				splice(array1, i + 1 + j, 0, array2[j]);
			return;
		}
	}
	merge_array(array1, array2);
};

tail_after_colon = function(line) {
	let m = match(line, /:([^:]+)$/);
	if (m == null)
		return null;
	return m[1];
};

geosite_file = function() {
	let geosite_path = api.uci_get_c("@global_rules[0]", "v2ray_location_asset");
	if (geosite_path == null || geosite_path === false)
		geosite_path = "/usr/share/v2ray/";
	let m = match(geosite_path, /^(.*)\//);
	return (m != null ? m[1] : geosite_path) + "/geosite.dat";
};

get_geosite = function(list_arg, out_path) {
	let geosite_path = geosite_file();
	if (!is_file_nonzero(geosite_path))
		return [1, "File geosite.dat not found"];
	if (list_arg == null || list_arg === false || list_arg == "")
		return [1, "Site list cannot be empty"];
	if (out_path == null || out_path === false || out_path == "")
		return [1, "Output path cannot be empty"];
	let bin = api.finded_com("geoview");
	let cmd = sprintf("%s -type geosite -append=true -input %s -list %s -output %s -lowmem=true",
		lua_quote(bin), lua_quote(geosite_path), lua_quote(list_arg), lua_quote(out_path));
	return exec_pair(cmd);
};

write_lines = function(path, lines) {
	let data = "";
	for (let line in lines)
		data += line + "\n";
	api.fs.writefile(path, data);
};

// argv is -FLAG value pairs. api.get_args treats argv[0] as the first flag.
main = function(argv) {
	let vmap = api.get_args(argv ?? []);
	let FLAG = vmap["-FLAG"];
	let LISTEN_PORT = vmap["-LISTEN_PORT"];
	let DNS_LOCAL = vmap["-DNS_LOCAL"];
	let DNS_TRUST = vmap["-DNS_TRUST"];
	let USE_DIRECT_LIST = vmap["-USE_DIRECT_LIST"];
	let USE_PROXY_LIST = vmap["-USE_PROXY_LIST"];
	let USE_BLOCK_LIST = vmap["-USE_BLOCK_LIST"];
	let GFWLIST = vmap["-GFWLIST"];
	let CHNLIST = vmap["-CHNLIST"];
	let NO_IPV6_TRUST = vmap["-NO_IPV6_TRUST"];
	let DEFAULT_MODE = vmap["-DEFAULT_MODE"];
	let DEFAULT_TAG = vmap["-DEFAULT_TAG"];
	let NO_LOGIC_LOG = vmap["-NO_LOGIC_LOG"];
	let NODE = vmap["-NODE"];
	let NFTFLAG = "1";
	let FILTER_HTTPS = vmap["-FILTER_HTTPS"];
	let LOG_FILE = vmap["-LOG_FILE"];

	let TMP_PATH = api.TMP_PATH;
	let RULES_PATH = "/usr/share/passwall/rules";
	let USER_RULES_PATH = "/etc/passwall/rules";
	let CACHE_RULES_PATH = api.CACHE_PATH + "/user_rules";
	let FLAG_PATH = TMP_PATH + "/acl/" + FLAG;
	let config_lines = [];
	let tmp_lines = [];
	let USE_GEOVIEW = api.uci_get_c("@global_rules[0]", "enable_geoview");
	let USE_SHUNT_RULES = vmap["-USE_SHUNT_RULES"] == "1";
	let IS_SHUNT_NODE = api.uci_get_c(NODE, "protocol") == "_shunt";

	if (!api.is_finded("geoview"))
		USE_GEOVIEW = "0";

	function log(...args) {
		if (NO_LOGIC_LOG == "1")
			return;
		api.log(...args);
	}

	function load_user_domains(filename, reject_colon) {
		let domains = [];
		let lookup = {};
		let geosite_arg = "";
		let lines = read_lines(USER_RULES_PATH + "/" + filename);
		if (lines != null) {
			for (let line in lines) {
				if (index(line, "#") < 0 && index(line, "geosite:") >= 0) {
					let tag = tail_after_colon(line);
					if (tag != null)
						geosite_arg = geosite_arg + (geosite_arg != "" ? "," : "") + tag;
				} else {
					line = api.get_std_domain(line);
					if (line != "" && index(line, "#") < 0 && (!reject_colon || index(line, ":") < 0))
						insert_unique(domains, line, lookup);
				}
			}
		}
		return [domains, geosite_arg];
	}

	function refresh_cache(file_host, user_file, reject_colon, ok_msg, fail_msg) {
		let loaded = load_user_domains(user_file, reject_colon);
		let domains = loaded[0];
		let geosite_arg = loaded[1];
		if (length(domains) > 0)
			write_lines(file_host, domains);
		let success = true;
		if (USE_GEOVIEW == "1" && geosite_arg != "") {
			let result = get_geosite(geosite_arg, file_host);
			if (result[0] == 0) {
				log(ok_msg);
				api.sys.call("touch " + file_host + "_geo");
			} else {
				log(fail_msg + "[" + result[1] + "]");
				success = false;
			}
		}
		if (success && api.fs.access(file_host))
			api.sys.call("touch " + file_host + "_ok");
	}

	api.fs.mkdirr(FLAG_PATH);
	api.fs.mkdirr(CACHE_RULES_PATH);

	let setflag = (NFTFLAG == "1") ? "inet@passwall@" : "";
	let only_global = (DEFAULT_MODE == "proxy" && CHNLIST == "0" && GFWLIST == "0") ? 1 : false;

	let filter_qtypes = [];
	if (tonumber(FILTER_HTTPS) == 1)
		push(filter_qtypes, "65");
	// When IPv6 proxy answers are disabled, also drop AAAA. LAN often has no
	// working GUA while China DNS still returns AAAA, and clients hang on v6.
	if (NO_IPV6_TRUST == "1")
		push(filter_qtypes, "28");
	config_lines = [
		(LOG_FILE != "/dev/null") ? "verbose" : "",
		"bind-addr ::",
		"bind-port " + LISTEN_PORT,
		"china-dns " + DNS_LOCAL,
		"trust-dns " + DNS_TRUST,
		length(filter_qtypes) ? "filter-qtype " + join(",", filter_qtypes) : ""
	];
	for (let i = 1; i <= 6; i++)
		push(config_lines, "#--" + i);

	let file_block_host = CACHE_RULES_PATH + "/block_host";
	if (!api.fs.access(file_block_host + "_ok"))
		api.remove(file_block_host + "*");
	let block_geosite_flag = api.fs.access(file_block_host) && api.fs.access(file_block_host + "_ok") && api.fs.access(file_block_host + "_geo");
	if (USE_BLOCK_LIST == "1" && !api.fs.access(file_block_host)) {
		refresh_cache(file_block_host, "block_host", false,
			"  - 解析[屏蔽列表] Geosite 到屏蔽域名表(blocklist)完成",
			"  - 解析[屏蔽列表] Geosite 到屏蔽域名表(blocklist)失败！");
	}
	if (USE_BLOCK_LIST == "1" && is_file_nonzero(file_block_host)) {
		if (block_geosite_flag)
			log("  - [屏蔽列表] Geosite 使用缓存结果，跳过重复解析");
		tmp_lines = [
			"group null",
			"group-dnl " + file_block_host
		];
		insert_array_after(config_lines, tmp_lines, "#--5");
	}

	let file_vpslist = TMP_PATH + "/vpslist";
	if (!is_file_nonzero(file_vpslist)) {
		let written_domains = {};
		let lines = [];
		function process_address(address) {
			if (address == null || address === false)
				address = "";
			else
				address = lc("" + address);
			if (api.vps_domain_exclude(address))
				return;
			if (api.datatypes.hostname(address) && !written_domains[address]) {
				push(lines, address);
				written_domains[address] = true;
			}
		}
		api.uci_foreach_c("nodes", (t) => {
			process_address(t.address);
			process_address(t.download_address);
		});
		write_lines(file_vpslist, lines);
	}
	if (is_file_nonzero(file_vpslist)) {
		let sets = [
			setflag + "psw_vps",
			setflag + "psw_vps6"
		];
		tmp_lines = [
			"group vpslist",
			"group-dnl " + file_vpslist,
			"group-upstream " + DNS_LOCAL,
			"group-ipset " + join(",", sets)
		];
		insert_array_after(config_lines, tmp_lines, "#--6");
		log(sprintf("  - 节点列表中的域名(vpslist)：%s", lua_or_str(DNS_LOCAL, "默认")));
	}

	let file_direct_host = CACHE_RULES_PATH + "/direct_host";
	if (!api.fs.access(file_direct_host + "_ok"))
		api.remove(file_direct_host + "*");
	let direct_geosite_flag = api.fs.access(file_direct_host) && api.fs.access(file_direct_host + "_ok") && api.fs.access(file_direct_host + "_geo");
	if (USE_DIRECT_LIST == "1" && !api.fs.access(file_direct_host)) {
		refresh_cache(file_direct_host, "direct_host", true,
			"  - 解析[直连列表] Geosite 到域名白名单(whitelist)完成",
			"  - 解析[直连列表] Geosite 到域名白名单(whitelist)失败！");
	}
	if (USE_DIRECT_LIST == "1" && is_file_nonzero(file_direct_host)) {
		if (direct_geosite_flag)
			log("  - [直连列表] Geosite 使用缓存结果，跳过重复解析");
		let sets = [
			setflag + "psw_white",
			setflag + "psw_white6"
		];
		tmp_lines = [
			"group directlist",
			"group-dnl " + file_direct_host,
			"group-upstream " + DNS_LOCAL,
			"group-ipset " + join(",", sets)
		];
		insert_array_after(config_lines, tmp_lines, "#--4");
		log(sprintf("  - 域名白名单(whitelist)：%s", lua_or_str(DNS_LOCAL, "默认")));
	}

	let file_proxy_host = CACHE_RULES_PATH + "/proxy_host";
	if (!api.fs.access(file_proxy_host + "_ok"))
		api.remove(file_proxy_host + "*");
	let proxy_geosite_flag = api.fs.access(file_proxy_host) && api.fs.access(file_proxy_host + "_ok") && api.fs.access(file_proxy_host + "_geo");
	if (USE_PROXY_LIST == "1" && !api.fs.access(file_proxy_host)) {
		refresh_cache(file_proxy_host, "proxy_host", true,
			"  - 解析[代理列表] Geosite 到代理域名表(blacklist)完成",
			"  - 解析[代理列表] Geosite 到代理域名表(blacklist)失败！");
	}
	if (USE_PROXY_LIST == "1" && is_file_nonzero(file_proxy_host)) {
		if (proxy_geosite_flag)
			log("  - [代理列表] Geosite 使用缓存结果，跳过重复解析");
		let sets = [
			setflag + "psw_black",
			setflag + "psw_black6"
		];
		if (FLAG != "default") {
			sets = [
				setflag + "psw_" + FLAG + "_black",
				setflag + "psw_" + FLAG + "_black6"
			];
		}
		tmp_lines = [
			"group proxylist",
			"group-dnl " + file_proxy_host,
			"group-upstream " + DNS_TRUST,
			"group-ipset " + join(",", sets)
		];
		if (NO_IPV6_TRUST == "1")
			push(tmp_lines, "no-ipv6 tag:proxylist");
		insert_array_after(config_lines, tmp_lines, "#--3");
		log(sprintf("  - 代理域名表(blacklist)：%s", lua_or_str(DNS_TRUST, "默认")));
	}

	if (GFWLIST == "1" && is_file_nonzero(RULES_PATH + "/gfwlist")) {
		let sets = [
			setflag + "psw_gfw",
			setflag + "psw_gfw6"
		];
		if (FLAG != "default") {
			sets = [
				setflag + "psw_" + FLAG + "_gfw",
				setflag + "psw_" + FLAG + "_gfw6"
			];
		}
		tmp_lines = [
			"gfwlist-file " + RULES_PATH + "/gfwlist",
			"add-taggfw-ip " + join(",", sets)
		];
		if (NO_IPV6_TRUST == "1")
			push(tmp_lines, "no-ipv6 tag:gfw");
		merge_array(config_lines, tmp_lines);
		log(sprintf("  - 防火墙域名表(gfwlist)：%s", lua_or_str(DNS_TRUST, "默认")));
	}

	if (CHNLIST != "0" && is_file_nonzero(RULES_PATH + "/chnlist")) {
		if (CHNLIST == "direct") {
			let sets = [
				setflag + "psw_chn",
				setflag + "psw_chn6"
			];
			let suffix = (NFTFLAG == "1") ? "_static" : "";
			tmp_lines = [
				"chnlist-file " + RULES_PATH + "/chnlist",
				"ipset-name4 " + setflag + "psw_chn" + suffix,
				"ipset-name6 " + setflag + "psw_chn6" + suffix,
				"add-tagchn-ip" + ((NFTFLAG == "1") ? (" " + join(",", sets)) : "")
			];
			merge_array(config_lines, tmp_lines);
			log(sprintf("  - 中国域名表(chnlist)：%s", lua_or_str(DNS_LOCAL, "默认")));
		}
		if (CHNLIST == "proxy") {
			let sets = [
				setflag + "psw_chn",
				setflag + "psw_chn6"
			];
			tmp_lines = [
				"group chn_proxy",
				"group-dnl " + RULES_PATH + "/chnlist",
				"group-upstream " + DNS_TRUST,
				"group-ipset " + join(",", sets)
			];
			if (NO_IPV6_TRUST == "1")
				push(tmp_lines, "no-ipv6 tag:chn_proxy");
			insert_array_after(config_lines, tmp_lines, "#--1");
			log(sprintf("  - 中国域名表(chnlist)：%s", lua_or_str(DNS_TRUST, "默认")));
		}
	}

	// 分流节点规则只补充防火墙未覆盖的域名。直连、黑洞和代理规则均交给核心按完整条件匹配。
	if (IS_SHUNT_NODE && USE_SHUNT_RULES) {
		let cache_dir = CACHE_RULES_PATH + "/" + FLAG;
		let shunt_file = cache_dir + "/shunt_host";
		let md5_file = cache_dir + "/md5.txt";
		let node = api.uci_get_c(NODE);
		let rules = [];
		api.uci_foreach_c("shunt_rules", (s) => {
			let target = node[s[".name"]];
			if (ltruth(target) && node.shunt_group == s.group) {
				push(rules, s.domain_list ?? "");
				if (target == "_default")
					target = node.default_node ?? "_direct";
				if (target != "_direct" && target != "_blackhole")
					log(sprintf("  - Sing-Box/Xray分流规则(%s)：%s", s.remarks, lua_or_str(DNS_TRUST, "默认")));
			}
		});

		let domains = join("\n", rules);
		if (GFWLIST == "1" && CHNLIST == "0") {
			let kept = [];
			for (let line in gmatch(domains, /[^\r\n]+/g)) {
				if (match(line, /^[[:space:]]*geosite:[cC][nN][[:space:]]*$/) == null)
					push(kept, line);
			}
			domains = join("\n", kept);
		}
		let inputs = ["shunt_host", USE_GEOVIEW ?? "0", domains];
		let lists = [];
		function exclude_list(path) {
			if (is_file_nonzero(path)) {
				push(lists, path);
				push(inputs, api.md5_file(path));
			}
		}
		exclude_list(file_vpslist);
		if (USE_BLOCK_LIST == "1") exclude_list(file_block_host);
		if (USE_DIRECT_LIST == "1") exclude_list(file_direct_host);
		if (USE_PROXY_LIST == "1") exclude_list(file_proxy_host);
		if (GFWLIST == "1") exclude_list(RULES_PATH + "/gfwlist");
		if (CHNLIST != "0" || GFWLIST == "1") exclude_list(RULES_PATH + "/chnlist");
		let shunt_geosite_flag = USE_GEOVIEW == "1" && index(domains, "geosite:") >= 0;
		if (shunt_geosite_flag) {
			let dir = replace(api.uci_get_c("@global_rules[0]", "v2ray_location_asset") ?? "/usr/share/v2ray/", /\/+$/, "");
			let path = dir + "/geosite.dat";
			let st = api.fs.stat(path);
			push(inputs, path + ":" + (st?.mtime ?? 0) + ":" + (st?.size ?? 0));
		}
		let md5 = api.md5_string(join("\0", inputs));
		if (md5 == "" || !api.fs.access(shunt_file) || (api.fs.readfile(md5_file) ?? "") != md5) {
			api.fs.mkdirr(cache_dir);
			fs.unlink(md5_file);
			let excluded = {}, seen = {};
			for (let path in lists) {
				for (let line in read_lines(path) ?? [])
					if (line != "") excluded[lc(line)] = true;
			}
			let out_fh = fs.open(shunt_file + ".tmp", "w");
			function add_domain(line) {
				let domain = lc(api.get_std_domain(line));
				if (domain == "" || seen[domain]) return;
				let suffix = domain;
				while (suffix != null && suffix != "") {
					if (excluded[suffix]) return;
					let dot = index(suffix, ".");
					suffix = dot >= 0 ? substr(suffix, dot + 1) : null;
				}
				seen[domain] = true;
				if (out_fh != null) out_fh.write(domain + "\n");
			}
			let geosite = [], tags = {};
			for (let line in gmatch(domains, /[^\r\n]+/g)) {
				if (index(line, "#") < 0 && index(line, "regexp:") < 0 && index(line, "ext:") < 0 && index(line, "rule-set:") < 0 && index(line, "rs:") < 0) {
					if (index(line, "geosite:") >= 0) {
						let tag = tail_after_colon(line);
						if (tag != null) insert_unique(geosite, tag, tags);
					} else {
						if (index(line, "domain:") >= 0 || index(line, "full:") >= 0)
							line = tail_after_colon(line) ?? line;
						add_domain(line);
					}
				}
			}
			let success = true;
			if (USE_GEOVIEW == "1" && length(geosite) > 0) {
				let geo_file = shunt_file + ".geo";
				fs.unlink(geo_file);
				let result = get_geosite(join(",", geosite), geo_file);
				if (result[0] == 0) {
					for (let line in read_lines(geo_file) ?? [])
						add_domain(line);
					log("  - 解析[分流节点] Geosite 完成");
				} else {
					success = false;
					log("  - 解析[分流节点] Geosite 失败！[" + result[1] + "]");
				}
				fs.unlink(geo_file);
			}
			if (out_fh != null) out_fh.close();
			fs.rename(shunt_file + ".tmp", shunt_file);
			if (success && md5 != "") api.fs.writefile(md5_file, md5);
		} else if (shunt_geosite_flag) {
			log("  - [分流节点] Geosite 使用缓存结果，跳过重复解析");
		}
		if (!is_file_nonzero(shunt_file))
			shunt_file = null;

		if (shunt_file != null && shunt_file !== false) {
			let sets = [
				setflag + "psw_shunt",
				setflag + "psw_shunt6"
			];
			if (FLAG != "default") {
				sets = [
					setflag + "psw_" + FLAG + "_shunt",
					setflag + "psw_" + FLAG + "_shunt6"
				];
			}
			tmp_lines = [
				"group shuntlist",
				"group-dnl " + shunt_file,
				"group-upstream " + DNS_TRUST,
				"group-ipset " + join(",", sets)
			];
			insert_array_after(config_lines, tmp_lines, "#--2");
		}
	}

	if (GFWLIST == "1" && CHNLIST == "0")
		DEFAULT_TAG = "chn";
	if (CHNLIST == "proxy")
		DEFAULT_TAG = "chn";
	if (only_global) {
		DEFAULT_TAG = "gfw";
		if (NO_IPV6_TRUST == "1" && !IS_SHUNT_NODE)
			push(config_lines, "no-ipv6");
	}
	if (DEFAULT_TAG == "none_noip")
		push(config_lines, "noip-as-chnip");
	if (DEFAULT_TAG == null || DEFAULT_TAG === false || DEFAULT_TAG == "smart" || DEFAULT_TAG == "none_noip")
		DEFAULT_TAG = "none";
	push(config_lines, "default-tag " + DEFAULT_TAG);
	if (DEFAULT_TAG == "none")
		push(config_lines, "verdict-cache 5000");
	push(config_lines, "hosts");

	if (DEFAULT_TAG == "chn")
		log(sprintf("  - 默认 DNS ：%s", DNS_LOCAL));
	else if (DEFAULT_TAG == "gfw")
		log(sprintf("  - 默认 DNS ：%s", DNS_TRUST));
	else
		log(sprintf("  - 默认 DNS ：%s", "智能匹配"));

	if (length(config_lines) > 0) {
		for (let line in config_lines) {
			if (line != "" && match(line, /^#--/) == null)
				print(line + "\n");
		}
	}

	log("  - ChinaDNS-NG已作为Dnsmasq上游，如果你自行配置了错误的DNS流程，将会导致域名(直连/代理)分流失效！！！");
};
export { main };
