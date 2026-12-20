'use strict';

// Node selection and the temporary SOCKS frontend stay in ucode because they
// read UCI and start app.uc. The timed HTTP HEAD goes through passwall-tools.

import * as api from 'passwall.api';
import { open, readfile, unlink, lsdir } from 'fs';
import { read_cmd } from 'passwall.proc';

let command_ok, bracket_host, curl_probe, split_lines, cleanup_socks, url_test_node;

command_ok = function(argv) {
	let got = read_cmd(argv);
	return got != null && got.rc == 0;
};

split_lines = function(text) {
	let rows = [];
	if (type(text) != "string" || text == "")
		return rows;
	let start = 0;
	let n = length(text);
	for (let i = 0; i <= n; i++) {
		if (i == n || ord(text, i) == 10) {
			let row = substr(text, start, i - start);
			if (length(row) > 0 && ord(row, length(row) - 1) == 13)
				row = substr(row, 0, length(row) - 1);
			push(rows, row);
			start = i + 1;
		}
	}
	return rows;
};

bracket_host = function(host) {
	if (match(host, /^\[.*\]$/) != null)
		return host;
	if (index(host, ":") >= 0)
		return "[" + host + "]";
	return host;
};

curl_probe = function(proxy, extra, url) {
	if (api.fs.access("/usr/bin/passwall-tools", "x") != true)
		return "0";
	let argv = [
		"/usr/bin/passwall-tools", "urltest",
		"--connect-timeout", "3", "--max-time", "5",
		"--proxy", proxy, "--url", url
	];
	if (extra != null)
		push(argv, "--proxy-user", extra[1]);
	let got = read_cmd(argv);
	if (got == null || got.rc != 0)
		return "0";
	let text = trim(got.out);
	if (text == "")
		return "0";
	return text;
};

cleanup_socks = function(flag) {
	let tmp = api.TMP_PATH;
	let pid_file = tmp + "/" + flag + "_plugin.pid";
	let pid_txt = readfile(pid_file);
	if (type(pid_txt) == "string") {
		let pid = match(trim(pid_txt), /^([0-9]+)/);
		if (pid != null)
			command_ok(["kill", "-9", pid[1]]);
	}
	let listed = api.proc_lines(tmp + "/" + flag + "[._]");
	if (listed != "") {
		let lines = split_lines(listed);
		for (let line in lines) {
			if (match(line, /urltest\.uc/) != null)
				continue;
			let pid = match(line, /^[ \t]*([0-9]+)/);
			if (pid != null)
				command_ok(["kill", "-9", pid[1]]);
		}
	}
	let names = lsdir(tmp);
	if (names != null) {
		let prefix = length(flag);
		for (let name in names) {
			if (length(name) <= prefix || substr(name, 0, prefix) != flag)
				continue;
			let mark = substr(name, prefix, 1);
			if (mark == "." || mark == "_")
				unlink(tmp + "/" + name);
		}
	}
};

url_test_node = function(node_id) {
	node_id = node_id == null ? "" : ("" + node_id);
	if (node_id == "")
		return "0";
	let ntype = lc(trim(api.uci_get_c(node_id, "type") ?? ""));
	if (ntype == "")
		return "0";

	let proxy = null;
	let extra = null;
	let flag = null;
	let port = null;
	let lock_fh = null;
	if (ntype == "socks") {
		let address = trim(api.uci_get_c(node_id, "address") ?? "");
		port = trim("" + (api.uci_get_c(node_id, "port") ?? ""));
		if (address == "" || port == "")
			return "0";
		proxy = "socks5h://" + bracket_host(address) + ":" + port;
		let username = api.uci_get_c(node_id, "username") ?? "";
		let password = api.uci_get_c(node_id, "password") ?? "";
		if (username != "" && password != "")
			extra = ["--proxy-user", username + ":" + password];
	} else {
		api.fs.mkdirr("/var/lock");
		lock_fh = open("/var/lock/passwall_socks_auto_switch_test.lock", "ae");
		if (lock_fh != null)
			lock_fh.lock("x");
		let base = 48900 + api.rand_int(0, 200);
		port = api.get_new_port(base, "tcp,udp");
		if (port == null) {
			if (lock_fh != null) { lock_fh.lock("u"); lock_fh.close(); }
			return "0";
		}
		flag = "url_test_" + replace(node_id, /[^A-Za-z0-9_]/g, "_") + "_" + api.rand_int(10000, 99999);
		command_ok([
			"/usr/bin/env", "NO_REC_PROCESS=1",
			"/usr/bin/ucode", "/usr/libexec/passwall/app.uc", "run_socks",
			"flag=" + flag,
			"node=" + node_id,
			"bind=127.0.0.1",
			"socks_port=" + port,
			"config_file=" + flag + ".json"
		]);
		proxy = "socks5h://127.0.0.1:" + port;
	}

	command_ok(["/bin/sleep", "2"]);
	if (lock_fh != null && api.occupied_ports("tcp")["" + port] == true) {
		lock_fh.lock("u");
		lock_fh.close();
		lock_fh = null;
	}
	let probe = trim(api.uci_get_c("@global_other[0]", "url_test_url") ?? "");
	if (probe == "")
		probe = "https://www.google.com/generate_204";
	// Warm up proxy chain before measuring latency.
	curl_probe(proxy, extra, probe);
	let result = curl_probe(proxy, extra, probe);
	if (ntype != "socks" && flag != null)
		cleanup_socks(flag);
	if (lock_fh != null) {
		lock_fh.lock("u");
		lock_fh.close();
	}
	return result;
};

export { url_test_node };
