'use strict';

import * as fs from 'fs';
import * as api from 'passwall.api';
import { launch_script, parse_proc_record, render_proc_record } from 'passwall.state';

let read_cmd;

function command_rc(argv) {
	if (type(global.system) == "function") {
		let rc = global.system(argv);
		return rc == null ? 255 : rc;
	}
	let got = read_cmd(argv);
	return got == null ? 255 : got.rc;
}

read_cmd = function(argv) {
	let ph = api.command_pipe(argv, "r");
	if (ph == null)
		return null;
	let out = "";
	let chunk = ph.read(4096);
	while (chunk != null && chunk != "") {
		out += chunk;
		chunk = ph.read(4096);
	}
	let rc = ph.close();
	return { out: out, rc: rc == null ? 255 : rc };
};

export function start_time_of(pid) {
	if (match(pid, /^[0-9]+$/) == null)
		return "";
	let text = fs.readfile("/proc/" + pid + "/stat");
	if (type(text) != "string")
		return "";
	let cut = -1;
	let n = length(text);
	for (let i = 0; i < n - 1; i++) {
		if (ord(text, i) == 41 && ord(text, i + 1) == 32)
			cut = i + 2;
	}
	if (cut < 0)
		return "";
	let fields = [];
	let cur = "";
	for (let i = cut; i < n; i++) {
		let c = ord(text, i);
		if (c == 32 || c == 9 || c == 10) {
			if (cur != "") {
				push(fields, cur);
				cur = "";
			}
		} else {
			cur += substr(text, i, 1);
		}
	}
	if (cur != "")
		push(fields, cur);
	if (length(fields) < 20)
		return "";
	return fields[19];
};

// argv of a live process. NUL separators become spaces. Empty when the pid is gone.
export function cmdline_of(pid) {
	if (match("" + (pid ?? ""), /^[0-9]+$/) == null)
		return "";
	let raw = fs.readfile("/proc/" + pid + "/cmdline");
	if (type(raw) != "string" || raw == "")
		return "";
	let out = "";
	let n = length(raw);
	for (let i = 0; i < n; i++) {
		let c = ord(raw, i);
		if (c == 0)
			out += " ";
		else if (c != 10 && c != 13)
			out += substr(raw, i, 1);
	}
	return trim(out);
};

function is_link(path) {
	let target = fs.readlink(path);
	return type(target) == "string" && target != "";
}

export function shell_launch(file, args, output, env) {
	return launch_script(file, args, output, env);
};

export function background(script) {
	// The proxy used to stay in the starter's foreground process group.
	// Closing that session later (SSH idle timeout, LuCI apply, init script
	// exit) delivers SIGHUP and every core exits together. nftables keeps
	// redirecting into a closed port, and the status page shows nothing running.
	// setsid moves the process into its own session; the ignored HUP is
	// inherited across exec. The recorded pid is setsid itself, which execs
	// the shell and then the binary, so the pid and starttime stay stable.
	let quoted = api.shellquote(script);
	let close_fds = "for _fd in /proc/$$/fd/*; do _fd=${_fd##*/}; [ \"$_fd\" -gt 2 ] 2>/dev/null && eval \"exec $_fd>&-\" 2>/dev/null; done; ";
	let launcher = "trap '' HUP; unset NO_REC_PROCESS; " + close_fds +
		"if command -v setsid >/dev/null 2>&1; then " +
		"setsid sh -c " + quoted + " </dev/null >/dev/null 2>&1 & " +
		"else sh -c " + quoted + " </dev/null >/dev/null 2>&1 & fi; echo $!";
	let started = read_cmd([ "/bin/sh", "-c", launcher ]);
	let pid = started == null ? "" : trim(started.out);
	if (match(pid, /^[0-9]+$/) == null)
		pid = "";
	let starttime = pid == "" ? "" : start_time_of(pid);
	if (pid != "" && starttime == "") {
		command_rc([ "sleep", "1" ]);
		starttime = start_time_of(pid);
	}
	return { pid: pid, starttime: starttime };
};

export function spawn(spec) {
	spec = spec ?? {};
	let file = spec.file ?? "";
	let name = spec.name ?? "";
	let args = [];
	for (let arg in spec.args ?? [])
		push(args, arg == null ? "" : "" + arg);
	let output = (spec.output == null || spec.output == "") ? "/dev/null" : "" + spec.output;
	let env = type(spec.env) == "object" && spec.env != null ? spec.env : {};
	let bindir = spec.bindir ?? "";
	if (bindir != "" && file != "" && index(file, "/") >= 0 && !is_link(file)) {
		api.fs.mkdirr(bindir);
		let dest = bindir + "/" + name;
		command_rc([ "ln", "-sfn", file, dest ]);
		file = dest;
	}
	if (file == "") {
		api.log("  - 找不到 " + name + "，无法启动...");
		return {
			pid: "", starttime: "", file: "", args: args, output: output, env: env
		};
	}
	if (index(file, "/") >= 0 && fs.access(file, "x") != true)
		api.log("  - " + file + " 没有执行权限，无法启动：" + file);
	let launched = background(shell_launch(file, args, output, env));
	return {
		pid: launched.pid,
		starttime: launched.starttime,
		file: file,
		args: args,
		output: output,
		env: env
	};
};

export function write_record(path, spec) {
	return fs.writefile(path, render_proc_record(spec) + "\n");
};

function same_args(left, right) {
	let a = type(left) == "array" ? left : [];
	let b = type(right) == "array" ? right : [];
	if (length(a) != length(b))
		return false;
	for (let i = 0; i < length(a); i++) {
		if ("" + (a[i] ?? "") != "" + (b[i] ?? ""))
			return false;
	}
	return true;
}

function record_contains(rec, needle) {
	if (rec == null || type(needle) != "string" || needle == "")
		return false;
	if (type(rec.file) == "string" && index(rec.file, needle) >= 0)
		return true;
	if (type(rec.script) == "string" && index(rec.script, needle) >= 0)
		return true;
	if (type(rec.args) == "array") {
		for (let arg in rec.args) {
			if (index("" + (arg ?? ""), needle) >= 0)
				return true;
		}
	}
	return false;
}

function unlink_record(dir, stats_dir, name) {
	fs.unlink(dir + "/" + name);
	if (stats_dir != null && stats_dir != "")
		fs.unlink(stats_dir + "/" + name + ".count");
}

export function remove_records_matching(needle, dir, stats_dir) {
	if (type(needle) != "string" || needle == "")
		return 0;
	let proc_dir = dir ?? (api.TMP_PATH + "/script_func");
	let rstats_dir = stats_dir ?? (dir == null ? (api.TMP_PATH + "/script_rstats") : "");
	let names = fs.lsdir(proc_dir);
	if (names == null)
		return 0;
	let removed = 0;
	for (let name in names) {
		let path = proc_dir + "/" + name;
		let text = fs.readfile(path);
		if (type(text) != "string")
			continue;
		let rec = parse_proc_record(text);
		if (record_contains(rec, needle)) {
			unlink_record(proc_dir, rstats_dir, name);
			removed++;
		}
	}
	return removed;
};

export function remove_duplicate_records(file, args, keep_name, dir, stats_dir) {
	if (type(file) != "string" || file == "")
		return 0;
	let proc_dir = dir ?? (api.TMP_PATH + "/script_func");
	let rstats_dir = stats_dir ?? (dir == null ? (api.TMP_PATH + "/script_rstats") : "");
	let names = fs.lsdir(proc_dir);
	if (names == null)
		return 0;
	let removed = 0;
	for (let name in names) {
		if (name == keep_name)
			continue;
		let path = proc_dir + "/" + name;
		let text = fs.readfile(path);
		if (type(text) != "string")
			continue;
		let rec = parse_proc_record(text);
		if (rec != null && rec.file == file && same_args(rec.args, args)) {
			unlink_record(proc_dir, rstats_dir, name);
			removed++;
		}
	}
	return removed;
};

export function kill_matching(pattern) {
	let got = api.proc_lines(pattern);
	if (type(got) != "string" || got == "")
		return 0;
	for (let line in split(got, "\n")) {
		let pid = match(line, /^([0-9]+) /);
		if (pid == null)
			continue;
		command_rc([ "kill", "-9", pid[1] ]);
	}
	return 0;
};

export { read_cmd, command_rc };
