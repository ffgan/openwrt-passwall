'use strict';

import { readfile, writefile, unlink, lsdir, access, popen } from 'fs';

let command_rc, safe_dir, safe_status, main;

command_rc = function(argv) {
	if (type(global.system) == "function") {
		let rc = global.system(argv);
		return rc == null ? 255 : rc;
	}
	let parts = [];
	for (let arg in argv)
		push(parts, "'" + replace(arg == null ? "" : "" + arg, /'/g, "'\\''") + "'");
	let ph = popen(join(" ", parts), "r");
	if (ph == null)
		return 255;
	let rc = ph.close();
	return rc == null ? 255 : rc;
};

safe_dir = function(dir) {
	return type(dir) == "string" && match(dir, /^\/tmp\/passwall_luci_update\.[A-Za-z0-9_-]+$/) != null;
};

safe_status = function(status) {
	return type(status) == "string" && match(status, /^\/www\/luci-static\/resources\/passwall-update\/[A-Za-z0-9_-]+\.json$/) != null;
};

// Copied into /tmp before package install replaces the files under /usr.
main = function(argv) {
	let dir = argv[0] ?? "";
	let status = argv[1] ?? "";
	let force = argv[3] ?? "";
	if (!safe_dir(dir) || !safe_status(status))
		exit(1);

	let acl_file = "/usr/share/rpcd/acl.d/luci-app-passwall.json";
	let acl_before = readfile(acl_file);

	let argv_apk = ["apk", "add", "--allow-untrusted"];
	if (force == "1") {
		push(argv_apk, "--force-reinstall");
		push(argv_apk, "--force-overwrite");
	}
	push(argv_apk, dir + "/luci-app-passwall.apk");
	push(argv_apk, dir + "/luci-i18n-passwall-zh-cn.apk");
	let rc = command_rc(argv_apk);

	command_rc(["rm", "-rf", dir]);
	if (rc == 0) {
		unlink("/tmp/etc/passwall_tmp/passwall_version");
		unlink("/tmp/luci-indexcache");
		let cached = lsdir("/tmp");
		if (cached != null) {
			for (let name in cached) {
				if (substr(name, 0, 16) == "luci-indexcache.")
					unlink("/tmp/" + name);
			}
		}
		// rpcd only reads ACL definitions at startup. Restart it only when the ACL
		// file actually changed, so in-place updates no longer drop the web session.
		let acl_after = readfile(acl_file);
		if (acl_before != acl_after && access("/etc/init.d/rpcd", "x"))
			command_rc(["/etc/init.d/rpcd", "restart"]);
		if (access("/etc/init.d/uhttpd", "x"))
			command_rc(["/etc/init.d/uhttpd", "reload"]);
	}
	writefile(status, rc == 0 ? "{\"code\":0}\n" : "{\"code\":1}\n");
	command_rc(["/bin/sleep", "60"]);
	unlink(status);
	exit(rc == 0 ? 0 : 1);
};

export { main };
