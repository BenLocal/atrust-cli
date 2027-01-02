const std = @import("std");
const c_api = @import("common/c_api.zig");
const atrust_mod = @import("atrust/client.zig");
const ec_mod = @import("easyconnect/client.zig");
const qax_mod = @import("qax/client.zig");
const openvpn_mod = @import("openvpn/client.zig");
const backend_mod = @import("backend.zig");
const state_mod = @import("common/state.zig");
const proxy_mod = @import("common/proxy.zig");
const web_mod = @import("common/web.zig");
const cli_client = @import("common/cli_client.zig");

var stop_requested = std.atomic.Value(bool).init(false);

fn handleSignal(_: c_int) callconv(.c) void {
    stop_requested.store(true, .release);
}

pub fn main(init: std.process.Init) !void {
    c_api.ignoreSigpipe();
    const alloc = init.gpa;

    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 2) {
        printHelp();
        return;
    }

    var env_lookup = try EnvLookup.init(alloc, init.environ_map);
    defer env_lookup.deinit(alloc);

    const cmd = args[1];
    const rest = args[2..];

    if (std.mem.eql(u8, cmd, "help") or std.mem.eql(u8, cmd, "--help") or std.mem.eql(u8, cmd, "-h")) {
        printHelp();
        return;
    } else if (std.mem.eql(u8, cmd, "sdk-check")) {
        try cmdSdkCheck(alloc, &env_lookup, rest);
    } else if (std.mem.eql(u8, cmd, "serve")) {
        try cmdServe(alloc, &env_lookup, rest);
    } else if (std.mem.eql(u8, cmd, "status")) {
        try cmdStatus(alloc, &env_lookup, rest);
    } else if (std.mem.eql(u8, cmd, "login")) {
        try cmdLogin(alloc, &env_lookup, rest);
    } else if (std.mem.eql(u8, cmd, "logout")) {
        try cmdLogout(alloc, &env_lookup, rest);
    } else if (std.mem.eql(u8, cmd, "sms")) {
        try cmdSms(alloc, &env_lookup, rest);
    } else if (std.mem.eql(u8, cmd, "totp")) {
        try cmdCodeVerify(alloc, &env_lookup, rest, "/api/totp/verify", "token");
    } else if (std.mem.eql(u8, cmd, "radius")) {
        try cmdCodeVerify(alloc, &env_lookup, rest, "/api/radius/verify", "token");
    } else if (std.mem.eql(u8, cmd, "captcha")) {
        try cmdCaptcha(alloc, &env_lookup, rest);
    } else if (std.mem.eql(u8, cmd, "env")) {
        try cmdEnv(alloc, &env_lookup, rest);
    } else {
        c_api.printErr(alloc, "Unknown command: {s}\n\n", .{cmd});
        printHelp();
        std.process.exit(2);
    }
}

const EnvLookup = struct {
    process_env: ?*const std.process.Environ.Map,
    dotenv: std.StringHashMapUnmanaged([]u8) = .empty,

    fn init(alloc: std.mem.Allocator, process_env: *const std.process.Environ.Map) !EnvLookup {
        var res = EnvLookup{ .process_env = process_env };
        const raw = c_api.readFileAlloc(alloc, ".env", 64 * 1024) catch return res;
        defer {
            @memset(raw, 0);
            alloc.free(raw);
        }
        try res.parseInto(alloc, raw);
        return res;
    }

    fn initFromSlice(alloc: std.mem.Allocator, process_env: ?*const std.process.Environ.Map, contents: []const u8) !EnvLookup {
        var res = EnvLookup{ .process_env = process_env };
        errdefer res.deinit(alloc);
        try res.parseInto(alloc, contents);
        return res;
    }

    fn parseInto(self: *EnvLookup, alloc: std.mem.Allocator, contents: []const u8) !void {
        var lines = std.mem.splitScalar(u8, contents, '\n');
        while (lines.next()) |raw_line| {
            var line = std.mem.trim(u8, raw_line, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            if (std.mem.startsWith(u8, line, "export ")) {
                line = std.mem.trimStart(u8, line["export ".len..], " \t");
            }
            const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
            const key = std.mem.trim(u8, line[0..eq], " \t");
            if (key.len == 0) continue;

            var val = std.mem.trim(u8, line[eq + 1 ..], " \t");
            if (val.len >= 2 and ((val[0] == '"' and val[val.len - 1] == '"') or (val[0] == '\'' and val[val.len - 1] == '\''))) {
                val = val[1 .. val.len - 1];
            }

            if (self.dotenv.fetchRemove(key)) |old| {
                alloc.free(old.key);
                @memset(old.value, 0);
                alloc.free(old.value);
            }
            const key_copy = try alloc.dupe(u8, key);
            errdefer alloc.free(key_copy);
            const val_copy = try alloc.dupe(u8, val);
            errdefer {
                @memset(val_copy, 0);
                alloc.free(val_copy);
            }
            try self.dotenv.put(alloc, key_copy, val_copy);
        }
    }

    fn get(self: *const EnvLookup, key: []const u8) ?[]const u8 {
        if (self.process_env) |penv| {
            if (penv.get(key)) |v| {
                if (v.len > 0) return v;
            }
        }
        return self.dotenv.get(key);
    }

    fn deinit(self: *EnvLookup, alloc: std.mem.Allocator) void {
        var it = self.dotenv.iterator();
        while (it.next()) |entry| {
            alloc.free(entry.key_ptr.*);
            @memset(entry.value_ptr.*, 0);
            alloc.free(entry.value_ptr.*);
        }
        self.dotenv.deinit(alloc);
    }
};

fn envOr(env: *const EnvLookup, key: []const u8, fallback: []const u8) []const u8 {
    return env.get(key) orelse fallback;
}

fn envOrNull(env: *const EnvLookup, key: []const u8) ?[]const u8 {
    const val = env.get(key) orelse return null;
    return if (val.len > 0) val else null;
}

fn defaultAtrustStateDir(allocator: std.mem.Allocator, env: *const EnvLookup) !?[]u8 {
    const base_raw = envOrNull(env, "XDG_STATE_HOME") orelse blk: {
        const home = envOrNull(env, "HOME") orelse return null;
        break :blk std.fmt.allocPrint(allocator, "{s}/.local/state", .{home}) catch return error.OutOfMemory;
    };
    const owns_base = env.get("XDG_STATE_HOME") == null;
    defer if (owns_base) allocator.free(base_raw);

    var base = std.mem.trim(u8, base_raw, " \t\r\n");
    while (base.len > 1 and base[base.len - 1] == '/') {
        base = base[0 .. base.len - 1];
    }
    if (base.len == 0) return null;
    if (std.mem.eql(u8, base, "/")) return try allocator.dupe(u8, "/atrust-cli");
    return try std.fmt.allocPrint(allocator, "{s}/atrust-cli", .{base});
}

fn parseBackendKindEnv(env: *const EnvLookup) backend_mod.BackendKind {
    if (env.get("ATRUST_BACKEND")) |v| {
        if (v.len > 0) {
            if (backend_mod.BackendKind.fromName(v)) |k| return k;
        }
    }
    if (env.get("VPN_BACKEND")) |v| {
        if (v.len > 0) {
            if (backend_mod.BackendKind.fromName(v)) |k| return k;
        }
    }
    return .atrust;
}

fn parseQaxOptionsEnv(env: *const EnvLookup) qax_mod.Options {
    return .{
        .control_port = std.fmt.parseInt(u16, envOr(env, "QAX_CONTROL_PORT", "36000"), 10) catch qax_mod.DEFAULT_CONTROL_PORT,
        .proxy_port = std.fmt.parseInt(u16, envOr(env, "QAX_PROXY_PORT", "0"), 10) catch 0,
        .auth_id = std.fmt.parseInt(u32, envOrNull(env, "QAX_AUTH_ID") orelse envOr(env, "SA_AUTH_ID", "1"), 10) catch 1,
        .auth_sub_id = std.fmt.parseInt(u32, envOrNull(env, "QAX_AUTH_SUB_ID") orelse envOr(env, "SA_AUTH_SUB_ID", "1"), 10) catch 1,
        .auth_sub_type = std.fmt.parseInt(u32, envOrNull(env, "QAX_AUTH_SUB_TYPE") orelse envOr(env, "SA_AUTH_SUB_TYPE", "0"), 10) catch 0,
    };
}

fn parseOpenVpnOptionsEnv(env: *const EnvLookup) openvpn_mod.Options {
    return .{
        .config_path = envOr(env, "OPENVPN_CONFIG", ""),
        .binary = envOr(env, "OPENVPN_BIN", openvpn_mod.DEFAULT_OPENVPN_BIN),
        .management_socket = envOrNull(env, "OPENVPN_MANAGEMENT_SOCKET"),
    };
}

fn cmdSdkCheck(alloc: std.mem.Allocator, env: *const EnvLookup, args: []const []const u8) !void {
    var backend_kind = parseBackendKindEnv(env);
    var core_port = std.fmt.parseInt(u16, envOr(env, "ATRUST_CORE_PORT", "54630"), 10) catch atrust_mod.DEFAULT_CORE_PORT;
    var ecagent_port = std.fmt.parseInt(u16, envOr(env, "ECAGENT_PORT", "54530"), 10) catch ec_mod.DEFAULT_ECAGENT_PORT;
    var qax_opts = parseQaxOptionsEnv(env);
    var openvpn_opts = parseOpenVpnOptionsEnv(env);
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--backend") and i + 1 < args.len) {
            i += 1;
            backend_kind = backend_mod.BackendKind.fromName(args[i]) orelse {
                c_api.printErr(alloc, "Unknown backend: {s} (expected atrust, easyconnect, qax, or openvpn)\n", .{args[i]});
                std.process.exit(2);
            };
        } else if (std.mem.eql(u8, args[i], "--core-port") and i + 1 < args.len) {
            i += 1;
            core_port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--sdk") and i + 1 < args.len) {
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--ecagent-port") and i + 1 < args.len) {
            i += 1;
            ecagent_port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--qax-control-port") and i + 1 < args.len) {
            i += 1;
            qax_opts.control_port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--qax-proxy-port") and i + 1 < args.len) {
            i += 1;
            qax_opts.proxy_port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--openvpn-config") and i + 1 < args.len) {
            i += 1;
            openvpn_opts.config_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--openvpn-bin") and i + 1 < args.len) {
            i += 1;
            openvpn_opts.binary = args[i];
        } else if (std.mem.eql(u8, args[i], "--openvpn-management-socket") and i + 1 < args.len) {
            i += 1;
            openvpn_opts.management_socket = args[i];
        } else {
            c_api.printErr(alloc, "Unknown option: {s}\n", .{args[i]});
            std.process.exit(2);
        }
    }

    const msg = switch (backend_kind) {
        .atrust => atrust_mod.check(alloc, core_port) catch |err| {
            c_api.printErr(alloc, "sdk-check failed for atrust (port {d}): {s}\n", .{ core_port, @errorName(err) });
            std.process.exit(1);
        },
        .easyconnect => ec_mod.check(alloc, ecagent_port) catch |err| {
            c_api.printErr(alloc, "sdk-check failed for easyconnect: {s}\n", .{@errorName(err)});
            std.process.exit(1);
        },
        .qax => qax_mod.check(alloc, qax_opts) catch |err| {
            c_api.printErr(alloc, "sdk-check failed for qax (control port {d}): {s}\n", .{ qax_opts.control_port, @errorName(err) });
            std.process.exit(1);
        },
        .openvpn => blk: {
            if (openvpn_opts.config_path.len == 0) {
                c_api.printErr(alloc, "sdk-check failed for openvpn: config is not set\n", .{});
                std.process.exit(1);
            }
            if (!openvpn_mod.configExists(alloc, openvpn_opts.config_path)) {
                c_api.printErr(alloc, "sdk-check failed for openvpn: config cannot be read\n", .{});
                std.process.exit(1);
            }
            if (!openvpn_mod.binaryExists(alloc, openvpn_opts.binary, envOr(env, "PATH", "/usr/local/bin:/usr/bin:/bin"))) {
                c_api.printErr(alloc, "sdk-check failed for openvpn: executable cannot be found: {s}\n", .{openvpn_opts.binary});
                std.process.exit(1);
            }
            break :blk try alloc.dupe(u8, "openvpn backend ready");
        },
    };
    defer alloc.free(msg);
    c_api.printOut(alloc, "{s}\n", .{msg});
}

fn cmdServe(alloc: std.mem.Allocator, env: *const EnvLookup, args: []const []const u8) !void {
    var cfg: state_mod.Config = .{
        .backend = parseBackendKindEnv(env),
        .server = envOr(env, "ATRUST_SERVER", ""),
        .web_listen = envOr(env, "ATRUST_WEB_LISTEN", "127.0.0.1"),
        .web_port = std.fmt.parseInt(u16, envOr(env, "ATRUST_WEB_PORT", "8080"), 10) catch 8080,
        .socks_listen = envOr(env, "ATRUST_SOCKS_LISTEN", "127.0.0.1"),
        .socks_port = std.fmt.parseInt(u16, envOr(env, "ATRUST_SOCKS_PORT", "1080"), 10) catch 1080,
        .http_proxy_listen = envOr(env, "ATRUST_HTTP_PROXY_LISTEN", "127.0.0.1"),
        .http_proxy_port = std.fmt.parseInt(u16, envOr(env, "ATRUST_HTTP_PROXY_PORT", "8118"), 10) catch 8118,
        .core_port = std.fmt.parseInt(u16, envOr(env, "ATRUST_CORE_PORT", "54630"), 10) catch atrust_mod.DEFAULT_CORE_PORT,
        .ecagent_port = std.fmt.parseInt(u16, envOr(env, "ECAGENT_PORT", "54530"), 10) catch ec_mod.DEFAULT_ECAGENT_PORT,
        .qax = parseQaxOptionsEnv(env),
        .openvpn = parseOpenVpnOptionsEnv(env),
        .mock_sdk = std.mem.eql(u8, envOr(env, "ATRUST_MOCK_SDK", "0"), "1"),
        .allow_proxy_without_vpn = std.mem.eql(u8, envOr(env, "ATRUST_ALLOW_PROXY_WITHOUT_VPN", "0"), "1"),
        .web_token = envOrNull(env, "ATRUST_WEB_TOKEN"),
        .novnc_url = envOrNull(env, "ATRUST_NOVNC_URL"),
        .auto_username = envOrNull(env, "ATRUST_USERNAME"),
        .auto_password = envOrNull(env, "ATRUST_PASSWORD"),
        .keepalive_target = envOrNull(env, "ATRUST_KEEPALIVE_TARGET"),
        .keepalive_interval_sec = blk: {
            const parsed_iv = std.fmt.parseInt(u32, envOr(env, "ATRUST_KEEPALIVE_INTERVAL", "60"), 10) catch 60;
            break :blk if (parsed_iv > 0 and parsed_iv < 10) 10 else if (parsed_iv == 0) 60 else parsed_iv;
        },
        .auto_reconnect = blk: {
            const v = envOr(env, "ATRUST_AUTO_RECONNECT", "0");
            break :blk std.mem.eql(u8, v, "1") or std.ascii.eqlIgnoreCase(v, "true");
        },
        .notify_webhook = envOrNull(env, "ATRUST_NOTIFY_WEBHOOK"),
        .state_dir = envOrNull(env, "ATRUST_STATE_DIR"),
    };

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--backend") and i + 1 < args.len) {
            i += 1;
            cfg.backend = backend_mod.BackendKind.fromName(args[i]) orelse {
                c_api.printErr(alloc, "Unknown backend: {s} (expected atrust, easyconnect, qax, or openvpn)\n", .{args[i]});
                std.process.exit(2);
            };
        } else if (std.mem.eql(u8, a, "--server") and i + 1 < args.len) {
            i += 1;
            cfg.server = args[i];
        } else if (std.mem.eql(u8, a, "--web-listen") and i + 1 < args.len) {
            i += 1;
            cfg.web_listen = args[i];
        } else if (std.mem.eql(u8, a, "--web-port") and i + 1 < args.len) {
            i += 1;
            cfg.web_port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, a, "--socks-listen") and i + 1 < args.len) {
            i += 1;
            cfg.socks_listen = args[i];
        } else if (std.mem.eql(u8, a, "--socks-port") and i + 1 < args.len) {
            i += 1;
            cfg.socks_port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, a, "--http-proxy-listen") and i + 1 < args.len) {
            i += 1;
            cfg.http_proxy_listen = args[i];
        } else if (std.mem.eql(u8, a, "--http-proxy-port") and i + 1 < args.len) {
            i += 1;
            cfg.http_proxy_port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, a, "--core-port") and i + 1 < args.len) {
            i += 1;
            cfg.core_port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, a, "--sdk") and i + 1 < args.len) {
            i += 1;
        } else if (std.mem.eql(u8, a, "--ecagent-port") and i + 1 < args.len) {
            i += 1;
            cfg.ecagent_port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, a, "--qax-control-port") and i + 1 < args.len) {
            i += 1;
            cfg.qax.control_port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, a, "--qax-proxy-port") and i + 1 < args.len) {
            i += 1;
            cfg.qax.proxy_port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, a, "--openvpn-config") and i + 1 < args.len) {
            i += 1;
            cfg.openvpn.config_path = args[i];
        } else if (std.mem.eql(u8, a, "--openvpn-bin") and i + 1 < args.len) {
            i += 1;
            cfg.openvpn.binary = args[i];
        } else if (std.mem.eql(u8, a, "--openvpn-management-socket") and i + 1 < args.len) {
            i += 1;
            cfg.openvpn.management_socket = if (args[i].len > 0) args[i] else null;
        } else if (std.mem.eql(u8, a, "--qax-auth-id") and i + 1 < args.len) {
            i += 1;
            cfg.qax.auth_id = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, a, "--qax-auth-sub-id") and i + 1 < args.len) {
            i += 1;
            cfg.qax.auth_sub_id = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, a, "--qax-auth-sub-type") and i + 1 < args.len) {
            i += 1;
            cfg.qax.auth_sub_type = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, a, "--mock-sdk")) {
            cfg.mock_sdk = true;
        } else if (std.mem.eql(u8, a, "--allow-proxy-without-vpn")) {
            cfg.allow_proxy_without_vpn = true;
        } else if (std.mem.eql(u8, a, "--web-token") and i + 1 < args.len) {
            i += 1;
            cfg.web_token = args[i];
        } else if (std.mem.eql(u8, a, "--novnc-url") and i + 1 < args.len) {
            i += 1;
            cfg.novnc_url = args[i];
        } else if (std.mem.eql(u8, a, "--username") and i + 1 < args.len) {
            i += 1;
            cfg.auto_username = args[i];
        } else if (std.mem.eql(u8, a, "--password") and i + 1 < args.len) {
            i += 1;
            cfg.auto_password = args[i];
        } else if (std.mem.eql(u8, a, "--keepalive-target") and i + 1 < args.len) {
            i += 1;
            cfg.keepalive_target = if (args[i].len > 0) args[i] else null;
        } else if (std.mem.eql(u8, a, "--keepalive-interval") and i + 1 < args.len) {
            i += 1;
            const iv = try std.fmt.parseInt(u32, args[i], 10);
            cfg.keepalive_interval_sec = if (iv > 0 and iv < 10) 10 else if (iv == 0) 60 else iv;
        } else if (std.mem.eql(u8, a, "--auto-reconnect")) {
            cfg.auto_reconnect = true;
        } else if (std.mem.eql(u8, a, "--notify-webhook") and i + 1 < args.len) {
            i += 1;
            cfg.notify_webhook = if (args[i].len > 0) args[i] else null;
        } else if (std.mem.eql(u8, a, "--state-dir") and i + 1 < args.len) {
            i += 1;
            cfg.state_dir = if (args[i].len > 0) args[i] else null;
        } else {
            c_api.printErr(alloc, "Unknown serve option: {s}\n", .{a});
            std.process.exit(2);
        }
    }

    if (cfg.backend == .openvpn and cfg.server.len == 0) {
        cfg.server = cfg.openvpn.config_path;
    }
    if (cfg.backend == .openvpn and !openvpn_mod.binaryExists(alloc, cfg.openvpn.binary, envOr(env, "PATH", "/usr/local/bin:/usr/bin:/bin"))) {
        c_api.printErr(alloc, "OpenVPN executable cannot be found: {s}\n", .{cfg.openvpn.binary});
        std.process.exit(1);
    }

    var owned_state_dir: ?[]u8 = null;
    defer if (owned_state_dir) |dir| alloc.free(dir);
    if (cfg.backend == .atrust and cfg.state_dir == null) {
        owned_state_dir = try defaultAtrustStateDir(alloc, env);
        cfg.state_dir = owned_state_dir;
    }

    var state = try state_mod.AppState.init(alloc, cfg);
    var state_cleaned = false;
    errdefer if (!state_cleaned) state.deinit();

    const proxy_srv = try proxy_mod.ProxyServer.start(
        alloc,
        &state,
        cfg.socks_listen,
        cfg.socks_port,
        cfg.http_proxy_listen,
        cfg.http_proxy_port,
    );
    var proxy_stopped = false;
    errdefer if (!proxy_stopped) {
        if (proxy_srv.stop(1000)) alloc.destroy(proxy_srv);
    };

    const web_srv = try web_mod.WebServer.start(alloc, &state, cfg.web_listen, cfg.web_port);
    var web_stopped = false;
    errdefer if (!web_stopped) {
        if (web_srv.stop(1000)) alloc.destroy(web_srv);
    };

    c_api.installSignalHandler(c_api.c.SIG.INT, handleSignal);
    c_api.installSignalHandler(c_api.c.SIG.TERM, handleSignal);

    const backend_detail = if (cfg.mock_sdk)
        "MOCK (--mock-sdk)"
    else switch (cfg.backend) {
        .easyconnect => "ECAgent HTTPS",
        .qax => "vpncore HTTP",
        .atrust => "aTrustCore HTTPS",
        .openvpn => "OpenVPN management",
    };

    c_api.printOut(
        alloc,
        "atrust-cli daemon started:\n" ++
            "  Backend: {s} ({s})\n" ++
            "  Web UI : http://{s}:{d}/\n" ++
            "  SOCKS5 : socks5h://{s}:{d}\n" ++
            "  HTTP   : http://{s}:{d}\n",
        .{
            cfg.backend.name(),
            backend_detail,
            cfg.web_listen,
            cfg.web_port,
            cfg.socks_listen,
            cfg.socks_port,
            cfg.http_proxy_listen,
            cfg.http_proxy_port,
        },
    );

    if (cfg.server.len > 0 and cfg.auto_username != null and cfg.auto_password != null) {
        state.login(cfg.server, cfg.auto_username.?, cfg.auto_password.?, false) catch |err| {
            state.addLog("auto-login failed: {s}", .{@errorName(err)});
        };
    } else {
        state.refreshStatus();
    }

    while (!stop_requested.load(.acquire)) {
        c_api.sleepMs(2000);
        state.tick();
    }
    c_api.printOut(alloc, "shutting down atrust-cli daemon\n", .{});

    const web_drained = web_srv.stop(3000);
    web_stopped = true;
    const proxy_drained = proxy_srv.stop(3000);
    proxy_stopped = true;
    const hooks_drained = state.waitWebhooks(3000);

    if (web_drained) alloc.destroy(web_srv);
    if (proxy_drained) alloc.destroy(proxy_srv);
    if (web_drained and proxy_drained and hooks_drained) {
        state.deinit();
        state_cleaned = true;
    } else {
        state_cleaned = true;
        c_api.printErr(
            alloc,
            "warning: timed out waiting for background workers during shutdown (web_drained={}, proxy_drained={}, hooks_drained={})\n",
            .{ web_drained, proxy_drained, hooks_drained },
        );
    }
}

const StatusView = struct {
    backend: []const u8 = "atrust",
    stage: []const u8 = "unknown",
    connected: bool = false,
    proxy_ready: bool = false,
    message: []const u8 = "",
    socks5_proxy: []const u8 = "",
    http_proxy: []const u8 = "",
    phone_hint: []const u8 = "",
    captcha_mime: []const u8 = "",
    captcha_b64: []const u8 = "",
};

fn parseControlArgs(
    env: *const EnvLookup,
    args: []const []const u8,
) struct { api_url: []const u8, token: ?[]const u8, idx: usize } {
    var api_url = envOr(env, "ATRUST_API", "http://127.0.0.1:8080");
    var token = envOrNull(env, "ATRUST_WEB_TOKEN");
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--api") and i + 1 < args.len) {
            i += 1;
            api_url = args[i];
        } else if (std.mem.eql(u8, args[i], "--token") and i + 1 < args.len) {
            i += 1;
            token = args[i];
        } else {
            break;
        }
    }
    return .{ .api_url = api_url, .token = token, .idx = i };
}

fn cmdStatus(alloc: std.mem.Allocator, env: *const EnvLookup, args: []const []const u8) !void {
    var api_url = envOr(env, "ATRUST_API", "http://127.0.0.1:8080");
    var token = envOrNull(env, "ATRUST_WEB_TOKEN");
    var raw_json = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--api") and i + 1 < args.len) {
            i += 1;
            api_url = args[i];
        } else if (std.mem.eql(u8, args[i], "--token") and i + 1 < args.len) {
            i += 1;
            token = args[i];
        } else if (std.mem.eql(u8, args[i], "--json")) {
            raw_json = true;
        } else {
            c_api.printErr(alloc, "Unknown status option: {s}\n", .{args[i]});
            std.process.exit(2);
        }
    }

    var resp = try cli_client.request(alloc, api_url, "GET", "/api/status", null, token);
    defer resp.deinit(alloc);
    if (resp.status >= 400) {
        c_api.printErr(alloc, "HTTP {d}: {s}\n", .{ resp.status, resp.body });
        std.process.exit(1);
    }

    if (raw_json) {
        c_api.printOut(alloc, "{s}\n", .{resp.body});
        return;
    }
    printReadableStatus(alloc, api_url, resp.body);
}

fn cmdLogin(alloc: std.mem.Allocator, env: *const EnvLookup, args: []const []const u8) !void {
    var api_url = envOr(env, "ATRUST_API", "http://127.0.0.1:8080");
    var token = envOrNull(env, "ATRUST_WEB_TOKEN");
    var server = envOr(env, "ATRUST_SERVER", "");
    var username = envOr(env, "ATRUST_USERNAME", "");
    var password = envOr(env, "ATRUST_PASSWORD", "");
    var skip_secondary = false;
    var wait = false;
    var timeout_sec: u32 = 180;
    var raw_json = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--api") and i + 1 < args.len) {
            i += 1;
            api_url = args[i];
        } else if (std.mem.eql(u8, a, "--token") and i + 1 < args.len) {
            i += 1;
            token = args[i];
        } else if (std.mem.eql(u8, a, "--server") and i + 1 < args.len) {
            i += 1;
            server = args[i];
        } else if ((std.mem.eql(u8, a, "--username") or std.mem.eql(u8, a, "-u")) and i + 1 < args.len) {
            i += 1;
            username = args[i];
        } else if ((std.mem.eql(u8, a, "--password") or std.mem.eql(u8, a, "-p")) and i + 1 < args.len) {
            i += 1;
            password = args[i];
        } else if (std.mem.eql(u8, a, "--skip-secondary")) {
            skip_secondary = true;
        } else if (std.mem.eql(u8, a, "--wait")) {
            wait = true;
        } else if (std.mem.eql(u8, a, "--timeout") and i + 1 < args.len) {
            i += 1;
            timeout_sec = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, a, "--json")) {
            raw_json = true;
        } else {
            c_api.printErr(alloc, "Unknown login option: {s}\n", .{a});
            std.process.exit(2);
        }
    }

    var body_buf: std.ArrayList(u8) = .empty;
    defer body_buf.deinit(alloc);
    try body_buf.appendSlice(alloc, "{");
    if (server.len > 0) {
        try body_buf.appendSlice(alloc, "\"server\":");
        try state_mod.appendJsonString(&body_buf, alloc, server);
        try body_buf.appendSlice(alloc, ",");
    }
    try body_buf.appendSlice(alloc, "\"username\":");
    try state_mod.appendJsonString(&body_buf, alloc, username);
    try body_buf.appendSlice(alloc, ",\"password\":");
    try state_mod.appendJsonString(&body_buf, alloc, password);
    try body_buf.appendSlice(alloc, ",\"skip_secondary\":");
    try body_buf.appendSlice(alloc, if (skip_secondary) "true}" else "false}");

    var resp = try cli_client.request(alloc, api_url, "POST", "/api/login", body_buf.items, token);
    defer resp.deinit(alloc);
    if (resp.status >= 400) {
        c_api.printErr(alloc, "HTTP {d}: {s}\n", .{ resp.status, resp.body });
        std.process.exit(1);
    }

    if (!wait) {
        if (raw_json) {
            c_api.printOut(alloc, "{s}\n", .{resp.body});
        } else {
            printReadableStatus(alloc, api_url, resp.body);
        }
        return;
    }

    printReadableStatus(alloc, api_url, resp.body);
    const start_ts = c_api.unixTimestamp();
    while (true) {
        const cur = std.json.parseFromSlice(StatusView, alloc, resp.body, .{ .ignore_unknown_fields = true }) catch break;
        const done = cur.value.connected or std.mem.eql(u8, cur.value.stage, "error");
        cur.deinit();
        if (done) break;
        if (c_api.unixTimestamp() - start_ts >= timeout_sec) {
            c_api.printErr(alloc, "Timed out waiting for login completion ({d}s)\n", .{timeout_sec});
            std.process.exit(1);
        }
        c_api.sleepMs(1500);
        const next_resp = try cli_client.request(alloc, api_url, "GET", "/api/status", null, token);
        resp.deinit(alloc);
        resp = next_resp;
    }
    printReadableStatus(alloc, api_url, resp.body);
}

fn cmdLogout(alloc: std.mem.Allocator, env: *const EnvLookup, args: []const []const u8) !void {
    const ctl = parseControlArgs(env, args);
    var resp = try cli_client.request(alloc, ctl.api_url, "POST", "/api/logout", "{}", ctl.token);
    defer resp.deinit(alloc);
    if (resp.status >= 400) {
        c_api.printErr(alloc, "HTTP {d}: {s}\n", .{ resp.status, resp.body });
        std.process.exit(1);
    }
    printReadableStatus(alloc, ctl.api_url, resp.body);
}

fn cmdSms(alloc: std.mem.Allocator, env: *const EnvLookup, args: []const []const u8) !void {
    var api_url = envOr(env, "ATRUST_API", "http://127.0.0.1:8080");
    var token = envOrNull(env, "ATRUST_WEB_TOKEN");
    var send_only = false;
    var code: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--api") and i + 1 < args.len) {
            i += 1;
            api_url = args[i];
        } else if (std.mem.eql(u8, a, "--token") and i + 1 < args.len) {
            i += 1;
            token = args[i];
        } else if (std.mem.eql(u8, a, "--send")) {
            send_only = true;
        } else if (std.mem.eql(u8, a, "--code") and i + 1 < args.len) {
            i += 1;
            code = args[i];
        } else if (!std.mem.startsWith(u8, a, "-")) {
            code = a;
        } else {
            c_api.printErr(alloc, "Unknown sms option: {s}\n", .{a});
            std.process.exit(2);
        }
    }

    if (send_only or code == null) {
        var resp = try cli_client.request(alloc, api_url, "POST", "/api/sms/send", "{}", token);
        defer resp.deinit(alloc);
        if (resp.status >= 400) {
            c_api.printErr(alloc, "HTTP {d}: {s}\n", .{ resp.status, resp.body });
            std.process.exit(1);
        }
        printReadableStatus(alloc, api_url, resp.body);
        return;
    }

    var body_buf: std.ArrayList(u8) = .empty;
    defer body_buf.deinit(alloc);
    try body_buf.appendSlice(alloc, "{\"code\":");
    try state_mod.appendJsonString(&body_buf, alloc, code.?);
    try body_buf.appendSlice(alloc, "}");

    var resp = try cli_client.request(alloc, api_url, "POST", "/api/sms/verify", body_buf.items, token);
    defer resp.deinit(alloc);
    if (resp.status >= 400) {
        c_api.printErr(alloc, "HTTP {d}: {s}\n", .{ resp.status, resp.body });
        std.process.exit(1);
    }
    printReadableStatus(alloc, api_url, resp.body);
}

fn cmdCaptcha(alloc: std.mem.Allocator, env: *const EnvLookup, args: []const []const u8) !void {
    var api_url = envOr(env, "ATRUST_API", "http://127.0.0.1:8080");
    var token = envOrNull(env, "ATRUST_WEB_TOKEN");
    var fetch_only = false;
    var code: ?[]const u8 = null;
    var out_path: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--api") and i + 1 < args.len) {
            i += 1;
            api_url = args[i];
        } else if (std.mem.eql(u8, a, "--token") and i + 1 < args.len) {
            i += 1;
            token = args[i];
        } else if (std.mem.eql(u8, a, "--fetch")) {
            fetch_only = true;
        } else if (std.mem.eql(u8, a, "--out") and i + 1 < args.len) {
            i += 1;
            out_path = args[i];
        } else if (std.mem.eql(u8, a, "--code") and i + 1 < args.len) {
            i += 1;
            code = args[i];
        } else if (!std.mem.startsWith(u8, a, "-")) {
            code = a;
        } else {
            c_api.printErr(alloc, "Unknown captcha option: {s}\n", .{a});
            std.process.exit(2);
        }
    }

    if (fetch_only or code == null) {
        var resp = try cli_client.request(alloc, api_url, "POST", "/api/captcha/fetch", "{}", token);
        defer resp.deinit(alloc);
        if (resp.status >= 400) {
            c_api.printErr(alloc, "HTTP {d}: {s}\n", .{ resp.status, resp.body });
            std.process.exit(1);
        }
        if (out_path) |path| {
            const parsed = std.json.parseFromSlice(StatusView, alloc, resp.body, .{ .ignore_unknown_fields = true }) catch {
                c_api.printErr(alloc, "Invalid JSON from /api/captcha/fetch\n", .{});
                std.process.exit(1);
            };
            defer parsed.deinit();
            const b64 = parsed.value.captcha_b64;
            if (b64.len == 0) {
                c_api.printErr(alloc, "No captcha image returned: {s}\n", .{parsed.value.message});
                std.process.exit(1);
            }
            const dec_len = std.base64.standard.Decoder.calcSizeForSlice(b64) catch {
                c_api.printErr(alloc, "Invalid base64 captcha image data\n", .{});
                std.process.exit(1);
            };
            const raw_img = try alloc.alloc(u8, dec_len);
            defer alloc.free(raw_img);
            std.base64.standard.Decoder.decode(raw_img, b64) catch {
                c_api.printErr(alloc, "Failed to decode base64 captcha image data\n", .{});
                std.process.exit(1);
            };
            try c_api.writeFileAll(alloc, path, raw_img);
            c_api.printOut(alloc, "Saved captcha ({s}, {d} bytes) -> {s}\n", .{
                parsed.value.captcha_mime,
                raw_img.len,
                path,
            });
            return;
        }
        printReadableStatus(alloc, api_url, resp.body);
        return;
    }

    var body_buf: std.ArrayList(u8) = .empty;
    defer body_buf.deinit(alloc);
    try body_buf.appendSlice(alloc, "{\"code\":");
    try state_mod.appendJsonString(&body_buf, alloc, code.?);
    try body_buf.appendSlice(alloc, "}");

    var resp = try cli_client.request(alloc, api_url, "POST", "/api/captcha/verify", body_buf.items, token);
    defer resp.deinit(alloc);
    if (resp.status >= 400) {
        c_api.printErr(alloc, "HTTP {d}: {s}\n", .{ resp.status, resp.body });
        std.process.exit(1);
    }
    printReadableStatus(alloc, api_url, resp.body);
}

fn cmdCodeVerify(
    alloc: std.mem.Allocator,
    env: *const EnvLookup,
    args: []const []const u8,
    endpoint: []const u8,
    field_name: []const u8,
) !void {
    var api_url = envOr(env, "ATRUST_API", "http://127.0.0.1:8080");
    var token = envOrNull(env, "ATRUST_WEB_TOKEN");
    var code: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--api") and i + 1 < args.len) {
            i += 1;
            api_url = args[i];
        } else if (std.mem.eql(u8, a, "--token") and i + 1 < args.len) {
            i += 1;
            token = args[i];
        } else if ((std.mem.eql(u8, a, "--code") or std.mem.eql(u8, a, "--token-code")) and i + 1 < args.len) {
            i += 1;
            code = args[i];
        } else if (!std.mem.startsWith(u8, a, "-")) {
            code = a;
        } else {
            c_api.printErr(alloc, "Unknown option: {s}\n", .{a});
            std.process.exit(2);
        }
    }

    const val = code orelse {
        c_api.printErr(alloc, "Missing verification token/code argument\n", .{});
        std.process.exit(2);
    };

    var body_buf: std.ArrayList(u8) = .empty;
    defer body_buf.deinit(alloc);
    try body_buf.appendSlice(alloc, "{\"");
    try body_buf.appendSlice(alloc, field_name);
    try body_buf.appendSlice(alloc, "\":");
    try state_mod.appendJsonString(&body_buf, alloc, val);
    try body_buf.appendSlice(alloc, "}");

    var resp = try cli_client.request(alloc, api_url, "POST", endpoint, body_buf.items, token);
    defer resp.deinit(alloc);
    if (resp.status >= 400) {
        c_api.printErr(alloc, "HTTP {d}: {s}\n", .{ resp.status, resp.body });
        std.process.exit(1);
    }
    printReadableStatus(alloc, api_url, resp.body);
}

fn cmdEnv(alloc: std.mem.Allocator, env: *const EnvLookup, args: []const []const u8) !void {
    const ctl = parseControlArgs(env, args);
    var resp = try cli_client.request(alloc, ctl.api_url, "GET", "/api/status", null, ctl.token);
    defer resp.deinit(alloc);
    if (resp.status >= 400) {
        c_api.printErr(alloc, "HTTP {d}: {s}\n", .{ resp.status, resp.body });
        std.process.exit(1);
    }
    const parsed = std.json.parseFromSlice(StatusView, alloc, resp.body, .{ .ignore_unknown_fields = true }) catch {
        c_api.printErr(alloc, "Invalid status JSON\n", .{});
        std.process.exit(1);
    };
    defer parsed.deinit();

    c_api.printOut(
        alloc,
        "export ALL_PROXY=socks5h://{s}\n" ++
            "export HTTP_PROXY=http://{s}\n" ++
            "export HTTPS_PROXY=http://{s}\n",
        .{ parsed.value.socks5_proxy, parsed.value.http_proxy, parsed.value.http_proxy },
    );
}

fn printReadableStatus(alloc: std.mem.Allocator, api_url: []const u8, json_body: []const u8) void {
    const parsed = std.json.parseFromSlice(StatusView, alloc, json_body, .{ .ignore_unknown_fields = true }) catch {
        c_api.printOut(alloc, "{s}\n", .{json_body});
        return;
    };
    defer parsed.deinit();
    const s = parsed.value;
    c_api.printOut(
        alloc,
        "backend={s} stage={s} connected={} proxy_ready={} msg=\"{s}\"\n",
        .{ s.backend, s.stage, s.connected, s.proxy_ready, s.message },
    );
    if (!s.connected and (std.mem.startsWith(u8, s.stage, "need_"))) {
        c_api.printOut(alloc, "Open Web UI to complete verification: {s}/\n", .{api_url});
    }
    if (s.connected) {
        c_api.printOut(
            alloc,
            "Proxies ready: socks5h://{s} | http://{s}\n",
            .{ s.socks5_proxy, s.http_proxy },
        );
    }
}

fn printHelp() void {
    c_api.writeOut(
        \\atrust-cli — aTrust / EasyConnect / QAX / OpenVPN headless CLI + Web UI + SOCKS5/HTTP proxy (Zig)
        \\
        \\Usage:
        \\  atrust-cli serve [options]       Start daemon (Web UI + SOCKS5 + HTTP proxy)
        \\  atrust-cli status [--json]       Query daemon & tunnel status
        \\  atrust-cli login [options]       Trigger login (--wait polls until connected)
        \\  atrust-cli logout                Logout current session
        \\  atrust-cli sms [--send | <code>] Request or submit SMS verification code
        \\  atrust-cli totp <6-digit-code>   Submit TOTP code
        \\  atrust-cli radius <token>        Submit Radius token
        \\  atrust-cli captcha [--fetch [--out <path>] | <code>] Fetch or submit graphic captcha
        \\  atrust-cli env                   Print proxy export commands
        \\  atrust-cli sdk-check [--backend ...] [--core-port ...] [--ecagent-port ...] [--qax-control-port ...]
        \\
        \\Serve options:
        \\  --backend <atrust|easyconnect|qax|openvpn> VPN backend (default atrust, or ATRUST_BACKEND)
        \\  --server <url>                   Portal URL (or ATRUST_SERVER)
        \\  --username <user>                Auto-login username (or ATRUST_USERNAME)
        \\  --password <pass>                Auto-login password (or ATRUST_PASSWORD)
        \\  --web-listen <ip> --web-port <p> Web UI bind (default 127.0.0.1:8080)
        \\  --socks-listen <ip> --socks-port <p> SOCKS5 bind (default 127.0.0.1:1080)
        \\  --http-proxy-listen <ip> --http-proxy-port <p> HTTP bind (default 127.0.0.1:8118)
        \\  --core-port <port>               aTrustCore HTTPS port (atrust backend, default 54630)
        \\  --ecagent-port <port>            ECAgent HTTPS port (easyconnect backend, default 54530)
        \\  --qax-control-port <port>        vpncore HTTP control port (qax backend, default 36000)
        \\  --qax-proxy-port <port>          vpncore HTTP local port (qax backend, 0=auto-discover)
        \\  --qax-auth-id <n>                QAX SA auth_id (default 1)
        \\  --qax-auth-sub-id <n>            QAX SA auth_sub_id (default 1)
        \\  --qax-auth-sub-type <n>          QAX SA auth_sub_type (default 0)
        \\  --openvpn-config <path>          OpenVPN client profile (or OPENVPN_CONFIG)
        \\  --openvpn-bin <path>             OpenVPN executable (or OPENVPN_BIN)
        \\  --openvpn-management-socket <path>  OpenVPN management Unix socket
        \\  --mock-sdk                       Run in mock mode (safe for local testing)
        \\  --web-token <secret>             Protect /api/* with X-Auth-Token / Bearer
        \\  --novnc-url <url>                Optional noVNC URL shown on need_human
        \\  --keepalive-target <host:port>   Periodic TCP probe target over tunnel
        \\  --keepalive-interval <sec>       TCP probe interval in seconds (default 60, min 10)
        \\  --auto-reconnect                 Auto-reconnect with backoff (halts on 2FA/lockout)
        \\  --notify-webhook <url>           POST JSON alerts on disconnect/2FA/reconnect
        \\  --state-dir <dir>                Persist trust cookies (or ATRUST_STATE_DIR)
        \\
    );
}

test "EnvLookup parses .env lines and preserves process env precedence" {
    const alloc = std.testing.allocator;
    var penv = std.process.Environ.Map.init(alloc);
    defer penv.deinit();
    try penv.put("ATRUST_BACKEND", "atrust");
    try penv.put("ATRUST_EMPTY", "");
    try penv.put("HOME", "/home/alice");

    const content =
        "# comment\n" ++
        "  \n" ++
        "ATRUST_BACKEND=easyconnect\n" ++
        "export ATRUST_SERVER=\"https://vpn.example.com\"\r\n" ++
        "ATRUST_USERNAME='alice'\n" ++
        "ATRUST_PASSWORD=\n" ++
        "ATRUST_EMPTY=from_dotenv\n";

    var lookup = try EnvLookup.initFromSlice(alloc, &penv, content);
    defer lookup.deinit(alloc);

    try std.testing.expectEqualStrings("atrust", lookup.get("ATRUST_BACKEND").?);
    try std.testing.expectEqualStrings("https://vpn.example.com", lookup.get("ATRUST_SERVER").?);
    try std.testing.expectEqualStrings("alice", lookup.get("ATRUST_USERNAME").?);
    try std.testing.expectEqualStrings("", lookup.get("ATRUST_PASSWORD").?);
    try std.testing.expectEqualStrings("from_dotenv", lookup.get("ATRUST_EMPTY").?);
    try std.testing.expect(envOrNull(&lookup, "ATRUST_PASSWORD") == null);
    try std.testing.expect(lookup.get("MISSING_KEY") == null);

    const default_state = (try defaultAtrustStateDir(alloc, &lookup)).?;
    defer alloc.free(default_state);
    try std.testing.expectEqualStrings("/home/alice/.local/state/atrust-cli", default_state);
}

test {
    _ = @import("common/types.zig");
    _ = @import("common/rsa.zig");
    _ = @import("common/tls_http.zig");
    _ = @import("common/state.zig");
    _ = @import("common/proxy.zig");
    _ = @import("common/web.zig");
    _ = @import("common/cli_client.zig");
    _ = @import("atrust/portal.zig");
    _ = @import("atrust/client.zig");
    _ = @import("easyconnect/client.zig");
    _ = @import("qax/client.zig");
    _ = @import("openvpn/client.zig");
    _ = @import("backend.zig");
}
