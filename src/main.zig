const std = @import("std");
const c_api = @import("c_api.zig");
const sdk_mod = @import("sdk.zig");
const ec_mod = @import("easyconnect.zig");
const backend_mod = @import("backend.zig");
const state_mod = @import("state.zig");
const proxy_mod = @import("proxy.zig");
const web_mod = @import("web.zig");
const cli_client = @import("cli_client.zig");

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

    const cmd = args[1];
    const rest = args[2..];

    if (std.mem.eql(u8, cmd, "help") or std.mem.eql(u8, cmd, "--help") or std.mem.eql(u8, cmd, "-h")) {
        printHelp();
        return;
    } else if (std.mem.eql(u8, cmd, "sdk-check")) {
        try cmdSdkCheck(alloc, init.environ_map, rest);
    } else if (std.mem.eql(u8, cmd, "serve")) {
        try cmdServe(alloc, init.environ_map, rest);
    } else if (std.mem.eql(u8, cmd, "status")) {
        try cmdStatus(alloc, init.environ_map, rest);
    } else if (std.mem.eql(u8, cmd, "login")) {
        try cmdLogin(alloc, init.environ_map, rest);
    } else if (std.mem.eql(u8, cmd, "logout")) {
        try cmdLogout(alloc, init.environ_map, rest);
    } else if (std.mem.eql(u8, cmd, "sms")) {
        try cmdSms(alloc, init.environ_map, rest);
    } else if (std.mem.eql(u8, cmd, "totp")) {
        try cmdCodeVerify(alloc, init.environ_map, rest, "/api/totp/verify", "token");
    } else if (std.mem.eql(u8, cmd, "radius")) {
        try cmdCodeVerify(alloc, init.environ_map, rest, "/api/radius/verify", "token");
    } else if (std.mem.eql(u8, cmd, "captcha")) {
        try cmdCaptcha(alloc, init.environ_map, rest);
    } else if (std.mem.eql(u8, cmd, "env")) {
        try cmdEnv(alloc, init.environ_map, rest);
    } else {
        c_api.printErr(alloc, "Unknown command: {s}\n\n", .{cmd});
        printHelp();
        std.process.exit(2);
    }
}

fn envOr(env: *const std.process.Environ.Map, key: []const u8, fallback: []const u8) []const u8 {
    return env.get(key) orelse fallback;
}

fn envOrNull(env: *const std.process.Environ.Map, key: []const u8) ?[]const u8 {
    const val = env.get(key) orelse return null;
    return if (val.len > 0) val else null;
}

fn parseBackendKindEnv(env: *const std.process.Environ.Map) backend_mod.BackendKind {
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

fn cmdSdkCheck(alloc: std.mem.Allocator, env: *const std.process.Environ.Map, args: []const []const u8) !void {
    var backend_kind = parseBackendKindEnv(env);
    var sdk_path = envOr(env, "ATRUST_SDK_PATH", sdk_mod.DEFAULT_SDK_PATH);
    var ecagent_port = std.fmt.parseInt(u16, envOr(env, "ECAGENT_PORT", "54530"), 10) catch ec_mod.DEFAULT_ECAGENT_PORT;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--backend") and i + 1 < args.len) {
            i += 1;
            backend_kind = backend_mod.BackendKind.fromName(args[i]) orelse {
                c_api.printErr(alloc, "Unknown backend: {s} (expected atrust or easyconnect)\n", .{args[i]});
                std.process.exit(2);
            };
        } else if (std.mem.eql(u8, args[i], "--sdk") and i + 1 < args.len) {
            i += 1;
            sdk_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--ecagent-port") and i + 1 < args.len) {
            i += 1;
            ecagent_port = try std.fmt.parseInt(u16, args[i], 10);
        } else {
            c_api.printErr(alloc, "Unknown option: {s}\n", .{args[i]});
            std.process.exit(2);
        }
    }

    const msg = switch (backend_kind) {
        .atrust => sdk_mod.sdkCheck(alloc, sdk_path) catch |err| {
            c_api.printErr(alloc, "sdk-check failed for {s}: {s}\n", .{ sdk_path, @errorName(err) });
            std.process.exit(1);
        },
        .easyconnect => ec_mod.check(alloc, ecagent_port) catch |err| {
            c_api.printErr(alloc, "sdk-check failed for easyconnect: {s}\n", .{@errorName(err)});
            std.process.exit(1);
        },
    };
    defer alloc.free(msg);
    c_api.printOut(alloc, "{s}\n", .{msg});
}

fn cmdServe(alloc: std.mem.Allocator, env: *const std.process.Environ.Map, args: []const []const u8) !void {
    var cfg: state_mod.Config = .{
        .backend = parseBackendKindEnv(env),
        .server = envOr(env, "ATRUST_SERVER", ""),
        .web_listen = envOr(env, "ATRUST_WEB_LISTEN", "127.0.0.1"),
        .web_port = std.fmt.parseInt(u16, envOr(env, "ATRUST_WEB_PORT", "8080"), 10) catch 8080,
        .socks_listen = envOr(env, "ATRUST_SOCKS_LISTEN", "127.0.0.1"),
        .socks_port = std.fmt.parseInt(u16, envOr(env, "ATRUST_SOCKS_PORT", "1080"), 10) catch 1080,
        .http_proxy_listen = envOr(env, "ATRUST_HTTP_PROXY_LISTEN", "127.0.0.1"),
        .http_proxy_port = std.fmt.parseInt(u16, envOr(env, "ATRUST_HTTP_PROXY_PORT", "8118"), 10) catch 8118,
        .sdk_path = envOr(env, "ATRUST_SDK_PATH", sdk_mod.DEFAULT_SDK_PATH),
        .ecagent_port = std.fmt.parseInt(u16, envOr(env, "ECAGENT_PORT", "54530"), 10) catch ec_mod.DEFAULT_ECAGENT_PORT,
        .mock_sdk = std.mem.eql(u8, envOr(env, "ATRUST_MOCK_SDK", "0"), "1"),
        .allow_proxy_without_vpn = std.mem.eql(u8, envOr(env, "ATRUST_ALLOW_PROXY_WITHOUT_VPN", "0"), "1"),
        .web_token = envOrNull(env, "ATRUST_WEB_TOKEN"),
        .novnc_url = envOrNull(env, "ATRUST_NOVNC_URL"),
        .auto_username = envOrNull(env, "ATRUST_USERNAME"),
        .auto_password = envOrNull(env, "ATRUST_PASSWORD"),
    };

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--backend") and i + 1 < args.len) {
            i += 1;
            cfg.backend = backend_mod.BackendKind.fromName(args[i]) orelse {
                c_api.printErr(alloc, "Unknown backend: {s} (expected atrust or easyconnect)\n", .{args[i]});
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
        } else if (std.mem.eql(u8, a, "--sdk") and i + 1 < args.len) {
            i += 1;
            cfg.sdk_path = args[i];
        } else if (std.mem.eql(u8, a, "--ecagent-port") and i + 1 < args.len) {
            i += 1;
            cfg.ecagent_port = try std.fmt.parseInt(u16, args[i], 10);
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
        } else {
            c_api.printErr(alloc, "Unknown serve option: {s}\n", .{a});
            std.process.exit(2);
        }
    }

    var state = try state_mod.AppState.init(alloc, cfg);
    defer state.deinit();

    const proxy_srv = try proxy_mod.ProxyServer.start(
        alloc,
        &state,
        cfg.socks_listen,
        cfg.socks_port,
        cfg.http_proxy_listen,
        cfg.http_proxy_port,
    );
    defer {
        proxy_srv.stop();
        alloc.destroy(proxy_srv);
    }

    const web_srv = try web_mod.WebServer.start(alloc, &state, cfg.web_listen, cfg.web_port);
    defer {
        web_srv.stop();
        alloc.destroy(web_srv);
    }

    c_api.installSignalHandler(c_api.c.SIG.INT, handleSignal);
    c_api.installSignalHandler(c_api.c.SIG.TERM, handleSignal);

    const backend_detail = if (cfg.mock_sdk)
        "MOCK (--mock-sdk)"
    else if (cfg.backend == .easyconnect)
        "ECAgent HTTPS"
    else
        cfg.sdk_path;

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
    }

    while (!stop_requested.load(.acquire)) {
        c_api.sleepMs(2000);
        state.refreshStatus();
    }
    c_api.printOut(alloc, "shutting down atrust-cli daemon\n", .{});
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
};

fn parseControlArgs(
    env: *const std.process.Environ.Map,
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

fn cmdStatus(alloc: std.mem.Allocator, env: *const std.process.Environ.Map, args: []const []const u8) !void {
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

fn cmdLogin(alloc: std.mem.Allocator, env: *const std.process.Environ.Map, args: []const []const u8) !void {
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

fn cmdLogout(alloc: std.mem.Allocator, env: *const std.process.Environ.Map, args: []const []const u8) !void {
    const ctl = parseControlArgs(env, args);
    var resp = try cli_client.request(alloc, ctl.api_url, "POST", "/api/logout", "{}", ctl.token);
    defer resp.deinit(alloc);
    if (resp.status >= 400) {
        c_api.printErr(alloc, "HTTP {d}: {s}\n", .{ resp.status, resp.body });
        std.process.exit(1);
    }
    printReadableStatus(alloc, ctl.api_url, resp.body);
}

fn cmdSms(alloc: std.mem.Allocator, env: *const std.process.Environ.Map, args: []const []const u8) !void {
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

fn cmdCaptcha(alloc: std.mem.Allocator, env: *const std.process.Environ.Map, args: []const []const u8) !void {
    var api_url = envOr(env, "ATRUST_API", "http://127.0.0.1:8080");
    var token = envOrNull(env, "ATRUST_WEB_TOKEN");
    var fetch_only = false;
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
        } else if (std.mem.eql(u8, a, "--fetch")) {
            fetch_only = true;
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
    env: *const std.process.Environ.Map,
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

fn cmdEnv(alloc: std.mem.Allocator, env: *const std.process.Environ.Map, args: []const []const u8) !void {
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
        \\atrust-cli — Sangfor aTrust / EasyConnect headless CLI + Web UI + SOCKS5/HTTP proxy (Zig)
        \\
        \\Usage:
        \\  atrust-cli serve [options]       Start daemon (Web UI + SOCKS5 + HTTP proxy)
        \\  atrust-cli status [--json]       Query daemon & tunnel status
        \\  atrust-cli login [options]       Trigger login (--wait polls until connected)
        \\  atrust-cli logout                Logout current session
        \\  atrust-cli sms [--send | <code>] Request or submit SMS verification code
        \\  atrust-cli totp <6-digit-code>   Submit TOTP code
        \\  atrust-cli radius <token>        Submit Radius token
        \\  atrust-cli captcha [--fetch | <code>] Fetch or submit graphic captcha
        \\  atrust-cli env                   Print proxy export commands
        \\  atrust-cli sdk-check [--backend ...] [--sdk ...] [--ecagent-port ...]
        \\
        \\Serve options:
        \\  --backend <atrust|easyconnect>   VPN backend (default atrust, or ATRUST_BACKEND)
        \\  --server <url>                   Portal URL (or ATRUST_SERVER)
        \\  --username <user>                Auto-login username (or ATRUST_USERNAME)
        \\  --password <pass>                Auto-login password (or ATRUST_PASSWORD)
        \\  --web-listen <ip> --web-port <p> Web UI bind (default 127.0.0.1:8080)
        \\  --socks-listen <ip> --socks-port <p> SOCKS5 bind (default 127.0.0.1:1080)
        \\  --http-proxy-listen <ip> --http-proxy-port <p> HTTP bind (default 127.0.0.1:8118)
        \\  --sdk <path>                     Path to libaTrustSDK.so (atrust backend)
        \\  --ecagent-port <port>            ECAgent HTTPS port (easyconnect backend, default 54530)
        \\  --mock-sdk                       Run in mock mode (safe for local testing)
        \\  --web-token <secret>             Protect /api/* with X-Auth-Token / Bearer
        \\  --novnc-url <url>                Optional noVNC URL shown on need_human
        \\
    );
}

test {
    _ = @import("sdk.zig");
    _ = @import("tls_http.zig");
    _ = @import("easyconnect.zig");
    _ = @import("backend.zig");
    _ = @import("state.zig");
    _ = @import("proxy.zig");
    _ = @import("cli_client.zig");
}
