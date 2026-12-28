const std = @import("std");
const c_api = @import("../common/c_api.zig");
const types = @import("../common/types.zig");
const tls_http = @import("../common/tls_http.zig");

pub const DEFAULT_CONTROL_PORT: u16 = 36000;
pub const DEFAULT_PROXY_INFO_PATH = "/tmp/sp_proxy_info";
pub const DEFAULT_VPNCORE_LOG_PATH = "/var/log/vpncore.log";
const DEFAULT_INFO_PLIST_PATH = "/etc/vpn_client/Info.plist";

const QAX_AES_KEY: [32]u8 = blk: {
    var k: [32]u8 = @splat(0);
    @memcpy(k[0..16], "secwordkey256bit");
    break :blk k;
};
const QAX_PACKAGE_NAME = "com.legendsec.vpnclient.linux_amd64";
const QAX_CLIENT_VERSION = "1.2.1.463";

pub const Options = struct {
    control_port: u16 = DEFAULT_CONTROL_PORT,
    proxy_port: u16 = 0,
    auth_id: u32 = 1,
    auth_sub_id: u32 = 1,
    auth_sub_type: u32 = 0,
};

pub fn encryptPassword(allocator: std.mem.Allocator, plain: []const u8) ![]u8 {
    const padded_len = ((plain.len / 16) + 1) * 16;
    const padded = try allocator.alloc(u8, padded_len);
    defer {
        @memset(padded, 0);
        allocator.free(padded);
    }
    @memset(padded, 0);
    if (plain.len > 0) {
        @memcpy(padded[0..plain.len], plain);
    }

    const cipher = try allocator.alloc(u8, padded_len);
    defer {
        @memset(cipher, 0);
        allocator.free(cipher);
    }

    const ctx = std.crypto.core.aes.Aes256.initEnc(QAX_AES_KEY);
    var offset: usize = 0;
    while (offset < padded_len) : (offset += 16) {
        var in_block: [16]u8 = undefined;
        var out_block: [16]u8 = undefined;
        @memcpy(&in_block, padded[offset .. offset + 16]);
        ctx.encrypt(&out_block, &in_block);
        @memcpy(cipher[offset .. offset + 16], &out_block);
    }

    const b64_len = std.base64.standard.Encoder.calcSize(padded_len);
    const out = try allocator.alloc(u8, b64_len);
    _ = std.base64.standard.Encoder.encode(out, cipher);
    return out;
}

fn parseTrailingDigitsAsPort(slice: []const u8) ?u16 {
    var i: usize = 0;
    while (i < slice.len and (slice[i] == ' ' or slice[i] == '\t')) : (i += 1) {}
    const start = i;
    while (i < slice.len and slice[i] >= '0' and slice[i] <= '9') : (i += 1) {}
    if (i == start) return null;
    const port = std.fmt.parseInt(u16, slice[start..i], 10) catch return null;
    return if (port > 0) port else null;
}

pub fn parseProxyPortFromLog(content: []const u8) ?u16 {
    const marker1 = "sp_proxy_port is ";
    const marker2 = "Listening tcpv4 succeeded: 127.0.0.1:";

    var best_pos: ?usize = null;
    var best_port: ?u16 = null;

    if (std.mem.lastIndexOf(u8, content, marker1)) |idx| {
        if (parseTrailingDigitsAsPort(content[idx + marker1.len ..])) |p| {
            best_pos = idx;
            best_port = p;
        }
    }
    if (std.mem.lastIndexOf(u8, content, marker2)) |idx| {
        if (parseTrailingDigitsAsPort(content[idx + marker2.len ..])) |p| {
            if (best_pos == null or idx > best_pos.?) {
                best_pos = idx;
                best_port = p;
            }
        }
    }
    return best_port;
}

fn isTcpPortOpen(port: u16) bool {
    if (port == 0) return false;
    const fd = c_api.connectTcp("127.0.0.1", port, 500) catch return false;
    c_api.closeFd(fd);
    return true;
}

fn readDigitsOnlyPort(allocator: std.mem.Allocator, path: []const u8) ?u16 {
    const raw = c_api.readFileAlloc(allocator, path, 1024) catch return null;
    defer allocator.free(raw);

    var digits: [16]u8 = undefined;
    var n: usize = 0;
    for (raw) |ch| {
        if (ch >= '0' and ch <= '9') {
            if (n >= digits.len) return null;
            digits[n] = ch;
            n += 1;
        }
    }
    if (n == 0) return null;
    const port = std.fmt.parseInt(u16, digits[0..n], 10) catch return null;
    return if (port > 0) port else null;
}

fn discoverProxyPort(allocator: std.mem.Allocator) !u16 {
    if (readDigitsOnlyPort(allocator, DEFAULT_PROXY_INFO_PATH)) |port| {
        if (isTcpPortOpen(port)) return port;
    }

    if (c_api.readFileTailAlloc(allocator, DEFAULT_VPNCORE_LOG_PATH, 128 * 1024)) |tail| {
        defer allocator.free(tail);
        if (parseProxyPortFromLog(tail)) |port| {
            if (isTcpPortOpen(port)) return port;
        }
    } else |_| {}

    return error.QaxProxyPortNotFound;
}

fn formatMacAddress(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len < 11) return error.InvalidMac;
    const out = try allocator.alloc(u8, trimmed.len);
    for (trimmed, 0..) |ch, idx| {
        out[idx] = if (ch == ':') '-' else std.ascii.toUpper(ch);
    }
    return out;
}

fn isNonVirtualInterface(name: []const u8) bool {
    if (name.len == 0) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..") or std.mem.eql(u8, name, "lo")) return false;
    if (std.mem.startsWith(u8, name, "sts") or
        std.mem.startsWith(u8, name, "tun") or
        std.mem.startsWith(u8, name, "utun"))
    {
        return false;
    }
    return true;
}

fn readMacAddress(allocator: std.mem.Allocator) ![]u8 {
    if (c_api.readFileAlloc(allocator, "/sys/class/net/eth0/address", 128)) |raw| {
        defer allocator.free(raw);
        if (formatMacAddress(allocator, raw)) |mac| {
            if (!std.mem.eql(u8, mac, "00-00-00-00-00-00")) return mac;
            allocator.free(mac);
        } else |_| {}
    } else |_| {}

    if (c_api.c.opendir("/sys/class/net")) |dir| {
        defer _ = c_api.c.closedir(dir);
        while (c_api.c.readdir(dir)) |entry| {
            const name_z: [*:0]const u8 = @ptrCast(&entry.name);
            const ifname = std.mem.span(name_z);
            if (!isNonVirtualInterface(ifname)) continue;

            const path = std.fmt.allocPrint(allocator, "/sys/class/net/{s}/address", .{ifname}) catch continue;
            defer allocator.free(path);
            const raw = c_api.readFileAlloc(allocator, path, 128) catch continue;
            defer allocator.free(raw);
            if (formatMacAddress(allocator, raw)) |mac| {
                if (!std.mem.eql(u8, mac, "00-00-00-00-00-00")) return mac;
                allocator.free(mac);
            } else |_| {}
        }
    }

    return try allocator.dupe(u8, "00-00-00-00-00-00");
}

fn readTrimmedProcFile(allocator: std.mem.Allocator, path: []const u8, fallback: []const u8) ![]u8 {
    const raw = c_api.readFileAlloc(allocator, path, 512) catch {
        return try allocator.dupe(u8, fallback);
    };
    defer allocator.free(raw);
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return try allocator.dupe(u8, fallback);
    return try allocator.dupe(u8, trimmed);
}

fn jsonObjectField(val: ?std.json.Value, key: []const u8) ?std.json.Value {
    const v = val orelse return null;
    return switch (v) {
        .object => |obj| obj.get(key),
        else => null,
    };
}

fn jsonValueAsString(val: ?std.json.Value) ?[]const u8 {
    const v = val orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn jsonValueAsInt(val: ?std.json.Value) ?i64 {
    const v = val orelse return null;
    return switch (v) {
        .integer => |n| n,
        .float => |f| @intFromFloat(f),
        .string => |s| std.fmt.parseInt(i64, std.mem.trim(u8, s, " \t"), 10) catch null,
        else => null,
    };
}

fn appendJsonString(out: *std.ArrayList(u8), allocator: std.mem.Allocator, s: []const u8) !void {
    try out.append(allocator, '"');
    for (s) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            else => if (ch < 0x20) {
                const esc = try std.fmt.allocPrint(allocator, "\\u{x:0>4}", .{ch});
                defer allocator.free(esc);
                try out.appendSlice(allocator, esc);
            } else {
                try out.append(allocator, ch);
            },
        }
    }
    try out.append(allocator, '"');
}

pub const SacAuthParsed = struct {
    ticket: ?[]u8 = null,
    errcode: i64 = -1,
    error_message: ?[]u8 = null,

    pub fn deinit(self: *SacAuthParsed, allocator: std.mem.Allocator) void {
        if (self.ticket) |s| {
            @memset(s, 0);
            allocator.free(s);
        }
        if (self.error_message) |s| allocator.free(s);
    }
};

pub fn parseSacAuthResponse(allocator: std.mem.Allocator, body: []const u8) !SacAuthParsed {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{ .ignore_unknown_fields = true }) catch {
        return .{
            .errcode = -1,
            .error_message = try allocator.dupe(u8, "invalid JSON from sac_auth"),
        };
    };
    defer parsed.deinit();

    const root = parsed.value;
    const data_obj = jsonObjectField(root, "data");
    const extra_obj = jsonObjectField(root, "extra");
    const result_obj = jsonObjectField(root, "result");

    const errcode = jsonValueAsInt(jsonObjectField(root, "errcode")) orelse
        jsonValueAsInt(jsonObjectField(root, "_errcode")) orelse
        jsonValueAsInt(jsonObjectField(data_obj, "errcode")) orelse
        jsonValueAsInt(jsonObjectField(result_obj, "errcode")) orelse
        jsonValueAsInt(jsonObjectField(root, "code")) orelse
        -1;

    const ticket_raw = jsonValueAsString(jsonObjectField(root, "ticket")) orelse
        jsonValueAsString(jsonObjectField(data_obj, "ticket")) orelse
        jsonValueAsString(jsonObjectField(extra_obj, "ticket")) orelse
        jsonValueAsString(jsonObjectField(result_obj, "ticket"));

    const msg_raw = jsonValueAsString(jsonObjectField(root, "errmsg")) orelse
        jsonValueAsString(jsonObjectField(root, "message")) orelse
        jsonValueAsString(jsonObjectField(root, "msg")) orelse
        jsonValueAsString(jsonObjectField(data_obj, "errmsg")) orelse
        jsonValueAsString(jsonObjectField(data_obj, "message"));

    var res: SacAuthParsed = .{ .errcode = errcode };
    errdefer res.deinit(allocator);
    if (ticket_raw) |t| {
        if (t.len > 0) res.ticket = try allocator.dupe(u8, t);
    }
    if (msg_raw) |m| {
        if (m.len > 0) res.error_message = try allocator.dupe(u8, m);
    }
    return res;
}

pub const VpnServiceResult = struct {
    code: i64 = -1,
    message: ?[]u8 = null,

    pub fn deinit(self: *VpnServiceResult, allocator: std.mem.Allocator) void {
        if (self.message) |m| allocator.free(m);
    }
};

pub fn parseVpnServiceCode(allocator: std.mem.Allocator, body: []const u8) !VpnServiceResult {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{ .ignore_unknown_fields = true }) catch {
        return .{
            .code = -1,
            .message = try allocator.dupe(u8, "invalid JSON from vpnservice"),
        };
    };
    defer parsed.deinit();

    const root = parsed.value;
    const res_obj = jsonObjectField(root, "result");
    const err_obj = jsonObjectField(root, "error");

    const code = jsonValueAsInt(jsonObjectField(root, "code")) orelse
        jsonValueAsInt(jsonObjectField(res_obj, "code")) orelse
        jsonValueAsInt(jsonObjectField(err_obj, "code")) orelse
        -1;

    const msg_raw = jsonValueAsString(jsonObjectField(err_obj, "message")) orelse
        jsonValueAsString(jsonObjectField(res_obj, "message")) orelse
        jsonValueAsString(jsonObjectField(root, "message")) orelse
        jsonValueAsString(jsonObjectField(root, "errmsg"));

    return .{
        .code = code,
        .message = if (msg_raw) |m| if (m.len > 0) try allocator.dupe(u8, m) else null else null,
    };
}

pub const WhoamiParsed = struct {
    snapshot: types.StatusSnapshot,
    nc_tunnel: []u8,
    utun_ip: []u8,

    pub fn deinit(self: *WhoamiParsed, allocator: std.mem.Allocator) void {
        allocator.free(self.nc_tunnel);
        allocator.free(self.utun_ip);
    }
};

pub fn parseWhoamiSnapshot(allocator: std.mem.Allocator, body: []const u8) !WhoamiParsed {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{ .ignore_unknown_fields = true }) catch {
        return .{
            .snapshot = .{
                .sdk_code = -1,
                .user_status = 0,
                .tunnel_status = 0,
                .connected = false,
            },
            .nc_tunnel = try allocator.dupe(u8, "invalid"),
            .utun_ip = try allocator.dupe(u8, ""),
        };
    };
    defer parsed.deinit();

    const root = parsed.value;
    const errcode = jsonValueAsInt(jsonObjectField(root, "errcode")) orelse
        jsonValueAsInt(jsonObjectField(root, "_errcode"));
    const nc_tunnel_raw = jsonValueAsString(jsonObjectField(root, "nc_tunnel")) orelse "unknown";
    const utun_ip_raw = jsonValueAsString(jsonObjectField(root, "utun_ip")) orelse "";

    const ec_val = errcode orelse -1;
    const is_connected = (ec_val == 0) and std.ascii.eqlIgnoreCase(nc_tunnel_raw, "connected");
    const is_connecting = (ec_val == 0) and std.ascii.eqlIgnoreCase(nc_tunnel_raw, "connecting");
    const tunnel_status: i32 = if (is_connected) 2 else if (is_connecting) 1 else 0;
    const user_status: i32 = if (ec_val == 0 and tunnel_status > 0) 2 else 0;

    return .{
        .snapshot = .{
            .sdk_code = if (errcode != null) 0 else -1,
            .user_status = user_status,
            .tunnel_status = tunnel_status,
            .connected = is_connected,
        },
        .nc_tunnel = try allocator.dupe(u8, nc_tunnel_raw),
        .utun_ip = try allocator.dupe(u8, utun_ip_raw),
    };
}

fn parseServerHostPort(allocator: std.mem.Allocator, raw_server: []const u8) !struct { host: []u8, port: u16 } {
    const trimmed = std.mem.trim(u8, raw_server, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidServerUrl;
    const with_scheme = if (std.mem.startsWith(u8, trimmed, "http://") or std.mem.startsWith(u8, trimmed, "https://"))
        try allocator.dupe(u8, trimmed)
    else
        try std.fmt.allocPrint(allocator, "https://{s}", .{trimmed});
    defer allocator.free(with_scheme);

    const parsed = try tls_http.parseUrl(with_scheme);
    return .{
        .host = try allocator.dupe(u8, parsed.host),
        .port = parsed.port,
    };
}

fn plistValueForKey(content: []const u8, key: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (std.mem.startsWith(u8, line, key)) {
            const rest = std.mem.trim(u8, line[key.len..], " \t");
            if (rest.len > 1 and rest[0] == ':') {
                return std.mem.trim(u8, rest[1..], " \t");
            }
        }
    }
    return null;
}

const QaxReal = struct {
    tls: tls_http.TlsLib,
    opts: Options,
    detected_proxy_port: ?u16 = null,
    vpn_host: ?[]u8 = null,
    vpn_port: u16 = 443,
    username: ?[]u8 = null,
    ticket: ?[]u8 = null,

    fn init(opts: Options) !QaxReal {
        return .{
            .tls = try tls_http.TlsLib.open(),
            .opts = .{
                .control_port = if (opts.control_port > 0) opts.control_port else DEFAULT_CONTROL_PORT,
                .proxy_port = opts.proxy_port,
                .auth_id = opts.auth_id,
                .auth_sub_id = opts.auth_sub_id,
                .auth_sub_type = opts.auth_sub_type,
            },
        };
    }

    fn deinit(self: *QaxReal, allocator: std.mem.Allocator) void {
        if (self.vpn_host) |s| allocator.free(s);
        if (self.username) |s| allocator.free(s);
        if (self.ticket) |s| {
            @memset(s, 0);
            allocator.free(s);
        }
        self.tls.deinit();
    }

    fn setStr(allocator: std.mem.Allocator, slot: *?[]u8, val: []const u8, sensitive: bool) !void {
        const copy = try allocator.dupe(u8, val);
        if (slot.*) |old| {
            if (sensitive) @memset(old, 0);
            allocator.free(old);
        }
        slot.* = copy;
    }

    fn resolveProxyPort(self: *QaxReal, allocator: std.mem.Allocator) !u16 {
        if (self.opts.proxy_port > 0) return self.opts.proxy_port;
        if (self.detected_proxy_port) |p| return p;
        const p = try discoverProxyPort(allocator);
        self.detected_proxy_port = p;
        return p;
    }

    fn localHttp(
        self: *QaxReal,
        allocator: std.mem.Allocator,
        port: u16,
        method: []const u8,
        path_and_query: []const u8,
        body: ?[]const u8,
        timeout_ms: i32,
    ) !tls_http.HttpResponse {
        const url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}{s}", .{ port, path_and_query });
        defer allocator.free(url);
        return try tls_http.request(allocator, &self.tls, .{
            .method = method,
            .url = url,
            .body = body,
            .content_type = "application/x-www-form-urlencoded",
            .timeout_ms = timeout_ms,
        });
    }

    fn proxyHttp(
        self: *QaxReal,
        allocator: std.mem.Allocator,
        method: []const u8,
        path_and_query: []const u8,
        body: ?[]const u8,
        timeout_ms: i32,
    ) !tls_http.HttpResponse {
        const port = try self.resolveProxyPort(allocator);
        return self.localHttp(allocator, port, method, path_and_query, body, timeout_ms) catch |err| {
            if (self.opts.proxy_port == 0 and self.detected_proxy_port != null) {
                self.detected_proxy_port = null;
                const retry_port = self.resolveProxyPort(allocator) catch return err;
                return try self.localHttp(allocator, retry_port, method, path_and_query, body, timeout_ms);
            }
            return err;
        };
    }

    fn queryStatus(self: *QaxReal, allocator: std.mem.Allocator) !types.StatusSnapshot {
        var resp = try self.proxyHttp(
            allocator,
            "POST",
            "/_inner/control/session_get_whoami",
            "{\"session_info\":\"1\"}",
            5_000,
        );
        defer resp.deinit(allocator);

        var parsed = try parseWhoamiSnapshot(allocator, resp.body);
        defer parsed.deinit(allocator);
        return parsed.snapshot;
    }

    fn loginByPwd(
        self: *QaxReal,
        allocator: std.mem.Allocator,
        server: []const u8,
        username: []const u8,
        password: []const u8,
    ) !types.LoginResult {
        if (username.len == 0 or password.len == 0) {
            return .{
                .rc = 10001,
                .next_auth = .password,
                .error_message = try allocator.dupe(u8, "username or password empty"),
            };
        }

        const hp = parseServerHostPort(allocator, server) catch {
            return .{
                .rc = -2,
                .next_auth = .unsupported,
                .error_message = try allocator.dupe(u8, "invalid server address"),
            };
        };
        defer allocator.free(hp.host);

        const pass_enc = try encryptPassword(allocator, password);
        defer {
            @memset(pass_enc, 0);
            allocator.free(pass_enc);
        }

        const mac = try readMacAddress(allocator);
        defer allocator.free(mac);
        const hostname = try readTrimmedProcFile(allocator, "/proc/sys/kernel/hostname", "linux");
        defer allocator.free(hostname);
        const osver = try readTrimmedProcFile(allocator, "/proc/sys/kernel/osrelease", "5.15");
        defer allocator.free(osver);

        // 1) Fetch portal configuration.
        var portal_body: std.ArrayList(u8) = .empty;
        defer portal_body.deinit(allocator);
        try portal_body.appendSlice(allocator, "{\"vpn_host\":");
        try appendJsonString(&portal_body, allocator, hp.host);
        const portal_tail = try std.fmt.allocPrint(
            allocator,
            ",\"vpn_port\":{d},\"vpn_timeout_conn\":60,\"vpn_timeout_data\":30,\"package_name\":\"{s}\",\"client_version\":\"{s}\"}}",
            .{ hp.port, QAX_PACKAGE_NAME, QAX_CLIENT_VERSION },
        );
        defer allocator.free(portal_tail);
        try portal_body.appendSlice(allocator, portal_tail);

        {
            var r1 = try self.proxyHttp(allocator, "POST", "/_inner/message/sac_get_portal", portal_body.items, 30_000);
            r1.deinit(allocator);
        }

        // 2) Authenticate via sac_auth to obtain ticket.
        var auth_body: std.ArrayList(u8) = .empty;
        defer {
            @memset(auth_body.items, 0);
            auth_body.deinit(allocator);
        }
        const auth_prefix = try std.fmt.allocPrint(
            allocator,
            "{{\"auth_id\":{d},\"auth_sub_id\":{d},\"auth_sub_type\":{d},\"auth_sub_uname\":\"\",\"auth_cert_base64\":",
            .{ self.opts.auth_id, self.opts.auth_sub_id, self.opts.auth_sub_type },
        );
        defer allocator.free(auth_prefix);
        try auth_body.appendSlice(allocator, auth_prefix);
        try appendJsonString(&auth_body, allocator, username);
        try auth_body.appendSlice(allocator, ",\"auth_cert_type\":\"RSA\",\"emark\":\"\",\"password\":");
        try appendJsonString(&auth_body, allocator, pass_enc);
        try auth_body.appendSlice(allocator, ",\"qrcode_flag\":0,\"qrcode_token\":\"\",\"ticket\":\"\",\"username\":");
        try appendJsonString(&auth_body, allocator, username);
        try auth_body.appendSlice(allocator, ",\"verify_code\":");
        try appendJsonString(&auth_body, allocator, pass_enc);
        try auth_body.appendSlice(allocator, ",\"vpn_host\":");
        try appendJsonString(&auth_body, allocator, hp.host);
        const port_and_dev = try std.fmt.allocPrint(
            allocator,
            ",\"vpn_port\":\"{d}\",\"device_info\":{{\"antivirus\":1,\"devid\":\"\",\"imei\":\"\",\"manufacturer\":\"\",\"model\":\"x86_64\",\"name\":",
            .{hp.port},
        );
        defer allocator.free(port_and_dev);
        try auth_body.appendSlice(allocator, port_and_dev);
        try appendJsonString(&auth_body, allocator, hostname);
        try auth_body.appendSlice(allocator, ",\"os\":\"Linux\",\"os_version\":");
        try appendJsonString(&auth_body, allocator, osver);
        try auth_body.appendSlice(allocator, ",\"package_name\":\"");
        try auth_body.appendSlice(allocator, QAX_PACKAGE_NAME);
        try auth_body.appendSlice(allocator, "\",\"product\":\"\",\"rooted\":0,\"serial\":\"\",\"wifi_address\":[");
        try appendJsonString(&auth_body, allocator, mac);
        try auth_body.appendSlice(allocator, "]}}");

        var r2 = try self.proxyHttp(allocator, "POST", "/_inner/message/sac_auth", auth_body.items, 30_000);
        defer r2.deinit(allocator);

        var sac_res = try parseSacAuthResponse(allocator, r2.body);
        defer sac_res.deinit(allocator);

        const ticket = sac_res.ticket orelse {
            const rc: i32 = if (sac_res.errcode != 0) @intCast(std.math.clamp(sac_res.errcode, -99999999, 99999999)) else -1;
            const err_msg = if (sac_res.error_message) |m|
                try allocator.dupe(u8, m)
            else
                try std.fmt.allocPrint(allocator, "sac_auth failed (errcode={d})", .{sac_res.errcode});
            return .{
                .rc = rc,
                .next_auth = .password,
                .error_message = err_msg,
            };
        };

        // 3) Bind host MAC with ticket via sac_get_userdata.
        var ud_body: std.ArrayList(u8) = .empty;
        defer ud_body.deinit(allocator);
        try ud_body.appendSlice(allocator, "{\"hostbinds\":[");
        try appendJsonString(&ud_body, allocator, mac);
        try ud_body.appendSlice(allocator, "],\"vpn_host\":");
        try appendJsonString(&ud_body, allocator, hp.host);
        const ud_mid = try std.fmt.allocPrint(allocator, ",\"vpn_port\":{d},\"ticket\":", .{hp.port});
        defer allocator.free(ud_mid);
        try ud_body.appendSlice(allocator, ud_mid);
        try appendJsonString(&ud_body, allocator, ticket);
        try ud_body.appendSlice(allocator, ",\"username\":");
        try appendJsonString(&ud_body, allocator, username);
        try ud_body.appendSlice(allocator, "}");

        {
            var r3 = try self.proxyHttp(allocator, "POST", "/_inner/message/sac_get_userdata", ud_body.items, 30_000);
            r3.deinit(allocator);
        }

        // 4) Trigger tunnel setup via control port (/ _inner/vpnservice?method=login).
        // Pass base64 '+' and '=' literally without URL-encoding; vpncore expects raw query values.
        const login_path = try std.fmt.allocPrint(
            allocator,
            "/_inner/vpnservice?method=login&host={s}&port={d}&auth={d}&user={s}&pass={s}&ticket={s}",
            .{ hp.host, hp.port, self.opts.auth_id, username, pass_enc, ticket },
        );
        defer {
            @memset(login_path, 0);
            allocator.free(login_path);
        }

        var r4 = try self.localHttp(allocator, self.opts.control_port, "POST", login_path, null, 60_000);
        defer r4.deinit(allocator);

        var svc_res = try parseVpnServiceCode(allocator, r4.body);
        defer svc_res.deinit(allocator);
        if (svc_res.code != 0) {
            const msg = if (svc_res.message) |m|
                try allocator.dupe(u8, m)
            else
                try std.fmt.allocPrint(allocator, "vpnservice login failed (code={d})", .{svc_res.code});
            return .{
                .rc = @intCast(std.math.clamp(svc_res.code, -99999999, 99999999)),
                .next_auth = .password,
                .error_message = msg,
            };
        }

        try setStr(allocator, &self.vpn_host, hp.host, false);
        self.vpn_port = hp.port;
        try setStr(allocator, &self.username, username, false);
        try setStr(allocator, &self.ticket, ticket, true);

        // 5) Wait for nc_tunnel == "connected" so the fail-closed proxy does not open early.
        var attempt: usize = 0;
        while (attempt < 30) : (attempt += 1) {
            if (self.queryStatus(allocator)) |snap| {
                if (snap.connected) {
                    return .{
                        .rc = 0,
                        .next_auth = .ok,
                        .ticket_or_data = try allocator.dupe(u8, ticket),
                    };
                }
            } else |_| {}
            c_api.sleepMs(500);
        }

        return .{
            .rc = -4,
            .next_auth = .unsupported,
            .error_message = try allocator.dupe(u8, "vpncore tunnel did not become connected in time"),
        };
    }

    fn logout(self: *QaxReal, allocator: std.mem.Allocator) i32 {
        if (self.localHttp(allocator, self.opts.control_port, "POST", "/_inner/vpnservice?method=logout", null, 10_000)) |*r| {
            var resp = r.*;
            resp.deinit(allocator);
        } else |_| {}

        if (self.ticket != null and self.vpn_host != null and self.username != null) {
            var body: std.ArrayList(u8) = .empty;
            defer body.deinit(allocator);
            const built: bool = blk: {
                body.appendSlice(allocator, "{\"vpn_host\":") catch break :blk false;
                appendJsonString(&body, allocator, self.vpn_host.?) catch break :blk false;
                const mid = std.fmt.allocPrint(allocator, ",\"vpn_port\":{d},\"ticket\":", .{self.vpn_port}) catch break :blk false;
                defer allocator.free(mid);
                body.appendSlice(allocator, mid) catch break :blk false;
                appendJsonString(&body, allocator, self.ticket.?) catch break :blk false;
                body.appendSlice(allocator, ",\"username\":") catch break :blk false;
                appendJsonString(&body, allocator, self.username.?) catch break :blk false;
                body.appendSlice(allocator, "}") catch break :blk false;
                break :blk true;
            };
            if (built) {
                if (self.proxyHttp(allocator, "POST", "/_inner/message/sac_logout", body.items, 10_000)) |*r| {
                    var resp = r.*;
                    resp.deinit(allocator);
                } else |_| {}
            }
        }

        if (self.ticket) |t| {
            @memset(t, 0);
            allocator.free(t);
            self.ticket = null;
        }
        return 0;
    }
};

const MockScenario = enum {
    direct,
    sms,
    captcha_then_sms,
    totp,
    radius,
    unsupported,
};

const QaxMock = struct {
    connected: bool = false,
    user_status: i32 = 0,
    tunnel_status: i32 = 0,
    scenario: MockScenario = .direct,
    captcha_solved: bool = false,
    captcha_seq: u32 = 1,

    fn detectScenario(username: []const u8) MockScenario {
        if (std.mem.indexOf(u8, username, "captcha") != null) return .captcha_then_sms;
        if (std.mem.indexOf(u8, username, "sms") != null) return .sms;
        if (std.mem.indexOf(u8, username, "totp") != null) return .totp;
        if (std.mem.indexOf(u8, username, "radius") != null) return .radius;
        if (std.mem.indexOf(u8, username, "human") != null or
            std.mem.indexOf(u8, username, "sso") != null or
            std.mem.indexOf(u8, username, "qr") != null) return .unsupported;
        return .direct;
    }

    fn deinit(_: *QaxMock, _: std.mem.Allocator) void {}
};

pub const Qax = union(enum) {
    real: QaxReal,
    mock: QaxMock,

    pub fn initReal(opts: Options) !Qax {
        return .{ .real = try QaxReal.init(opts) };
    }

    pub fn initMock() Qax {
        return .{ .mock = .{} };
    }

    pub fn deinit(self: *Qax, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .real => |*r| r.deinit(allocator),
            .mock => |*m| m.deinit(allocator),
        }
    }

    pub fn isMock(self: *const Qax) bool {
        return self.* == .mock;
    }

    pub fn version(self: *const Qax, allocator: std.mem.Allocator) ![]u8 {
        switch (self.*) {
            .mock => return try allocator.dupe(u8, "mock-qax-vpncore"),
            .real => {
                if (c_api.readFileAlloc(allocator, DEFAULT_INFO_PLIST_PATH, 4096)) |raw| {
                    defer allocator.free(raw);
                    if (plistValueForKey(raw, "CFBundleShortVersionString")) |short_v| {
                        if (plistValueForKey(raw, "CFBundleVersion")) |build_v| {
                            return try std.fmt.allocPrint(allocator, "vpncore-{s}.{s}", .{ short_v, build_v });
                        }
                        return try std.fmt.allocPrint(allocator, "vpncore-{s}", .{short_v});
                    }
                } else |_| {}
                return try allocator.dupe(u8, "vpncore-http");
            },
        }
    }

    pub fn queryStatus(self: *Qax, allocator: std.mem.Allocator, _: []const u8) !types.StatusSnapshot {
        return switch (self.*) {
            .real => |*r| try r.queryStatus(allocator),
            .mock => |*m| .{
                .sdk_code = 0,
                .user_status = m.user_status,
                .tunnel_status = m.tunnel_status,
                .connected = m.connected,
            },
        };
    }

    pub fn keepalive(_: *Qax, _: std.mem.Allocator) !bool {
        // vpncore runs sac_heartbeat internally and AppState.tick polls queryStatus.
        return true;
    }

    pub fn loginByPwd(
        self: *Qax,
        allocator: std.mem.Allocator,
        server: []const u8,
        username: []const u8,
        password: []const u8,
        _: bool,
    ) !types.LoginResult {
        switch (self.*) {
            .real => |*r| return try r.loginByPwd(allocator, server, username, password),
            .mock => |*m| {
                if (server.len == 0) {
                    return .{
                        .rc = -2,
                        .next_auth = .unsupported,
                        .error_message = try allocator.dupe(u8, "invalid server address"),
                    };
                }
                if (username.len == 0 or password.len == 0) {
                    return .{
                        .rc = 10001,
                        .next_auth = .password,
                        .error_message = try allocator.dupe(u8, "username or password empty"),
                    };
                }
                if (std.mem.eql(u8, password, "bad")) {
                    return .{
                        .rc = 20004,
                        .next_auth = .password,
                        .error_message = try allocator.dupe(u8, "invalid username or password"),
                    };
                }

                m.scenario = QaxMock.detectScenario(username);
                m.connected = false;
                m.user_status = 1;
                m.tunnel_status = 0;

                if (m.scenario == .captcha_then_sms and !m.captcha_solved) {
                    return .{
                        .rc = 75500000,
                        .next_auth = .captcha,
                        .error_message = try allocator.dupe(u8, "captcha required before password login"),
                    };
                }

                return switch (m.scenario) {
                    .direct => blk: {
                        m.connected = true;
                        m.user_status = 2;
                        m.tunnel_status = 2;
                        break :blk .{
                            .rc = 0,
                            .next_auth = .ok,
                            .ticket_or_data = try allocator.dupe(u8, "mock-qax-ticket-ok"),
                        };
                    },
                    .sms, .captcha_then_sms => .{
                        .rc = 0,
                        .next_auth = .sms,
                        .phone_hint = try allocator.dupe(u8, "138****8899"),
                        .error_message = try allocator.dupe(u8, "SMS verification required"),
                    },
                    .totp => .{
                        .rc = 0,
                        .next_auth = .totp,
                        .error_message = try allocator.dupe(u8, "6-digit TOTP code required"),
                    },
                    .radius => .{
                        .rc = 0,
                        .next_auth = .radius,
                        .error_message = try allocator.dupe(u8, "Radius token required"),
                    },
                    .unsupported => .{
                        .rc = 0,
                        .next_auth = .unsupported,
                        .error_message = try allocator.dupe(u8, "Interactive Web/SSO/QR verification required"),
                    },
                };
            },
        }
    }

    pub fn fetchSms(self: *Qax, allocator: std.mem.Allocator) !types.SmsFetchResult {
        switch (self.*) {
            .real => return .{
                .rc = -1,
                .error_message = try allocator.dupe(u8, "SMS secondary auth is not yet supported on qax real backend"),
            },
            .mock => return .{
                .rc = 0,
                .countdown = 60,
                .phone_hint = try allocator.dupe(u8, "138****8899 (mock code: 123456)"),
            },
        }
    }

    pub fn loginBySms(self: *Qax, allocator: std.mem.Allocator, code: []const u8) !types.LoginResult {
        switch (self.*) {
            .real => return .{
                .rc = -1,
                .next_auth = .unsupported,
                .error_message = try allocator.dupe(u8, "SMS secondary auth is not yet supported on qax real backend"),
            },
            .mock => |*m| {
                if (!std.mem.eql(u8, code, "123456")) {
                    return .{
                        .rc = 10001,
                        .next_auth = .sms,
                        .phone_hint = try allocator.dupe(u8, "138****8899"),
                        .error_message = try allocator.dupe(u8, "invalid SMS code (mock expects 123456)"),
                    };
                }
                m.connected = true;
                m.user_status = 2;
                m.tunnel_status = 2;
                return .{
                    .rc = 0,
                    .next_auth = .ok,
                    .ticket_or_data = try allocator.dupe(u8, "mock-qax-sms-ok"),
                };
            },
        }
    }

    pub fn loginByTotp(self: *Qax, allocator: std.mem.Allocator, token: []const u8) !types.LoginResult {
        switch (self.*) {
            .real => return .{
                .rc = -1,
                .next_auth = .unsupported,
                .error_message = try allocator.dupe(u8, "TOTP secondary auth is not yet supported on qax real backend"),
            },
            .mock => |*m| {
                if (!std.mem.eql(u8, token, "654321")) {
                    return .{
                        .rc = 10001,
                        .next_auth = .totp,
                        .error_message = try allocator.dupe(u8, "invalid TOTP token (mock expects 654321)"),
                    };
                }
                m.connected = true;
                m.user_status = 2;
                m.tunnel_status = 2;
                return .{
                    .rc = 0,
                    .next_auth = .ok,
                    .ticket_or_data = try allocator.dupe(u8, "mock-qax-totp-ok"),
                };
            },
        }
    }

    pub fn loginByRadius(self: *Qax, allocator: std.mem.Allocator, token: []const u8) !types.LoginResult {
        switch (self.*) {
            .real => return .{
                .rc = -1,
                .next_auth = .unsupported,
                .error_message = try allocator.dupe(u8, "Radius secondary auth is not yet supported on qax real backend"),
            },
            .mock => |*m| {
                if (!std.mem.eql(u8, token, "999999")) {
                    return .{
                        .rc = 10001,
                        .next_auth = .radius,
                        .error_message = try allocator.dupe(u8, "invalid Radius token (mock expects 999999)"),
                    };
                }
                m.connected = true;
                m.user_status = 2;
                m.tunnel_status = 2;
                return .{
                    .rc = 0,
                    .next_auth = .ok,
                    .ticket_or_data = try allocator.dupe(u8, "mock-qax-radius-ok"),
                };
            },
        }
    }

    pub fn fetchCaptcha(self: *Qax, allocator: std.mem.Allocator, _: []const u8) !types.CaptchaFetchResult {
        switch (self.*) {
            .real => return .{
                .rc = -1,
                .mime = try allocator.dupe(u8, ""),
                .image_data = try allocator.dupe(u8, ""),
                .error_message = try allocator.dupe(u8, "graphic captcha is not yet supported on qax real backend"),
            },
            .mock => |*m| {
                m.captcha_seq += 1;
                const svg =
                    "<svg xmlns='http://www.w3.org/2000/svg' width='140' height='46' viewBox='0 0 140 46'>" ++
                    "<rect width='140' height='46' rx='6' fill='#0f172a'/>" ++
                    "<text x='70' y='31' text-anchor='middle' font-family='monospace' font-size='24' font-weight='bold' letter-spacing='6' fill='#f8fafc'>4829</text>" ++
                    "</svg>";
                const enc_len = std.base64.standard.Encoder.calcSize(svg.len);
                const b64 = try allocator.alloc(u8, enc_len);
                _ = std.base64.standard.Encoder.encode(b64, svg);

                return .{
                    .rc = 0,
                    .mime = try allocator.dupe(u8, "image/svg+xml"),
                    .image_data = b64,
                    .captcha_id = try std.fmt.allocPrint(allocator, "mock-qax-cap-{d}", .{m.captcha_seq}),
                };
            },
        }
    }

    pub fn checkCaptcha(self: *Qax, allocator: std.mem.Allocator, code: []const u8) !types.LoginResult {
        switch (self.*) {
            .real => return .{
                .rc = -1,
                .next_auth = .unsupported,
                .error_message = try allocator.dupe(u8, "graphic captcha is not yet supported on qax real backend"),
            },
            .mock => |*m| {
                if (!std.mem.eql(u8, code, "4829")) {
                    return .{
                        .rc = 10003,
                        .next_auth = .captcha,
                        .error_message = try allocator.dupe(u8, "invalid graphic captcha (mock expects 4829)"),
                    };
                }
                m.captcha_solved = true;
                return .{
                    .rc = 0,
                    .next_auth = .password,
                    .ticket_or_data = try allocator.dupe(u8, "captcha verified"),
                };
            },
        }
    }

    pub fn logout(self: *Qax, allocator: std.mem.Allocator) i32 {
        switch (self.*) {
            .real => |*r| return r.logout(allocator),
            .mock => |*m| {
                m.connected = false;
                m.user_status = 0;
                m.tunnel_status = 0;
                m.captcha_solved = false;
                return 0;
            },
        }
    }
};

pub fn check(allocator: std.mem.Allocator, opts: Options) ![]u8 {
    var real = try QaxReal.init(opts);
    defer real.deinit(allocator);

    var ctrl_resp = try real.localHttp(allocator, real.opts.control_port, "GET", "/", null, 3_000);
    defer ctrl_resp.deinit(allocator);
    if (std.mem.indexOf(u8, ctrl_resp.body, "jsonrpc") == null) {
        return error.QaxControlUnexpectedResponse;
    }

    const proxy_port = try real.resolveProxyPort(allocator);
    var whoami_resp = try real.localHttp(
        allocator,
        proxy_port,
        "POST",
        "/_inner/control/session_get_whoami",
        "{\"session_info\":\"1\"}",
        5_000,
    );
    defer whoami_resp.deinit(allocator);

    var whoami = try parseWhoamiSnapshot(allocator, whoami_resp.body);
    defer whoami.deinit(allocator);

    const utun = if (whoami.utun_ip.len > 0) whoami.utun_ip else "none";
    return try std.fmt.allocPrint(
        allocator,
        "tls=none(local-http) backend=qax vpncore=OK control_port={d} proxy_port={d} tunnel={s} utun_ip={s}",
        .{ real.opts.control_port, proxy_port, whoami.nc_tunnel, utun },
    );
}

test "encryptPassword matches OpenSSL AES-256-ECB vectors" {
    const alloc = std.testing.allocator;

    const e0 = try encryptPassword(alloc, "");
    defer alloc.free(e0);
    try std.testing.expectEqualStrings("AZel05+e1tGxiG5o6/VyvQ==", e0);

    const e1 = try encryptPassword(alloc, "test1234");
    defer alloc.free(e1);
    try std.testing.expectEqualStrings("Qz7ynGCGlQ/tyBL6Pr9wmw==", e1);

    const e2 = try encryptPassword(alloc, "0123456789abcdef");
    defer alloc.free(e2);
    try std.testing.expectEqualStrings("UJTyLIr+jjpWBZmsCOPxTgGXpdOfntbRsYhuaOv1cr0=", e2);
}

test "parseProxyPortFromLog extracts latest port" {
    const log1 =
        "[trace] sp_proxy_port is 41000\n" ++
        "[trace] Listening tcpv4 succeeded: 127.0.0.1:41000\n" ++
        "[trace] sp_proxy_port is 46231\n";
    try std.testing.expectEqual(@as(?u16, 46231), parseProxyPortFromLog(log1));

    const log2 = "[trace] Listening tcpv4 succeeded: 127.0.0.1:39123\n";
    try std.testing.expectEqual(@as(?u16, 39123), parseProxyPortFromLog(log2));

    try std.testing.expect(parseProxyPortFromLog("no port here") == null);
}

test "parseWhoamiSnapshot handles connected, connecting, disconnected, and error" {
    const alloc = std.testing.allocator;

    var w1 = try parseWhoamiSnapshot(alloc, "{\"errcode\":\"0\",\"nc_tunnel\":\"connected\",\"utun_ip\":\"1.1.1.65\"}");
    defer w1.deinit(alloc);
    try std.testing.expectEqual(@as(i32, 0), w1.snapshot.sdk_code);
    try std.testing.expect(w1.snapshot.connected);
    try std.testing.expectEqual(@as(i32, 2), w1.snapshot.tunnel_status);
    try std.testing.expectEqualStrings("1.1.1.65", w1.utun_ip);

    var w2 = try parseWhoamiSnapshot(alloc, "{\"errcode\":0,\"nc_tunnel\":\"connecting\"}");
    defer w2.deinit(alloc);
    try std.testing.expect(!w2.snapshot.connected);
    try std.testing.expectEqual(@as(i32, 1), w2.snapshot.tunnel_status);
    try std.testing.expectEqual(@as(i32, 2), w2.snapshot.user_status);

    var w3 = try parseWhoamiSnapshot(alloc, "{\"errcode\":\"0\",\"nc_tunnel\":\"disconnected\"}");
    defer w3.deinit(alloc);
    try std.testing.expect(!w3.snapshot.connected);
    try std.testing.expectEqual(@as(i32, 0), w3.snapshot.tunnel_status);
    try std.testing.expectEqual(@as(i32, 0), w3.snapshot.user_status);

    var w4 = try parseWhoamiSnapshot(alloc, "{\"errcode\":\"-1\",\"nc_tunnel\":\"connected\"}");
    defer w4.deinit(alloc);
    try std.testing.expect(!w4.snapshot.connected);

    var w5 = try parseWhoamiSnapshot(alloc, "not-json");
    defer w5.deinit(alloc);
    try std.testing.expectEqual(@as(i32, -1), w5.snapshot.sdk_code);
    try std.testing.expect(!w5.snapshot.connected);
}

test "parseSacAuthResponse extracts ticket and error code" {
    const alloc = std.testing.allocator;

    var ok = try parseSacAuthResponse(alloc, "{\"errcode\":\"0\",\"ticket\":\"ABCDEF0123456789\"}");
    defer ok.deinit(alloc);
    try std.testing.expectEqual(@as(i64, 0), ok.errcode);
    try std.testing.expectEqualStrings("ABCDEF0123456789", ok.ticket.?);

    var nested = try parseSacAuthResponse(alloc, "{\"errcode\":0,\"extra\":{\"ticket\":\"1122334455667788\"}}");
    defer nested.deinit(alloc);
    try std.testing.expectEqualStrings("1122334455667788", nested.ticket.?);

    var fail = try parseSacAuthResponse(alloc, "{\"errcode\":\"20004\",\"errmsg\":\"bad credentials\"}");
    defer fail.deinit(alloc);
    try std.testing.expect(fail.ticket == null);
    try std.testing.expectEqual(@as(i64, 20004), fail.errcode);
    try std.testing.expectEqualStrings("bad credentials", fail.error_message.?);
}

test "parseVpnServiceCode handles string and integer code" {
    const alloc = std.testing.allocator;

    var r1 = try parseVpnServiceCode(alloc, "{\"code\":\"0\"}");
    defer r1.deinit(alloc);
    try std.testing.expectEqual(@as(i64, 0), r1.code);

    var r2 = try parseVpnServiceCode(alloc, "{\"result\":{\"code\":0}}");
    defer r2.deinit(alloc);
    try std.testing.expectEqual(@as(i64, 0), r2.code);

    var r3 = try parseVpnServiceCode(alloc, "{\"method\":\"\",\"jsonrpc\":\"2.0\",\"error\":{\"code\":\"-1\",\"message\":\"invalid url\"},\"result\":{}}");
    defer r3.deinit(alloc);
    try std.testing.expectEqual(@as(i64, -1), r3.code);
    try std.testing.expectEqualStrings("invalid url", r3.message.?);
}

test "Qax mock mode full lifecycle" {
    const alloc = std.testing.allocator;
    var q = Qax.initMock();
    defer q.deinit(alloc);

    var bad = try q.loginByPwd(alloc, "https://202.116.234.2:14443", "alice", "bad", false);
    defer bad.deinit(alloc);
    try std.testing.expectEqual(@as(i32, 20004), bad.rc);

    var cap_req = try q.loginByPwd(alloc, "https://202.116.234.2:14443", "alice-captcha", "secret", false);
    defer cap_req.deinit(alloc);
    try std.testing.expectEqual(@as(i32, 75500000), cap_req.rc);
    try std.testing.expectEqual(types.AuthType.captcha, cap_req.next_auth);

    var cap_img = try q.fetchCaptcha(alloc, "https://202.116.234.2:14443");
    defer cap_img.deinit(alloc);
    try std.testing.expectEqual(@as(i32, 0), cap_img.rc);
    try std.testing.expect(cap_img.image_data.len > 0);

    var cap_ok = try q.checkCaptcha(alloc, "4829");
    defer cap_ok.deinit(alloc);
    try std.testing.expectEqual(@as(i32, 0), cap_ok.rc);

    var sms_req = try q.loginByPwd(alloc, "https://202.116.234.2:14443", "alice-captcha", "secret", false);
    defer sms_req.deinit(alloc);
    try std.testing.expectEqual(types.AuthType.sms, sms_req.next_auth);

    var sms_res = try q.fetchSms(alloc);
    defer sms_res.deinit(alloc);
    try std.testing.expectEqual(@as(i32, 0), sms_res.rc);

    var sms_ok = try q.loginBySms(alloc, "123456");
    defer sms_ok.deinit(alloc);
    try std.testing.expectEqual(@as(i32, 0), sms_ok.rc);
    try std.testing.expectEqual(types.AuthType.ok, sms_ok.next_auth);

    const st = try q.queryStatus(alloc, "https://202.116.234.2:14443");
    try std.testing.expect(st.connected);
    try std.testing.expectEqual(@as(i32, 0), q.logout(alloc));

    const st_after = try q.queryStatus(alloc, "https://202.116.234.2:14443");
    try std.testing.expect(!st_after.connected);

    var totp_req = try q.loginByPwd(alloc, "https://202.116.234.2:14443", "alice-totp", "secret", false);
    defer totp_req.deinit(alloc);
    try std.testing.expectEqual(types.AuthType.totp, totp_req.next_auth);

    var totp_ok = try q.loginByTotp(alloc, "654321");
    defer totp_ok.deinit(alloc);
    try std.testing.expectEqual(types.AuthType.ok, totp_ok.next_auth);
    try std.testing.expectEqual(@as(i32, 0), q.logout(alloc));

    var rad_req = try q.loginByPwd(alloc, "https://202.116.234.2:14443", "alice-radius", "secret", false);
    defer rad_req.deinit(alloc);
    try std.testing.expectEqual(types.AuthType.radius, rad_req.next_auth);

    var rad_ok = try q.loginByRadius(alloc, "999999");
    defer rad_ok.deinit(alloc);
    try std.testing.expectEqual(types.AuthType.ok, rad_ok.next_auth);
}
