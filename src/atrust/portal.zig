const std = @import("std");
const c_api = @import("../common/c_api.zig");
const tls_http = @import("../common/tls_http.zig");
const rsa = @import("../common/rsa.zig");
const types = @import("../common/types.zig");

pub const DEFAULT_CORE_PORT: u16 = 54630;
const CORE_PORTS = [_]u16{ 54630, 54641, 54652 };

fn clearStr(allocator: std.mem.Allocator, slot: *?[]u8) void {
    if (slot.*) |s| {
        @memset(s, 0);
        allocator.free(s);
        slot.* = null;
    }
}

fn setStr(allocator: std.mem.Allocator, slot: *?[]u8, val: []const u8) !void {
    const dup = try allocator.dupe(u8, val);
    clearStr(allocator, slot);
    slot.* = dup;
}

fn randomTraceId() [8]u8 {
    var raw: [4]u8 = undefined;
    c_api.fillRandomNonZero(&raw) catch {
        raw = .{ 0xab, 0xcd, 0xef, 0x12 };
    };
    const hex = "0123456789abcdef";
    var out: [8]u8 = undefined;
    for (raw, 0..) |b, idx| {
        out[idx * 2] = hex[b >> 4];
        out[idx * 2 + 1] = hex[b & 0x0f];
    }
    return out;
}

pub fn jsonObjectField(val: ?std.json.Value, key: []const u8) ?std.json.Value {
    const v = val orelse return null;
    return switch (v) {
        .object => |obj| obj.get(key),
        else => null,
    };
}

pub fn jsonValueAsString(val: ?std.json.Value) ?[]const u8 {
    const v = val orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

pub fn jsonValueAsInt(val: ?std.json.Value) ?i64 {
    const v = val orelse return null;
    return switch (v) {
        .integer => |n| n,
        .float => |f| @intFromFloat(f),
        .string => |s| std.fmt.parseInt(i64, s, 10) catch null,
        else => null,
    };
}

pub fn jsonValueAsBool(val: ?std.json.Value) ?bool {
    const v = val orelse return null;
    return switch (v) {
        .bool => |b| b,
        .integer => |n| n != 0,
        .string => |s| if (std.ascii.eqlIgnoreCase(s, "true") or std.mem.eql(u8, s, "1"))
            true
        else if (std.ascii.eqlIgnoreCase(s, "false") or std.mem.eql(u8, s, "0"))
            false
        else
            null,
        else => null,
    };
}

pub fn appendJsonString(out: *std.ArrayList(u8), allocator: std.mem.Allocator, s: []const u8) !void {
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

pub fn appendJsonValue(out: *std.ArrayList(u8), allocator: std.mem.Allocator, val: std.json.Value) !void {
    switch (val) {
        .null => try out.appendSlice(allocator, "null"),
        .bool => |b| try out.appendSlice(allocator, if (b) "true" else "false"),
        .integer => |n| {
            const s = try std.fmt.allocPrint(allocator, "{d}", .{n});
            defer allocator.free(s);
            try out.appendSlice(allocator, s);
        },
        .float => |f| {
            const s = try std.fmt.allocPrint(allocator, "{d}", .{f});
            defer allocator.free(s);
            try out.appendSlice(allocator, s);
        },
        .number_string => |s| try out.appendSlice(allocator, s),
        .string => |s| try appendJsonString(out, allocator, s),
        .array => |arr| {
            try out.append(allocator, '[');
            for (arr.items, 0..) |item, idx| {
                if (idx > 0) try out.append(allocator, ',');
                try appendJsonValue(out, allocator, item);
            }
            try out.append(allocator, ']');
        },
        .object => |obj| {
            try out.append(allocator, '{');
            var it = obj.iterator();
            var first = true;
            while (it.next()) |entry| {
                if (!first) try out.append(allocator, ',');
                first = false;
                try appendJsonString(out, allocator, entry.key_ptr.*);
                try out.append(allocator, ':');
                try appendJsonValue(out, allocator, entry.value_ptr.*);
            }
            try out.append(allocator, '}');
        },
    }
}

pub fn normalizeServerUrl(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    var s = std.mem.trim(u8, raw, " \t\r\n");
    while (s.len > 0 and s[s.len - 1] == '/') {
        s = s[0 .. s.len - 1];
    }
    if (s.len == 0) return error.InvalidUrl;
    if (std.mem.startsWith(u8, s, "https://") or std.mem.startsWith(u8, s, "http://")) {
        return try allocator.dupe(u8, s);
    }
    return try std.fmt.allocPrint(allocator, "https://{s}", .{s});
}

pub fn extractOrigin(allocator: std.mem.Allocator, url: []const u8) ![]u8 {
    const parsed = try tls_http.parseUrl(url);
    const scheme = if (parsed.is_https) "https" else "http";
    const is_default = (parsed.is_https and parsed.port == 443) or (!parsed.is_https and parsed.port == 80);
    const is_v6 = std.mem.indexOfScalar(u8, parsed.host, ':') != null;
    if (is_default) {
        if (is_v6) return try std.fmt.allocPrint(allocator, "{s}://[{s}]", .{ scheme, parsed.host });
        return try std.fmt.allocPrint(allocator, "{s}://{s}", .{ scheme, parsed.host });
    }
    if (is_v6) return try std.fmt.allocPrint(allocator, "{s}://[{s}]:{d}", .{ scheme, parsed.host, parsed.port });
    return try std.fmt.allocPrint(allocator, "{s}://{s}:{d}", .{ scheme, parsed.host, parsed.port });
}

pub fn isPersistentCookieName(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "tid") or
        std.ascii.eqlIgnoreCase(name, "tid.sig") or
        std.ascii.eqlIgnoreCase(name, "lang");
}

pub fn appendClientQueryParams(allocator: std.mem.Allocator, path_and_query: []const u8) ![]u8 {
    if (std.mem.indexOf(u8, path_and_query, "clientType=") != null) {
        return try allocator.dupe(u8, path_and_query);
    }
    const sep: u8 = if (std.mem.indexOfScalar(u8, path_and_query, '?') != null) '&' else '?';
    return try std.fmt.allocPrint(
        allocator,
        "{s}{c}clientType=SDPClient&platform=Linux&lang=zh-CN",
        .{ path_and_query, sep },
    );
}

pub fn formatUsernameWithDomain(
    allocator: std.mem.Allocator,
    username: []const u8,
    default_domain: ?[]const u8,
) ![]u8 {
    if (std.mem.indexOfScalar(u8, username, '@') != null) {
        return try allocator.dupe(u8, username);
    }
    if (default_domain) |dom| {
        if (dom.len > 0) {
            return try std.fmt.allocPrint(allocator, "{s}@{s}", .{ username, dom });
        }
    }
    return try allocator.dupe(u8, username);
}

pub fn isCaptchaFailure(code: i32, msg: []const u8, data_val: ?std.json.Value) bool {
    if (code == 75500000) return true;
    if (jsonValueAsInt(jsonObjectField(data_val, "graphCheckCodeEnable")) == 1) return true;
    if (std.ascii.findIgnoreCase(msg, "checkcode") != null) return true;
    if (std.ascii.findIgnoreCase(msg, "captcha") != null) return true;
    if (std.ascii.findIgnoreCase(msg, "characters has expired") != null) return true;
    if (std.mem.indexOf(u8, msg, "验证码") != null) return true;
    if (std.mem.indexOf(u8, msg, "校验码") != null) return true;
    if (std.mem.indexOf(u8, msg, "图形") != null) return true;
    return false;
}

pub fn detectImageMime(content_type: ?[]const u8, body: []const u8) ?[]const u8 {
    if (body.len >= 3 and body[0] == 0xff and body[1] == 0xd8 and body[2] == 0xff) {
        return "image/jpeg";
    }
    if (body.len >= 8 and std.mem.eql(u8, body[0..8], "\x89PNG\r\n\x1a\n")) {
        return "image/png";
    }
    if (body.len >= 6 and (std.mem.eql(u8, body[0..6], "GIF87a") or std.mem.eql(u8, body[0..6], "GIF89a"))) {
        return "image/gif";
    }
    if (content_type) |ct_raw| {
        const semi = std.mem.indexOfScalar(u8, ct_raw, ';');
        const ct = std.mem.trim(u8, if (semi) |i| ct_raw[0..i] else ct_raw, " \t");
        if (std.ascii.startsWithIgnoreCase(ct, "image/") and body.len > 0) {
            return ct;
        }
    }
    return null;
}

pub const AuthConfigFields = struct {
    pub_key: ?[]u8 = null,
    pub_key_exp: u64 = 65537,
    anti_replay_rand: ?[]u8 = null,
    csrf_token: ?[]u8 = null,
    client_verify_code: ?[]u8 = null,
    guid: ?[]u8 = null,
    default_domain: ?[]u8 = null,
    anti_mitm_json: ?[]u8 = null,
    graph_check_code_enable: bool = false,

    pub fn deinit(self: *AuthConfigFields, allocator: std.mem.Allocator) void {
        clearStr(allocator, &self.pub_key);
        clearStr(allocator, &self.anti_replay_rand);
        clearStr(allocator, &self.csrf_token);
        clearStr(allocator, &self.client_verify_code);
        clearStr(allocator, &self.guid);
        clearStr(allocator, &self.default_domain);
        clearStr(allocator, &self.anti_mitm_json);
    }
};

pub const CoreStatusView = struct {
    code: i32 = 0,
    user_status: i32 = 0,
    tunnel_status: i32 = 0,
    connected: bool = false,
    status_text: ?[]u8 = null,
    tunnel_text: ?[]u8 = null,
    guid: ?[]u8 = null,

    pub fn deinit(self: *CoreStatusView, allocator: std.mem.Allocator) void {
        clearStr(allocator, &self.status_text);
        clearStr(allocator, &self.tunnel_text);
        clearStr(allocator, &self.guid);
    }
};

fn mapCoreUserStatus(status_text: []const u8) i32 {
    if (std.ascii.eqlIgnoreCase(status_text, "online") or
        std.ascii.eqlIgnoreCase(status_text, "login") or
        std.ascii.eqlIgnoreCase(status_text, "reLogin"))
    {
        return 2;
    }
    if (status_text.len == 0 or
        std.ascii.eqlIgnoreCase(status_text, "logout") or
        std.ascii.eqlIgnoreCase(status_text, "offline") or
        std.ascii.eqlIgnoreCase(status_text, "firstLogin"))
    {
        return 0;
    }
    return 1;
}

pub fn parseCoreStatusResponse(allocator: std.mem.Allocator, body: []const u8) !CoreStatusView {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();

    const code_i64 = jsonValueAsInt(jsonObjectField(parsed.value, "code")) orelse -1;
    const outer_data = jsonObjectField(parsed.value, "data");
    const inner_data = jsonObjectField(outer_data, "data") orelse outer_data;

    const status_s = jsonValueAsString(jsonObjectField(outer_data, "status")) orelse "";
    const tunnel_s = jsonValueAsString(jsonObjectField(inner_data, "tunnelStatus")) orelse
        jsonValueAsString(jsonObjectField(outer_data, "tunnelStatus")) orelse "";
    const guid_s = jsonValueAsString(jsonObjectField(inner_data, "sdpcguid")) orelse
        jsonValueAsString(jsonObjectField(inner_data, "guid")) orelse "";

    const connected = std.ascii.eqlIgnoreCase(tunnel_s, "tunnelAvailable");
    const tunnel_status: i32 = if (connected)
        2
    else if (std.ascii.eqlIgnoreCase(tunnel_s, "tunnelPreparing"))
        1
    else
        0;

    var view: CoreStatusView = .{
        .code = @intCast(code_i64),
        .user_status = if (connected) 2 else mapCoreUserStatus(status_s),
        .tunnel_status = tunnel_status,
        .connected = connected,
    };
    errdefer view.deinit(allocator);

    if (status_s.len > 0) view.status_text = try allocator.dupe(u8, status_s);
    if (tunnel_s.len > 0) view.tunnel_text = try allocator.dupe(u8, tunnel_s);
    if (guid_s.len > 0) view.guid = try allocator.dupe(u8, guid_s);
    return view;
}

pub fn parseAuthConfigResponse(allocator: std.mem.Allocator, body: []const u8) !AuthConfigFields {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();

    const code = jsonValueAsInt(jsonObjectField(parsed.value, "code")) orelse -1;
    if (code != 0) return error.AuthConfigFailed;

    const data = jsonObjectField(parsed.value, "data") orelse return error.AuthConfigFailed;
    var out: AuthConfigFields = .{};
    errdefer out.deinit(allocator);

    if (jsonValueAsString(jsonObjectField(data, "pubKey"))) |s| {
        if (s.len > 0) out.pub_key = try allocator.dupe(u8, s);
    }
    if (jsonValueAsInt(jsonObjectField(data, "pubKeyExp"))) |e| {
        if (e > 0) out.pub_key_exp = @intCast(e);
    }
    if (jsonValueAsString(jsonObjectField(data, "antiReplayRand"))) |s| {
        if (s.len > 0) out.anti_replay_rand = try allocator.dupe(u8, s);
    }
    if (jsonValueAsString(jsonObjectField(jsonObjectField(data, "security"), "csrfToken"))) |s| {
        if (s.len > 0) out.csrf_token = try allocator.dupe(u8, s);
    }
    if (jsonValueAsString(jsonObjectField(data, "clientVerifyCode"))) |s| {
        if (s.len > 0) out.client_verify_code = try allocator.dupe(u8, s);
    }
    if (jsonValueAsString(jsonObjectField(data, "guid"))) |s| {
        if (s.len > 0) out.guid = try allocator.dupe(u8, s);
    }
    if (jsonValueAsString(jsonObjectField(data, "defaultDomain"))) |s| {
        if (s.len > 0) out.default_domain = try allocator.dupe(u8, s);
    }
    if (jsonObjectField(data, "antiMITMAttackData")) |mitm| {
        if (mitm == .object) {
            var buf: std.ArrayList(u8) = .empty;
            defer buf.deinit(allocator);
            try appendJsonValue(&buf, allocator, mitm);
            out.anti_mitm_json = try allocator.dupe(u8, buf.items);
        }
    }
    if (jsonValueAsInt(jsonObjectField(data, "graphCheckCodeEnable"))) |v| {
        out.graph_check_code_enable = (v == 1);
    }
    return out;
}

/// Pure-HTTPS aTrust backend speaking to the portal (`/passport/v1/*`) and
/// local `aTrustCore` (`https://127.0.0.1:54630/v1/*`), without loading `libaTrustSDK.so`.
pub const AtrustPortal = struct {
    tls: ?tls_http.TlsLib = null,
    configured_core_port: u16 = DEFAULT_CORE_PORT,
    state_dir: ?[]u8 = null,
    persistent_loaded: bool = false,
    server_url: ?[]u8 = null,
    cookies: std.ArrayList([]u8) = .empty,
    pub_key: ?[]u8 = null,
    pub_key_exp: u64 = 65537,
    anti_replay_rand: ?[]u8 = null,
    csrf_token: ?[]u8 = null,
    client_verify_code: ?[]u8 = null,
    guid: ?[]u8 = null,
    default_domain: ?[]u8 = null,
    anti_mitm_json: ?[]u8 = null,
    pending_captcha: ?[]u8 = null,
    detected_core_port: ?u16 = null,
    graph_check_code_enable: bool = false,
    portal_secondary_active: bool = false,

    pub fn init(allocator: std.mem.Allocator, core_port: u16, state_dir: ?[]const u8) !AtrustPortal {
        const dir_copy = if (state_dir) |d|
            if (d.len > 0) try allocator.dupe(u8, d) else null
        else
            null;
        errdefer if (dir_copy) |d| allocator.free(d);
        return .{
            .tls = try tls_http.TlsLib.open(),
            .configured_core_port = if (core_port > 0) core_port else DEFAULT_CORE_PORT,
            .state_dir = dir_copy,
        };
    }

    pub fn deinit(self: *AtrustPortal, allocator: std.mem.Allocator) void {
        self.resetAuthState(allocator);
        self.clearAllCookies(allocator);
        clearStr(allocator, &self.server_url);
        clearStr(allocator, &self.pub_key);
        clearStr(allocator, &self.client_verify_code);
        clearStr(allocator, &self.guid);
        clearStr(allocator, &self.default_domain);
        clearStr(allocator, &self.state_dir);
        self.cookies.deinit(allocator);
        if (self.tls) |*t| {
            t.deinit();
            self.tls = null;
        }
    }

    pub fn resetAuthState(self: *AtrustPortal, allocator: std.mem.Allocator) void {
        clearStr(allocator, &self.pending_captcha);
        self.portal_secondary_active = false;
        self.graph_check_code_enable = false;
        self.clearSessionCookies(allocator);
        clearStr(allocator, &self.anti_replay_rand);
        clearStr(allocator, &self.csrf_token);
        clearStr(allocator, &self.anti_mitm_json);
    }

    pub fn version(_: *const AtrustPortal, allocator: std.mem.Allocator) ![]u8 {
        return try allocator.dupe(u8, "atrust-core-https");
    }

    fn clearAllCookies(self: *AtrustPortal, allocator: std.mem.Allocator) void {
        for (self.cookies.items) |c_str| {
            @memset(c_str, 0);
            allocator.free(c_str);
        }
        self.cookies.clearRetainingCapacity();
    }

    pub fn clearSessionCookies(self: *AtrustPortal, allocator: std.mem.Allocator) void {
        var idx: usize = 0;
        while (idx < self.cookies.items.len) {
            const c_str = self.cookies.items[idx];
            const eq = std.mem.indexOfScalar(u8, c_str, '=');
            const name = if (eq) |i| std.mem.trim(u8, c_str[0..i], " \t") else "";
            if (name.len > 0 and isPersistentCookieName(name)) {
                idx += 1;
                continue;
            }
            @memset(c_str, 0);
            allocator.free(c_str);
            _ = self.cookies.orderedRemove(idx);
        }
    }

    pub fn mergeCookies(self: *AtrustPortal, allocator: std.mem.Allocator, set_cookies: []const []const u8) !bool {
        var persistent_changed = false;
        for (set_cookies) |pair| {
            const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
            const name = std.mem.trim(u8, pair[0..eq], " \t");
            if (name.len == 0) continue;
            const val = std.mem.trim(u8, pair[eq + 1 ..], " \t");
            const is_persistent = isPersistentCookieName(name);

            var existing_idx: ?usize = null;
            for (self.cookies.items, 0..) |existing, idx| {
                const ex_eq = std.mem.indexOfScalar(u8, existing, '=') orelse continue;
                const ex_name = std.mem.trim(u8, existing[0..ex_eq], " \t");
                if (std.mem.eql(u8, ex_name, name)) {
                    existing_idx = idx;
                    break;
                }
            }

            if (val.len == 0) {
                if (existing_idx) |idx| {
                    const old = self.cookies.orderedRemove(idx);
                    @memset(old, 0);
                    allocator.free(old);
                    if (is_persistent) persistent_changed = true;
                }
                continue;
            }

            if (existing_idx) |idx| {
                if (!std.mem.eql(u8, self.cookies.items[idx], pair)) {
                    const dup = try allocator.dupe(u8, pair);
                    @memset(self.cookies.items[idx], 0);
                    allocator.free(self.cookies.items[idx]);
                    self.cookies.items[idx] = dup;
                    if (is_persistent) persistent_changed = true;
                }
            } else {
                try self.cookies.append(allocator, try allocator.dupe(u8, pair));
                if (is_persistent) persistent_changed = true;
            }
        }
        return persistent_changed;
    }

    fn cookieFilePath(self: *const AtrustPortal, allocator: std.mem.Allocator) !?[]u8 {
        const dir_raw = self.state_dir orelse return null;
        var dir = std.mem.trim(u8, dir_raw, " \t\r\n");
        while (dir.len > 1 and dir[dir.len - 1] == '/') {
            dir = dir[0 .. dir.len - 1];
        }
        if (dir.len == 0) return null;
        return try std.fmt.allocPrint(allocator, "{s}/atrust-cookies.txt", .{dir});
    }

    pub fn loadPersistentCookies(self: *AtrustPortal, allocator: std.mem.Allocator) void {
        const srv = self.server_url orelse return;
        self.persistent_loaded = true;
        const path = (self.cookieFilePath(allocator) catch return) orelse return;
        defer allocator.free(path);

        const raw = c_api.readFileAlloc(allocator, path, 256 * 1024) catch |err| {
            if (err != error.FileNotFound) {
                std.log.err("unable to load aTrust cookies from {s}: {s}", .{ path, @errorName(err) });
            }
            return;
        };
        defer {
            @memset(raw, 0);
            allocator.free(raw);
        }

        var lines = std.mem.splitScalar(u8, raw, '\n');
        while (lines.next()) |raw_line| {
            const line = std.mem.trim(u8, raw_line, " \t\r");
            if (line.len == 0 or line[0] == '#') continue;
            const tab = std.mem.indexOfScalar(u8, line, '\t') orelse continue;
            const line_srv = std.mem.trim(u8, line[0..tab], " \t");
            const pair = std.mem.trim(u8, line[tab + 1 ..], " \t");
            if (!std.mem.eql(u8, line_srv, srv)) continue;

            const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
            const name = std.mem.trim(u8, pair[0..eq], " \t");
            const val = std.mem.trim(u8, pair[eq + 1 ..], " \t");
            if (name.len == 0 or val.len == 0 or !isPersistentCookieName(name)) continue;

            var already_present = false;
            for (self.cookies.items) |existing| {
                const ex_eq = std.mem.indexOfScalar(u8, existing, '=') orelse continue;
                const ex_name = std.mem.trim(u8, existing[0..ex_eq], " \t");
                if (std.mem.eql(u8, ex_name, name)) {
                    already_present = true;
                    break;
                }
            }
            if (!already_present) {
                const dup = allocator.dupe(u8, pair) catch continue;
                self.cookies.append(allocator, dup) catch allocator.free(dup);
            }
        }
    }

    pub fn savePersistentCookies(self: *const AtrustPortal, allocator: std.mem.Allocator) void {
        const srv = self.server_url orelse return;
        if (self.state_dir) |dir_raw| {
            var dir = std.mem.trim(u8, dir_raw, " \t\r\n");
            while (dir.len > 1 and dir[dir.len - 1] == '/') {
                dir = dir[0 .. dir.len - 1];
            }
            if (dir.len == 0) return;
            c_api.ensureDirPath(allocator, dir) catch |err| {
                std.log.err("unable to create aTrust cookie state directory {s}: {s}", .{ dir, @errorName(err) });
                return;
            };
        }
        const path = (self.cookieFilePath(allocator) catch return) orelse return;
        defer allocator.free(path);

        var out: std.ArrayList(u8) = .empty;
        defer {
            @memset(out.items, 0);
            out.deinit(allocator);
        }

        if (c_api.readFileAlloc(allocator, path, 256 * 1024)) |existing_raw| {
            defer {
                @memset(existing_raw, 0);
                allocator.free(existing_raw);
            }
            var lines = std.mem.splitScalar(u8, existing_raw, '\n');
            while (lines.next()) |raw_line| {
                const line = std.mem.trim(u8, raw_line, " \t\r");
                if (line.len == 0 or line[0] == '#') continue;
                const tab = std.mem.indexOfScalar(u8, line, '\t') orelse continue;
                const line_srv = std.mem.trim(u8, line[0..tab], " \t");
                if (std.mem.eql(u8, line_srv, srv)) continue;
                out.appendSlice(allocator, line) catch return;
                out.append(allocator, '\n') catch return;
            }
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => {
                std.log.err("unable to read existing aTrust cookies at {s}: {s}", .{ path, @errorName(err) });
                return;
            },
        }

        for (self.cookies.items) |c_str| {
            const eq = std.mem.indexOfScalar(u8, c_str, '=') orelse continue;
            const name = std.mem.trim(u8, c_str[0..eq], " \t");
            const val = std.mem.trim(u8, c_str[eq + 1 ..], " \t");
            if (name.len == 0 or val.len == 0 or !isPersistentCookieName(name)) continue;
            out.appendSlice(allocator, srv) catch return;
            out.append(allocator, '\t') catch return;
            out.appendSlice(allocator, c_str) catch return;
            out.append(allocator, '\n') catch return;
        }

        c_api.writeFilePrivate(allocator, path, out.items) catch |err| {
            std.log.err("unable to persist aTrust cookies at {s}: {s}", .{ path, @errorName(err) });
        };
    }

    pub fn buildCookieHeader(self: *const AtrustPortal, allocator: std.mem.Allocator) !?[]u8 {
        if (self.cookies.items.len == 0) return null;
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);
        for (self.cookies.items, 0..) |c_str, idx| {
            if (idx > 0) try buf.appendSlice(allocator, "; ");
            try buf.appendSlice(allocator, c_str);
        }
        return try buf.toOwnedSlice(allocator);
    }

    fn ensureTls(self: *AtrustPortal) !*tls_http.TlsLib {
        if (self.tls == null) {
            self.tls = try tls_http.TlsLib.open();
        }
        return &self.tls.?;
    }

    fn portalRequest(
        self: *AtrustPortal,
        allocator: std.mem.Allocator,
        method: []const u8,
        path_and_query: []const u8,
        body: ?[]const u8,
    ) !tls_http.HttpResponse {
        const base = self.server_url orelse return error.InvalidUrl;
        const tls = try self.ensureTls();
        const full_path = try appendClientQueryParams(allocator, path_and_query);
        defer allocator.free(full_path);
        const url = try std.fmt.allocPrint(allocator, "{s}{s}", .{ base, full_path });
        defer allocator.free(url);

        const cookie_hdr = try self.buildCookieHeader(allocator);
        defer if (cookie_hdr) |c_str| allocator.free(c_str);

        const trace = randomTraceId();
        var hdrs: [2]tls_http.Header = undefined;
        var hdr_count: usize = 0;
        hdrs[hdr_count] = .{ .name = "x-sdp-traceid", .value = &trace };
        hdr_count += 1;
        if (self.csrf_token) |csrf| {
            if (csrf.len > 0) {
                hdrs[hdr_count] = .{ .name = "x-csrf-token", .value = csrf };
                hdr_count += 1;
            }
        }

        var resp = try tls_http.request(allocator, tls, .{
            .method = method,
            .url = url,
            .body = body,
            .content_type = "application/json;charset=utf-8",
            .cookie = cookie_hdr,
            .extra_headers = hdrs[0..hdr_count],
            .timeout_ms = 15_000,
        });
        errdefer resp.deinit(allocator);

        if (resp.set_cookies.len > 0) {
            var tmp: std.ArrayList([]const u8) = .empty;
            defer tmp.deinit(allocator);
            for (resp.set_cookies) |c_str| try tmp.append(allocator, c_str);
            const persistent_changed = try self.mergeCookies(allocator, tmp.items);
            if (persistent_changed) {
                self.savePersistentCookies(allocator);
            }
        }
        return resp;
    }

    pub fn fetchAuthConfig(self: *AtrustPortal, allocator: std.mem.Allocator, server: []const u8) !void {
        const norm = try normalizeServerUrl(allocator, server);

        const changed = if (self.server_url) |cur| !std.mem.eql(u8, cur, norm) else true;
        if (changed) {
            self.resetAuthState(allocator);
            self.clearAllCookies(allocator);
            clearStr(allocator, &self.pub_key);
            clearStr(allocator, &self.client_verify_code);
            clearStr(allocator, &self.guid);
            clearStr(allocator, &self.default_domain);
            clearStr(allocator, &self.server_url);
            self.server_url = norm;
            self.persistent_loaded = false;
            self.loadPersistentCookies(allocator);
        } else {
            allocator.free(norm);
            if (!self.persistent_loaded) {
                self.loadPersistentCookies(allocator);
            }
        }

        var resp = try self.portalRequest(allocator, "GET", "/passport/v1/public/authConfig?needTicket=1&mod=1", null);
        defer resp.deinit(allocator);
        if (resp.status < 200 or resp.status >= 300) return error.AuthConfigFailed;

        var fields = try parseAuthConfigResponse(allocator, resp.body);
        defer fields.deinit(allocator);

        if (fields.pub_key) |k| try setStr(allocator, &self.pub_key, k);
        self.pub_key_exp = fields.pub_key_exp;
        if (fields.anti_replay_rand) |r| try setStr(allocator, &self.anti_replay_rand, r);
        if (fields.csrf_token) |t| try setStr(allocator, &self.csrf_token, t);
        if (fields.client_verify_code) |v| try setStr(allocator, &self.client_verify_code, v);
        if (fields.guid) |g| try setStr(allocator, &self.guid, g);
        if (fields.default_domain) |d| try setStr(allocator, &self.default_domain, d);
        if (fields.anti_mitm_json) |m| try setStr(allocator, &self.anti_mitm_json, m);
        self.graph_check_code_enable = fields.graph_check_code_enable;
    }

    fn requestCaptchaImage(self: *AtrustPortal, allocator: std.mem.Allocator) !tls_http.HttpResponse {
        const rnd = c_api.unixTimestamp() * 1000;
        const path = try std.fmt.allocPrint(allocator, "/passport/v1/public/checkCode?rnd={d}", .{rnd});
        defer allocator.free(path);
        var resp = try self.portalRequest(allocator, "GET", path, null);
        if (resp.status >= 400 and detectImageMime(resp.content_type, resp.body) == null) {
            resp.deinit(allocator);
            return try self.portalRequest(allocator, "GET", "/passport/v1/public/checkCode", null);
        }
        return resp;
    }

    pub fn fetchCaptcha(self: *AtrustPortal, allocator: std.mem.Allocator, server: []const u8) !types.CaptchaFetchResult {
        if (server.len == 0) {
            return .{
                .rc = -2,
                .mime = try allocator.dupe(u8, ""),
                .image_data = try allocator.dupe(u8, ""),
                .error_message = try allocator.dupe(u8, "server URL is required"),
            };
        }

        const norm = try normalizeServerUrl(allocator, server);
        const same_server = if (self.server_url) |cur| std.mem.eql(u8, cur, norm) else false;
        allocator.free(norm);

        if (!same_server or self.cookies.items.len == 0 or self.pub_key == null or self.anti_replay_rand == null) {
            self.fetchAuthConfig(allocator, server) catch |err| {
                return .{
                    .rc = -1,
                    .mime = try allocator.dupe(u8, ""),
                    .image_data = try allocator.dupe(u8, ""),
                    .error_message = try std.fmt.allocPrint(allocator, "authConfig failed: {s}", .{@errorName(err)}),
                };
            };
        }

        var resp = self.requestCaptchaImage(allocator) catch |err| {
            return .{
                .rc = -1,
                .mime = try allocator.dupe(u8, ""),
                .image_data = try allocator.dupe(u8, ""),
                .error_message = try std.fmt.allocPrint(allocator, "captcha HTTP request failed: {s}", .{@errorName(err)}),
            };
        };

        var mime_opt = if (resp.status == 200) detectImageMime(resp.content_type, resp.body) else null;
        if (mime_opt == null) {
            resp.deinit(allocator);
            self.fetchAuthConfig(allocator, server) catch |err| {
                return .{
                    .rc = -1,
                    .mime = try allocator.dupe(u8, ""),
                    .image_data = try allocator.dupe(u8, ""),
                    .error_message = try std.fmt.allocPrint(allocator, "authConfig refresh failed: {s}", .{@errorName(err)}),
                };
            };
            resp = self.requestCaptchaImage(allocator) catch |err| {
                return .{
                    .rc = -1,
                    .mime = try allocator.dupe(u8, ""),
                    .image_data = try allocator.dupe(u8, ""),
                    .error_message = try std.fmt.allocPrint(allocator, "captcha HTTP retry failed: {s}", .{@errorName(err)}),
                };
            };
            mime_opt = if (resp.status == 200) detectImageMime(resp.content_type, resp.body) else null;
        }
        defer resp.deinit(allocator);

        const mime = mime_opt orelse {
            return .{
                .rc = @intCast(resp.status),
                .mime = try allocator.dupe(u8, ""),
                .image_data = try allocator.dupe(u8, ""),
                .error_message = try std.fmt.allocPrint(
                    allocator,
                    "unexpected captcha response HTTP {d}",
                    .{resp.status},
                ),
            };
        };

        const enc_len = std.base64.standard.Encoder.calcSize(resp.body.len);
        const b64 = try allocator.alloc(u8, enc_len);
        _ = std.base64.standard.Encoder.encode(b64, resp.body);

        return .{
            .rc = 0,
            .mime = try allocator.dupe(u8, mime),
            .image_data = b64,
        };
    }

    pub fn queueCaptcha(self: *AtrustPortal, allocator: std.mem.Allocator, code: []const u8) !types.LoginResult {
        const trimmed = std.mem.trim(u8, code, " \t\r\n");
        if (trimmed.len == 0) {
            return .{
                .rc = 75500000,
                .next_auth = .captcha,
                .error_message = try allocator.dupe(u8, "graphic captcha code is required"),
            };
        }
        try setStr(allocator, &self.pending_captcha, trimmed);
        return .{
            .rc = 0,
            .next_auth = .password,
            .ticket_or_data = try allocator.dupe(u8, "graphic captcha queued"),
        };
    }

    pub fn takePendingCaptcha(self: *AtrustPortal, allocator: std.mem.Allocator) ?[]u8 {
        const p = self.pending_captcha orelse return null;
        self.pending_captcha = null;
        _ = allocator;
        return p;
    }

    fn callCore(
        self: *AtrustPortal,
        allocator: std.mem.Allocator,
        port: u16,
        path: []const u8,
        data_json: []const u8,
    ) !tls_http.HttpResponse {
        const tls = try self.ensureTls();
        const url = try std.fmt.allocPrint(allocator, "https://127.0.0.1:{d}{s}", .{ port, path });
        defer allocator.free(url);

        const trace = randomTraceId();
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(allocator);
        try body.appendSlice(allocator, "{\"addr\":");
        try appendJsonString(&body, allocator, self.server_url orelse "");
        try body.appendSlice(allocator, ",\"type\":\"web\",\"guid\":");
        try appendJsonString(&body, allocator, self.guid orelse "");
        try body.appendSlice(allocator, ",\"lang\":\"zh-CN\",\"sdpTraceId\":");
        try appendJsonString(&body, allocator, &trace);
        try body.appendSlice(allocator, ",\"token\":\"\",\"data\":");
        try body.appendSlice(allocator, data_json);
        try body.append(allocator, '}');

        var origin_hdr: ?[]u8 = null;
        defer if (origin_hdr) |o| allocator.free(o);
        var referer_hdr: ?[]u8 = null;
        defer if (referer_hdr) |r| allocator.free(r);
        var hdrs: [2]tls_http.Header = undefined;
        var hdr_count: usize = 0;

        if (self.server_url) |srv| {
            if (srv.len > 0) {
                if (extractOrigin(allocator, srv)) |orig| {
                    origin_hdr = orig;
                    referer_hdr = try std.fmt.allocPrint(allocator, "{s}/", .{orig});
                    hdrs[hdr_count] = .{ .name = "Origin", .value = orig };
                    hdr_count += 1;
                    hdrs[hdr_count] = .{ .name = "Referer", .value = referer_hdr.? };
                    hdr_count += 1;
                } else |_| {}
            }
        }

        return try tls_http.request(allocator, tls, .{
            .method = "POST",
            .url = url,
            .body = body.items,
            .content_type = "application/json;charset=utf-8",
            .extra_headers = hdrs[0..hdr_count],
            .timeout_ms = if (std.mem.eql(u8, path, "/v1/detect")) 2000 else 15_000,
        });
    }

    fn probeCorePort(self: *AtrustPortal, allocator: std.mem.Allocator, port: u16) bool {
        var resp = self.callCore(allocator, port, "/v1/detect", "{}") catch return false;
        defer resp.deinit(allocator);
        if (resp.status != 200) return false;
        var parsed = std.json.parseFromSlice(std.json.Value, allocator, resp.body, .{}) catch return false;
        defer parsed.deinit();
        return (jsonValueAsInt(jsonObjectField(parsed.value, "code")) orelse -1) == 0;
    }

    fn detectCorePort(self: *AtrustPortal, allocator: std.mem.Allocator) !u16 {
        if (self.detected_core_port) |p| {
            if (self.probeCorePort(allocator, p)) return p;
            self.detected_core_port = null;
        }
        if (self.configured_core_port > 0) {
            if (self.probeCorePort(allocator, self.configured_core_port)) {
                self.detected_core_port = self.configured_core_port;
                return self.configured_core_port;
            }
        }
        for (CORE_PORTS) |port| {
            if (port == self.configured_core_port) continue;
            if (self.probeCorePort(allocator, port)) {
                self.detected_core_port = port;
                return port;
            }
        }
        return error.CoreAgentNotReachable;
    }

    pub fn queryStatus(self: *AtrustPortal, allocator: std.mem.Allocator, server: []const u8) !types.StatusSnapshot {
        if (server.len > 0 and self.server_url == null) {
            if (normalizeServerUrl(allocator, server)) |norm| {
                self.server_url = norm;
            } else |_| {}
        }

        const port = self.detectCorePort(allocator) catch return .{ .sdk_code = -1 };
        var resp = self.callCore(allocator, port, "/v1/service/status", "{}") catch return .{ .sdk_code = -1 };
        defer resp.deinit(allocator);
        if (resp.status < 200 or resp.status >= 300) return .{ .sdk_code = -1 };

        var view = parseCoreStatusResponse(allocator, resp.body) catch return .{ .sdk_code = -1 };
        defer view.deinit(allocator);

        if (view.guid) |g| {
            if ((self.guid == null or self.guid.?.len == 0) and g.len > 0) {
                setStr(allocator, &self.guid, g) catch {};
            }
        }

        return .{
            .sdk_code = view.code,
            .user_status = view.user_status,
            .tunnel_status = view.tunnel_status,
            .connected = view.connected,
        };
    }

    pub fn logout(self: *AtrustPortal, allocator: std.mem.Allocator) i32 {
        var core_rc: i32 = -1;
        if (self.detectCorePort(allocator)) |port| {
            if (self.callCore(allocator, port, "/v1/service/logout", "{}")) |resp_val| {
                var resp = resp_val;
                defer resp.deinit(allocator);
                if (std.json.parseFromSlice(std.json.Value, allocator, resp.body, .{})) |parsed_val| {
                    var parsed = parsed_val;
                    defer parsed.deinit();
                    core_rc = @intCast(jsonValueAsInt(jsonObjectField(parsed.value, "code")) orelse 0);
                } else |_| {
                    if (resp.status >= 200 and resp.status < 300) core_rc = 0;
                }
            } else |_| {}
        } else |_| {}

        if (self.server_url != null and self.cookies.items.len > 0) {
            if (std.fmt.allocPrint(allocator, "{{\"rnd\":{d}}}", .{c_api.unixTimestamp() * 1000})) |body| {
                defer allocator.free(body);
                if (self.portalRequest(allocator, "POST", "/passport/v1/user/logout", body)) |p_resp_val| {
                    var p_resp = p_resp_val;
                    p_resp.deinit(allocator);
                } else |_| {}
            } else |_| {}
        }

        self.resetAuthState(allocator);
        return core_rc;
    }

    fn prepareCoreSession(self: *AtrustPortal, allocator: std.mem.Allocator) ?u16 {
        const port = self.detectCorePort(allocator) catch return null;

        var init_data: std.ArrayList(u8) = .empty;
        defer init_data.deinit(allocator);
        init_data.appendSlice(allocator, "{\"verifyCode\":") catch return port;
        appendJsonString(&init_data, allocator, self.client_verify_code orelse "") catch return port;
        init_data.appendSlice(allocator, ",\"pubKey\":") catch return port;
        appendJsonString(&init_data, allocator, self.pub_key orelse "") catch return port;
        init_data.appendSlice(allocator, ",\"disAllowSecurityRiskPopup\":1,\"disAllowAntiUninstallPopup\":1}") catch return port;

        if (self.callCore(allocator, port, "/v1/service/init", init_data.items)) |resp_val| {
            var resp = resp_val;
            defer resp.deinit(allocator);
            if (self.guid == null or self.guid.?.len == 0) {
                if (std.json.parseFromSlice(std.json.Value, allocator, resp.body, .{})) |parsed_val| {
                    var parsed = parsed_val;
                    defer parsed.deinit();
                    if (jsonValueAsString(jsonObjectField(jsonObjectField(parsed.value, "data"), "guid"))) |g| {
                        if (g.len > 0) setStr(allocator, &self.guid, g) catch {};
                    }
                } else |_| {}
            }
        } else |_| {}

        if (self.anti_mitm_json) |mitm| {
            if (self.csrf_token) |csrf| {
                var mitm_data: std.ArrayList(u8) = .empty;
                defer mitm_data.deinit(allocator);
                mitm_data.appendSlice(allocator, "{\"antiMITMAttackData\":") catch return port;
                mitm_data.appendSlice(allocator, mitm) catch return port;
                mitm_data.appendSlice(allocator, ",\"csrfToken\":") catch return port;
                appendJsonString(&mitm_data, allocator, csrf) catch return port;
                mitm_data.append(allocator, '}') catch return port;
                if (self.callCore(allocator, port, "/v1/service/checkMITMAttack", mitm_data.items)) |m_resp_val| {
                    var m_resp = m_resp_val;
                    m_resp.deinit(allocator);
                } else |_| {}
            }
        }
        return port;
    }

    fn updateSessionTokensFromData(self: *AtrustPortal, allocator: std.mem.Allocator, data_opt: ?std.json.Value) void {
        if (jsonValueAsString(jsonObjectField(data_opt, "antiReplayRand"))) |r| {
            if (r.len > 0) setStr(allocator, &self.anti_replay_rand, r) catch {};
        }
        if (jsonValueAsString(jsonObjectField(jsonObjectField(data_opt, "security"), "csrfToken"))) |t| {
            if (t.len > 0) setStr(allocator, &self.csrf_token, t) catch {};
        }
        if (jsonValueAsInt(jsonObjectField(data_opt, "graphCheckCodeEnable"))) |v| {
            self.graph_check_code_enable = (v == 1);
        }
    }

    pub fn loginByPwd(
        self: *AtrustPortal,
        allocator: std.mem.Allocator,
        server: []const u8,
        username: []const u8,
        password: []const u8,
        skip_secondary: bool,
    ) !types.LoginResult {
        _ = skip_secondary;
        if (server.len == 0) {
            return .{
                .rc = -2,
                .next_auth = .password,
                .error_message = try allocator.dupe(u8, "server URL is required"),
            };
        }

        const cap_opt = self.takePendingCaptcha(allocator);
        defer if (cap_opt) |c_str| {
            @memset(c_str, 0);
            allocator.free(c_str);
        };

        if (cap_opt != null) {
            const norm = try normalizeServerUrl(allocator, server);
            defer allocator.free(norm);

            const same_server = if (self.server_url) |cur| std.mem.eql(u8, cur, norm) else false;
            if (!same_server or self.cookies.items.len == 0 or self.pub_key == null or self.anti_replay_rand == null) {
                return .{
                    .rc = 75500000,
                    .next_auth = .captcha,
                    .error_message = try allocator.dupe(u8, "captcha session expired; please refresh captcha"),
                };
            }
        } else {
            self.resetAuthState(allocator);
            self.fetchAuthConfig(allocator, server) catch |err| {
                return .{
                    .rc = -1,
                    .next_auth = .password,
                    .error_message = try std.fmt.allocPrint(allocator, "authConfig failed: {s}", .{@errorName(err)}),
                };
            };
            if (self.graph_check_code_enable) {
                return .{
                    .rc = 75500000,
                    .next_auth = .captcha,
                    .error_message = try allocator.dupe(u8, "graphic captcha required"),
                };
            }
        }

        if (self.pub_key == null or self.anti_replay_rand == null) {
            return .{
                .rc = -1,
                .next_auth = .password,
                .error_message = try allocator.dupe(u8, "portal authConfig missing RSA key or antiReplayRand"),
            };
        }

        const core_port_opt = self.prepareCoreSession(allocator);

        const full_user = try formatUsernameWithDomain(allocator, username, self.default_domain);
        defer allocator.free(full_user);

        const rand = self.anti_replay_rand.?;
        const plain = try std.fmt.allocPrint(allocator, "{s}_{s}", .{ password, rand });
        defer {
            @memset(plain, 0);
            allocator.free(plain);
        }

        const enc_pwd = try rsa.rsaEncryptHexChunked(allocator, self.pub_key.?, self.pub_key_exp, plain);
        defer allocator.free(enc_pwd);

        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(allocator);
        try payload.appendSlice(allocator, "{\"username\":");
        try appendJsonString(&payload, allocator, full_user);
        try payload.appendSlice(allocator, ",\"password\":");
        try appendJsonString(&payload, allocator, enc_pwd);
        try payload.appendSlice(allocator, ",\"rememberPwd\":\"0\",\"graphCheckCode\":");
        try appendJsonString(&payload, allocator, cap_opt orelse "");
        try payload.append(allocator, '}');

        var resp = self.portalRequest(allocator, "POST", "/passport/v1/auth/psw", payload.items) catch |err| {
            return .{
                .rc = -1,
                .next_auth = .password,
                .error_message = try std.fmt.allocPrint(allocator, "portal auth request failed: {s}", .{@errorName(err)}),
            };
        };
        defer resp.deinit(allocator);

        return try self.handlePortalAuthResponse(allocator, core_port_opt, resp.status, resp.body);
    }

    fn handlePortalAuthResponse(
        self: *AtrustPortal,
        allocator: std.mem.Allocator,
        core_port_opt: ?u16,
        http_status: u16,
        resp_body: []const u8,
    ) !types.LoginResult {
        var parsed = std.json.parseFromSlice(std.json.Value, allocator, resp_body, .{}) catch {
            return .{
                .rc = if (http_status >= 400) @intCast(http_status) else -1,
                .next_auth = .password,
                .error_message = try std.fmt.allocPrint(allocator, "portal returned invalid JSON (HTTP {d})", .{http_status}),
            };
        };
        defer parsed.deinit();

        const data_opt = jsonObjectField(parsed.value, "data");
        self.updateSessionTokensFromData(allocator, data_opt);

        const code_i64 = jsonValueAsInt(jsonObjectField(parsed.value, "code")) orelse -1;
        const code: i32 = @intCast(code_i64);
        const msg = jsonValueAsString(jsonObjectField(parsed.value, "message")) orelse
            jsonValueAsString(jsonObjectField(parsed.value, "msg")) orelse "";

        if (code != 0) {
            if (isCaptchaFailure(code, msg, data_opt)) {
                return .{
                    .rc = code,
                    .next_auth = .captcha,
                    .error_message = if (msg.len > 0)
                        try allocator.dupe(u8, msg)
                    else
                        try allocator.dupe(u8, "graphic captcha verification failed"),
                };
            }
            return .{
                .rc = code,
                .next_auth = .password,
                .error_message = if (msg.len > 0)
                    try allocator.dupe(u8, msg)
                else
                    try std.fmt.allocPrint(allocator, "portal auth failed (code={d})", .{code}),
            };
        }

        const data_val = data_opt orelse return .{
            .rc = -1,
            .next_auth = .password,
            .error_message = try allocator.dupe(u8, "portal auth response missing data"),
        };
        return try self.advancePortalAuth(allocator, core_port_opt, data_val);
    }

    fn reportEnvBestEffort(self: *AtrustPortal, allocator: std.mem.Allocator, core_port: u16, ticket: []const u8) void {
        var env_data: std.ArrayList(u8) = .empty;
        defer env_data.deinit(allocator);
        env_data.appendSlice(allocator, "{\"ticket\":") catch return;
        appendJsonString(&env_data, allocator, ticket) catch return;
        env_data.appendSlice(allocator, ",\"timing\":\"pre-login\"") catch return;
        if (self.anti_mitm_json) |mitm| {
            env_data.appendSlice(allocator, ",\"antiMITMAttackData\":") catch return;
            env_data.appendSlice(allocator, mitm) catch return;
        }
        env_data.append(allocator, '}') catch return;

        if (self.callCore(allocator, core_port, "/v1/service/reportEnvBeforeLogin", env_data.items)) |resp_val| {
            var resp = resp_val;
            resp.deinit(allocator);
        } else |_| {}
    }

    fn advancePortalAuth(
        self: *AtrustPortal,
        allocator: std.mem.Allocator,
        core_port_in: ?u16,
        initial_data: std.json.Value,
    ) !types.LoginResult {
        const core_port_opt = core_port_in orelse (self.detectCorePort(allocator) catch null);

        var cur_sid_ticket: ?[]u8 = null;
        defer clearStr(allocator, &cur_sid_ticket);
        if (jsonValueAsString(jsonObjectField(initial_data, "sidTicket"))) |t| {
            if (t.len > 0) cur_sid_ticket = try allocator.dupe(u8, t);
        }

        if (jsonValueAsBool(jsonObjectField(jsonObjectField(initial_data, "env"), "need")) orelse false) {
            if (core_port_opt) |cp| {
                const ticket = jsonValueAsString(jsonObjectField(initial_data, "ticket")) orelse "";
                self.reportEnvBestEffort(allocator, cp, ticket);
            }
        }

        var next_service: ?[]u8 = null;
        defer clearStr(allocator, &next_service);
        if (jsonValueAsString(jsonObjectField(initial_data, "nextService"))) |ns| {
            if (ns.len > 0) next_service = try allocator.dupe(u8, ns);
        }

        var phone_hint: ?[]u8 = null;
        errdefer clearStr(allocator, &phone_hint);
        if (jsonValueAsString(jsonObjectField(initial_data, "phone")) orelse
            jsonValueAsString(jsonObjectField(initial_data, "phoneNumber")) orelse
            jsonValueAsString(jsonObjectField(initial_data, "mobile"))) |ph|
        {
            if (ph.len > 0) phone_hint = try allocator.dupe(u8, ph);
        }

        var hops: u32 = 0;
        while (hops < 4) : (hops += 1) {
            const ns = next_service orelse break;
            const is_auth_check = std.mem.eql(u8, ns, "auth/authCheck");
            const is_access_check = std.mem.eql(u8, ns, "auth/accessCheck");
            if (!is_auth_check and !is_access_check) break;

            var hop_resp = if (is_auth_check)
                try self.portalRequest(allocator, "GET", "/passport/v1/auth/authCheck", null)
            else blk: {
                const rnd_body = try std.fmt.allocPrint(allocator, "{{\"rnd\":{d}}}", .{c_api.unixTimestamp() * 1000});
                defer allocator.free(rnd_body);
                break :blk try self.portalRequest(allocator, "POST", "/passport/v1/auth/accessCheck", rnd_body);
            };
            defer hop_resp.deinit(allocator);

            var hop_parsed = std.json.parseFromSlice(std.json.Value, allocator, hop_resp.body, .{}) catch {
                return .{
                    .rc = if (hop_resp.status >= 400) @intCast(hop_resp.status) else -1,
                    .next_auth = .unsupported,
                    .error_message = try std.fmt.allocPrint(
                        allocator,
                        "invalid JSON during portal {s} (HTTP {d})",
                        .{ ns, hop_resp.status },
                    ),
                };
            };
            defer hop_parsed.deinit();

            const hcode: i32 = @intCast(jsonValueAsInt(jsonObjectField(hop_parsed.value, "code")) orelse -1);
            const hdata = jsonObjectField(hop_parsed.value, "data");
            self.updateSessionTokensFromData(allocator, hdata);

            if (hcode != 0) {
                const hmsg = jsonValueAsString(jsonObjectField(hop_parsed.value, "message")) orelse "portal follow-up check failed";
                return .{
                    .rc = hcode,
                    .next_auth = .unsupported,
                    .error_message = try allocator.dupe(u8, hmsg),
                };
            }

            if (jsonValueAsString(jsonObjectField(hdata, "sidTicket"))) |t| {
                if (t.len > 0) try setStr(allocator, &cur_sid_ticket, t);
            }
            if (jsonValueAsBool(jsonObjectField(jsonObjectField(hdata, "env"), "need")) orelse false) {
                if (core_port_opt) |cp| {
                    const ticket = jsonValueAsString(jsonObjectField(hdata, "ticket")) orelse "";
                    self.reportEnvBestEffort(allocator, cp, ticket);
                }
            }
            if (jsonValueAsString(jsonObjectField(hdata, "phone")) orelse
                jsonValueAsString(jsonObjectField(hdata, "phoneNumber")) orelse
                jsonValueAsString(jsonObjectField(hdata, "mobile"))) |ph|
            {
                if (ph.len > 0) try setStr(allocator, &phone_hint, ph);
            }
            if (jsonValueAsString(jsonObjectField(hdata, "nextService"))) |new_ns| {
                if (new_ns.len > 0) {
                    try setStr(allocator, &next_service, new_ns);
                } else {
                    clearStr(allocator, &next_service);
                }
            } else {
                clearStr(allocator, &next_service);
            }
        }

        if (next_service) |ns| {
            if (std.ascii.findIgnoreCase(ns, "sms") != null) {
                self.portal_secondary_active = true;
                return .{
                    .rc = 0,
                    .next_auth = .sms,
                    .phone_hint = phone_hint,
                    .error_message = try allocator.dupe(u8, "SMS verification required"),
                };
            }
            if (std.ascii.findIgnoreCase(ns, "totp") != null) {
                clearStr(allocator, &phone_hint);
                self.portal_secondary_active = true;
                return .{
                    .rc = 0,
                    .next_auth = .totp,
                    .error_message = try allocator.dupe(u8, "6-digit TOTP code required"),
                };
            }
            if (std.ascii.findIgnoreCase(ns, "token") != null or
                std.ascii.findIgnoreCase(ns, "challenge") != null or
                std.ascii.findIgnoreCase(ns, "radius") != null)
            {
                clearStr(allocator, &phone_hint);
                self.portal_secondary_active = true;
                return .{
                    .rc = 0,
                    .next_auth = .radius,
                    .error_message = try allocator.dupe(u8, "Radius token verification required"),
                };
            }
            clearStr(allocator, &phone_hint);
            return .{
                .rc = 0,
                .next_auth = .unsupported,
                .error_message = try std.fmt.allocPrint(allocator, "interactive step required: {s}", .{ns}),
            };
        }
        clearStr(allocator, &phone_hint);

        if (cur_sid_ticket == null) {
            var ex_resp = try self.portalRequest(allocator, "POST", "/passport/v1/public/ticketExchange", "{}");
            defer ex_resp.deinit(allocator);
            var ex_parsed = std.json.parseFromSlice(std.json.Value, allocator, ex_resp.body, .{}) catch {
                return .{
                    .rc = -1,
                    .next_auth = .password,
                    .error_message = try allocator.dupe(u8, "ticketExchange returned invalid JSON"),
                };
            };
            defer ex_parsed.deinit();

            const ex_code: i32 = @intCast(jsonValueAsInt(jsonObjectField(ex_parsed.value, "code")) orelse -1);
            const ex_data = jsonObjectField(ex_parsed.value, "data");
            if (ex_code != 0) {
                const ex_msg = jsonValueAsString(jsonObjectField(ex_parsed.value, "message")) orelse "ticketExchange failed";
                return .{
                    .rc = ex_code,
                    .next_auth = .password,
                    .error_message = try allocator.dupe(u8, ex_msg),
                };
            }
            if (jsonValueAsString(jsonObjectField(ex_data, "sidTicket"))) |t| {
                if (t.len > 0) cur_sid_ticket = try allocator.dupe(u8, t);
            }
        }

        const sid_ticket = cur_sid_ticket orelse return .{
            .rc = -1,
            .next_auth = .password,
            .error_message = try allocator.dupe(u8, "portal auth succeeded but sidTicket missing"),
        };

        const core_port = core_port_opt orelse return .{
            .rc = -1,
            .next_auth = .password,
            .error_message = try allocator.dupe(u8, "aTrustCore local service (54630) unreachable for tunnel start"),
        };

        var start_data: std.ArrayList(u8) = .empty;
        defer start_data.deinit(allocator);
        try start_data.appendSlice(allocator, "{\"sidTicket\":");
        try appendJsonString(&start_data, allocator, sid_ticket);
        try start_data.append(allocator, '}');

        var start_resp = try self.callCore(allocator, core_port, "/v1/service/start", start_data.items);
        defer start_resp.deinit(allocator);

        var start_parsed = std.json.parseFromSlice(std.json.Value, allocator, start_resp.body, .{}) catch {
            return .{
                .rc = -1,
                .next_auth = .password,
                .error_message = try allocator.dupe(u8, "aTrustCore /v1/service/start returned invalid JSON"),
            };
        };
        defer start_parsed.deinit();

        const start_code: i32 = @intCast(jsonValueAsInt(jsonObjectField(start_parsed.value, "code")) orelse -1);
        const start_msg = jsonValueAsString(jsonObjectField(start_parsed.value, "message")) orelse "";
        const already = std.ascii.findIgnoreCase(start_msg, "already") != null;
        if (start_code != 0 and !already) {
            return .{
                .rc = start_code,
                .next_auth = .password,
                .error_message = if (start_msg.len > 0)
                    try allocator.dupe(u8, start_msg)
                else
                    try std.fmt.allocPrint(allocator, "aTrustCore start failed (code={d})", .{start_code}),
            };
        }

        self.portal_secondary_active = false;
        return .{
            .rc = 0,
            .next_auth = .ok,
            .ticket_or_data = try allocator.dupe(u8, sid_ticket),
        };
    }

    pub fn portalFetchSms(self: *AtrustPortal, allocator: std.mem.Allocator) !types.SmsFetchResult {
        var resp = try self.portalRequest(allocator, "POST", "/passport/v1/public/sendSms", "{}");
        if (resp.status == 404) {
            resp.deinit(allocator);
            resp = try self.portalRequest(allocator, "POST", "/passport/v1/auth/sms?action=sendsms", "{}");
        }
        defer resp.deinit(allocator);

        var parsed = std.json.parseFromSlice(std.json.Value, allocator, resp.body, .{}) catch {
            return .{
                .rc = -1,
                .error_message = try allocator.dupe(u8, "invalid JSON from sendSms"),
            };
        };
        defer parsed.deinit();

        const code: i32 = @intCast(jsonValueAsInt(jsonObjectField(parsed.value, "code")) orelse -1);
        const data_opt = jsonObjectField(parsed.value, "data");
        self.updateSessionTokensFromData(allocator, data_opt);
        if (code != 0) {
            const msg = jsonValueAsString(jsonObjectField(parsed.value, "message")) orelse "failed to send SMS";
            return .{ .rc = code, .error_message = try allocator.dupe(u8, msg) };
        }
        const countdown: i32 = @intCast(jsonValueAsInt(jsonObjectField(data_opt, "countdown") orelse jsonObjectField(data_opt, "retryTime")) orelse 60);
        const phone = jsonValueAsString(jsonObjectField(data_opt, "phone") orelse jsonObjectField(data_opt, "phoneNumber"));
        return .{
            .rc = 0,
            .countdown = countdown,
            .phone_hint = if (phone) |p| try allocator.dupe(u8, p) else null,
        };
    }

    pub fn portalLoginBySms(self: *AtrustPortal, allocator: std.mem.Allocator, code_str: []const u8) !types.LoginResult {
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(allocator);
        try payload.appendSlice(allocator, "{\"code\":");
        try appendJsonString(&payload, allocator, code_str);
        try payload.append(allocator, '}');

        var resp = try self.portalRequest(allocator, "POST", "/passport/v1/auth/sms?action=checkcode", payload.items);
        if (resp.status == 404) {
            resp.deinit(allocator);
            resp = try self.portalRequest(allocator, "POST", "/passport/v1/auth/smsCheckCode", payload.items);
        }
        defer resp.deinit(allocator);
        return try self.handlePortalAuthResponse(allocator, self.detected_core_port, resp.status, resp.body);
    }

    pub fn portalLoginByTotp(self: *AtrustPortal, allocator: std.mem.Allocator, token: []const u8) !types.LoginResult {
        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(allocator);
        try payload.appendSlice(allocator, "{\"code\":");
        try appendJsonString(&payload, allocator, token);
        try payload.append(allocator, '}');

        var resp = try self.portalRequest(allocator, "POST", "/passport/v1/auth/totp", payload.items);
        defer resp.deinit(allocator);
        return try self.handlePortalAuthResponse(allocator, self.detected_core_port, resp.status, resp.body);
    }

    pub fn portalLoginByRadius(self: *AtrustPortal, allocator: std.mem.Allocator, token: []const u8) !types.LoginResult {
        const enc = if (self.pub_key != null and self.anti_replay_rand != null) blk: {
            const plain = try std.fmt.allocPrint(allocator, "{s}_{s}", .{ token, self.anti_replay_rand.? });
            defer {
                @memset(plain, 0);
                allocator.free(plain);
            }
            break :blk try rsa.rsaEncryptHexChunked(allocator, self.pub_key.?, self.pub_key_exp, plain);
        } else try allocator.dupe(u8, token);
        defer allocator.free(enc);

        var payload: std.ArrayList(u8) = .empty;
        defer payload.deinit(allocator);
        try payload.appendSlice(allocator, "{\"radiusToken\":");
        try appendJsonString(&payload, allocator, enc);
        try payload.append(allocator, '}');

        var resp = try self.portalRequest(allocator, "POST", "/passport/v1/auth/token", payload.items);
        if (resp.status == 404) {
            resp.deinit(allocator);
            resp = try self.portalRequest(allocator, "POST", "/passport/v1/auth/challenge", payload.items);
        }
        defer resp.deinit(allocator);
        return try self.handlePortalAuthResponse(allocator, self.detected_core_port, resp.status, resp.body);
    }
};

pub fn check(allocator: std.mem.Allocator, core_port: u16) ![]u8 {
    var portal = try AtrustPortal.init(allocator, core_port, null);
    defer portal.deinit(allocator);

    const detected = portal.detectCorePort(allocator) catch null;
    const tls_tag = if (portal.tls != null and portal.tls.?.used_openssl_fallback)
        "tls=libssl-fallback"
    else
        "tls=zig-native";

    if (detected) |p| {
        if (portal.callCore(allocator, p, "/v1/service/status", "{}")) |resp_val| {
            var resp = resp_val;
            defer resp.deinit(allocator);
            if (resp.status >= 200 and resp.status < 300) {
                if (parseCoreStatusResponse(allocator, resp.body)) |view_val| {
                    var view = view_val;
                    defer view.deinit(allocator);
                    return try std.fmt.allocPrint(
                        allocator,
                        "{s} backend=atrust core=OK port={d} status={s} tunnel={s}",
                        .{ tls_tag, p, view.status_text orelse "unknown", view.tunnel_text orelse "unknown" },
                    );
                } else |_| {}
            }
        } else |_| {}
        return try std.fmt.allocPrint(allocator, "{s} backend=atrust core=OK port={d}", .{ tls_tag, p });
    }
    return try std.fmt.allocPrint(
        allocator,
        "{s} backend=atrust core=not_listening(probed {d})",
        .{ tls_tag, portal.configured_core_port },
    );
}

test "AtrustPortal cookie jar merges, replaces duplicates, and preserves persistent cookies" {
    const alloc = std.testing.allocator;
    var p: AtrustPortal = .{};
    defer p.deinit(alloc);

    try std.testing.expect(!try p.mergeCookies(alloc, &.{"sid=abc"}));
    try std.testing.expect(try p.mergeCookies(alloc, &.{ "lang=zh-cn", "tid=t1", "tid.sig=s1" }));
    try std.testing.expect(!try p.mergeCookies(alloc, &.{ "sid=xyz", "straceid=st1" }));

    const hdr1 = (try p.buildCookieHeader(alloc)).?;
    defer alloc.free(hdr1);
    try std.testing.expectEqualStrings("sid=xyz; lang=zh-cn; tid=t1; tid.sig=s1; straceid=st1", hdr1);

    p.clearSessionCookies(alloc);
    const hdr2 = (try p.buildCookieHeader(alloc)).?;
    defer alloc.free(hdr2);
    try std.testing.expectEqualStrings("lang=zh-cn; tid=t1; tid.sig=s1", hdr2);

    // Empty value removes existing cookie.
    try std.testing.expect(try p.mergeCookies(alloc, &.{"tid="}));
    const hdr3 = (try p.buildCookieHeader(alloc)).?;
    defer alloc.free(hdr3);
    try std.testing.expectEqualStrings("lang=zh-cn; tid.sig=s1", hdr3);
}

test "formatUsernameWithDomain appends default domain only when missing" {
    const alloc = std.testing.allocator;

    const res1 = try formatUsernameWithDomain(alloc, "vpn_blj", "local");
    defer alloc.free(res1);
    try std.testing.expectEqualStrings("vpn_blj@local", res1);

    const res2 = try formatUsernameWithDomain(alloc, "alice@corp", "local");
    defer alloc.free(res2);
    try std.testing.expectEqualStrings("alice@corp", res2);
}

test "isCaptchaFailure matches 75500000, graphCheckCodeEnable, and messages" {
    const alloc = std.testing.allocator;
    var parsed_flag = try std.json.parseFromSlice(std.json.Value, alloc, "{\"graphCheckCodeEnable\":1}", .{});
    defer parsed_flag.deinit();

    try std.testing.expect(isCaptchaFailure(75500000, "err", null));
    try std.testing.expect(isCaptchaFailure(1, "other", parsed_flag.value));
    try std.testing.expect(isCaptchaFailure(1, "The characters has expired. Please try again", null));
    try std.testing.expect(isCaptchaFailure(1, "请输入图形验证码", null));
    try std.testing.expect(!isCaptchaFailure(20004, "Invalid username or password", null));
}

test "detectImageMime validates magic bytes and strips charset" {
    try std.testing.expectEqualStrings("image/jpeg", detectImageMime("application/octet-stream", "\xff\xd8\xff\xe0").?);
    try std.testing.expectEqualStrings("image/png", detectImageMime(null, "\x89PNG\r\n\x1a\n123").?);
    try std.testing.expectEqualStrings("image/gif", detectImageMime("image/gif; charset=utf-8", "GIF89a...").?);
    try std.testing.expectEqualStrings("image/webp", detectImageMime("image/webp; charset=utf-8", "RIFF").?);
    try std.testing.expect(detectImageMime("application/json", "{\"code\":75500002}") == null);
}

test "parseAuthConfigResponse extracts lnny-style authConfig fields" {
    const alloc = std.testing.allocator;
    const raw =
        \\{"code":0,"message":"OK","data":{
        \\"pubKey":"ABCDEF01","pubKeyExp":65537,"antiReplayRand":"rand42",
        \\"clientVerifyCode":"ver-1","guid":"guid-1","defaultDomain":"local",
        \\"security":{"csrfToken":"csrf-9"},
        \\"antiMITMAttackData":{"enable":0,"ticket":"tk-1"}
        \\}}
    ;
    var f = try parseAuthConfigResponse(alloc, raw);
    defer f.deinit(alloc);

    try std.testing.expectEqualStrings("ABCDEF01", f.pub_key.?);
    try std.testing.expectEqual(@as(u64, 65537), f.pub_key_exp);
    try std.testing.expectEqualStrings("rand42", f.anti_replay_rand.?);
    try std.testing.expectEqualStrings("csrf-9", f.csrf_token.?);
    try std.testing.expectEqualStrings("ver-1", f.client_verify_code.?);
    try std.testing.expectEqualStrings("guid-1", f.guid.?);
    try std.testing.expectEqualStrings("local", f.default_domain.?);
    try std.testing.expect(std.mem.indexOf(u8, f.anti_mitm_json.?, "\"ticket\":\"tk-1\"") != null);
}

test "parseCoreStatusResponse maps logout, preparing, and online states" {
    const alloc = std.testing.allocator;

    const logout_json =
        \\{"code":0,"message":"","data":{"status":"logout","data":{
        \\"tunnelStatus":"tunnelUnavailable","sdpcguid":"guid-123"
        \\}}}
    ;
    var v1 = try parseCoreStatusResponse(alloc, logout_json);
    defer v1.deinit(alloc);
    try std.testing.expectEqual(@as(i32, 0), v1.code);
    try std.testing.expectEqual(@as(i32, 0), v1.user_status);
    try std.testing.expectEqual(@as(i32, 0), v1.tunnel_status);
    try std.testing.expect(!v1.connected);
    try std.testing.expectEqualStrings("logout", v1.status_text.?);
    try std.testing.expectEqualStrings("tunnelUnavailable", v1.tunnel_text.?);
    try std.testing.expectEqualStrings("guid-123", v1.guid.?);

    const prep_json =
        \\{"code":0,"data":{"status":"reLogin","data":{"tunnelStatus":"tunnelPreparing"}}}
    ;
    var v2 = try parseCoreStatusResponse(alloc, prep_json);
    defer v2.deinit(alloc);
    try std.testing.expectEqual(@as(i32, 2), v2.user_status);
    try std.testing.expectEqual(@as(i32, 1), v2.tunnel_status);
    try std.testing.expect(!v2.connected);

    const online_json =
        \\{"code":0,"data":{"status":"online","data":{"tunnelStatus":"tunnelAvailable"}}}
    ;
    var v3 = try parseCoreStatusResponse(alloc, online_json);
    defer v3.deinit(alloc);
    try std.testing.expectEqual(@as(i32, 2), v3.user_status);
    try std.testing.expectEqual(@as(i32, 2), v3.tunnel_status);
    try std.testing.expect(v3.connected);
}

test "appendClientQueryParams appends SDPClient query params once" {
    const alloc = std.testing.allocator;

    const p1 = try appendClientQueryParams(alloc, "/passport/v1/auth/authCheck");
    defer alloc.free(p1);
    try std.testing.expectEqualStrings(
        "/passport/v1/auth/authCheck?clientType=SDPClient&platform=Linux&lang=zh-CN",
        p1,
    );

    const p2 = try appendClientQueryParams(alloc, "/passport/v1/public/authConfig?needTicket=1&mod=1");
    defer alloc.free(p2);
    try std.testing.expectEqualStrings(
        "/passport/v1/public/authConfig?needTicket=1&mod=1&clientType=SDPClient&platform=Linux&lang=zh-CN",
        p2,
    );

    const p3 = try appendClientQueryParams(alloc, "/passport/v1/auth/authCheck?clientType=SDPClient&platform=Linux&lang=zh-CN");
    defer alloc.free(p3);
    try std.testing.expectEqualStrings(
        "/passport/v1/auth/authCheck?clientType=SDPClient&platform=Linux&lang=zh-CN",
        p3,
    );
}

test "extractOrigin preserves scheme, host, and non-default port" {
    const alloc = std.testing.allocator;

    const o1 = try extractOrigin(alloc, "https://vpn.example.com:8000/passport/v1/public/authConfig");
    defer alloc.free(o1);
    try std.testing.expectEqualStrings("https://vpn.example.com:8000", o1);

    const o2 = try extractOrigin(alloc, "https://vpn.example.com:443/login");
    defer alloc.free(o2);
    try std.testing.expectEqualStrings("https://vpn.example.com", o2);

    const o3 = try extractOrigin(alloc, "http://[::1]:8080/path");
    defer alloc.free(o3);
    try std.testing.expectEqualStrings("http://[::1]:8080", o3);
}

test "persistent cookies round-trip across AtrustPortal instances and survive session clear" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const dir_path = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer alloc.free(dir_path);

    {
        var p1 = try AtrustPortal.init(alloc, DEFAULT_CORE_PORT, dir_path);
        defer p1.deinit(alloc);
        p1.server_url = try alloc.dupe(u8, "https://vpn.example.com:8000");
        try std.testing.expect(try p1.mergeCookies(alloc, &.{ "tid=trust-1", "tid.sig=sig-1", "sid=sess-1" }));
        p1.savePersistentCookies(alloc);

        // Saving a second server should preserve the first server's entries.
        clearStr(alloc, &p1.server_url);
        p1.clearAllCookies(alloc);
        p1.server_url = try alloc.dupe(u8, "https://other.example.com");
        try std.testing.expect(try p1.mergeCookies(alloc, &.{"tid=other-t"}));
        p1.savePersistentCookies(alloc);
    }

    {
        var p2 = try AtrustPortal.init(alloc, DEFAULT_CORE_PORT, dir_path);
        defer p2.deinit(alloc);
        p2.server_url = try alloc.dupe(u8, "https://vpn.example.com:8000");
        p2.loadPersistentCookies(alloc);

        const hdr = (try p2.buildCookieHeader(alloc)).?;
        defer alloc.free(hdr);
        try std.testing.expectEqualStrings("tid=trust-1; tid.sig=sig-1", hdr);

        // Transient session clear keeps persistent cookies intact.
        _ = try p2.mergeCookies(alloc, &.{"sid=sess-2"});
        p2.clearSessionCookies(alloc);
        const hdr_after = (try p2.buildCookieHeader(alloc)).?;
        defer alloc.free(hdr_after);
        try std.testing.expectEqualStrings("tid=trust-1; tid.sig=sig-1", hdr_after);
    }
}

test "persistent cookies create a missing nested state directory" {
    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const dir_path = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/nested/cookies", .{tmp.sub_path});
    defer alloc.free(dir_path);

    var p1 = try AtrustPortal.init(alloc, DEFAULT_CORE_PORT, dir_path);
    defer p1.deinit(alloc);
    p1.server_url = try alloc.dupe(u8, "https://vpn.example.com");
    try std.testing.expect(try p1.mergeCookies(alloc, &.{"tid=trust-nested"}));
    p1.savePersistentCookies(alloc);

    var p2 = try AtrustPortal.init(alloc, DEFAULT_CORE_PORT, dir_path);
    defer p2.deinit(alloc);
    p2.server_url = try alloc.dupe(u8, "https://vpn.example.com");
    p2.loadPersistentCookies(alloc);
    const header = (try p2.buildCookieHeader(alloc)).?;
    defer alloc.free(header);
    try std.testing.expectEqualStrings("tid=trust-nested", header);
}
